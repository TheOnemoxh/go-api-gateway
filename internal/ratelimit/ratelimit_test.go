package ratelimit

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheOnemoxh/go-api-gateway/internal/config"
	"github.com/TheOnemoxh/go-api-gateway/internal/middleware"
)

func policy(requests int, period time.Duration, burst int) Policy {
	return NewPolicy(config.RateLimitPolicy{
		Name: "test", Requests: requests, Period: config.Duration(period), Burst: burst,
		Key: config.KeySubject, OnRedisError: config.OnRedisErrorLocal,
	})
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func TestNewPolicy(t *testing.T) {
	p := policy(100, time.Minute, 20)
	if p.Emission != 600*time.Millisecond || p.Tolerance != 12*time.Second {
		t.Fatalf("emission=%v tolerance=%v", p.Emission, p.Tolerance)
	}
}

func TestGCRABurstThenSteadyRate(t *testing.T) {
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	l := NewLocalLimiter(clk.now)
	p := policy(10, 10*time.Second, 3) // 1 request per second, bursts of 3
	ctx := context.Background()

	for i, wantRemaining := range []int{2, 1, 0} {
		res, _ := l.Allow(ctx, "k", p)
		if !res.Allowed || res.Remaining != wantRemaining {
			t.Fatalf("burst request %d: %+v", i, res)
		}
	}
	res, _ := l.Allow(ctx, "k", p)
	if res.Allowed || res.RetryAfter != time.Second || res.Remaining != 0 {
		t.Fatalf("4th request: %+v, want denied with retry after 1s", res)
	}
	if res.ResetAfter != 3*time.Second {
		t.Fatalf("reset after = %v, want 3s", res.ResetAfter)
	}

	clk.add(500 * time.Millisecond)
	if res, _ := l.Allow(ctx, "k", p); res.Allowed || res.RetryAfter != 500*time.Millisecond {
		t.Fatalf("half a second later: %+v", res)
	}
	clk.add(500 * time.Millisecond)
	if res, _ := l.Allow(ctx, "k", p); !res.Allowed || res.Remaining != 0 {
		t.Fatalf("one emission later: %+v", res)
	}
	// After a long idle period the bucket is full again, but never fuller than burst.
	clk.add(time.Hour)
	if res, _ := l.Allow(ctx, "k", p); !res.Allowed || res.Remaining != 2 {
		t.Fatalf("after idle: %+v", res)
	}
	// Keys are independent.
	if res, _ := l.Allow(ctx, "other", p); !res.Allowed || res.Remaining != 2 {
		t.Fatalf("other key: %+v", res)
	}
}

func TestLocalSweep(t *testing.T) {
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	l := NewLocalLimiter(clk.now)
	p := policy(1, time.Second, 1)
	for _, k := range []string{"a", "b", "c"} {
		_, _ = l.Allow(context.Background(), k, p)
	}
	if l.Len() != 3 {
		t.Fatalf("len = %d", l.Len())
	}
	if n := l.Sweep(); n != 0 {
		t.Fatalf("swept %d live keys", n)
	}
	clk.add(2 * time.Second)
	if n := l.Sweep(); n != 3 || l.Len() != 0 {
		t.Fatalf("swept %d, %d left", n, l.Len())
	}
}

func TestLocalSweeperRuns(t *testing.T) {
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	l := NewLocalLimiter(clk.now)
	_, _ = l.Allow(context.Background(), "a", policy(1, time.Second, 1))
	clk.add(time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { l.RunSweeper(ctx, 5*time.Millisecond); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for l.Len() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("sweeper did not run")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
}

func TestLocalConcurrentExactBudget(t *testing.T) {
	clk := &clock{t: time.Unix(1_700_000_000, 0)} // frozen: no refill during the test
	l := NewLocalLimiter(clk.now)
	p := policy(50, time.Hour, 50)
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			for range 10 {
				if res, _ := l.Allow(context.Background(), "shared", p); res.Allowed {
					allowed.Add(1)
				}
			}
		})
	}
	wg.Wait()
	if allowed.Load() != 50 {
		t.Fatalf("allowed %d of 200, want exactly 50", allowed.Load())
	}
}

func TestBucketKey(t *testing.T) {
	info := &middleware.Info{ClientIP: netip.MustParseAddr("203.0.113.5")}
	bySubject := policy(1, time.Second, 1)
	byIP := bySubject
	byIP.Key = config.KeyIP
	perRoute := bySubject
	perRoute.PerRoute = true

	if got := BucketKey(bySubject, "orders", info); got != "gw:rl:test:ip:203.0.113.5" {
		t.Errorf("anonymous subject key = %s", got)
	}
	info.Subject, info.AuthMethod = "user-1", "jwt"
	if got := BucketKey(bySubject, "orders", info); got != "gw:rl:test:sub:jwt:user-1" {
		t.Errorf("subject key = %s", got)
	}
	if got := BucketKey(byIP, "orders", info); got != "gw:rl:test:ip:203.0.113.5" {
		t.Errorf("ip key = %s", got)
	}
	if got := BucketKey(perRoute, "orders", info); got != "gw:rl:test:orders:sub:jwt:user-1" {
		t.Errorf("per-route key = %s", got)
	}
	info.AuthMethod = "api_key"
	if got := BucketKey(bySubject, "orders", info); got != "gw:rl:test:sub:api_key:user-1" {
		t.Errorf("an API key shares the bucket of a JWT subject: %s", got)
	}
	for _, ip := range []string{"2001:db8:1:2::1", "2001:db8:1:2:ffff::9"} {
		if got := BucketKey(byIP, "orders", &middleware.Info{ClientIP: netip.MustParseAddr(ip)}); got != "gw:rl:test:ip:2001:db8:1:2::/64" {
			t.Errorf("%s: key = %s, want its /64", ip, got)
		}
	}
	info.Subject = strings.Repeat("x", 500)
	if got := BucketKey(bySubject, "orders", info); len(got) > 64 || !strings.HasPrefix(got, "gw:rl:test:h:") {
		t.Errorf("long subject not hashed: %s", got)
	}
}

// failing is a Limiter whose Redis is down.
type failing struct{ calls atomic.Int32 }

func (f *failing) Allow(context.Context, string, Policy) (Result, error) {
	f.calls.Add(1)
	return Result{}, errors.New("connection refused")
}

func serve(t *testing.T, g *Guard, p Policy) *httptest.ResponseRecorder {
	t.Helper()
	h := g.Middleware("orders", p)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(middleware.WithInfo(req.Context(), &middleware.Info{
		RequestID: "r", ClientIP: netip.MustParseAddr("198.51.100.1"),
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestGuardHeadersAnd429(t *testing.T) {
	var events []string
	obs := func(policy, route, source string, allowed bool) {
		events = append(events, policy+"/"+route+"/"+source+"/"+map[bool]string{true: "allow", false: "deny"}[allowed])
	}
	g := NewGuard(nil, NewLocalLimiter(nil), discard(), obs)
	p := policy(2, time.Minute, 2)

	rec := serve(t, g, p)
	if rec.Code != 200 {
		t.Fatalf("first: %d", rec.Code)
	}
	if got := rec.Header().Get("RateLimit-Policy"); got != `"test";q=2;w=60` {
		t.Errorf("RateLimit-Policy = %q", got)
	}
	if got := rec.Header().Get("RateLimit"); got != `"test";r=1;t=30` {
		t.Errorf("RateLimit = %q", got)
	}
	serve(t, g, p)
	rec = serve(t, g, p)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("third: %d", rec.Code)
	}
	if got := rec.Header().Get("Retry-After"); got != "30" {
		t.Errorf("Retry-After = %q, want 30", got)
	}
	if !strings.Contains(rec.Body.String(), "rate limit exceeded") {
		t.Errorf("body = %s", rec.Body)
	}
	if len(events) != 3 || events[2] != "test/orders/local/deny" {
		t.Errorf("observer events = %v", events)
	}
}

func TestGuardRedisFailureModes(t *testing.T) {
	for _, tc := range []struct {
		mode   string
		status int
		source string
	}{
		{config.OnRedisErrorLocal, 200, SourceLocal},
		{config.OnRedisErrorFailOpen, 200, SourceFailOpen},
		{config.OnRedisErrorFailClosed, 503, SourceRedis},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			redis := &failing{}
			var source string
			g := NewGuard(redis, NewLocalLimiter(nil), discard(), func(_, _, s string, _ bool) { source = s })
			p := policy(100, time.Minute, 100)
			p.OnRedisError = tc.mode

			if rec := serve(t, g, p); rec.Code != tc.status {
				t.Fatalf("status = %d, want %d", rec.Code, tc.status)
			}
			if source != tc.source {
				t.Errorf("source = %s, want %s", source, tc.source)
			}
			// During the backoff window Redis is not called again.
			for range 5 {
				serve(t, g, p)
			}
			if redis.calls.Load() != 1 {
				t.Fatalf("redis called %d times during backoff, want 1", redis.calls.Load())
			}
			g.redisDownTil.Store(0)
			serve(t, g, p)
			if redis.calls.Load() != 2 {
				t.Fatalf("redis not retried after backoff")
			}
		})
	}
}

func TestGuardFailOpenOmitsRemainingHeader(t *testing.T) {
	g := NewGuard(&failing{}, NewLocalLimiter(nil), discard(), nil)
	p := policy(1, time.Minute, 1)
	p.OnRedisError = config.OnRedisErrorFailOpen
	rec := serve(t, g, p)
	if rec.Header().Get("RateLimit") != "" || rec.Header().Get("RateLimit-Policy") == "" {
		t.Fatalf("headers = %v", rec.Header())
	}
}

func TestLocalLimiterIsBounded(t *testing.T) {
	l := NewLocalLimiter(nil)
	p := policy(1, time.Hour, 1)
	s := &l.shards[0]
	for i := range maxKeysPerShard {
		s.tats[strconv.Itoa(i)] = time.Now().Add(time.Hour).UnixMicro()
	}
	s.mu.Lock()
	s.evictLocked()
	s.mu.Unlock()
	if len(s.tats) != maxKeysPerShard-1 {
		t.Fatalf("shard holds %d keys after an eviction", len(s.tats))
	}
	for i := range 2000 {
		_, _ = l.Allow(context.Background(), "new-"+strconv.Itoa(i), p)
	}
	if len(s.tats) > maxKeysPerShard {
		t.Fatalf("shard grew to %d keys, cap is %d", len(s.tats), maxKeysPerShard)
	}
}
