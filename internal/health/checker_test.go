package health

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheOnemoxh/go-api-gateway/internal/balancer"
	"github.com/TheOnemoxh/go-api-gateway/internal/config"
)

func newPool(t *testing.T, rawURL string) *balancer.Pool {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return balancer.NewPool(config.Upstream{
		Name: "svc", Balancer: config.BalancerRoundRobin,
		Targets: []config.Target{{URL: rawURL, Weight: 1, Parsed: u}},
	}, nil)
}

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestProbe(t *testing.T) {
	var status atomic.Int32
	status.Store(http.StatusOK)
	var gotPath, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery = r.URL.Path, r.URL.RawQuery
		if r.URL.Path == "/slow" {
			time.Sleep(200 * time.Millisecond)
		}
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()

	p := newPool(t, srv.URL+"/base?x=1")
	tg := p.Targets()[0]
	c := NewChecker(p, config.HealthCheck{Path: "/healthz", Timeout: config.Duration(time.Second)}, nil, discard(), nil)
	if c.Probe(context.Background(), tg) != nil {
		t.Fatal("200 probe failed")
	}
	if gotPath != "/healthz" || gotQuery != "" {
		t.Errorf("probe hit %s?%s, want /healthz with no query", gotPath, gotQuery)
	}
	status.Store(http.StatusServiceUnavailable)
	if c.Probe(context.Background(), tg) == nil {
		t.Fatal("503 probe passed")
	}
	status.Store(http.StatusFound)
	if c.Probe(context.Background(), tg) == nil {
		t.Fatal("redirect probe passed")
	}

	slow := NewChecker(p, config.HealthCheck{Path: "/slow", Timeout: config.Duration(20 * time.Millisecond)}, nil, discard(), nil)
	status.Store(http.StatusOK)
	if slow.Probe(context.Background(), tg) == nil {
		t.Fatal("probe slower than its timeout passed")
	}
}

func TestProbeUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	addr := srv.URL
	srv.Close()
	p := newPool(t, addr)
	c := NewChecker(p, config.HealthCheck{Path: "/", Timeout: config.Duration(100 * time.Millisecond)}, nil, discard(), nil)
	if c.Probe(context.Background(), p.Targets()[0]) == nil {
		t.Fatal("probe of a closed server passed")
	}
}

func TestRunFlipsStateWithThresholds(t *testing.T) {
	var healthy atomic.Bool
	healthy.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !healthy.Load() {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	p := newPool(t, srv.URL)
	tg := p.Targets()[0]
	var mu sync.Mutex
	var events []bool
	obs := func(_ string, _ *balancer.Target, h bool) { mu.Lock(); events = append(events, h); mu.Unlock() }
	cfg := config.HealthCheck{
		Path: "/", Interval: config.Duration(10 * time.Millisecond), Timeout: config.Duration(5 * time.Millisecond),
		HealthyThreshold: 2, UnhealthyThreshold: 3,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { NewChecker(p, cfg, nil, discard(), obs).Run(ctx); close(done) }()

	healthy.Store(false)
	waitFor(t, func() bool { return !tg.ActiveHealthy() })
	healthy.Store(true)
	waitFor(t, func() bool { return tg.ActiveHealthy() })
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not stop after cancel")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) != 2 || events[0] != false || events[1] != true {
		t.Fatalf("observer events = %v, want [false true]", events)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
