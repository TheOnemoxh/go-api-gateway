package ratelimit

import (
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// redisClient connects to REDIS_ADDR. CI runs a Redis service and sets it; locally
// the tests skip unless it is set (for example REDIS_ADDR=localhost:6379).
func redisClient(t *testing.T) *redis.Client {
	t.Helper()
	addr := os.Getenv("REDIS_ADDR")
	if addr == "" {
		t.Skip("REDIS_ADDR not set")
	}
	c := redis.NewClient(&redis.Options{Addr: addr, PoolSize: 32})
	if err := c.Ping(context.Background()).Err(); err != nil {
		t.Fatalf("redis at %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func uniqueKey(t *testing.T) string {
	return fmt.Sprintf("gw:test:%s:%d", t.Name(), time.Now().UnixNano())
}

func TestRedisBurstAndDeny(t *testing.T) {
	c := redisClient(t)
	l := NewRedisLimiter(c, time.Second)
	p := policy(10, 10*time.Second, 3)
	key := uniqueKey(t)
	ctx := context.Background()

	for i, want := range []int{2, 1, 0} {
		res, err := l.Allow(ctx, key, p)
		if err != nil || !res.Allowed || res.Remaining != want {
			t.Fatalf("request %d: %+v %v", i, res, err)
		}
	}
	res, err := l.Allow(ctx, key, p)
	if err != nil || res.Allowed {
		t.Fatalf("4th: %+v %v", res, err)
	}
	if res.RetryAfter <= 0 || res.RetryAfter > time.Second {
		t.Fatalf("retry after = %v, want (0, 1s]", res.RetryAfter)
	}
	ttl := c.PTTL(ctx, key).Val()
	if ttl <= 0 || ttl > 3*time.Second {
		t.Fatalf("key TTL = %v, want the time to a full bucket (<= 3s)", ttl)
	}
}

func TestRedisMatchesLocalAlgorithm(t *testing.T) {
	c := redisClient(t)
	rl := NewRedisLimiter(c, time.Second)
	ll := NewLocalLimiter(nil)
	p := policy(5, time.Hour, 5)
	key := uniqueKey(t)
	for i := range 8 {
		r, err := rl.Allow(context.Background(), key, p)
		if err != nil {
			t.Fatal(err)
		}
		l, _ := ll.Allow(context.Background(), key, p)
		if r.Allowed != l.Allowed || r.Remaining != l.Remaining {
			t.Fatalf("request %d: redis %+v, local %+v", i, r, l)
		}
	}
}

// TestRedisSharedAcrossInstances simulates two gateway instances, each with its own
// connection pool, hammering the same client key concurrently. Together they must
// allow exactly the burst, no more.
func TestRedisSharedAcrossInstances(t *testing.T) {
	a := NewRedisLimiter(redisClient(t), time.Second)
	b := NewRedisLimiter(redisClient(t), time.Second)
	p := policy(50, time.Hour, 50)
	key := uniqueKey(t)

	var allowed, errs atomic.Int32
	var wg sync.WaitGroup
	for i := range 40 {
		l := a
		if i%2 == 1 {
			l = b
		}
		wg.Go(func() {
			for range 10 {
				res, err := l.Allow(context.Background(), key, p)
				if err != nil {
					errs.Add(1)
					continue
				}
				if res.Allowed {
					allowed.Add(1)
				}
			}
		})
	}
	wg.Wait()
	if errs.Load() != 0 {
		t.Fatalf("%d redis errors", errs.Load())
	}
	if allowed.Load() != 50 {
		t.Fatalf("two instances allowed %d of 400, want exactly 50", allowed.Load())
	}
}

func TestRedisRefills(t *testing.T) {
	l := NewRedisLimiter(redisClient(t), time.Second)
	p := policy(20, time.Second, 1) // one request every 50ms
	key := uniqueKey(t)
	ctx := context.Background()
	if res, _ := l.Allow(ctx, key, p); !res.Allowed {
		t.Fatal("first denied")
	}
	if res, _ := l.Allow(ctx, key, p); res.Allowed {
		t.Fatal("second allowed immediately")
	}
	time.Sleep(60 * time.Millisecond)
	if res, _ := l.Allow(ctx, key, p); !res.Allowed {
		t.Fatal("not refilled after one emission interval")
	}
}

func TestRedisTimeout(t *testing.T) {
	c := redisClient(t)
	l := NewRedisLimiter(c, time.Nanosecond)
	if _, err := l.Allow(context.Background(), uniqueKey(t), policy(1, time.Second, 1)); err == nil {
		t.Fatal("call with a 1ns budget succeeded")
	}
}

func BenchmarkRedisAllow(b *testing.B) {
	addr := os.Getenv("REDIS_ADDR")
	if addr == "" {
		b.Skip("REDIS_ADDR not set")
	}
	c := redis.NewClient(&redis.Options{Addr: addr, PoolSize: 64})
	defer c.Close()
	l := NewRedisLimiter(c, time.Second)
	p := policy(1_000_000, time.Second, 1_000_000)
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, _ = l.Allow(context.Background(), "gw:bench", p)
		}
	})
}

func BenchmarkLocalAllow(b *testing.B) {
	l := NewLocalLimiter(nil)
	p := policy(1_000_000, time.Second, 1_000_000)
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			i++
			_, _ = l.Allow(context.Background(), fmt.Sprintf("k%d", i%1024), p)
		}
	})
}
