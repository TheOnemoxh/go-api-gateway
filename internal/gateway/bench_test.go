package gateway

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/redis/go-redis/v9"

	"github.com/TheOnemoxh/go-api-gateway/internal/config"
)

// stubTransport answers every upstream call in memory, so the benchmarks measure
// the gateway's own work: routing, middleware, auth, rate limiting, metrics and the
// reverse proxy, without sockets.
type stubTransport struct{}

func (stubTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		_ = r.Body.Close()
	}
	return &http.Response{
		StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header:        http.Header{"Content-Type": {"application/json"}},
		Body:          io.NopCloser(strings.NewReader(`{"ok":true}`)),
		ContentLength: 11, Request: r,
	}, nil
}

const benchConfig = `
auth:
  api_keys: [{id: bench, sha256: c48a01f49fd0f2cc404bc3cbbc80e91457a3d41bb429a695243de4c61794155c}]
rate_limit:
  policies: [{name: huge, requests: 1000000, period: 1s, burst: 1000000, key: subject, on_redis_error: local}]
upstreams:
  - name: svc
    targets: [{url: "http://a:1"}, {url: "http://b:1"}]
    circuit_breaker: {min_requests: 1000000}
routes:
  - {name: plain, path_prefix: /plain, upstream: svc}
  - {name: guarded, path_prefix: /guarded, upstream: svc, auth: api_key, rate_limit: huge}
`

func benchGateway(b *testing.B, rdb *redis.Client) http.Handler {
	b.Helper()
	cfg, err := config.Parse(strings.NewReader(benchConfig))
	if err != nil {
		b.Fatal(err)
	}
	g, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError})),
		Options{Transport: stubTransport{}, Redis: rdb})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = g.Close() })
	return g.Handler()
}

func runBench(b *testing.B, h http.Handler, path string, header http.Header) {
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.RemoteAddr = "192.0.2.10:5000"
			for k, v := range header {
				req.Header[k] = v
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				b.Fatalf("status %d: %s", rec.Code, rec.Body)
			}
		}
	})
}

// BenchmarkGatewayPlain: route match, request ID, access log, metrics, tracing (off),
// breaker bookkeeping and the reverse proxy.
func BenchmarkGatewayPlain(b *testing.B) {
	runBench(b, benchGateway(b, nil), "/plain/orders/42", nil)
}

// BenchmarkGatewayAuthLocalLimit adds API key auth and an in-process rate limit.
func BenchmarkGatewayAuthLocalLimit(b *testing.B) {
	runBench(b, benchGateway(b, nil), "/guarded/orders/42", http.Header{"X-Api-Key": {"demo-key"}})
}

// BenchmarkGatewayAuthRedisLimit uses the shared GCRA limiter in Redis (REDIS_ADDR).
func BenchmarkGatewayAuthRedisLimit(b *testing.B) {
	rdb := redisClient(b)
	runBench(b, benchGateway(b, rdb), "/guarded/orders/42", http.Header{"X-Api-Key": {"demo-key"}})
}

func redisClient(b *testing.B) *redis.Client {
	b.Helper()
	addr := os.Getenv("REDIS_ADDR")
	if addr == "" {
		b.Skip("REDIS_ADDR not set")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr, PoolSize: 64})
	if err := rdb.Ping(b.Context()).Err(); err != nil {
		b.Skipf("redis: %v", err)
	}
	return rdb
}
