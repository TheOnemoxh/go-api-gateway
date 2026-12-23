package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheOnemoxh/go-api-gateway/internal/auth"
	"github.com/TheOnemoxh/go-api-gateway/internal/config"
)

// echo is an upstream that reports what it received.
type echoed struct {
	Name    string      `json:"name"`
	Method  string      `json:"method"`
	Path    string      `json:"path"`
	RawPath string      `json:"raw_path"`
	Query   string      `json:"query"`
	Host    string      `json:"host"`
	Header  http.Header `json:"header"`
	Body    string      `json:"body"`
}

func echoServer(t *testing.T, name string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status/502":
			w.WriteHeader(http.StatusBadGateway)
			return
		case "/sleep":
			select {
			case <-time.After(2 * time.Second):
			case <-r.Context().Done():
			}
			return
		case "/panic-conn":
			hj, _ := w.(http.Hijacker)
			conn, _, _ := hj.Hijack()
			_ = conn.Close()
			return
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(echoed{
			Name: name, Method: r.Method, Path: r.URL.Path, RawPath: r.URL.RawPath, Query: r.URL.RawQuery,
			Host: r.Host, Header: r.Header, Body: string(body),
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func buildGateway(t *testing.T, yaml string) http.Handler {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(yaml))
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	g, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), Options{})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	return g.Handler()
}

func do(t *testing.T, h http.Handler, req *http.Request) (*httptest.ResponseRecorder, echoed) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var e echoed
	if strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") && rec.Code == 200 {
		if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
			t.Fatalf("decode echo: %v (%s)", err, rec.Body)
		}
	}
	return rec, e
}

func TestProxyRoutingAndRewrite(t *testing.T) {
	orders := echoServer(t, "orders")
	users := echoServer(t, "users")
	gw := buildGateway(t, fmt.Sprintf(`
upstreams:
  - name: orders
    targets: [{url: %q}]
  - name: users
    targets: [{url: %q}]
routes:
  - {name: orders, path_prefix: /api/orders, strip_prefix: true, upstream: orders, methods: [GET, POST]}
  - {name: users, path_prefix: /api/users, rewrite_prefix: /v2/users, upstream: users}
  - {name: base-path, path_prefix: /legacy, upstream: users}
`, orders.URL, users.URL+"/svc"))

	rec, e := do(t, gw, httptest.NewRequest("GET", "http://gw.example/api/orders/42?expand=items", nil))
	if rec.Code != 200 || e.Name != "orders" || e.Path != "/42" || e.Query != "expand=items" {
		t.Fatalf("orders: code=%d echo=%+v", rec.Code, e)
	}
	if e.Header.Get("X-Forwarded-Host") != "gw.example" || e.Header.Get("X-Forwarded-Proto") != "http" {
		t.Errorf("forwarding headers: %v", e.Header)
	}
	if e.Host == "gw.example" {
		t.Errorf("upstream received the client Host header")
	}
	if id := rec.Header().Get("X-Request-ID"); id == "" || e.Header.Get("X-Request-ID") != id {
		t.Errorf("request id not propagated: resp=%q upstream=%q", id, e.Header.Get("X-Request-ID"))
	}

	_, e = do(t, gw, httptest.NewRequest("GET", "/api/users/7", nil))
	if e.Name != "users" || e.Path != "/svc/v2/users/7" {
		t.Fatalf("users rewrite: %+v", e)
	}

	_, e = do(t, gw, httptest.NewRequest("GET", "/legacy/a%2Fb", nil))
	if e.RawPath != "/svc/legacy/a%2Fb" {
		t.Fatalf("escaped path not preserved: path=%q raw=%q", e.Path, e.RawPath)
	}

	req := httptest.NewRequest("POST", "/api/orders", strings.NewReader(`{"sku":"A1"}`))
	_, e = do(t, gw, req)
	if e.Method != "POST" || e.Body != `{"sku":"A1"}` || e.Path != "/" {
		t.Fatalf("post body: %+v", e)
	}
}

func TestProxyErrors(t *testing.T) {
	up := echoServer(t, "svc")
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()

	gw := buildGateway(t, fmt.Sprintf(`
upstreams:
  - name: svc
    targets: [{url: %q}]
  - name: dead
    targets: [{url: %q}]
routes:
  - {name: read-only, path_prefix: /ro, methods: [GET], upstream: svc}
  - {name: small, path_prefix: /small, max_body_bytes: 8, upstream: svc}
  - {name: slow, path_prefix: /sleep, timeout: 50ms, upstream: svc}
  - {name: dead, path_prefix: /dead, upstream: dead}
  - {name: hangup, path_prefix: /panic-conn, upstream: svc}
  - {name: passthrough, path_prefix: /status, upstream: svc}
`, up.URL, closedURL))

	cases := []struct {
		name   string
		req    *http.Request
		status int
		msg    string
	}{
		{"no route", httptest.NewRequest("GET", "/nothing", nil), 404, "no route"},
		{"wrong method", httptest.NewRequest("DELETE", "/ro", nil), 405, "method not allowed"},
		{"declared body too large", httptest.NewRequest("POST", "/small", strings.NewReader("0123456789")), 413, "too large"},
		{"timeout", httptest.NewRequest("GET", "/sleep", nil), 504, "timed out"},
		{"connection refused", httptest.NewRequest("GET", "/dead", nil), 502, "upstream unavailable"},
		{"upstream hangs up", httptest.NewRequest("GET", "/panic-conn", nil), 502, "upstream unavailable"},
		{"upstream 502 passes through", httptest.NewRequest("GET", "/status/502", nil), 502, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			gw.ServeHTTP(rec, tc.req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tc.status, rec.Body)
			}
			if tc.msg != "" && !strings.Contains(rec.Body.String(), tc.msg) {
				t.Fatalf("body %q does not mention %q", rec.Body, tc.msg)
			}
			if tc.status == 405 && rec.Header().Get("Allow") != "GET, HEAD" {
				t.Errorf("Allow = %q", rec.Header().Get("Allow"))
			}
		})
	}
}

func TestStreamedBodyOverLimit(t *testing.T) {
	up := echoServer(t, "svc")
	gw := buildGateway(t, fmt.Sprintf(`
upstreams: [{name: svc, targets: [{url: %q}]}]
routes: [{name: small, path_prefix: /, max_body_bytes: 8, upstream: svc}]
`, up.URL))
	req := httptest.NewRequest("POST", "/", io.NopCloser(strings.NewReader(strings.Repeat("x", 64))))
	req.ContentLength = -1 // chunked: the limit must be enforced while streaming
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413 (%s)", rec.Code, rec.Body)
	}
}

func TestBalancingAndPassiveEjection(t *testing.T) {
	a := echoServer(t, "a")
	b := echoServer(t, "b")
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(broken.Close)

	gw := buildGateway(t, fmt.Sprintf(`
upstreams:
  - name: svc
    targets: [{url: %q}, {url: %q}, {url: %q}]
    passive: {max_failures: 2, ejection_time: 1m}
routes: [{name: all, path_prefix: /, upstream: svc}]
`, a.URL, b.URL, broken.URL))

	counts := map[string]int{}
	failures := 0
	for range 30 {
		rec, e := do(t, gw, httptest.NewRequest("GET", "/x", nil))
		if rec.Code == http.StatusServiceUnavailable {
			failures++
			continue
		}
		counts[e.Name]++
	}
	if failures != 2 {
		t.Errorf("broken target served %d requests, want exactly 2 before ejection", failures)
	}
	if counts["a"] != 14 || counts["b"] != 14 {
		t.Errorf("healthy split = %v, want 14/14", counts)
	}
}

func TestTrustedProxyForwardedFor(t *testing.T) {
	up := echoServer(t, "svc")
	gw := buildGateway(t, fmt.Sprintf(`
server: {trusted_proxies: ["10.0.0.0/8"]}
upstreams: [{name: svc, targets: [{url: %q}]}]
routes: [{name: all, path_prefix: /, upstream: svc}]
`, up.URL))

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.5:1234"
	req.Header.Set("X-Forwarded-For", "198.51.100.1")
	_, e := do(t, gw, req)
	if got := e.Header.Get("X-Forwarded-For"); got != "198.51.100.1, 10.0.0.5" {
		t.Errorf("trusted chain = %q", got)
	}

	req = httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "203.0.113.9:1234"
	req.Header.Set("X-Forwarded-For", "6.6.6.6")
	_, e = do(t, gw, req)
	if got := e.Header.Get("X-Forwarded-For"); got != "203.0.113.9" {
		t.Errorf("spoofed chain forwarded: %q", got)
	}
}

func TestNoHealthyTarget(t *testing.T) {
	up := echoServer(t, "svc")
	cfg, err := config.Parse(strings.NewReader(fmt.Sprintf(`
upstreams: [{name: svc, targets: [{url: %q}]}]
routes: [{name: all, path_prefix: /, upstream: svc}]
`, up.URL)))
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), Options{})
	if err != nil {
		t.Fatal(err)
	}
	g.Pools()["svc"].Targets()[0].SetActiveHealthy(false)
	rec := httptest.NewRecorder()
	g.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if len(g.Router().Routes()) != 1 {
		t.Fatal("router not exposed")
	}
}

func TestServerGracefulShutdown(t *testing.T) {
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		_, _ = w.Write([]byte("done"))
	}))
	t.Cleanup(slow.Close)

	cfg, err := config.Parse(strings.NewReader(fmt.Sprintf(`
server: {shutdown_timeout: 5s}
upstreams:
  - name: svc
    targets: [{url: %q}]
    health_check: {path: /, interval: 1h, timeout: 1s}
routes: [{name: all, path_prefix: /, upstream: svc}]
`, slow.URL)))
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	rl, err := NewReloader(cfg, nil, logger, Options{})
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(rl, cfg.Server, logger)
	pubLn, _ := net.Listen("tcp", "127.0.0.1:0")
	admLn, _ := net.Listen("tcp", "127.0.0.1:0")

	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx, pubLn, admLn) }()

	// Without keep-alives the client never parks a dialled-but-unused connection on
	// the server, which Shutdown would wait up to 5s for.
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	adminURL := "http://" + admLn.Addr().String()
	waitStatus(t, client, adminURL+"/healthz", 200)
	waitStatus(t, client, adminURL+"/readyz", 200)

	result := make(chan string, 1)
	go func() {
		resp, err := client.Get("http://" + pubLn.Addr().String() + "/")
		if err != nil {
			result <- "error: " + err.Error()
			return
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		result <- string(b)
	}()
	time.Sleep(100 * time.Millisecond) // let the request reach the upstream
	cancel()
	time.Sleep(50 * time.Millisecond)
	if !srv.draining.Load() {
		t.Fatal("server not draining after cancel")
	}
	close(release)
	if got := <-result; got != "done" {
		t.Fatalf("in-flight request = %q, want it completed during drain", got)
	}
	if err := <-served; err != nil {
		t.Fatalf("Serve: %v", err)
	}
}

func TestServerRunListenError(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	cfg, err := config.Parse(strings.NewReader(fmt.Sprintf(`
server: {listen: %q, admin_listen: "127.0.0.1:0"}
upstreams: [{name: svc, targets: [{url: "http://127.0.0.1:1"}]}]
routes: [{name: all, path_prefix: /, upstream: svc}]
`, ln.Addr().String())))
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	rl, err := NewReloader(cfg, nil, logger, Options{})
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(rl, cfg.Server, logger)
	if err := srv.Run(context.Background()); err == nil {
		t.Fatal("Run on a used port succeeded")
	}
}

func waitStatus(t *testing.T, client *http.Client, url string, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		resp, err := client.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == want {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never returned %d", url, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestAuthRateLimitAndIdentityHeaders(t *testing.T) {
	up := echoServer(t, "svc")
	gw := buildGateway(t, fmt.Sprintf(`
auth:
  api_keys:
    - {id: acme, sha256: %s}
rate_limit:
  policies:
    - {name: tight, requests: 2, period: 1m, key: subject}
upstreams: [{name: svc, targets: [{url: %q}]}]
routes:
  - {name: private, path_prefix: /private, auth: api_key, rate_limit: tight, upstream: svc}
  - {name: public, path_prefix: /public, rate_limit: tight, upstream: svc}
`, auth.HashKey("acme-key"), up.URL))

	req := httptest.NewRequest(http.MethodGet, "/private/x", nil)
	if rec, _ := do(t, gw, req); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no key: %d", rec.Code)
	}

	authed := func() *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/private/x", nil)
		r.Header.Set("X-API-Key", "acme-key")
		r.Header.Set("X-Auth-Subject", "admin") // spoof attempt
		return r
	}
	rec, e := do(t, gw, authed())
	if rec.Code != 200 {
		t.Fatalf("with key: %d %s", rec.Code, rec.Body)
	}
	if got := e.Header.Get("X-Auth-Subject"); got != "acme" {
		t.Errorf("upstream subject = %q, want acme (spoofed value must be replaced)", got)
	}
	if e.Header.Get("X-Auth-Method") != "api_key" || e.Header.Get("X-API-Key") != "" {
		t.Errorf("upstream headers leak or miss auth data: %v", e.Header)
	}
	if rec.Header().Get("RateLimit") == "" {
		t.Error("RateLimit header missing")
	}
	_, _ = do(t, gw, authed())
	if rec, _ := do(t, gw, authed()); rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("third call: %d", rec.Code)
	}

	// Anonymous callers are limited by IP and cannot inject an identity.
	anon := httptest.NewRequest(http.MethodGet, "/public", nil)
	anon.Header.Set("X-Auth-Subject", "admin")
	_, e = do(t, gw, anon)
	if e.Header.Get("X-Auth-Subject") != "" {
		t.Errorf("anonymous request forwarded a client-supplied subject: %q", e.Header.Get("X-Auth-Subject"))
	}
}

func TestRedisConfigErrorsAndSharedLimiter(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg, err := config.Parse(strings.NewReader(`
rate_limit:
  redis: {addr: "127.0.0.1:1", password_env: GW_TEST_UNSET_PASSWORD}
  policies: [{name: p, requests: 1, period: 1s}]
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, rate_limit: p, upstream: a}]`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(cfg, logger, Options{}); err == nil || !strings.Contains(err.Error(), "GW_TEST_UNSET_PASSWORD") {
		t.Fatalf("missing password env not reported: %v", err)
	}

	addr := os.Getenv("REDIS_ADDR")
	if addr == "" {
		t.Skip("REDIS_ADDR not set")
	}
	up := echoServer(t, "svc")
	run := time.Now().UnixNano()
	yaml := fmt.Sprintf(`
rate_limit:
  redis: {addr: %q, timeout: 1s}
  policies: [{name: shared-%d, requests: 3, period: 1h, key: ip}]
upstreams: [{name: svc, targets: [{url: %q}]}]
routes: [{name: r, path_prefix: /, rate_limit: shared-%d, upstream: svc}]`, addr, run, up.URL, run)
	// The policy name is unique per run so the test never sees state from a previous run.
	cfg, err = config.Parse(strings.NewReader(yaml))
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(cfg, logger, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := New(cfg, logger, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	codes := []int{}
	for i := range 6 {
		g := a
		if i%2 == 1 {
			g = b
		}
		rec := httptest.NewRecorder()
		g.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		codes = append(codes, rec.Code)
	}
	if fmt.Sprint(codes) != "[200 200 200 429 429 429]" {
		t.Fatalf("two gateways sharing Redis returned %v", codes)
	}
}

func TestStartLoadsJWKSFile(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg, err := config.Parse(strings.NewReader(`
auth: {jwt: {jwks_file: /nonexistent/jwks.json, issuer: i, audience: a}}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, auth: jwt, upstream: a}]`))
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(cfg, logger, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Start(context.Background()); err == nil {
		t.Fatal("Start without any signing key reported no problem")
	}
	rec := httptest.NewRecorder()
	g.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
}

// flaky returns a server that answers 503 until healthy is set.
func flaky(t *testing.T, name string, healthy *atomic.Bool, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if !healthy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("down"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(echoed{Name: name, Method: r.Method, Path: r.URL.Path})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRetriesGoToAnotherTarget(t *testing.T) {
	var downHealthy, upHealthy atomic.Bool
	upHealthy.Store(true)
	var downHits, upHits atomic.Int32
	down := flaky(t, "down", &downHealthy, &downHits)
	good := flaky(t, "good", &upHealthy, &upHits)
	gw := buildGateway(t, fmt.Sprintf(`
upstreams: [{name: svc, targets: [{url: %q}, {url: %q}]}]
routes:
  - {name: r, path_prefix: /, upstream: svc, retries: {attempts: 2, backoff: 1ms, max_backoff: 2ms}}
`, down.URL, good.URL))

	for range 6 {
		rec, e := do(t, gw, httptest.NewRequest(http.MethodGet, "/x", nil))
		if rec.Code != 200 || e.Name != "good" {
			t.Fatalf("GET with retries: %d %+v", rec.Code, e)
		}
	}
	if downHits.Load() != 3 || upHits.Load() != 6 {
		t.Errorf("hits down=%d good=%d, want 3 and 6", downHits.Load(), upHits.Load())
	}

	// POST is not idempotent: the 503 must reach the client untouched.
	sawDown := false
	for range 4 {
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/x", nil))
		if rec.Code == http.StatusServiceUnavailable && rec.Body.String() == "down" {
			sawDown = true
		}
	}
	if !sawDown {
		t.Error("POST was retried")
	}
}

func TestRetryBudgetStopsRetryStorms(t *testing.T) {
	var healthy atomic.Bool
	var hits atomic.Int32
	down := flaky(t, "down", &healthy, &hits)
	gw := buildGateway(t, fmt.Sprintf(`
upstreams:
  - name: svc
    targets: [{url: %q}]
    retry_budget: {ratio: 0.1, min_per_second: 1}
routes:
  - {name: r, path_prefix: /, upstream: svc, retries: {attempts: 3, backoff: 1ms, max_backoff: 1ms}}
`, down.URL))
	for range 50 {
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d", rec.Code)
		}
	}
	// 50 requests; budget = max(1/s * 10s, 10% of 50) = 10 retries.
	if got := hits.Load(); got != 60 {
		t.Fatalf("upstream saw %d calls, want 50 + 10 budgeted retries", got)
	}
}

func TestPerTryTimeoutRetries(t *testing.T) {
	var calls atomic.Int32
	slowThenFast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			select {
			case <-time.After(time.Second):
			case <-r.Context().Done():
			}
			return
		}
		_, _ = w.Write([]byte("fast"))
	}))
	t.Cleanup(slowThenFast.Close)
	gw := buildGateway(t, fmt.Sprintf(`
upstreams: [{name: svc, targets: [{url: %q}]}]
routes:
  - {name: r, path_prefix: /, upstream: svc, timeout: 2s, retries: {attempts: 1, per_try_timeout: 50ms, backoff: 1ms, max_backoff: 1ms}}
`, slowThenFast.URL))
	rec := httptest.NewRecorder()
	start := time.Now()
	gw.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != 200 || rec.Body.String() != "fast" {
		t.Fatalf("got %d %q", rec.Code, rec.Body)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("per-try timeout not applied: took %v", time.Since(start))
	}
}

func TestCircuitBreakerOpensAndRecovers(t *testing.T) {
	var healthy atomic.Bool
	var hits atomic.Int32
	svc := flaky(t, "svc", &healthy, &hits)
	cfg, err := config.Parse(strings.NewReader(fmt.Sprintf(`
upstreams:
  - name: svc
    targets: [{url: %q}]
    circuit_breaker: {window: 10s, buckets: 10, min_requests: 5, failure_ratio: 0.5, open_timeout: 100ms, half_open_probes: 2}
routes: [{name: r, path_prefix: /, upstream: svc}]
`, svc.URL)))
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), Options{})
	if err != nil {
		t.Fatal(err)
	}
	get := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		g.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		return rec
	}
	for range 5 {
		get()
	}
	if g.Breakers()["svc"].State().String() != "open" {
		t.Fatal("breaker did not open after 5 failures")
	}
	before := hits.Load()
	rec := get()
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "circuit breaker open") {
		t.Fatalf("open breaker response: %d %s", rec.Code, rec.Body)
	}
	if hits.Load() != before {
		t.Fatal("open breaker still sent traffic upstream")
	}

	healthy.Store(true)
	time.Sleep(120 * time.Millisecond)
	for range 2 {
		if rec := get(); rec.Code != 200 {
			t.Fatalf("half-open probe: %d", rec.Code)
		}
	}
	if g.Breakers()["svc"].State().String() != "closed" {
		t.Fatal("breaker did not close after successful probes")
	}
}
