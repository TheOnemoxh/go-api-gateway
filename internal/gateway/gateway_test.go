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
	"strings"
	"testing"
	"time"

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
	return New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), Options{}).Handler()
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
	g := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), Options{})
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
	srv := NewServer(New(cfg, logger, Options{}), cfg.Server, logger)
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
	cfg := config.Server{Listen: ln.Addr().String(), AdminListen: "127.0.0.1:0"}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := NewServer(&Gateway{handler: http.NotFoundHandler()}, cfg, logger)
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
