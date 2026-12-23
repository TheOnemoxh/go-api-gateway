package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/TheOnemoxh/go-api-gateway/internal/breaker"
	"github.com/TheOnemoxh/go-api-gateway/internal/config"
)

// These tests need a real server in front of the gateway: a response that breaks off
// makes ReverseProxy panic with http.ErrAbortHandler, which only net/http recovers.

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func listenGateway(t *testing.T, doc string, logs io.Writer) (*Gateway, *httptest.Server) {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if logs == nil {
		logs = io.Discard
	}
	g, err := New(cfg, slog.New(slog.NewJSONHandler(logs, nil)), Options{})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(g.Handler())
	srv.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, 0)
	srv.Config.WriteTimeout = cfg.Server.WriteTimeout.Std()
	srv.Config.ReadTimeout = cfg.Server.ReadTimeout.Std()
	srv.Start()
	t.Cleanup(srv.Close)
	return g, srv
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", what)
		}
	}
}

func inFlight(g *Gateway) int64 { return g.TargetStates()[0].InFlight }

// cutter promises 1 MB and hangs up after 64 KB (enough to pass every buffer) while broken is set.
func cutter(t *testing.T, broken *atomic.Bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !broken.Load() {
			_, _ = w.Write([]byte("whole"))
			return
		}
		w.Header().Set("Content-Length", "1000000")
		_, _ = w.Write(make([]byte, 64<<10))
		_ = http.NewResponseController(w).Flush()
		panic(http.ErrAbortHandler)
	}))
	srv.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, 0)
	t.Cleanup(srv.Close)
	return srv
}

func TestUpstreamCutsResponse(t *testing.T) {
	var broken atomic.Bool
	broken.Store(true)
	logs := &syncBuffer{}
	g, srv := listenGateway(t, fmt.Sprintf(`
upstreams:
  - name: svc
    targets: [{url: %q}]
    circuit_breaker: {window: 10s, buckets: 10, min_requests: 3, failure_ratio: 0.5, open_timeout: 100ms, half_open_probes: 1}
routes: [{name: files, path_prefix: /, upstream: svc}]`, cutter(t, &broken).URL), logs)
	get := func() (int, error) {
		resp, err := http.Get(srv.URL)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		_, err = io.ReadAll(resp.Body)
		return resp.StatusCode, err
	}
	br := g.Breakers()["svc"]

	for range 3 {
		if code, err := get(); code != 200 || err == nil {
			t.Fatalf("client got %d, %v; want a 200 that visibly breaks off", code, err)
		}
	}
	eventually(t, "in-flight count back to zero", func() bool { return inFlight(g) == 0 })
	eventually(t, "breaker open: truncated responses are failures", func() bool { return br.State() == breaker.Open })
	if got := testutil.ToFloat64(g.metrics.Aborted.WithLabelValues("files")); got != 3 {
		t.Errorf("aborted metric = %v, want 3", got)
	}
	if got := testutil.ToFloat64(g.metrics.Requests.WithLabelValues("files", "GET", "200")); got != 3 {
		t.Errorf("request metric = %v, want 3", got)
	}
	if n := strings.Count(logs.String(), `"aborted":true`); n != 3 {
		t.Errorf("%d access log lines marked aborted, want 3:\n%s", n, logs)
	}

	// The probe is cut as well. Its slot must come back or the breaker never closes.
	time.Sleep(120 * time.Millisecond)
	_, _ = get()
	eventually(t, "failed probe reopens the breaker", func() bool { return br.State() == breaker.Open })
	broken.Store(false)
	time.Sleep(120 * time.Millisecond)
	if code, err := get(); code != 200 || err != nil {
		t.Fatalf("after recovery: %d, %v", code, err)
	}
	eventually(t, "breaker closed", func() bool { return br.State() == breaker.Closed })
}

func TestClientHangsUpMidResponse(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for r.Context().Err() == nil {
			if _, err := w.Write(make([]byte, 32<<10)); err != nil {
				return
			}
		}
	}))
	t.Cleanup(up.Close)
	g, srv := listenGateway(t, fmt.Sprintf(`
upstreams:
  - name: svc
    targets: [{url: %q}]
    circuit_breaker: {window: 10s, min_requests: 1, failure_ratio: 0.1}
routes: [{name: r, path_prefix: /, upstream: svc}]`, up.URL), nil)
	for range 3 {
		resp, err := http.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadFull(resp.Body, make([]byte, 1024))
		_ = resp.Body.Close()
	}
	eventually(t, "in-flight count back to zero", func() bool { return inFlight(g) == 0 })
	if st := g.Breakers()["svc"].State(); st != breaker.Closed {
		t.Fatalf("clients leaving opened the breaker (%s)", st)
	}
}

func TestStreamingRouteOutlivesTimeouts(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		rc := http.NewResponseController(w)
		for i := range 8 {
			_, _ = fmt.Fprintf(w, "data: %d\n\n", i)
			_ = rc.Flush()
			time.Sleep(100 * time.Millisecond)
		}
		if r.URL.Path == "/hang" {
			<-r.Context().Done()
		}
	}))
	t.Cleanup(up.Close)
	g, srv := listenGateway(t, fmt.Sprintf(`
server: {read_timeout: 400ms, write_timeout: 400ms}
upstreams: [{name: svc, targets: [{url: %q}]}]
routes: [{name: events, path_prefix: /, upstream: svc, streaming: true, timeout: 300ms}]`, up.URL), nil)

	read := func(path string) (string, error) {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return string(b), err
	}
	// 800 ms of events: longer than the route timeout and the server's write timeout.
	if body, err := read("/events"); err != nil || strings.Count(body, "data:") != 8 {
		t.Fatalf("stream cut: %v after %q", err, body)
	}
	start := time.Now()
	if _, err := read("/hang"); err == nil {
		t.Fatal("a stream that went quiet ended cleanly")
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("idle stream held for %v", took)
	}
	eventually(t, "in-flight count back to zero", func() bool { return inFlight(g) == 0 })
}

func TestWebSocketUpgrade(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		_ = rw.Flush()
		_, _ = io.Copy(conn, rw)
	}))
	t.Cleanup(up.Close)
	g, srv := listenGateway(t, fmt.Sprintf(`
server: {read_timeout: 300ms, write_timeout: 300ms}
upstreams: [{name: svc, targets: [{url: %q}]}]
routes: [{name: ws, path_prefix: /, upstream: svc, streaming: true, timeout: 250ms}]`, up.URL), nil)

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: gw\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
	rd := bufio.NewReader(conn)
	resp, err := http.ReadResponse(rd, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	for i := range 6 { // 600 ms in total, over twice the idle timeout
		msg := fmt.Sprintf("msg-%d\n", i)
		_, _ = io.WriteString(conn, msg)
		if got, err := rd.ReadString('\n'); err != nil || got != msg {
			t.Fatalf("echo %d: %q, %v", i, got, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, err := rd.ReadByte(); err != io.EOF {
		t.Fatalf("idle connection not closed: %v", err)
	}
	eventually(t, "in-flight count back to zero", func() bool { return inFlight(g) == 0 })
}

func TestBulkhead(t *testing.T) {
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(up.Close)
	g, srv := listenGateway(t, fmt.Sprintf(`
upstreams: [{name: svc, max_in_flight: 2, targets: [{url: %q}]}]
routes: [{name: r, path_prefix: /, upstream: svc}]`, up.URL), nil)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if resp, err := http.Get(srv.URL); err == nil {
				_ = resp.Body.Close()
			}
		})
	}
	eventually(t, "two requests in flight", func() bool { return inFlight(g) == 2 })
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
		t.Errorf("third request: %d, Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	if got := testutil.ToFloat64(g.metrics.UpstreamRejected.WithLabelValues("svc", "capacity")); got != 1 {
		t.Errorf("rejected metric = %v", got)
	}
	close(release)
	wg.Wait()
	resp, err = http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("after the others finished: %d", resp.StatusCode)
	}
}

func TestDrainDelayKeepsServing(t *testing.T) {
	up := echoServer(t, "svc")
	cfg, err := config.Parse(strings.NewReader(fmt.Sprintf(`
server: {drain_delay: 300ms, shutdown_timeout: 2s}
upstreams: [{name: svc, targets: [{url: %q}]}]
routes: [{name: r, path_prefix: /, upstream: svc}]`, up.URL)))
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	rl, err := NewReloader(cfg, nil, logger, Options{})
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := net.Listen("tcp", "127.0.0.1:0")
	adm, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- NewServer(rl, cfg.Server, logger).Serve(ctx, pub, adm) }()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	waitStatus(t, client, "http://"+adm.Addr().String()+"/readyz", 200)
	cancel()
	waitStatus(t, client, "http://"+adm.Addr().String()+"/readyz", 503)
	waitStatus(t, client, "http://"+pub.Addr().String()+"/x", 200)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestReloadCarriesStateOver(t *testing.T) {
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"a","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`))
	}))
	doc := func(jwks, extra string) string {
		return fmt.Sprintf(`
auth: {jwt: {jwks_url: %q, issuer: i, audience: a}}
rate_limit: {policies: [{name: p, requests: 1, period: 1h, burst: 1, key: ip}]}
upstreams:
  - name: svc
    targets: [{url: "http://127.0.0.1:1"}]
    passive: {max_failures: 50}
    circuit_breaker: {window: 10s, min_requests: 2, failure_ratio: 0.5, open_timeout: 1m}
routes:
  - {name: open, path_prefix: /, upstream: svc}
  - {name: limited, path_prefix: /limited, upstream: svc, rate_limit: p}
%s`, jwks, extra)
	}
	current := doc(keys.URL, "")
	load := func() (*config.Config, error) { return config.Parse(strings.NewReader(current)) }
	cfg, err := load()
	if err != nil {
		t.Fatal(err)
	}
	rl, err := NewReloader(cfg, load, slog.New(slog.DiscardHandler), Options{})
	if err != nil {
		t.Fatal(err)
	}
	rl.Start(context.Background())
	defer rl.Close()
	get := func(path string) int {
		rec := httptest.NewRecorder()
		rl.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec.Code
	}
	get("/limited")
	get("/")
	if rl.Current().Breakers()["svc"].State() != breaker.Open || get("/limited") != 429 {
		t.Fatal("setup: want an open breaker and a spent bucket")
	}

	// The identity provider is down during this reload: the keys already loaded stay.
	keys.Close()
	current = doc(keys.URL, "  - {name: extra, path_prefix: /extra, upstream: svc}\n")
	old := rl.Current()
	if err := rl.Reload(context.Background()); err != nil {
		t.Fatalf("reload with the IdP down: %v", err)
	}
	now := rl.Current()
	if now == old || now.keySet.Len() != 1 {
		t.Fatal("signing keys lost on reload")
	}
	if now.Breakers()["svc"].State() != breaker.Open {
		t.Error("reload closed an open circuit breaker")
	}
	if code := get("/limited"); code != 429 {
		t.Errorf("reload refilled a local rate limit bucket (%d)", code)
	}

	// A different key source that does not answer must not replace one that works.
	current = doc("http://127.0.0.1:1/other", "")
	if err := rl.Reload(context.Background()); err == nil || rl.Current() != now {
		t.Fatalf("switched to a key source with no keys (err %v)", err)
	}
}

func TestNonCanonicalPathsAreRefused(t *testing.T) {
	up := echoServer(t, "svc")
	_, srv := listenGateway(t, fmt.Sprintf(`
auth: {api_keys: [{id: k, sha256: %s}]}
upstreams: [{name: svc, targets: [{url: %q}]}]
routes:
  - {name: public, path_prefix: /public, upstream: svc}
  - {name: private, path_prefix: /private, auth: api_key, upstream: svc}`, strings.Repeat("a", 64), up.URL), nil)
	for path, want := range map[string]int{
		"/public/x":                  200,
		"/public/a%2Fb":              200,
		"/private/x":                 401,
		"/public/../private/x":       400,
		"/public/%2e%2e/private/x":   400,
		"/public/..%2fprivate/x":     400,
		"/public/%2E%2E%2Fprivate/x": 400,
		"/public//x":                 400,
		"/public/..%5cprivate":       400,
	} {
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n\r\n", path)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		_ = conn.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: %d, want %d", path, resp.StatusCode, want)
		}
	}
}

func TestCORSAndResponsePolicy(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "leaky/1.0")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		if r.URL.Path == "/boom" {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("stack trace: secret.go:42"))
		}
	}))
	t.Cleanup(up.Close)
	h := buildGateway(t, fmt.Sprintf(`
auth: {api_keys: [{id: k, sha256: %s}]}
upstreams: [{name: svc, targets: [{url: %q}]}]
routes:
  - name: web
    path_prefix: /
    methods: [GET, PUT]
    upstream: svc
    mask_upstream_errors: true
    response_headers: {remove: [Server], set: {X-Content-Type-Options: nosniff}}
    cors: {allowed_origins: ["https://app.example"], allow_credentials: true, exposed_headers: [X-Request-ID], max_age: 5m}
  - {name: private, path_prefix: /private, auth: api_key, upstream: svc, cors: {allowed_origins: ["*"]}}
`, strings.Repeat("a", 64), up.URL))
	call := func(method, path, origin, want string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Origin", origin)
		if want != "" {
			req.Header.Set("Access-Control-Request-Method", want)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	pre := call(http.MethodOptions, "/x", "https://app.example", "PUT")
	hd := pre.Header()
	if pre.Code != 204 || hd.Get("Access-Control-Allow-Origin") != "https://app.example" ||
		hd.Get("Access-Control-Allow-Methods") != "PUT" || hd.Get("Access-Control-Max-Age") != "300" ||
		hd.Get("Access-Control-Allow-Credentials") != "true" {
		t.Errorf("preflight: %d %v", pre.Code, hd)
	}
	if rec := call(http.MethodOptions, "/x", "https://evil.example", "PUT"); rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("preflight allowed an unknown origin")
	}
	if rec := call(http.MethodOptions, "/x", "https://app.example", "DELETE"); rec.Code != 405 {
		t.Errorf("preflight for a method the route refuses: %d", rec.Code)
	}

	ok := call(http.MethodGet, "/x", "https://app.example", "")
	if got := ok.Header().Values("Access-Control-Allow-Origin"); len(got) != 1 || got[0] != "https://app.example" {
		t.Errorf("Allow-Origin = %v, want the gateway's value once", got)
	}
	if ok.Header().Get("Server") != "" || ok.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("response headers not edited: %v", ok.Header())
	}
	if rec := call(http.MethodGet, "/private", "https://any.example", ""); rec.Code != 401 || rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("a browser cannot read the 401: %d %v", rec.Code, rec.Header())
	}

	boom := call(http.MethodGet, "/boom", "", "")
	var body map[string]string
	if err := json.Unmarshal(boom.Body.Bytes(), &body); err != nil || boom.Code != 500 || body["error"] != "upstream error" || body["request_id"] == "" {
		t.Errorf("masked error: %d %s", boom.Code, boom.Body)
	}
}

func TestPreAuthLimitAndStripAuthorization(t *testing.T) {
	up := echoServer(t, "svc")
	h := buildGateway(t, fmt.Sprintf(`
auth: {api_keys: [{id: k, sha256: 2c70e12b7a0646f92279f427c7b38e7334d8e5389cff167a1dc30e73f826b683}]} # "key"
rate_limit: {policies: [{name: guess, requests: 1, period: 1h, burst: 3, key: ip}]}
upstreams: [{name: svc, targets: [{url: %q}]}]
routes:
  - {name: private, path_prefix: /private, auth: api_key, upstream: svc, pre_auth_rate_limit: guess}
  - {name: open, path_prefix: /open, upstream: svc, strip_authorization: true}
  - {name: keep, path_prefix: /keep, upstream: svc}`, up.URL))
	codes := []int{}
	for range 5 {
		req := httptest.NewRequest(http.MethodGet, "/private", nil)
		req.Header.Set("X-API-Key", "guess")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		codes = append(codes, rec.Code)
	}
	if fmt.Sprint(codes) != "[401 401 401 429 429]" {
		t.Errorf("guessing keys: %v", codes)
	}
	for path, want := range map[string]string{"/open": "", "/keep": "Bearer t"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer t")
		if _, e := do(t, h, req); e.Header.Get("Authorization") != want {
			t.Errorf("%s: upstream saw Authorization %q, want %q", path, e.Header.Get("Authorization"), want)
		}
	}
}

func TestForwardedHeadersFromTrustedProxyOnly(t *testing.T) {
	up := echoServer(t, "svc")
	h := buildGateway(t, fmt.Sprintf(`
server: {trusted_proxies: ["10.0.0.1/32"]}
upstreams: [{name: svc, targets: [{url: %q}]}]
routes: [{name: r, path_prefix: /, upstream: svc}]`, up.URL))
	for remote, trusted := range map[string]bool{"10.0.0.1:1": true, "203.0.113.9:1": false} {
		req := httptest.NewRequest(http.MethodGet, "http://gw/", nil)
		req.RemoteAddr = remote
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Forwarded-Host", "shop.example")
		req.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
		req.Header.Set("Baggage", "user=admin")
		_, e := do(t, h, req)
		proto, host := e.Header.Get("X-Forwarded-Proto"), e.Header.Get("X-Forwarded-Host")
		if trusted && (proto != "https" || host != "shop.example" || e.Header.Get("Traceparent") == "") {
			t.Errorf("trusted proxy: lost %v", e.Header)
		}
		if !trusted && (proto != "http" || host != "gw" || e.Header.Get("Traceparent") != "" || e.Header.Get("Baggage") != "") {
			t.Errorf("untrusted client: forwarded its own claims %v", e.Header)
		}
	}
}
