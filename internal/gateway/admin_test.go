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
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheOnemoxh/go-api-gateway/internal/config"
)

const adminConfig = `
server: {admin_token_env: GW_TEST_ADMIN_TOKEN, shutdown_timeout: 2s}
upstreams:
  - name: svc
    targets: [{url: %q}]
    circuit_breaker: {window: 10s, min_requests: 5, failure_ratio: 0.5, open_timeout: 5s}
routes:
%s`

type adminHarness struct {
	t       *testing.T
	path    string
	upURL   string
	public  string
	admin   string
	client  *http.Client
	srv     *Server
	rl      *Reloader
	cancel  context.CancelFunc
	stopped chan error
}

func newAdminHarness(t *testing.T, routes string) *adminHarness {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			time.Sleep(300 * time.Millisecond)
		}
		_, _ = fmt.Fprintf(w, "upstream saw %s", r.URL.Path)
	}))
	t.Cleanup(up.Close)

	h := &adminHarness{t: t, path: filepath.Join(t.TempDir(), "gateway.yaml"), upURL: up.URL}
	h.write(routes)
	load := func() (*config.Config, error) { return config.Load(h.path) }
	cfg, err := load()
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h.rl, err = NewReloader(cfg, load, logger, Options{})
	if err != nil {
		t.Fatal(err)
	}
	h.rl.grace = 50 * time.Millisecond
	h.srv = NewServer(h.rl, cfg.Server, logger)
	pubLn, _ := net.Listen("tcp", "127.0.0.1:0")
	admLn, _ := net.Listen("tcp", "127.0.0.1:0")
	h.public, h.admin = "http://"+pubLn.Addr().String(), "http://"+admLn.Addr().String()
	h.client = &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}

	var ctx context.Context
	ctx, h.cancel = context.WithCancel(context.Background())
	h.stopped = make(chan error, 1)
	go func() { h.stopped <- h.srv.Serve(ctx, pubLn, admLn) }()
	t.Cleanup(func() {
		h.cancel()
		if err := <-h.stopped; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	waitStatus(t, h.client, h.admin+"/readyz", 200)
	return h
}

func (h *adminHarness) write(routes string) {
	h.writeRaw(fmt.Sprintf(adminConfig, h.upURL, routes))
}

func (h *adminHarness) writeRaw(doc string) {
	if err := os.WriteFile(h.path, []byte(doc), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *adminHarness) do(method, url, token string) (int, string) {
	h.t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), method, url, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

const (
	oneRoute  = "  - {name: api, path_prefix: /api, upstream: svc}\n"
	twoRoutes = oneRoute + "  - {name: v2, path_prefix: /v2, upstream: svc, retries: {attempts: 2}}\n"
)

func TestAdminAPIRequiresToken(t *testing.T) {
	t.Setenv("GW_TEST_ADMIN_TOKEN", "s3cret-token")
	h := newAdminHarness(t, oneRoute)

	for _, tc := range []struct {
		token string
		want  int
	}{{"", 401}, {"wrong", 401}, {"s3cret-token", 200}} {
		if code, _ := h.do(http.MethodGet, h.admin+"/admin/routes", tc.token); code != tc.want {
			t.Errorf("token %q: status %d, want %d", tc.token, code, tc.want)
		}
	}
	// Health and metrics stay open for probes and Prometheus.
	for _, path := range []string{"/healthz", "/readyz", "/metrics"} {
		if code, _ := h.do(http.MethodGet, h.admin+path, ""); code != 200 {
			t.Errorf("%s: status %d", path, code)
		}
	}
}

func TestAdminAPIDisabledWithoutToken(t *testing.T) {
	t.Setenv("GW_TEST_ADMIN_TOKEN", "")
	h := newAdminHarness(t, oneRoute)
	if code, _ := h.do(http.MethodGet, h.admin+"/admin/routes", "anything"); code != 404 {
		t.Fatalf("status %d, want 404 when no token is configured", code)
	}
}

func TestAdminRoutesAndUpstreams(t *testing.T) {
	t.Setenv("GW_TEST_ADMIN_TOKEN", "tok")
	h := newAdminHarness(t, twoRoutes)

	_, body := h.do(http.MethodGet, h.admin+"/admin/routes", "tok")
	var routes struct{ Routes []routeView }
	if err := json.Unmarshal([]byte(body), &routes); err != nil {
		t.Fatal(err)
	}
	if len(routes.Routes) != 2 || routes.Routes[1].Name != "v2" || routes.Routes[1].Retries != 2 {
		t.Fatalf("routes = %+v", routes.Routes)
	}

	if code, _ := h.do(http.MethodGet, h.public+"/api/x", ""); code != 200 {
		t.Fatalf("proxy status %d", code)
	}
	_, body = h.do(http.MethodGet, h.admin+"/admin/upstreams", "tok")
	var ups struct{ Upstreams []upstreamView }
	if err := json.Unmarshal([]byte(body), &ups); err != nil {
		t.Fatal(err)
	}
	u := ups.Upstreams[0]
	if u.Name != "svc" || len(u.Targets) != 1 || !u.Targets[0].Healthy || u.Breaker == nil ||
		u.Breaker.State != "closed" || u.Breaker.Calls != 1 {
		t.Fatalf("upstreams = %s", body)
	}

	_, metrics := h.do(http.MethodGet, h.admin+"/metrics", "")
	for _, want := range []string{
		`gateway_requests_total{code="200",method="GET",route="api"} 1`,
		`gateway_upstream_attempts_total{result="success",upstream="svc"} 1`,
		`gateway_upstream_target_healthy{target="` + strings.TrimPrefix(h.upURL, "http://") + `",upstream="svc"} 1`,
		`gateway_circuit_breaker_state{upstream="svc"} 0`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
}

func TestHotReload(t *testing.T) {
	t.Setenv("GW_TEST_ADMIN_TOKEN", "tok")
	h := newAdminHarness(t, oneRoute)

	if code, _ := h.do(http.MethodGet, h.public+"/v2/x", ""); code != 404 {
		t.Fatalf("before reload /v2 = %d, want 404", code)
	}

	// A request in flight on the old gateway finishes normally after the swap.
	slow := make(chan int, 1)
	go func() {
		code, _ := h.do(http.MethodGet, h.public+"/api/slow", "")
		slow <- code
	}()
	time.Sleep(50 * time.Millisecond)

	old := h.rl.Current()
	h.write(twoRoutes)
	code, body := h.do(http.MethodPost, h.admin+"/admin/reload", "tok")
	if code != 200 || !strings.Contains(body, `"routes":2`) {
		t.Fatalf("reload = %d %s", code, body)
	}
	if h.rl.Current() == old {
		t.Fatal("gateway not swapped")
	}
	if code, body := h.do(http.MethodGet, h.public+"/v2/x", ""); code != 200 || body != "upstream saw /v2/x" {
		t.Fatalf("after reload /v2 = %d %q", code, body)
	}
	if code := <-slow; code != 200 {
		t.Fatalf("in-flight request during reload = %d", code)
	}

	// A broken file keeps the running config.
	h.writeRaw("routes: [")
	if code, _ := h.do(http.MethodPost, h.admin+"/admin/reload", "tok"); code != 422 {
		t.Fatalf("invalid reload = %d, want 422", code)
	}
	// Listener settings cannot change without a restart.
	h.writeRaw(strings.Replace(fmt.Sprintf(adminConfig, h.upURL, oneRoute), "shutdown_timeout: 2s", "shutdown_timeout: 9s", 1))
	if code, body := h.do(http.MethodPost, h.admin+"/admin/reload", "tok"); code != 422 || !strings.Contains(body, "restart") {
		t.Fatalf("listener change reload = %d %s", code, body)
	}
	if code, _ := h.do(http.MethodGet, h.public+"/v2/x", ""); code != 200 {
		t.Fatalf("failed reloads replaced the config: /v2 = %d", code)
	}

	_, metrics := h.do(http.MethodGet, h.admin+"/metrics", "")
	for _, want := range []string{
		`gateway_config_reloads_total{result="success"} 1`,
		`gateway_config_reloads_total{result="failure"} 2`,
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
}

func TestReloadBeforeStart(t *testing.T) {
	cfg, err := config.Parse(strings.NewReader(`
upstreams: [{name: svc, targets: [{url: "http://127.0.0.1:1"}]}]
routes: [{name: all, path_prefix: /, upstream: svc}]
`))
	if err != nil {
		t.Fatal(err)
	}
	rl, err := NewReloader(cfg, func() (*config.Config, error) { return cfg, nil },
		slog.New(slog.NewTextHandler(io.Discard, nil)), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := rl.Reload(context.Background()); err == nil {
		t.Fatal("Reload before Start succeeded")
	}
	if err := rl.Close(); err != nil {
		t.Fatal(err)
	}
}
