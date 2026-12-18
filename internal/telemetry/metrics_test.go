package telemetry

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestMiddlewareCountsRequests(t *testing.T) {
	m := NewMetrics()
	route := "orders"
	h := m.Middleware(func(*http.Request) string { return route }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := testutil.ToFloat64(m.InFlight); got != 1 {
			t.Errorf("in flight during request = %v, want 1", got)
		}
		switch r.URL.Path {
		case "/created":
			w.WriteHeader(http.StatusCreated)
			w.WriteHeader(http.StatusOK) // ignored: the first status wins
		case "/body":
			_, _ = w.Write([]byte("hi"))
		}
	}))
	for _, path := range []string{"/created", "/body", "/empty"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, path, nil))
	}
	route = ""
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("BREW", "/", nil))

	if got := testutil.ToFloat64(m.Requests.WithLabelValues("orders", "POST", "201")); got != 1 {
		t.Errorf("201 count = %v", got)
	}
	if got := testutil.ToFloat64(m.Requests.WithLabelValues("orders", "POST", "200")); got != 2 {
		t.Errorf("200 count = %v, want 2 (explicit body and implicit)", got)
	}
	if got := testutil.ToFloat64(m.Requests.WithLabelValues("unmatched", "OTHER", "200")); got != 1 {
		t.Errorf("unmatched/OTHER count = %v, want 1", got)
	}
	if got := testutil.ToFloat64(m.InFlight); got != 0 {
		t.Errorf("in flight after = %v", got)
	}
	if got := testutil.CollectAndCount(m.RequestDuration); got != 2 {
		t.Errorf("duration series = %d, want 2", got)
	}
}

func TestObservers(t *testing.T) {
	m := NewMetrics()
	m.ObserveAttempt("orders", true, false, time.Millisecond)
	m.ObserveAttempt("orders", false, true, time.Millisecond)
	m.ObserveRateLimit("standard", "orders", "redis", true)
	m.ObserveRateLimit("standard", "orders", "redis", false)
	m.SetBreakerState("orders", 1, "open")
	m.SetBuildInfo("v1.2.3")

	checks := map[string]float64{
		"success": testutil.ToFloat64(m.UpstreamAttempts.WithLabelValues("orders", "success")),
		"error":   testutil.ToFloat64(m.UpstreamAttempts.WithLabelValues("orders", "error")),
		"retries": testutil.ToFloat64(m.Retries.WithLabelValues("orders")),
		"allowed": testutil.ToFloat64(m.RateLimit.WithLabelValues("standard", "orders", "redis", "allowed")),
		"denied":  testutil.ToFloat64(m.RateLimit.WithLabelValues("standard", "orders", "redis", "denied")),
		"state":   testutil.ToFloat64(m.BreakerState.WithLabelValues("orders")),
		"changes": testutil.ToFloat64(m.BreakerChanges.WithLabelValues("orders", "open")),
		"build":   testutil.ToFloat64(m.BuildInfo.WithLabelValues("v1.2.3")),
	}
	for name, got := range checks {
		if got != 1 {
			t.Errorf("%s = %v, want 1", name, got)
		}
	}
}

func TestHandlerExposesTargets(t *testing.T) {
	m := NewMetrics()
	m.RegisterTargets(func() []TargetState {
		return []TargetState{
			{Upstream: "orders", Target: "orders-1:8080", Healthy: true, InFlight: 3},
			{Upstream: "orders", Target: "orders-2:8080", Healthy: false},
		}
	})
	m.ObserveRequest("orders", http.MethodGet, 200, time.Millisecond)
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body, _ := io.ReadAll(rec.Body)
	for _, want := range []string{
		`gateway_upstream_target_healthy{target="orders-1:8080",upstream="orders"} 1`,
		`gateway_upstream_target_healthy{target="orders-2:8080",upstream="orders"} 0`,
		`gateway_upstream_target_in_flight{target="orders-1:8080",upstream="orders"} 3`,
		`gateway_requests_total{code="200",method="GET",route="orders"} 1`,
		"go_goroutines",
	} {
		if !strings.Contains(string(body), want) {
			t.Errorf("metrics output missing %q", want)
		}
	}
}

func TestStatusRecorderFlushAndUnwrap(t *testing.T) {
	rec := httptest.NewRecorder()
	s := &statusRecorder{ResponseWriter: rec}
	if s.Unwrap() != rec {
		t.Fatal("Unwrap did not return the wrapped writer")
	}
	s.Flush()
	if !rec.Flushed {
		t.Fatal("Flush not forwarded")
	}
}
