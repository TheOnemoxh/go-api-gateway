package telemetry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheOnemoxh/go-api-gateway/internal/config"
)

func anyPeer(*http.Request) bool { return true }

func TestDisabledTracerIsNoop(t *testing.T) {
	tr, err := NewTracer(context.Background(), config.Tracing{}, "test")
	if err != nil {
		t.Fatal(err)
	}
	h := tr.Middleware(anyPeer, func(*http.Request) string { return "r" }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, span := tr.StartAttempt(r.Context(), "svc", "host:1", 1)
		defer span.End()
		if span.SpanContext().IsValid() {
			t.Error("disabled tracer produced a recording span")
		}
		out := http.Header{}
		tr.Inject(r.Context(), out)
		if out.Get("Traceparent") != "" {
			t.Error("disabled tracer injected a traceparent without an incoming one")
		}
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	if err := tr.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestTracerExportsAndPropagates(t *testing.T) {
	var exports atomic.Int32
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/traces" && r.Method == http.MethodPost {
			exports.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	all := 1.0
	tr, err := NewTracer(context.Background(), config.Tracing{
		Enabled: true, Endpoint: collector.URL + "/v1/traces", ServiceName: "gw-test", SampleRatio: &all,
	}, "test")
	if err != nil {
		t.Fatal(err)
	}

	const parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	var outgoing string
	h := tr.Middleware(anyPeer, func(*http.Request) string { return "orders" }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, span := tr.StartAttempt(r.Context(), "orders", "orders-1:8080", 1)
		out := http.Header{}
		tr.Inject(ctx, out)
		outgoing = out.Get("Traceparent")
		span.End()
		w.WriteHeader(http.StatusBadGateway)
	}))
	req := httptest.NewRequest(http.MethodGet, "/orders/1", nil)
	req.Header.Set("Traceparent", parent)
	h.ServeHTTP(httptest.NewRecorder(), req)

	if !strings.HasPrefix(outgoing, "00-4bf92f3577b34da6a3ce929d0e0e4736-") || strings.Contains(outgoing, "00f067aa0ba902b7") {
		t.Fatalf("outgoing traceparent = %q, want same trace with a new parent span", outgoing)
	}
	untrusted := tr.Middleware(func(*http.Request) bool { return false }, func(*http.Request) string { return "" },
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			out := http.Header{}
			tr.Inject(r.Context(), out)
			outgoing = out.Get("Traceparent")
		}))
	untrusted.ServeHTTP(httptest.NewRecorder(), req)
	if outgoing == "" || strings.Contains(outgoing, "4bf92f3577b34da6a3ce929d0e0e4736") {
		t.Fatalf("traceparent of an untrusted client was continued: %q", outgoing)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := tr.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if exports.Load() == 0 {
		t.Fatal("no spans exported on shutdown")
	}
}
