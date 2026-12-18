package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEchoAndHealth(t *testing.T) {
	svc := &Service{name: "orders-1"}
	pub := svc.Public()

	req := httptest.NewRequest(http.MethodGet, "/orders/1?x=2", nil)
	req.Header.Set("X-Request-ID", "rid")
	req.Header.Set("X-Auth-Subject", "user-1")
	rec := httptest.NewRecorder()
	pub.ServeHTTP(rec, req)
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["instance"] != "orders-1" || body["path"] != "/orders/1" || body["query"] != "x=2" ||
		body["request_id"] != "rid" || body["subject"] != "user-1" {
		t.Fatalf("echo = %v", body)
	}

	rec = httptest.NewRecorder()
	pub.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != 200 {
		t.Fatalf("healthz = %d", rec.Code)
	}
}

func TestFaultInjection(t *testing.T) {
	svc := &Service{name: "x"}
	admin, pub := svc.Admin(), svc.Public()

	put := func(body string) int {
		rec := httptest.NewRecorder()
		admin.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/fault", strings.NewReader(body)))
		return rec.Code
	}
	for _, bad := range []string{`{`, `{"error_rate":2}`, `{"status":200}`, `{"latency":"soon"}`, `{"jitter":"-1s"}`, `{"latency":"2m"}`} {
		if code := put(bad); code != http.StatusBadRequest {
			t.Errorf("fault %s accepted with %d", bad, code)
		}
	}
	if code := put(`{"error_rate":1,"status":503,"latency":"20ms","jitter":"5ms","unhealthy":true}`); code != 200 {
		t.Fatalf("valid fault rejected: %d", code)
	}

	rec := httptest.NewRecorder()
	admin.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/fault", nil))
	if !strings.Contains(rec.Body.String(), `"latency":"20ms"`) {
		t.Fatalf("GET /fault = %s", rec.Body)
	}

	start := time.Now()
	rec = httptest.NewRecorder()
	pub.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/a", nil))
	if rec.Code != 503 || time.Since(start) < 20*time.Millisecond {
		t.Fatalf("fault not applied: %d after %v", rec.Code, time.Since(start))
	}
	rec = httptest.NewRecorder()
	pub.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != 503 {
		t.Fatalf("unhealthy flag ignored: %d", rec.Code)
	}

	if code := put(`{"error_rate":1}`); code != 200 {
		t.Fatal(code)
	}
	rec = httptest.NewRecorder()
	pub.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/a", nil))
	if rec.Code != 500 {
		t.Fatalf("default injected status = %d, want 500", rec.Code)
	}

	rec = httptest.NewRecorder()
	admin.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/fault", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatal(rec.Code)
	}
	rec = httptest.NewRecorder()
	pub.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/a", nil))
	if rec.Code != 200 {
		t.Fatalf("fault not cleared: %d", rec.Code)
	}
}

func TestClientGoneDuringLatency(t *testing.T) {
	svc := &Service{name: "x"}
	svc.f = Fault{Latency: time.Second}
	req := httptest.NewRequest(http.MethodGet, "/a", nil)
	ctx, cancel := context.WithCancel(req.Context())
	cancel()
	rec := httptest.NewRecorder()
	start := time.Now()
	svc.Public().ServeHTTP(rec, req.WithContext(ctx))
	if time.Since(start) > 200*time.Millisecond {
		t.Fatal("latency not cut short by a cancelled request")
	}
}
