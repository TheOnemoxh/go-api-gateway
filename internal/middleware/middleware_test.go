package middleware

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func fixedIP(*http.Request) netip.Addr { return netip.MustParseAddr("192.0.2.10") }

func TestRequestInfoGeneratesAndKeepsIDs(t *testing.T) {
	var seen *Info
	h := RequestInfo(fixedIP)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = InfoFrom(r.Context())
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	id := rec.Header().Get(HeaderRequestID)
	if len(id) != 32 || seen.RequestID != id {
		t.Fatalf("generated id %q, info %q", id, seen.RequestID)
	}
	if seen.ClientIP.String() != "192.0.2.10" {
		t.Errorf("client ip = %s", seen.ClientIP)
	}

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set(HeaderRequestID, "abc-123_X.y")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get(HeaderRequestID); got != "abc-123_X.y" {
		t.Errorf("valid incoming id replaced: %q", got)
	}

	for _, bad := range []string{"has space", "inject\r\nx", strings.Repeat("a", 129), "ünïcode"} {
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set(HeaderRequestID, bad)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get(HeaderRequestID); got == bad || len(got) != 32 {
			t.Errorf("invalid id %q not replaced (got %q)", bad, got)
		}
	}
}

func TestInfoFromEmptyContext(t *testing.T) {
	if InfoFrom(httptest.NewRequest("GET", "/", nil).Context()) == nil {
		t.Fatal("InfoFrom returned nil")
	}
}

func TestAccessLogAndRecover(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	h := Chain(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		InfoFrom(r.Context()).Route = "boom-route"
		panic("boom")
	}), RequestInfo(fixedIP), AccessLog(logger), Recover(logger))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/explode", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] != "internal error" || body["request_id"] == "" {
		t.Fatalf("error body = %s (%v)", rec.Body, err)
	}

	var line map[string]any
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &line); err != nil {
		t.Fatalf("access log not JSON: %v", err)
	}
	if line["msg"] != "request" || line["status"] != float64(500) || line["route"] != "boom-route" ||
		line["level"] != "WARN" || line["method"] != "POST" {
		t.Fatalf("unexpected access log line: %v", line)
	}
}

func TestRecoverRepanicsAbortHandler(t *testing.T) {
	h := Recover(slog.Default())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	defer func() {
		if recover() != http.ErrAbortHandler { //nolint:errorlint // identity check
			t.Fatal("ErrAbortHandler was swallowed")
		}
	}()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
}

func TestRecorder(t *testing.T) {
	inner := httptest.NewRecorder()
	r := NewRecorder(inner)
	if r.Status() != http.StatusOK {
		t.Fatal("default status not 200")
	}
	r.WriteHeader(http.StatusCreated)
	r.WriteHeader(http.StatusTeapot) // second call ignored by us and by net/http
	_, _ = r.Write([]byte("hello"))
	r.Flush()
	if r.Status() != http.StatusCreated || r.Bytes() != 5 {
		t.Fatalf("status=%d bytes=%d", r.Status(), r.Bytes())
	}
	if !inner.Flushed {
		t.Fatal("Flush not forwarded")
	}
	if r.Unwrap() != inner {
		t.Fatal("Unwrap returned the wrong writer")
	}
}
