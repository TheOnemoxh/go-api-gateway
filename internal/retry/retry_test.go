package retry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestIdempotent(t *testing.T) {
	cases := []struct {
		method string
		body   string
		want   bool
	}{
		{http.MethodGet, "", true},
		{http.MethodHead, "", true},
		{http.MethodOptions, "", true},
		{http.MethodDelete, "", true},
		{http.MethodPut, "", true},
		{http.MethodPut, `{"a":1}`, false},
		{http.MethodPost, "", false},
		{http.MethodPatch, "", false},
	}
	for _, tc := range cases {
		var r *http.Request
		if tc.body == "" {
			r = httptest.NewRequest(tc.method, "/", nil)
		} else {
			r = httptest.NewRequest(tc.method, "/", strings.NewReader(tc.body))
		}
		if got := Idempotent(r); got != tc.want {
			t.Errorf("%s with body %q: %v, want %v", tc.method, tc.body, got, tc.want)
		}
	}
}

func TestBackoffBounds(t *testing.T) {
	base, maxDelay := 10*time.Millisecond, 50*time.Millisecond
	for attempt, ceiling := range map[int]time.Duration{1: 10 * time.Millisecond, 2: 20 * time.Millisecond, 3: 40 * time.Millisecond, 4: 50 * time.Millisecond, 10: 50 * time.Millisecond} {
		var seenNonZero bool
		for range 200 {
			d := Backoff(attempt, base, maxDelay)
			if d < 0 || d > ceiling {
				t.Fatalf("attempt %d: %v outside [0, %v]", attempt, d, ceiling)
			}
			seenNonZero = seenNonZero || d > 0
		}
		if !seenNonZero {
			t.Fatalf("attempt %d: no jitter", attempt)
		}
	}
	if Backoff(1, 0, 0) != 0 {
		t.Fatal("zero base must not wait")
	}
}

func TestSleep(t *testing.T) {
	if !Sleep(context.Background(), time.Millisecond) {
		t.Fatal("sleep interrupted without cancel")
	}
	if !Sleep(context.Background(), 0) {
		t.Fatal("zero sleep reported failure")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if Sleep(ctx, time.Hour) || Sleep(ctx, 0) {
		t.Fatal("sleep on a cancelled context reported success")
	}
}

func TestBudget(t *testing.T) {
	now := time.Unix(1000, 0)
	b := NewBudget(0.2, 1, func() time.Time { return now })

	// Floor: 1 per second over a 10s window = 10 retries with no traffic.
	for i := range 10 {
		if !b.TryRetry() {
			t.Fatalf("floor retry %d refused", i)
		}
	}
	if b.TryRetry() {
		t.Fatal("retry beyond the floor allowed")
	}
	// 100 requests raise the allowance to 20% = 20 retries in the window.
	for range 100 {
		b.RecordRequest()
	}
	allowed := 0
	for b.TryRetry() {
		allowed++
	}
	if allowed != 10 {
		t.Fatalf("allowed %d more retries, want 10 (20 total)", allowed)
	}
	// After the window passes, counts reset.
	now = now.Add(11 * time.Second)
	if !b.TryRetry() {
		t.Fatal("budget did not refill after the window")
	}
}
