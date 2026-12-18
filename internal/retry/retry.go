// Package retry decides when a failed upstream call may be retried: only idempotent
// requests, with exponential backoff and full jitter, and only while the upstream's
// retry budget allows it, so retries cannot multiply load on a struggling service.
package retry

import (
	"context"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"
)

// Idempotent reports whether a request can be sent twice without changing its
// effect. Requests with a body are never retried because the body is streamed
// upstream and cannot be replayed.
func Idempotent(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodDelete, http.MethodPut:
	default:
		return false
	}
	return r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 && r.Header.Get("Transfer-Encoding") == ""
}

// Backoff returns the delay before retry number attempt (1-based): a random value in
// [0, min(max, base * 2^(attempt-1))]. Full jitter spreads synchronized clients apart.
func Backoff(attempt int, base, maxDelay time.Duration) time.Duration {
	d := base
	for i := 1; i < attempt && d < maxDelay; i++ {
		d *= 2
	}
	d = min(d, maxDelay)
	if d <= 0 {
		return 0
	}
	return rand.N(d + 1) //nolint:gosec // jitter, not security
}

// Sleep waits for d or until ctx is done, reporting whether the full delay elapsed.
func Sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Budget caps retries at a fraction of recent requests (plus a small floor so a quiet
// upstream can still retry). Counts cover a rolling 10 second window.
type Budget struct {
	ratio     float64
	minPerSec int
	now       func() time.Time

	mu      sync.Mutex
	buckets [10]budgetBucket
}

type budgetBucket struct {
	sec      int64
	requests int
	retries  int
}

// NewBudget allows retries up to ratio * requests, and at least minPerSec per second.
func NewBudget(ratio float64, minPerSec int, now func() time.Time) *Budget {
	if now == nil {
		now = time.Now
	}
	return &Budget{ratio: ratio, minPerSec: minPerSec, now: now}
}

// RecordRequest counts a first attempt.
func (b *Budget) RecordRequest() {
	b.mu.Lock()
	b.bucketLocked().requests++
	b.mu.Unlock()
}

// TryRetry spends one retry if the budget allows it.
func (b *Budget) TryRetry() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	requests, retries := b.totalsLocked()
	allowed := max(float64(b.minPerSec*len(b.buckets)), b.ratio*float64(requests))
	if float64(retries)+1 > allowed {
		return false
	}
	b.bucketLocked().retries++
	return true
}

func (b *Budget) bucketLocked() *budgetBucket {
	sec := b.now().Unix()
	bk := &b.buckets[sec%int64(len(b.buckets))]
	if bk.sec != sec {
		*bk = budgetBucket{sec: sec}
	}
	return bk
}

func (b *Budget) totalsLocked() (requests, retries int) {
	now := b.now().Unix()
	for _, bk := range b.buckets {
		if now-bk.sec < int64(len(b.buckets)) {
			requests += bk.requests
			retries += bk.retries
		}
	}
	return requests, retries
}
