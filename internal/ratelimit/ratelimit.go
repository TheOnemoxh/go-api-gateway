// Package ratelimit implements the Generic Cell Rate Algorithm (GCRA) twice: in Redis,
// so every gateway instance shares one budget per client, and in memory, as a fallback
// when Redis is unreachable.
//
// GCRA keeps a single number per key, the theoretical arrival time (TAT) of the next
// request if the client sent exactly at the allowed rate. A request is allowed when
// it does not arrive earlier than TAT minus the burst tolerance; allowing it pushes
// TAT forward by one emission interval (period / requests). Compared with a sliding
// window it needs one key, one round trip and no cleanup of old entries.
package ratelimit

import (
	"context"
	"time"

	"github.com/TheOnemoxh/go-api-gateway/internal/config"
)

// Policy is a compiled rate limit policy.
type Policy struct {
	Name         string
	Requests     int
	Period       time.Duration
	Burst        int
	Key          string
	PerRoute     bool
	OnRedisError string

	// Emission is the steady-state spacing between requests.
	Emission time.Duration
	// Tolerance is how far ahead of schedule a client may be: Emission * Burst.
	Tolerance time.Duration
}

// NewPolicy compiles a validated policy config.
func NewPolicy(c config.RateLimitPolicy) Policy {
	emission := c.Period.Std() / time.Duration(c.Requests)
	return Policy{
		Name: c.Name, Requests: c.Requests, Period: c.Period.Std(), Burst: c.Burst,
		Key: c.Key, PerRoute: c.PerRoute, OnRedisError: c.OnRedisError,
		Emission: emission, Tolerance: emission * time.Duration(c.Burst),
	}
}

// Result is the outcome of one rate limit decision.
type Result struct {
	Allowed bool
	// Remaining is how many more requests would be allowed right now.
	Remaining int
	// RetryAfter is how long a rejected client must wait; zero when allowed.
	RetryAfter time.Duration
	// ResetAfter is how long until the full burst is available again.
	ResetAfter time.Duration
}

// Limiter decides whether the request identified by key may pass under p.
type Limiter interface {
	Allow(ctx context.Context, key string, p Policy) (Result, error)
}

// gcra applies one GCRA step. All times are microseconds. It returns the result and
// the new TAT to store (unchanged when the request is rejected).
func gcra(now, tat int64, p Policy) (Result, int64) {
	emission := p.Emission.Microseconds()
	tolerance := p.Tolerance.Microseconds()
	if tat < now {
		tat = now
	}
	newTAT := tat + emission
	diff := now - (newTAT - tolerance)
	if diff < 0 {
		return Result{
			Allowed:    false,
			RetryAfter: time.Duration(-diff) * time.Microsecond,
			ResetAfter: time.Duration(tat-now) * time.Microsecond,
		}, tat
	}
	return Result{
		Allowed:    true,
		Remaining:  int(diff / emission),
		ResetAfter: time.Duration(newTAT-now) * time.Microsecond,
	}, newTAT
}
