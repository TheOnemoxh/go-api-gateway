// Package balancer holds upstream targets, their health state, and the algorithms that pick one per request.
package balancer

import (
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TheOnemoxh/go-api-gateway/internal/config"
)

// Clock returns the current time. Tests replace it to control passive ejection.
type Clock func() time.Time

// Target is one backend instance with its live health and load state.
type Target struct {
	URL    *url.URL
	Weight int

	inflight      atomic.Int64
	activeHealthy atomic.Bool
	ejectedUntil  atomic.Int64 // unix nanos; 0 when not ejected
	consecFails   atomic.Int64

	passive config.Passive
	now     Clock
	pool    *Pool // nil for a standalone target: no ejection cap
}

// NewTarget returns a target that starts healthy.
func NewTarget(u *url.URL, weight int, passive config.Passive, now Clock) *Target {
	if now == nil {
		now = time.Now
	}
	t := &Target{URL: u, Weight: weight, passive: passive, now: now}
	t.activeHealthy.Store(true)
	return t
}

// Healthy reports whether the target passes active checks and is not passively ejected.
func (t *Target) Healthy() bool {
	return t.activeHealthy.Load() && !t.Ejected()
}

// Ejected reports whether passive outlier detection has taken the target out of rotation.
func (t *Target) Ejected() bool {
	until := t.ejectedUntil.Load()
	return until != 0 && t.now().UnixNano() < until
}

// SetActiveHealthy records the verdict of the active health checker.
func (t *Target) SetActiveHealthy(ok bool) { t.activeHealthy.Store(ok) }

// ActiveHealthy reports the last verdict of the active health checker.
func (t *Target) ActiveHealthy() bool { return t.activeHealthy.Load() }

// InFlight returns the number of requests currently proxied to the target.
func (t *Target) InFlight() int64 { return t.inflight.Load() }

// Acquire marks a request as in flight and returns the function that releases it.
func (t *Target) Acquire() (release func()) {
	t.inflight.Add(1)
	var once sync.Once
	return func() { once.Do(func() { t.inflight.Add(-1) }) }
}

// ReportSuccess resets the consecutive failure counter.
func (t *Target) ReportSuccess() { t.consecFails.Store(0) }

// ReportFailure counts a failed request and ejects the target once the configured
// number of consecutive failures is reached, unless the pool already has as many
// targets ejected as max_ejection_percent allows. It returns true when this call
// ejected it.
func (t *Target) ReportFailure() bool {
	n := t.consecFails.Add(1)
	if t.passive.MaxFailures <= 0 || n < int64(t.passive.MaxFailures) {
		return false
	}
	if t.pool != nil {
		t.pool.ejectMu.Lock()
		defer t.pool.ejectMu.Unlock()
		if t.Ejected() || t.pool.ejectedCount() >= t.pool.maxEjected {
			return false // keep counting; it is reconsidered on the next failure
		}
	}
	t.consecFails.Store(0)
	t.ejectedUntil.Store(t.now().Add(t.passive.EjectionTime.Std()).UnixNano())
	return true
}

// Pool picks targets of one upstream with its configured algorithm.
type Pool struct {
	Name    string
	targets []*Target
	algo    string

	mu      sync.Mutex
	current []int // smooth weighted round robin state, guarded by mu

	rr atomic.Uint64 // rotating start for least-conn tie breaks

	ejectMu    sync.Mutex // serialises ejection decisions so the cap holds
	maxEjected int
}

// NewPool builds a pool from an upstream config. Targets must have been validated.
func NewPool(u config.Upstream, now Clock) *Pool {
	p := &Pool{Name: u.Name, algo: u.Balancer}
	for _, tc := range u.Targets {
		t := NewTarget(tc.Parsed, tc.Weight, u.Passive, now)
		t.pool = p
		p.targets = append(p.targets, t)
	}
	p.current = make([]int, len(p.targets))
	pct := u.Passive.MaxEjectionPercent
	if pct == 0 {
		pct = 100 // config not run through defaults (tests): no cap
	}
	p.maxEjected = len(p.targets) * pct / 100
	return p
}

// Inherit copies what prev learned about targets both pools share, so a config
// reload does not send traffic back to a target already known to be down. Active
// health is only copied when this pool has a checker that can later revise it.
func (p *Pool) Inherit(prev *Pool, activeChecks bool) {
	known := make(map[string]*Target, len(prev.targets))
	for _, t := range prev.targets {
		known[t.URL.String()] = t
	}
	for _, t := range p.targets {
		old := known[t.URL.String()]
		if old == nil {
			continue
		}
		if activeChecks {
			t.activeHealthy.Store(old.ActiveHealthy())
		}
		if t.passive.MaxFailures > 0 && old.Ejected() && p.ejectedCount() < p.maxEjected {
			t.ejectedUntil.Store(old.ejectedUntil.Load())
		}
	}
}

func (p *Pool) ejectedCount() int {
	n := 0
	for _, t := range p.targets {
		if t.Ejected() {
			n++
		}
	}
	return n
}

// Targets returns the pool's targets.
func (p *Pool) Targets() []*Target { return p.targets }

// Next returns a healthy target, skipping any in exclude, or nil if none is available.
func (p *Pool) Next(exclude ...*Target) *Target {
	if p.algo == config.BalancerLeastConn {
		return p.leastConn(exclude)
	}
	return p.weightedRoundRobin(exclude)
}

// weightedRoundRobin is nginx's smooth weighted round robin: with weights 5,1,1 it
// yields a a b a c a a rather than bursts of the heavy target.
func (p *Pool) weightedRoundRobin(exclude []*Target) *Target {
	p.mu.Lock()
	defer p.mu.Unlock()
	total, best := 0, -1
	for i, t := range p.targets {
		if !t.Healthy() || slices.Contains(exclude, t) {
			continue
		}
		p.current[i] += t.Weight
		total += t.Weight
		if best == -1 || p.current[i] > p.current[best] {
			best = i
		}
	}
	if best == -1 {
		return nil
	}
	p.current[best] -= total
	return p.targets[best]
}

// leastConn picks the target with the fewest in-flight requests per unit of weight.
func (p *Pool) leastConn(exclude []*Target) *Target {
	n := len(p.targets)
	start := int(p.rr.Add(1) % uint64(n)) //nolint:gosec // the remainder is below n, a slice length
	var best *Target
	for k := range n {
		t := p.targets[(start+k)%n]
		if !t.Healthy() || slices.Contains(exclude, t) {
			continue
		}
		// Compare inflight/weight without division: a/wa < b/wb  <=>  a*wb < b*wa.
		if best == nil || t.InFlight()*int64(best.Weight) < best.InFlight()*int64(t.Weight) {
			best = t
		}
	}
	return best
}
