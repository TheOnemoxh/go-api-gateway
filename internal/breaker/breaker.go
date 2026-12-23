// Package breaker implements a circuit breaker that stops sending traffic to an
// upstream whose recent calls mostly fail or are too slow, and probes it carefully
// before letting traffic back.
//
//	closed --(failure ratio >= threshold over the window)--> open
//	open   --(open timeout elapsed)-----------------------> half-open
//	half-open --(N probes succeed)--> closed
//	half-open --(any probe fails)---> open
package breaker

import (
	"errors"
	"sync"
	"time"
)

// State is the breaker state.
type State int

// Breaker states.
const (
	Closed State = iota
	Open
	HalfOpen
)

func (s State) String() string {
	switch s {
	case Closed:
		return "closed"
	case Open:
		return "open"
	default:
		return "half_open"
	}
}

// ErrOpen is returned by Allow while the breaker rejects calls.
var ErrOpen = errors.New("circuit breaker is open")

// Settings configures a breaker.
type Settings struct {
	// Window is the rolling period over which the failure ratio is computed.
	Window time.Duration
	// Buckets splits the window; more buckets make the window slide more smoothly.
	Buckets int
	// MinRequests is how many calls the window needs before the breaker may trip.
	MinRequests int
	// FailureRatio trips the breaker when failures / calls reaches it.
	FailureRatio float64
	// SlowCallDuration, when > 0, counts calls slower than it as failures.
	SlowCallDuration time.Duration
	// OpenTimeout is how long the breaker stays open before probing.
	OpenTimeout time.Duration
	// HalfOpenProbes is how many probe calls must succeed to close again.
	HalfOpenProbes int
}

// Observer is told about state transitions. It is called without the lock held.
type Observer func(name string, from, to State)

// Breaker is safe for concurrent use.
type Breaker struct {
	name     string
	s        Settings
	now      func() time.Time
	observer Observer

	mu          sync.Mutex
	state       State
	openedAt    time.Time
	buckets     []bucket
	bucketWidth time.Duration
	// half-open bookkeeping
	probesInFlight int
	probesOK       int
	lastProbeAt    time.Time
	// gen changes with every transition, and when half-open probes expire. A call
	// reports back only to the generation that admitted it.
	gen uint64
}

type bucket struct {
	start    time.Time
	total    int
	failures int
}

// New returns a closed breaker. now and obs may be nil.
func New(name string, s Settings, now func() time.Time, obs Observer) *Breaker {
	if now == nil {
		now = time.Now
	}
	if s.Buckets < 1 {
		s.Buckets = 1
	}
	return &Breaker{
		name: name, s: s, now: now, observer: obs,
		buckets:     make([]bucket, s.Buckets),
		bucketWidth: s.Window / time.Duration(s.Buckets),
	}
}

// Settings returns the settings the breaker was built with.
func (b *Breaker) Settings() Settings { return b.s }

// Name returns the breaker's name.
func (b *Breaker) Name() string { return b.name }

// State returns the current state, moving from open to half-open if the open
// timeout has elapsed.
func (b *Breaker) State() State {
	b.mu.Lock()
	from, to := b.advanceLocked()
	st := b.state
	b.mu.Unlock()
	b.notify(from, to)
	return st
}

// Counts returns the calls and failures in the current window.
func (b *Breaker) Counts() (total, failures int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.windowLocked(b.now())
}

// Allow asks permission for one call. On success the caller must invoke done exactly
// once with the call's duration and whether it succeeded.
func (b *Breaker) Allow() (done func(success bool, took time.Duration), err error) {
	b.mu.Lock()
	from, to := b.advanceLocked()
	switch b.state {
	case Open:
		b.mu.Unlock()
		b.notify(from, to)
		return nil, ErrOpen
	case HalfOpen:
		if b.probesInFlight+b.probesOK >= b.s.HalfOpenProbes && b.now().Sub(b.lastProbeAt) >= b.s.OpenTimeout {
			// A probe that has not reported for a whole open timeout is given up on.
			// Without this, a lost or endless probe would hold its slot forever.
			b.probesInFlight = 0
			b.gen++
		}
		if b.probesInFlight+b.probesOK >= b.s.HalfOpenProbes {
			b.mu.Unlock()
			b.notify(from, to)
			return nil, ErrOpen
		}
		b.probesInFlight++
		b.lastProbeAt = b.now()
	}
	gen := b.gen
	b.mu.Unlock()
	b.notify(from, to)

	var once sync.Once
	return func(success bool, took time.Duration) {
		once.Do(func() { b.record(gen, success, took) })
	}, nil
}

func (b *Breaker) record(gen uint64, success bool, took time.Duration) {
	if b.s.SlowCallDuration > 0 && took > b.s.SlowCallDuration {
		success = false
	}
	b.mu.Lock()
	if gen != b.gen {
		// Admitted under a state that is gone: too late to teach anything about this one.
		b.mu.Unlock()
		return
	}
	var from, to State
	changed := false
	now := b.now()
	switch b.state {
	case HalfOpen:
		b.probesInFlight--
		if !success {
			from, to, changed = HalfOpen, Open, true
			b.tripLocked(now)
		} else {
			b.probesOK++
			if b.probesOK >= b.s.HalfOpenProbes {
				from, to, changed = HalfOpen, Closed, true
				b.resetLocked()
			}
		}
	case Closed:
		bk := b.bucketLocked(now)
		bk.total++
		if !success {
			bk.failures++
			total, failures := b.windowLocked(now)
			if total >= b.s.MinRequests && float64(failures)/float64(total) >= b.s.FailureRatio {
				from, to, changed = Closed, Open, true
				b.tripLocked(now)
			}
		}
	case Open:
		// Unreachable: no call is admitted while open.
	}
	b.mu.Unlock()
	if changed {
		b.notify(from, to)
	}
}

// advanceLocked moves open -> half-open once the timeout has passed. It returns the
// transition for notify (from == to when nothing changed).
func (b *Breaker) advanceLocked() (State, State) {
	if b.state == Open && b.now().Sub(b.openedAt) >= b.s.OpenTimeout {
		b.state = HalfOpen
		b.gen++
		b.probesInFlight, b.probesOK = 0, 0
		return Open, HalfOpen
	}
	return b.state, b.state
}

func (b *Breaker) tripLocked(now time.Time) {
	b.state = Open
	b.gen++
	b.openedAt = now
}

func (b *Breaker) resetLocked() {
	b.state = Closed
	b.gen++
	for i := range b.buckets {
		b.buckets[i] = bucket{}
	}
}

// bucketLocked returns the bucket for now, recycling it if it belongs to an old window.
func (b *Breaker) bucketLocked(now time.Time) *bucket {
	start := now.Truncate(b.bucketWidth)
	idx := int(start.UnixNano()/int64(b.bucketWidth)) % len(b.buckets)
	if idx < 0 {
		idx += len(b.buckets)
	}
	bk := &b.buckets[idx]
	if !bk.start.Equal(start) {
		*bk = bucket{start: start}
	}
	return bk
}

func (b *Breaker) windowLocked(now time.Time) (total, failures int) {
	oldest := now.Truncate(b.bucketWidth).Add(-b.s.Window + b.bucketWidth)
	for _, bk := range b.buckets {
		if !bk.start.Before(oldest) && !bk.start.After(now) {
			total += bk.total
			failures += bk.failures
		}
	}
	return total, failures
}

func (b *Breaker) notify(from, to State) {
	if from != to && b.observer != nil {
		b.observer(b.name, from, to)
	}
}
