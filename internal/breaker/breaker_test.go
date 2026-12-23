package breaker

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func settings() Settings {
	return Settings{
		Window: 10 * time.Second, Buckets: 10, MinRequests: 4, FailureRatio: 0.5,
		OpenTimeout: 5 * time.Second, HalfOpenProbes: 2,
	}
}

func call(t *testing.T, b *Breaker, ok bool) {
	t.Helper()
	done, err := b.Allow()
	if err != nil {
		t.Fatalf("Allow: %v", err)
	}
	done(ok, time.Millisecond)
}

type transitions struct {
	mu   sync.Mutex
	list []string
}

func (tr *transitions) observe(_ string, from, to State) {
	tr.mu.Lock()
	tr.list = append(tr.list, from.String()+">"+to.String())
	tr.mu.Unlock()
}

func TestTripsOnlyAfterMinRequests(t *testing.T) {
	clk := &clock{t: time.Unix(1000, 0)}
	b := New("svc", settings(), clk.now, nil)
	call(t, b, false)
	call(t, b, false)
	call(t, b, false)
	if b.State() != Closed {
		t.Fatal("tripped before min_requests")
	}
	call(t, b, false)
	if b.State() != Open {
		t.Fatal("did not trip at 4/4 failures")
	}
	if _, err := b.Allow(); !errors.Is(err, ErrOpen) {
		t.Fatalf("open breaker allowed a call: %v", err)
	}
}

func TestRatioBelowThresholdStaysClosed(t *testing.T) {
	clk := &clock{t: time.Unix(1000, 0)}
	b := New("svc", settings(), clk.now, nil)
	for range 10 {
		call(t, b, true)
	}
	for range 9 {
		call(t, b, false) // 9 of 19 = 47%
	}
	if b.State() != Closed {
		t.Fatal("tripped below the failure ratio")
	}
	call(t, b, false) // 10 of 20 = 50%
	if b.State() != Open {
		t.Fatal("did not trip at the failure ratio")
	}
}

func TestOldFailuresSlideOutOfTheWindow(t *testing.T) {
	clk := &clock{t: time.Unix(1000, 0)}
	b := New("svc", settings(), clk.now, nil)
	call(t, b, false)
	call(t, b, false)
	call(t, b, false)
	clk.add(11 * time.Second)
	if total, failures := b.Counts(); total != 0 || failures != 0 {
		t.Fatalf("window still counts %d/%d after it passed", failures, total)
	}
	call(t, b, false)
	if b.State() != Closed {
		t.Fatal("old failures counted toward the trip")
	}
}

func TestHalfOpenRecoversAfterProbes(t *testing.T) {
	clk := &clock{t: time.Unix(1000, 0)}
	tr := &transitions{}
	b := New("svc", settings(), clk.now, tr.observe)
	for range 4 {
		call(t, b, false)
	}
	clk.add(5 * time.Second)
	if b.State() != HalfOpen {
		t.Fatalf("state after open timeout = %s", b.State())
	}
	d1, err1 := b.Allow()
	d2, err2 := b.Allow()
	if err1 != nil || err2 != nil {
		t.Fatal("half-open rejected its probes")
	}
	if _, err := b.Allow(); !errors.Is(err, ErrOpen) {
		t.Fatal("half-open admitted more than the probe count")
	}
	d1(true, time.Millisecond)
	if b.State() != HalfOpen {
		t.Fatal("closed after one of two probes")
	}
	d2(true, time.Millisecond)
	if b.State() != Closed {
		t.Fatalf("state after two good probes = %s", b.State())
	}
	if total, _ := b.Counts(); total != 0 {
		t.Fatal("window not reset on close")
	}
	want := []string{"closed>open", "open>half_open", "half_open>closed"}
	if len(tr.list) != 3 || tr.list[0] != want[0] || tr.list[1] != want[1] || tr.list[2] != want[2] {
		t.Fatalf("transitions = %v, want %v", tr.list, want)
	}
}

func TestHalfOpenFailureReopens(t *testing.T) {
	clk := &clock{t: time.Unix(1000, 0)}
	b := New("svc", settings(), clk.now, nil)
	for range 4 {
		call(t, b, false)
	}
	clk.add(5 * time.Second)
	call(t, b, false)
	if b.State() != Open {
		t.Fatal("failed probe did not reopen")
	}
	clk.add(4 * time.Second)
	if b.State() != Open {
		t.Fatal("open timeout not restarted by the failed probe")
	}
}

func TestSlowCallsCountAsFailures(t *testing.T) {
	clk := &clock{t: time.Unix(1000, 0)}
	s := settings()
	s.SlowCallDuration = 100 * time.Millisecond
	b := New("svc", s, clk.now, nil)
	for range 4 {
		done, _ := b.Allow()
		done(true, 300*time.Millisecond)
	}
	if b.State() != Open {
		t.Fatal("slow successful calls did not trip the breaker")
	}
}

func TestDoneIsIdempotentAndLateResultsIgnored(t *testing.T) {
	clk := &clock{t: time.Unix(1000, 0)}
	b := New("svc", settings(), clk.now, nil)
	late, _ := b.Allow()
	done, _ := b.Allow()
	done(true, 0)
	done(true, 0)
	if total, _ := b.Counts(); total != 1 {
		t.Fatalf("double done counted %d calls", total)
	}
	for range 3 { // 3 failures of 4 calls trips the breaker
		call(t, b, false)
	}
	if b.State() != Open {
		t.Fatal("breaker not open")
	}
	late(false, 0) // finished after the breaker opened
	if b.State() != Open {
		t.Fatal("late result changed an open breaker")
	}
}

func TestConcurrentUse(t *testing.T) {
	b := New("svc", Settings{
		Window: time.Second, Buckets: 10, MinRequests: 100, FailureRatio: 0.5,
		OpenTimeout: time.Millisecond, HalfOpenProbes: 3,
	}, nil, nil)
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			for j := range 500 {
				if done, err := b.Allow(); err == nil {
					allowed.Add(1)
					done((i+j)%3 != 0, 0)
				}
			}
		})
	}
	wg.Wait()
	if allowed.Load() == 0 {
		t.Fatal("no calls allowed")
	}
}

func TestStateString(t *testing.T) {
	if Closed.String() != "closed" || Open.String() != "open" || HalfOpen.String() != "half_open" {
		t.Fatal("state names")
	}
	if New("x", Settings{Window: time.Second}, nil, nil).Name() != "x" {
		t.Fatal("name")
	}
}

func halfOpen(t *testing.T) (*Breaker, *clock) {
	t.Helper()
	clk := &clock{t: time.Unix(1000, 0)}
	b := New("svc", settings(), clk.now, nil)
	for range 4 {
		call(t, b, false)
	}
	clk.add(5 * time.Second)
	if b.State() != HalfOpen {
		t.Fatal("not half-open")
	}
	return b, clk
}

func TestLostProbesExpire(t *testing.T) {
	b, clk := halfOpen(t)
	lost, _ := b.Allow()
	_, _ = b.Allow() // neither probe ever reports
	if _, err := b.Allow(); !errors.Is(err, ErrOpen) {
		t.Fatal("more probes than configured")
	}
	clk.add(5 * time.Second)
	call(t, b, true)
	lost(false, 0) // reports after being given up on: must not count
	call(t, b, true)
	if b.State() != Closed {
		t.Fatalf("state = %s, want closed after two good probes", b.State())
	}
}

func TestCallsFromBeforeTheTripAreNotProbes(t *testing.T) {
	clk := &clock{t: time.Unix(1000, 0)}
	b := New("svc", settings(), clk.now, nil)
	old1, _ := b.Allow()
	old2, _ := b.Allow()
	for range 4 {
		call(t, b, false)
	}
	clk.add(5 * time.Second)
	_ = b.State() // half-open
	old1(true, 0)
	old2(true, 0)
	if b.State() != HalfOpen {
		t.Fatalf("state = %s: calls admitted before the trip closed the breaker", b.State())
	}
}
