package balancer

import (
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheOnemoxh/go-api-gateway/internal/config"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func pool(t *testing.T, algo string, weights map[string]int, passive config.Passive, clk Clock) *Pool {
	t.Helper()
	u := config.Upstream{Name: "svc", Balancer: algo, Passive: passive}
	for _, host := range []string{"a", "b", "c", "d", "only"} {
		w, ok := weights[host]
		if !ok {
			continue
		}
		parsed, _ := url.Parse("http://" + host)
		u.Targets = append(u.Targets, config.Target{URL: parsed.String(), Weight: w, Parsed: parsed})
	}
	return NewPool(u, clk)
}

func sequence(p *Pool, n int) string {
	var b strings.Builder
	for range n {
		t := p.Next()
		if t == nil {
			b.WriteByte('-')
			continue
		}
		b.WriteString(t.URL.Host)
	}
	return b.String()
}

func TestSmoothWeightedRoundRobin(t *testing.T) {
	p := pool(t, config.BalancerRoundRobin, map[string]int{"a": 5, "b": 1, "c": 1}, config.Passive{}, nil)
	// nginx's documented sequence for weights 5,1,1.
	if got, want := sequence(p, 7), "aabacaa"; got != want {
		t.Fatalf("sequence = %s, want %s", got, want)
	}
}

func TestRoundRobinEqualWeights(t *testing.T) {
	p := pool(t, config.BalancerRoundRobin, map[string]int{"a": 1, "b": 1, "c": 1}, config.Passive{}, nil)
	if got := sequence(p, 6); got != "abcabc" {
		t.Fatalf("sequence = %s", got)
	}
}

func TestRoundRobinSkipsUnhealthyAndExcluded(t *testing.T) {
	p := pool(t, config.BalancerRoundRobin, map[string]int{"a": 1, "b": 1, "c": 1}, config.Passive{}, nil)
	p.Targets()[1].SetActiveHealthy(false)
	if got := sequence(p, 4); got != "acac" {
		t.Fatalf("sequence with b down = %s", got)
	}
	if got := p.Next(p.Targets()[0], p.Targets()[2]); got != nil {
		t.Fatalf("all excluded or down, got %s", got.URL.Host)
	}
	for _, tg := range p.Targets() {
		tg.SetActiveHealthy(false)
	}
	if got := sequence(p, 2); got != "--" {
		t.Fatalf("all down = %s", got)
	}
}

func TestLeastConnPrefersIdleTargets(t *testing.T) {
	p := pool(t, config.BalancerLeastConn, map[string]int{"a": 1, "b": 1, "c": 1}, config.Passive{}, nil)
	ts := p.Targets()
	relA1, relA2 := ts[0].Acquire(), ts[0].Acquire()
	relB := ts[1].Acquire()
	if got := p.Next(); got != ts[2] {
		t.Fatalf("want c (0 in flight), got %s", got.URL.Host)
	}
	relC1, relC2 := ts[2].Acquire(), ts[2].Acquire()
	if got := p.Next(); got != ts[1] {
		t.Fatalf("want b (1 in flight), got %s", got.URL.Host)
	}
	relA1()
	relA1() // releasing twice must not go negative
	if ts[0].InFlight() != 1 {
		t.Fatalf("inflight a = %d, want 1", ts[0].InFlight())
	}
	relA2()
	relB()
	relC1()
	relC2()
}

func TestLeastConnHonoursWeight(t *testing.T) {
	p := pool(t, config.BalancerLeastConn, map[string]int{"a": 4, "b": 1}, config.Passive{}, nil)
	ts := p.Targets()
	for range 3 {
		ts[0].Acquire()
	}
	ts[1].Acquire()
	// a: 3/4 per weight, b: 1/1 -> a is less loaded.
	if got := p.Next(); got != ts[0] {
		t.Fatalf("want a, got %s", got.URL.Host)
	}
}

func TestLeastConnSpreadsTies(t *testing.T) {
	p := pool(t, config.BalancerLeastConn, map[string]int{"a": 1, "b": 1, "c": 1}, config.Passive{}, nil)
	seen := map[string]int{}
	for range 30 {
		seen[p.Next().URL.Host]++
	}
	if len(seen) != 3 {
		t.Fatalf("ties not spread: %v", seen)
	}
}

func TestPassiveEjectionAndRecovery(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	passive := config.Passive{MaxFailures: 3, EjectionTime: config.Duration(10 * time.Second)}
	p := pool(t, config.BalancerRoundRobin, map[string]int{"a": 1, "b": 1}, passive, clk.Now)
	a := p.Targets()[0]

	a.ReportFailure()
	a.ReportFailure()
	a.ReportSuccess() // a success resets the streak
	a.ReportFailure()
	a.ReportFailure()
	if a.Ejected() {
		t.Fatal("ejected before 3 consecutive failures")
	}
	if !a.ReportFailure() {
		t.Fatal("third consecutive failure should eject")
	}
	if a.Healthy() {
		t.Fatal("ejected target reported healthy")
	}
	if got := sequence(p, 3); got != "bbb" {
		t.Fatalf("sequence while a ejected = %s", got)
	}
	clk.Advance(10 * time.Second)
	if !a.Healthy() {
		t.Fatal("target not back after ejection time")
	}
}

func TestMaxEjectionPercent(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	passive := config.Passive{MaxFailures: 1, EjectionTime: config.Duration(10 * time.Second), MaxEjectionPercent: 50}
	p := pool(t, config.BalancerRoundRobin, map[string]int{"a": 1, "b": 1, "c": 1, "d": 1}, passive, clk.Now)
	ts := p.Targets()
	if !ts[0].ReportFailure() || !ts[1].ReportFailure() {
		t.Fatal("first two failing targets of four should be ejected")
	}
	if ts[0].ReportFailure() {
		t.Fatal("an ejected target was ejected again")
	}
	if ts[2].ReportFailure() || ts[2].Ejected() {
		t.Fatal("ejected a third target of four with max_ejection_percent 50")
	}
	if got := sequence(p, 4); strings.Contains(got, "-") || strings.ContainsAny(got, "ab") {
		t.Fatalf("picks while a and b are ejected = %s", got)
	}
	clk.Advance(10 * time.Second)
	if !ts[2].ReportFailure() {
		t.Fatal("once the others are back, the next failure should eject")
	}

	single := pool(t, config.BalancerRoundRobin, map[string]int{"only": 1}, passive, clk.Now)
	if single.Targets()[0].ReportFailure() {
		t.Fatal("ejected the only target of an upstream")
	}
}

func TestPassiveDisabled(t *testing.T) {
	p := pool(t, config.BalancerRoundRobin, map[string]int{"a": 1}, config.Passive{}, nil)
	a := p.Targets()[0]
	for range 100 {
		if a.ReportFailure() {
			t.Fatal("ejected with passive detection disabled")
		}
	}
}

func TestConcurrentNext(t *testing.T) {
	p := pool(t, config.BalancerRoundRobin, map[string]int{"a": 2, "b": 1, "c": 1}, config.Passive{}, nil)
	var mu sync.Mutex
	counts := map[string]int{}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			local := map[string]int{}
			for range 1000 {
				tg := p.Next()
				rel := tg.Acquire()
				local[tg.URL.Host]++
				rel()
			}
			mu.Lock()
			for k, v := range local {
				counts[k] += v
			}
			mu.Unlock()
		})
	}
	wg.Wait()
	if counts["a"] != 4000 || counts["b"] != 2000 || counts["c"] != 2000 {
		t.Fatalf("weighted split under concurrency = %v, want a=4000 b=2000 c=2000", counts)
	}
}

func BenchmarkRoundRobin(b *testing.B) {
	u := config.Upstream{Name: "svc", Balancer: config.BalancerRoundRobin}
	for _, h := range []string{"a", "b", "c", "d"} {
		parsed, _ := url.Parse("http://" + h)
		u.Targets = append(u.Targets, config.Target{Weight: 1, Parsed: parsed})
	}
	p := NewPool(u, nil)
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = p.Next()
		}
	})
}

func BenchmarkLeastConn(b *testing.B) {
	u := config.Upstream{Name: "svc", Balancer: config.BalancerLeastConn}
	for _, h := range []string{"a", "b", "c", "d"} {
		parsed, _ := url.Parse("http://" + h)
		u.Targets = append(u.Targets, config.Target{Weight: 1, Parsed: parsed})
	}
	p := NewPool(u, nil)
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = p.Next()
		}
	})
}

func TestInheritKeepsWhatIsKnown(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1000, 0)}
	passive := config.Passive{MaxFailures: 1, EjectionTime: config.Duration(time.Minute), MaxEjectionPercent: 100}
	build := func() *Pool {
		return pool(t, config.BalancerRoundRobin, map[string]int{"a": 1, "b": 1}, passive, clk.Now)
	}
	old := build()
	old.Targets()[0].SetActiveHealthy(false)
	old.Targets()[1].ReportFailure()

	next := build()
	next.Inherit(old, true)
	if next.Targets()[0].ActiveHealthy() || !next.Targets()[1].Ejected() {
		t.Fatal("state lost in the swap")
	}
	clk.Advance(time.Minute)
	if next.Targets()[1].Ejected() {
		t.Fatal("inherited ejection never ends")
	}
	unchecked := build()
	unchecked.Inherit(old, false)
	if !unchecked.Targets()[0].ActiveHealthy() {
		t.Fatal("marked down with no checker to bring it back")
	}
}
