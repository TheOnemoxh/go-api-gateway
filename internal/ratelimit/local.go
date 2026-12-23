package ratelimit

import (
	"context"
	"hash/maphash"
	"math"
	"sync"
	"time"
)

const (
	shardCount = 32
	// maxKeysPerShard bounds memory at about half a million clients in total.
	maxKeysPerShard = 16384
	evictionSample  = 8
)

// LocalLimiter is an in-memory GCRA limiter. Each gateway instance has its own, so a
// client may get up to N times its budget across N instances; it is meant as a
// degraded mode while Redis is down, or for single-instance deployments.
type LocalLimiter struct {
	now    func() time.Time
	seed   maphash.Seed
	shards [shardCount]shard
}

type shard struct {
	mu   sync.Mutex
	tats map[string]int64 // key -> TAT in unix microseconds
}

// NewLocalLimiter returns an empty limiter. now may be nil.
func NewLocalLimiter(now func() time.Time) *LocalLimiter {
	if now == nil {
		now = time.Now
	}
	l := &LocalLimiter{now: now, seed: maphash.MakeSeed()}
	for i := range l.shards {
		l.shards[i].tats = map[string]int64{}
	}
	return l
}

// Allow runs one GCRA step for key.
func (l *LocalLimiter) Allow(_ context.Context, key string, p Policy) (Result, error) {
	s := &l.shards[maphash.String(l.seed, key)%shardCount]
	now := l.now().UnixMicro()
	s.mu.Lock()
	defer s.mu.Unlock()
	res, tat := gcra(now, s.tats[key], p)
	if res.Allowed {
		if _, known := s.tats[key]; !known && len(s.tats) >= maxKeysPerShard {
			s.evictLocked()
		}
		s.tats[key] = tat
	}
	return res, nil
}

// evictLocked makes room for one key. Of a few keys (map order is random) it drops
// the one with the least debt, so clients being limited are the last to be forgotten.
func (s *shard) evictLocked() {
	victim, lowest, seen := "", int64(math.MaxInt64), 0
	for k, tat := range s.tats {
		if tat < lowest {
			victim, lowest = k, tat
		}
		if seen++; seen == evictionSample {
			break
		}
	}
	delete(s.tats, victim)
}

// Sweep deletes keys whose TAT is in the past: they hold no state GCRA needs.
func (l *LocalLimiter) Sweep() int {
	now := l.now().UnixMicro()
	removed := 0
	for i := range l.shards {
		s := &l.shards[i]
		s.mu.Lock()
		for k, tat := range s.tats {
			if tat <= now {
				delete(s.tats, k)
				removed++
			}
		}
		s.mu.Unlock()
	}
	return removed
}

// Len returns the number of tracked keys.
func (l *LocalLimiter) Len() int {
	n := 0
	for i := range l.shards {
		l.shards[i].mu.Lock()
		n += len(l.shards[i].tats)
		l.shards[i].mu.Unlock()
	}
	return n
}

// RunSweeper calls Sweep every interval until ctx is cancelled.
func (l *LocalLimiter) RunSweeper(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			l.Sweep()
		}
	}
}
