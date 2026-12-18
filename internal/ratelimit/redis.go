package ratelimit

import (
	"context"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// gcraScript is the GCRA step from gcra() executed atomically in Redis. It reads
// the clock from Redis itself (TIME), so gateway instances with skewed clocks still
// agree. Times are integer microseconds; Lua doubles hold them exactly up to 2^53.
//
// KEYS[1] = bucket key, ARGV[1] = emission interval (µs), ARGV[2] = tolerance (µs).
// Returns {allowed, remaining, retry_after_us, reset_after_us}.
var gcraScript = redis.NewScript(`
local emission = tonumber(ARGV[1])
local tolerance = tonumber(ARGV[2])
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000000 + tonumber(t[2])
local tat = tonumber(redis.call('GET', KEYS[1]))
if not tat or tat < now then tat = now end
local new_tat = tat + emission
local diff = now - (new_tat - tolerance)
if diff < 0 then
  return {0, 0, -diff, tat - now}
end
local ttl = new_tat - now
redis.call('SET', KEYS[1], string.format('%.0f', new_tat), 'PX', math.ceil(ttl / 1000))
return {1, math.floor(diff / emission), 0, ttl}
`)

// RedisLimiter shares rate limit state between gateway instances through Redis.
type RedisLimiter struct {
	client  redis.Scripter
	timeout time.Duration
}

// NewRedisLimiter returns a limiter whose calls give up after timeout.
func NewRedisLimiter(client redis.Scripter, timeout time.Duration) *RedisLimiter {
	return &RedisLimiter{client: client, timeout: timeout}
}

// Allow runs one GCRA step for key. EVALSHA is tried first; the script body is only
// sent when Redis does not have it cached.
func (l *RedisLimiter) Allow(ctx context.Context, key string, p Policy) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, l.timeout)
	defer cancel()
	vals, err := gcraScript.Run(ctx, l.client, []string{key},
		p.Emission.Microseconds(), p.Tolerance.Microseconds()).Int64Slice()
	if err != nil {
		return Result{}, fmt.Errorf("redis gcra: %w", err)
	}
	if len(vals) != 4 {
		return Result{}, fmt.Errorf("redis gcra: unexpected reply %v", vals)
	}
	return Result{
		Allowed:    vals[0] == 1,
		Remaining:  int(vals[1]),
		RetryAfter: time.Duration(vals[2]) * time.Microsecond,
		ResetAfter: time.Duration(vals[3]) * time.Microsecond,
	}, nil
}
