package ratelimit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/TheOnemoxh/go-api-gateway/internal/config"
	"github.com/TheOnemoxh/go-api-gateway/internal/middleware"
)

// Decision sources reported to observers.
const (
	SourceRedis    = "redis"
	SourceLocal    = "local"
	SourceFailOpen = "fail_open"
)

// Observer is told about every decision. It may be nil.
type Observer func(policy, route, source string, allowed bool)

// Guard applies policies to requests. It prefers the shared Redis limiter and, while
// Redis is failing, follows each policy's on_redis_error mode.
type Guard struct {
	redis    Limiter // nil when no Redis is configured
	local    *LocalLimiter
	logger   *slog.Logger
	observer Observer
	// OnRedis, when set before use, is told whether the last Redis call worked.
	OnRedis func(up bool)

	// After a Redis error the guard stops calling Redis for backoff, so an outage costs
	// one timeout per backoff window instead of one per request.
	backoff      time.Duration
	redisDownTil atomic.Int64
	now          func() time.Time
}

// NewGuard returns a guard. redis may be nil for local-only limiting.
func NewGuard(redis Limiter, local *LocalLimiter, logger *slog.Logger, obs Observer) *Guard {
	return &Guard{redis: redis, local: local, logger: logger, observer: obs, backoff: time.Second, now: time.Now}
}

// Middleware returns the rate limit stage for one route and policy.
func (g *Guard) Middleware(route string, p Policy) middleware.Middleware {
	policyHeader := fmt.Sprintf(`"%s";q=%d;w=%d`, p.Name, p.Requests, int(math.Ceil(p.Period.Seconds())))
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			info := middleware.InfoFrom(r.Context())
			key := BucketKey(p, route, info)
			res, source, err := g.decide(r.Context(), key, p)
			if g.observer != nil {
				g.observer(p.Name, route, source, err == nil && res.Allowed)
			}
			if err != nil {
				middleware.WriteError(w, r, http.StatusServiceUnavailable, "rate limiter unavailable")
				return
			}
			h := w.Header()
			h.Set("RateLimit-Policy", policyHeader)
			if source != SourceFailOpen {
				h.Set("RateLimit", fmt.Sprintf(`"%s";r=%d;t=%d`, p.Name, res.Remaining, ceilSeconds(res.ResetAfter)))
			}
			if !res.Allowed {
				info.RateLimited = true
				h.Set("Retry-After", strconv.FormatInt(ceilSeconds(res.RetryAfter), 10))
				middleware.WriteError(w, r, http.StatusTooManyRequests, "rate limit exceeded")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// decide asks Redis, or applies the policy's failure mode when Redis is unavailable.
// It returns an error only for fail_closed policies during an outage.
func (g *Guard) decide(ctx context.Context, key string, p Policy) (Result, string, error) {
	if g.redis == nil {
		res, err := g.local.Allow(ctx, key, p)
		return res, SourceLocal, err
	}
	if g.now().UnixNano() >= g.redisDownTil.Load() {
		res, err := g.redis.Allow(ctx, key, p)
		if err == nil {
			g.reportRedis(true)
			return res, SourceRedis, nil
		}
		if ctx.Err() != nil {
			return Result{}, SourceRedis, ctx.Err()
		}
		g.reportRedis(false)
		g.redisDownTil.Store(g.now().Add(g.backoff).UnixNano())
		g.logger.Warn("redis rate limiter failed, using fallback",
			slog.String("policy", p.Name), slog.String("mode", p.OnRedisError), slog.Any("error", err))
	}
	switch p.OnRedisError {
	case config.OnRedisErrorFailOpen:
		return Result{Allowed: true}, SourceFailOpen, nil
	case config.OnRedisErrorFailClosed:
		return Result{}, SourceRedis, fmt.Errorf("redis unavailable for policy %q", p.Name)
	default:
		res, err := g.local.Allow(ctx, key, p)
		return res, SourceLocal, err
	}
}

func (g *Guard) reportRedis(up bool) {
	if g.OnRedis != nil {
		g.OnRedis(up)
	}
}

// ipv6ClientBits is the network an IPv6 client is limited by. Providers hand out at
// least a /64, so limiting single addresses would give each client 2^64 budgets.
const ipv6ClientBits = 64

func clientNetwork(ip netip.Addr) string {
	if ip.Is6() && !ip.Is4In6() {
		if p, err := ip.WithZone("").Prefix(ipv6ClientBits); err == nil {
			return p.String()
		}
	}
	return ip.String()
}

// BucketKey builds the Redis key for a request: the policy, optionally the route,
// and the caller's identity. Long identities are hashed to bound key size.
func BucketKey(p Policy, route string, info *middleware.Info) string {
	identity := "ip:" + clientNetwork(info.ClientIP)
	if p.Key == config.KeySubject && info.Subject != "" {
		// The method keeps a JWT subject and an API key ID with the same name apart.
		identity = "sub:" + info.AuthMethod + ":" + info.Subject
	}
	if len(identity) > 96 {
		sum := sha256.Sum256([]byte(identity))
		identity = "h:" + hex.EncodeToString(sum[:16])
	}
	key := "gw:rl:" + p.Name + ":"
	if p.PerRoute {
		key += route + ":"
	}
	return key + identity
}

func ceilSeconds(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return int64(math.Ceil(d.Seconds()))
}
