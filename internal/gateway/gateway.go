// Package gateway assembles routing, balancing, health checking, authentication,
// rate limiting and proxying from a config.
package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/TheOnemoxh/go-api-gateway/internal/auth"
	"github.com/TheOnemoxh/go-api-gateway/internal/balancer"
	"github.com/TheOnemoxh/go-api-gateway/internal/breaker"
	"github.com/TheOnemoxh/go-api-gateway/internal/clientip"
	"github.com/TheOnemoxh/go-api-gateway/internal/config"
	"github.com/TheOnemoxh/go-api-gateway/internal/health"
	"github.com/TheOnemoxh/go-api-gateway/internal/middleware"
	"github.com/TheOnemoxh/go-api-gateway/internal/proxy"
	"github.com/TheOnemoxh/go-api-gateway/internal/ratelimit"
	"github.com/TheOnemoxh/go-api-gateway/internal/retry"
	"github.com/TheOnemoxh/go-api-gateway/internal/router"
	"github.com/TheOnemoxh/go-api-gateway/internal/telemetry"
)

// Gateway is a running instance built from one configuration.
type Gateway struct {
	cfg      *config.Config
	logger   *slog.Logger
	pools    map[string]*balancer.Pool
	breakers map[string]*breaker.Breaker
	router   *router.Router
	handler  http.Handler
	checkers []*health.Checker
	keySet   *auth.KeySet
	metrics  *telemetry.Metrics
	local    *ratelimit.LocalLimiter
	redis    *redis.Client
}

// Options are optional dependencies, mainly for tests.
type Options struct {
	Transport http.RoundTripper
	Clock     balancer.Clock
	// Redis overrides the client built from rate_limit.redis.
	Redis *redis.Client
	// Metrics and Tracer are shared across reloads. Nil values get private defaults.
	Metrics *telemetry.Metrics
	Tracer  *telemetry.Tracer

	// prev is the gateway being replaced by a reload. Signing keys, target health,
	// breaker state and local buckets carry over from it where the config still matches.
	prev *Gateway
}

// New builds a gateway from a validated config.
func New(cfg *config.Config, logger *slog.Logger, opts Options) (*Gateway, error) {
	if opts.Metrics == nil {
		opts.Metrics = telemetry.NewMetrics()
	}
	if opts.Tracer == nil {
		opts.Tracer, _ = telemetry.NewTracer(context.Background(), config.Tracing{}, "") // disabled: cannot fail
	}
	g := &Gateway{
		cfg: cfg, logger: logger, metrics: opts.Metrics,
		pools:    make(map[string]*balancer.Pool, len(cfg.Upstreams)),
		breakers: map[string]*breaker.Breaker{},
	}
	upstreams := make(map[string]*proxy.Upstream, len(cfg.Upstreams))
	for _, u := range cfg.Upstreams {
		pool := balancer.NewPool(u, opts.Clock)
		g.pools[u.Name] = pool
		if opts.prev != nil && opts.prev.pools[u.Name] != nil {
			pool.Inherit(opts.prev.pools[u.Name], u.HealthCheck != nil)
		}
		up := &proxy.Upstream{Pool: pool, Budget: newBudget(u.RetryBudget), MaxInFlight: int64(u.MaxInFlight)}
		if cb := u.CircuitBreaker; cb != nil {
			settings := breaker.Settings{
				Window: cb.Window.Std(), Buckets: cb.Buckets, MinRequests: cb.MinRequests,
				FailureRatio: cb.FailureRatio, SlowCallDuration: cb.SlowCallDuration.Std(),
				OpenTimeout: cb.OpenTimeout.Std(), HalfOpenProbes: cb.HalfOpenProbes,
			}
			if opts.prev != nil {
				up.Breaker = opts.prev.breakers[u.Name]
			}
			if up.Breaker == nil || up.Breaker.Settings() != settings {
				up.Breaker = breaker.New(u.Name, settings, nil, g.logBreaker)
			}
			g.breakers[u.Name] = up.Breaker
			opts.Metrics.BreakerState.WithLabelValues(u.Name).Set(float64(up.Breaker.State()))
		}
		upstreams[u.Name] = up
		if u.HealthCheck != nil {
			g.checkers = append(g.checkers, health.NewChecker(pool, *u.HealthCheck, nil, logger, func(upstream string, t *balancer.Target, healthy bool) {
				opts.Metrics.ObserveHealthChange(upstream, t.URL.Host, healthy)
			}))
		}
	}
	g.router = router.New(cfg.Routes)

	authn := g.buildAuth(opts.prev)
	guard, policies, err := g.buildRateLimit(opts)
	if err != nil {
		return nil, err
	}

	resolver := clientip.New(cfg.Server.TrustedPrefixes)
	p := proxy.New(proxy.Options{
		Router:    g.router,
		Upstreams: upstreams,
		Resolver:  resolver,
		Logger:    logger,
		Transport: opts.Transport,
		Tracer:    opts.Tracer,
		OnAttempt: opts.Metrics.ObserveAttempt,
		OnReject: func(upstream, reason string) {
			opts.Metrics.UpstreamRejected.WithLabelValues(upstream, reason).Inc()
		},
		RouteMiddleware: func(r *router.Route) []middleware.Middleware {
			var mws []middleware.Middleware
			if r.PreAuthRateLimit != "" {
				mws = append(mws, guard.Middleware(r.Name, policies[r.PreAuthRateLimit]))
			}
			mws = append(mws, authn.Middleware(r.Route))
			if r.RateLimit != "" {
				mws = append(mws, guard.Middleware(r.Name, policies[r.RateLimit]))
			}
			return mws
		},
	})
	fromProxy := func(r *http.Request) bool { return resolver.IsTrusted(clientip.RemoteAddr(r)) }
	routeOf := func(r *http.Request) string { return middleware.InfoFrom(r.Context()).Route }
	g.handler = middleware.Chain(p,
		middleware.RequestInfo(resolver.ClientIP),
		func(next http.Handler) http.Handler { return opts.Tracer.Middleware(fromProxy, routeOf, next) },
		func(next http.Handler) http.Handler { return opts.Metrics.Middleware(routeOf, next) },
		middleware.AccessLog(logger),
		middleware.Recover(logger),
	)
	opts.prev = nil // the closures above keep opts alive; do not chain old gateways to it
	return g, nil
}

func newBudget(c config.RetryBudget) *retry.Budget {
	ratio, floor := 0.0, 0
	if c.Ratio != nil {
		ratio = *c.Ratio
	}
	if c.MinPerSecond != nil {
		floor = *c.MinPerSecond
	}
	return retry.NewBudget(ratio, floor, nil)
}

func (g *Gateway) buildAuth(prev *Gateway) *auth.Authenticator {
	var jv *auth.JWTVerifier
	if j := g.cfg.Auth.JWT; j != nil {
		switch {
		case prev != nil && prev.keySet != nil && sameKeySource(prev.cfg.Auth.JWT, j):
			g.keySet = prev.keySet // still holds working keys if the source is down right now
		case j.JWKSURL != "":
			g.keySet = auth.NewRemoteKeySet(j.JWKSURL, nil, g.logger)
			g.keySet.OnLoad = g.metrics.ObserveJWKS
		default:
			g.keySet = auth.NewFileKeySet(j.JWKSFile, g.logger)
			g.keySet.OnLoad = g.metrics.ObserveJWKS
		}
		jv = auth.NewJWTVerifier(*j, g.keySet)
	}
	var keys *auth.APIKeys
	if len(g.cfg.Auth.APIKeys) > 0 {
		keys = auth.NewAPIKeys(g.cfg.Auth.APIKeys)
	}
	return auth.NewAuthenticator(jv, keys, g.logger, g.metrics.ObserveAuthFailure)
}

func sameKeySource(a, b *config.JWT) bool {
	return a.JWKSURL == b.JWKSURL && a.JWKSFile == b.JWKSFile
}

func (g *Gateway) buildRateLimit(o Options) (*ratelimit.Guard, map[string]ratelimit.Policy, error) {
	policies := make(map[string]ratelimit.Policy, len(g.cfg.RateLimit.Policies))
	for _, pc := range g.cfg.RateLimit.Policies {
		policies[pc.Name] = ratelimit.NewPolicy(pc)
	}
	if o.prev != nil {
		g.local = o.prev.local
	} else {
		g.local = ratelimit.NewLocalLimiter(nil)
	}
	var shared ratelimit.Limiter
	rc := g.cfg.RateLimit.Redis
	switch {
	case o.Redis != nil:
		g.redis = o.Redis
	case rc != nil:
		opts := &redis.Options{
			Addr:         rc.Addr,
			Username:     rc.Username,
			DB:           rc.DB,
			DialTimeout:  time.Second,
			ReadTimeout:  rc.Timeout.Std(),
			WriteTimeout: rc.Timeout.Std(),
			PoolSize:     rc.PoolSize,
			MaxRetries:   -1, // the guard falls back instead of retrying on the hot path
		}
		if rc.PasswordEnv != "" {
			pw, ok := os.LookupEnv(rc.PasswordEnv)
			if !ok {
				return nil, nil, fmt.Errorf("rate_limit.redis: environment variable %s is not set", rc.PasswordEnv)
			}
			opts.Password = pw
		}
		if rc.TLS {
			opts.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		g.redis = redis.NewClient(opts)
	case len(policies) > 0:
		g.logger.Warn("rate_limit.redis is not configured: limits are per instance")
	}
	if g.redis != nil {
		timeout := 50 * time.Millisecond
		if rc != nil {
			timeout = rc.Timeout.Std()
		}
		shared = ratelimit.NewRedisLimiter(g.redis, timeout)
	}
	guard := ratelimit.NewGuard(shared, g.local, g.logger, o.Metrics.ObserveRateLimit)
	guard.OnRedis = o.Metrics.SetRedisUp
	return guard, policies, nil
}

func (g *Gateway) logBreaker(name string, from, to breaker.State) {
	g.metrics.SetBreakerState(name, int(to), to.String())
	level := slog.LevelInfo
	if to == breaker.Open {
		level = slog.LevelWarn
	}
	g.logger.Log(context.Background(), level, "circuit breaker state changed",
		slog.String("upstream", name), slog.String("from", from.String()), slog.String("to", to.String()))
}

// Breakers returns the circuit breakers by upstream name.
func (g *Gateway) Breakers() map[string]*breaker.Breaker { return g.breakers }

// Config returns the configuration this gateway was built from.
func (g *Gateway) Config() *config.Config { return g.cfg }

// TargetStates reports every target's health and load, for metrics and the admin API.
func (g *Gateway) TargetStates() []telemetry.TargetState {
	var out []telemetry.TargetState
	for _, u := range g.cfg.Upstreams {
		for _, t := range g.pools[u.Name].Targets() {
			out = append(out, telemetry.TargetState{
				Upstream: u.Name, Target: t.URL.Host, Healthy: t.Healthy(), InFlight: t.InFlight(),
			})
		}
	}
	return out
}

// Handler returns the public HTTP handler.
func (g *Gateway) Handler() http.Handler { return g.handler }

// Pools returns the upstream pools by name.
func (g *Gateway) Pools() map[string]*balancer.Pool { return g.pools }

// Router returns the compiled router.
func (g *Gateway) Router() *router.Router { return g.router }

// Start does the work that needs the network before serving: the first JWKS fetch.
// It fails only when that leaves no signing keys at all, so every JWT would be refused.
func (g *Gateway) Start(ctx context.Context) error {
	if g.keySet == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := g.keySet.Refresh(ctx); err != nil {
		if g.keySet.Len() == 0 {
			return fmt.Errorf("no signing keys: %w", err)
		}
		g.logger.Warn("jwks load failed, keeping the keys already loaded", slog.Any("error", err))
	}
	return nil
}

// RunBackground runs health checks, JWKS refreshes and limiter cleanup until ctx is cancelled.
func (g *Gateway) RunBackground(ctx context.Context) {
	var wg sync.WaitGroup
	for _, c := range g.checkers {
		wg.Go(func() { c.Run(ctx) })
	}
	if g.keySet != nil {
		wg.Go(func() { g.keySet.Run(ctx, g.cfg.Auth.JWT.RefreshInterval.Std()) })
	}
	if g.local != nil {
		wg.Go(func() { g.local.RunSweeper(ctx, time.Minute) })
	}
	wg.Wait()
}

// Close releases connections held by the gateway.
func (g *Gateway) Close() error {
	if g.redis != nil {
		if err := g.redis.Close(); err != nil && !errors.Is(err, redis.ErrClosed) {
			return err
		}
	}
	return nil
}
