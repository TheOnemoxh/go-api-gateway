// Package gateway assembles routing, balancing, health checking and proxying from a config.
package gateway

import (
	"context"
	"log/slog"
	"net/http"
	"sync"

	"github.com/TheOnemoxh/go-api-gateway/internal/balancer"
	"github.com/TheOnemoxh/go-api-gateway/internal/clientip"
	"github.com/TheOnemoxh/go-api-gateway/internal/config"
	"github.com/TheOnemoxh/go-api-gateway/internal/health"
	"github.com/TheOnemoxh/go-api-gateway/internal/middleware"
	"github.com/TheOnemoxh/go-api-gateway/internal/proxy"
	"github.com/TheOnemoxh/go-api-gateway/internal/router"
)

// Gateway is a running instance built from one configuration.
type Gateway struct {
	cfg      *config.Config
	logger   *slog.Logger
	pools    map[string]*balancer.Pool
	router   *router.Router
	handler  http.Handler
	checkers []*health.Checker
}

// Options are optional dependencies, mainly for tests.
type Options struct {
	Transport http.RoundTripper
	Clock     balancer.Clock
}

// New builds a gateway from a validated config.
func New(cfg *config.Config, logger *slog.Logger, opts Options) *Gateway {
	g := &Gateway{cfg: cfg, logger: logger, pools: make(map[string]*balancer.Pool, len(cfg.Upstreams))}
	for _, u := range cfg.Upstreams {
		pool := balancer.NewPool(u, opts.Clock)
		g.pools[u.Name] = pool
		if u.HealthCheck != nil {
			g.checkers = append(g.checkers, health.NewChecker(pool, *u.HealthCheck, nil, logger, nil))
		}
	}
	g.router = router.New(cfg.Routes)
	resolver := clientip.New(cfg.Server.TrustedPrefixes)
	p := proxy.New(proxy.Options{
		Router:    g.router,
		Pools:     g.pools,
		Resolver:  resolver,
		Logger:    logger,
		Transport: opts.Transport,
	})
	g.handler = middleware.Chain(p,
		middleware.RequestInfo(resolver.ClientIP),
		middleware.AccessLog(logger),
		middleware.Recover(logger),
	)
	return g
}

// Handler returns the public HTTP handler.
func (g *Gateway) Handler() http.Handler { return g.handler }

// Pools returns the upstream pools by name.
func (g *Gateway) Pools() map[string]*balancer.Pool { return g.pools }

// Router returns the compiled router.
func (g *Gateway) Router() *router.Router { return g.router }

// RunHealthChecks probes upstreams until ctx is cancelled.
func (g *Gateway) RunHealthChecks(ctx context.Context) {
	var wg sync.WaitGroup
	for _, c := range g.checkers {
		wg.Go(func() { c.Run(ctx) })
	}
	wg.Wait()
}
