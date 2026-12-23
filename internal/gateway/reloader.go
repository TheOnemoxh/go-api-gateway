package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TheOnemoxh/go-api-gateway/internal/config"
	"github.com/TheOnemoxh/go-api-gateway/internal/proxy"
	"github.com/TheOnemoxh/go-api-gateway/internal/telemetry"
)

// Reloader serves traffic through the current Gateway and replaces it atomically
// when the configuration is reloaded. Requests already running keep the gateway
// they started on; new requests see the new one immediately.
type Reloader struct {
	load    func() (*config.Config, error)
	logger  *slog.Logger
	opts    Options
	metrics *telemetry.Metrics
	grace   time.Duration

	current atomic.Pointer[Gateway]

	mu     sync.Mutex // serialises Start, Reload and Close
	bgStop context.CancelFunc
	bgDone chan struct{}
	runCtx context.Context
}

// NewReloader builds the first gateway from cfg. load is called on every reload.
func NewReloader(cfg *config.Config, load func() (*config.Config, error), logger *slog.Logger, opts Options) (*Reloader, error) {
	if opts.Metrics == nil {
		opts.Metrics = telemetry.NewMetrics()
	}
	if opts.Transport == nil {
		opts.Transport = proxy.NewTransport() // shared, so a reload keeps warm connections
	}
	gw, err := New(cfg, logger, opts)
	if err != nil {
		return nil, err
	}
	r := &Reloader{load: load, logger: logger, opts: opts, metrics: opts.Metrics, grace: cfg.Server.ShutdownTimeout.Std()}
	r.current.Store(gw)
	opts.Metrics.RegisterTargets(func() []telemetry.TargetState { return r.Current().TargetStates() })
	return r, nil
}

// Current returns the gateway serving new requests.
func (r *Reloader) Current() *Gateway { return r.current.Load() }

// Metrics returns the shared metrics.
func (r *Reloader) Metrics() *telemetry.Metrics { return r.metrics }

// ServeHTTP routes the request through the current gateway.
func (r *Reloader) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.current.Load().Handler().ServeHTTP(w, req)
}

// Start loads keys and starts background work (health checks, JWKS refresh) for
// the current gateway. ctx bounds the startup work only.
func (r *Reloader) Start(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.runCtx = context.WithoutCancel(ctx)
	gw := r.Current()
	if err := gw.Start(ctx); err != nil {
		// Not fatal: other routes work, and the background refresh keeps trying.
		r.metrics.JWKSKeys.WithLabelValues().Set(0)
		r.logger.Warn("JWT routes will answer 401 until keys load", slog.Any("error", err))
	}
	r.runLocked(gw)
}

// runLocked starts gw's background work.
func (r *Reloader) runLocked(gw *Gateway) {
	bgCtx, stop := context.WithCancel(r.runCtx)
	done := make(chan struct{})
	go func() { gw.RunBackground(bgCtx); close(done) }()
	r.bgStop, r.bgDone = stop, done
}

// Reload reads the configuration again and swaps in a new gateway. On any error the
// running gateway is kept. Listener settings cannot change without a restart.
func (r *Reloader) Reload(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	err := r.reloadLocked(ctx)
	result := "success"
	if err != nil {
		result = "failure"
		r.logger.Error("config reload failed, keeping the running config", slog.Any("error", err))
	}
	r.metrics.ConfigReloads.WithLabelValues(result).Inc()
	return err
}

func (r *Reloader) reloadLocked(ctx context.Context) error {
	if r.runCtx == nil {
		return errors.New("reloader not started")
	}
	cfg, err := r.load()
	if err != nil {
		return err
	}
	old := r.Current()
	if !sameListeners(old.Config().Server, cfg.Server) {
		return fmt.Errorf("server listen addresses and timeouts cannot change on reload; restart instead")
	}
	opts := r.opts
	opts.prev = old
	gw, err := New(cfg, r.logger, opts)
	if err != nil {
		return err
	}
	// Keys are loaded before traffic moves. A new key source that does not answer must
	// not replace one that works.
	if err := gw.Start(ctx); err != nil {
		if gw.redis != nil && gw.redis != r.opts.Redis {
			_ = gw.Close()
		}
		return err
	}

	oldStop, oldDone := r.bgStop, r.bgDone
	r.runLocked(gw)
	r.current.Store(gw)
	for name := range old.breakers {
		if gw.breakers[name] == nil {
			r.metrics.ForgetUpstream(name)
		}
	}
	r.logger.Info("config reloaded",
		slog.Int("routes", len(cfg.Routes)), slog.Int("upstreams", len(cfg.Upstreams)))

	// Stop the old gateway's background work now and release its connections once
	// the requests it is still serving have had time to finish.
	if oldStop != nil {
		oldStop()
		<-oldDone
	}
	time.AfterFunc(r.grace, func() {
		if err := old.Close(); err != nil {
			r.logger.Warn("closing previous gateway", slog.Any("error", err))
		}
	})
	return nil
}

// sameListeners compares the server settings that are bound at startup.
func sameListeners(a, b config.Server) bool {
	a.TrustedProxies, b.TrustedProxies = nil, nil
	a.TrustedPrefixes, b.TrustedPrefixes = nil, nil
	return reflect.DeepEqual(a, b)
}

// Close stops background work and releases connections.
func (r *Reloader) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.bgStop != nil {
		r.bgStop()
		<-r.bgDone
	}
	return r.Current().Close()
}
