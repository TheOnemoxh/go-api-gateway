// Package health actively probes upstream targets and flips their health state.
package health

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/TheOnemoxh/go-api-gateway/internal/balancer"
	"github.com/TheOnemoxh/go-api-gateway/internal/config"
)

// Observer is notified when a target changes state. It may be nil.
type Observer func(upstream string, target *balancer.Target, healthy bool)

// Checker probes every target of one pool on a fixed interval.
type Checker struct {
	pool     *balancer.Pool
	cfg      config.HealthCheck
	client   *http.Client
	logger   *slog.Logger
	observer Observer
}

// NewChecker returns a checker for pool. client may be nil.
func NewChecker(pool *balancer.Pool, cfg config.HealthCheck, client *http.Client, logger *slog.Logger, obs Observer) *Checker {
	if client == nil {
		client = &http.Client{
			// Probes must never follow a redirect to somewhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &Checker{pool: pool, cfg: cfg, client: client, logger: logger, observer: obs}
}

// Run probes until ctx is cancelled. Each target is probed by its own goroutine so a
// slow target cannot delay the verdict on the others.
func (c *Checker) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, t := range c.pool.Targets() {
		wg.Go(func() { c.watch(ctx, t) })
	}
	wg.Wait()
}

func (c *Checker) watch(ctx context.Context, t *balancer.Target) {
	ticker := time.NewTicker(c.cfg.Interval.Std())
	defer ticker.Stop()
	var okStreak, failStreak int
	for {
		err := c.Probe(ctx, t)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			okStreak, failStreak = okStreak+1, 0
		} else {
			okStreak, failStreak = 0, failStreak+1
		}
		switch {
		case !t.ActiveHealthy() && okStreak >= c.cfg.HealthyThreshold:
			c.flip(t, true, nil)
		case t.ActiveHealthy() && failStreak >= c.cfg.UnhealthyThreshold:
			c.flip(t, false, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (c *Checker) flip(t *balancer.Target, healthy bool, cause error) {
	t.SetActiveHealthy(healthy)
	level := slog.LevelInfo
	attrs := []slog.Attr{
		slog.String("upstream", c.pool.Name),
		slog.String("target", t.URL.String()),
		slog.Bool("healthy", healthy),
	}
	if cause != nil {
		level = slog.LevelWarn
		attrs = append(attrs, slog.Any("error", cause))
	}
	c.logger.LogAttrs(context.Background(), level, "target health changed", attrs...)
	if c.observer != nil {
		c.observer(c.pool.Name, t, healthy)
	}
}

// Probe sends one health request. It returns nil when the target answered 2xx in time.
func (c *Checker) Probe(ctx context.Context, t *balancer.Target) error {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout.Std())
	defer cancel()
	u := *t.URL
	u.Path = c.cfg.Path
	u.RawQuery = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "go-api-gateway-healthcheck")
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("health check answered %s", resp.Status)
	}
	return nil
}
