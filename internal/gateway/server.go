package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TheOnemoxh/go-api-gateway/internal/config"
)

// Server runs the public listener and the admin listener with graceful shutdown.
type Server struct {
	gw       *Gateway
	cfg      config.Server
	logger   *slog.Logger
	draining atomic.Bool

	public *http.Server
	admin  *http.Server
}

// NewServer wires the gateway into HTTP servers with the configured limits.
func NewServer(gw *Gateway, cfg config.Server, logger *slog.Logger) *Server {
	s := &Server{gw: gw, cfg: cfg, logger: logger}
	errLog := slog.NewLogLogger(logger.Handler(), slog.LevelWarn)
	s.public = &http.Server{
		Addr:              cfg.Listen,
		Handler:           gw.Handler(),
		ReadHeaderTimeout: cfg.ReadHeaderTimeout.Std(),
		ReadTimeout:       cfg.ReadTimeout.Std(),
		WriteTimeout:      cfg.WriteTimeout.Std(),
		IdleTimeout:       cfg.IdleTimeout.Std(),
		MaxHeaderBytes:    cfg.MaxHeaderBytes,
		ErrorLog:          errLog,
	}
	s.admin = &http.Server{
		Addr:              cfg.AdminListen,
		Handler:           s.adminMux(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		ErrorLog:          errLog,
	}
	return s
}

func (s *Server) adminMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if s.draining.Load() {
			http.Error(w, "draining", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ready\n"))
	})
	return mux
}

// Run serves until ctx is cancelled, then drains in-flight requests within the
// shutdown timeout. Listeners are opened before Run returns any startup error.
func (s *Server) Run(ctx context.Context) error {
	var lc net.ListenConfig
	pubLn, err := lc.Listen(ctx, "tcp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.cfg.Listen, err)
	}
	admLn, err := lc.Listen(ctx, "tcp", s.cfg.AdminListen)
	if err != nil {
		_ = pubLn.Close()
		return fmt.Errorf("listen %s: %w", s.cfg.AdminListen, err)
	}
	return s.Serve(ctx, pubLn, admLn)
}

// Serve is Run with listeners supplied by the caller.
func (s *Server) Serve(ctx context.Context, pubLn, admLn net.Listener) error {
	s.gw.Start(ctx)
	bgCtx, stopBG := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { s.gw.RunBackground(bgCtx) })
	defer func() { stopBG(); wg.Wait() }()

	errc := make(chan error, 2)
	serve := func(srv *http.Server, ln net.Listener, name string) {
		s.logger.Info("listening", slog.String("server", name), slog.String("addr", ln.Addr().String()))
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- fmt.Errorf("%s server: %w", name, err)
		}
	}
	go serve(s.public, pubLn, "public")
	go serve(s.admin, admLn, "admin")

	select {
	case err := <-errc:
		_ = s.public.Close()
		_ = s.admin.Close()
		return err
	case <-ctx.Done():
	}

	s.logger.Info("shutting down", slog.Duration("timeout", s.cfg.ShutdownTimeout.Std()))
	s.draining.Store(true)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), s.cfg.ShutdownTimeout.Std())
	defer cancel()
	err := errors.Join(s.public.Shutdown(shutdownCtx), s.admin.Shutdown(shutdownCtx))
	if err != nil {
		return fmt.Errorf("graceful shutdown: %w", err)
	}
	s.logger.Info("stopped cleanly")
	return nil
}
