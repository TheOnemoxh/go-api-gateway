// Command gateway runs the API gateway.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/TheOnemoxh/go-api-gateway/internal/auth"
	"github.com/TheOnemoxh/go-api-gateway/internal/config"
	"github.com/TheOnemoxh/go-api-gateway/internal/gateway"
	"github.com/TheOnemoxh/go-api-gateway/internal/telemetry"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "gateway:", err)
		os.Exit(1)
	}
}

func run() error {
	configPath := flag.String("config", "configs/gateway.yaml", "path to the YAML configuration")
	logLevel := flag.String("log-level", "info", "debug, info, warn or error")
	validate := flag.Bool("validate", false, "validate the configuration and exit")
	showVersion := flag.Bool("version", false, "print the version and exit")
	hashKey := flag.Bool("hash-api-key", false, "read an API key from stdin and print the sha256 to put in the config")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return nil
	}
	if *hashKey {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		key := strings.TrimRight(line, "\r\n")
		if key == "" {
			return errors.New("no API key on stdin")
		}
		fmt.Println(auth.HashKey(key))
		return nil
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		return fmt.Errorf("invalid -log-level: %w", err)
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	if *validate {
		fmt.Println("configuration is valid")
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	tracer, err := telemetry.NewTracer(ctx, cfg.Tracing, version)
	if err != nil {
		return err
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := tracer.Shutdown(shutdownCtx); err != nil {
			logger.Warn("flushing traces", slog.Any("error", err))
		}
	}()

	logger.Info("starting gateway",
		slog.String("version", version),
		slog.Int("routes", len(cfg.Routes)),
		slog.Int("upstreams", len(cfg.Upstreams)),
		slog.Bool("tracing", cfg.Tracing.Enabled))
	metrics := telemetry.NewMetrics()
	metrics.SetBuildInfo(version)
	rl, err := gateway.NewReloader(cfg, func() (*config.Config, error) { return config.Load(*configPath) },
		logger, gateway.Options{Metrics: metrics, Tracer: tracer})
	if err != nil {
		return err
	}
	go reloadOnSIGHUP(ctx, rl, logger)
	return gateway.NewServer(rl, cfg.Server, logger).Run(ctx)
}

// reloadOnSIGHUP reloads the configuration file each time the process gets SIGHUP.
func reloadOnSIGHUP(ctx context.Context, rl *gateway.Reloader, logger *slog.Logger) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
			logger.Info("SIGHUP received, reloading configuration")
			_ = rl.Reload(ctx) // failures are logged and counted by the reloader
		}
	}
}
