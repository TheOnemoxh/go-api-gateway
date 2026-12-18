// Command mockupstream is a small HTTP service used by the demo and the end-to-end
// tests. It echoes requests as JSON and can be told, at runtime, to add latency,
// fail a share of requests or fail its health check, so the gateway's balancing,
// retries and circuit breaker can be watched reacting.
//
// The fault API listens on its own port so it is never reachable through the gateway:
//
//	curl -X PUT localhost:9091/fault -d '{"error_rate":0.5,"status":503,"latency":"200ms"}'
//	curl -X DELETE localhost:9091/fault
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// Fault describes the misbehaviour currently injected.
type Fault struct {
	ErrorRate float64       `json:"error_rate"`
	Status    int           `json:"status"`
	Latency   time.Duration `json:"-"`
	Jitter    time.Duration `json:"-"`
	Unhealthy bool          `json:"unhealthy"`
}

type faultJSON struct {
	ErrorRate float64 `json:"error_rate"`
	Status    int     `json:"status"`
	Latency   string  `json:"latency"`
	Jitter    string  `json:"jitter"`
	Unhealthy bool    `json:"unhealthy"`
}

// MarshalJSON renders durations as strings such as "200ms".
func (f Fault) MarshalJSON() ([]byte, error) {
	return json.Marshal(faultJSON{f.ErrorRate, f.Status, f.Latency.String(), f.Jitter.String(), f.Unhealthy})
}

// UnmarshalJSON parses durations from strings such as "200ms".
func (f *Fault) UnmarshalJSON(b []byte) error {
	var j faultJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return err
	}
	parse := func(s string) (time.Duration, error) {
		if s == "" {
			return 0, nil
		}
		return time.ParseDuration(s)
	}
	lat, err := parse(j.Latency)
	if err != nil {
		return fmt.Errorf("latency: %w", err)
	}
	jit, err := parse(j.Jitter)
	if err != nil {
		return fmt.Errorf("jitter: %w", err)
	}
	*f = Fault{ErrorRate: j.ErrorRate, Status: j.Status, Latency: lat, Jitter: jit, Unhealthy: j.Unhealthy}
	return nil
}

func (f Fault) validate() error {
	switch {
	case f.ErrorRate < 0 || f.ErrorRate > 1:
		return errors.New("error_rate must be in [0, 1]")
	case f.Status != 0 && (f.Status < 400 || f.Status > 599):
		return errors.New("status must be a 4xx or 5xx code")
	case f.Latency < 0 || f.Latency > time.Minute || f.Jitter < 0 || f.Jitter > time.Minute:
		return errors.New("latency and jitter must be between 0 and 1m")
	}
	return nil
}

// Service holds the instance name and the current fault.
type Service struct {
	name string
	mu   sync.RWMutex
	f    Fault
}

func (s *Service) fault() Fault {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.f
}

// Public is the handler the gateway proxies to.
func (s *Service) Public() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		if s.fault().Unhealthy {
			http.Error(w, "unhealthy", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/", s.echo)
	return mux
}

func (s *Service) echo(w http.ResponseWriter, r *http.Request) {
	f := s.fault()
	if d := f.Latency + jitter(f.Jitter); d > 0 {
		select {
		case <-time.After(d):
		case <-r.Context().Done():
			return
		}
	}
	if f.ErrorRate > 0 && rand.Float64() < f.ErrorRate { //nolint:gosec // fault injection, not security
		status := f.Status
		if status == 0 {
			status = http.StatusInternalServerError
		}
		http.Error(w, "injected failure", status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"instance":   s.name,
		"method":     r.Method,
		"path":       r.URL.Path,
		"query":      r.URL.RawQuery,
		"request_id": r.Header.Get("X-Request-ID"),
		"subject":    r.Header.Get("X-Auth-Subject"),
		"time":       time.Now().UTC().Format(time.RFC3339Nano),
	})
}

func jitter(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	return rand.N(max) //nolint:gosec // fault injection, not security
}

// Admin is the fault-injection API.
func (s *Service) Admin() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /fault", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, s.fault())
	})
	mux.HandleFunc("PUT /fault", func(w http.ResponseWriter, r *http.Request) {
		var f Fault
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&f); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := f.validate(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.f = f
		s.mu.Unlock()
		slog.Info("fault set", slog.String("instance", s.name), slog.Any("fault", f))
		writeJSON(w, http.StatusOK, f)
	})
	mux.HandleFunc("DELETE /fault", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		s.f = Fault{}
		s.mu.Unlock()
		slog.Info("fault cleared", slog.String("instance", s.name))
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	if err := run(); err != nil {
		slog.Error("mock upstream failed", slog.Any("error", err))
		os.Exit(1)
	}
}

func run() error {
	host, _ := os.Hostname()
	addr := flag.String("addr", ":8081", "public listen address")
	adminAddr := flag.String("admin-addr", ":9091", "fault API listen address")
	name := flag.String("name", host, "instance name reported in responses")
	flag.Parse()
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))

	svc := &Service{name: *name}
	public := &http.Server{Addr: *addr, Handler: svc.Public(), ReadHeaderTimeout: 5 * time.Second}
	admin := &http.Server{Addr: *adminAddr, Handler: svc.Admin(), ReadHeaderTimeout: 5 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 2)
	for _, srv := range []*http.Server{public, admin} {
		go func() {
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}()
	}
	slog.Info("mock upstream listening", slog.String("name", *name), slog.String("addr", *addr), slog.String("admin", *adminAddr))
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return errors.Join(public.Shutdown(shutdown), admin.Shutdown(shutdown))
}
