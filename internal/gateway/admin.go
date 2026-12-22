package gateway

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"
)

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
	mux.Handle("GET /metrics", s.rl.Metrics().Handler())
	mux.Handle("GET /admin/routes", s.requireToken(http.HandlerFunc(s.adminRoutes)))
	mux.Handle("GET /admin/upstreams", s.requireToken(http.HandlerFunc(s.adminUpstreams)))
	mux.Handle("POST /admin/reload", s.requireToken(http.HandlerFunc(s.adminReload)))
	return mux
}

// requireToken guards the admin API with a bearer token compared in constant time.
// Without a configured token the API answers 404, as if it did not exist.
func (s *Server) requireToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.adminToken == "" {
			http.NotFound(w, r)
			return
		}
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(s.adminToken)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="admin"`)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

type routeView struct {
	Name        string   `json:"name"`
	Host        string   `json:"host,omitempty"`
	PathPrefix  string   `json:"path_prefix"`
	Methods     []string `json:"methods,omitempty"`
	Upstream    string   `json:"upstream"`
	Auth        string   `json:"auth"`
	RateLimit   string   `json:"rate_limit,omitempty"`
	Timeout     string   `json:"timeout"`
	Retries     int      `json:"retries"`
	StripPrefix bool     `json:"strip_prefix,omitempty"`
}

func (s *Server) adminRoutes(w http.ResponseWriter, _ *http.Request) {
	cfg := s.rl.Current().Config()
	out := make([]routeView, 0, len(cfg.Routes))
	for _, r := range cfg.Routes {
		v := routeView{
			Name: r.Name, Host: r.Host, PathPrefix: r.PathPrefix, Methods: r.Methods,
			Upstream: r.Upstream, Auth: r.Auth, RateLimit: r.RateLimit,
			Timeout: r.Timeout.Std().String(), StripPrefix: r.StripPrefix,
		}
		if r.Retries != nil {
			v.Retries = r.Retries.Attempts
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"routes": out})
}

type targetView struct {
	URL      string `json:"url"`
	Weight   int    `json:"weight"`
	Healthy  bool   `json:"healthy"`
	Ejected  bool   `json:"ejected"`
	InFlight int64  `json:"in_flight"`
}

type breakerView struct {
	State    string `json:"state"`
	Calls    int    `json:"window_calls"`
	Failures int    `json:"window_failures"`
}

type upstreamView struct {
	Name     string       `json:"name"`
	Balancer string       `json:"balancer"`
	Breaker  *breakerView `json:"circuit_breaker,omitempty"`
	Targets  []targetView `json:"targets"`
}

func (s *Server) adminUpstreams(w http.ResponseWriter, _ *http.Request) {
	gw := s.rl.Current()
	cfg := gw.Config()
	out := make([]upstreamView, 0, len(cfg.Upstreams))
	for _, u := range cfg.Upstreams {
		v := upstreamView{Name: u.Name, Balancer: u.Balancer, Targets: []targetView{}}
		if b := gw.Breakers()[u.Name]; b != nil {
			total, failures := b.Counts()
			v.Breaker = &breakerView{State: b.State().String(), Calls: total, Failures: failures}
		}
		for _, t := range gw.Pools()[u.Name].Targets() {
			v.Targets = append(v.Targets, targetView{
				URL: t.URL.String(), Weight: t.Weight,
				Healthy: t.Healthy(), Ejected: t.Ejected(), InFlight: t.InFlight(),
			})
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	writeJSON(w, http.StatusOK, map[string]any{"upstreams": out})
}

func (s *Server) adminReload(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := s.rl.Reload(ctx); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		return
	}
	cfg := s.rl.Current().Config()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "reloaded", "routes": len(cfg.Routes), "upstreams": len(cfg.Upstreams),
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
