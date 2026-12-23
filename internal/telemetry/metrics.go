// Package telemetry holds the gateway's Prometheus metrics and OpenTelemetry tracing.
package telemetry

import (
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/TheOnemoxh/go-api-gateway/internal/middleware"
)

// Metrics are registered once per process and survive configuration reloads. Label
// values come from config (route, upstream, policy names) or small fixed sets, so
// cardinality stays bounded whatever clients send.
type Metrics struct {
	Registry *prometheus.Registry

	Requests         *prometheus.CounterVec
	RequestDuration  *prometheus.HistogramVec
	InFlight         prometheus.Gauge
	UpstreamAttempts *prometheus.CounterVec
	UpstreamDuration *prometheus.HistogramVec
	Retries          *prometheus.CounterVec
	RateLimit        *prometheus.CounterVec
	BreakerState     *prometheus.GaugeVec
	BreakerChanges   *prometheus.CounterVec
	ConfigReloads    *prometheus.CounterVec
	BuildInfo        *prometheus.GaugeVec
	Aborted          *prometheus.CounterVec
	UpstreamRejected *prometheus.CounterVec
	AuthFailures     *prometheus.CounterVec
	HealthChanges    *prometheus.CounterVec
	JWKSKeys         *prometheus.GaugeVec
	JWKSLastSuccess  *prometheus.GaugeVec
	RedisUp          *prometheus.GaugeVec
}

// Latency buckets from 1ms to 10s: gateway overhead lives in the first buckets,
// upstream timeouts in the last.
var latencyBuckets = []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10}

// NewMetrics creates and registers every metric on a fresh registry.
func NewMetrics() *Metrics {
	m := &Metrics{
		Registry: prometheus.NewRegistry(),
		Requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gateway_requests_total",
			Help: "Requests handled, by route, method and status code.",
		}, []string{"route", "method", "code"}),
		RequestDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gateway_request_duration_seconds",
			Help:    "Time from receiving a request to finishing the response, by route.",
			Buckets: latencyBuckets,
		}, []string{"route"}),
		InFlight: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "gateway_requests_in_flight",
			Help: "Requests currently being served.",
		}),
		UpstreamAttempts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gateway_upstream_attempts_total",
			Help: "Tries sent to upstreams, by upstream and result (success, error).",
		}, []string{"upstream", "result"}),
		UpstreamDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gateway_upstream_duration_seconds",
			Help:    "Duration of each try against an upstream.",
			Buckets: latencyBuckets,
		}, []string{"upstream"}),
		Retries: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gateway_retries_total",
			Help: "Retries sent, by upstream.",
		}, []string{"upstream"}),
		RateLimit: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gateway_ratelimit_decisions_total",
			Help: "Rate limit decisions, by policy, route, source (redis, local, fail_open) and decision.",
		}, []string{"policy", "route", "source", "decision"}),
		BreakerState: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gateway_circuit_breaker_state",
			Help: "Circuit breaker state by upstream: 0 closed, 1 open, 2 half-open.",
		}, []string{"upstream"}),
		BreakerChanges: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gateway_circuit_breaker_transitions_total",
			Help: "Circuit breaker state changes, by upstream and new state.",
		}, []string{"upstream", "to"}),
		ConfigReloads: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gateway_config_reloads_total",
			Help: "Configuration reload attempts, by result.",
		}, []string{"result"}),
		BuildInfo: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gateway_build_info",
			Help: "Always 1; the version label tells which build is running.",
		}, []string{"version"}),
		Aborted: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gateway_requests_aborted_total",
			Help: "Requests whose response was cut before the end, by route.",
		}, []string{"route"}),
		UpstreamRejected: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gateway_upstream_rejected_total",
			Help: "Requests refused without calling the upstream, by reason (capacity, circuit_open, no_target).",
		}, []string{"upstream", "reason"}),
		AuthFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gateway_auth_failures_total",
			Help: "Requests rejected by authentication or authorization, by route and reason.",
		}, []string{"route", "reason"}),
		HealthChanges: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gateway_target_health_transitions_total",
			Help: "Active health check verdict changes, by target and new state.",
		}, []string{"upstream", "target", "to"}),
		JWKSKeys: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gateway_jwks_keys",
			Help: "Signing keys currently loaded.",
		}, nil),
		JWKSLastSuccess: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gateway_jwks_last_success_timestamp_seconds",
			Help: "When the signing keys were last loaded, as a Unix time.",
		}, nil),
		RedisUp: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gateway_ratelimit_redis_up",
			Help: "1 while the shared rate limiter answers, 0 while policies run their fallback.",
		}, nil),
	}
	m.Registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.Requests, m.RequestDuration, m.InFlight, m.UpstreamAttempts, m.UpstreamDuration,
		m.Retries, m.RateLimit, m.BreakerState, m.BreakerChanges, m.ConfigReloads, m.BuildInfo,
		m.Aborted, m.UpstreamRejected, m.AuthFailures, m.HealthChanges, m.JWKSKeys, m.JWKSLastSuccess, m.RedisUp,
	)
	return m
}

// SetBuildInfo records the running version.
func (m *Metrics) SetBuildInfo(version string) { m.BuildInfo.WithLabelValues(version).Set(1) }

// TargetState is one upstream target's live state, read at scrape time.
type TargetState struct {
	Upstream string
	Target   string
	Healthy  bool
	InFlight int64
}

// RegisterTargets exports the state of upstream targets, read from fn on every
// scrape so it always reflects the configuration currently loaded.
func (m *Metrics) RegisterTargets(fn func() []TargetState) {
	m.Registry.MustRegister(targetCollector(fn))
}

var (
	targetHealthyDesc = prometheus.NewDesc("gateway_upstream_target_healthy",
		"1 when an upstream target is in rotation, 0 when it is down or ejected.", []string{"upstream", "target"}, nil)
	targetInFlightDesc = prometheus.NewDesc("gateway_upstream_target_in_flight",
		"Requests currently proxied to an upstream target.", []string{"upstream", "target"}, nil)
)

type targetCollector func() []TargetState

func (targetCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- targetHealthyDesc
	ch <- targetInFlightDesc
}

func (fn targetCollector) Collect(ch chan<- prometheus.Metric) {
	for _, t := range fn() {
		healthy := 0.0
		if t.Healthy {
			healthy = 1
		}
		ch <- prometheus.MustNewConstMetric(targetHealthyDesc, prometheus.GaugeValue, healthy, t.Upstream, t.Target)
		ch <- prometheus.MustNewConstMetric(targetInFlightDesc, prometheus.GaugeValue, float64(t.InFlight), t.Upstream, t.Target)
	}
}

// Handler serves the registry in the Prometheus exposition format.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{Registry: m.Registry})
}

// ObserveRequest records one finished request.
func (m *Metrics) ObserveRequest(route, method string, code int, took time.Duration) {
	route = routeLabel(route)
	m.Requests.WithLabelValues(route, normalizeMethod(method), strconv.Itoa(code)).Inc()
	m.RequestDuration.WithLabelValues(route).Observe(took.Seconds())
}

func routeLabel(route string) string {
	if route == "" {
		return "unmatched"
	}
	return route
}

// ObserveAuthFailure records one request rejected by authentication or authorization.
func (m *Metrics) ObserveAuthFailure(route, reason string) {
	m.AuthFailures.WithLabelValues(route, reason).Inc()
}

// ObserveHealthChange records an active health check changing its verdict on a target.
func (m *Metrics) ObserveHealthChange(upstream, target string, healthy bool) {
	to := "unhealthy"
	if healthy {
		to = "healthy"
	}
	m.HealthChanges.WithLabelValues(upstream, target, to).Inc()
}

// ObserveJWKS records a successful key set load.
func (m *Metrics) ObserveJWKS(keys int) {
	m.JWKSKeys.WithLabelValues().Set(float64(keys))
	m.JWKSLastSuccess.WithLabelValues().SetToCurrentTime()
}

// SetRedisUp records whether the shared rate limiter is reachable.
func (m *Metrics) SetRedisUp(up bool) {
	if up {
		m.RedisUp.WithLabelValues().Set(1)
	} else {
		m.RedisUp.WithLabelValues().Set(0)
	}
}

// ForgetUpstream drops the state gauge of an upstream a reload removed, so dashboards
// and alerts do not keep showing its last value. Counters stay, as Prometheus expects.
func (m *Metrics) ForgetUpstream(name string) { m.BreakerState.DeleteLabelValues(name) }

// ObserveAttempt records one try against an upstream.
func (m *Metrics) ObserveAttempt(upstream string, ok, retry bool, took time.Duration) {
	result := "success"
	if !ok {
		result = "error"
	}
	m.UpstreamAttempts.WithLabelValues(upstream, result).Inc()
	m.UpstreamDuration.WithLabelValues(upstream).Observe(took.Seconds())
	if retry {
		m.Retries.WithLabelValues(upstream).Inc()
	}
}

// ObserveRateLimit records one rate limit decision.
func (m *Metrics) ObserveRateLimit(policy, route, source string, allowed bool) {
	decision := "allowed"
	if !allowed {
		decision = "denied"
	}
	m.RateLimit.WithLabelValues(policy, route, source, decision).Inc()
}

// SetBreakerState records a circuit breaker transition. state is 0, 1 or 2.
func (m *Metrics) SetBreakerState(upstream string, state int, name string) {
	m.BreakerState.WithLabelValues(upstream).Set(float64(state))
	m.BreakerChanges.WithLabelValues(upstream, name).Inc()
}

// normalizeMethod keeps the method label to the standard set.
func normalizeMethod(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodOptions, http.MethodConnect, http.MethodTrace:
		return m
	default:
		return "OTHER"
	}
}

// Middleware records request count, duration and in-flight requests. It must run
// inside middleware.RequestInfo so the matched route name is available afterwards.
func (m *Metrics) Middleware(routeOf func(*http.Request) string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		m.InFlight.Inc()
		defer m.InFlight.Dec()
		rec := middleware.NewRecorder(w)
		aborted := true
		defer func() {
			route := routeOf(r)
			m.ObserveRequest(route, r.Method, rec.Status(), time.Since(start))
			if aborted {
				m.Aborted.WithLabelValues(routeLabel(route)).Inc()
			}
		}()
		next.ServeHTTP(rec, r)
		aborted = false
	})
}
