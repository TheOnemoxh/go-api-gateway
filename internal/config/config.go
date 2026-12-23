// Package config loads and validates the gateway's declarative YAML configuration.
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/net/http/httpguts"
)

// Balancer algorithms supported by an upstream.
const (
	BalancerRoundRobin = "round_robin"
	BalancerLeastConn  = "least_conn"
)

// Auth modes a route can require.
const (
	AuthNone   = "none"
	AuthJWT    = "jwt"
	AuthAPIKey = "api_key"
	AuthAny    = "any" // a valid JWT or a valid API key
)

// Rate limit keys and Redis failure modes.
const (
	KeySubject = "subject" // authenticated subject, falling back to client IP
	KeyIP      = "ip"

	OnRedisErrorLocal      = "local"
	OnRedisErrorFailOpen   = "fail_open"
	OnRedisErrorFailClosed = "fail_closed"
)

// Config is the root of the gateway configuration file.
type Config struct {
	Server    Server     `yaml:"server"`
	Tracing   Tracing    `yaml:"tracing"`
	Auth      Auth       `yaml:"auth"`
	RateLimit RateLimit  `yaml:"rate_limit"`
	Upstreams []Upstream `yaml:"upstreams"`
	Routes    []Route    `yaml:"routes"`
}

// Tracing configures OpenTelemetry trace export over OTLP/HTTP.
type Tracing struct {
	Enabled     bool   `yaml:"enabled"`
	Endpoint    string `yaml:"endpoint"`
	ServiceName string `yaml:"service_name"`
	// SampleRatio is the share of new traces kept; nil means 1. Zero is a valid choice.
	SampleRatio *float64 `yaml:"sample_ratio"`
}

// Auth configures the credential verifiers routes can require.
type Auth struct {
	JWT     *JWT     `yaml:"jwt"`
	APIKeys []APIKey `yaml:"api_keys"`
}

// JWT configures bearer token verification against a JSON Web Key Set.
type JWT struct {
	// Exactly one of JWKSURL and JWKSFile must be set.
	JWKSURL  string `yaml:"jwks_url"`
	JWKSFile string `yaml:"jwks_file"`
	// InsecureJWKS allows a plain http jwks_url to a host other than loopback. Whoever
	// controls that network path can forge tokens, so it has to be asked for.
	InsecureJWKS bool `yaml:"insecure_jwks"`
	// AllowAnyAudience accepts tokens the issuer signed for other applications.
	AllowAnyAudience bool `yaml:"allow_any_audience"`

	Issuer          string   `yaml:"issuer"`
	Audience        string   `yaml:"audience"`
	Algorithms      []string `yaml:"algorithms"`
	Leeway          Duration `yaml:"leeway"`
	RefreshInterval Duration `yaml:"refresh_interval"`
}

// APIKey is a client key stored only as the hex SHA-256 of its value.
type APIKey struct {
	ID     string `yaml:"id"`
	SHA256 string `yaml:"sha256"`
	// Scopes and Roles are matched against a route's require section.
	Scopes []string `yaml:"scopes"`
	Roles  []string `yaml:"roles"`
}

// RateLimit holds the shared Redis store and the named policies routes refer to.
type RateLimit struct {
	Redis    *Redis            `yaml:"redis"`
	Policies []RateLimitPolicy `yaml:"policies"`
}

// Redis is the connection used for distributed rate limiting.
type Redis struct {
	Addr        string   `yaml:"addr"`
	Username    string   `yaml:"username"`
	PasswordEnv string   `yaml:"password_env"`
	DB          int      `yaml:"db"`
	TLS         bool     `yaml:"tls"`
	Timeout     Duration `yaml:"timeout"`
	PoolSize    int      `yaml:"pool_size"`
}

// RateLimitPolicy allows Requests per Period with up to Burst requests at once.
type RateLimitPolicy struct {
	Name         string   `yaml:"name"`
	Requests     int      `yaml:"requests"`
	Period       Duration `yaml:"period"`
	Burst        int      `yaml:"burst"`
	Key          string   `yaml:"key"`
	PerRoute     bool     `yaml:"per_route"`
	OnRedisError string   `yaml:"on_redis_error"`
}

// Server holds listener settings and transport limits for the public and admin servers.
type Server struct {
	Listen            string   `yaml:"listen"`
	AdminListen       string   `yaml:"admin_listen"`
	ReadHeaderTimeout Duration `yaml:"read_header_timeout"`
	ReadTimeout       Duration `yaml:"read_timeout"`
	WriteTimeout      Duration `yaml:"write_timeout"`
	IdleTimeout       Duration `yaml:"idle_timeout"`
	ShutdownTimeout   Duration `yaml:"shutdown_timeout"`
	// DrainDelay keeps serving after a stop signal while /readyz already answers 503,
	// so load balancers can take the instance out before its port closes.
	DrainDelay     Duration `yaml:"drain_delay"`
	MaxHeaderBytes int      `yaml:"max_header_bytes"`
	TrustedProxies []string `yaml:"trusted_proxies"`
	// AdminTokenEnv names the environment variable holding the bearer token for the
	// /admin API. Without it the admin API is disabled (health and metrics still work).
	AdminTokenEnv string `yaml:"admin_token_env"`

	// TrustedPrefixes is TrustedProxies parsed during validation.
	TrustedPrefixes []netip.Prefix `yaml:"-"`
}

// Upstream is a named pool of backend targets.
type Upstream struct {
	Name           string          `yaml:"name"`
	Balancer       string          `yaml:"balancer"`
	Targets        []Target        `yaml:"targets"`
	HealthCheck    *HealthCheck    `yaml:"health_check"`
	Passive        Passive         `yaml:"passive"`
	CircuitBreaker *CircuitBreaker `yaml:"circuit_breaker"`
	RetryBudget    RetryBudget     `yaml:"retry_budget"`
	// MaxInFlight caps concurrent requests to the upstream (a bulkhead), so one slow
	// service cannot tie up the whole gateway. Zero means no cap.
	MaxInFlight int `yaml:"max_in_flight"`
}

// CircuitBreaker stops traffic to an upstream whose recent calls mostly fail.
type CircuitBreaker struct {
	Window           Duration `yaml:"window"`
	Buckets          int      `yaml:"buckets"`
	MinRequests      int      `yaml:"min_requests"`
	FailureRatio     float64  `yaml:"failure_ratio"`
	SlowCallDuration Duration `yaml:"slow_call_duration"`
	OpenTimeout      Duration `yaml:"open_timeout"`
	HalfOpenProbes   int      `yaml:"half_open_probes"`
}

// RetryBudget caps retries to an upstream at Ratio of recent requests, with a floor
// of MinPerSecond. Nil means the default; both at zero disable retries.
type RetryBudget struct {
	Ratio        *float64 `yaml:"ratio"`
	MinPerSecond *int     `yaml:"min_per_second"`
}

// Retries configures retrying idempotent requests on another target.
type Retries struct {
	// Attempts is the number of retries after the first try.
	Attempts      int      `yaml:"attempts"`
	Backoff       Duration `yaml:"backoff"`
	MaxBackoff    Duration `yaml:"max_backoff"`
	PerTryTimeout Duration `yaml:"per_try_timeout"`
}

// Target is one backend instance of an upstream.
type Target struct {
	URL    string `yaml:"url"`
	Weight int    `yaml:"weight"`

	// Parsed is URL parsed during validation.
	Parsed *url.URL `yaml:"-"`
}

// HealthCheck configures active probing of every target of an upstream.
type HealthCheck struct {
	Path               string   `yaml:"path"`
	Interval           Duration `yaml:"interval"`
	Timeout            Duration `yaml:"timeout"`
	HealthyThreshold   int      `yaml:"healthy_threshold"`
	UnhealthyThreshold int      `yaml:"unhealthy_threshold"`
}

// Passive configures outlier ejection from live traffic results.
type Passive struct {
	MaxFailures  int      `yaml:"max_failures"`
	EjectionTime Duration `yaml:"ejection_time"`
	// MaxEjectionPercent caps the share of an upstream's targets that may be ejected
	// at once (default 50). When every target fails, the circuit breaker is the right
	// tool, not ejecting the whole pool.
	MaxEjectionPercent int `yaml:"max_ejection_percent"`
}

// Route maps matching requests to an upstream.
type Route struct {
	Name          string   `yaml:"name"`
	Host          string   `yaml:"host"`
	PathPrefix    string   `yaml:"path_prefix"`
	Methods       []string `yaml:"methods"`
	StripPrefix   bool     `yaml:"strip_prefix"`
	RewritePrefix string   `yaml:"rewrite_prefix"`
	Upstream      string   `yaml:"upstream"`
	Timeout       Duration `yaml:"timeout"`
	MaxBodyBytes  int64    `yaml:"max_body_bytes"`
	Auth          string   `yaml:"auth"`
	RateLimit     string   `yaml:"rate_limit"`
	Retries       *Retries `yaml:"retries"`

	// PreAuthRateLimit names a policy keyed by IP that runs before authentication, so
	// guessing credentials is limited too.
	PreAuthRateLimit string `yaml:"pre_auth_rate_limit"`
	// Require lists what the authenticated caller must hold.
	Require Require `yaml:"require"`
	// Streaming turns Timeout into an idle timeout and lifts the server's read and
	// write timeouts, for WebSocket, server-sent events and long downloads.
	Streaming bool `yaml:"streaming"`
	// StripAuthorization keeps the caller's Authorization header from the upstream.
	StripAuthorization bool `yaml:"strip_authorization"`
	// MaskUpstreamErrors replaces the body of upstream 5xx responses.
	MaskUpstreamErrors bool            `yaml:"mask_upstream_errors"`
	ResponseHeaders    ResponseHeaders `yaml:"response_headers"`
	CORS               *CORS           `yaml:"cors"`
}

// Require is a route's authorization rule. The caller needs every scope and at
// least one of the roles.
type Require struct {
	Scopes []string `yaml:"scopes"`
	Roles  []string `yaml:"roles"`
}

// Empty reports whether the rule asks for nothing.
func (r Require) Empty() bool { return len(r.Scopes) == 0 && len(r.Roles) == 0 }

// ResponseHeaders edits upstream response headers: Remove first, then Set.
type ResponseHeaders struct {
	Remove []string          `yaml:"remove"`
	Set    map[string]string `yaml:"set"`
}

// CORS lets browsers on other origins call a route. Preflights are answered by the gateway.
type CORS struct {
	AllowedOrigins   []string `yaml:"allowed_origins"`
	AllowedHeaders   []string `yaml:"allowed_headers"`
	ExposedHeaders   []string `yaml:"exposed_headers"`
	AllowCredentials bool     `yaml:"allow_credentials"`
	MaxAge           Duration `yaml:"max_age"`
}

// Duration is a time.Duration that unmarshals from strings such as "1.5s".
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return fmt.Errorf("line %d: duration must be a string like \"5s\"", n.Line)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	if v < 0 {
		return fmt.Errorf("line %d: duration must not be negative", n.Line)
	}
	*d = Duration(v)
	return nil
}

// Std returns the value as a time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// Load reads, decodes, defaults and validates the configuration at path.
func Load(path string) (*Config, error) {
	f, err := os.Open(path) //nolint:gosec // the path is the operator's own -config flag
	if err != nil {
		return nil, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()
	return Parse(f)
}

// Parse decodes, defaults and validates a configuration. Unknown keys are rejected.
func Parse(r io.Reader) (*Config, error) {
	data, err := io.ReadAll(io.LimitReader(r, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("config is empty")
		}
		return nil, fmt.Errorf("decode config: %w", err)
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) applyDefaults() {
	s := &c.Server
	if s.Listen == "" {
		s.Listen = ":8080"
	}
	if s.AdminListen == "" {
		s.AdminListen = "127.0.0.1:9090"
	}
	setDur(&s.ReadHeaderTimeout, 5*time.Second)
	setDur(&s.ReadTimeout, 30*time.Second)
	setDur(&s.WriteTimeout, 60*time.Second)
	setDur(&s.IdleTimeout, 120*time.Second)
	setDur(&s.ShutdownTimeout, 15*time.Second)
	if s.MaxHeaderBytes == 0 {
		s.MaxHeaderBytes = 64 << 10
	}
	if c.Tracing.ServiceName == "" {
		c.Tracing.ServiceName = "go-api-gateway"
	}
	setPtr(&c.Tracing.SampleRatio, 1)
	for i := range c.Upstreams {
		u := &c.Upstreams[i]
		if u.Balancer == "" {
			u.Balancer = BalancerRoundRobin
		}
		for j := range u.Targets {
			if u.Targets[j].Weight == 0 {
				u.Targets[j].Weight = 1
			}
		}
		if hc := u.HealthCheck; hc != nil {
			if hc.Path == "" {
				hc.Path = "/healthz"
			}
			setDur(&hc.Interval, 5*time.Second)
			setDur(&hc.Timeout, time.Second)
			if hc.HealthyThreshold == 0 {
				hc.HealthyThreshold = 2
			}
			if hc.UnhealthyThreshold == 0 {
				hc.UnhealthyThreshold = 3
			}
		}
		if u.Passive.MaxFailures > 0 {
			setDur(&u.Passive.EjectionTime, 30*time.Second)
			if u.Passive.MaxEjectionPercent == 0 {
				u.Passive.MaxEjectionPercent = 50
			}
		}
		if cb := u.CircuitBreaker; cb != nil {
			setDur(&cb.Window, 10*time.Second)
			if cb.Buckets == 0 {
				cb.Buckets = 10
			}
			if cb.MinRequests == 0 {
				cb.MinRequests = 20
			}
			if cb.FailureRatio == 0 {
				cb.FailureRatio = 0.5
			}
			setDur(&cb.OpenTimeout, 15*time.Second)
			if cb.HalfOpenProbes == 0 {
				cb.HalfOpenProbes = 3
			}
		}
		setPtr(&u.RetryBudget.Ratio, 0.2)
		setPtr(&u.RetryBudget.MinPerSecond, 3)
	}
	if j := c.Auth.JWT; j != nil {
		if len(j.Algorithms) == 0 {
			j.Algorithms = []string{"RS256", "ES256"}
		}
		setDur(&j.Leeway, 30*time.Second)
		setDur(&j.RefreshInterval, 10*time.Minute)
	}
	for i := range c.Auth.APIKeys {
		c.Auth.APIKeys[i].SHA256 = strings.ToLower(c.Auth.APIKeys[i].SHA256)
	}
	if r := c.RateLimit.Redis; r != nil {
		setDur(&r.Timeout, 50*time.Millisecond)
		if r.PoolSize == 0 {
			r.PoolSize = 64
		}
	}
	for i := range c.RateLimit.Policies {
		p := &c.RateLimit.Policies[i]
		if p.Burst == 0 {
			p.Burst = p.Requests
		}
		if p.Key == "" {
			p.Key = KeySubject
		}
		if p.OnRedisError == "" {
			p.OnRedisError = OnRedisErrorLocal
		}
	}
	for i := range c.Routes {
		r := &c.Routes[i]
		if r.Auth == "" {
			r.Auth = AuthNone
		}
		if rt := r.Retries; rt != nil {
			setDur(&rt.Backoff, 25*time.Millisecond)
			setDur(&rt.MaxBackoff, 250*time.Millisecond)
		}
		setDur(&r.Timeout, 30*time.Second)
		if r.MaxBodyBytes == 0 {
			r.MaxBodyBytes = 10 << 20
		}
		for j, m := range r.Methods {
			r.Methods[j] = strings.ToUpper(m)
		}
		r.Host = strings.ToLower(r.Host)
		if r.CORS != nil {
			setDur(&r.CORS.MaxAge, 10*time.Minute)
		}
	}
}

func setDur(d *Duration, def time.Duration) {
	if *d == 0 {
		*d = Duration(def)
	}
}

// setPtr fills in a default only when the key is absent, so an explicit 0 survives.
func setPtr[T any](p **T, def T) {
	if *p == nil {
		*p = &def
	}
}

var validJWTAlgs = map[string]bool{
	"RS256": true, "RS384": true, "RS512": true,
	"PS256": true, "PS384": true, "PS512": true,
	"ES256": true, "ES384": true, "ES512": true,
	"EdDSA": true,
}

var validMethods = map[string]bool{
	http.MethodGet: true, http.MethodHead: true, http.MethodPost: true, http.MethodPut: true,
	http.MethodPatch: true, http.MethodDelete: true, http.MethodOptions: true,
}

// problems collects every validation error so they can be reported at once.
type problems []error

func (p *problems) add(format string, a ...any) { *p = append(*p, fmt.Errorf(format, a...)) }

// Validate checks the configuration for consistency and returns every problem found.
func (c *Config) Validate() error {
	var p problems
	c.validateServer(p.add)
	upstreams := c.validateUpstreams(p.add)
	c.validateAuth(p.add)
	policies := c.validateRateLimit(p.add)
	c.validateRoutes(p.add, upstreams, policies)
	return errors.Join(p...)
}

type addFunc func(format string, a ...any)

func (c *Config) validateServer(add addFunc) {
	c.Server.TrustedPrefixes = c.Server.TrustedPrefixes[:0]
	for _, p := range c.Server.TrustedProxies {
		prefix, err := parsePrefix(p)
		if err != nil {
			add("server.trusted_proxies: %q is not an IP or CIDR", p)
			continue
		}
		c.Server.TrustedPrefixes = append(c.Server.TrustedPrefixes, prefix)
	}
	if c.Server.Listen == c.Server.AdminListen {
		add("server: listen and admin_listen must differ")
	}
	if t := c.Tracing; t.Enabled {
		if u, err := url.Parse(t.Endpoint); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			add("tracing: endpoint must be an absolute http(s) URL such as http://jaeger:4318/v1/traces")
		}
	}
	if sr := c.Tracing.SampleRatio; sr != nil && (*sr < 0 || *sr > 1) {
		add("tracing: sample_ratio must be in [0, 1]")
	}
}

// validateUpstreams returns the set of upstream names routes may refer to.
func (c *Config) validateUpstreams(add addFunc) map[string]bool {
	if len(c.Upstreams) == 0 {
		add("at least one upstream is required")
	}
	upstreams := make(map[string]bool, len(c.Upstreams))
	for i := range c.Upstreams {
		u := &c.Upstreams[i]
		where := fmt.Sprintf("upstreams[%d]", i)
		if u.Name == "" {
			add("%s: name is required", where)
		} else {
			where = fmt.Sprintf("upstream %q", u.Name)
			if upstreams[u.Name] {
				add("%s: duplicate name", where)
			}
			upstreams[u.Name] = true
		}
		u.validate(add, where)
	}
	return upstreams
}

func (u *Upstream) validate(add addFunc, where string) {
	if u.Balancer != BalancerRoundRobin && u.Balancer != BalancerLeastConn {
		add("%s: balancer must be %q or %q", where, BalancerRoundRobin, BalancerLeastConn)
	}
	if len(u.Targets) == 0 {
		add("%s: at least one target is required", where)
	}
	for j := range u.Targets {
		t := &u.Targets[j]
		parsed, err := url.Parse(t.URL)
		switch {
		case err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "":
			add("%s: target %q must be an absolute http(s) URL", where, t.URL)
		case parsed.User != nil:
			add("%s: target %s must not carry credentials in the URL", where, parsed.Redacted())
		default:
			t.Parsed = parsed
		}
		if t.Weight < 1 || t.Weight > 100 {
			add("%s: target %q weight must be between 1 and 100", where, t.URL)
		}
	}
	if hc := u.HealthCheck; hc != nil {
		if !strings.HasPrefix(hc.Path, "/") {
			add("%s: health_check.path must start with /", where)
		}
		if hc.Timeout >= hc.Interval {
			add("%s: health_check.timeout must be shorter than interval", where)
		}
		if hc.HealthyThreshold < 1 || hc.UnhealthyThreshold < 1 {
			add("%s: health_check thresholds must be at least 1", where)
		}
	}
	if u.Passive.MaxFailures < 0 {
		add("%s: passive.max_failures must not be negative", where)
	}
	if u.Passive.MaxEjectionPercent < 0 || u.Passive.MaxEjectionPercent > 100 {
		add("%s: passive.max_ejection_percent must be between 1 and 100", where)
	}
	if cb := u.CircuitBreaker; cb != nil {
		if cb.Buckets < 1 || cb.Buckets > 100 {
			add("%s: circuit_breaker.buckets must be between 1 and 100", where)
		} else if cb.Window.Std()/time.Duration(cb.Buckets) < 10*time.Millisecond {
			add("%s: circuit_breaker.window must give each bucket at least 10ms", where)
		}
		if cb.MinRequests < 1 {
			add("%s: circuit_breaker.min_requests must be at least 1", where)
		}
		if cb.FailureRatio <= 0 || cb.FailureRatio > 1 {
			add("%s: circuit_breaker.failure_ratio must be in (0, 1]", where)
		}
		if cb.HalfOpenProbes < 1 {
			add("%s: circuit_breaker.half_open_probes must be at least 1", where)
		}
	}
	if rb := u.RetryBudget; rb.Ratio != nil && (*rb.Ratio < 0 || *rb.Ratio > 1) || rb.MinPerSecond != nil && *rb.MinPerSecond < 0 {
		add("%s: retry_budget.ratio must be in [0, 1] and min_per_second not negative", where)
	}
	if u.MaxInFlight < 0 {
		add("%s: max_in_flight must not be negative", where)
	}
}

func (c *Config) validateAuth(add addFunc) {
	if j := c.Auth.JWT; j != nil {
		if (j.JWKSURL == "") == (j.JWKSFile == "") {
			add("auth.jwt: set exactly one of jwks_url and jwks_file")
		}
		if j.JWKSURL != "" {
			if u, err := url.Parse(j.JWKSURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				add("auth.jwt: jwks_url must be an absolute http(s) URL")
			} else if u.Scheme == "http" && !j.InsecureJWKS && !isLoopback(u.Hostname()) {
				add("auth.jwt: jwks_url must use https; set insecure_jwks only on a network you trust")
			}
		}
		if j.Issuer == "" {
			add("auth.jwt: issuer is required")
		}
		if j.Audience == "" && !j.AllowAnyAudience {
			add("auth.jwt: audience is required, or tokens issued for other applications would be accepted (allow_any_audience overrides)")
		}
		for _, a := range j.Algorithms {
			if !validJWTAlgs[a] {
				add("auth.jwt: algorithm %q is not allowed (use RS256/384/512, PS256/384/512, ES256/384/512 or EdDSA)", a)
			}
		}
	}
	keyIDs := map[string]bool{}
	for i, k := range c.Auth.APIKeys {
		if k.ID == "" {
			add("auth.api_keys[%d]: id is required", i)
		} else if keyIDs[k.ID] {
			add("auth.api_keys: duplicate id %q", k.ID)
		}
		keyIDs[k.ID] = true
		if b, err := hex.DecodeString(k.SHA256); err != nil || len(b) != sha256.Size {
			add("auth.api_keys[%d]: sha256 must be 64 hex characters", i)
		}
	}
}

// validateRateLimit returns the policies by name.
func (c *Config) validateRateLimit(add addFunc) map[string]*RateLimitPolicy {
	if r := c.RateLimit.Redis; r != nil {
		if r.Addr == "" {
			add("rate_limit.redis: addr is required")
		}
		if r.PoolSize < 0 {
			add("rate_limit.redis: pool_size must not be negative")
		}
	}
	policies := map[string]*RateLimitPolicy{}
	for i := range c.RateLimit.Policies {
		p := &c.RateLimit.Policies[i]
		where := fmt.Sprintf("rate_limit.policies[%d]", i)
		if p.Name == "" {
			add("%s: name is required", where)
		} else {
			where = fmt.Sprintf("rate limit policy %q", p.Name)
			if policies[p.Name] != nil {
				add("%s: duplicate name", where)
			}
			policies[p.Name] = p
		}
		if p.Requests < 1 {
			add("%s: requests must be at least 1", where)
		}
		if p.Period.Std() < time.Second {
			add("%s: period must be at least 1s", where)
		}
		if p.Requests > 0 && p.Period.Std()/time.Duration(p.Requests) < time.Microsecond {
			add("%s: more than one request per microsecond is not supported", where)
		}
		if p.Burst < 1 {
			add("%s: burst must be at least 1", where)
		}
		if p.Key != KeySubject && p.Key != KeyIP {
			add("%s: key must be %q or %q", where, KeySubject, KeyIP)
		}
		switch p.OnRedisError {
		case OnRedisErrorLocal, OnRedisErrorFailOpen, OnRedisErrorFailClosed:
		default:
			add("%s: on_redis_error must be local, fail_open or fail_closed", where)
		}
	}
	return policies
}

func (c *Config) validateRoutes(add addFunc, upstreams map[string]bool, policies map[string]*RateLimitPolicy) {
	if len(c.Routes) == 0 {
		add("at least one route is required")
	}
	routeNames := make(map[string]bool, len(c.Routes))
	for i := range c.Routes {
		r := &c.Routes[i]
		where := fmt.Sprintf("routes[%d]", i)
		if r.Name == "" {
			add("%s: name is required", where)
		} else {
			where = fmt.Sprintf("route %q", r.Name)
			if routeNames[r.Name] {
				add("%s: duplicate name", where)
			}
			routeNames[r.Name] = true
		}
		r.validatePath(add, where)
		if r.Upstream == "" {
			add("%s: upstream is required", where)
		} else if !upstreams[r.Upstream] {
			add("%s: unknown upstream %q", where, r.Upstream)
		}
		c.validateRouteAuth(add, where, r)
		r.validateLimits(add, where, c.Server.WriteTimeout, policies)
		r.validateHeaders(add, where)
	}
}

func (r *Route) validatePath(add addFunc, where string) {
	if !strings.HasPrefix(r.PathPrefix, "/") {
		add("%s: path_prefix must start with /", where)
	}
	if r.RewritePrefix != "" && !strings.HasPrefix(r.RewritePrefix, "/") {
		add("%s: rewrite_prefix must start with /", where)
	}
	if r.StripPrefix && r.RewritePrefix != "" {
		add("%s: strip_prefix and rewrite_prefix are mutually exclusive", where)
	}
	if strings.Count(r.Host, "*") > 1 || (strings.Contains(r.Host, "*") && !strings.HasPrefix(r.Host, "*.")) {
		add("%s: host wildcard is only allowed as a leading \"*.\"", where)
	}
	for _, m := range r.Methods {
		if !validMethods[m] {
			add("%s: unsupported method %q", where, m)
		}
	}
}

func (c *Config) validateRouteAuth(add addFunc, where string, r *Route) {
	switch r.Auth {
	case AuthNone:
	case AuthJWT:
		if c.Auth.JWT == nil {
			add("%s: auth jwt requires auth.jwt", where)
		}
	case AuthAPIKey:
		if len(c.Auth.APIKeys) == 0 {
			add("%s: auth api_key requires auth.api_keys", where)
		}
	case AuthAny:
		if c.Auth.JWT == nil && len(c.Auth.APIKeys) == 0 {
			add("%s: auth any requires auth.jwt or auth.api_keys", where)
		}
	default:
		add("%s: auth must be none, jwt, api_key or any", where)
	}
	if r.Auth == AuthNone && !r.Require.Empty() {
		add("%s: require needs an auth mode", where)
	}
}

func (r *Route) validateLimits(add addFunc, where string, writeTimeout Duration, policies map[string]*RateLimitPolicy) {
	if r.MaxBodyBytes < 0 {
		add("%s: max_body_bytes must not be negative", where)
	}
	if !r.Streaming && r.Timeout > writeTimeout {
		add("%s: timeout is longer than server.write_timeout, which would cut the response first; raise it or set streaming", where)
	}
	if rt := r.Retries; rt != nil {
		if rt.Attempts < 1 || rt.Attempts > 5 {
			add("%s: retries.attempts must be between 1 and 5", where)
		}
		if rt.MaxBackoff < rt.Backoff {
			add("%s: retries.max_backoff must not be below backoff", where)
		}
		if rt.PerTryTimeout > 0 && rt.PerTryTimeout > r.Timeout {
			add("%s: retries.per_try_timeout must not exceed the route timeout", where)
		}
	}
	if rt := r.Retries; rt != nil && r.Streaming && rt.PerTryTimeout > 0 {
		add("%s: retries.per_try_timeout would cut a streaming response", where)
	}
	if r.RateLimit != "" && policies[r.RateLimit] == nil {
		add("%s: unknown rate limit policy %q", where, r.RateLimit)
	}
	if r.PreAuthRateLimit != "" {
		switch p := policies[r.PreAuthRateLimit]; {
		case p == nil:
			add("%s: unknown rate limit policy %q", where, r.PreAuthRateLimit)
		case p.Key != KeyIP:
			add("%s: pre_auth_rate_limit needs a policy with key %q", where, KeyIP)
		}
	}
}

func (r *Route) validateHeaders(add addFunc, where string) {
	for name, value := range r.ResponseHeaders.Set {
		if !httpguts.ValidHeaderFieldName(name) || !httpguts.ValidHeaderFieldValue(value) {
			add("%s: response_headers.set: invalid header %q", where, name)
		}
	}
	cors := r.CORS
	if cors == nil {
		return
	}
	if len(cors.AllowedOrigins) == 0 {
		add("%s: cors.allowed_origins is required", where)
	}
	for _, o := range cors.AllowedOrigins {
		if o == "*" {
			if cors.AllowCredentials {
				add("%s: cors.allow_credentials needs explicit origins, not \"*\"", where)
			}
			continue
		}
		if u, err := url.Parse(o); err != nil || u.Scheme == "" || u.Host == "" || u.Scheme+"://"+u.Host != o {
			add("%s: cors origin %q must look like https://app.example.com", where, o)
		}
	}
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
}
