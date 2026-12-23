package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const validYAML = `
server:
  listen: ":8080"
  admin_listen: ":9090"
  trusted_proxies: ["10.0.0.0/8", "192.168.1.10"]
upstreams:
  - name: orders
    balancer: least_conn
    targets:
      - url: http://orders-1:8081
        weight: 3
      - url: http://orders-2:8081
    health_check:
      path: /health
      interval: 2s
      timeout: 500ms
    passive:
      max_failures: 5
routes:
  - name: orders-api
    path_prefix: /api/orders
    methods: [get, post]
    strip_prefix: true
    upstream: orders
    timeout: 3s
`

func TestParseValidAppliesDefaults(t *testing.T) {
	cfg, err := Parse(strings.NewReader(validYAML))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got := cfg.Server.ReadHeaderTimeout.Std(); got != 5*time.Second {
		t.Errorf("ReadHeaderTimeout default = %v, want 5s", got)
	}
	if got := len(cfg.Server.TrustedPrefixes); got != 2 {
		t.Fatalf("TrustedPrefixes = %d, want 2", got)
	}
	if got := cfg.Server.TrustedPrefixes[1].String(); got != "192.168.1.10/32" {
		t.Errorf("single IP prefix = %s, want 192.168.1.10/32", got)
	}
	u := cfg.Upstreams[0]
	if u.Targets[1].Weight != 1 {
		t.Errorf("default weight = %d, want 1", u.Targets[1].Weight)
	}
	if u.Targets[0].Parsed == nil || u.Targets[0].Parsed.Host != "orders-1:8081" {
		t.Errorf("target URL not parsed: %+v", u.Targets[0].Parsed)
	}
	if u.HealthCheck.HealthyThreshold != 2 || u.HealthCheck.UnhealthyThreshold != 3 {
		t.Errorf("health thresholds = %d/%d, want 2/3", u.HealthCheck.HealthyThreshold, u.HealthCheck.UnhealthyThreshold)
	}
	if u.Passive.EjectionTime.Std() != 30*time.Second {
		t.Errorf("ejection default = %v, want 30s", u.Passive.EjectionTime.Std())
	}
	r := cfg.Routes[0]
	if r.Methods[0] != "GET" || r.Methods[1] != "POST" {
		t.Errorf("methods not upper-cased: %v", r.Methods)
	}
	if r.MaxBodyBytes != 10<<20 {
		t.Errorf("MaxBodyBytes default = %d", r.MaxBodyBytes)
	}
}

func TestParseRejectsInvalid(t *testing.T) {
	cases := []struct {
		name, yaml, want string
	}{
		{"empty", "", "config is empty"},
		{"unknown field", `
server: {listn: ":1"}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "field listn not found"},
		{"bad duration", `
server: {read_timeout: soon}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "invalid duration"},
		{"unknown upstream", `
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: b}]`, `unknown upstream "b"`},
		{"duplicate upstream", `
upstreams: [{name: a, targets: [{url: "http://a"}]}, {name: a, targets: [{url: "http://b"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "duplicate name"},
		{"relative target", `
upstreams: [{name: a, targets: [{url: "a:80"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "absolute http(s) URL"},
		{"bad weight", `
upstreams: [{name: a, targets: [{url: "http://a", weight: 500}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "weight must be between"},
		{"bad balancer", `
upstreams: [{name: a, balancer: random, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "balancer must be"},
		{"no targets", `
upstreams: [{name: a}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "at least one target"},
		{"timeout over interval", `
upstreams: [{name: a, targets: [{url: "http://a"}], health_check: {interval: 1s, timeout: 2s}}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "shorter than interval"},
		{"prefix without slash", `
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: api, upstream: a}]`, "path_prefix must start with /"},
		{"strip and rewrite", `
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /a, strip_prefix: true, rewrite_prefix: /b, upstream: a}]`, "mutually exclusive"},
		{"bad wildcard", `
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, host: "api.*.com", path_prefix: /, upstream: a}]`, "wildcard"},
		{"bad method", `
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, methods: [FETCH], upstream: a}]`, `unsupported method "FETCH"`},
		{"bad proxy cidr", `
server: {trusted_proxies: ["not-an-ip"]}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "trusted_proxies"},
		{"same listeners", `
server: {listen: ":1", admin_listen: ":1"}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "must differ"},
		{"jwt without source", `
auth: {jwt: {issuer: x}}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "exactly one of jwks_url and jwks_file"},
		{"jwt both sources", `
auth: {jwt: {jwks_url: "https://x/jwks", jwks_file: /tmp/j}}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "exactly one of"},
		{"jwt relative url", `
auth: {jwt: {jwks_url: "/jwks"}}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "jwks_url must be"},
		{"jwt hmac alg", `
auth: {jwt: {jwks_file: /j, algorithms: [HS256]}}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, `algorithm "HS256" is not allowed`},
		{"api key bad hash", `
auth: {api_keys: [{id: k, sha256: abc}]}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "64 hex characters"},
		{"api key duplicate id", `
auth: {api_keys: [{id: k, sha256: ` + strings.Repeat("a", 64) + `}, {id: k, sha256: ` + strings.Repeat("b", 64) + `}]}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "duplicate id"},
		{"api key no id", `
auth: {api_keys: [{sha256: ` + strings.Repeat("a", 64) + `}]}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "id is required"},
		{"route jwt without config", `
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, auth: jwt, upstream: a}]`, "requires auth.jwt"},
		{"route api_key without keys", `
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, auth: api_key, upstream: a}]`, "requires auth.api_keys"},
		{"route any without anything", `
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, auth: any, upstream: a}]`, "requires auth.jwt or auth.api_keys"},
		{"route bad auth", `
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, auth: basic, upstream: a}]`, "auth must be"},
		{"unknown policy", `
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, rate_limit: gold, upstream: a}]`, `unknown rate limit policy "gold"`},
		{"redis without addr", `
rate_limit: {redis: {db: 1}}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "addr is required"},
		{"bad policy", `
rate_limit: {policies: [{name: p, requests: 0, period: 100ms, burst: -1, key: user, on_redis_error: retry}, {name: p, requests: 1, period: 1s}]}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "requests must be at least 1"},
		{"policy too fast", `
rate_limit: {policies: [{name: p, requests: 2000000, period: 1s}]}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "per microsecond"},
		{"policy no name", `
rate_limit: {policies: [{requests: 1, period: 1s}]}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "name is required"},
		{"bad breaker", `
upstreams: [{name: a, targets: [{url: "http://a"}], circuit_breaker: {window: 50ms, buckets: 10, min_requests: -1, failure_ratio: 1.5, half_open_probes: -1}}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "at least 10ms"},
		{"bad breaker buckets", `
upstreams: [{name: a, targets: [{url: "http://a"}], circuit_breaker: {buckets: 500}}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "buckets must be between"},
		{"bad retry budget", `
upstreams: [{name: a, targets: [{url: "http://a"}], retry_budget: {ratio: 2}}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "retry_budget"},
		{"bad retries", `
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a, timeout: 1s, retries: {attempts: 9, backoff: 1s, max_backoff: 10ms, per_try_timeout: 2s}}]`, "attempts must be between"},
		{"no routes", `
upstreams: [{name: a, targets: [{url: "http://a"}]}]`, "at least one route"},
		{"bad ejection percent", `
upstreams: [{name: a, targets: [{url: "http://a"}], passive: {max_failures: 3, max_ejection_percent: 150}}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "max_ejection_percent"},
		{"tracing without endpoint", `
tracing: {enabled: true}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "tracing: endpoint"},
		{"bad sample ratio", `
tracing: {sample_ratio: 1.5}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "sample_ratio"},
		{"jwt without issuer", `
auth: {jwt: {jwks_file: /j, audience: x}}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "issuer is required"},
		{"jwt without audience", `
auth: {jwt: {jwks_file: /j, issuer: x}}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "audience is required"},
		{"jwks over http", `
auth: {jwt: {jwks_url: "http://idp/jwks", issuer: x, audience: y}}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "must use https"},
		{"credentials in target", `

upstreams: [{name: a, targets: [{url: "http://user:pass@a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "must not carry credentials"},
		{"negative max_in_flight", `

upstreams: [{name: a, max_in_flight: -1, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`, "max_in_flight"},
		{"timeout over write timeout", `

upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a, timeout: 5m}]`, "longer than server.write_timeout"},
		{"per-try timeout on a stream", `

upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a, streaming: true, retries: {attempts: 1, per_try_timeout: 1s}}]`, "cut a streaming response"},
		{"require without auth", `

upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a, require: {scopes: [x]}}]`, "require needs an auth mode"},
		{"unknown pre-auth policy", `

upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a, pre_auth_rate_limit: p}]`, "unknown rate limit policy"},
		{"pre-auth policy by subject", `
rate_limit: {policies: [{name: p, requests: 1, period: 1s}]}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a, pre_auth_rate_limit: p}]`, "needs a policy with key"},
		{"bad response header", `

upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a, response_headers: {set: {"bad name": x}}}]`, "invalid header"},
		{"cors without origins", `

upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a, cors: {}}]`, "allowed_origins is required"},
		{"cors bad origin", `

upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a, cors: {allowed_origins: ["https://a.example/"]}}]`, "must look like"},
		{"cors any origin with credentials", `

upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a, cors: {allowed_origins: ["*"], allow_credentials: true}}]`, "needs explicit origins"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tc.yaml))
			if err == nil {
				t.Fatalf("Parse succeeded, want error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err, tc.want)
			}
		})
	}
}

func TestBadPolicyReportsEveryField(t *testing.T) {
	_, err := Parse(strings.NewReader(`
rate_limit: {policies: [{name: p, requests: 0, period: 100ms, burst: -1, key: user, on_redis_error: retry}, {name: p, requests: 1, period: 1s}]}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`))
	for _, want := range []string{"requests must be", "period must be", "burst must be", "key must be", "on_redis_error", "duplicate name"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %v", want, err)
		}
	}
}

func TestAuthAndRateLimitDefaults(t *testing.T) {
	cfg, err := Parse(strings.NewReader(`
auth:
  jwt: {jwks_url: "https://idp.example/jwks", issuer: "https://idp.example", audience: gw}
  api_keys: [{id: k, sha256: ` + strings.Repeat("AB", 32) + `}]
rate_limit:
  redis: {addr: "redis:6379"}
  policies: [{name: p, requests: 60, period: 1m}]
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, auth: any, rate_limit: p, upstream: a}]`))
	if err != nil {
		t.Fatal(err)
	}
	j := cfg.Auth.JWT
	if len(j.Algorithms) != 2 || j.Leeway.Std() != 30*time.Second || j.RefreshInterval.Std() != 10*time.Minute {
		t.Errorf("jwt defaults: %+v", j)
	}
	if cfg.Auth.APIKeys[0].SHA256 != strings.Repeat("ab", 32) {
		t.Error("api key digest not lower-cased")
	}
	if cfg.RateLimit.Redis.Timeout.Std() != 50*time.Millisecond {
		t.Error("redis timeout default")
	}
	p := cfg.RateLimit.Policies[0]
	if p.Burst != 60 || p.Key != KeySubject || p.OnRedisError != OnRedisErrorLocal {
		t.Errorf("policy defaults: %+v", p)
	}
	r := cfg.Routes[0]
	if r.Auth != AuthAny {
		t.Errorf("route auth = %q", r.Auth)
	}
	cfg2, _ := Parse(strings.NewReader(`
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, upstream: a}]`))
	if cfg2.Routes[0].Auth != AuthNone {
		t.Errorf("default route auth = %q", cfg2.Routes[0].Auth)
	}
}

func TestResilienceDefaults(t *testing.T) {
	cfg, err := Parse(strings.NewReader(`
upstreams: [{name: a, targets: [{url: "http://a"}], circuit_breaker: {}}]
routes: [{name: r, path_prefix: /, upstream: a, retries: {attempts: 2}}]`))
	if err != nil {
		t.Fatal(err)
	}
	cb := cfg.Upstreams[0].CircuitBreaker
	if cb.Window.Std() != 10*time.Second || cb.Buckets != 10 || cb.MinRequests != 20 ||
		cb.FailureRatio != 0.5 || cb.OpenTimeout.Std() != 15*time.Second || cb.HalfOpenProbes != 3 {
		t.Errorf("breaker defaults: %+v", cb)
	}
	if b := cfg.Upstreams[0].RetryBudget; *b.Ratio != 0.2 || *b.MinPerSecond != 3 {
		t.Errorf("budget defaults: %+v", b)
	}
	if r := cfg.Routes[0].Retries; r.Backoff.Std() != 25*time.Millisecond || r.MaxBackoff.Std() != 250*time.Millisecond {
		t.Errorf("retry defaults: %+v", r)
	}
}

func TestValidateReportsEveryProblem(t *testing.T) {
	_, err := Parse(strings.NewReader(`
upstreams: [{name: a, targets: [{url: "ftp://a", weight: 0}]}]
routes: [{name: r, path_prefix: x, upstream: missing}]`))
	if err == nil {
		t.Fatal("want error")
	}
	for _, want := range []string{"absolute http(s) URL", "path_prefix", "unknown upstream"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("joined error missing %q: %v", want, err)
		}
	}
}

func TestLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.yaml")
	if err := os.WriteFile(path, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("Load of a missing file succeeded")
	}
}

func TestShippedConfigsAreValid(t *testing.T) {
	files, err := filepath.Glob("../../configs/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, "../../deploy/k8s/config/gateway.yaml")
	if len(files) == 0 {
		t.Skip("no shipped configs")
	}
	for _, f := range files {
		if _, err := Load(f); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func TestExplicitZeroIsKept(t *testing.T) {
	cfg, err := Parse(strings.NewReader(`
tracing: {sample_ratio: 0}
upstreams: [{name: a, targets: [{url: "http://a"}], retry_budget: {ratio: 0, min_per_second: 0}}]
routes: [{name: r, path_prefix: /, upstream: a}]`))
	if err != nil {
		t.Fatal(err)
	}
	b := cfg.Upstreams[0].RetryBudget
	if *cfg.Tracing.SampleRatio != 0 || *b.Ratio != 0 || *b.MinPerSecond != 0 {
		t.Fatalf("explicit zeros replaced: sample %v, budget %v/%v", *cfg.Tracing.SampleRatio, *b.Ratio, *b.MinPerSecond)
	}
	if cfg.Server.AdminListen != "127.0.0.1:9090" {
		t.Errorf("admin_listen default = %s, want loopback only", cfg.Server.AdminListen)
	}
}

func TestJWKSOverHTTPNeedsOptIn(t *testing.T) {
	for _, jwt := range []string{
		`jwks_url: "http://localhost:1/jwks"`, `jwks_url: "http://127.0.0.1/jwks"`, `jwks_url: "http://[::1]/jwks"`,
		`jwks_url: "http://idp/jwks", insecure_jwks: true`,
	} {
		if _, err := Parse(strings.NewReader(`
auth: {jwt: {` + jwt + `, issuer: x, allow_any_audience: true}}
upstreams: [{name: a, targets: [{url: "http://a"}]}]
routes: [{name: r, path_prefix: /, auth: jwt, upstream: a}]`)); err != nil {
			t.Errorf("%s: %v", jwt, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(validYAML)
	f.Add("routes: [{cors: {}}]")
	f.Add("auth: {jwt: }\nupstreams: [{targets: [{url: '%'}]}]")
	f.Fuzz(func(t *testing.T, doc string) {
		cfg, err := Parse(strings.NewReader(doc))
		if (cfg == nil) == (err == nil) {
			t.Fatal("want either a config or an error")
		}
	})
}
