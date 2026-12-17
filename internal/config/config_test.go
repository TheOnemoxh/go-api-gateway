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
		{"no routes", `
upstreams: [{name: a, targets: [{url: "http://a"}]}]`, "at least one route"},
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
	if len(files) == 0 {
		t.Skip("no shipped configs")
	}
	for _, f := range files {
		if _, err := Load(f); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}
