// Package config loads and validates the gateway's declarative YAML configuration.
package config

import (
	"bytes"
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
)

// Balancer algorithms supported by an upstream.
const (
	BalancerRoundRobin = "round_robin"
	BalancerLeastConn  = "least_conn"
)

// Config is the root of the gateway configuration file.
type Config struct {
	Server    Server     `yaml:"server"`
	Upstreams []Upstream `yaml:"upstreams"`
	Routes    []Route    `yaml:"routes"`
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
	MaxHeaderBytes    int      `yaml:"max_header_bytes"`
	TrustedProxies    []string `yaml:"trusted_proxies"`

	// TrustedPrefixes is TrustedProxies parsed during validation.
	TrustedPrefixes []netip.Prefix `yaml:"-"`
}

// Upstream is a named pool of backend targets.
type Upstream struct {
	Name        string       `yaml:"name"`
	Balancer    string       `yaml:"balancer"`
	Targets     []Target     `yaml:"targets"`
	HealthCheck *HealthCheck `yaml:"health_check"`
	Passive     Passive      `yaml:"passive"`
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
		s.AdminListen = ":9090"
	}
	setDur(&s.ReadHeaderTimeout, 5*time.Second)
	setDur(&s.ReadTimeout, 30*time.Second)
	setDur(&s.WriteTimeout, 60*time.Second)
	setDur(&s.IdleTimeout, 120*time.Second)
	setDur(&s.ShutdownTimeout, 15*time.Second)
	if s.MaxHeaderBytes == 0 {
		s.MaxHeaderBytes = 64 << 10
	}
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
		}
	}
	for i := range c.Routes {
		r := &c.Routes[i]
		setDur(&r.Timeout, 30*time.Second)
		if r.MaxBodyBytes == 0 {
			r.MaxBodyBytes = 10 << 20
		}
		for j, m := range r.Methods {
			r.Methods[j] = strings.ToUpper(m)
		}
		r.Host = strings.ToLower(r.Host)
	}
}

func setDur(d *Duration, def time.Duration) {
	if *d == 0 {
		*d = Duration(def)
	}
}

var validMethods = map[string]bool{
	http.MethodGet: true, http.MethodHead: true, http.MethodPost: true, http.MethodPut: true,
	http.MethodPatch: true, http.MethodDelete: true, http.MethodOptions: true,
}

// Validate checks the configuration for consistency and returns every problem found.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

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
		if u.Balancer != BalancerRoundRobin && u.Balancer != BalancerLeastConn {
			add("%s: balancer must be %q or %q", where, BalancerRoundRobin, BalancerLeastConn)
		}
		if len(u.Targets) == 0 {
			add("%s: at least one target is required", where)
		}
		for j := range u.Targets {
			t := &u.Targets[j]
			parsed, err := url.Parse(t.URL)
			if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
				add("%s: target %q must be an absolute http(s) URL", where, t.URL)
			} else {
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
	}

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
		if r.Upstream == "" {
			add("%s: upstream is required", where)
		} else if !upstreams[r.Upstream] {
			add("%s: unknown upstream %q", where, r.Upstream)
		}
		if r.MaxBodyBytes < 0 {
			add("%s: max_body_bytes must not be negative", where)
		}
	}
	return errors.Join(errs...)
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
