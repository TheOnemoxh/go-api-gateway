// Package router matches incoming requests to configured routes by host, path prefix and method.
package router

import (
	"maps"
	"net"
	"slices"
	"strings"

	"github.com/TheOnemoxh/go-api-gateway/internal/config"
)

// Route is a compiled route ready for matching.
type Route struct {
	config.Route
	methods map[string]bool
}

// AllowsMethod reports whether the route accepts method. A route with no methods accepts all.
func (r *Route) AllowsMethod(method string) bool {
	return len(r.methods) == 0 || r.methods[method]
}

// Allow returns the route's methods for an Allow header, sorted.
func (r *Route) Allow() string {
	return strings.Join(slices.Sorted(maps.Keys(r.methods)), ", ")
}

// Rewrite returns the upstream path for an incoming path that matched this route.
func (r *Route) Rewrite(path string) string {
	switch {
	case r.StripPrefix:
		return ensureSlash(strings.TrimPrefix(path, trimSlash(r.PathPrefix)))
	case r.RewritePrefix != "":
		rest := strings.TrimPrefix(path, trimSlash(r.PathPrefix))
		if rest == "" {
			// Exactly the prefix: keep the configured target as written, so
			// /auth/token -> /token does not gain a trailing slash.
			return ensureSlash(r.RewritePrefix)
		}
		return trimSlash(r.RewritePrefix) + ensureSlash(rest)
	default:
		return path
	}
}

// Router holds routes ordered from most to least specific.
type Router struct {
	routes []*Route
}

// Result is the outcome of a match.
type Result struct {
	// Route is the matched route, or nil.
	Route *Route
	// MethodNotAllowed is set when a route matched the host and path but not the method.
	MethodNotAllowed bool
}

// New compiles routes. Precedence: exact host, then wildcard host, then any host;
// within the same host class the longest path prefix wins; ties keep config order.
func New(routes []config.Route) *Router {
	compiled := make([]*Route, 0, len(routes))
	for _, rc := range routes {
		r := &Route{Route: rc}
		if len(rc.Methods) > 0 {
			r.methods = make(map[string]bool, len(rc.Methods))
			for _, m := range rc.Methods {
				r.methods[m] = true
			}
			if r.methods["GET"] {
				r.methods["HEAD"] = true
			}
		}
		compiled = append(compiled, r)
	}
	slices.SortStableFunc(compiled, func(a, b *Route) int {
		if ha, hb := hostRank(a.Host), hostRank(b.Host); ha != hb {
			return ha - hb
		}
		return len(trimSlash(b.PathPrefix)) - len(trimSlash(a.PathPrefix))
	})
	return &Router{routes: compiled}
}

// Routes returns the compiled routes in match order.
func (rt *Router) Routes() []*Route { return rt.routes }

// Match finds the route for host, path and method.
func (rt *Router) Match(host, path, method string) Result {
	host = normalizeHost(host)
	var res Result
	for _, r := range rt.routes {
		if !hostMatches(r.Host, host) || !pathMatches(r.PathPrefix, path) {
			continue
		}
		if r.AllowsMethod(method) {
			return Result{Route: r}
		}
		res.MethodNotAllowed = true
		if res.Route == nil {
			res.Route = r
		}
	}
	if !res.MethodNotAllowed {
		res.Route = nil
	}
	return res
}

func hostRank(h string) int {
	switch {
	case h == "":
		return 2
	case strings.HasPrefix(h, "*."):
		return 1
	default:
		return 0
	}
}

func hostMatches(pattern, host string) bool {
	switch {
	case pattern == "":
		return true
	case strings.HasPrefix(pattern, "*."):
		suffix := pattern[1:] // ".example.com"
		return len(host) > len(suffix) && strings.HasSuffix(host, suffix)
	default:
		return pattern == host
	}
}

// pathMatches reports whether path is prefix itself or lies below it on a segment boundary,
// so "/api/orders" matches "/api/orders/1" but not "/api/ordersx".
func pathMatches(prefix, path string) bool {
	p := trimSlash(prefix)
	if p == "" {
		return true
	}
	if !strings.HasPrefix(path, p) {
		return false
	}
	return len(path) == len(p) || path[len(p)] == '/'
}

func normalizeHost(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

func trimSlash(s string) string { return strings.TrimSuffix(s, "/") }

func ensureSlash(s string) string {
	if !strings.HasPrefix(s, "/") {
		return "/" + s
	}
	return s
}
