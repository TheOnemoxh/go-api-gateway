package router

import (
	"fmt"
	"net/url"
	pathpkg "path"
	"strings"
	"testing"

	"github.com/TheOnemoxh/go-api-gateway/internal/config"
)

func testRouter() *Router {
	return New([]config.Route{
		{Name: "catch-all", PathPrefix: "/", Upstream: "web"},
		{Name: "api", PathPrefix: "/api", Upstream: "api"},
		{Name: "orders", PathPrefix: "/api/orders/", Methods: []string{"GET", "POST"}, Upstream: "orders"},
		{Name: "orders-admin", PathPrefix: "/api/orders", Methods: []string{"DELETE"}, Upstream: "admin"},
		{Name: "tenant", Host: "*.tenants.example.com", PathPrefix: "/api", Upstream: "tenant"},
		{Name: "exact-host", Host: "acme.tenants.example.com", PathPrefix: "/api", Upstream: "acme"},
	})
}

func TestMatch(t *testing.T) {
	rt := testRouter()
	cases := []struct {
		host, path, method string
		want               string
		notAllowed         bool
	}{
		{"gw.local", "/", "GET", "catch-all", false},
		{"gw.local", "/static/app.js", "GET", "catch-all", false},
		{"gw.local", "/api", "GET", "api", false},
		{"gw.local", "/api/users", "GET", "api", false},
		{"gw.local", "/apix", "GET", "catch-all", false},
		{"gw.local", "/api/orders", "GET", "orders", false},
		{"gw.local", "/api/orders/42", "POST", "orders", false},
		{"gw.local", "/api/orders/42", "HEAD", "orders", false},
		{"gw.local", "/api/orders/42", "DELETE", "orders-admin", false},
		// Not a fall through to "api" or "catch-all", which may be less protected.
		{"gw.local", "/api/orders/42", "PUT", "orders", true},
		{"gw.local", "/api/ordersx", "GET", "api", false},
		{"gw.local:8080", "/api/orders/1", "GET", "orders", false},
		{"ACME.tenants.example.com", "/api/x", "GET", "exact-host", false},
		{"acme.tenants.example.com.", "/api/x", "GET", "exact-host", false},
		{"globex.tenants.example.com:443", "/api/x", "GET", "tenant", false},
		{"tenants.example.com", "/api/x", "GET", "api", false},
	}
	for _, tc := range cases {
		res := rt.Match(tc.host, tc.path, tc.method)
		if res.Route == nil {
			t.Errorf("%s %s%s: no match, want %s", tc.method, tc.host, tc.path, tc.want)
			continue
		}
		if res.Route.Name != tc.want || res.MethodNotAllowed != tc.notAllowed {
			t.Errorf("%s %s%s = %s (405=%v), want %s (405=%v)",
				tc.method, tc.host, tc.path, res.Route.Name, res.MethodNotAllowed, tc.want, tc.notAllowed)
		}
	}
}

func TestMatchMethodNotAllowedAndNoRoute(t *testing.T) {
	rt := New([]config.Route{
		{Name: "orders", PathPrefix: "/orders", Methods: []string{"GET"}, Upstream: "o"},
	})
	res := rt.Match("x", "/orders/1", "PUT")
	if res.Route == nil || !res.MethodNotAllowed {
		t.Fatalf("want 405 on orders, got %+v", res)
	}
	if got := res.Allow; got != "GET, HEAD" {
		t.Errorf("Allow = %q, want \"GET, HEAD\"", got)
	}
	if res := rt.Match("x", "/users", "GET"); res.Route != nil || res.MethodNotAllowed {
		t.Fatalf("want no match, got %+v", res)
	}
}

func TestAllowCoversSiblingRoutes(t *testing.T) {
	if got := testRouter().Match("gw.local", "/api/orders/1", "PATCH").Allow; got != "DELETE, GET, HEAD, POST" {
		t.Errorf("Allow = %q, want the methods of both orders routes", got)
	}
}

func TestCanonical(t *testing.T) {
	for raw, want := range map[string]bool{
		"/":                          true,
		"/api/orders/1":              true,
		"/api/orders/":               true,
		"/files/a.b/..c/...":         true,
		"/files/a%2Fb":               true, // forwarded still encoded
		"/api/catalog/../orders/1":   false,
		"/api/%2e%2e/orders":         false,
		"/api/catalog/..%2Forders":   false,
		"/api/./orders":              false,
		"/api//orders":               false,
		"/api/orders/..":             false,
		"/api/catalog/..%5corders":   false,
		"//evil.example/api":         false,
		"/api/catalog%2f%2e%2e/x":    false,
		"/api/catalog/%2E%2E%2Fuser": false,
	} {
		u, err := url.ParseRequestURI(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := Canonical(u); got != want {
			t.Errorf("Canonical(%q) = %v, want %v", raw, got, want)
		}
	}
	if Canonical(&url.URL{Path: "*"}) || Canonical(&url.URL{}) {
		t.Error("a path without a leading slash is canonical")
	}
}

func TestRewrite(t *testing.T) {
	cases := []struct {
		route config.Route
		in    string
		want  string
	}{
		{config.Route{PathPrefix: "/api/orders"}, "/api/orders/1", "/api/orders/1"},
		{config.Route{PathPrefix: "/api/orders", StripPrefix: true}, "/api/orders/1", "/1"},
		{config.Route{PathPrefix: "/api/orders", StripPrefix: true}, "/api/orders", "/"},
		{config.Route{PathPrefix: "/api/orders/", StripPrefix: true}, "/api/orders/1", "/1"},
		{config.Route{PathPrefix: "/api/orders", RewritePrefix: "/v2/orders"}, "/api/orders/1", "/v2/orders/1"},
		{config.Route{PathPrefix: "/api/orders", RewritePrefix: "/v2/orders/"}, "/api/orders", "/v2/orders/"},
		{config.Route{PathPrefix: "/auth/token", RewritePrefix: "/token"}, "/auth/token", "/token"},
		{config.Route{PathPrefix: "/auth/token", RewritePrefix: "/token"}, "/auth/token/", "/token/"},
		{config.Route{PathPrefix: "/", StripPrefix: true}, "/x", "/x"},
	}
	for _, tc := range cases {
		r := &Route{Route: tc.route}
		if got := r.Rewrite(tc.in); got != tc.want {
			t.Errorf("%+v Rewrite(%q) = %q, want %q", tc.route, tc.in, got, tc.want)
		}
	}
}

func TestAllowsAnyMethodWhenUnset(t *testing.T) {
	r := New([]config.Route{{Name: "a", PathPrefix: "/"}}).Routes()[0]
	for _, m := range []string{"GET", "PATCH", "OPTIONS"} {
		if !r.AllowsMethod(m) {
			t.Errorf("method %s rejected", m)
		}
	}
}

func FuzzMatch(f *testing.F) {
	rt := testRouter()
	f.Add("gw.local", "/api/orders/1", "GET")
	f.Add("x.tenants.example.com:1", "//api", "DELETE")
	f.Add("", "", "")
	f.Fuzz(func(t *testing.T, host, path, method string) {
		res := rt.Match(host, path, method)
		if res.MethodNotAllowed && res.Route == nil {
			t.Fatal("405 without a route")
		}
		if res.Route != nil && !res.MethodNotAllowed && !res.Route.AllowsMethod(method) {
			t.Fatal("matched a route that rejects the method")
		}
		if res.Route != nil && !res.MethodNotAllowed {
			if u := (&url.URL{Path: path}); Canonical(u) {
				if clean := pathpkg.Clean(path); rt.Match(host, clean, method).Route != res.Route {
					t.Fatalf("%q and its clean form %q take different routes", path, clean)
				}
				if out := res.Route.Rewrite(path); !strings.HasPrefix(out, "/") {
					t.Fatalf("Rewrite(%q) = %q", path, out)
				}
			}
		}
	})
}

func BenchmarkMatch(b *testing.B) {
	var routes []config.Route
	for i := range 50 {
		routes = append(routes, config.Route{
			Name: fmt.Sprintf("r%d", i), PathPrefix: fmt.Sprintf("/api/v1/service-%d", i), Upstream: "u",
		})
	}
	routes = append(routes, config.Route{Name: "wild", Host: "*.example.com", PathPrefix: "/", Upstream: "u"})
	rt := New(routes)
	b.ReportAllocs()
	for b.Loop() {
		if res := rt.Match("api.example.com", "/api/v1/service-42/orders/123", "GET"); res.Route == nil {
			b.Fatal("no match")
		}
	}
}
