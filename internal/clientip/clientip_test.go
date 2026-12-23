package clientip

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestClientIP(t *testing.T) {
	r := New([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("2001:db8::/32"),
	})
	cases := []struct {
		name, remote string
		xff          []string
		want         string
	}{
		{"direct client", "203.0.113.7:5000", nil, "203.0.113.7"},
		{"untrusted peer ignores xff", "203.0.113.7:5000", []string{"1.2.3.4"}, "203.0.113.7"},
		{"trusted peer uses xff", "10.0.0.2:5000", []string{"198.51.100.9"}, "198.51.100.9"},
		{"spoofed left entry ignored", "10.0.0.2:5000", []string{"6.6.6.6, 198.51.100.9"}, "198.51.100.9"},
		{"skips trusted hops", "10.0.0.2:5000", []string{"198.51.100.9, 10.1.1.1"}, "198.51.100.9"},
		{"multiple headers", "10.0.0.2:5000", []string{"198.51.100.9", "10.1.1.1"}, "198.51.100.9"},
		{"all trusted", "10.0.0.2:5000", []string{"10.3.3.3"}, "10.3.3.3"},
		{"malformed hop", "10.0.0.2:5000", []string{"198.51.100.9, garbage"}, "10.0.0.2"},
		{"ipv6 trusted", "[2001:db8::1]:443", []string{"2001:db9::5"}, "2001:db9::5"},
		{"ipv4-mapped peer", "[::ffff:10.0.0.2]:80", []string{"198.51.100.9"}, "198.51.100.9"},
		{"trusted peer no xff", "10.0.0.2:5000", nil, "10.0.0.2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = tc.remote
			for _, v := range tc.xff {
				req.Header.Add("X-Forwarded-For", v)
			}
			if got := r.ClientIP(req); got.String() != tc.want {
				t.Fatalf("ClientIP = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestRemoteAddrWithoutPort(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.1"
	if got := RemoteAddr(req); got.String() != "192.0.2.1" {
		t.Fatalf("RemoteAddr = %s", got)
	}
	req.RemoteAddr = "@"
	if RemoteAddr(req).IsValid() {
		t.Fatal("garbage remote addr parsed as valid")
	}
}

func FuzzClientIP(f *testing.F) {
	f.Add("10.0.0.1:1", "1.2.3.4, 10.0.0.2")
	f.Add("[::1]:1", "::ffff:10.0.0.1,,")
	r := New([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	f.Fuzz(func(t *testing.T, remote, xff string) {
		req := &http.Request{RemoteAddr: remote, Header: http.Header{"X-Forwarded-For": {xff}}}
		peer := RemoteAddr(req)
		if got := r.ClientIP(req); !r.IsTrusted(peer) && got != peer {
			t.Fatalf("untrusted peer %v moved the client IP to %v", peer, got)
		}
	})
}
