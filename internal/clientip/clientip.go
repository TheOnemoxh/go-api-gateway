// Package clientip resolves the real client address of a request behind trusted proxies.
package clientip

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Resolver extracts the client IP, honouring X-Forwarded-For only from trusted proxies.
type Resolver struct {
	trusted []netip.Prefix
}

// New returns a resolver that trusts the given proxy networks.
func New(trusted []netip.Prefix) *Resolver { return &Resolver{trusted: trusted} }

// IsTrusted reports whether addr belongs to a trusted proxy network.
func (r *Resolver) IsTrusted(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range r.trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ClientIP returns the client address for req. When the direct peer is a trusted proxy,
// X-Forwarded-For is walked from right to left and the first untrusted hop is returned;
// entries further left are client-controlled and are never believed.
func (r *Resolver) ClientIP(req *http.Request) netip.Addr {
	peer := RemoteAddr(req)
	if !peer.IsValid() || !r.IsTrusted(peer) {
		return peer
	}
	hops := forwardedFor(req.Header)
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			// A malformed hop means the chain cannot be trusted past this point.
			return peer
		}
		a = a.Unmap()
		if !r.IsTrusted(a) {
			return a
		}
		peer = a
	}
	return peer
}

// RemoteAddr parses the direct peer address of req.
func RemoteAddr(req *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}

func forwardedFor(h http.Header) []string {
	var hops []string
	for _, v := range h.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	return hops
}
