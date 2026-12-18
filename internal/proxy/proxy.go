// Package proxy forwards matched requests to an upstream target.
package proxy

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"time"

	"github.com/TheOnemoxh/go-api-gateway/internal/balancer"
	"github.com/TheOnemoxh/go-api-gateway/internal/clientip"
	"github.com/TheOnemoxh/go-api-gateway/internal/middleware"
	"github.com/TheOnemoxh/go-api-gateway/internal/router"
)

// Handler routes a request, picks a target and reverse-proxies to it.
type Handler struct {
	router   *router.Router
	pools    map[string]*balancer.Pool
	resolver *clientip.Resolver
	logger   *slog.Logger
	rp       *httputil.ReverseProxy
	stages   map[*router.Route]http.Handler
}

// Options configures a Handler.
type Options struct {
	Router    *router.Router
	Pools     map[string]*balancer.Pool
	Resolver  *clientip.Resolver
	Logger    *slog.Logger
	Transport http.RoundTripper // nil uses NewTransport()
	// RouteMiddleware returns the stages (auth, rate limiting, ...) that run for a
	// route after it matched and before the request is forwarded. It may be nil.
	RouteMiddleware func(*router.Route) []middleware.Middleware
}

// New returns a proxy handler.
func New(o Options) *Handler {
	h := &Handler{router: o.Router, pools: o.Pools, resolver: o.Resolver, logger: o.Logger}
	tr := o.Transport
	if tr == nil {
		tr = NewTransport()
	}
	h.rp = &httputil.ReverseProxy{
		Rewrite:        h.rewrite,
		Transport:      tr,
		BufferPool:     bufferPool{},
		ErrorHandler:   h.handleError,
		ModifyResponse: h.modifyResponse,
		ErrorLog:       slog.NewLogLogger(o.Logger.Handler(), slog.LevelWarn),
	}
	h.stages = make(map[*router.Route]http.Handler, len(o.Router.Routes()))
	for _, route := range o.Router.Routes() {
		var mws []middleware.Middleware
		if o.RouteMiddleware != nil {
			mws = o.RouteMiddleware(route)
		}
		h.stages[route] = middleware.Chain(h.forwarder(route), mws...)
	}
	return h
}

// NewTransport returns an http.Transport tuned for a gateway: bounded dial and TLS
// handshake times, and a large idle pool per upstream host.
func NewTransport() *http.Transport {
	return &http.Transport{
		Proxy: nil, // never route upstream traffic through an environment proxy
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          1024,
		MaxIdleConnsPerHost:   128,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}

// Headers that carry the caller's identity to upstreams.
const (
	HeaderSubject    = "X-Auth-Subject"
	HeaderAuthMethod = "X-Auth-Method"
)

var identityHeaders = []string{HeaderSubject, HeaderAuthMethod, "X-API-Key"}

type attemptKey struct{}

type attempt struct {
	route  *router.Route
	target *balancer.Target
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	info := middleware.InfoFrom(r.Context())
	res := h.router.Match(r.Host, r.URL.Path, r.Method)
	if res.Route == nil {
		middleware.WriteError(w, r, http.StatusNotFound, "no route matches the request")
		return
	}
	route := res.Route
	info.Route = route.Name
	info.Upstream = route.Upstream
	if res.MethodNotAllowed {
		w.Header().Set("Allow", route.Allow())
		middleware.WriteError(w, r, http.StatusMethodNotAllowed, "method not allowed on this route")
		return
	}
	if r.ContentLength > route.MaxBodyBytes {
		middleware.WriteError(w, r, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = http.MaxBytesReader(w, r.Body, route.MaxBodyBytes)
	}
	h.stages[route].ServeHTTP(w, r)
}

// forwarder returns the final stage for route: pick a target and proxy to it.
func (h *Handler) forwarder(route *router.Route) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.forward(w, r, route)
	})
}

func (h *Handler) forward(w http.ResponseWriter, r *http.Request, route *router.Route) {
	info := middleware.InfoFrom(r.Context())
	pool := h.pools[route.Upstream]
	target := pool.Next()
	if target == nil {
		middleware.WriteError(w, r, http.StatusServiceUnavailable, "no healthy upstream target")
		return
	}
	release := target.Acquire()
	defer release()
	info.Target = target.URL.Host
	info.Attempts++

	ctx, cancel := context.WithTimeout(r.Context(), route.Timeout.Std())
	defer cancel()
	ctx = context.WithValue(ctx, attemptKey{}, &attempt{route: route, target: target})
	h.rp.ServeHTTP(w, r.WithContext(ctx))
}

func (h *Handler) rewrite(pr *httputil.ProxyRequest) {
	a := pr.In.Context().Value(attemptKey{}).(*attempt)
	t := a.target.URL
	out := pr.Out
	out.URL.Scheme = t.Scheme
	out.URL.Host = t.Host
	out.URL.Path = joinPath(t.Path, a.route.Rewrite(pr.In.URL.Path))
	out.URL.RawPath = ""
	if raw := pr.In.URL.RawPath; raw != "" {
		out.URL.RawPath = joinPath(t.EscapedPath(), a.route.Rewrite(raw))
	}
	out.Host = "" // send the target's host; the original goes in X-Forwarded-Host

	// Rewrite strips inbound forwarding headers. Keep the chain only when the direct
	// peer is a trusted proxy, so clients cannot forge their address upstream.
	if h.resolver.IsTrusted(clientip.RemoteAddr(pr.In)) {
		if xff := pr.In.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			out.Header["X-Forwarded-For"] = xff
		}
	}
	pr.SetXForwarded()
	info := middleware.InfoFrom(pr.In.Context())
	out.Header.Set(middleware.HeaderRequestID, info.RequestID)

	// Identity headers are only ever set by the gateway. Inbound copies are dropped so
	// a client cannot claim to be someone else, and API keys never reach upstreams.
	for _, name := range identityHeaders {
		out.Header.Del(name)
	}
	if info.Subject != "" {
		out.Header.Set(HeaderSubject, info.Subject)
		out.Header.Set(HeaderAuthMethod, info.AuthMethod)
	}
}

func (h *Handler) modifyResponse(resp *http.Response) error {
	a := resp.Request.Context().Value(attemptKey{}).(*attempt)
	switch resp.StatusCode {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		a.target.ReportFailure()
	default:
		a.target.ReportSuccess()
	}
	return nil
}

func (h *Handler) handleError(w http.ResponseWriter, r *http.Request, err error) {
	a, _ := r.Context().Value(attemptKey{}).(*attempt)
	var maxBytes *http.MaxBytesError
	switch {
	case errors.As(err, &maxBytes):
		middleware.WriteError(w, r, http.StatusRequestEntityTooLarge, "request body too large")
	case errors.Is(err, context.Canceled):
		// The client went away; the target did nothing wrong. Nobody reads this response.
		w.WriteHeader(499)
	case errors.Is(err, context.DeadlineExceeded) || isTimeout(err):
		if a != nil {
			a.target.ReportFailure()
		}
		middleware.WriteError(w, r, http.StatusGatewayTimeout, "upstream timed out")
	default:
		if a != nil {
			a.target.ReportFailure()
		}
		h.logger.Warn("upstream error",
			slog.String("request_id", middleware.InfoFrom(r.Context()).RequestID),
			slog.Any("error", err))
		middleware.WriteError(w, r, http.StatusBadGateway, "upstream unavailable")
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func joinPath(base, p string) string {
	if base == "" || base == "/" {
		return p
	}
	return strings.TrimSuffix(base, "/") + "/" + strings.TrimPrefix(p, "/")
}

// bufferPool reuses 32 KiB copy buffers across proxied responses.
type bufferPool struct{}

var buffers = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

func (bufferPool) Get() []byte  { return *buffers.Get().(*[]byte) }
func (bufferPool) Put(b []byte) { buffers.Put(&b) }
