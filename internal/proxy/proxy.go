// Package proxy forwards matched requests to an upstream target.
package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/codes"

	"github.com/TheOnemoxh/go-api-gateway/internal/balancer"
	"github.com/TheOnemoxh/go-api-gateway/internal/breaker"
	"github.com/TheOnemoxh/go-api-gateway/internal/clientip"
	"github.com/TheOnemoxh/go-api-gateway/internal/middleware"
	"github.com/TheOnemoxh/go-api-gateway/internal/retry"
	"github.com/TheOnemoxh/go-api-gateway/internal/router"
	"github.com/TheOnemoxh/go-api-gateway/internal/telemetry"
)

// Upstream bundles what the proxy needs to send traffic to one upstream.
type Upstream struct {
	Pool    *balancer.Pool
	Breaker *breaker.Breaker // nil when no circuit breaker is configured
	Budget  *retry.Budget
	// MaxInFlight caps concurrent requests; zero means no cap.
	MaxInFlight int64

	inflight atomic.Int64
}

// enter takes a place in the bulkhead. ok is false when the upstream is at capacity.
func (u *Upstream) enter() (leave func(), ok bool) {
	if n := u.inflight.Add(1); u.MaxInFlight > 0 && n > u.MaxInFlight {
		u.inflight.Add(-1)
		return nil, false
	}
	return func() { u.inflight.Add(-1) }, true
}

// Reasons reported to a RejectObserver.
const (
	RejectCapacity    = "capacity"
	RejectCircuitOpen = "circuit_open"
	RejectNoTarget    = "no_target"
)

// RejectObserver is told about requests refused without calling the upstream.
type RejectObserver func(upstream, reason string)

// Handler routes a request, picks a target and reverse-proxies to it.
type Handler struct {
	router    *router.Router
	upstreams map[string]*Upstream
	resolver  *clientip.Resolver
	logger    *slog.Logger
	rp        *httputil.ReverseProxy
	stages    map[*router.Route]http.Handler
	tracer    *telemetry.Tracer
	observe   AttemptObserver
	rejected  RejectObserver
}

// AttemptObserver is told about every upstream try: whether it succeeded, whether
// it was a retry, and how long it took.
type AttemptObserver func(upstream string, ok, retry bool, took time.Duration)

// Options configures a Handler.
type Options struct {
	Router    *router.Router
	Upstreams map[string]*Upstream
	Resolver  *clientip.Resolver
	Logger    *slog.Logger
	Transport http.RoundTripper // nil uses NewTransport()
	// RouteMiddleware returns the stages (auth, rate limiting, ...) that run for a
	// route after it matched and before the request is forwarded. It may be nil.
	RouteMiddleware func(*router.Route) []middleware.Middleware
	// Tracer creates a client span per try and propagates trace context. Required.
	Tracer *telemetry.Tracer
	// OnAttempt may be nil.
	OnAttempt AttemptObserver
	// OnReject may be nil.
	OnReject RejectObserver
}

// New returns a proxy handler.
func New(o Options) *Handler {
	h := &Handler{
		router: o.Router, upstreams: o.Upstreams, resolver: o.Resolver, logger: o.Logger,
		tracer: o.Tracer, observe: o.OnAttempt, rejected: o.OnReject,
	}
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

var identityHeaders = []string{middleware.HeaderSubject, middleware.HeaderAuthMethod, middleware.HeaderAPIKey}

type attemptKey struct{}

// attempt is the state of one try, shared between forward and the ReverseProxy hooks.
type attempt struct {
	route  *router.Route
	target *balancer.Target
	// limit is the request's deadline across all tries; the try's own context may be
	// shorter (per_try_timeout).
	limit *deadline
	// canRetry is set when another try is allowed after this one.
	canRetry bool
	budget   *retry.Budget

	start time.Time

	// Set by the hooks.
	ok    bool // the call counts as a success for the circuit breaker
	retry bool // the hooks suppressed the response so forward tries again
	// alive is set when the target answered with anything but 502/503/504.
	alive bool
	// headersAfter is how long the response headers took.
	headersAfter time.Duration
	// bodyErr is the error that cut the response body short, if one did.
	bodyErr error
}

// errRetry tells the ErrorHandler that ModifyResponse dropped a response to retry.
var errRetry = errors.New("retrying on another target")

// shouldRetry decides, once, whether a failed try is retried. It spends retry budget.
func (a *attempt) shouldRetry() bool {
	if !a.canRetry || a.limit.ctx.Err() != nil || !a.budget.TryRetry() {
		return false
	}
	a.retry = true
	return true
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	info := middleware.InfoFrom(r.Context())
	if !router.Canonical(r.URL) {
		middleware.WriteError(w, r, http.StatusBadRequest, "request path is not canonical")
		return
	}
	if isPreflight(r) {
		// Matched by the method the browser wants to use. OPTIONS itself needs no route.
		res := h.router.Match(r.Host, r.URL.Path, r.Header.Get("Access-Control-Request-Method"))
		if res.Route != nil && !res.MethodNotAllowed && res.Route.CORS != nil {
			info.Route = res.Route.Name
			answerPreflight(w, r, res.Route.CORS)
			return
		}
	}
	res := h.router.Match(r.Host, r.URL.Path, r.Method)
	if res.Route == nil {
		middleware.WriteError(w, r, http.StatusNotFound, "no route matches the request")
		return
	}
	route := res.Route
	info.Route = route.Name
	info.Upstream = route.Upstream
	if route.CORS != nil {
		// Set before any stage runs, so browsers can read a 401 or 429 as well.
		setCORS(w.Header(), route.CORS, r.Header.Get("Origin"))
	}
	if res.MethodNotAllowed {
		w.Header().Set("Allow", res.Allow)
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
	up := h.upstreams[route.Upstream]

	leave, ok := up.enter()
	if !ok {
		w.Header().Set("Retry-After", "1")
		h.refuse(w, r, route, RejectCapacity, "upstream is at capacity")
		return
	}
	defer leave()

	limit := newDeadline(w, r, route)
	defer limit.cancel()
	if route.Streaming && r.Body != nil && r.Body != http.NoBody {
		r.Body = requestBody{r.Body, limit}
	}

	tries := 1
	rc := route.Retries
	if rc != nil && retry.Idempotent(r) {
		tries += rc.Attempts
	}
	up.Budget.RecordRequest()

	var tried []*balancer.Target
	for n := 1; ; n++ {
		target := up.Pool.Next(tried...)
		if target == nil && len(tried) > 0 {
			target = up.Pool.Next() // every healthy target was tried: reuse one
		}
		if target == nil {
			h.refuse(w, r, route, RejectNoTarget, "no healthy upstream target")
			return
		}
		done := func(bool, time.Duration) {}
		if up.Breaker != nil {
			d, err := up.Breaker.Allow()
			if err != nil {
				info.CircuitOpen = true
				h.refuse(w, r, route, RejectCircuitOpen, "circuit breaker open for upstream")
				return
			}
			done = d
		}
		tried = append(tried, target)
		info.Target = target.URL.Host
		info.Attempts = n

		a := &attempt{route: route, target: target, limit: limit, canRetry: n < tries, budget: up.Budget}
		h.try(w, r, a, n, done)
		if !a.retry {
			return
		}
		// Only reached with n < tries, which takes a non-nil rc.
		if !retry.Sleep(limit.ctx, retry.Backoff(n, rc.Backoff.Std(), rc.MaxBackoff.Std())) {
			middleware.WriteError(w, r, http.StatusGatewayTimeout, "upstream timed out")
			return
		}
	}
}

func (h *Handler) refuse(w http.ResponseWriter, r *http.Request, route *router.Route, reason, msg string) {
	if h.rejected != nil {
		h.rejected(route.Upstream, reason)
	}
	middleware.WriteError(w, r, http.StatusServiceUnavailable, msg)
}

// try proxies the request to a.target once. All bookkeeping is deferred because
// ReverseProxy panics with http.ErrAbortHandler when a response breaks off after its
// headers were sent. Skipping it would leak the in-flight count and a breaker probe.
func (h *Handler) try(w http.ResponseWriter, r *http.Request, a *attempt, n int, done func(bool, time.Duration)) {
	ctx, cancel := a.limit.ctx, context.CancelFunc(func() {})
	if rc := a.route.Retries; rc != nil && rc.PerTryTimeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, rc.PerTryTimeout.Std())
	}
	ctx, span := h.tracer.StartAttempt(ctx, a.route.Upstream, a.target.URL.Host, n)
	release := a.target.Acquire()
	a.start = time.Now()

	defer func() {
		took := time.Since(a.start)
		release()
		cancel()
		if a.bodyErr != nil && r.Context().Err() == nil && !a.limit.wentIdle() {
			// The upstream, not the client, cut the response short or ran out of time.
			a.ok, a.alive = false, false
			a.target.ReportFailure()
		}
		if a.alive {
			a.target.ReportSuccess()
		}
		if !a.ok {
			span.SetStatus(codes.Error, "upstream try failed")
		}
		span.End()
		if a.route.Streaming {
			took = a.headersAfter // how long a stream stays open says nothing about health
		}
		done(a.ok, took)
		if h.observe != nil {
			h.observe(a.route.Upstream, a.ok, n > 1, took)
		}
	}()
	h.rp.ServeHTTP(w, r.WithContext(context.WithValue(ctx, attemptKey{}, a)))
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
	trusted := h.resolver.IsTrusted(clientip.RemoteAddr(pr.In))
	if trusted {
		if xff := pr.In.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			out.Header["X-Forwarded-For"] = xff
		}
	}
	pr.SetXForwarded()
	if trusted {
		// The proxy in front knows the scheme and host the client really used.
		for _, name := range []string{"X-Forwarded-Proto", "X-Forwarded-Host"} {
			if v := pr.In.Header.Get(name); v != "" {
				out.Header.Set(name, v)
			}
		}
	} else {
		for _, name := range []string{"Traceparent", "Tracestate", "Baggage"} {
			out.Header.Del(name)
		}
	}
	info := middleware.InfoFrom(pr.In.Context())
	out.Header.Set(middleware.HeaderRequestID, info.RequestID)
	h.tracer.Inject(pr.In.Context(), out.Header)

	// Identity headers are only ever set by the gateway. Inbound copies are dropped so
	// a client cannot claim to be someone else, and API keys never reach upstreams.
	for _, name := range identityHeaders {
		out.Header.Del(name)
	}
	if a.route.StripAuthorization {
		out.Header.Del("Authorization")
	}
	if info.Subject != "" {
		out.Header.Set(middleware.HeaderSubject, info.Subject)
		out.Header.Set(middleware.HeaderAuthMethod, info.AuthMethod)
	}
}

func (h *Handler) modifyResponse(resp *http.Response) error {
	a := resp.Request.Context().Value(attemptKey{}).(*attempt)
	a.headersAfter = time.Since(a.start)
	a.limit.touch()
	a.ok = resp.StatusCode < http.StatusInternalServerError
	switch resp.StatusCode {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		a.target.ReportFailure()
		if a.shouldRetry() {
			// Nothing has been written to the client yet, so this response can be
			// dropped and the request sent to another target.
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()
			return errRetry
		}
	default:
		a.alive = true
	}
	editResponse(resp, a.route.Route)
	if conn, ok := resp.Body.(io.ReadWriteCloser); ok && resp.StatusCode == http.StatusSwitchingProtocols {
		resp.Body = upgradedConn{conn, a.limit}
	} else {
		resp.Body = responseBody{resp.Body, a}
	}
	return nil
}

func (h *Handler) handleError(w http.ResponseWriter, r *http.Request, err error) {
	a := r.Context().Value(attemptKey{}).(*attempt)
	var maxBytes *http.MaxBytesError
	switch {
	case errors.Is(err, errRetry):
		// modifyResponse already decided to retry; forward sends the next try.
	case errors.As(err, &maxBytes):
		a.ok = true // the client's fault, not the upstream's
		middleware.WriteError(w, r, http.StatusRequestEntityTooLarge, "request body too large")
	case errors.Is(err, context.Canceled) && !a.limit.wentIdle():
		// The client went away; the target did nothing wrong. Nobody reads this response.
		a.ok = true
		w.WriteHeader(499)
	case errors.Is(err, context.DeadlineExceeded) || isTimeout(err) || a.limit.wentIdle():
		a.target.ReportFailure()
		if a.shouldRetry() { // only a per-try timeout leaves time for another try
			return
		}
		middleware.WriteError(w, r, http.StatusGatewayTimeout, "upstream timed out")
	default:
		a.target.ReportFailure()
		if a.shouldRetry() {
			return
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
