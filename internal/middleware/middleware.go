// Package middleware contains the request-scoped plumbing shared by every route:
// request IDs, access logs, panic recovery and JSON error responses.
package middleware

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/netip"
	"time"
)

// HeaderRequestID is the header used to propagate request IDs.
const HeaderRequestID = "X-Request-ID"

// Credential and identity headers. They live here because auth reads or sets them and
// the proxy must strip every client-supplied copy.
const (
	HeaderAPIKey     = "X-API-Key" //nolint:gosec // a header name, not a credential
	HeaderSubject    = "X-Auth-Subject"
	HeaderAuthMethod = "X-Auth-Method"
)

// Info carries request facts that inner layers fill in and the access log reports.
type Info struct {
	RequestID string
	ClientIP  netip.Addr
	Route     string
	Upstream  string
	Target    string
	Attempts  int
	// Subject is the authenticated caller (JWT sub or API key ID), empty when anonymous.
	Subject    string
	AuthMethod string
	// RateLimited is set when the request was rejected by a rate limit policy.
	RateLimited bool
	// CircuitOpen is set when the upstream's circuit breaker rejected the request.
	CircuitOpen bool
}

type infoKey struct{}

// InfoFrom returns the request's Info. It never returns nil.
func InfoFrom(ctx context.Context) *Info {
	if i, ok := ctx.Value(infoKey{}).(*Info); ok {
		return i
	}
	return &Info{}
}

// WithInfo attaches info to ctx.
func WithInfo(ctx context.Context, info *Info) context.Context {
	return context.WithValue(ctx, infoKey{}, info)
}

// Middleware wraps a handler.
type Middleware func(http.Handler) http.Handler

// Chain applies middlewares so the first one listed is the outermost.
func Chain(h http.Handler, mws ...Middleware) http.Handler {
	for i := len(mws) - 1; i >= 0; i-- {
		h = mws[i](h)
	}
	return h
}

// RequestInfo creates the request's Info, reusing a well-formed incoming request ID
// or generating one, and echoes it in the response.
func RequestInfo(clientIP func(*http.Request) netip.Addr) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := r.Header.Get(HeaderRequestID)
			if !validRequestID(id) {
				id = newRequestID()
			}
			r.Header.Set(HeaderRequestID, id)
			w.Header().Set(HeaderRequestID, id)
			info := &Info{RequestID: id, ClientIP: clientIP(r)}
			next.ServeHTTP(w, r.WithContext(WithInfo(r.Context(), info)))
		})
	}
}

func validRequestID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, c := range id {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func newRequestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// AccessLog writes one structured log line per request, including requests whose
// connection broke mid-response (net/http signals those with a panic).
func AccessLog(logger *slog.Logger) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rec := NewRecorder(w)
			aborted := true
			defer func() {
				info := InfoFrom(r.Context())
				level := slog.LevelInfo
				if rec.Status() >= 500 || aborted {
					level = slog.LevelWarn
				}
				logger.LogAttrs(r.Context(), level, "request",
					slog.String("request_id", info.RequestID),
					slog.String("method", r.Method),
					slog.String("path", r.URL.Path),
					slog.Int("status", rec.Status()),
					slog.Int64("bytes", rec.Bytes()),
					slog.Duration("duration", time.Since(start)),
					slog.String("client_ip", info.ClientIP.String()),
					slog.String("route", info.Route),
					slog.String("upstream", info.Upstream),
					slog.String("target", info.Target),
					slog.Int("attempts", info.Attempts),
					slog.String("subject", info.Subject),
					slog.Bool("rate_limited", info.RateLimited),
					slog.Bool("circuit_open", info.CircuitOpen),
					slog.Bool("aborted", aborted),
				)
			}()
			next.ServeHTTP(rec, r)
			aborted = false
		})
	}
}

// Recover turns a panic in an inner handler into a 500 instead of a dropped connection.
func Recover(logger *slog.Logger) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				v := recover()
				if v == nil {
					return
				}
				if v == http.ErrAbortHandler { //nolint:errorlint // sentinel compared by identity, as net/http does
					panic(v)
				}
				logger.Error("panic serving request",
					slog.Any("panic", v), slog.String("request_id", InfoFrom(r.Context()).RequestID))
				WriteError(w, r, http.StatusInternalServerError, "internal error")
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// WriteError sends a JSON error body with the request ID.
func WriteError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(ErrorBody(r.Context(), msg))
}

// ErrorBody returns the gateway's JSON error document.
func ErrorBody(ctx context.Context, msg string) []byte {
	b, _ := json.Marshal(struct { // two strings: cannot fail
		Error     string `json:"error"`
		RequestID string `json:"request_id,omitempty"`
	}{msg, InfoFrom(ctx).RequestID})
	return append(b, '\n')
}

// Recorder captures the status code and body size written through it.
type Recorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

// NewRecorder wraps w, or returns it when it already is a Recorder, so the tracing,
// metrics and logging layers share one.
func NewRecorder(w http.ResponseWriter) *Recorder {
	if r, ok := w.(*Recorder); ok {
		return r
	}
	return &Recorder{ResponseWriter: w}
}

// WriteHeader records the status code.
func (r *Recorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

// Write records the body size.
func (r *Recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}

// Status returns the response status, 200 if none was written explicitly.
func (r *Recorder) Status() int {
	if r.status == 0 {
		return http.StatusOK
	}
	return r.status
}

// Bytes returns the number of body bytes written.
func (r *Recorder) Bytes() int64 { return r.bytes }

// Unwrap lets http.ResponseController reach Flush and deadlines on the real writer.
func (r *Recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// Flush forwards to the underlying writer so streamed responses are not buffered.
func (r *Recorder) Flush() {
	_ = http.NewResponseController(r.ResponseWriter).Flush()
}
