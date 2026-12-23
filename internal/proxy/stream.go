package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/TheOnemoxh/go-api-gateway/internal/router"
)

// errIdle is the cancellation cause of a streaming request that went quiet.
var errIdle = errors.New("stream idle for longer than the route timeout")

// deadline is a request's time limit across all its tries. Normal routes have a total
// timeout. Streaming routes have an idle timeout instead: it starts over each time a
// byte moves in either direction.
type deadline struct {
	ctx    context.Context
	cancel func()
	idle   *time.Timer // nil on normal routes
	limit  time.Duration
}

func newDeadline(w http.ResponseWriter, r *http.Request, route *router.Route) *deadline {
	limit := route.Timeout.Std()
	if !route.Streaming {
		ctx, cancel := context.WithTimeout(r.Context(), limit)
		return &deadline{ctx: ctx, cancel: cancel, limit: limit}
	}
	// The server's own deadlines are totals set when the request arrived. Writers that
	// cannot change them (tests) have none.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})

	ctx, cancel := context.WithCancelCause(r.Context())
	idle := time.AfterFunc(limit, func() { cancel(errIdle) })
	return &deadline{
		ctx: ctx, limit: limit, idle: idle,
		cancel: func() { idle.Stop(); cancel(nil) },
	}
}

// touch records activity on a streaming request.
func (d *deadline) touch() {
	if d.idle != nil && d.ctx.Err() == nil {
		d.idle.Reset(d.limit)
	}
}

// wentIdle reports whether the idle timeout ended the request.
func (d *deadline) wentIdle() bool { return errors.Is(context.Cause(d.ctx), errIdle) }

// requestBody counts upload progress as activity.
type requestBody struct {
	io.ReadCloser
	limit *deadline
}

func (b requestBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.limit.touch()
	return n, err
}

// responseBody notes an upstream that breaks off mid-response. ReverseProxy only
// reports that as a panic, which looks the same as the client hanging up.
type responseBody struct {
	io.ReadCloser
	a *attempt
}

func (b responseBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.a.limit.touch()
	if err != nil && !errors.Is(err, io.EOF) {
		b.a.bodyErr = err
	}
	return n, err
}

// upgradedConn is the upstream connection after 101 Switching Protocols. ReverseProxy
// needs it to stay writable.
type upgradedConn struct {
	io.ReadWriteCloser
	limit *deadline
}

func (c upgradedConn) Read(p []byte) (int, error) {
	n, err := c.ReadWriteCloser.Read(p)
	c.limit.touch()
	return n, err
}

func (c upgradedConn) Write(p []byte) (int, error) {
	c.limit.touch()
	return c.ReadWriteCloser.Write(p)
}
