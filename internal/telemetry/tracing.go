package telemetry

import (
	"context"
	"fmt"
	"net/http"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/TheOnemoxh/go-api-gateway/internal/config"
	"github.com/TheOnemoxh/go-api-gateway/internal/middleware"
)

// Tracer creates spans for requests and upstream tries and propagates W3C trace
// context to upstreams. With tracing disabled it is a no-op with no exporter.
type Tracer struct {
	tracer     trace.Tracer
	propagator propagation.TextMapPropagator
	shutdown   func(context.Context) error
}

// NewTracer sets up an OTLP/HTTP exporter when cfg is enabled.
func NewTracer(ctx context.Context, cfg config.Tracing, version string) (*Tracer, error) {
	// Baggage is left out on purpose: it would carry client-chosen values to upstreams.
	prop := propagation.TraceContext{}
	if !cfg.Enabled {
		return &Tracer{tracer: noop.NewTracerProvider().Tracer("gateway"), propagator: prop, shutdown: func(context.Context) error { return nil }}, nil
	}
	opts := []otlptracehttp.Option{otlptracehttp.WithEndpointURL(cfg.Endpoint)}
	exp, err := otlptracehttp.New(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("otlp exporter: %w", err)
	}
	res, err := resource.Merge(resource.Default(), resource.NewWithAttributes(semconv.SchemaURL,
		semconv.ServiceName(cfg.ServiceName), semconv.ServiceVersion(version)))
	if err != nil {
		return nil, fmt.Errorf("trace resource: %w", err)
	}
	ratio := 1.0
	if cfg.SampleRatio != nil {
		ratio = *cfg.SampleRatio
	}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp),
		sdktrace.WithResource(res),
		// Follow the caller's sampling decision; sample new traces at the configured ratio.
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(ratio))),
	)
	return &Tracer{tracer: tp.Tracer("github.com/TheOnemoxh/go-api-gateway"), propagator: prop, shutdown: tp.Shutdown}, nil
}

// Shutdown flushes pending spans.
func (t *Tracer) Shutdown(ctx context.Context) error { return t.shutdown(ctx) }

// Middleware starts a server span per request. An incoming traceparent is continued
// only when trusted says the peer may set it: its sampled flag decides whether the
// trace is exported, which is not a choice to give to every client.
// The span is named after the matched route once the inner handlers have run.
func (t *Tracer) Middleware(trusted func(*http.Request) bool, routeOf func(*http.Request) string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if trusted(r) {
			ctx = t.propagator.Extract(ctx, propagation.HeaderCarrier(r.Header))
		}
		ctx, span := t.tracer.Start(ctx, r.Method, trace.WithSpanKind(trace.SpanKindServer),
			trace.WithAttributes(
				semconv.HTTPRequestMethodKey.String(r.Method),
				semconv.URLPath(r.URL.Path),
			))
		rec := middleware.NewRecorder(w)
		aborted := true
		defer func() {
			if route := routeOf(r); route != "" {
				span.SetName(r.Method + " " + route)
				span.SetAttributes(semconv.HTTPRoute(route))
			}
			span.SetAttributes(semconv.HTTPResponseStatusCode(rec.Status()))
			switch {
			case aborted:
				span.SetStatus(codes.Error, "response aborted")
			case rec.Status() >= 500:
				span.SetStatus(codes.Error, http.StatusText(rec.Status()))
			}
			span.End()
		}()
		next.ServeHTTP(rec, r.WithContext(ctx))
		aborted = false
	})
}

// StartAttempt starts a client span for one upstream try.
func (t *Tracer) StartAttempt(ctx context.Context, upstream, target string, n int) (context.Context, trace.Span) {
	return t.tracer.Start(ctx, "upstream "+upstream, trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String("gateway.upstream", upstream),
			semconv.ServerAddress(target),
			attribute.Int("gateway.attempt", n),
		))
}

// Inject writes the trace context of ctx into outgoing headers.
func (t *Tracer) Inject(ctx context.Context, h http.Header) {
	t.propagator.Inject(ctx, propagation.HeaderCarrier(h))
}
