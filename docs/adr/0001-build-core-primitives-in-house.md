# ADR 0001: Build the gateway primitives in-house on the standard library

- Status: accepted
- Date: 2026-12-17

## Context

Mature gateways (Envoy, Kong, Traefik) and libraries (sony/gobreaker, ulule/limiter,
gorilla/mux) already solve routing, balancing, rate limiting and circuit breaking.
This project exists to show how those pieces work and how they interact under load.

## Decision

- Use `net/http` and `net/http/httputil.ReverseProxy` (with the `Rewrite` hook) for
  the data path. No web framework.
- Write the route matcher, both balancing algorithms, health checking, rate limiting
  and the circuit breaker in this repository, each in its own `internal/` package
  with table-driven tests.
- Depend on third-party code only where re-implementing adds no insight: YAML
  parsing, the Redis client, the Prometheus client, JWT parsing, OpenTelemetry.

## Consequences

- Every behaviour is visible and testable, including edge cases such as passive
  ejection timing and smooth weighted round robin ordering.
- The code base is larger than wiring existing libraries together, and it carries the
  burden of proving correctness: the race detector, fuzzing and integration tests run
  in CI.
