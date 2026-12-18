# ADR 0004: Hot reload by swapping immutable gateways

- Status: accepted
- Date: 2026-12-18

## Context

Routes, upstreams, keys and rate limit policies change more often than the gateway
binary. Restarting every instance for a config change drops connections and resets
circuit breakers and health state at the worst possible moment. Mutating the running
router, pools and breakers in place under locks would touch every hot path and make
partial updates possible.

## Decision

- A `Gateway` is **immutable**: it is built from one validated `Config` and never
  changed. A `Reloader` holds the current one in an `atomic.Pointer` and every request
  loads it once, so a request runs entirely on one configuration.
- On `SIGHUP` or `POST /admin/reload` the file is read and validated again and a
  **new gateway is built next to the old one**. Its JWKS is fetched and its health
  checkers started before the pointer is swapped. Any error (bad YAML, unknown
  upstream, unreachable Redis client setup) leaves the running gateway untouched and is
  reported as a 422 and in `gateway_config_reloads_total{result="failure"}`.
- After the swap the old gateway's background work stops at once, and its connections
  (Redis client) are closed after `shutdown_timeout`, so requests that started on it
  finish normally.
- **Listener settings do not reload**: addresses, timeouts, header limits and the admin
  token are bound when the process starts. A reload that changes them is rejected with
  a message to restart instead, rather than being half applied.
- Metrics and the tracer are created once per process and shared across gateways, so
  counters do not reset on reload.

## Consequences

- Reload is lock-free on the request path and all-or-nothing.
- Circuit breakers, passive ejections and local rate limit buckets start fresh on every
  reload. Distributed rate limits live in Redis and are not affected. Reloads are
  expected to be rare (deploys of config), so this is acceptable.
- During the grace period two gateways exist and briefly hold two sets of connections.
