# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). No version has been tagged
yet; milestones are listed by the date they reached `main`.

## Unreleased

Corrections from an external review of the code.

### Changed (check your config)

- `auth.jwt.issuer` and `auth.jwt.audience` are required. `allow_any_audience: true` opts out of the audience.
- `jwks_url` must be `https` unless the host is loopback or `insecure_jwks: true` is set.
- `server.admin_listen` defaults to `127.0.0.1:9090` instead of every interface.
- A route `timeout` above `server.write_timeout` is rejected, and so are credentials in target URLs.
- A method the matching route does not allow is a 405. It used to fall through to a more general route.
- Paths with `..`, `//`, backslashes or their encoded forms get a 400.
- The image no longer includes a config or the demo programs, which moved to `--target demo`.

### Added

- Scopes and roles per route, rate limit before authentication, `strip_authorization`.
- Streaming routes with an idle timeout (WebSocket, server-sent events), CORS, response header edits, masked upstream errors.
- `max_in_flight` per upstream, `drain_delay` on shutdown, Redis `pool_size`.
- Metrics for aborted responses, refused requests, auth failures, health changes, signing keys and Redis; Prometheus alert rules.
- `gateway -healthcheck URL` and an image `HEALTHCHECK`.
- Reference for every config key, security model, contributing guide.

### Fixed

- A response cut half way leaked the target's in-flight count and could leave the circuit breaker half-open for good.
- Those responses were also missing from metrics and access logs.
- Late results from before the breaker opened could close it.
- Concurrent requests with an unknown `kid` could each fetch the JWKS, and one client hanging up cancelled the fetch for all.
- A reload with the identity provider down dropped the signing keys; reloads also reset breakers, health and local limits.
- An explicit `0` for `sample_ratio` and `retry_budget` was replaced by the default.
- JWKS keys without a `kid`, or sharing one, were lost.
- `X-Forwarded-Proto` and `-Host` from a trusted proxy were overwritten; trace headers from untrusted clients were believed.
- IPv6 clients could dodge per-IP limits by changing address inside their /64.
- The in-memory limiter could grow without bound.
- The demo answered 502 after a deploy that gave the gateway containers new addresses.

## 2026-12-22

- Milestone 6: public demo deployed from CI.
- Milestone 5: compose demo with Grafana, Jaeger and k6; end-to-end and kind jobs in CI; benchmarks.
- Milestone 4: Prometheus metrics, OpenTelemetry traces, admin API, hot reload.

## 2026-12-18

- Milestone 3: circuit breaker, budgeted retries, mock upstream with fault injection.
- Milestone 2: JWT and API key authentication, distributed rate limiting.
- Milestone 1: routing, proxying, load balancing, health checks, graceful shutdown.
