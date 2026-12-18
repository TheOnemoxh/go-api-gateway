# go-api-gateway

An API gateway written from scratch in Go: it sits in front of several HTTP services and gives them routing, load balancing, health checking, authentication, distributed rate limiting, circuit breaking and observability.

> Work in progress. Milestones 1 to 3 are done; see the [roadmap](#roadmap).

## Features

| Area | What it does |
| --- | --- |
| Routing | Matches by host (exact or `*.wildcard`), path prefix on segment boundaries and method; longest prefix wins. Strip or rewrite the prefix before forwarding. |
| Proxying | Streaming reverse proxy on `net/http/httputil`, `X-Forwarded-*` headers, request IDs propagated end to end, pooled copy buffers. |
| Load balancing | Smooth weighted round robin (nginx's algorithm) and weighted least connections. |
| Health | Active probes per target with healthy/unhealthy thresholds, plus passive outlier ejection after consecutive 502/503/504 or connection errors. |
| Authentication | JWT bearer tokens verified against a JWKS (RS/PS/ES/EdDSA, kid rotation, refresh on unknown kid at most once a minute, `alg` pinning against confusion attacks) and API keys stored only as SHA-256 and compared in constant time. The caller's identity reaches upstreams as `X-Auth-Subject`; client-supplied copies are stripped. |
| Distributed rate limiting | GCRA in a single atomic Redis Lua script, shared by every gateway instance. Per subject or per IP, optionally per route. `RateLimit-Policy`, `RateLimit` and `Retry-After` headers. Per-policy behaviour when Redis is down: local fallback, fail open or fail closed. See [ADR 0002](docs/adr/0002-gcra-in-redis-for-rate-limiting.md). |
| Resilience | Circuit breaker per upstream over a rolling window (failure ratio and slow calls, half-open probes). Retries of idempotent requests on another target with exponential backoff, full jitter and a per-try timeout, capped by a retry budget so retries cannot multiply load. See [ADR 0003](docs/adr/0003-resilience-breaker-and-retry-budget.md). |
| Safety | Per-route timeout (504), body size limit (413, also for chunked bodies), header size and slowloris timeouts, real client IP only from trusted proxies. |
| Operations | Strict YAML config (unknown keys rejected, every error reported at once), JSON logs with `log/slog`, `/healthz` and `/readyz`, graceful shutdown that drains in-flight requests. |

## Quick start

```bash
make build
./bin/gateway -config configs/gateway.yaml -validate   # check a config
./bin/gateway -config configs/gateway.yaml             # run
```

Or with Docker (multi-arch distroless image, runs as non-root):

```bash
docker build -t go-api-gateway .
docker run -p 8080:8080 -p 9090:9090 go-api-gateway
```

## Configuration

```yaml
upstreams:
  - name: orders
    balancer: round_robin          # or least_conn
    targets:
      - { url: http://orders-1:8081, weight: 2 }
      - { url: http://orders-2:8081 }
    health_check: { path: /healthz, interval: 5s, timeout: 1s }
    passive: { max_failures: 5, ejection_time: 30s }

auth:
  jwt: { jwks_url: https://idp.example.com/.well-known/jwks.json, issuer: https://idp.example.com, audience: go-api-gateway }
  api_keys:
    - { id: partner-acme, sha256: c48a01f4... }   # echo -n "$KEY" | gateway -hash-api-key

rate_limit:
  redis: { addr: redis:6379, timeout: 50ms }
  policies:
    - { name: standard, requests: 100, period: 1m, burst: 20, key: subject, on_redis_error: local }

routes:
  - name: orders-api
    path_prefix: /api/orders
    methods: [GET, POST]
    rewrite_prefix: /orders        # /api/orders/42 -> /orders/42
    auth: jwt                      # none, jwt, api_key or any
    rate_limit: standard
    upstream: orders
    timeout: 5s
    max_body_bytes: 1048576
```

The full example is in [`configs/gateway.yaml`](configs/gateway.yaml).

## Error responses

The gateway answers with JSON and always includes the request ID:

```json
{"error": "upstream timed out", "request_id": "8f2c4e0a9b1d4c7e8a6f3b2d1c0e9f8a"}
```

| Status | Cause |
| --- | --- |
| 401 | Missing or invalid JWT / API key (`WWW-Authenticate` set) |
| 404 | No route matches host and path |
| 405 | Route matches but not the method (`Allow` header set) |
| 413 | Body larger than the route's `max_body_bytes` |
| 429 | Rate limit exceeded (`Retry-After` set) |
| 502 | Target refused the connection or hung up |
| 503 | No healthy target in the upstream, or its circuit breaker is open |
| 504 | Target did not answer within the route timeout |

## Development

```bash
docker run -d -p 6379:6379 redis:7-alpine   # Redis integration tests
export REDIS_ADDR=localhost:6379

make race    # tests with the race detector
make cover   # coverage across internal packages
make fuzz    # fuzz the route matcher
make bench   # benchmarks
go run ./cmd/mockupstream -name orders-1   # a fake service with a fault-injection API on :9091
make lint    # golangci-lint v2
make vuln    # govulncheck
```

## Roadmap

- [x] Milestone 1: config, router, reverse proxy, load balancing, health checks, graceful shutdown, CI
- [x] Milestone 2: JWT/JWKS and API key auth, distributed rate limiting (GCRA in Redis with Lua)
- [x] Milestone 3: circuit breaker, retry budget, mock upstream with fault injection
- [ ] Milestone 4: Prometheus metrics, OpenTelemetry traces, admin API, hot reload
- [ ] Milestone 5: docker-compose demo with Grafana and k6, end-to-end tests, benchmarks

## License

[MIT](LICENSE)
