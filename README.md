# go-api-gateway

An API gateway written from scratch in Go: it sits in front of several HTTP services and gives them routing, load balancing, health checking, authentication, distributed rate limiting, circuit breaking and observability.

![Grafana dashboard while orders-1 and then orders-2 fail: retries and ejection keep errors at zero, then the circuit breaker opens and closes again](docs/img/chaos-dashboard.gif)

*The demo under fault injection (two minutes, sped up): orders-1 fails and is ejected with no client errors thanks to retries, then orders-2 fails too and the circuit breaker opens, answering fast 503s until the services recover. Recorded while `make demo-load` and `make demo-chaos` ran.*

## Features

| Area | What it does |
| --- | --- |
| Routing | Matches by host (exact or `*.wildcard`), path prefix on segment boundaries and method; longest prefix wins. Strip or rewrite the prefix before forwarding. |
| Proxying | Streaming reverse proxy on `net/http/httputil`, `X-Forwarded-*` headers, request IDs propagated end to end, pooled copy buffers. |
| Load balancing | Smooth weighted round robin (nginx's algorithm) and weighted least connections. |
| Health | Active probes per target with healthy/unhealthy thresholds, plus passive outlier ejection after consecutive 502/503/504 or connection errors, capped by `max_ejection_percent` so a failing service is left to the circuit breaker instead of being ejected whole. |
| Authentication | JWT bearer tokens verified against a JWKS (RS/PS/ES/EdDSA, kid rotation, refresh on unknown kid at most once a minute, `alg` pinning against confusion attacks) and API keys stored only as SHA-256 and compared in constant time. The caller's identity reaches upstreams as `X-Auth-Subject`; client-supplied copies are stripped. |
| Distributed rate limiting | GCRA in a single atomic Redis Lua script, shared by every gateway instance. Per subject or per IP, optionally per route. `RateLimit-Policy`, `RateLimit` and `Retry-After` headers. Per-policy behaviour when Redis is down: local fallback, fail open or fail closed. See [ADR 0002](docs/adr/0002-gcra-in-redis-for-rate-limiting.md). |
| Resilience | Circuit breaker per upstream over a rolling window (failure ratio and slow calls, half-open probes). Retries of idempotent requests on another target with exponential backoff, full jitter and a per-try timeout, capped by a retry budget so retries cannot multiply load. See [ADR 0003](docs/adr/0003-resilience-breaker-and-retry-budget.md). |
| Safety | Per-route timeout (504), body size limit (413, also for chunked bodies), header size and slowloris timeouts, real client IP only from trusted proxies. |
| Observability | Prometheus metrics (requests, latency histograms, upstream tries, retries, rate limit decisions, breaker state, live target health) and OpenTelemetry traces over OTLP with W3C `traceparent` propagated to upstreams: one server span per request, one client span per upstream try. |
| Operations | Strict YAML config (unknown keys rejected, every error reported at once), hot reload on `SIGHUP` or `POST /admin/reload` without dropping requests, token-protected admin API, JSON logs with `log/slog`, `/healthz` and `/readyz`, graceful shutdown that drains in-flight requests. See [ADR 0004](docs/adr/0004-hot-reload-by-swapping-immutable-gateways.md). |

## Live demo

**https://gateway.157-137-213-33.sslip.io** runs this stack on a small cloud VM, with a [Grafana dashboard](https://gateway-grafana.157-137-213-33.sslip.io/d/go-api-gateway/go-api-gateway?refresh=5s) and [traces in Jaeger](https://gateway-jaeger.157-137-213-33.sslip.io/search?service=go-api-gateway). A light synthetic load keeps the dashboard moving, and every 30 minutes the fault-injection scenario runs, so the circuit breaker opening and closing shows up there. The landing page has copy-paste `curl` examples; tokens come from `POST /auth/token`. Deployment: [`deploy/oracle`](deploy/oracle) and the `Deploy demo` workflow, which ships `main` after CI passes.

## Run the demo

Requires Docker with Compose. Everything listens on `127.0.0.1` only.

```bash
docker compose up -d --build
make demo-smoke     # k6: every route, auth, headers and errors
make demo-chaos     # k6: fault injection while traffic flows (watch Grafana)
```

| Service | URL | What it is |
| --- | --- | --- |
| Gateway (via nginx) | http://localhost:8080 | Two gateway instances behind a round-robin load balancer |
| Grafana | http://localhost:3000 | Dashboard "go-api-gateway" (anonymous viewer; admin/admin) |
| Jaeger | http://localhost:16686 | Traces: one server span per request, one client span per upstream try |
| Prometheus | http://localhost:9095 | Raw metrics from both instances |
| Admin API | http://localhost:9901, :9902 | Per instance; token `demo-admin-token` unless `GATEWAY_ADMIN_TOKEN` is set |
| Demo IdP | http://localhost:8088 | Issues ES256 JWTs to anyone (demo only) |
| Fault APIs | http://localhost:9911 to :9915 | orders-1, orders-2, users-1, users-2, catalog-1 |

Try it by hand:

```bash
TOKEN=$(curl -s -X POST localhost:8080/auth/token -d sub=alice | jq -r .access_token)
curl -s localhost:8080/api/orders/42 -H "Authorization: Bearer $TOKEN" | jq   # JWT route
curl -s localhost:8080/api/users/me -H "X-API-Key: demo-key" | jq            # API key route
curl -s localhost:8080/api/catalog/items | jq                                # anonymous, 30/min per IP
curl -X PUT localhost:9911/fault -d '{"error_rate":1,"status":503}'          # break orders-1
curl -s -H "Authorization: Bearer demo-admin-token" localhost:9901/admin/upstreams | jq
```

## Results

Measured on a 4 vCPU cloud VM with the whole stack (two gateways, nginx, Redis, five services, Prometheus, Grafana, Jaeger and k6) on the same machine, so the numbers include nginx and Docker networking. The same scenarios run in CI on every push.

| Scenario (`loadtest/`) | Result |
| --- | --- |
| `load.js`: 300 req/s for 60 s, 200 users, mixed routes, JWT + Redis rate limit + tracing | 18,000 requests, 0 errors, p95 1.05 ms, p99 1.26 ms end to end |
| `ratelimit.js`: one user, 80 requests in parallel spread over both instances (burst 20) | exactly 20 allowed, 60 rejected with `429` and `Retry-After`: the budget is shared, not doubled |
| `chaos.js`, orders-1 returns 503 to everything | 0 failed requests: retried on orders-2 within the retry budget, orders-1 ejected |
| `chaos.js`, both orders instances fail | circuit breaker opens, p95 of the fast 503s under 15 ms instead of waiting for timeouts |
| `chaos.js`, after faults clear | breaker half-opens, closes, 0 failed requests |

Go benchmarks of the gateway's own overhead (`make bench`; in-process upstream, no sockets):

| Benchmark | Time per request | Allocations |
| --- | --- | --- |
| Route match among 51 routes (host wildcard + longest prefix) | 45 ns | 1 |
| Smooth weighted round robin pick | 106 ns | 0 |
| Full pipeline: match, request ID, log, metrics, breaker, reverse proxy | 7.1 µs | 87 |
| Same plus API key auth and in-process GCRA limit | 8.7 µs | 99 |
| Same with the shared GCRA limit in Redis (local Redis round trip) | 31.9 µs | 121 |

Pipeline benchmarks run on 4 goroutines, so 7.1 µs per request is about 140,000 requests per second for one process on 4 vCPU before any network I/O.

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

tracing: { enabled: true, endpoint: http://jaeger:4318/v1/traces, sample_ratio: 0.1 }
```

The full example is in [`configs/gateway.yaml`](configs/gateway.yaml).

## Admin API and metrics

The admin listener (`admin_listen`, `:9090` by default) is meant for the internal network only.

| Endpoint | Auth | What it returns |
| --- | --- | --- |
| `GET /healthz` | none | `ok` while the process is up (liveness) |
| `GET /readyz` | none | `ready`, or 503 while draining on shutdown (readiness) |
| `GET /metrics` | none | Prometheus exposition format |
| `GET /admin/routes` | bearer | Routes currently loaded, with auth, rate limit, timeout and retries |
| `GET /admin/upstreams` | bearer | Every target's health, ejection and in-flight count, and each circuit breaker's state and window counts |
| `POST /admin/reload` | bearer | Reloads the config file; 422 with the reason if it is invalid, keeping the running config |

The bearer token is read at startup from the environment variable named by `server.admin_token_env`; without it the `/admin` endpoints answer 404.

```bash
export GATEWAY_ADMIN_TOKEN=$(openssl rand -hex 24)
curl -s -H "Authorization: Bearer $GATEWAY_ADMIN_TOKEN" localhost:9090/admin/upstreams | jq
kill -HUP "$(pidof gateway)"     # same as POST /admin/reload
```

Main metrics:

| Metric | Labels |
| --- | --- |
| `gateway_requests_total` | `route`, `method`, `code` |
| `gateway_request_duration_seconds` (histogram) | `route` |
| `gateway_requests_in_flight` | |
| `gateway_upstream_attempts_total` | `upstream`, `result` |
| `gateway_upstream_duration_seconds` (histogram) | `upstream` |
| `gateway_retries_total` | `upstream` |
| `gateway_ratelimit_decisions_total` | `policy`, `route`, `source` (`redis`, `local`, `fail_open`, ...), `decision` |
| `gateway_circuit_breaker_state` | `upstream` (0 closed, 1 open, 2 half-open) |
| `gateway_upstream_target_healthy`, `gateway_upstream_target_in_flight` | `upstream`, `target` |
| `gateway_config_reloads_total` | `result` |

Label values come from the configuration (route and upstream names) or small fixed sets, never from the request path, so cardinality stays bounded whatever clients send.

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

## Kubernetes

[`deploy/k8s`](deploy/k8s) is a Kustomize base: two replicas with readiness and liveness probes on the admin port, a `preStop` pause so endpoints drop the pod before it drains, a `PodDisruptionBudget`, an HPA on CPU, a `NetworkPolicy` that only lets Prometheus reach the admin port, and the restricted Pod Security profile (non-root, read-only root filesystem, no capabilities). The config is a generated ConfigMap, so a change rolls the pods. CI validates every object with kubeconform, then deploys it to a kind cluster and sends requests through the gateway Service.

```bash
kind create cluster
docker build -t go-api-gateway:demo . && kind load docker-image go-api-gateway:demo
kubectl apply -k deploy/k8s
kubectl -n gateway-demo port-forward svc/gateway 8080:80
```

## Development

```bash
docker run -d -p 6379:6379 redis:8.12-alpine # Redis integration tests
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
- [x] Milestone 4: Prometheus metrics, OpenTelemetry traces, admin API, hot reload
- [x] Milestone 5: docker-compose demo with Grafana, Jaeger and k6, end-to-end tests in CI, benchmarks, Kubernetes manifests deployed to kind in CI
- [x] Milestone 6: public demo on a small VM, deployed from CI

## License

[MIT](LICENSE)
