# Configuration reference

One YAML file. Unknown keys are errors, and every problem is reported at once:

```bash
gateway -config gateway.yaml -validate
```

Durations are strings such as `500ms`, `5s` or `1m30s`. "Required" means there is no default.
`SIGHUP` or `POST /admin/reload` applies everything except `server`, where only
`trusted_proxies` can change without a restart.

## server

| Key | Default | Meaning |
| --- | --- | --- |
| `listen` | `:8080` | Public address |
| `admin_listen` | `127.0.0.1:9090` | Health, metrics and admin API. Must differ from `listen` |
| `admin_token_env` | none | Environment variable with the `/admin` bearer token. Unset or empty disables `/admin` |
| `trusted_proxies` | none | IPs or CIDRs whose `X-Forwarded-*` and trace headers are believed |
| `read_header_timeout` | `5s` | Time to receive the request headers |
| `read_timeout` | `30s` | Time to receive the whole request |
| `write_timeout` | `60s` | Time to answer. No route `timeout` may exceed it, except on streaming routes |
| `idle_timeout` | `120s` | Keep-alive connections without requests |
| `max_header_bytes` | `65536` | Total size of the request headers |
| `drain_delay` | `0s` | After a stop signal, keep serving this long with `/readyz` at 503 so load balancers notice |
| `shutdown_timeout` | `15s` | Then wait this long for running requests |

## tracing

| Key | Default | Meaning |
| --- | --- | --- |
| `enabled` | `false` | Export OpenTelemetry traces |
| `endpoint` | required if enabled | OTLP/HTTP URL, for example `http://jaeger:4318/v1/traces` |
| `service_name` | `go-api-gateway` | |
| `sample_ratio` | `1` | Share of new traces kept, 0 to 1. `0` keeps none |

## auth.jwt

| Key | Default | Meaning |
| --- | --- | --- |
| `jwks_url` or `jwks_file` | one required | Where the public keys are |
| `insecure_jwks` | `false` | Allow `http://` for a `jwks_url` that is not loopback |
| `issuer` | required | Expected `iss` |
| `audience` | required | Expected `aud` |
| `allow_any_audience` | `false` | Lets `audience` be left out |
| `algorithms` | `[RS256, ES256]` | Any of RS, PS and ES 256/384/512, and EdDSA |
| `leeway` | `30s` | Clock difference tolerated for `exp` and `nbf` |
| `refresh_interval` | `10m` | How often keys are fetched again. An unknown `kid` also triggers a fetch, at most once a minute |

## auth.api_keys[]

| Key | Default | Meaning |
| --- | --- | --- |
| `id` | required, unique | Becomes the caller's subject |
| `sha256` | required | Hex digest: `echo -n "$KEY" \| gateway -hash-api-key` |
| `scopes`, `roles` | none | What this key holds, for `require` on routes |

## rate_limit.redis

Leave the section out to limit per instance, in memory.

| Key | Default | Meaning |
| --- | --- | --- |
| `addr` | required | `host:port` |
| `username` | none | |
| `password_env` | none | Environment variable with the password |
| `db` | `0` | |
| `tls` | `false` | TLS 1.2 or later |
| `timeout` | `50ms` | Per call, before the policy's fallback applies |
| `pool_size` | `64` | Connections per instance |

## rate_limit.policies[]

| Key | Default | Meaning |
| --- | --- | --- |
| `name` | required, unique | |
| `requests`, `period` | required | Sustained rate. `period` is at least `1s` |
| `burst` | `requests` | How many may arrive at once |
| `key` | `subject` | `subject` (falls back to IP when anonymous) or `ip` |
| `per_route` | `false` | A separate budget for each route that uses the policy |
| `on_redis_error` | `local` | `local`, `fail_open` or `fail_closed` |

## upstreams[]

| Key | Default | Meaning |
| --- | --- | --- |
| `name` | required, unique | |
| `balancer` | `round_robin` | Or `least_conn`. Both use weights |
| `targets[].url` | required | Absolute `http` or `https` URL without credentials. A path becomes the base path |
| `targets[].weight` | `1` | 1 to 100 |
| `max_in_flight` | `0` (no cap) | Requests at once to the whole upstream, per instance. Beyond it, 503 |
| `health_check.path` | `/healthz` | Active probing is on when the section is present, even empty (`{}`). Any 2xx is healthy |
| `health_check.interval`, `.timeout` | `5s`, `1s` | |
| `health_check.healthy_threshold`, `.unhealthy_threshold` | `2`, `3` | Probes in a row that change the verdict |
| `passive.max_failures` | `0` (off) | Failures in a row (502, 503, 504, connection errors, cut responses) that eject a target |
| `passive.ejection_time` | `30s` | |
| `passive.max_ejection_percent` | `50` | Share of the targets that may be ejected at once |
| `retry_budget.ratio` | `0.2` | Retries allowed as a share of recent requests |
| `retry_budget.min_per_second` | `3` | Floor for quiet upstreams. Both at `0` disable retries |

## upstreams[].circuit_breaker

Off unless the section is present.

| Key | Default | Meaning |
| --- | --- | --- |
| `window`, `buckets` | `10s`, `10` | Rolling window and its resolution |
| `min_requests` | `20` | Calls in the window before it may open |
| `failure_ratio` | `0.5` | Share of failed calls that opens it |
| `slow_call_duration` | `0s` (off) | Slower calls count as failures |
| `open_timeout` | `15s` | Before probing again |
| `half_open_probes` | `3` | Successful probes needed to close |

## routes[]

| Key | Default | Meaning |
| --- | --- | --- |
| `name` | required, unique | Used in logs, metrics and traces |
| `host` | any | Exact, or `*.example.com` for any depth of subdomain |
| `path_prefix` | required | Matched on segment boundaries. The longest wins |
| `methods` | any | `GET` implies `HEAD` |
| `strip_prefix` | `false` | Remove `path_prefix` before forwarding |
| `rewrite_prefix` | none | Or replace it. Not both |
| `upstream` | required | |
| `timeout` | `30s` | Total, across retries. With `streaming`, the longest silence allowed |
| `streaming` | `false` | For WebSocket, server-sent events and long downloads. Lifts the server's read and write timeouts |
| `max_body_bytes` | `10485760` | |
| `auth` | `none` | `none`, `jwt`, `api_key` or `any` (either) |
| `require.scopes` | none | The caller needs all of them (`scope` or `scp` claim, or the key's `scopes`) |
| `require.roles` | none | The caller needs one of them (`roles` claim, or the key's `roles`) |
| `rate_limit` | none | Policy applied after authentication |
| `pre_auth_rate_limit` | none | Policy applied before it. Must have `key: ip` |
| `strip_authorization` | `false` | Do not forward the `Authorization` header |
| `mask_upstream_errors` | `false` | Replace the body of upstream 5xx responses |
| `response_headers.remove`, `.set` | none | Edit upstream response headers, in that order |
| `retries.attempts` | none | 1 to 5 extra tries for idempotent requests without a body |
| `retries.backoff`, `.max_backoff` | `25ms`, `250ms` | Exponential with full jitter |
| `retries.per_try_timeout` | none | Not with `streaming` |

## routes[].cors

Off unless the section is present. The gateway then answers preflights itself and replaces any
CORS headers the service sends.

| Key | Default | Meaning |
| --- | --- | --- |
| `allowed_origins` | required | Such as `https://app.example.com`, or `*` |
| `allowed_headers` | `[Authorization, Content-Type, X-API-Key]` | |
| `exposed_headers` | none | Response headers scripts may read |
| `allow_credentials` | `false` | Needs explicit origins |
| `max_age` | `10m` | How long browsers remember a preflight |
