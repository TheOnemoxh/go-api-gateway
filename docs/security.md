# Security model

What the gateway assumes, what it enforces, and what it leaves to you.

## Deployment assumptions

- **TLS ends in front of the gateway** (load balancer, ingress, Caddy). The public listener
  speaks plain HTTP. Connections to upstreams use TLS when the target URL is `https`; there
  is no mutual TLS, so on an untrusted network put a service mesh or a VPN underneath.
- **The admin port is private.** It listens on `127.0.0.1` unless configured otherwise.
  `/metrics`, `/healthz` and `/readyz` need no credentials; `/admin/*` needs a bearer token
  of your choosing and answers 404 when none is set. The Kubernetes example limits the port
  with a NetworkPolicy.
- **`trusted_proxies` lists only your own proxies.** From those addresses the gateway
  believes `X-Forwarded-For`, `-Proto`, `-Host` and trace headers. From anyone else it
  ignores and replaces them. A range that is too wide lets clients choose their own IP, and
  with it their own rate limit.

## Requests

- **Paths must be canonical.** Dot segments, empty segments, backslashes and their encoded
  forms get a 400. Without this, `/public/..%2fprivate` could match the public route here
  and be read as `/private` by the service. A lone `%2F` is allowed and forwarded encoded.
- **Method mismatch never falls through.** If the longest matching prefix does not allow the
  method, the answer is 405, even when a more general route (perhaps with no auth) would.
- **`*.example.com` matches any depth**: `a.example.com` and `a.b.example.com`, not
  `example.com` itself.
- Header size, header time, body size and total time are limited. Streaming routes trade the
  total time for an idle timeout, so set `max_in_flight` on their upstream too.

## Credentials

- **JWT**: only asymmetric algorithms from an allow list; each key is pinned to its own
  algorithm; `exp`, `sub`, `iss` and `aud` are checked. Leaving out `audience` has to be
  asked for with `allow_any_audience`, because it accepts tokens meant for other apps.
  `jwks_url` must be `https` unless `insecure_jwks` is set.
- **Revocation** takes effect when the token expires. Keep lifetimes short.
- **API keys** are stored as SHA-256. That suits long random keys and is not enough for
  passwords people choose: generate them with `openssl rand -hex 32`.
- **Guessing** is slowed with `pre_auth_rate_limit`, which counts per IP before credentials
  are checked. The normal `rate_limit` runs after, so it never sees failed attempts.
- **What upstreams receive**: `X-Auth-Subject` and `X-Auth-Method`, set only by the gateway.
  `X-API-Key` is always removed. The `Authorization` header is forwarded, because some
  services verify it again; set `strip_authorization: true` where they do not need it.
- Upstreams must not be reachable except through the gateway, or those headers can be forged.

## Rate limiting

- IPv6 clients are limited per /64, since a single customer usually controls a whole one.
- JWT subjects and API key ids have separate budgets even when the names are equal.
- When Redis is down, `on_redis_error` decides: `local` (each instance on its own),
  `fail_open` or `fail_closed`. Use `fail_closed` for logins and anything that costs money.

## Good to know

- Health probes request `health_check.path` from the root of the target host. A base path in
  the target URL is not added.
- Upstream error bodies are passed through unless `mask_upstream_errors` is set.
- The config file holds no secrets: passwords and tokens are named by environment variable.
- The `demo` image issues tokens to anyone and lets anyone inject faults. Never expose it.
