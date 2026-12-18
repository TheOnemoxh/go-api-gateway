# ADR 0002: GCRA in a Redis Lua script for distributed rate limiting

- Status: accepted
- Date: 2026-12-18

## Context

Several gateway instances serve the same clients behind a load balancer. A limit of
100 requests per minute must hold for the client, not per instance. The decision sits
on the hot path of every request, so it must cost one network round trip at most, and
an outage of the shared store must not take the gateway down.

Options considered:

| Algorithm | State per key | Round trips | Burst control |
| --- | --- | --- | --- |
| Fixed window counter | 1 integer | 1 | Allows 2x the limit at window edges |
| Sliding window log | 1 sorted set, one entry per request | 1 | Exact, but memory grows with the rate |
| Sliding window counter | 2 integers | 1 | Approximate |
| Token bucket | 2 values (tokens, timestamp) | 1 | Yes |
| **GCRA** | **1 integer (TAT)** | **1** | **Yes, exact** |

## Decision

- Use the Generic Cell Rate Algorithm. Each key stores only its theoretical arrival
  time (TAT). A request passes when `now >= TAT + emission - tolerance`; passing moves
  TAT forward by one emission interval (`period / requests`).
- Run the step as one Lua script (`EVALSHA`), so read-modify-write is atomic without
  locks or `WATCH` retries, and expire each key when its bucket would be full again.
- Read the clock with Redis `TIME` inside the script, so instances with skewed clocks
  still agree.
- Every policy picks its behaviour while Redis is unreachable: `local` (per-instance
  GCRA with the same math), `fail_open` or `fail_closed`. After an error the gateway
  skips Redis for one second instead of paying a timeout on every request.
- Report the decision with the IETF `RateLimit-Policy` and `RateLimit` headers and
  `Retry-After` on 429.

## Consequences

- One Redis key and one round trip per decision; an integration test proves that two
  instances hammering the same key concurrently allow exactly the burst.
- In `local` fallback a client can get up to N times its budget across N instances
  until Redis recovers. This is logged and visible in metrics.
- Redis Cluster would need hash tags in keys; a single primary is enough for this project.
