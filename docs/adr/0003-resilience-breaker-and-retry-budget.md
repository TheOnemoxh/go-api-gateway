# ADR 0003: Circuit breaker per upstream and budgeted retries

- Status: accepted
- Date: 2026-12-18

## Context

When an upstream degrades, a gateway can make things worse: retries multiply the load
on a service that is already failing, and requests that wait for full timeouts pile up
goroutines and sockets in the gateway itself. Passive ejection (milestone 1) handles
one bad target; it does not help when every target of a service is unhealthy.

## Decision

- **Circuit breaker per upstream**, written in `internal/breaker`. A rolling window of
  time buckets counts calls and failures (5xx, connection errors, timeouts and, if
  configured, calls slower than `slow_call_duration`). At `failure_ratio` with at least
  `min_requests` calls it opens and the gateway answers 503 at once without calling the
  upstream. After `open_timeout` it admits `half_open_probes` probe calls: all must
  succeed to close, one failure reopens it.
- **Retries only where they are safe**: idempotent methods without a body, on another
  target than the one that failed, after exponential backoff with full jitter, within
  the route's overall timeout and an optional `per_try_timeout`.
- **Retry budget per upstream**: retries may add at most `ratio` (default 20%) of the
  requests seen in the last 10 seconds, with a small per-second floor. When the budget
  is spent, the original failure is returned to the client.
- Retrying on a 502/503/504 response works because nothing has been written to the
  client yet: `ModifyResponse` drains and drops the response and the request is sent
  again.

- **A response that breaks off half way is a failure** even though its status was 200, and
  releasing its slot is deferred, because `ReverseProxy` reports the cut as a panic. A
  client that hangs up is not a failure.
- **Results are tied to the breaker state they started in**: a slow call admitted before
  the breaker opened cannot close it later, and a probe that never reports is given up on
  after another `open_timeout`, so the breaker cannot get stuck half-open.
- **`max_in_flight` per upstream** (a bulkhead, off by default) covers the case the breaker
  sees late: a service that is slow but not failing.

## Consequences

- During a full outage the upstream sees at most `1 + ratio` times the incoming load
  instead of `1 + attempts` times, and once the breaker opens it sees only probes.
- POST requests are never retried; clients that need it should send idempotency keys
  and retry themselves.
- Breaker state is per gateway instance. Instances converge quickly because they see
  the same failures; sharing state would put Redis on the failure path.
