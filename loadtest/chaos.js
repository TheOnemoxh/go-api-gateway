// Fault injection while traffic flows, to watch retries, passive ejection and the
// circuit breaker on the dashboard:
//    0-20s  baseline
//   20-45s  orders-1 answers 503 to everything  -> retried on orders-2, then ejected
//   45-65s  orders-2 fails too                  -> breaker opens, fast 503s
//   65-80s  faults cleared                      -> half-open probes, breaker closes
//   80-110s recovered
import http from 'k6/http';
import { check, sleep } from 'k6';
import exec from 'k6/execution';
import { BASE, tokens, bearer } from './lib.js';

const phases = [
  [20, 'baseline'], [45, 'one_down'], [65, 'all_down'], [80, 'recovering'], [110, 'recovered'],
];

function phase() {
  const elapsed = (Date.now() - exec.scenario.startTime) / 1000;
  for (const [end, name] of phases) if (elapsed < end) return name;
  return 'recovered';
}

export const options = {
  scenarios: {
    traffic: {
      executor: 'constant-arrival-rate', exec: 'traffic',
      rate: Number(__ENV.RATE || 50), timeUnit: '1s', duration: '110s',
      preAllocatedVUs: 20, maxVUs: 200,
    },
    faults: { executor: 'per-vu-iterations', exec: 'faults', vus: 1, iterations: 1, maxDuration: '120s' },
  },
  thresholds: {
    'http_req_failed{phase:baseline}': ['rate<0.01'],
    'http_req_failed{phase:one_down}': ['rate<0.03'],
    'http_req_duration{phase:all_down}': ['p(95)<100'],
    'http_req_failed{phase:recovered}': ['rate<0.01'],
  },
};

export function setup() {
  return { toks: tokens(`chaos-${Date.now()}`, 60) };
}

export function traffic({ toks }) {
  const tok = toks[Math.floor(Math.random() * toks.length)];
  const r = http.get(`${BASE}/api/orders/${Math.floor(Math.random() * 1000)}`, bearer(tok, { phase: phase() }));
  check(r, { 'got a response': (x) => x.status !== 0 });
}

function fault(target, body) {
  const url = `http://${target}:9091/fault`;
  const params = { tags: { name: 'fault-api' }, headers: { 'Content-Type': 'application/json' } };
  return body ? http.put(url, JSON.stringify(body), params) : http.del(url, null, params);
}

export function faults() {
  sleep(20);
  fault('orders-1', { error_rate: 1, status: 503 });
  sleep(25);
  fault('orders-2', { error_rate: 1, status: 503 });
  sleep(20);
  fault('orders-1');
  fault('orders-2');
}

export function teardown() {
  fault('orders-1');
  fault('orders-2');
}
