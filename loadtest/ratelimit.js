// Distributed rate limiting: one subject fires requests as fast as it can while nginx
// spreads them over both gateway instances. With a shared budget in Redis the number
// of 200s matches the policy (burst 20, 100/min) instead of doubling.
import http from 'k6/http';
import { check } from 'k6';
import { Counter } from 'k6/metrics';
import { BASE, token, bearer } from './lib.js';

const allowed = new Counter('allowed');
const limited = new Counter('limited');

export const options = {
  scenarios: { burst: { executor: 'shared-iterations', vus: 4, iterations: 80, maxDuration: '30s' } },
  thresholds: {
    // Burst of 20 plus what refills (1 per 0.6s) during the few seconds of the test.
    allowed: ['count>=20', 'count<=26'],
    checks: ['rate==1'],
  },
};

export function setup() {
  return { tok: token(`ratelimit-${Date.now()}`) };
}

export default function ({ tok }) {
  const r = http.get(`${BASE}/api/orders/1`, bearer(tok));
  if (r.status === 200) allowed.add(1);
  if (r.status === 429) limited.add(1);
  check(r, {
    '200 or 429': (x) => x.status === 200 || x.status === 429,
    '429 has Retry-After': (x) => x.status !== 429 || Number(x.headers['Retry-After']) >= 1,
  });
}
