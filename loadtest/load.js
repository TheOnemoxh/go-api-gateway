// Steady mixed traffic for the Grafana dashboard and the README numbers.
//   RATE=300 DURATION=2m docker compose run --rm k6 run /scripts/load.js
import http from 'k6/http';
import { check } from 'k6';
import { BASE, tokens, bearer } from './lib.js';

const RATE = Number(__ENV.RATE || 150);
const SUBJECTS = Number(__ENV.SUBJECTS || 200); // keeps each subject under 100 req/min

http.setResponseCallback(http.expectedStatuses({ min: 200, max: 299 }, 429));

export const options = {
  scenarios: {
    mixed: {
      executor: 'constant-arrival-rate',
      rate: RATE,
      timeUnit: '1s',
      duration: __ENV.DURATION || '2m',
      preAllocatedVUs: 50,
      maxVUs: 400,
    },
  },
  thresholds: {
    http_req_failed: ['rate<0.01'],
    'http_req_duration{expected_response:true}': ['p(95)<100', 'p(99)<250'],
  },
};

export function setup() {
  return { toks: tokens(`load-${Date.now()}`, SUBJECTS) };
}

export default function ({ toks }) {
  const tok = toks[Math.floor(Math.random() * toks.length)];
  const roll = Math.random();
  let r;
  if (roll < 0.55) {
    r = http.get(`${BASE}/api/orders/${Math.floor(Math.random() * 1000)}`, bearer(tok, { route: 'orders' }));
  } else if (roll < 0.9) {
    r = http.get(`${BASE}/api/users/${Math.floor(Math.random() * 100)}`, bearer(tok, { route: 'users' }));
  } else {
    // Anonymous and limited per IP: most of these become 429 under load, by design.
    r = http.get(`${BASE}/api/catalog/items`, { tags: { route: 'catalog' } });
  }
  check(r, { 'not 5xx': (x) => x.status < 500 });
}
