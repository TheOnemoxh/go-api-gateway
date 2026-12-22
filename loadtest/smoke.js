// Smoke test: every route answers as configured. Used by the end-to-end CI job.
import http from 'k6/http';
import { check, group } from 'k6';
import { BASE, token, bearer } from './lib.js';

export const options = {
  vus: 1,
  iterations: 1,
  thresholds: { checks: ['rate==1'] },
};

export function setup() {
  return { tok: token(`smoke-${Date.now()}`) };
}

export default function ({ tok }) {
  group('orders: JWT required', () => {
    const anon = http.get(`${BASE}/api/orders/42`);
    check(anon, {
      'no token -> 401': (r) => r.status === 401,
      'WWW-Authenticate set': (r) => (r.headers['Www-Authenticate'] || '').startsWith('Bearer'),
    });
    const bad = http.get(`${BASE}/api/orders/42`, bearer('not-a-jwt'));
    check(bad, { 'garbage token -> 401': (r) => r.status === 401 });

    const ok = http.get(`${BASE}/api/orders/42`, bearer(tok));
    check(ok, {
      'valid token -> 200': (r) => r.status === 200,
      'prefix rewritten to /orders': (r) => r.json('path') === '/orders/42',
      'served by an orders instance': (r) => String(r.json('instance')).startsWith('orders-'),
      'subject forwarded upstream': (r) => String(r.json('subject')).startsWith('smoke-'),
      'RateLimit headers': (r) => r.headers['Ratelimit'] !== undefined && r.headers['Ratelimit-Policy'] !== undefined,
      'request id returned': (r) => (r.headers['X-Request-Id'] || '').length === 32,
    });
    const del = http.del(`${BASE}/api/orders/42`, null, bearer(tok));
    check(del, { 'method not allowed -> 405': (r) => r.status === 405 && r.headers['Allow'] === 'GET, HEAD, POST' });
  });

  group('users: JWT or API key', () => {
    const key = http.get(`${BASE}/api/users/me`, { headers: { 'X-API-Key': 'demo-key' } });
    check(key, {
      'API key -> 200': (r) => r.status === 200,
      'prefix stripped': (r) => r.json('path') === '/me',
      'key id is the subject': (r) => r.json('subject') === 'partner-acme',
    });
    const wrong = http.get(`${BASE}/api/users/me`, { headers: { 'X-API-Key': 'nope' } });
    check(wrong, { 'wrong API key -> 401': (r) => r.status === 401 });
    const spoof = http.get(`${BASE}/api/users/me`, { headers: { Authorization: `Bearer ${tok}`, 'X-Auth-Subject': 'admin' } });
    check(spoof, { 'client X-Auth-Subject replaced': (r) => r.status === 200 && r.json('subject') !== 'admin' });
  });

  group('catalog: anonymous', () => {
    const r = http.get(`${BASE}/api/catalog/items?page=2`);
    check(r, {
      'anonymous -> 200': (x) => x.status === 200,
      'query preserved': (x) => x.json('query') === 'page=2',
      'served by catalog-1': (x) => x.json('instance') === 'catalog-1',
    });
  });

  group('demo token route', () => {
    const r = http.post(`${BASE}/auth/token`, { sub: 'smoke-via-gateway' });
    check(r, {
      'token through the gateway -> 200': (x) => x.status === 200 && String(x.json('access_token')).split('.').length === 3,
    });
  });

  group('errors', () => {
    const r = http.get(`${BASE}/nowhere`);
    check(r, {
      'unknown path -> 404 JSON': (x) => x.status === 404 && x.json('error') !== undefined && x.json('request_id') !== undefined,
    });
  });
}
