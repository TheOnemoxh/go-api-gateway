// Shared helpers for the k6 scenarios. They run inside the compose network:
//   docker compose run --rm k6 run /scripts/smoke.js
import http from 'k6/http';

export const BASE = __ENV.BASE_URL || 'http://lb:8080';
export const IDP = __ENV.IDP_URL || 'http://idp:8080';

// token asks the demo identity provider for a JWT for sub.
export function token(sub) {
  const res = http.post(`${IDP}/token`, { sub }, { tags: { name: 'idp' } });
  if (res.status !== 200) {
    throw new Error(`idp returned ${res.status}: ${res.body}`);
  }
  return res.json('access_token');
}

// tokens returns one token per subject: prefix-0 .. prefix-(n-1).
export function tokens(prefix, n) {
  const out = [];
  for (let i = 0; i < n; i++) out.push(token(`${prefix}-${i}`));
  return out;
}

export function bearer(tok, extraTags) {
  return { headers: { Authorization: `Bearer ${tok}` }, tags: extraTags || {} };
}
