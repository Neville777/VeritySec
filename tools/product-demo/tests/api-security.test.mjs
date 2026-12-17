/**
 * API security + multi-tenancy tests (Round 4).
 *
 * Tests:
 *   1. Authentication — missing, invalid, valid API keys
 *   2. Tenant isolation — tenant A cannot see tenant B's audit log
 *   3. Rate limiting — requests beyond limit get 429
 *   4. Audit logging — operations recorded per tenant, retrievable via /v1/audit
 *   5. Public routes — health check and static files work without auth
 *   6. CORS — preflight OPTIONS returns correct headers
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = join(__dirname, '..');

const PORT = 8860;
const BASE = `http://localhost:${PORT}`;

const TENANT_A_KEY = 'test-key-alpha-001';
const TENANT_B_KEY = 'test-key-bravo-002';
const ADMIN_KEY = 'test-key-admin-999';

const API_KEYS = {
  [TENANT_A_KEY]: { tenant: 'tenant_alpha', role: 'user' },
  [TENANT_B_KEY]: { tenant: 'tenant_bravo', role: 'user' },
  [ADMIN_KEY]: { tenant: 'tenant_admin', role: 'admin' },
};

let serverProc;

function authHeaders(key) {
  return { 'Content-Type': 'application/json', 'Authorization': `Bearer ${key}` };
}

function claimPayload(id = 'test_claim') {
  return JSON.stringify({
    claims: [{
      claim_id: id, type: 'factual', text: 'Test claim',
      validity: { scope: 'current_state' },
      adjudication: { evidence_aggregation: 'all_required' },
    }],
    assessments: [{
      assessment_id: `asmt_${id}`, claim_id: id, outcome: 'supported',
      assessor_type: 'deterministic', evidence_freshness: 'fresh',
      evidence_completeness: 'full', reason_code: 'test', reason: 'test',
      captured_at: new Date().toISOString(), active: true,
      evidence: [{ evidence_id: 'e1', source_recording_id: 's1',
        captured_at: new Date().toISOString(), sufficiency: 'sufficient' }],
    }],
  });
}

async function waitForServer(url, timeoutMs = 10000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const r = await fetch(url);
      if (r.ok) return;
    } catch {}
    await new Promise(r => setTimeout(r, 200));
  }
  throw new Error(`Server at ${url} did not start within ${timeoutMs}ms`);
}

describe('API Security + Multi-tenancy', () => {
  before(async () => {
    serverProc = spawn('node', ['api/server.mjs', '--port', String(PORT)], {
      cwd: PROJECT_ROOT,
      stdio: 'pipe',
      env: {
        ...process.env,
        CLAIMCHECK_API_KEYS: JSON.stringify(API_KEYS),
        CLAIMCHECK_RATE_LIMIT: '10,5000',
      },
    });
    await waitForServer(`${BASE}/v1/health`);
  });

  after(async () => {
    if (serverProc) {
      serverProc.kill('SIGTERM');
      await new Promise(r => setTimeout(r, 500));
    }
  });

  // =========================================================================
  // 1. Authentication
  // =========================================================================

  describe('1. Authentication', () => {
    it('rejects request with no Authorization header', async () => {
      const r = await fetch(`${BASE}/v1/adjudicate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: claimPayload(),
      });
      assert.equal(r.status, 401);
      const d = await r.json();
      assert.ok(d.error.includes('Missing Authorization'));
    });

    it('rejects request with invalid key', async () => {
      const r = await fetch(`${BASE}/v1/adjudicate`, {
        method: 'POST',
        headers: authHeaders('invalid-key-123'),
        body: claimPayload(),
      });
      assert.equal(r.status, 403);
      const d = await r.json();
      assert.ok(d.error.includes('Invalid API key'));
    });

    it('rejects malformed Authorization header', async () => {
      const r = await fetch(`${BASE}/v1/adjudicate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Basic dXNlcjpwYXNz' },
        body: claimPayload(),
      });
      assert.equal(r.status, 401);
      const d = await r.json();
      assert.ok(d.error.includes('Invalid Authorization format'));
    });

    it('accepts request with valid key', async () => {
      const r = await fetch(`${BASE}/v1/adjudicate`, {
        method: 'POST',
        headers: authHeaders(TENANT_A_KEY),
        body: claimPayload('auth_test_1'),
      });
      assert.equal(r.status, 200);
      const d = await r.json();
      assert.equal(d.results[0].outcome, 'supported');
    });
  });

  // =========================================================================
  // 2. Tenant isolation
  // =========================================================================

  describe('2. Tenant isolation', () => {
    it('tenant A operations produce audit entries', async () => {
      await fetch(`${BASE}/v1/adjudicate`, {
        method: 'POST',
        headers: authHeaders(TENANT_A_KEY),
        body: claimPayload('tenant_a_claim'),
      });
      const r = await fetch(`${BASE}/v1/audit`, {
        headers: { 'Authorization': `Bearer ${TENANT_A_KEY}` },
      });
      assert.equal(r.status, 200);
      const d = await r.json();
      assert.equal(d.tenant_id, 'tenant_alpha');
      assert.ok(d.entries.length > 0);
      assert.ok(d.entries.every(e => e.tenant_id === 'tenant_alpha'));
    });

    it('tenant B operations are separate', async () => {
      await fetch(`${BASE}/v1/adjudicate`, {
        method: 'POST',
        headers: authHeaders(TENANT_B_KEY),
        body: claimPayload('tenant_b_claim'),
      });
      const r = await fetch(`${BASE}/v1/audit`, {
        headers: { 'Authorization': `Bearer ${TENANT_B_KEY}` },
      });
      const d = await r.json();
      assert.equal(d.tenant_id, 'tenant_bravo');
      assert.ok(d.entries.every(e => e.tenant_id === 'tenant_bravo'));
    });

    it('tenant A cannot see tenant B audit entries', async () => {
      const r = await fetch(`${BASE}/v1/audit`, {
        headers: { 'Authorization': `Bearer ${TENANT_A_KEY}` },
      });
      const d = await r.json();
      const hasBravo = d.entries.some(e => e.tenant_id === 'tenant_bravo');
      assert.equal(hasBravo, false, 'tenant_alpha should not see tenant_bravo entries');
    });

    it('tenant B cannot see tenant A audit entries', async () => {
      const r = await fetch(`${BASE}/v1/audit`, {
        headers: { 'Authorization': `Bearer ${TENANT_B_KEY}` },
      });
      const d = await r.json();
      const hasAlpha = d.entries.some(e => e.tenant_id === 'tenant_alpha');
      assert.equal(hasAlpha, false, 'tenant_bravo should not see tenant_alpha entries');
    });
  });

  // =========================================================================
  // 3. Rate limiting
  // =========================================================================

  describe('3. Rate limiting', () => {
    it('allows requests within limit', async () => {
      const r = await fetch(`${BASE}/v1/adjudicate`, {
        method: 'POST',
        headers: authHeaders(ADMIN_KEY),
        body: claimPayload('rate_ok'),
      });
      assert.equal(r.status, 200);
    });

    it('returns 429 when limit exceeded', async () => {
      const promises = [];
      for (let i = 0; i < 15; i++) {
        promises.push(
          fetch(`${BASE}/v1/adjudicate`, {
            method: 'POST',
            headers: authHeaders(ADMIN_KEY),
            body: claimPayload(`rate_${i}`),
          }),
        );
      }
      const results = await Promise.all(promises);
      const statuses = results.map(r => r.status);
      assert.ok(statuses.includes(429), `expected at least one 429, got: ${[...new Set(statuses)]}`);

      const limited = results.find(r => r.status === 429);
      assert.ok(limited.headers.get('retry-after'), 'should include Retry-After header');
    });

    it('rate limit is per-tenant — other tenant unaffected', async () => {
      const r = await fetch(`${BASE}/v1/adjudicate`, {
        method: 'POST',
        headers: authHeaders(TENANT_B_KEY),
        body: claimPayload('rate_other_tenant'),
      });
      assert.equal(r.status, 200, 'tenant_bravo should not be affected by tenant_admin rate limit');
    });
  });

  // =========================================================================
  // 4. Audit logging
  // =========================================================================

  describe('4. Audit logging', () => {
    it('audit entries have required fields', async () => {
      const r = await fetch(`${BASE}/v1/audit`, {
        headers: { 'Authorization': `Bearer ${TENANT_A_KEY}` },
      });
      const d = await r.json();
      for (const entry of d.entries) {
        assert.ok(entry.id, 'missing id');
        assert.ok(entry.timestamp, 'missing timestamp');
        assert.ok(entry.tenant_id, 'missing tenant_id');
        assert.ok(entry.operation, 'missing operation');
        assert.ok(entry.outcome_summary != null, 'missing outcome_summary');
      }
    });

    it('audit entries include key fingerprint', async () => {
      const r = await fetch(`${BASE}/v1/audit`, {
        headers: { 'Authorization': `Bearer ${TENANT_A_KEY}` },
      });
      const d = await r.json();
      const adjEntries = d.entries.filter(e => e.operation === 'adjudicate');
      assert.ok(adjEntries.length > 0);
      for (const entry of adjEntries) {
        assert.ok(entry.key_fingerprint, 'missing key_fingerprint');
        assert.equal(entry.key_fingerprint.length, 16);
      }
    });

    it('filter audit by operation', async () => {
      const r = await fetch(`${BASE}/v1/audit?operation=adjudicate`, {
        headers: { 'Authorization': `Bearer ${TENANT_A_KEY}` },
      });
      const d = await r.json();
      assert.ok(d.entries.length > 0);
      assert.ok(d.entries.every(e => e.operation === 'adjudicate'));
    });

    it('limit audit entries', async () => {
      const r = await fetch(`${BASE}/v1/audit?limit=1`, {
        headers: { 'Authorization': `Bearer ${TENANT_A_KEY}` },
      });
      const d = await r.json();
      assert.equal(d.entries.length, 1);
    });

    it('audit log requires authentication', async () => {
      const r = await fetch(`${BASE}/v1/audit`);
      assert.equal(r.status, 401);
    });
  });

  // =========================================================================
  // 5. Public routes
  // =========================================================================

  describe('5. Public routes', () => {
    it('health check works without auth', async () => {
      const r = await fetch(`${BASE}/v1/health`);
      assert.equal(r.status, 200);
      const d = await r.json();
      assert.equal(d.status, 'ok');
      assert.equal(d.version, '2.0.0');
    });

    it('static files work without auth', async () => {
      const r = await fetch(`${BASE}/`);
      assert.equal(r.status, 200);
      const html = await r.text();
      assert.ok(html.includes('ClaimCheck'));
    });
  });

  // =========================================================================
  // 6. CORS
  // =========================================================================

  describe('6. CORS', () => {
    it('preflight OPTIONS returns correct headers', async () => {
      const r = await fetch(`${BASE}/v1/adjudicate`, { method: 'OPTIONS' });
      assert.equal(r.status, 204);
      assert.ok(r.headers.get('access-control-allow-origin'));
      assert.ok(r.headers.get('access-control-allow-headers').includes('Authorization'));
    });
  });

  // =========================================================================
  // 7. All endpoints require auth
  // =========================================================================

  describe('7. Auth covers all endpoints', () => {
    for (const endpoint of ['/v1/validate', '/v1/adjudicate', '/v1/inspect', '/v1/explain']) {
      it(`${endpoint} rejects without auth`, async () => {
        const r = await fetch(`${BASE}${endpoint}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: '{}',
        });
        assert.equal(r.status, 401, `${endpoint} should require auth`);
      });
    }
  });
});
