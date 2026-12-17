/**
 * Browser integration tests for the ClaimCheck web interface.
 *
 * Uses Playwright to drive the actual browser UI served by api/server.mjs.
 * Verifies that nontechnical stakeholders can:
 *   1. See the interface and API status
 *   2. Load a template claim
 *   3. Submit for adjudication and see the verdict
 *   4. See the explanation and audit trail
 *   5. Inspect evidence quality
 *   6. See results in history
 *   7. Exercise all three verdict outcomes
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = join(__dirname, '..');

let serverProc, browser, page;
const PORT = 8850;
const BASE = `http://localhost:${PORT}`;

async function waitForServer(url, timeoutMs = 10000) {
  const { default: playwright } = await import('playwright');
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

describe('Browser Integration', () => {
  before(async () => {
    serverProc = spawn('node', ['api/server.mjs', '--port', String(PORT)], {
      cwd: PROJECT_ROOT,
      stdio: 'pipe',
    });

    await waitForServer(`${BASE}/v1/health`);

    const playwright = await import('playwright');
    browser = await playwright.chromium.launch({ headless: true });
    const context = await browser.newContext();
    page = await context.newPage();
  });

  after(async () => {
    if (browser) await browser.close();
    if (serverProc) {
      serverProc.kill('SIGTERM');
      await new Promise(r => setTimeout(r, 500));
    }
  });

  describe('1. Page loads and shows API status', () => {
    it('loads the ClaimCheck interface', async () => {
      await page.goto(BASE);
      const title = await page.title();
      assert.equal(title, 'ClaimCheck');
    });

    it('shows connected API status', async () => {
      await page.waitForSelector('.dot.ok', { timeout: 5000 });
      const statusText = await page.textContent('#statusText');
      assert.ok(statusText.includes('API v'), `expected API version, got: ${statusText}`);
    });

    it('shows the input panel with form fields', async () => {
      assert.ok(await page.isVisible('#claimId'));
      assert.ok(await page.isVisible('#claimText'));
      assert.ok(await page.isVisible('#assessOutcome'));
    });

    it('shows template buttons', async () => {
      const buttons = await page.$$('.templates .btn');
      assert.equal(buttons.length, 3);
    });
  });

  describe('2. Load template and submit — supported', () => {
    it('loads the supported template', async () => {
      await page.click('button:text("Supported example")');
      const claimId = await page.inputValue('#claimId');
      assert.equal(claimId, 'claim_port_reduction');

      const claimText = await page.inputValue('#claimText');
      assert.ok(claimText.includes('Open TCP ports'));
    });

    it('submits and shows SUPPORTED verdict', async () => {
      await page.click('#submitBtn');
      await page.waitForSelector('[data-testid="verdict"]', { timeout: 5000 });

      const verdict = await page.textContent('[data-testid="verdict"]');
      assert.equal(verdict.trim().toLowerCase(), 'supported');
    });

    it('shows the reason', async () => {
      const reason = await page.textContent('[data-testid="reason"]');
      assert.ok(reason.length > 5, `expected a meaningful reason, got: ${reason}`);
    });

    it('provides explanation with provenance', async () => {
      await page.click('details:has([data-testid="explanation"]) summary');
      const explanation = await page.textContent('[data-testid="explanation"]');
      assert.ok(explanation.includes('SUPPORTED'));
      assert.ok(explanation.includes('claim_port_reduction'));
    });

    it('provides audit trail', async () => {
      await page.click('details:has([data-testid="audit-trail"]) summary');
      const audit = await page.textContent('[data-testid="audit-trail"]');
      assert.ok(audit.includes('adjudicated_at'));
      assert.ok(audit.includes('evidence_alignment'));
    });
  });

  describe('3. Unsupported verdict', () => {
    it('loads unsupported template and adjudicates', async () => {
      await page.click('button:text("Unsupported example")');
      await page.click('#submitBtn');
      await page.waitForFunction(() => {
        const badges = document.querySelectorAll('[data-testid="verdict"]');
        return badges.length >= 2;
      }, { timeout: 5000 });

      const badges = await page.$$('[data-testid="verdict"]');
      const latest = await badges[0].textContent();
      assert.equal(latest.trim().toLowerCase(), 'unsupported');
    });
  });

  describe('4. Indeterminate verdict', () => {
    it('loads indeterminate template and adjudicates', async () => {
      await page.click('button:text("Indeterminate example")');
      await page.click('#submitBtn');
      await page.waitForFunction(() => {
        const badges = document.querySelectorAll('[data-testid="verdict"]');
        return badges.length >= 3;
      }, { timeout: 5000 });

      const badges = await page.$$('[data-testid="verdict"]');
      const latest = await badges[0].textContent();
      assert.equal(latest.trim().toLowerCase(), 'indeterminate');
    });
  });

  describe('5. Evidence inspection', () => {
    it('inspects evidence and shows results', async () => {
      await page.click('button:text("Supported example")');
      await page.click('button:text("Inspect evidence")');
      await page.waitForSelector('[data-testid="inspection-card"]', { timeout: 5000 });

      const card = await page.textContent('[data-testid="inspection-card"]');
      assert.ok(card.includes('Evidence inspection'));
      assert.ok(card.includes('valid') || card.includes('Valid'));
    });
  });

  describe('6. History tab', () => {
    it('switches to history tab', async () => {
      await page.click('.tab[data-tab="history"]');
      await page.waitForSelector('#tab-history:not([hidden])');
    });

    it('shows all three verdicts in history', async () => {
      const historyText = await page.textContent('#historyContainer');
      assert.ok(historyText.toLowerCase().includes('supported'));
      assert.ok(historyText.toLowerCase().includes('unsupported'));
      assert.ok(historyText.toLowerCase().includes('indeterminate'));
    });

    it('switches back to results tab', async () => {
      await page.click('.tab[data-tab="results"]');
      await page.waitForSelector('#tab-results:not([hidden])');
      const results = await page.$$('[data-testid="result-card"]');
      assert.ok(results.length >= 3);
    });
  });

  describe('7. Direct API still works', () => {
    it('API health endpoint responds', async () => {
      const r = await fetch(`${BASE}/v1/health`);
      const d = await r.json();
      assert.equal(d.status, 'ok');
    });

    it('API adjudicate endpoint returns structured JSON', async () => {
      const r = await fetch(`${BASE}/v1/adjudicate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          claims: [{ claim_id: 'api_test', type: 'factual', text: 'test', validity: { scope: 'current_state' }, adjudication: { evidence_aggregation: 'all_required' } }],
          assessments: [{ assessment_id: 'a1', claim_id: 'api_test', outcome: 'supported', assessor_type: 'deterministic', evidence_freshness: 'fresh', evidence_completeness: 'full', reason_code: 'test', reason: 'test', captured_at: new Date().toISOString(), active: true, evidence: [{ evidence_id: 'e1', source_recording_id: 's1', captured_at: new Date().toISOString(), sufficiency: 'sufficient' }] }],
        }),
      });
      const d = await r.json();
      assert.equal(d.results[0].outcome, 'supported');
    });
  });
});
