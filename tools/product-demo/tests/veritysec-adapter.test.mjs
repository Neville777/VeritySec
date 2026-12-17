/**
 * VeritySec adapter integration tests.
 *
 * These tests run against a live VeritySec instance.
 * Configuration via environment variables:
 *   VERITYSEC_URL  — base URL (default: https://localhost:8765)
 *   VERITYSEC_USER — username
 *   VERITYSEC_PASS — password
 *
 * Skip: set SKIP_VERITYSEC=1 to skip these tests.
 */

import { describe, it, before } from 'node:test';
import assert from 'node:assert/strict';

import {
  VeritySec,
  transformEvidence,
  buildVulnerabilityExistsClaim,
  buildVulnerabilityConfirmedClaim,
  buildVulnExistsAssessment,
  buildVulnConfirmedAssessment,
  buildScanComparisonClaim,
  buildScanComparisonAssessment,
  verifyVulnerabilities,
  compareEngagements,
  verifySingleVulnerability,
} from '../adapters/veritysec/adapter.mjs';

import { adjudicateClaims, explainAdjudication, VERDICT } from '../lib/engine.mjs';

// Suppress TLS warnings for self-signed cert
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const VERITYSEC_URL = process.env.VERITYSEC_URL || 'https://localhost:8765';
const VERITYSEC_USER = process.env.VERITYSEC_USER;
const VERITYSEC_PASS = process.env.VERITYSEC_PASS;

if (process.env.SKIP_VERITYSEC === '1' || !VERITYSEC_USER || !VERITYSEC_PASS) {
  console.log('VeritySec tests skipped (set VERITYSEC_USER and VERITYSEC_PASS to run)');
  process.exit(0);
}

let client;
let engagements;
let vulns;

// Discover IDs dynamically rather than hardcoding
let juiceShopBenchmarkId;
let juiceShopEvidence2Id;
let sandboxEngagementId;
let confirmedVulnId;

describe('VeritySec Adapter — Live Integration', () => {
  before(async () => {
    try {
      client = await VeritySec.authenticate(VERITYSEC_URL, VERITYSEC_USER, VERITYSEC_PASS);
    } catch (e) {
      console.log('VeritySec not available, skipping:', e.message);
      process.exit(0);
    }

    // Discover engagement IDs from live data
    engagements = await client.getEngagements();
    vulns = await client.getVulnerabilities();

    juiceShopBenchmarkId = engagements.find(e =>
      e.name?.includes('Seeded Benchmark'))?.id;
    juiceShopEvidence2Id = engagements.find(e =>
      e.name?.includes('Evidence Engagement'))?.id;
    sandboxEngagementId = engagements.find(e =>
      e.name?.includes('sandbox'))?.id;
    // Prefer validated (has engagement evidence) over confirmed (may not)
    confirmedVulnId = vulns.find(v => v.confidence === 'validated')?.id
      || vulns.find(v => v.confidence === 'confirmed')?.id;
  });

  // =========================================================================
  // 1. API connectivity
  // =========================================================================

  describe('1. API connectivity', () => {
    it('authenticates and gets health status', async () => {
      const health = await client.getHealth();
      assert.equal(health.status, 'ok');
      assert.ok(health.version);
    });

    it('lists engagements', async () => {
      assert.ok(engagements.length >= 2,
        `Expected ≥2 engagements, got ${engagements.length}`);
    });

    it('lists vulnerabilities', async () => {
      assert.ok(vulns.length >= 3,
        `Expected ≥3 vulnerabilities, got ${vulns.length}`);
    });
  });

  // =========================================================================
  // 2. Evidence transformation
  // =========================================================================

  describe('2. Evidence transformation', () => {
    it('transforms VeritySec evidence into engine format', async () => {
      const engId = juiceShopEvidence2Id || engagements[0]?.id;
      if (!engId) return;

      const evidence = await client.getEngagementEvidence(engId);
      assert.ok(evidence.length > 0);

      const first = evidence[0];
      const content = await client.getEvidenceContent(first.id);
      const transformed = transformEvidence(first, content.content || '');

      assert.ok(transformed.evidence_id, 'must have evidence_id');
      assert.ok(transformed.source_recording_id, 'must have source_recording_id');
      assert.ok(transformed.captured_at, 'must have captured_at');
      assert.ok(transformed.content_hash, 'must have content_hash');
      assert.equal(transformed.integrity, 'verified');
    });

    it('preserves SHA-256 hash from VeritySec', async () => {
      const engId = juiceShopEvidence2Id || engagements[0]?.id;
      if (!engId) return;

      const evidence = await client.getEngagementEvidence(engId);
      const withHash = evidence.find(e => e.sha256);
      assert.ok(withHash, 'at least one evidence item should have sha256');

      const content = await client.getEvidenceContent(withHash.id);
      const transformed = transformEvidence(withHash, content.content || '');
      assert.equal(transformed.content_hash, withHash.sha256);
    });

    it('nmap evidence has substantive content', async () => {
      const engId = juiceShopEvidence2Id || engagements[0]?.id;
      if (!engId) return;

      const evidence = await client.getEngagementEvidence(engId);
      const nmap = evidence.find(e => e.source_tool === 'nmap');
      if (!nmap) {
        console.log('  (no nmap evidence in this engagement, skipping)');
        return;
      }

      const content = await client.getEvidenceContent(nmap.id);
      assert.ok(content.content, 'nmap should have content');
      assert.equal(content.integrity, 'verified');
    });
  });

  // =========================================================================
  // 3. Confirmed vulnerability → supported
  // =========================================================================

  describe('3. Verify confirmed vulnerability', () => {
    it('builds correct claim from confirmed vulnerability', async () => {
      if (!confirmedVulnId) {
        console.log('  (no confirmed vuln found, skipping)');
        return;
      }
      const vuln = vulns.find(v => v.id === confirmedVulnId);
      const claim = buildVulnerabilityExistsClaim(vuln);
      assert.ok(claim.claim_id.includes(vuln.id));
      assert.equal(claim.claim_type, 'vulnerability.exists');
      assert.ok(claim.expected.severity);
    });

    it('adjudicates confirmed vulnerability as supported', async () => {
      if (!confirmedVulnId) {
        console.log('  (no confirmed vuln found, skipping)');
        return;
      }
      const result = await verifySingleVulnerability(client, confirmedVulnId);

      const existsResult = result.results.find(r =>
        r.claim_id.startsWith('vuln_exists_'));
      assert.ok(existsResult, 'should have existence result');
      assert.equal(existsResult.outcome, VERDICT.SUPPORTED,
        `Expected SUPPORTED, got ${existsResult.outcome}: ${existsResult.reason}`);
    });

    it('provides explanation with evidence detail', async () => {
      if (!confirmedVulnId) return;
      const result = await verifySingleVulnerability(client, confirmedVulnId);
      assert.ok(result.explanations, 'should have explanations');
      assert.ok(result.explanations.length > 0);

      const explanation = result.explanations[0];
      assert.ok(explanation.text.includes('Outcome'));
      assert.ok(explanation.sections.length >= 2);
    });
  });

  // =========================================================================
  // 4. Potential vulnerability → indeterminate
  // =========================================================================

  describe('4. Verify potential-confidence vulnerability', () => {
    it('potential vulnerability without linked evidence → indeterminate', () => {
      const potential = vulns.find(v => v.confidence === 'potential');
      if (!potential) {
        console.log('  (no potential vuln found, skipping)');
        return;
      }

      const claim = buildVulnerabilityConfirmedClaim(potential);
      const assessment = buildVulnConfirmedAssessment(potential, [], []);
      assert.equal(assessment.outcome, VERDICT.INDETERMINATE);

      const result = adjudicateClaims([claim], [assessment]);
      assert.equal(result.results[0].outcome, VERDICT.INDETERMINATE);
    });
  });

  // =========================================================================
  // 5. Same-target engagement comparison
  // =========================================================================

  describe('5. Compare same-target engagements', () => {
    it('compares evidence coverage between same-target engagements', async () => {
      if (!juiceShopBenchmarkId || !juiceShopEvidence2Id) {
        console.log('  (need two Juice Shop engagements, skipping)');
        return;
      }

      const result = await compareEngagements(
        client,
        juiceShopBenchmarkId,
        juiceShopEvidence2Id,
        { metric: 'evidence_count' },
      );

      assert.ok(result.results.length === 1);
      const r = result.results[0];
      assert.notEqual(r.outcome, VERDICT.INDETERMINATE,
        'same-target comparison should not be indeterminate from scope mismatch');
    });

    it('correct claimed percentage → supported', async () => {
      if (!juiceShopBenchmarkId || !juiceShopEvidence2Id) return;

      const baselineEvidence = await client.getEngagementEvidence(juiceShopBenchmarkId);
      const currentEvidence = await client.getEngagementEvidence(juiceShopEvidence2Id);

      const baselineCount = baselineEvidence.length;
      const currentCount = currentEvidence.length;
      const actualChange = ((currentCount - baselineCount) / baselineCount) * 100;

      const result = await compareEngagements(
        client,
        juiceShopBenchmarkId,
        juiceShopEvidence2Id,
        {
          metric: 'evidence_count',
          claimedChangePercent: Math.round(actualChange),
          tolerancePercent: 5.0,
        },
      );

      assert.equal(result.results[0].outcome, VERDICT.SUPPORTED,
        `Claimed ${Math.round(actualChange)}%, actual ${actualChange.toFixed(1)}%`);
    });

    it('wrong claimed percentage → unsupported', async () => {
      if (!juiceShopBenchmarkId || !juiceShopEvidence2Id) return;

      const result = await compareEngagements(
        client,
        juiceShopBenchmarkId,
        juiceShopEvidence2Id,
        {
          metric: 'evidence_count',
          claimedChangePercent: 500,
          tolerancePercent: 1.0,
        },
      );

      assert.equal(result.results[0].outcome, VERDICT.UNSUPPORTED);
    });
  });

  // =========================================================================
  // 6. Different-target engagement comparison → indeterminate
  // =========================================================================

  describe('6. Incomparable engagement scopes', () => {
    it('different targets → indeterminate', async () => {
      if (!sandboxEngagementId || !juiceShopEvidence2Id) {
        console.log('  (need sandbox + juice shop engagements, skipping)');
        return;
      }

      const result = await compareEngagements(
        client,
        sandboxEngagementId,
        juiceShopEvidence2Id,
        { metric: 'evidence_count' },
      );

      assert.equal(result.results[0].outcome, VERDICT.INDETERMINATE,
        'Different targets must produce indeterminate');
    });
  });

  // =========================================================================
  // 7. Batch vulnerability verification
  // =========================================================================

  describe('7. Batch vulnerability verification', () => {
    it('verifies all vulnerabilities in one pass', async () => {
      const result = await verifyVulnerabilities(client);

      assert.ok(result.results.length >= 3,
        `Expected ≥3 results, got ${result.results.length}`);
      assert.ok(result.summary.total >= 3);
      assert.ok(result.summary.supported >= 1,
        `Expected ≥1 supported, got ${result.summary.supported}`);
    });

    it('every result has a valid verdict', async () => {
      const result = await verifyVulnerabilities(client);
      const validOutcomes = new Set([
        VERDICT.SUPPORTED, VERDICT.UNSUPPORTED,
        VERDICT.INDETERMINATE, VERDICT.UNVERIFIABLE,
      ]);
      for (const r of result.results) {
        assert.ok(validOutcomes.has(r.outcome),
          `Invalid outcome '${r.outcome}' for claim ${r.claim_id}`);
      }
    });

    it('results are reproducible', async () => {
      const run1 = await verifyVulnerabilities(client);
      const run2 = await verifyVulnerabilities(client);

      assert.equal(run1.results.length, run2.results.length);
      for (let i = 0; i < run1.results.length; i++) {
        assert.equal(run1.results[i].outcome, run2.results[i].outcome,
          `Outcome mismatch at index ${i}: ${run1.results[i].claim_id}`);
      }
    });
  });

  // =========================================================================
  // 8. Engine independence
  // =========================================================================

  describe('8. Engine independence', () => {
    it('engine works without the adapter', () => {
      const claims = [{
        claim_id: 'test_standalone',
        claim_type: 'test',
        text: 'standalone test',
        validity: { scope: 'current_state' },
      }];
      const assessments = [{
        assessment_id: 'a1',
        claim_id: 'test_standalone',
        assessor: 'test',
        assessor_type: 'automated',
        outcome: 'supported',
        evidence: [{
          evidence_id: 'e1',
          captured_at: new Date().toISOString(),
          sufficiency: 'sufficient',
        }],
      }];

      const result = adjudicateClaims(claims, assessments);
      assert.equal(result.results[0].outcome, VERDICT.SUPPORTED);
    });

    it('explainAdjudication works on adapter-produced results', async () => {
      if (!confirmedVulnId) return;
      const result = await verifySingleVulnerability(client, confirmedVulnId);
      for (const r of result.results) {
        const explanation = explainAdjudication(r);
        assert.ok(explanation.text.length > 0);
        assert.ok(explanation.sections.length > 0);
      }
    });
  });

  // =========================================================================
  // 9. Evidence provenance audit trail
  // =========================================================================

  describe('9. Evidence provenance audit trail', () => {
    it('every evidence item preserves VeritySec ID', async () => {
      if (!confirmedVulnId) return;
      const result = await verifySingleVulnerability(client, confirmedVulnId);
      const existsResult = result.results.find(r =>
        r.claim_id.startsWith('vuln_exists_'));

      if (existsResult?.adjudication?.evidence_alignment) {
        for (const ea of existsResult.adjudication.evidence_alignment) {
          for (const er of ea.evidence_results || []) {
            assert.ok(er.evidence_id && er.evidence_id.length > 0,
              `Evidence ID should not be empty: ${er.evidence_id}`);
          }
        }
      }
    });

    it('assessment metadata links back to VeritySec', () => {
      if (!confirmedVulnId) return;
      const vuln = vulns.find(v => v.id === confirmedVulnId);
      const assessment = buildVulnExistsAssessment(vuln, [], []);

      assert.equal(assessment.metadata.vulnerability_id, confirmedVulnId);
      assert.ok(assessment.metadata.confidence);
      assert.ok(assessment.metadata.status);
    });
  });
});
