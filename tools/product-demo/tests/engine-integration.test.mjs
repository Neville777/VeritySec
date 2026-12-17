import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import { resolve, join } from 'node:path';
import { readFileSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import {
  validateClaims,
  adjudicateClaims,
  inspectEvidence,
  explainAdjudication,
  VERDICT,
  EVIDENCE_ELIGIBILITY,
} from '../lib/engine.mjs';
import { validateInput, ClaimSchema, AssessmentSchema } from '../lib/schemas.mjs';

const ROOT = resolve(import.meta.dirname, '..');
const FIXTURES = resolve(import.meta.dirname, 'fixtures');
const TMP = resolve(ROOT, 'tests', '.tmp-integration');

function loadFixture(name) {
  const fixture = JSON.parse(readFileSync(join(FIXTURES, name), 'utf-8'));
  if (name !== 'sample-assessments.json') return fixture;

  const freshAt = new Date(Date.now() - 1000).toISOString();
  for (const assessment of fixture) {
    if (assessment.captured_at) assessment.captured_at = freshAt;
    for (const evidence of assessment.evidence || []) {
      if (evidence.captured_at) evidence.captured_at = freshAt;
    }
  }
  return fixture;
}

describe('Engine integration tests', () => {
  describe('adjudicateClaims', () => {
    it('adjudicates a claim with two supporting assessments', () => {
      const claims = [loadFixture('sample-claim.json')];
      const assessments = loadFixture('sample-assessments.json');
      const result = adjudicateClaims(claims, assessments);

      assert.equal(result.results.length, 1);
      assert.equal(result.results[0].outcome, 'supported');
      assert.equal(result.summary.supported, 1);
      assert.equal(result.summary.total, 1);
    });

    it('handles claim with no matching assessments', () => {
      const claims = [{ claim_id: 'orphan_claim' }];
      const assessments = loadFixture('sample-assessments.json');
      const result = adjudicateClaims(claims, assessments);

      assert.equal(result.results.length, 1);
      assert.equal(result.results[0].claim_id, 'orphan_claim');
      assert.notEqual(result.results[0].outcome, 'supported');
    });

    it('accepts policy configuration', () => {
      const claims = [loadFixture('sample-claim.json')];
      const assessments = loadFixture('sample-assessments.json');
      const result = adjudicateClaims(claims, assessments, { freshness_strict: true });

      assert.equal(result.results.length, 1);
    });

    it('handles multiple claims', () => {
      const claims = [
        { claim_id: 'test_claim_001', type: 'video.event_present' },
        { claim_id: 'test_claim_002', type: 'video.event_present' },
      ];
      const assessments = loadFixture('sample-assessments.json');
      const result = adjudicateClaims(claims, assessments);

      assert.equal(result.results.length, 2);
      assert.equal(result.summary.total, 2);
    });
  });

  describe('inspectEvidence', () => {
    it('reports valid and invalid evidence', () => {
      const evidence = loadFixture('sample-evidence.json');
      const result = inspectEvidence(evidence);

      assert.equal(result.summary.total, 4);
      assert.ok(result.summary.valid >= 1, 'At least one valid item');
      assert.ok(result.summary.errors >= 1, 'At least one error (bad offset)');
    });

    it('flags missing evidence_id', () => {
      const result = inspectEvidence([{ captured_at: '2026-01-01T00:00:00Z' }]);

      assert.equal(result.summary.errors, 1);
      assert.equal(result.items[0].valid, false);
      assert.ok(result.items[0].issues.some(i => i.field === 'evidence_id'));
    });

    it('flags missing recommended fields', () => {
      const result = inspectEvidence([{ evidence_id: 'bare' }]);

      assert.equal(result.items[0].valid, true);
      assert.ok(result.summary.warnings >= 1);
      assert.ok(result.items[0].issues.some(i =>
        i.severity === 'warning' && i.field === 'captured_at'
      ));
    });

    it('detects invalid sufficiency values', () => {
      const result = inspectEvidence([{
        evidence_id: 'ev1',
        sufficiency: 'maybe',
      }]);

      assert.equal(result.items[0].valid, false);
      assert.ok(result.items[0].issues.some(i => i.field === 'sufficiency'));
    });
  });

  describe('explainAdjudication', () => {
    it('produces readable explanation', () => {
      const claims = [loadFixture('sample-claim.json')];
      const assessments = loadFixture('sample-assessments.json');
      const adjResult = adjudicateClaims(claims, assessments);

      const explanation = explainAdjudication(adjResult.results[0]);

      assert.ok(explanation.text.includes('## Outcome'));
      assert.ok(explanation.text.includes('## Reason'));
      assert.ok(explanation.sections.length >= 2);
    });

    it('handles minimal adjudication object', () => {
      const explanation = explainAdjudication({
        claim_id: 'minimal',
        outcome: 'indeterminate',
        reason_code: 'no_data',
        reason: 'No assessments provided',
      });

      assert.ok(explanation.text.includes('INDETERMINATE'));
      assert.ok(explanation.text.includes('no_data'));
    });

    it('shows per-evidence temporal detail when available', () => {
      const explanation = explainAdjudication({
        claim_id: 'temporal_test',
        outcome: 'supported',
        reason_code: 'supported',
        reason: 'Test',
        adjudication: {
          policy: 'test', policy_version: '1.0.0',
          adjudicated_at: '2026-12-16T00:00:00Z',
          evidence_alignment: [],
          temporal_relevance: [{
            assessment_id: 'asmt_001',
            temporal_relevance: 'relevant',
            observation_time: 1734300000000,
            per_evidence: [
              { evidence_id: 'ev_001', temporal_relevance: 'relevant', observation_time: 1734300000000 },
              { evidence_id: 'ev_002', temporal_relevance: 'unknown', observation_time: null, reason_code: 'no_observation_time' },
            ],
          }],
        },
      });

      assert.ok(explanation.text.includes('ev_001: relevant'));
      assert.ok(explanation.text.includes('ev_002: unknown'));
      assert.ok(explanation.text.includes('no observation time'));
      assert.ok(explanation.text.includes('reason=no_observation_time'));
    });
  });

  describe('Library import safety', () => {
    it('importing engine module has no CLI side effects', () => {
      assert.equal(typeof validateClaims, 'function');
      assert.equal(typeof adjudicateClaims, 'function');
      assert.equal(typeof inspectEvidence, 'function');
      assert.equal(typeof explainAdjudication, 'function');
    });

    it('validateClaims does not accept policy parameter', () => {
      assert.equal(validateClaims.length, 2, 'validateClaims takes exactly 2 parameters (claims, evidence)');
    });
  });

  describe('Schema validation', () => {
    it('validates a correct claim', () => {
      const claim = loadFixture('sample-claim.json');
      const result = validateInput(claim, ClaimSchema);
      assert.equal(result.valid, true);
      assert.equal(result.errors.length, 0);
    });

    it('rejects claim missing claim_id', () => {
      const result = validateInput({ type: 'test' }, ClaimSchema);
      assert.equal(result.valid, false);
      assert.ok(result.errors.some(e => e.path === 'claim_id'));
    });

    it('validates a correct assessment', () => {
      const assessments = loadFixture('sample-assessments.json');
      const result = validateInput(assessments[0], AssessmentSchema);
      assert.equal(result.valid, true);
    });

    it('rejects assessment missing required fields', () => {
      const result = validateInput({ outcome: 'supported' }, AssessmentSchema);
      assert.equal(result.valid, false);
      assert.ok(result.errors.some(e => e.path === 'assessment_id'));
      assert.ok(result.errors.some(e => e.path === 'claim_id'));
    });

    it('rejects non-object input', () => {
      const result = validateInput('not an object', ClaimSchema);
      assert.equal(result.valid, false);
    });

    it('rejects invalid enum values', () => {
      const result = validateInput({
        assessment_id: 'a1',
        claim_id: 'c1',
        outcome: 'maybe',
      }, AssessmentSchema);
      assert.equal(result.valid, false);
      assert.ok(result.errors.some(e => e.path === 'outcome'));
    });
  });

  describe('CLI', () => {
    const CLI = resolve(ROOT, 'bin', 'claimcheck.mjs');

    it('shows help', () => {
      const out = execSync(`node ${CLI} help`, { encoding: 'utf-8' });
      assert.ok(out.includes('claimcheck'));
      assert.ok(out.includes('validate'));
      assert.ok(out.includes('adjudicate'));
      assert.ok(out.includes('inspect'));
    });

    it('inspects evidence from file', () => {
      const evidencePath = join(FIXTURES, 'sample-evidence.json');
      let out;
      try {
        out = execSync(`node ${CLI} inspect --evidence ${evidencePath}`, {
          encoding: 'utf-8',
          stdio: ['pipe', 'pipe', 'pipe'],
        });
      } catch (e) {
        out = e.stdout;
      }
      const result = JSON.parse(out);
      assert.equal(result.summary.total, 4);
    });

    it('adjudicates claims from files', () => {
      const claimPath = join(FIXTURES, 'sample-claim.json');
      mkdirSync(TMP, { recursive: true });
      const assessmentsPath = join(TMP, 'sample-assessments.json');
      writeFileSync(assessmentsPath, JSON.stringify(loadFixture('sample-assessments.json'), null, 2));

      try {
        const out = execSync(
          `node ${CLI} adjudicate --claims ${claimPath} --assessments ${assessmentsPath}`,
          { encoding: 'utf-8', stdio: ['pipe', 'pipe', 'pipe'] }
        );
        const result = JSON.parse(out);
        assert.equal(result.summary.total, 1);
        assert.equal(result.results[0].outcome, 'supported');
      } catch (e) {
        const result = JSON.parse(e.stdout);
        assert.equal(result.summary.total, 1);
      }
    });

    it('writes output to file', () => {
      mkdirSync(TMP, { recursive: true });
      const evidencePath = join(FIXTURES, 'sample-evidence.json');
      const outputPath = join(TMP, 'inspect-output.json');

      try {
        execSync(
          `node ${CLI} inspect --evidence ${evidencePath} --output ${outputPath}`,
          { encoding: 'utf-8', stdio: ['pipe', 'pipe', 'pipe'] }
        );
      } catch (e) {
        // exit code 1 for errors is expected
      }

      const result = JSON.parse(readFileSync(outputPath, 'utf-8'));
      assert.equal(result.summary.total, 4);

      rmSync(TMP, { recursive: true, force: true });
    });

    it('errors on unknown command', () => {
      assert.throws(() => {
        execSync(`node ${CLI} bogus`, { encoding: 'utf-8', stdio: ['pipe', 'pipe', 'pipe'] });
      });
    });

    it('errors on missing required args', () => {
      assert.throws(() => {
        execSync(`node ${CLI} inspect`, { encoding: 'utf-8', stdio: ['pipe', 'pipe', 'pipe'] });
      });
    });
  });
});
