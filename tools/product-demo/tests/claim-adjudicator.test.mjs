#!/usr/bin/env node
/**
 * Adjudication tests — the 11 reviewer-specified scenarios plus extras.
 *
 * Validators produce assessments. The adjudicator produces the environment's
 * current belief. These tests prove that adjudication is reproducible,
 * order-independent, and respects policy.
 */

import {
  adjudicate,
  AdjudicationPolicy,
  createAssessment,
  retractAssessment,
  readjudicate,
  resolveClaimValidity,
  evaluateEvidenceAlignment,
  evaluateSourceIdentity,
  evaluateEvidenceEligibility,
  evaluateEvidenceSufficiency,
  evaluateTemporalRelevance,
  getEligibleObservationTime,
  evaluatePerEvidenceTemporalRelevance,
  getPerEvidenceObservationTimes,
  aggregateAssessmentEvidence,
  EVIDENCE_ELIGIBILITY,
  EVIDENCE_AGGREGATION,
  EVIDENCE_SUFFICIENCY,
  EVIDENCE_ROLE,
  TEMPORAL_RELEVANCE,
} from '../scripts/claim-adjudicator.mjs';
import { strict as assert } from 'assert';

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  ✓ ${name}`);
  } catch (e) {
    failed++;
    console.log(`  ✗ ${name}`);
    console.log(`    ${e.message}`);
  }
}

function makeClaim(overrides = {}) {
  return {
    claim_id: 'claim_001',
    type: 'video.event_present',
    proposition: { event_ref: 'evt_001', event_type: 'typeText' },
    ...overrides,
  };
}

function makeAssessment(overrides = {}) {
  return createAssessment({
    claim_id: 'claim_001',
    source_id: 'recording_001',
    outcome: 'supported',
    assessor_type: 'deterministic',
    verification_method: 'deterministic',
    evidence_freshness: 'unknown',
    evidence_completeness: 'unknown',
    captured_at: new Date().toISOString(),
    validator: { name: 'event-validator', version: '2.0.0' },
    ...overrides,
  });
}

console.log('\n══ Claim Adjudicator Tests ══');

// ─── Scenario 1: One valid supporting observation ──────────────────
console.log('\n── 1. Single assessments ──');

test('one valid supporting assessment → supported', () => {
  const claim = makeClaim();
  const assessments = [makeAssessment({ outcome: 'supported' })];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported');
  assert.equal(result.reason_code, 'supported');
});

// ─── Scenario 2: One valid contradictory observation ───────────────

test('one valid contradictory assessment → unsupported', () => {
  const claim = makeClaim();
  const assessments = [makeAssessment({ outcome: 'unsupported' })];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'unsupported');
  assert.equal(result.reason_code, 'contradicted');
});

// ─── Scenario 3: Both active support and contradiction ─────────────
console.log('\n── 2. Conflict detection ──');

test('supporting + contradicting → indeterminate (conflict)', () => {
  const claim = makeClaim();
  const assessments = [
    makeAssessment({ assessment_id: 'a1', outcome: 'supported', source_id: 'src_1' }),
    makeAssessment({ assessment_id: 'a2', outcome: 'unsupported', source_id: 'src_2' }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'conflicting_active_evidence');
});

// ─── Scenario 4: Supporting evidence retracted → recompute ─────────
console.log('\n── 3. Retraction and recomputation ──');

test('retracting supporting evidence changes outcome', () => {
  const claim = makeClaim();
  const assessments = [
    makeAssessment({ assessment_id: 'a1', outcome: 'supported', source_id: 'src_1' }),
    makeAssessment({ assessment_id: 'a2', outcome: 'unsupported', source_id: 'src_2' }),
  ];

  // Before retraction: conflict
  const before = adjudicate(claim, assessments);
  assert.equal(before.outcome, 'indeterminate');

  // Retract the supporting assessment
  const afterRetraction = retractAssessment(assessments, 'a1');
  const after = readjudicate(claim, afterRetraction);
  assert.equal(after.outcome, 'unsupported',
    'After retracting support, only contradiction remains');
});

// ─── Scenario 5: Contradictory evidence retracted → recompute ──────

test('retracting contradictory evidence changes outcome', () => {
  const claim = makeClaim();
  const assessments = [
    makeAssessment({ assessment_id: 'a1', outcome: 'supported', source_id: 'src_1' }),
    makeAssessment({ assessment_id: 'a2', outcome: 'unsupported', source_id: 'src_2' }),
  ];

  // Before retraction: conflict
  const before = adjudicate(claim, assessments);
  assert.equal(before.outcome, 'indeterminate');

  // Retract the contradicting assessment
  const afterRetraction = retractAssessment(assessments, 'a2');
  const after = readjudicate(claim, afterRetraction);
  assert.equal(after.outcome, 'supported',
    'After retracting contradiction, only support remains');
});

// ─── Scenario 6: Same evidence submitted twice → no inflation ──────
console.log('\n── 4. Deduplication ──');

test('duplicate evidence does not inflate support count', () => {
  const claim = makeClaim();
  const assessments = [
    makeAssessment({ assessment_id: 'a1', outcome: 'supported', source_id: 'src_1', reason_code: 'event_found' }),
    makeAssessment({ assessment_id: 'a2', outcome: 'supported', source_id: 'src_1', reason_code: 'event_found' }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported');
  assert.equal(result.adjudication.input_assessment_ids.length, 1,
    'Duplicate assessments should be deduplicated to 1');
});

test('different sources with same outcome are NOT deduplicated', () => {
  const claim = makeClaim();
  const assessments = [
    makeAssessment({ assessment_id: 'a1', outcome: 'supported', source_id: 'src_1', reason_code: 'event_found' }),
    makeAssessment({ assessment_id: 'a2', outcome: 'supported', source_id: 'src_2', reason_code: 'event_found' }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.adjudication.input_assessment_ids.length, 2,
    'Assessments from different sources should both count');
});

// ─── Scenario 7: Evidence from another recording → reject ──────────
console.log('\n── 5. Source filtering ──');

test('evidence from wrong recording is rejected', () => {
  const claim = makeClaim({ required_source_id: 'recording_001' });
  const assessments = [
    makeAssessment({ outcome: 'supported', source_id: 'recording_002' }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'wrong_source');
});

test('evidence from correct recording is accepted', () => {
  const claim = makeClaim({ required_source_id: 'recording_001' });
  const assessments = [
    makeAssessment({ outcome: 'supported', source_id: 'recording_001' }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported');
});

// ─── Scenario 8: Model supported, deterministic insufficient ───────
console.log('\n── 6. Model vs deterministic policy ──');

test('model says supported + no deterministic support → indeterminate (default policy)', () => {
  const claim = makeClaim();
  const assessments = [
    makeAssessment({
      assessment_id: 'model_1',
      outcome: 'supported',
      assessor_type: 'model',
      verification_method: 'model_judgment',
    }),
    makeAssessment({
      assessment_id: 'det_1',
      outcome: 'indeterminate',
      assessor_type: 'deterministic',
      source_id: 'src_det',
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'model_only_support');
});

test('model says supported + policy allows promotion → supported', () => {
  const claim = makeClaim();
  const policy = new AdjudicationPolicy({ model_can_promote: true });
  const assessments = [
    makeAssessment({
      assessment_id: 'model_1',
      outcome: 'supported',
      assessor_type: 'model',
      verification_method: 'model_judgment',
    }),
  ];
  const result = adjudicate(claim, assessments, policy);
  assert.equal(result.outcome, 'supported',
    'With model_can_promote=true, model support is sufficient');
});

// ─── Scenario 9: Freshness required but unknown → indeterminate ────
console.log('\n── 7. Freshness requirements ──');

test('freshness required + unknown → indeterminate', () => {
  const claim = makeClaim({
    type: 'security.port_state',
    validity: { freshness_required: true, type: 'current_state', max_evidence_age_seconds: 3600 },
  });
  const assessments = [
    makeAssessment({ outcome: 'supported', evidence_freshness: 'unknown' }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'freshness_required_but_unknown');
});

test('freshness required + fresh evidence → supported', () => {
  const claim = makeClaim({
    type: 'security.port_state',
    validity: { freshness_required: true, type: 'current_state', max_evidence_age_seconds: 3600 },
  });
  const assessments = [
    makeAssessment({ outcome: 'supported', evidence_freshness: 'fresh' }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported');
});

test('freshness NOT required + unknown → still supported', () => {
  const claim = makeClaim({ type: 'video.event_present' });
  const assessments = [
    makeAssessment({ outcome: 'supported', evidence_freshness: 'unknown' }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported',
    'Historical event claims do not require fresh evidence');
});

// ─── Scenario 10: Evidence order changes → same result ─────────────
console.log('\n── 8. Order independence ──');

test('assessment order does not affect outcome', () => {
  const claim = makeClaim();
  const a1 = makeAssessment({ assessment_id: 'first', outcome: 'supported', source_id: 'src_1' });
  const a2 = makeAssessment({ assessment_id: 'second', outcome: 'unsupported', source_id: 'src_2' });

  const resultAB = adjudicate(claim, [a1, a2]);
  const resultBA = adjudicate(claim, [a2, a1]);

  assert.equal(resultAB.outcome, resultBA.outcome,
    'Order must not affect outcome');
  assert.equal(resultAB.reason_code, resultBA.reason_code,
    'Order must not affect reason code');
  assert.equal(resultAB.adjudication.input_set_hash, resultBA.adjudication.input_set_hash,
    'Input set hash must be order-independent');
});

// ─── Scenario 11: Policy changes → new adjudication ────────────────
console.log('\n── 9. Policy versioning ──');

test('different policy version produces different adjudication record', () => {
  const claim = makeClaim();
  const assessments = [
    makeAssessment({ outcome: 'supported', assessor_type: 'model', verification_method: 'model_judgment' }),
  ];

  const strictPolicy = new AdjudicationPolicy({ model_can_promote: false, version: '1.0.0' });
  const lenientPolicy = new AdjudicationPolicy({ model_can_promote: true, version: '2.0.0' });

  const strict = adjudicate(claim, assessments, strictPolicy);
  const lenient = adjudicate(claim, assessments, lenientPolicy);

  assert.equal(strict.outcome, 'indeterminate', 'Strict policy blocks model-only support');
  assert.equal(lenient.outcome, 'supported', 'Lenient policy allows model support');
  assert.notEqual(strict.adjudication.policy_version, lenient.adjudication.policy_version);
});

// ─── Additional edge cases ─────────────────────────────────────────
console.log('\n── 10. Edge cases ──');

test('no assessments → indeterminate', () => {
  const claim = makeClaim();
  const result = adjudicate(claim, []);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'no_active_assessments');
});

test('all assessments retracted → indeterminate', () => {
  const claim = makeClaim();
  const assessments = [
    makeAssessment({ assessment_id: 'a1', outcome: 'supported' }),
  ];
  const retracted = retractAssessment(assessments, 'a1');
  const result = adjudicate(claim, retracted);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'no_active_assessments');
});

test('all indeterminate assessments → indeterminate', () => {
  const claim = makeClaim();
  const assessments = [
    makeAssessment({ assessment_id: 'a1', outcome: 'indeterminate', source_id: 'src_1' }),
    makeAssessment({ assessment_id: 'a2', outcome: 'indeterminate', source_id: 'src_2' }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'insufficient_evidence');
});

test('adjudication record includes all input assessment IDs', () => {
  const claim = makeClaim();
  const assessments = [
    makeAssessment({ assessment_id: 'a1', outcome: 'supported', source_id: 'src_1' }),
    makeAssessment({ assessment_id: 'a2', outcome: 'supported', source_id: 'src_2' }),
  ];
  const result = adjudicate(claim, assessments);
  assert.ok(result.adjudication, 'Must include adjudication record');
  assert.ok(result.adjudication.policy, 'Must record policy name');
  assert.ok(result.adjudication.policy_version, 'Must record policy version');
  assert.ok(result.adjudication.adjudicated_at, 'Must record timestamp');
  assert.ok(result.adjudication.input_set_hash, 'Must include input hash');
  assert.equal(result.adjudication.input_assessment_ids.length, 2);
});

test('require_deterministic_for_support blocks model-only', () => {
  const claim = makeClaim();
  const policy = new AdjudicationPolicy({ require_deterministic_for_support: true });
  const assessments = [
    makeAssessment({ outcome: 'supported', assessor_type: 'model' }),
  ];
  const result = adjudicate(claim, assessments, policy);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'no_deterministic_support');
});

test('mixed model + deterministic support passes strict policy', () => {
  const claim = makeClaim();
  const policy = new AdjudicationPolicy({ require_deterministic_for_support: true });
  const assessments = [
    makeAssessment({ assessment_id: 'a1', outcome: 'supported', assessor_type: 'model', source_id: 'model' }),
    makeAssessment({ assessment_id: 'a2', outcome: 'supported', assessor_type: 'deterministic', source_id: 'det' }),
  ];
  const result = adjudicate(claim, assessments, policy);
  assert.equal(result.outcome, 'supported',
    'Deterministic support present — strict policy satisfied');
});

// ─── Validity resolution ───────────────────────────────────────────
console.log('\n── 11. Validity resolution order ──');

test('explicit claim.validity overrides type default', () => {
  const claim = makeClaim({
    type: 'video.event_present',
    validity: { scope: 'current_state', freshness_required: true, max_evidence_age_seconds: 60 },
  });
  const result = resolveClaimValidity(claim);
  assert.equal(result.valid, true);
  assert.equal(result.validity.scope, 'current_state', 'Explicit overrides type default');
  assert.equal(result.validity.freshness_required, true);
  assert.equal(result.validity._source, 'explicit');
});

test('type default used when no explicit validity', () => {
  const claim = makeClaim({ type: 'video.event_present' });
  const result = resolveClaimValidity(claim);
  assert.equal(result.valid, true);
  assert.equal(result.validity.scope, 'historical_event');
  assert.equal(result.validity.freshness_required, false);
  assert.equal(result.validity._source, 'type_default');
});

test('unknown type with no validity returns invalid', () => {
  const claim = makeClaim({ type: 'custom.unknown_type' });
  const result = resolveClaimValidity(claim);
  assert.equal(result.valid, false);
  assert.equal(result.reason_code, 'unknown_claim_validity_policy');
});

test('caption without explicit validity → invalid (scope not defined)', () => {
  const claim = makeClaim({ type: 'video.caption_supported' });
  const result = resolveClaimValidity(claim);
  assert.equal(result.valid, false);
  assert.equal(result.reason_code, 'claim_validity_scope_not_defined');
});

test('caption WITH explicit validity → valid', () => {
  const claim = makeClaim({
    type: 'video.caption_supported',
    validity: { scope: 'historical_event', freshness_required: false },
  });
  const result = resolveClaimValidity(claim);
  assert.equal(result.valid, true);
  assert.equal(result.validity.scope, 'historical_event');
});

test('current_state without max_evidence_age_seconds → invalid', () => {
  const claim = makeClaim({
    type: 'video.event_present',
    validity: { scope: 'current_state', freshness_required: true },
  });
  const result = resolveClaimValidity(claim);
  assert.equal(result.valid, false);
  assert.equal(result.reason_code, 'missing_freshness_requirement');
});

test('historical_interval with explicit validity but no interval → invalid', () => {
  const claim = makeClaim({
    type: 'video.temporal_valid',
    validity: { scope: 'historical_interval', freshness_required: false },
  });
  const result = resolveClaimValidity(claim);
  assert.equal(result.valid, false);
  assert.equal(result.reason_code, 'missing_validity_interval');
});

test('inverted validity interval → invalid', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      valid_from: '2026-12-15T17:00:00Z',
      valid_until: '2026-12-15T16:00:00Z',
    },
  });
  const result = resolveClaimValidity(claim);
  assert.equal(result.valid, false);
  assert.equal(result.reason_code, 'inverted_validity_interval');
});

// ─── Temporal alignment ────────────────────────────────────────────
console.log('\n── 12. Temporal alignment ──');

test('assessment outside validity interval is filtered out', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from: '2026-12-15T16:00:00Z',
      valid_until: '2026-12-15T16:05:00Z',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      validated_at: '2026-12-15T17:00:00Z',
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'temporal_misalignment');
});

test('assessment within validity interval is accepted (captured_at)', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from: '2026-12-15T16:00:00Z',
      valid_until: '2026-12-15T16:05:00Z',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      captured_at: '2026-12-15T16:02:00Z',
      validated_at: '2026-12-15T16:30:00Z',
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported');
});

test('mixed aligned/misaligned: only aligned assessments used', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from: '2026-12-15T16:00:00Z',
      valid_until: '2026-12-15T16:05:00Z',
    },
  });
  const assessments = [
    makeAssessment({
      assessment_id: 'aligned',
      outcome: 'supported',
      source_id: 'src_1',
      captured_at: '2026-12-15T16:02:00Z',
    }),
    makeAssessment({
      assessment_id: 'misaligned',
      outcome: 'unsupported',
      source_id: 'src_2',
      captured_at: '2026-12-15T17:00:00Z',
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported',
    'Misaligned contradiction should be filtered out, leaving only aligned support');
  assert.equal(result.adjudication.input_assessment_ids.length, 1);
});

// ─── Same validator, different temporal requirements ────────────────
console.log('\n── 13. Caption: historical vs current-state ──');

test('historical caption with unknown freshness → supported', () => {
  const claim = makeClaim({
    type: 'video.caption_supported',
    proposition: { text: 'The user clicked the scan button' },
    validity: {
      scope: 'historical_event',
      source_recording_id: 'recording_001',
      freshness_required: false,
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      evidence_freshness: 'unknown',
      source_id: 'recording_001',
      evidence: [
        { evidence_id: 'ev_001', source_recording_id: 'recording_001' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported',
    'Historical caption does not need fresh evidence');
});

test('current-state caption with unknown freshness → indeterminate', () => {
  const claim = makeClaim({
    type: 'video.caption_supported',
    proposition: { text: 'The server currently exposes SSH' },
    validity: {
      scope: 'current_state',
      freshness_required: true,
      max_evidence_age_seconds: 3600,
    },
  });
  const assessments = [
    makeAssessment({ outcome: 'supported', evidence_freshness: 'unknown' }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'Current-state caption requires fresh evidence');
  assert.equal(result.reason_code, 'freshness_required_but_unknown');
});

test('current-state caption with fresh evidence → supported', () => {
  const claim = makeClaim({
    type: 'video.caption_supported',
    proposition: { text: 'The server currently exposes SSH' },
    validity: {
      scope: 'current_state',
      freshness_required: true,
      max_evidence_age_seconds: 3600,
    },
  });
  const assessments = [
    makeAssessment({ outcome: 'supported', evidence_freshness: 'fresh' }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported');
});

test('caption with no explicit validity → indeterminate (scope not defined)', () => {
  const claim = makeClaim({ type: 'video.caption_supported' });
  const assessments = [
    makeAssessment({ outcome: 'supported', evidence_freshness: 'unknown' }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'Caption without explicit validity must be indeterminate — scope is claim_defined but not provided');
  assert.equal(result.reason_code, 'claim_validity_scope_not_defined');
});

// ─── Adjudication record validity metadata ─────────────────────────
console.log('\n── 14. Validity in adjudication record ──');

test('temporal_misalignment result includes resolved_validity', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from: '2026-12-15T16:00:00Z',
      valid_until: '2026-12-15T16:05:00Z',
    },
  });
  const assessments = [
    makeAssessment({ outcome: 'supported', validated_at: '2026-12-15T17:00:00Z' }),
  ];
  const result = adjudicate(claim, assessments);
  assert.ok(result.adjudication.resolved_validity,
    'Temporal misalignment result must include resolved validity');
  assert.equal(result.adjudication.resolved_validity.scope, 'historical_event');
  assert.equal(result.adjudication.resolved_validity.source, 'explicit');
});

// ─── Temporal alignment: captured_at vs validated_at ───────────────
console.log('\n── 15. Evidence capture time (captured_at) ──');

test('late ingestion: evidence captured inside interval but ingested after remains eligible', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from: '2026-12-15T10:00:00Z',
      valid_until: '2026-12-15T10:05:00Z',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      captured_at: '2026-12-15T10:00:00Z',
      validated_at: '2026-12-15T10:15:00Z',
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported',
    'captured_at inside interval → eligible, even though validated_at is outside');
});

test('assessment-time substitution: moving validated_at must not change alignment when captured_at is set', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from: '2026-12-15T10:00:00Z',
      valid_until: '2026-12-15T10:05:00Z',
    },
  });
  // captured_at is OUTSIDE the interval, validated_at is INSIDE
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      captured_at: '2026-12-15T11:00:00Z',
      validated_at: '2026-12-15T10:02:00Z',
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'captured_at outside interval → misaligned, regardless of validated_at');
  assert.equal(result.reason_code, 'temporal_misalignment');
});

test('captured_at on evidence array item is used when top-level captured_at is absent', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from: '2026-12-15T10:00:00Z',
      valid_until: '2026-12-15T10:05:00Z',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      validated_at: '2026-12-15T11:00:00Z',
      evidence: [
        { evidence_id: 'ev_001', captured_at: '2026-12-15T10:02:00Z', source_recording_id: 'rec_1' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported',
    'captured_at from evidence array should be used for alignment');
});

test('boundary conditions: captured_at exactly at valid_from and valid_until (inclusive)', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from: '2026-12-15T10:00:00Z',
      valid_until: '2026-12-15T10:05:00Z',
    },
  });
  // Exactly at valid_from
  const atStart = adjudicate(claim, [
    makeAssessment({ outcome: 'supported', captured_at: '2026-12-15T10:00:00Z' }),
  ]);
  assert.equal(atStart.outcome, 'supported',
    'captured_at exactly at valid_from should be inclusive');

  // Exactly at valid_until
  const atEnd = adjudicate(claim, [
    makeAssessment({ outcome: 'supported', captured_at: '2026-12-15T10:05:00Z' }),
  ]);
  assert.equal(atEnd.outcome, 'supported',
    'captured_at exactly at valid_until should be inclusive');
});

test('historical claim without captured_at → indeterminate (no validated_at fallback)', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from: '2026-12-15T10:00:00Z',
      valid_until: '2026-12-15T10:05:00Z',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      validated_at: '2026-12-15T10:02:00Z',
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'Historical claims must have captured_at — validated_at is not a substitute for observation time');
  assert.equal(result.reason_code, 'temporal_misalignment');
});

test('non-historical claim uses captured_at for observation time', () => {
  const claim = makeClaim({
    validity: {
      scope: 'production_artifact',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from: '2026-12-15T10:00:00Z',
      valid_until: '2026-12-15T10:05:00Z',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      captured_at: '2026-12-15T10:02:00Z',
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported',
    'production_artifact scope uses captured_at for observation time');
});

test('no captured_at and no validated_at → misaligned', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from: '2026-12-15T10:00:00Z',
      valid_until: '2026-12-15T10:05:00Z',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      validated_at: undefined,
    }),
  ];
  // Remove validated_at
  delete assessments[0].validated_at;
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'temporal_misalignment');
});

// ─── Source identity from validity metadata ───────────────────────
console.log('\n── 16. Source identity (source_recording_id) ──');

test('wrong recording: evidence from another recording rejected via validity', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'recording_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'recording_B',
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'source_identity_mismatch');
});

test('correct recording: evidence from matching recording accepted', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'recording_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'recording_A',
      evidence: [
        { evidence_id: 'ev_001', source_recording_id: 'recording_A' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported');
});

test('mixed recordings: only matching recording evidence used', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'recording_A',
    },
  });
  const assessments = [
    makeAssessment({
      assessment_id: 'right_rec',
      outcome: 'supported',
      source_id: 'recording_A',
      evidence: [
        { evidence_id: 'ev_good', source_recording_id: 'recording_A' },
      ],
    }),
    makeAssessment({
      assessment_id: 'wrong_rec',
      outcome: 'unsupported',
      source_id: 'recording_B',
      evidence: [
        { evidence_id: 'ev_bad', source_recording_id: 'recording_B' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported',
    'Contradiction from wrong recording should be filtered out');
});

test('no source_recording_id on validity → all sources accepted', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'any_recording',
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported');
});

// ─── Evidence-level source identity ───────────────────────────────
console.log('\n── 17. Evidence-level source identity ──');

test('evidence items with correct source_recording_id → accepted', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'recording_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'recording_A',
      evidence: [
        { evidence_id: 'ev_001', source_recording_id: 'recording_A', captured_at: '2026-12-15T10:00:00Z' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported');
});

test('evidence items from wrong recording → rejected (even if assessment source_id matches)', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'recording_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'recording_A',
      evidence: [
        { evidence_id: 'ev_001', source_recording_id: 'recording_B', captured_at: '2026-12-15T10:00:00Z' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'Evidence-level source identity overrides assessment-level source_id');
  assert.equal(result.reason_code, 'source_identity_mismatch');
});

test('mixed evidence from different recordings → rejected', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'recording_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'recording_A',
      evidence: [
        { evidence_id: 'ev_001', source_recording_id: 'recording_A' },
        { evidence_id: 'ev_002', source_recording_id: 'recording_B' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'All evidence items must come from the correct recording');
});

test('evidence without source_recording_id → indeterminate (provenance gap)', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'recording_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'recording_A',
      evidence: [
        { evidence_id: 'ev_001' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'Evidence without source_recording_id is a provenance gap — assessment-level source_id cannot silently inherit');
});

test('assessment with no evidence items but no eligibility checks → supported', () => {
  const claim = makeClaim({
    validity: {
      scope: 'current_state',
      freshness_required: true,
      max_evidence_age_seconds: 3600,
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      evidence: [],
      evidence_freshness: 'fresh',
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported',
    'No evidence items and no eligibility checks → assessment-level pass-through');
});

// ─── Interval extraction & provenance ─────────────────────────────
console.log('\n── 18. Claim extraction provenance ──');

test('invalid captured_at date → temporally misaligned', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from: '2026-12-15T10:00:00Z',
      valid_until: '2026-12-15T10:05:00Z',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      captured_at: 'not-a-date',
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'Invalid captured_at should be treated as missing');
});

test('evidence without source identity when identity required → rejected', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'recording_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: undefined,
      evidence: [],
    }),
  ];
  // Remove source_id
  delete assessments[0].source_id;
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'Missing source identity when required → indeterminate');
});

// ─── Offset-based temporal alignment (recording-relative) ─────────
console.log('\n── 19. Recording-offset temporal alignment ──');

test('evidence at offset 8s, claim interval 5.2–15.8s → eligible', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: 5.2,
      valid_until_offset: 15.8,
      offset_unit: 'seconds_from_recording_start',
      source_recording_id: 'rec_1',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_1',
      evidence: [
        { evidence_id: 'ev_001', source_recording_id: 'rec_1', recording_offset: 8 },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported',
    'Evidence at offset 8s within [5.2, 15.8] → eligible');
});

test('evidence at offset 20s, claim interval 5.2–15.8s → misaligned', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: 5.2,
      valid_until_offset: 15.8,
      offset_unit: 'seconds_from_recording_start',
      source_recording_id: 'rec_1',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_1',
      recording_offset: 20,
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'temporal_misalignment');
});

test('evidence at offset 8s, different recording → identity mismatch', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: 5.2,
      valid_until_offset: 15.8,
      offset_unit: 'seconds_from_recording_start',
      source_recording_id: 'rec_1',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_2',
      recording_offset: 8,
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'source_identity_mismatch');
});

test('evidence has captured_at but no recording_offset for offset interval → not eligible for historical', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: 5.2,
      valid_until_offset: 15.8,
      offset_unit: 'seconds_from_recording_start',
      source_recording_id: 'rec_1',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_1',
      captured_at: '2026-12-15T10:02:00Z',
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'ISO timestamp cannot be compared against recording offset without conversion');
});

test('offset exactly at valid_from_offset and valid_until_offset (inclusive)', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: 5.0,
      valid_until_offset: 15.0,
      offset_unit: 'seconds_from_recording_start',
      source_recording_id: 'rec_1',
    },
  });
  const atStart = adjudicate(claim, [
    makeAssessment({
      outcome: 'supported', source_id: 'rec_1',
      evidence: [{ evidence_id: 'ev_start', source_recording_id: 'rec_1', recording_offset: 5.0 }],
    }),
  ]);
  assert.equal(atStart.outcome, 'supported', 'Exactly at start → inclusive');

  const atEnd = adjudicate(claim, [
    makeAssessment({
      outcome: 'supported', source_id: 'rec_1',
      evidence: [{ evidence_id: 'ev_end', source_recording_id: 'rec_1', recording_offset: 15.0 }],
    }),
  ]);
  assert.equal(atEnd.outcome, 'supported', 'Exactly at end → inclusive');
});

test('evidence recording_offset on evidence array item', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: 5.0,
      valid_until_offset: 15.0,
      offset_unit: 'seconds_from_recording_start',
      source_recording_id: 'rec_1',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_1',
      evidence: [
        { evidence_id: 'ev_001', source_recording_id: 'rec_1', recording_offset: 8.0 },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported');
});

test('offset interval with unknown offset_unit → not aligned', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: 5.0,
      valid_until_offset: 15.0,
      source_recording_id: 'rec_1',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_1',
      recording_offset: 8.0,
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'Missing offset_unit means the system cannot safely compare offsets');
});

// ─── Partial evidence identity (provenance gap) ───────────────────
console.log('\n── 20. Partial evidence identity ──');

test('some evidence identified, some not → provenance gap → rejected', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'recording_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'recording_A',
      evidence: [
        { evidence_id: 'ev_001', source_recording_id: 'recording_A' },
        { evidence_id: 'ev_002' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'Unidentified evidence cannot inherit identified evidence provenance');
});

test('all evidence properly identified → accepted', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'recording_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'recording_A',
      evidence: [
        { evidence_id: 'ev_001', source_recording_id: 'recording_A' },
        { evidence_id: 'ev_002', source_recording_id: 'recording_A' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported');
});

// ─── Multi-evidence temporal validation ───────────────────────────
console.log('\n── 21. Multi-evidence temporal validation ──');

test('one evidence inside interval + one outside → misaligned (all must pass)', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: 5.0,
      valid_until_offset: 15.0,
      offset_unit: 'seconds_from_recording_start',
      source_recording_id: 'rec_1',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_1',
      evidence: [
        { evidence_id: 'ev_001', source_recording_id: 'rec_1', recording_offset: 8 },
        { evidence_id: 'ev_002', source_recording_id: 'rec_1', recording_offset: 20 },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'Second evidence at offset 20 is outside [5, 15] — all evidence must pass');
  assert.equal(result.reason_code, 'temporal_misalignment');
});

test('all evidence offsets inside interval → eligible', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: 5.0,
      valid_until_offset: 15.0,
      offset_unit: 'seconds_from_recording_start',
      source_recording_id: 'rec_1',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_1',
      evidence: [
        { evidence_id: 'ev_001', source_recording_id: 'rec_1', recording_offset: 6 },
        { evidence_id: 'ev_002', source_recording_id: 'rec_1', recording_offset: 12 },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported');
});

test('one captured_at inside + one outside absolute interval → misaligned', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from: '2026-12-15T10:00:00Z',
      valid_until: '2026-12-15T10:05:00Z',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      evidence: [
        { evidence_id: 'ev_001', captured_at: '2026-12-15T10:02:00Z' },
        { evidence_id: 'ev_002', captured_at: '2026-12-15T11:00:00Z' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'Second captured_at outside interval — all evidence must pass');
});

// ─── Invalid offset/timestamp validation ──────────────────────────
console.log('\n── 22. Invalid offset and timestamp validation ──');

test('recording_offset: NaN → treated as missing', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: 5.0,
      valid_until_offset: 15.0,
      offset_unit: 'seconds_from_recording_start',
      source_recording_id: 'rec_1',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_1',
      recording_offset: NaN,
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'NaN offset is not a valid temporal coordinate');
});

test('recording_offset: Infinity → treated as missing', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: 5.0,
      valid_until_offset: 15.0,
      offset_unit: 'seconds_from_recording_start',
      source_recording_id: 'rec_1',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_1',
      recording_offset: Infinity,
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'Infinity offset is not a valid temporal coordinate');
});

test('recording_offset: -1 → treated as missing', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: 5.0,
      valid_until_offset: 15.0,
      offset_unit: 'seconds_from_recording_start',
      source_recording_id: 'rec_1',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_1',
      recording_offset: -1,
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'Negative offset is not a valid temporal coordinate');
});

test('captured_at: "not-a-date" on evidence item → ignored', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from: '2026-12-15T10:00:00Z',
      valid_until: '2026-12-15T10:05:00Z',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      evidence: [
        { evidence_id: 'ev_001', captured_at: 'not-a-date' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'Invalid date string produces no valid timestamp');
});

test('recording_offset: string "8" → treated as missing (must be number)', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: 5.0,
      valid_until_offset: 15.0,
      offset_unit: 'seconds_from_recording_start',
      source_recording_id: 'rec_1',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_1',
      recording_offset: '8',
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'String offset is not a valid number');
});

// ─── Adversarial provenance integration ───────────────────────────
console.log('\n── 23. Adversarial provenance integration ──');

test('changing validated_at does not affect historical outcome', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: 5.0,
      valid_until_offset: 15.0,
      offset_unit: 'seconds_from_recording_start',
      source_recording_id: 'rec_1',
    },
  });
  const a1 = adjudicate(claim, [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_1',
      evidence: [{ evidence_id: 'ev_1', source_recording_id: 'rec_1', recording_offset: 8 }],
      validated_at: '2026-12-15T10:00:00Z',
    }),
  ]);
  const a2 = adjudicate(claim, [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_1',
      evidence: [{ evidence_id: 'ev_1', source_recording_id: 'rec_1', recording_offset: 8 }],
      validated_at: '2026-12-20T10:00:00Z',
    }),
  ]);
  assert.equal(a1.outcome, a2.outcome,
    'Historical outcome depends on recording_offset, not validated_at');
  assert.equal(a1.outcome, 'supported');
});

test('evidence from two different recordings in same assessment → provenance gap', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'rec_1',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_1',
      evidence: [
        { evidence_id: 'ev_001', source_recording_id: 'rec_1', recording_offset: 8 },
        { evidence_id: 'ev_002', source_recording_id: 'rec_2', recording_offset: 8 },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'Evidence from two different recordings cannot jointly support a claim');
});

// ─── Per-evidence alignment results ───────────────────────────────
console.log('\n── 24. Per-evidence alignment results ──');

test('evaluateEvidenceAlignment returns per-item results for offset interval', () => {
  const assessment = makeAssessment({
    outcome: 'supported',
    evidence: [
      { evidence_id: 'ev_001', source_recording_id: 'rec_1', recording_offset: 8 },
      { evidence_id: 'ev_002', source_recording_id: 'rec_1', recording_offset: 20 },
    ],
  });
  const validity = {
    scope: 'historical_interval',
    temporal_alignment_required: true,
    valid_from_offset: 5.0,
    valid_until_offset: 15.0,
    offset_unit: 'seconds_from_recording_start',
  };
  const { aligned, results } = evaluateEvidenceAlignment(assessment, validity);
  assert.equal(aligned, false, 'Mixed alignment must be false');
  assert.equal(results.length, 2);
  const ev1 = results.find(r => r.evidence_id === 'ev_001');
  const ev2 = results.find(r => r.evidence_id === 'ev_002');
  assert.equal(ev1.eligibility, 'eligible');
  assert.equal(ev2.eligibility, 'ineligible');
  assert.equal(ev2.reason_code, 'offset_after_validity_interval');
});

test('evaluateEvidenceAlignment returns per-item results for absolute interval', () => {
  const assessment = makeAssessment({
    outcome: 'supported',
    evidence: [
      { evidence_id: 'ev_a', captured_at: '2026-12-15T10:02:00Z' },
      { evidence_id: 'ev_b', captured_at: '2026-12-15T11:00:00Z' },
    ],
  });
  const validity = {
    scope: 'historical_event',
    temporal_alignment_required: true,
    valid_from: '2026-12-15T10:00:00Z',
    valid_until: '2026-12-15T10:05:00Z',
  };
  const { aligned, results } = evaluateEvidenceAlignment(assessment, validity);
  assert.equal(aligned, false);
  const evA = results.find(r => r.evidence_id === 'ev_a');
  const evB = results.find(r => r.evidence_id === 'ev_b');
  assert.equal(evA.eligibility, 'eligible');
  assert.equal(evB.eligibility, 'ineligible');
  assert.equal(evB.reason_code, 'captured_after_validity_interval');
});

test('all evidence aligned → both items eligible', () => {
  const assessment = makeAssessment({
    outcome: 'supported',
    evidence: [
      { evidence_id: 'ev_x', recording_offset: 7 },
      { evidence_id: 'ev_y', recording_offset: 12 },
    ],
  });
  const validity = {
    scope: 'historical_interval',
    temporal_alignment_required: true,
    valid_from_offset: 5.0,
    valid_until_offset: 15.0,
    offset_unit: 'seconds_from_recording_start',
  };
  const { aligned, results } = evaluateEvidenceAlignment(assessment, validity);
  assert.equal(aligned, true);
  assert.ok(results.every(r => r.eligibility === 'eligible'));
});

test('invalid offset on evidence item → ineligible with reason_code', () => {
  const assessment = makeAssessment({
    outcome: 'supported',
    evidence: [
      { evidence_id: 'ev_good', recording_offset: 8 },
      { evidence_id: 'ev_nan', recording_offset: NaN },
    ],
  });
  const validity = {
    scope: 'historical_interval',
    temporal_alignment_required: true,
    valid_from_offset: 5.0,
    valid_until_offset: 15.0,
    offset_unit: 'seconds_from_recording_start',
  };
  const { aligned, results } = evaluateEvidenceAlignment(assessment, validity);
  assert.equal(aligned, false, 'NaN evidence contaminates alignment');
  const good = results.find(r => r.evidence_id === 'ev_good');
  const bad = results.find(r => r.evidence_id === 'ev_nan');
  assert.equal(good.eligibility, 'eligible');
  assert.equal(bad.eligibility, 'ineligible');
  assert.equal(bad.reason_code, 'invalid_recording_offset');
});

test('adjudication record includes evidence_alignment on temporal_misalignment', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: 5.0,
      valid_until_offset: 15.0,
      offset_unit: 'seconds_from_recording_start',
      source_recording_id: 'rec_1',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_1',
      evidence: [
        { evidence_id: 'ev_001', source_recording_id: 'rec_1', recording_offset: 20 },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'temporal_misalignment');
  assert.ok(result.adjudication.evidence_alignment, 'Should include per-evidence alignment');
  assert.equal(result.adjudication.evidence_alignment.length, 1);
  const record = result.adjudication.evidence_alignment[0];
  assert.ok(record.evidence_results.some(r =>
    r.evidence_id === 'ev_001' && r.reason_code === 'offset_after_validity_interval'
  ));
});

test('assessment timestamp conflicts with evidence timestamp → evidence takes precedence', () => {
  const assessment = makeAssessment({
    outcome: 'supported',
    captured_at: '2026-12-15T10:03:00Z',
    evidence: [
      { evidence_id: 'ev_1', captured_at: '2026-12-15T11:00:00Z' },
    ],
  });
  const validity = {
    scope: 'historical_event',
    temporal_alignment_required: true,
    valid_from: '2026-12-15T10:00:00Z',
    valid_until: '2026-12-15T10:05:00Z',
  };
  const { aligned, results } = evaluateEvidenceAlignment(assessment, validity);
  assert.equal(aligned, false,
    'Evidence-level timestamp outside interval must override assessment-level');
  const assessmentResult = results.find(r => r.evidence_id === '_assessment');
  const evResult = results.find(r => r.evidence_id === 'ev_1');
  assert.equal(assessmentResult.eligibility, 'eligible');
  assert.equal(evResult.eligibility, 'ineligible');
});

test('missing evidence timestamp and offset → not aligned for historical', () => {
  const assessment = makeAssessment({
    outcome: 'supported',
    evidence: [
      { evidence_id: 'ev_bare' },
    ],
  });
  const validity = {
    scope: 'historical_interval',
    temporal_alignment_required: true,
    valid_from_offset: 5.0,
    valid_until_offset: 15.0,
    offset_unit: 'seconds_from_recording_start',
  };
  const { aligned, results } = evaluateEvidenceAlignment(assessment, validity);
  assert.equal(aligned, false, 'No temporal coordinates on historical → not aligned');
  assert.equal(results.length, 0, 'No items to evaluate');
});

// ─── Validity offset boundary validation ──────────────────────────
console.log('\n── 25. Validity offset boundary validation ──');

test('NaN in validity offset → invalid_validity_offset', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: NaN,
      valid_until_offset: 15.0,
      offset_unit: 'seconds_from_recording_start',
    },
  });
  const result = adjudicate(claim, [makeAssessment({ outcome: 'supported' })]);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'invalid_validity_offset');
});

test('Infinity in validity offset → invalid_validity_offset', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: 0,
      valid_until_offset: Infinity,
      offset_unit: 'seconds_from_recording_start',
    },
  });
  const result = adjudicate(claim, [makeAssessment({ outcome: 'supported' })]);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'invalid_validity_offset');
});

test('negative validity offset → invalid_validity_offset', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: -5,
      valid_until_offset: 15.0,
      offset_unit: 'seconds_from_recording_start',
    },
  });
  const result = adjudicate(claim, [makeAssessment({ outcome: 'supported' })]);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'invalid_validity_offset');
});

test('two different captured_at values → evaluated independently', () => {
  const assessment = makeAssessment({
    outcome: 'supported',
    evidence: [
      { evidence_id: 'ev_early', captured_at: '2026-12-15T09:50:00Z' },
      { evidence_id: 'ev_on_time', captured_at: '2026-12-15T10:02:00Z' },
    ],
  });
  const validity = {
    scope: 'historical_event',
    temporal_alignment_required: true,
    valid_from: '2026-12-15T10:00:00Z',
    valid_until: '2026-12-15T10:05:00Z',
  };
  const { aligned, results } = evaluateEvidenceAlignment(assessment, validity);
  assert.equal(aligned, false, 'One item outside interval fails the whole assessment');
  const early = results.find(r => r.evidence_id === 'ev_early');
  const onTime = results.find(r => r.evidence_id === 'ev_on_time');
  assert.equal(early.eligibility, 'ineligible');
  assert.equal(early.reason_code, 'captured_before_validity_interval');
  assert.equal(onTime.eligibility, 'eligible');
});

// ─── Source identity per-item evaluation ──────────────────────────
console.log('\n── 26. Source identity per-item evaluation ──');

test('evaluateSourceIdentity returns eligible for matching evidence', () => {
  const assessment = makeAssessment({
    evidence: [
      { evidence_id: 'ev_1', source_recording_id: 'rec_A' },
      { evidence_id: 'ev_2', source_recording_id: 'rec_A' },
    ],
  });
  const validity = { source_recording_id: 'rec_A' };
  const { results } = evaluateSourceIdentity(assessment, validity);
  assert.equal(results.length, 2);
  assert.ok(results.every(r => r.eligibility === 'eligible'));
});

test('evaluateSourceIdentity returns ineligible for wrong recording', () => {
  const assessment = makeAssessment({
    evidence: [
      { evidence_id: 'ev_1', source_recording_id: 'rec_B' },
    ],
  });
  const validity = { source_recording_id: 'rec_A' };
  const { results } = evaluateSourceIdentity(assessment, validity);
  assert.equal(results[0].eligibility, 'ineligible');
  assert.equal(results[0].reason_code, 'source_recording_mismatch');
});

test('evaluateSourceIdentity returns indeterminate for missing source', () => {
  const assessment = makeAssessment({
    evidence: [
      { evidence_id: 'ev_1' },
    ],
  });
  const validity = { source_recording_id: 'rec_A' };
  const { results } = evaluateSourceIdentity(assessment, validity);
  assert.equal(results[0].eligibility, 'indeterminate');
  assert.equal(results[0].reason_code, 'missing_source_identity');
});

test('evaluateSourceIdentity: mixed recordings → per-item results', () => {
  const assessment = makeAssessment({
    evidence: [
      { evidence_id: 'ev_good', source_recording_id: 'rec_A' },
      { evidence_id: 'ev_bad', source_recording_id: 'rec_B' },
      { evidence_id: 'ev_unknown' },
    ],
  });
  const validity = { source_recording_id: 'rec_A' };
  const { results } = evaluateSourceIdentity(assessment, validity);
  assert.equal(results.find(r => r.evidence_id === 'ev_good').eligibility, 'eligible');
  assert.equal(results.find(r => r.evidence_id === 'ev_bad').eligibility, 'ineligible');
  assert.equal(results.find(r => r.evidence_id === 'ev_unknown').eligibility, 'indeterminate');
});

// ─── Evidence aggregation policies ───────────────────────────────
console.log('\n── 27. Evidence aggregation policies ──');

test('all_required: all eligible → contributes', () => {
  const a = makeAssessment({ outcome: 'supported' });
  const results = [
    { evidence_id: 'ev_1', eligibility: 'eligible', checks: [] },
    { evidence_id: 'ev_2', eligibility: 'eligible', checks: [] },
  ];
  const agg = aggregateAssessmentEvidence(a, results, 'all_required');
  assert.equal(agg.contributes, true);
  assert.equal(agg.summary.eligible, 2);
});

test('all_required: one ineligible → does not contribute', () => {
  const a = makeAssessment({ outcome: 'supported' });
  const results = [
    { evidence_id: 'ev_1', eligibility: 'eligible', checks: [] },
    { evidence_id: 'ev_2', eligibility: 'ineligible', reason_code: 'offset_after_validity_interval', checks: [] },
  ];
  const agg = aggregateAssessmentEvidence(a, results, 'all_required');
  assert.equal(agg.contributes, false);
  assert.equal(agg.reason, 'not_all_eligible');
});

test('any_sufficient: one eligible among ineligible → contributes', () => {
  const a = makeAssessment({ outcome: 'supported' });
  const results = [
    { evidence_id: 'ev_1', eligibility: 'eligible', checks: [] },
    { evidence_id: 'ev_2', eligibility: 'ineligible', reason_code: 'source_recording_mismatch', checks: [] },
  ];
  const agg = aggregateAssessmentEvidence(a, results, 'any_sufficient');
  assert.equal(agg.contributes, true);
  assert.deepEqual(agg.eligible_subset, ['ev_1']);
});

test('any_sufficient: no eligible → does not contribute', () => {
  const a = makeAssessment({ outcome: 'supported' });
  const results = [
    { evidence_id: 'ev_1', eligibility: 'ineligible', checks: [] },
  ];
  const agg = aggregateAssessmentEvidence(a, results, 'any_sufficient');
  assert.equal(agg.contributes, false);
});

test('partial: mixed evidence → contributes with partial flag', () => {
  const a = makeAssessment({ outcome: 'supported' });
  const results = [
    { evidence_id: 'ev_1', eligibility: 'eligible', checks: [] },
    { evidence_id: 'ev_2', eligibility: 'ineligible', checks: [] },
  ];
  const agg = aggregateAssessmentEvidence(a, results, 'partial');
  assert.equal(agg.contributes, true);
  assert.equal(agg.partial, true);
  assert.deepEqual(agg.eligible_subset, ['ev_1']);
  assert.deepEqual(agg.excluded, ['ev_2']);
});

test('partial: no eligible → does not contribute', () => {
  const a = makeAssessment({ outcome: 'supported' });
  const results = [
    { evidence_id: 'ev_1', eligibility: 'ineligible', checks: [] },
  ];
  const agg = aggregateAssessmentEvidence(a, results, 'partial');
  assert.equal(agg.contributes, false);
});

test('claim-level aggregation override takes precedence over policy', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: 5.0,
      valid_until_offset: 15.0,
      offset_unit: 'seconds_from_recording_start',
      source_recording_id: 'rec_1',
    },
    adjudication: {
      evidence_aggregation: 'any_sufficient',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_1',
      evidence: [
        { evidence_id: 'ev_in', source_recording_id: 'rec_1', recording_offset: 8 },
        { evidence_id: 'ev_out', source_recording_id: 'rec_1', recording_offset: 20 },
      ],
    }),
  ];
  // Default policy is all_required, but claim overrides to any_sufficient
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported',
    'any_sufficient: one eligible item is enough');
});

test('all_required rejects when any_sufficient would accept', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: 5.0,
      valid_until_offset: 15.0,
      offset_unit: 'seconds_from_recording_start',
      source_recording_id: 'rec_1',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_1',
      evidence: [
        { evidence_id: 'ev_in', source_recording_id: 'rec_1', recording_offset: 8 },
        { evidence_id: 'ev_out', source_recording_id: 'rec_1', recording_offset: 20 },
      ],
    }),
  ];
  // Default policy is all_required
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'all_required: ev_out is outside interval → entire assessment excluded');
});

// ─── Combined eligibility evaluation ─────────────────────────────
console.log('\n── 28. Combined eligibility evaluation ──');

test('evaluateEvidenceEligibility combines source + temporal checks', () => {
  const assessment = makeAssessment({
    evidence: [
      { evidence_id: 'ev_1', source_recording_id: 'rec_A', recording_offset: 8 },
      { evidence_id: 'ev_2', source_recording_id: 'rec_B', recording_offset: 10 },
    ],
  });
  const validity = {
    scope: 'historical_interval',
    temporal_alignment_required: true,
    valid_from_offset: 5,
    valid_until_offset: 15,
    offset_unit: 'seconds_from_recording_start',
    source_recording_id: 'rec_A',
  };
  const { results } = evaluateEvidenceEligibility(assessment, validity);
  const ev1 = results.find(r => r.evidence_id === 'ev_1');
  const ev2 = results.find(r => r.evidence_id === 'ev_2');
  assert.equal(ev1.eligibility, 'eligible', 'Correct source + inside interval');
  assert.equal(ev2.eligibility, 'ineligible', 'Wrong source overrides good temporal');
  assert.equal(ev2.reason_code, 'source_recording_mismatch');
});

test('evaluateEvidenceEligibility: ineligible temporal overrides eligible source', () => {
  const assessment = makeAssessment({
    evidence: [
      { evidence_id: 'ev_1', source_recording_id: 'rec_A', recording_offset: 25 },
    ],
  });
  const validity = {
    scope: 'historical_interval',
    temporal_alignment_required: true,
    valid_from_offset: 5,
    valid_until_offset: 15,
    offset_unit: 'seconds_from_recording_start',
    source_recording_id: 'rec_A',
  };
  const { results } = evaluateEvidenceEligibility(assessment, validity);
  assert.equal(results[0].eligibility, 'ineligible');
  assert.equal(results[0].reason_code, 'offset_after_validity_interval');
});

// ─── Evidence sufficiency ─────────────────────────────────────────
console.log('\n── 29. Evidence sufficiency ──');

test('eligible but insufficient evidence cannot support claim', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'rec_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      evidence: [
        { evidence_id: 'ev_weak', source_recording_id: 'rec_A', sufficiency: 'insufficient' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'Eligible but insufficient evidence cannot support a claim');
});

test('eligible and sufficient evidence can support claim', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'rec_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      evidence: [
        { evidence_id: 'ev_strong', source_recording_id: 'rec_A', sufficiency: 'sufficient' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported',
    'Eligible and explicitly sufficient evidence supports the claim');
});

test('empty evidence array cannot support claim when source required', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'rec_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      evidence: [],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'Empty evidence array with source_recording_id required must not support');
});

test('empty required evidence set cannot support claim', () => {
  const a = makeAssessment({ outcome: 'supported' });
  const eligibility = [];
  const agg = aggregateAssessmentEvidence(a, eligibility, 'all_required');
  assert.equal(agg.contributes, false);
  assert.equal(agg.reason, 'empty_required_set');
});

test('one required item missing → all_required fails', () => {
  const a = makeAssessment({
    outcome: 'supported',
    evidence: [
      { evidence_id: 'ev_1', required: true },
      { evidence_id: 'ev_2', required: true },
    ],
  });
  const eligibility = [
    { evidence_id: 'ev_1', eligibility: 'eligible', checks: [] },
    { evidence_id: 'ev_2', eligibility: 'ineligible', reason_code: 'source_recording_mismatch', checks: [] },
  ];
  const agg = aggregateAssessmentEvidence(a, eligibility, 'all_required');
  assert.equal(agg.contributes, false);
  assert.equal(agg.reason, 'not_all_eligible');
});

test('optional item ineligible does not invalidate required evidence', () => {
  const a = makeAssessment({
    outcome: 'supported',
    evidence: [
      { evidence_id: 'ev_primary', required: true },
      { evidence_id: 'ev_context', required: false, role: 'contextual' },
    ],
  });
  const eligibility = [
    { evidence_id: 'ev_primary', eligibility: 'eligible', checks: [] },
    { evidence_id: 'ev_context', eligibility: 'ineligible', reason_code: 'source_recording_mismatch', checks: [] },
  ];
  const agg = aggregateAssessmentEvidence(a, eligibility, 'all_required');
  assert.equal(agg.contributes, true,
    'Only explicitly required items are checked for all_required');
});

// ─── Conflict detection after eligibility ─────────────────────────
console.log('\n── 30. Conflict detection after eligibility ──');

test('eligible supporting + eligible contradicting → conflict', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'rec_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      evidence: [
        { evidence_id: 'ev_a1', source_recording_id: 'rec_A' },
      ],
    }),
    makeAssessment({
      assessment_id: 'asmt_contra',
      outcome: 'unsupported',
      source_id: 'rec_A',
      evidence: [
        { evidence_id: 'ev_b1', source_recording_id: 'rec_A' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'conflicting_active_evidence');
});

test('eligible supporting + ineligible contradicting → support (ineligible filtered)', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'rec_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      evidence: [
        { evidence_id: 'ev_a1', source_recording_id: 'rec_A' },
      ],
    }),
    makeAssessment({
      assessment_id: 'asmt_wrong_rec',
      outcome: 'unsupported',
      source_id: 'rec_B',
      evidence: [
        { evidence_id: 'ev_b1', source_recording_id: 'rec_B' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported',
    'Contradiction from wrong recording is ineligible and must not influence the decision');
});

test('contradiction survives any_sufficient aggregation', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: 5.0,
      valid_until_offset: 15.0,
      offset_unit: 'seconds_from_recording_start',
      source_recording_id: 'rec_A',
    },
    adjudication: {
      evidence_aggregation: 'any_sufficient',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      evidence: [
        { evidence_id: 'ev_in', source_recording_id: 'rec_A', recording_offset: 8 },
      ],
    }),
    makeAssessment({
      assessment_id: 'asmt_contra',
      outcome: 'unsupported',
      source_id: 'rec_A',
      evidence: [
        { evidence_id: 'ev_contra', source_recording_id: 'rec_A', recording_offset: 10 },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'conflicting_active_evidence',
    'Valid contradiction must not disappear under any_sufficient');
});

// ─── Policy-aware freshness ──────────────────────────────────────
console.log('\n── 31. Policy-aware freshness ──');

test('old eligible + recent sufficient → any_sufficient uses freshest', () => {
  const twoYearsAgo = new Date(Date.now() - 2 * 365 * 24 * 3600 * 1000).toISOString();
  const twoMinutesAgo = new Date(Date.now() - 120 * 1000).toISOString();

  const claim = makeClaim({
    validity: {
      scope: 'current_state',
      freshness_required: true,
      max_evidence_age_seconds: 300,
      source_recording_id: 'rec_A',
    },
    adjudication: {
      evidence_aggregation: 'any_sufficient',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      evidence_freshness: 'fresh',
      evidence: [
        { evidence_id: 'ev_old', source_recording_id: 'rec_A', captured_at: twoYearsAgo },
        { evidence_id: 'ev_new', source_recording_id: 'rec_A', captured_at: twoMinutesAgo },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported',
    'any_sufficient freshness uses the freshest sufficient item, not the oldest');
});

test('model-only eligible evidence cannot bypass deterministic policy', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'rec_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      assessor_type: 'model',
      verification_method: 'model',
      evidence: [
        { evidence_id: 'ev_1', source_recording_id: 'rec_A', sufficiency: 'sufficient' },
      ],
    }),
  ];
  const policy = new AdjudicationPolicy({ require_deterministic_for_support: true });
  const result = adjudicate(claim, assessments, policy);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'no_deterministic_support',
    'Model-only evidence cannot bypass require_deterministic_for_support');
});

test('invalid aggregation policy produces explicit failure', () => {
  const a = makeAssessment({ outcome: 'supported' });
  const eligibility = [
    { evidence_id: 'ev_1', eligibility: 'eligible', checks: [] },
  ];
  const agg = aggregateAssessmentEvidence(a, eligibility, 'bogus_policy');
  assert.equal(agg.contributes, false);
  assert.equal(agg.reason, 'unknown_aggregation_policy');
});

test('duplicate evidence IDs across assessments: no double-counting', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'rec_A',
    },
  });
  // Two assessments reference the same evidence_id but have different
  // source_ids — deduplication is by source_id:outcome:reason_code,
  // not by evidence_id. Both contribute but shouldn't inflate.
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      evidence: [
        { evidence_id: 'ev_shared', source_recording_id: 'rec_A' },
      ],
    }),
    makeAssessment({
      assessment_id: 'asmt_dup',
      outcome: 'supported',
      source_id: 'rec_A',
      evidence: [
        { evidence_id: 'ev_shared', source_recording_id: 'rec_A' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported');
  // Deduplication collapses them to one (same source + outcome + reason_code)
  assert.equal(result.input_assessments.length, 1,
    'Duplicate assessments should be collapsed to prevent double-counting');
});

// ─── Sufficiency evaluation unit tests ───────────────────────────
console.log('\n── 32. Sufficiency evaluation unit tests ──');

test('evaluateEvidenceSufficiency: eligible item inherits from supported assessment', () => {
  const a = makeAssessment({
    outcome: 'supported',
    evidence: [{ evidence_id: 'ev_1' }],
  });
  const eligibility = [
    { evidence_id: 'ev_1', eligibility: 'eligible', checks: [] },
  ];
  const { results } = evaluateEvidenceSufficiency(a, eligibility);
  assert.equal(results[0].sufficiency, 'sufficient');
});

test('evaluateEvidenceSufficiency: explicitly insufficient overrides assessment outcome', () => {
  const a = makeAssessment({
    outcome: 'supported',
    evidence: [{ evidence_id: 'ev_1', sufficiency: 'insufficient' }],
  });
  const eligibility = [
    { evidence_id: 'ev_1', eligibility: 'eligible', checks: [] },
  ];
  const { results } = evaluateEvidenceSufficiency(a, eligibility);
  assert.equal(results[0].sufficiency, 'insufficient');
  assert.equal(results[0].reason_code, 'declared_insufficient');
});

test('evaluateEvidenceSufficiency: ineligible evidence gets unknown sufficiency', () => {
  const a = makeAssessment({
    outcome: 'supported',
    evidence: [{ evidence_id: 'ev_1' }],
  });
  const eligibility = [
    { evidence_id: 'ev_1', eligibility: 'ineligible', reason_code: 'source_recording_mismatch', checks: [] },
  ];
  const { results } = evaluateEvidenceSufficiency(a, eligibility);
  assert.equal(results[0].sufficiency, 'unknown');
  assert.equal(results[0].reason_code, 'ineligible_evidence');
});

test('evaluateEvidenceSufficiency: pseudo-evidence with real items → unknown', () => {
  const a = makeAssessment({
    outcome: 'supported',
    evidence: [{ evidence_id: 'ev_1' }],
  });
  const eligibility = [
    { evidence_id: '_assessment', eligibility: 'eligible', checks: [{ check: 'source_identity' }] },
    { evidence_id: 'ev_1', eligibility: 'eligible', checks: [] },
  ];
  const { results } = evaluateEvidenceSufficiency(a, eligibility);
  const pseudo = results.find(r => r.evidence_id === '_assessment');
  assert.equal(pseudo.sufficiency, 'unknown');
  assert.equal(pseudo.reason_code, 'pseudo_evidence');
});

test('evaluateEvidenceSufficiency: pseudo-evidence without real items → inherits', () => {
  const a = makeAssessment({
    outcome: 'supported',
    evidence: [],
  });
  const eligibility = [
    { evidence_id: '_assessment', eligibility: 'eligible', checks: [] },
  ];
  const { results } = evaluateEvidenceSufficiency(a, eligibility);
  assert.equal(results[0].sufficiency, 'sufficient');
  assert.equal(results[0].reason_code, 'assessment_level_fallback');
});

// ─── Freshness vs conflict ordering (reviewer round 14) ──────────
console.log('\n── 33. Freshness vs conflict ordering ──');

test('current_state: old supporting superseded by recent contradicting → unsupported', () => {
  const yesterday = new Date(Date.now() - 24 * 3600 * 1000).toISOString();
  const fiveMinAgo = new Date(Date.now() - 5 * 60 * 1000).toISOString();

  const claim = makeClaim({
    validity: {
      scope: 'current_state',
      freshness_required: true,
      max_evidence_age_seconds: 3600,
      source_recording_id: 'rec_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      evidence_freshness: 'stale',
      evidence: [
        { evidence_id: 'ev_old', source_recording_id: 'rec_A', captured_at: yesterday },
      ],
    }),
    makeAssessment({
      assessment_id: 'asmt_contra',
      outcome: 'unsupported',
      source_id: 'rec_A',
      evidence_freshness: 'fresh',
      evidence: [
        { evidence_id: 'ev_new', source_recording_id: 'rec_A', captured_at: fiveMinAgo },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  // Yesterday's observation is superseded — it describes a past state.
  // Only the recent observation is temporally relevant.
  assert.equal(result.outcome, 'unsupported');
  assert.equal(result.reason_code, 'contradicted');
  // Verify temporal relevance is in the audit trail
  const tr = result.adjudication.temporal_relevance;
  assert.ok(tr, 'temporal_relevance must be present in adjudication record');
  const oldTr = tr.find(r => r.assessment_id === assessments[0].assessment_id);
  assert.equal(oldTr.temporal_relevance, 'superseded');
});

test('current_state: recent supporting supersedes old contradicting → supported', () => {
  const yesterday = new Date(Date.now() - 24 * 3600 * 1000).toISOString();
  const fiveMinAgo = new Date(Date.now() - 5 * 60 * 1000).toISOString();

  const claim = makeClaim({
    validity: {
      scope: 'current_state',
      freshness_required: true,
      max_evidence_age_seconds: 3600,
      source_recording_id: 'rec_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      evidence_freshness: 'fresh',
      evidence: [
        { evidence_id: 'ev_new', source_recording_id: 'rec_A', captured_at: fiveMinAgo },
      ],
    }),
    makeAssessment({
      assessment_id: 'asmt_contra',
      outcome: 'unsupported',
      source_id: 'rec_A',
      evidence_freshness: 'stale',
      evidence: [
        { evidence_id: 'ev_old', source_recording_id: 'rec_A', captured_at: yesterday },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  // Recent supporting supersedes old contradicting — no conflict
  assert.equal(result.outcome, 'supported');
  assert.equal(result.reason_code, 'supported');
  const tr = result.adjudication.temporal_relevance;
  const oldTr = tr.find(r => r.assessment_id === 'asmt_contra');
  assert.equal(oldTr.temporal_relevance, 'superseded');
});

test('current_state: two observations within concurrency window → conflict', () => {
  const threeMinAgo = new Date(Date.now() - 3 * 60 * 1000).toISOString();
  const fiveMinAgo = new Date(Date.now() - 5 * 60 * 1000).toISOString();

  const claim = makeClaim({
    validity: {
      scope: 'current_state',
      freshness_required: true,
      max_evidence_age_seconds: 3600,
      source_recording_id: 'rec_A',
      temporal_comparison: {
        concurrency_tolerance_seconds: 600,
      },
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      evidence_freshness: 'fresh',
      evidence: [
        { evidence_id: 'ev_1', source_recording_id: 'rec_A', captured_at: threeMinAgo },
      ],
    }),
    makeAssessment({
      assessment_id: 'asmt_contra',
      outcome: 'unsupported',
      source_id: 'rec_A',
      evidence_freshness: 'fresh',
      evidence: [
        { evidence_id: 'ev_2', source_recording_id: 'rec_A', captured_at: fiveMinAgo },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  // Both within 600s concurrency tolerance → both temporally relevant → conflict
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'conflicting_active_evidence');
});

test('eligible but insufficient contradicting item does not cause conflict', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'rec_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      evidence: [
        { evidence_id: 'ev_good', source_recording_id: 'rec_A', sufficiency: 'sufficient' },
      ],
    }),
    makeAssessment({
      assessment_id: 'asmt_weak_contra',
      outcome: 'unsupported',
      source_id: 'rec_A',
      evidence: [
        { evidence_id: 'ev_weak', source_recording_id: 'rec_A', sufficiency: 'insufficient' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported',
    'Insufficient contradicting evidence is filtered before conflict detection');
});

test('sufficient item with unknown freshness → freshness_required_but_unknown', () => {
  const claim = makeClaim({
    validity: {
      scope: 'current_state',
      freshness_required: true,
      max_evidence_age_seconds: 3600,
      source_recording_id: 'rec_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      evidence_freshness: 'unknown',
      evidence: [
        { evidence_id: 'ev_1', source_recording_id: 'rec_A', sufficiency: 'sufficient' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'freshness_required_but_unknown',
    'Unknown freshness must not silently become fresh');
});

test('any_sufficient: only sufficient items contribute, insufficient are excluded', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'rec_A',
    },
    adjudication: {
      evidence_aggregation: 'any_sufficient',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      evidence: [
        { evidence_id: 'ev_strong', source_recording_id: 'rec_A', sufficiency: 'sufficient' },
        { evidence_id: 'ev_weak', source_recording_id: 'rec_A', sufficiency: 'insufficient' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported',
    'any_sufficient: strong evidence supports even with weak evidence alongside');
  const aggRecord = result.adjudication.evidence_alignment[0];
  assert.ok(aggRecord.eligible_subset.includes('ev_strong'));
  assert.ok(!aggRecord.eligible_subset.includes('ev_weak'),
    'Insufficient evidence must not appear in the eligible_subset');
});

test('required evidence item that is missing → all_required fails', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_event',
      freshness_required: false,
      source_recording_id: 'rec_A',
    },
  });
  // Assessment claims support but required evidence is from wrong source
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      evidence: [
        { evidence_id: 'ev_primary', source_recording_id: 'rec_A', required: true },
        { evidence_id: 'ev_secondary', source_recording_id: 'rec_B', required: true },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'Required evidence from wrong source makes the whole assessment ineligible');
});

test('empty evidence array with temporal alignment → indeterminate', () => {
  const claim = makeClaim({
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      temporal_alignment_required: true,
      valid_from_offset: 5.0,
      valid_until_offset: 15.0,
      offset_unit: 'seconds_from_recording_start',
      source_recording_id: 'rec_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      evidence: [],
      recording_offset: 8,
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate',
    'Empty evidence array cannot support when source identity is required');
});

// ─── Temporal relevance semantics (reviewer round 15) ────────────
console.log('\n── 34. Temporal relevance semantics ──');

test('SSH open yesterday, closed now, current_state → newer supersedes', () => {
  const yesterday = new Date(Date.now() - 24 * 3600 * 1000).toISOString();
  const twoMinAgo = new Date(Date.now() - 2 * 60 * 1000).toISOString();

  const claim = makeClaim({
    validity: {
      scope: 'current_state',
      freshness_required: true,
      max_evidence_age_seconds: 3600,
      source_recording_id: 'rec_A',
    },
  });
  const assessments = [
    makeAssessment({
      assessment_id: 'asmt_yesterday',
      outcome: 'supported',
      source_id: 'rec_A',
      evidence_freshness: 'stale',
      evidence: [
        { evidence_id: 'ev_yesterday', source_recording_id: 'rec_A', captured_at: yesterday },
      ],
    }),
    makeAssessment({
      assessment_id: 'asmt_now',
      outcome: 'unsupported',
      source_id: 'rec_A',
      evidence_freshness: 'fresh',
      evidence: [
        { evidence_id: 'ev_now', source_recording_id: 'rec_A', captured_at: twoMinAgo },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'unsupported',
    'Yesterday\'s "open" is superseded by today\'s "closed" — not a conflict');
  const tr = result.adjudication.temporal_relevance;
  assert.equal(tr.find(r => r.assessment_id === 'asmt_yesterday').temporal_relevance, 'superseded');
  assert.equal(tr.find(r => r.assessment_id === 'asmt_now').temporal_relevance, 'relevant');
});

test('SSH open and closed at the same observation time → conflict', () => {
  const twoMinAgo = new Date(Date.now() - 2 * 60 * 1000).toISOString();

  const claim = makeClaim({
    validity: {
      scope: 'current_state',
      freshness_required: true,
      max_evidence_age_seconds: 3600,
      source_recording_id: 'rec_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      evidence_freshness: 'fresh',
      evidence: [
        { evidence_id: 'ev_open', source_recording_id: 'rec_A', captured_at: twoMinAgo },
      ],
    }),
    makeAssessment({
      assessment_id: 'asmt_closed',
      outcome: 'unsupported',
      source_id: 'rec_A',
      evidence_freshness: 'fresh',
      evidence: [
        { evidence_id: 'ev_closed', source_recording_id: 'rec_A', captured_at: twoMinAgo },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'conflicting_active_evidence',
    'Same-time contradictory observations are a genuine conflict');
});

test('historical_interval: two contradictory observations → genuine conflict', () => {
  const hourAgo = new Date(Date.now() - 3600 * 1000).toISOString();
  const twoHoursAgo = new Date(Date.now() - 2 * 3600 * 1000).toISOString();
  const threeHoursAgo = new Date(Date.now() - 3 * 3600 * 1000).toISOString();

  const claim = makeClaim({
    type: 'scan_duration',
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      source_recording_id: 'rec_A',
      temporal_alignment_required: true,
      valid_from: threeHoursAgo,
      valid_until: new Date().toISOString(),
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      captured_at: twoHoursAgo,
      evidence: [
        { evidence_id: 'ev_1', source_recording_id: 'rec_A', captured_at: twoHoursAgo },
      ],
    }),
    makeAssessment({
      assessment_id: 'asmt_contra',
      outcome: 'unsupported',
      source_id: 'rec_A',
      captured_at: hourAgo,
      evidence: [
        { evidence_id: 'ev_2', source_recording_id: 'rec_A', captured_at: hourAgo },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'conflicting_active_evidence',
    'Historical claims: different-time observations of the same interval can still conflict');
  const tr = result.adjudication.temporal_relevance;
  assert.ok(tr.every(r => r.temporal_relevance === 'relevant'),
    'All historical assessments are temporally relevant');
});

test('old observation with no newer replacement → stale evidence', () => {
  const yesterday = new Date(Date.now() - 24 * 3600 * 1000).toISOString();

  const claim = makeClaim({
    validity: {
      scope: 'current_state',
      freshness_required: true,
      max_evidence_age_seconds: 3600,
      source_recording_id: 'rec_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      evidence_freshness: 'stale',
      evidence: [
        { evidence_id: 'ev_old', source_recording_id: 'rec_A', captured_at: yesterday },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  // Single observation, temporally relevant (no newer to supersede it),
  // but stale per freshness check
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'evidence_too_old',
    'Old evidence with no replacement → stale, not superseded');
});

test('newer observation supersedes older, audit trail preserves both', () => {
  const hourAgo = new Date(Date.now() - 3600 * 1000).toISOString();
  const fiveMinAgo = new Date(Date.now() - 5 * 60 * 1000).toISOString();

  const claim = makeClaim({
    validity: {
      scope: 'current_state',
      freshness_required: true,
      max_evidence_age_seconds: 1800,
      source_recording_id: 'rec_A',
    },
  });
  const assessments = [
    makeAssessment({
      assessment_id: 'asmt_old',
      outcome: 'unsupported',
      source_id: 'rec_A',
      evidence_freshness: 'stale',
      evidence: [
        { evidence_id: 'ev_old', source_recording_id: 'rec_A', captured_at: hourAgo },
      ],
    }),
    makeAssessment({
      assessment_id: 'asmt_new',
      outcome: 'supported',
      source_id: 'rec_A',
      evidence_freshness: 'fresh',
      evidence: [
        { evidence_id: 'ev_new', source_recording_id: 'rec_A', captured_at: fiveMinAgo },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'supported',
    'Newer supporting supersedes older contradicting');
  // Both assessments must appear in input_assessments (audit trail)
  assert.equal(result.input_assessments.length, 2,
    'All contributing assessments preserved in audit trail');
  // Temporal relevance shows the supersession
  const tr = result.adjudication.temporal_relevance;
  assert.equal(tr.find(r => r.assessment_id === 'asmt_old').temporal_relevance, 'superseded');
  assert.equal(tr.find(r => r.assessment_id === 'asmt_new').temporal_relevance, 'relevant');
});

test('evidence with missing timestamps → conflict (fallback: UNKNOWN items used when no RELEVANT exist)', () => {
  const claim = makeClaim({
    validity: {
      scope: 'current_state',
      freshness_required: false,
      source_recording_id: 'rec_A',
    },
  });
  const assessments = [
    makeAssessment({
      outcome: 'supported',
      source_id: 'rec_A',
      captured_at: undefined,
      evidence: [
        { evidence_id: 'ev_no_time', source_recording_id: 'rec_A' },
      ],
    }),
    makeAssessment({
      assessment_id: 'asmt_contra',
      outcome: 'unsupported',
      source_id: 'rec_A',
      captured_at: undefined,
      evidence: [
        { evidence_id: 'ev_no_time_2', source_recording_id: 'rec_A' },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'conflicting_active_evidence',
    'Missing timestamps → all UNKNOWN → fallback to conflict detection since no RELEVANT items exist');
});

// ─── Temporal model adversarial tests (reviewer round 16) ────────
console.log('\n── 35. Temporal model adversarial tests ──');

test('validated_at later but captured_at earlier must not supersede', () => {
  const tenMinAgo = new Date(Date.now() - 10 * 60 * 1000).toISOString();
  const fiveMinAgo = new Date(Date.now() - 5 * 60 * 1000).toISOString();
  const oneMinAgo = new Date(Date.now() - 60 * 1000).toISOString();

  const claim = makeClaim({
    validity: {
      scope: 'current_state',
      freshness_required: false,
      source_recording_id: 'rec_A',
    },
  });
  // Assessment B was validated later but observed earlier
  const assessments = [
    makeAssessment({
      assessment_id: 'asmt_A',
      outcome: 'supported',
      source_id: 'rec_A',
      validated_at: tenMinAgo,
      evidence: [
        { evidence_id: 'ev_A', source_recording_id: 'rec_A', captured_at: fiveMinAgo },
      ],
    }),
    makeAssessment({
      assessment_id: 'asmt_B',
      outcome: 'unsupported',
      source_id: 'rec_A',
      validated_at: oneMinAgo,
      evidence: [
        { evidence_id: 'ev_B', source_recording_id: 'rec_A', captured_at: tenMinAgo },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  // B has captured_at 10min ago, A has captured_at 5min ago.
  // A is newer by observation time. B should be superseded.
  // validated_at must NOT determine which is "newer".
  assert.equal(result.outcome, 'supported',
    'Observation time (captured_at) determines supersession, not validated_at');
  const tr = result.adjudication.temporal_relevance;
  assert.equal(tr.find(r => r.assessment_id === 'asmt_B').temporal_relevance, 'superseded',
    'Earlier captured_at = superseded despite later validated_at');
});

test('ineligible newer evidence must not supersede eligible older evidence', () => {
  const tenMinAgo = new Date(Date.now() - 10 * 60 * 1000).toISOString();
  const twoMinAgo = new Date(Date.now() - 2 * 60 * 1000).toISOString();

  const claim = makeClaim({
    validity: {
      scope: 'current_state',
      freshness_required: false,
      source_recording_id: 'rec_A',
    },
  });
  // Assessment with eligible old evidence + ineligible newer evidence
  const assessments = [
    makeAssessment({
      assessment_id: 'asmt_good',
      outcome: 'supported',
      source_id: 'rec_A',
      evidence: [
        { evidence_id: 'ev_old_good', source_recording_id: 'rec_A', captured_at: tenMinAgo },
      ],
    }),
    makeAssessment({
      assessment_id: 'asmt_bad_source',
      outcome: 'unsupported',
      source_id: 'rec_A',
      evidence: [
        { evidence_id: 'ev_new_bad', source_recording_id: 'rec_WRONG', captured_at: twoMinAgo },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  // The second assessment's evidence is ineligible (wrong source).
  // Its newer timestamp must NOT cause the first assessment to be superseded.
  assert.equal(result.outcome, 'supported',
    'Ineligible evidence cannot supersede eligible evidence');
});

test('two observations within freshness but outside concurrency tolerance', () => {
  const fortyFiveMinAgo = new Date(Date.now() - 45 * 60 * 1000).toISOString();
  const fiveMinAgo = new Date(Date.now() - 5 * 60 * 1000).toISOString();

  const claim = makeClaim({
    validity: {
      scope: 'current_state',
      freshness_required: true,
      max_evidence_age_seconds: 3600,
      source_recording_id: 'rec_A',
      temporal_comparison: {
        concurrency_tolerance_seconds: 60,
      },
    },
  });
  const assessments = [
    makeAssessment({
      assessment_id: 'asmt_older',
      outcome: 'supported',
      source_id: 'rec_A',
      evidence_freshness: 'fresh',
      evidence: [
        { evidence_id: 'ev_older', source_recording_id: 'rec_A', captured_at: fortyFiveMinAgo },
      ],
    }),
    makeAssessment({
      assessment_id: 'asmt_newer',
      outcome: 'unsupported',
      source_id: 'rec_A',
      evidence_freshness: 'fresh',
      evidence: [
        { evidence_id: 'ev_newer', source_recording_id: 'rec_A', captured_at: fiveMinAgo },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  // Both are fresh (< 3600s) but 40 minutes apart (> 60s concurrency tolerance).
  // The older observation is superseded — state may have changed.
  assert.equal(result.outcome, 'unsupported',
    'Fresh but non-concurrent: older is superseded, not conflicting');
  const tr = result.adjudication.temporal_relevance;
  assert.equal(tr.find(r => r.assessment_id === 'asmt_older').temporal_relevance, 'superseded');
  assert.equal(tr.find(r => r.assessment_id === 'asmt_newer').temporal_relevance, 'relevant');
});

test('two observations at same time genuinely conflict (unit test)', () => {
  const now = new Date(Date.now() - 30 * 1000).toISOString();

  const claim = makeClaim({
    validity: {
      scope: 'current_state',
      freshness_required: false,
      source_recording_id: 'rec_A',
    },
  });
  const assessments = [
    makeAssessment({
      assessment_id: 'asmt_support',
      outcome: 'supported',
      source_id: 'rec_A',
      evidence: [
        { evidence_id: 'ev_1', source_recording_id: 'rec_A', captured_at: now },
      ],
    }),
    makeAssessment({
      assessment_id: 'asmt_contra',
      outcome: 'unsupported',
      source_id: 'rec_A',
      evidence: [
        { evidence_id: 'ev_2', source_recording_id: 'rec_A', captured_at: now },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'conflicting_active_evidence',
    'Identical observation times are always concurrent → genuine conflict');
  const tr = result.adjudication.temporal_relevance;
  assert.ok(tr.every(r => r.temporal_relevance === 'relevant'));
});

test('historical evidence outside claimed interval → excluded by eligibility', () => {
  const twoHoursAgo = new Date(Date.now() - 2 * 3600 * 1000).toISOString();
  const hourAgo = new Date(Date.now() - 3600 * 1000).toISOString();
  const ninetyMinAgo = new Date(Date.now() - 90 * 60 * 1000).toISOString();
  const fiveHoursAgo = new Date(Date.now() - 5 * 3600 * 1000).toISOString();

  const claim = makeClaim({
    type: 'scan_duration',
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      source_recording_id: 'rec_A',
      temporal_alignment_required: true,
      valid_from: twoHoursAgo,
      valid_until: hourAgo,
    },
  });
  const assessments = [
    makeAssessment({
      assessment_id: 'asmt_inside',
      outcome: 'supported',
      source_id: 'rec_A',
      captured_at: ninetyMinAgo,
      evidence: [
        { evidence_id: 'ev_inside', source_recording_id: 'rec_A', captured_at: ninetyMinAgo },
      ],
    }),
    makeAssessment({
      assessment_id: 'asmt_outside',
      outcome: 'unsupported',
      source_id: 'rec_A',
      captured_at: fiveHoursAgo,
      evidence: [
        { evidence_id: 'ev_outside', source_recording_id: 'rec_A', captured_at: fiveHoursAgo },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  // The outside assessment is caught by eligibility (temporal misalignment)
  // before temporal relevance runs. Only the inside assessment contributes.
  assert.equal(result.outcome, 'supported',
    'Evidence outside claimed interval is excluded and cannot conflict');
  // Verify the outside assessment was rejected at the aggregation level
  const ea = result.adjudication.evidence_alignment;
  const outsideAgg = ea.find(r => r.assessment_id === 'asmt_outside');
  assert.equal(outsideAgg.contributes, false,
    'Out-of-interval evidence does not contribute');
  // Temporal relevance only contains the contributing assessment
  const tr = result.adjudication.temporal_relevance;
  assert.equal(tr.length, 1);
  assert.equal(tr[0].assessment_id, 'asmt_inside');
  assert.equal(tr[0].temporal_relevance, 'relevant');
});

test('historical evidence inside claimed interval that contradicts → conflict', () => {
  const twoHoursAgo = new Date(Date.now() - 2 * 3600 * 1000).toISOString();
  const hourAgo = new Date(Date.now() - 3600 * 1000).toISOString();
  const ninetyMinAgo = new Date(Date.now() - 90 * 60 * 1000).toISOString();
  const seventyMinAgo = new Date(Date.now() - 70 * 60 * 1000).toISOString();

  const claim = makeClaim({
    type: 'scan_duration',
    validity: {
      scope: 'historical_interval',
      freshness_required: false,
      source_recording_id: 'rec_A',
      temporal_alignment_required: true,
      valid_from: twoHoursAgo,
      valid_until: hourAgo,
    },
  });
  const assessments = [
    makeAssessment({
      assessment_id: 'asmt_support',
      outcome: 'supported',
      source_id: 'rec_A',
      captured_at: ninetyMinAgo,
      evidence: [
        { evidence_id: 'ev_1', source_recording_id: 'rec_A', captured_at: ninetyMinAgo },
      ],
    }),
    makeAssessment({
      assessment_id: 'asmt_contra',
      outcome: 'unsupported',
      source_id: 'rec_A',
      captured_at: seventyMinAgo,
      evidence: [
        { evidence_id: 'ev_2', source_recording_id: 'rec_A', captured_at: seventyMinAgo },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'conflicting_active_evidence',
    'Two observations inside the claimed interval that disagree = genuine conflict');
  const tr = result.adjudication.temporal_relevance;
  assert.ok(tr.every(r => r.temporal_relevance === 'relevant'));
});

test('assessment with mixed-eligibility evidence uses only eligible timestamps', () => {
  const tenMinAgo = new Date(Date.now() - 10 * 60 * 1000).toISOString();
  const twoMinAgo = new Date(Date.now() - 2 * 60 * 1000).toISOString();
  const threeMinAgo = new Date(Date.now() - 3 * 60 * 1000).toISOString();

  const claim = makeClaim({
    validity: {
      scope: 'current_state',
      freshness_required: false,
      source_recording_id: 'rec_A',
    },
  });
  // Assessment 1: has eligible evidence at 10min ago + ineligible evidence at 2min ago
  // Its observation time should be 10min ago (from eligible evidence only)
  // Assessment 2: eligible evidence at 3min ago
  // 3min ago supersedes 10min ago → asmt_1 is superseded
  const assessments = [
    makeAssessment({
      assessment_id: 'asmt_mixed',
      outcome: 'unsupported',
      source_id: 'rec_A',
      evidence: [
        { evidence_id: 'ev_eligible_old', source_recording_id: 'rec_A', captured_at: tenMinAgo },
        { evidence_id: 'ev_ineligible_new', source_recording_id: 'rec_WRONG', captured_at: twoMinAgo },
      ],
    }),
    makeAssessment({
      assessment_id: 'asmt_clean',
      outcome: 'supported',
      source_id: 'rec_A',
      evidence: [
        { evidence_id: 'ev_clean', source_recording_id: 'rec_A', captured_at: threeMinAgo },
      ],
    }),
  ];
  const result = adjudicate(claim, assessments);
  // asmt_mixed's observation time = 10min ago (from eligible evidence only, NOT 2min ago)
  // asmt_clean's observation time = 3min ago
  // 10min ago is > 60s behind 3min ago → asmt_mixed is superseded
  // But asmt_mixed has one ineligible item (rec_WRONG), so under all_required it won't
  // contribute anyway. Let's verify that the ineligible evidence doesn't affect things.
  assert.equal(result.outcome, 'supported',
    'Ineligible evidence timestamps do not influence temporal relevance');
});

test('getEligibleObservationTime ignores validated_at entirely', () => {
  const fiveMinAgo = new Date(Date.now() - 5 * 60 * 1000).toISOString();
  const oneMinAgo = new Date(Date.now() - 60 * 1000).toISOString();

  const assessment = createAssessment({
    assessment_id: 'asmt_test',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'supported',
    validated_at: oneMinAgo,
    evidence: [],
  });
  // With no evidence items, the aggregation record has only _assessment
  const aggRecord = {
    assessment_id: 'asmt_test',
    evidence_results: [
      { evidence_id: '_assessment', eligibility: 'eligible', sufficiency: 'sufficient', checks: [] },
    ],
  };
  const time = getEligibleObservationTime(assessment, aggRecord);
  // No captured_at on evidence items, no captured_at on assessment → null
  // validated_at must NOT be used
  assert.equal(time, null,
    'validated_at is never used as observation time — missing timestamps remain unknown');
});

// ═══════════════════════════════════════════════════════════════════
// 36. Per-evidence temporal adjudication adversarial tests
// ═══════════════════════════════════════════════════════════════════

console.log('\n── 36. Per-evidence temporal adjudication ──');

test('any_sufficient: only eligible evidence timestamps count for temporal relevance', () => {
  const now = Date.now();
  const tenMinAgo = new Date(now - 10 * 60 * 1000).toISOString();
  const twoMinAgo = new Date(now - 2 * 60 * 1000).toISOString();

  const claim = { claim_id: 'claim_001', type: 'port_open', adjudication: { evidence_aggregation: 'any_sufficient' } };
  const assessment = createAssessment({
    assessment_id: 'asmt_mixed',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'supported',
    captured_at: tenMinAgo,
    evidence: [
      { evidence_id: 'ev_eligible', captured_at: twoMinAgo, source_recording_id: 'rec_A' },
      { evidence_id: 'ev_ineligible', captured_at: tenMinAgo, source_recording_id: 'rec_WRONG' },
    ],
  });

  const validity = { scope: 'current_state', freshness_required: false, source_recording_id: 'rec_A', temporal_alignment_required: false };
  const { results: eligResults } = evaluateEvidenceEligibility(assessment, validity);
  const { results: suffResults } = evaluateEvidenceSufficiency(assessment, eligResults);
  const aggRecord = aggregateAssessmentEvidence(assessment, eligResults, 'any_sufficient', suffResults);

  const perEvTimes = getPerEvidenceObservationTimes(assessment, aggRecord);
  assert.equal(perEvTimes.length, 1, 'Only 1 eligible+sufficient evidence item has observation time');
  assert.equal(perEvTimes[0].evidence_id, 'ev_eligible');
});

test('multiple timestamps in one assessment → per-evidence records show individual times', () => {
  const now = Date.now();
  const fiveMinAgo = new Date(now - 5 * 60 * 1000).toISOString();
  const threeMinAgo = new Date(now - 3 * 60 * 1000).toISOString();
  const oneMinAgo = new Date(now - 60 * 1000).toISOString();

  const assessment = createAssessment({
    assessment_id: 'asmt_multi',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'supported',
    evidence: [
      { evidence_id: 'ev_1', captured_at: fiveMinAgo },
      { evidence_id: 'ev_2', captured_at: threeMinAgo },
      { evidence_id: 'ev_3', captured_at: oneMinAgo },
    ],
  });

  const aggRecord = {
    assessment_id: 'asmt_multi',
    evidence_results: [
      { evidence_id: 'ev_1', eligibility: 'eligible', sufficiency: 'sufficient', checks: [] },
      { evidence_id: 'ev_2', eligibility: 'eligible', sufficiency: 'sufficient', checks: [] },
      { evidence_id: 'ev_3', eligibility: 'eligible', sufficiency: 'sufficient', checks: [] },
    ],
  };

  const perEvTimes = getPerEvidenceObservationTimes(assessment, aggRecord);
  assert.equal(perEvTimes.length, 3, 'Each evidence item gets its own observation time record');
  assert.equal(perEvTimes[0].evidence_id, 'ev_1');
  assert.equal(perEvTimes[1].evidence_id, 'ev_2');
  assert.equal(perEvTimes[2].evidence_id, 'ev_3');

  const assessmentTime = getEligibleObservationTime(assessment, aggRecord);
  const ev3Time = new Date(oneMinAgo).getTime();
  assert.equal(assessmentTime, ev3Time, 'Assessment-level time is max of per-evidence times');
});

test('UNKNOWN sufficiency items do not establish supersession', () => {
  const now = Date.now();
  const tenMinAgo = new Date(now - 10 * 60 * 1000).toISOString();
  const twoMinAgo = new Date(now - 2 * 60 * 1000).toISOString();

  const claim = { claim_id: 'claim_001', type: 'port_open', validity: {
    scope: 'current_state', freshness_required: false,
    temporal_comparison: { concurrency_tolerance_seconds: 60 },
  }};

  // asmt_old: has evidence with SUFFICIENT sufficiency → real timestamp
  const asmtOld = createAssessment({
    assessment_id: 'asmt_old',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'supported',
    evidence: [{ evidence_id: 'ev_old', captured_at: tenMinAgo }],
  });

  // asmt_new: has evidence with UNKNOWN sufficiency → should NOT count
  const asmtNew = createAssessment({
    assessment_id: 'asmt_new',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'unsupported',
    evidence: [{ evidence_id: 'ev_new', captured_at: twoMinAgo, sufficiency: 'unknown' }],
  });

  const result = adjudicate(claim, [asmtOld, asmtNew]);
  // asmt_new's evidence is UNKNOWN sufficiency, so its timestamp doesn't count
  // for supersession. asmt_old's timestamp is the only one, so it's RELEVANT.
  // Both participate (all UNKNOWN → fall through), and there's a conflict.
  // But since asmt_new has UNKNOWN sufficiency evidence, under all_required
  // it won't contribute at all.
  assert.notEqual(result.reason_code, 'superseded_by_newer_observation',
    'UNKNOWN sufficiency evidence must not establish supersession');
});

test('missing timestamps → UNKNOWN temporal relevance (not RELEVANT)', () => {
  const claim = { claim_id: 'claim_001', type: 'port_open', validity: {
    scope: 'current_state', freshness_required: false,
    temporal_comparison: { concurrency_tolerance_seconds: 60 },
  }};

  const assessment = createAssessment({
    assessment_id: 'asmt_no_time',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'supported',
    evidence: [{ evidence_id: 'ev_no_time' }],
  });

  const validity = { scope: 'current_state', freshness_required: false, temporal_alignment_required: false };
  const { results: eligResults } = evaluateEvidenceEligibility(assessment, validity);
  const { results: suffResults } = evaluateEvidenceSufficiency(assessment, eligResults);
  const aggRecord = aggregateAssessmentEvidence(assessment, eligResults, 'all_required', suffResults);

  const trResults = evaluateTemporalRelevance([assessment], claim.validity, [aggRecord]);
  assert.equal(trResults[0].temporal_relevance, 'unknown',
    'Missing timestamps produce UNKNOWN temporal relevance, not RELEVANT');
  assert.equal(trResults[0].reason_code, 'no_observation_time');
});

test('one known timestamp + one unknown → known participates, unknown gets UNKNOWN', () => {
  const now = Date.now();
  const twoMinAgo = new Date(now - 2 * 60 * 1000).toISOString();

  const claim = { claim_id: 'claim_001', type: 'port_open', validity: {
    scope: 'current_state', freshness_required: false,
    temporal_comparison: { concurrency_tolerance_seconds: 60 },
  }};

  const asmtKnown = createAssessment({
    assessment_id: 'asmt_known',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'supported',
    evidence: [{ evidence_id: 'ev_timed', captured_at: twoMinAgo }],
  });

  const asmtUnknown = createAssessment({
    assessment_id: 'asmt_unknown',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'unsupported',
    evidence: [{ evidence_id: 'ev_no_time' }],
  });

  const validity = { scope: 'current_state', freshness_required: false, temporal_alignment_required: false };
  const eligKnown = evaluateEvidenceEligibility(asmtKnown, validity);
  const suffKnown = evaluateEvidenceSufficiency(asmtKnown, eligKnown.results);
  const aggKnown = aggregateAssessmentEvidence(asmtKnown, eligKnown.results, 'all_required', suffKnown.results);

  const eligUnknown = evaluateEvidenceEligibility(asmtUnknown, validity);
  const suffUnknown = evaluateEvidenceSufficiency(asmtUnknown, eligUnknown.results);
  const aggUnknown = aggregateAssessmentEvidence(asmtUnknown, eligUnknown.results, 'all_required', suffUnknown.results);

  const trResults = evaluateTemporalRelevance(
    [asmtKnown, asmtUnknown], claim.validity, [aggKnown, aggUnknown]
  );

  const knownTR = trResults.find(r => r.assessment_id === 'asmt_known');
  const unknownTR = trResults.find(r => r.assessment_id === 'asmt_unknown');

  assert.equal(knownTR.temporal_relevance, 'relevant', 'Known timestamp is RELEVANT');
  assert.equal(unknownTR.temporal_relevance, 'unknown', 'Missing timestamp is UNKNOWN');
});

test('future-dated observations → UNKNOWN temporal relevance', () => {
  const futureDate = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
  const now = new Date().toISOString();

  const claim = { claim_id: 'claim_001', type: 'port_open', validity: {
    scope: 'current_state', freshness_required: false,
    temporal_comparison: { concurrency_tolerance_seconds: 60 },
  }};

  const asmtFuture = createAssessment({
    assessment_id: 'asmt_future',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'unsupported',
    evidence: [{ evidence_id: 'ev_future', captured_at: futureDate }],
  });

  const asmtNow = createAssessment({
    assessment_id: 'asmt_now',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'supported',
    captured_at: now,
    evidence: [{ evidence_id: 'ev_now', captured_at: now }],
  });

  const result = adjudicate(claim, [asmtFuture, asmtNow]);
  // Future observation is UNKNOWN → only asmtNow participates → supported
  assert.equal(result.outcome, 'supported',
    'Future-dated observation does not participate — only current evidence counts');

  const trFuture = result.adjudication.temporal_relevance?.find(r => r.assessment_id === 'asmt_future');
  if (trFuture) {
    assert.equal(trFuture.temporal_relevance, 'unknown',
      'Future-dated assessment gets UNKNOWN temporal relevance');
  }
});

test('invalid concurrency_tolerance_seconds (negative) → indeterminate', () => {
  const now = Date.now();
  const fiveMinAgo = new Date(now - 5 * 60 * 1000).toISOString();
  const fourMinAgo = new Date(now - 4 * 60 * 1000).toISOString();

  const claim = { claim_id: 'claim_001', type: 'port_open', validity: {
    scope: 'current_state', freshness_required: false,
    temporal_comparison: { concurrency_tolerance_seconds: -100 },
  }};

  const asmtOld = createAssessment({
    assessment_id: 'asmt_old',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'supported',
    evidence: [{ evidence_id: 'ev_old', captured_at: fiveMinAgo }],
  });

  const asmtNew = createAssessment({
    assessment_id: 'asmt_new',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'unsupported',
    evidence: [{ evidence_id: 'ev_new', captured_at: fourMinAgo }],
  });

  const result = adjudicate(claim, [asmtOld, asmtNew]);
  assert.equal(result.outcome, 'indeterminate',
    'Invalid temporal policy → indeterminate');
  assert.equal(result.reason_code, 'invalid_temporal_policy',
    'Reason code identifies the invalid policy');
});

test('require_same_source: different sources do not supersede each other', () => {
  const now = Date.now();
  const tenMinAgo = new Date(now - 10 * 60 * 1000).toISOString();
  const oneMinAgo = new Date(now - 60 * 1000).toISOString();

  const claim = { claim_id: 'claim_001', type: 'port_open', validity: {
    scope: 'current_state', freshness_required: false,
    temporal_comparison: {
      concurrency_tolerance_seconds: 60,
      require_same_source: true,
    },
  }};

  // Source A observed 10min ago → supported
  const asmtA = createAssessment({
    assessment_id: 'asmt_source_a',
    claim_id: 'claim_001',
    source_id: 'scanner_A',
    outcome: 'supported',
    evidence: [{ evidence_id: 'ev_a', captured_at: tenMinAgo }],
  });

  // Source B observed 1min ago → unsupported
  const asmtB = createAssessment({
    assessment_id: 'asmt_source_b',
    claim_id: 'claim_001',
    source_id: 'scanner_B',
    outcome: 'unsupported',
    evidence: [{ evidence_id: 'ev_b', captured_at: oneMinAgo }],
  });

  const result = adjudicate(claim, [asmtA, asmtB]);
  // With require_same_source, scanner_B cannot supersede scanner_A
  // Both are RELEVANT within their own source groups → conflict
  assert.equal(result.outcome, 'indeterminate',
    'Different sources both relevant → genuine conflict');
  assert.equal(result.reason_code, 'conflicting_active_evidence',
    'Cross-source observations conflict when require_same_source is true');
});

test('all temporal_relevance UNKNOWN with mixed outcomes → still adjudicates', () => {
  // When ALL assessments have no timestamps, temporal dimension is uninformable
  // The system should still adjudicate using other dimensions
  const claim = { claim_id: 'claim_001', type: 'port_open', validity: {
    scope: 'current_state', freshness_required: false,
  }};

  const asmtSupport = createAssessment({
    assessment_id: 'asmt_support',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'supported',
    evidence: [{ evidence_id: 'ev_1' }],
  });

  const asmtContra = createAssessment({
    assessment_id: 'asmt_contra',
    claim_id: 'claim_001',
    source_id: 'rec_B',
    outcome: 'unsupported',
    evidence: [{ evidence_id: 'ev_2' }],
  });

  const result = adjudicate(claim, [asmtSupport, asmtContra]);
  // Both have UNKNOWN temporal relevance, no RELEVANT → unknowns participate
  // Both participate in conflict detection → conflict
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'conflicting_active_evidence',
    'All-unknown temporal relevance falls through to conflict detection');
});

test('per-evidence temporal relevance audit trail preserved in adjudication record', () => {
  const now = Date.now();
  const threeMinAgo = new Date(now - 3 * 60 * 1000).toISOString();
  const oneMinAgo = new Date(now - 60 * 1000).toISOString();

  const claim = { claim_id: 'claim_001', type: 'port_open', validity: {
    scope: 'current_state', freshness_required: false,
    temporal_comparison: { concurrency_tolerance_seconds: 600 },
  }};

  const assessment = createAssessment({
    assessment_id: 'asmt_audit',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'supported',
    evidence: [
      { evidence_id: 'ev_early', captured_at: threeMinAgo },
      { evidence_id: 'ev_late', captured_at: oneMinAgo },
    ],
  });

  const result = adjudicate(claim, [assessment]);
  assert.equal(result.outcome, 'supported');

  const tr = result.adjudication.temporal_relevance;
  assert.ok(tr, 'temporal_relevance present in adjudication record');
  assert.equal(tr.length, 1, 'One assessment in temporal relevance');

  const asmtTR = tr[0];
  assert.equal(asmtTR.assessment_id, 'asmt_audit');
  assert.ok(asmtTR.per_evidence, 'per_evidence records present in audit trail');
  assert.equal(asmtTR.per_evidence.length, 2, 'Both evidence items have temporal relevance records');

  const ev1 = asmtTR.per_evidence.find(e => e.evidence_id === 'ev_early');
  const ev2 = asmtTR.per_evidence.find(e => e.evidence_id === 'ev_late');
  assert.ok(ev1, 'ev_early in per-evidence records');
  assert.ok(ev2, 'ev_late in per-evidence records');
  assert.ok(ev1.observation_time, 'ev_early has observation_time');
  assert.ok(ev2.observation_time, 'ev_late has observation_time');
});

test('historical evidence outside claimed interval → NOT_RELEVANT per-evidence', () => {
  const claim = { claim_id: 'claim_001', type: 'historical_interval', validity: {
    scope: 'historical_interval',
    freshness_required: false,
    valid_from: '2026-01-01T00:00:00Z',
    valid_until: '2026-01-31T23:59:59Z',
    temporal_alignment_required: false,
  }};

  const assessment = createAssessment({
    assessment_id: 'asmt_outside',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'supported',
    evidence: [
      { evidence_id: 'ev_inside', captured_at: '2026-01-15T12:00:00Z' },
      { evidence_id: 'ev_outside', captured_at: '2026-03-01T12:00:00Z' },
    ],
  });

  const aggRecord = {
    assessment_id: 'asmt_outside',
    evidence_results: [
      { evidence_id: 'ev_inside', eligibility: 'eligible', sufficiency: 'sufficient', checks: [] },
      { evidence_id: 'ev_outside', eligibility: 'eligible', sufficiency: 'sufficient', checks: [] },
    ],
  };

  const perEvResult = evaluatePerEvidenceTemporalRelevance(assessment, claim.validity, aggRecord);
  const inside = perEvResult.per_evidence.find(e => e.evidence_id === 'ev_inside');
  const outside = perEvResult.per_evidence.find(e => e.evidence_id === 'ev_outside');

  assert.equal(inside.temporal_relevance, 'relevant', 'Evidence inside interval is RELEVANT');
  assert.equal(outside.temporal_relevance, 'not_relevant', 'Evidence outside interval is NOT_RELEVANT');
  assert.equal(outside.reason_code, 'outside_claimed_interval');
});

test('invalid concurrency_tolerance_seconds (NaN) → indeterminate', () => {
  const now = Date.now();
  const claim = { claim_id: 'claim_001', type: 'port_open', validity: {
    scope: 'current_state', freshness_required: false,
    temporal_comparison: { concurrency_tolerance_seconds: NaN },
  }};

  const asmt = createAssessment({
    assessment_id: 'asmt_1',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'supported',
    evidence: [{ evidence_id: 'ev_1', captured_at: new Date(now - 60000).toISOString() }],
  });

  const result = adjudicate(claim, [asmt]);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'invalid_temporal_policy');
});

test('invalid concurrency_tolerance_seconds (Infinity) → indeterminate', () => {
  const now = Date.now();
  const claim = { claim_id: 'claim_001', type: 'port_open', validity: {
    scope: 'current_state', freshness_required: false,
    temporal_comparison: { concurrency_tolerance_seconds: Infinity },
  }};

  const asmt = createAssessment({
    assessment_id: 'asmt_1',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'supported',
    evidence: [{ evidence_id: 'ev_1', captured_at: new Date(now - 60000).toISOString() }],
  });

  const result = adjudicate(claim, [asmt]);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'invalid_temporal_policy');
});

test('invalid concurrency_tolerance_seconds (string) → indeterminate', () => {
  const now = Date.now();
  const claim = { claim_id: 'claim_001', type: 'port_open', validity: {
    scope: 'current_state', freshness_required: false,
    temporal_comparison: { concurrency_tolerance_seconds: '60' },
  }};

  const asmt = createAssessment({
    assessment_id: 'asmt_1',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'supported',
    evidence: [{ evidence_id: 'ev_1', captured_at: new Date(now - 60000).toISOString() }],
  });

  const result = adjudicate(claim, [asmt]);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'invalid_temporal_policy');
});

test('valid concurrency_tolerance_seconds: 0 → exact-same-timestamp concurrency only', () => {
  const now = Date.now();
  const exactTime = new Date(now - 5 * 60 * 1000).toISOString();

  const claim = { claim_id: 'claim_001', type: 'port_open', validity: {
    scope: 'current_state', freshness_required: false,
    temporal_comparison: { concurrency_tolerance_seconds: 0 },
  }};

  const asmt1 = createAssessment({
    assessment_id: 'asmt_1',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'supported',
    evidence: [{ evidence_id: 'ev_1', captured_at: exactTime }],
  });

  const asmt2 = createAssessment({
    assessment_id: 'asmt_2',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'unsupported',
    evidence: [{ evidence_id: 'ev_2', captured_at: exactTime }],
  });

  const result = adjudicate(claim, [asmt1, asmt2]);
  assert.equal(result.outcome, 'indeterminate',
    'Tolerance 0 with identical timestamps → both concurrent → conflict');
  assert.equal(result.reason_code, 'conflicting_active_evidence');
});

test('invalid tolerance does not affect historical claims', () => {
  const claim = { claim_id: 'claim_001', type: 'historical_interval', validity: {
    scope: 'historical_interval',
    freshness_required: false,
    valid_from: '2026-01-01T00:00:00Z',
    valid_until: '2026-12-31T23:59:59Z',
    temporal_alignment_required: false,
    temporal_comparison: { concurrency_tolerance_seconds: -999 },
  }};

  const asmt = createAssessment({
    assessment_id: 'asmt_hist',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'supported',
    evidence: [{ evidence_id: 'ev_hist', captured_at: '2026-06-15T12:00:00Z' }],
  });

  const result = adjudicate(claim, [asmt]);
  assert.equal(result.outcome, 'supported',
    'Historical claims do not use concurrency tolerance — invalid value is irrelevant');
  assert.notEqual(result.reason_code, 'invalid_temporal_policy');
});

test('audit trail preserves invalid temporal policy details', () => {
  const now = Date.now();
  const claim = { claim_id: 'claim_001', type: 'port_open', validity: {
    scope: 'current_state', freshness_required: false,
    temporal_comparison: { concurrency_tolerance_seconds: -50 },
  }};

  const asmt = createAssessment({
    assessment_id: 'asmt_1',
    claim_id: 'claim_001',
    source_id: 'rec_A',
    outcome: 'supported',
    evidence: [{ evidence_id: 'ev_1', captured_at: new Date(now - 60000).toISOString() }],
  });

  const result = adjudicate(claim, [asmt]);
  assert.equal(result.outcome, 'indeterminate');
  assert.equal(result.reason_code, 'invalid_temporal_policy');

  const tr = result.adjudication.temporal_relevance;
  assert.ok(tr, 'temporal_relevance present in audit trail');
  assert.equal(tr[0].reason_code, 'invalid_temporal_policy');
  assert.ok(tr[0].invalid_policy, 'invalid_policy detail preserved');
  assert.equal(tr[0].invalid_policy.field, 'concurrency_tolerance_seconds');
  assert.equal(tr[0].invalid_policy.value, -50);
});

// ═══════════════════════════════════════════════════════════════════
// Summary
// ═══════════════════════════════════════════════════════════════════

console.log(`\n── Results: ${passed} passed, ${failed} failed ──`);
if (failed > 0) process.exit(1);
