#!/usr/bin/env node
/**
 * claim-adjudicator.mjs — Claim Adjudication Layer
 *
 * Validators produce assessments. The adjudicator produces the environment's
 * current belief about a claim, given all active assessments and the applicable policy.
 *
 * Responsibilities:
 *   - Collect multiple assessments for the same claim
 *   - Apply freshness requirements per claim type
 *   - Detect conflicting evidence
 *   - Reject evidence from wrong sources/recordings
 *   - Prevent duplicate evidence from inflating support
 *   - Keep model assessments subordinate to policy
 *   - Produce reproducible, auditable adjudication records
 *
 * Usage:
 *   import { adjudicate, AdjudicationPolicy } from './claim-adjudicator.mjs';
 *   const result = adjudicate(claim, assessments, policy);
 */

import { createHash } from 'crypto';
import {
  CLAIM_VALIDITY_REQUIREMENTS, VALIDITY_SCOPE,
  VERDICT,
  EVIDENCE_FRESHNESS,
  EVIDENCE_COMPLETENESS,
  ASSESSOR_TYPE,
} from './claim-validator.mjs';

// ─── Evidence Eligibility ─────────────────────────────────────────

const EVIDENCE_ELIGIBILITY = {
  ELIGIBLE: 'eligible',
  INELIGIBLE: 'ineligible',
  INDETERMINATE: 'indeterminate',
};

const EVIDENCE_AGGREGATION = {
  ALL_REQUIRED: 'all_required',
  ANY_SUFFICIENT: 'any_sufficient',
  PARTIAL: 'partial',
};

const EVIDENCE_SUFFICIENCY = {
  SUFFICIENT: 'sufficient',
  INSUFFICIENT: 'insufficient',
  UNKNOWN: 'unknown',
};

const EVIDENCE_ROLE = {
  PRIMARY: 'primary',
  SUPPORTING: 'supporting',
  CONTEXTUAL: 'contextual',
};

const TEMPORAL_RELEVANCE = {
  RELEVANT: 'relevant',
  SUPERSEDED: 'superseded',
  NOT_RELEVANT: 'not_relevant',
  UNKNOWN: 'unknown',
};

// ─── Policy ────────────────────────────────────────────────────────

const DEFAULT_POLICY = {
  name: 'default-evidence-policy',
  version: '1.0.0',
  model_can_promote: false,
  require_deterministic_for_support: false,
  freshness_strict: true,
  evidence_aggregation: EVIDENCE_AGGREGATION.ALL_REQUIRED,
};

export class AdjudicationPolicy {
  constructor(overrides = {}) {
    Object.assign(this, { ...DEFAULT_POLICY, ...overrides });
  }
}

// ─── Assessment ────────────────────────────────────────────────────

export function createAssessment({
  assessment_id,
  claim_id,
  source_id,
  outcome,
  assessor_type = ASSESSOR_TYPE.DETERMINISTIC,
  verification_method = 'deterministic',
  evidence_freshness = EVIDENCE_FRESHNESS.UNKNOWN,
  evidence_completeness = EVIDENCE_COMPLETENESS.UNKNOWN,
  reason_code,
  reason = '',
  evidence = [],
  validator = {},
  validated_at,
  captured_at,
  recording_offset,
  active = true,
  details = {},
}) {
  const assessment = {
    assessment_id: assessment_id || `asmt_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    claim_id,
    source_id: source_id || 'default',
    outcome,
    assessor_type,
    verification_method,
    evidence_freshness,
    evidence_completeness,
    reason_code: reason_code || outcome,
    reason,
    evidence,
    validator,
    validated_at: validated_at || new Date().toISOString(),
    active,
    details,
  };
  if (captured_at) assessment.captured_at = captured_at;
  if (recording_offset != null) assessment.recording_offset = recording_offset;
  return assessment;
}

// ─── Adjudicator ───────────────────────────────────────────────────

function computeInputHash(assessments) {
  const canonical = assessments
    .map(a => a.assessment_id)
    .sort()
    .join('|');
  return createHash('sha256').update(canonical).digest('hex');
}

function deduplicateEvidence(assessments) {
  const seen = new Set();
  const unique = [];
  for (const a of assessments) {
    const key = `${a.source_id}:${a.outcome}:${a.reason_code}`;
    if (!seen.has(key)) {
      seen.add(key);
      unique.push(a);
    }
  }
  return unique;
}

// Resolution order: claim.validity → type default → unknown
// Returns { valid, validity, reason_code? } — invalid means the adjudicator
// must return indeterminate because required metadata is missing.
function resolveClaimValidity(claim) {
  const typeDefault = CLAIM_VALIDITY_REQUIREMENTS[claim.type];
  const explicit = claim.validity || {};

  if (!typeDefault && !claim.validity) {
    return {
      valid: false,
      reason_code: 'unknown_claim_validity_policy',
      validity: { scope: undefined, freshness_required: null, _source: 'unspecified' },
    };
  }

  const validity = {
    ...(typeDefault || {}),
    ...explicit,
    _source: claim.validity ? 'explicit' : 'type_default',
  };

  // claim_defined scope without explicit validity → incomplete
  if (validity.scope === VALIDITY_SCOPE.CLAIM_DEFINED && !claim.validity) {
    return {
      valid: false,
      reason_code: 'claim_validity_scope_not_defined',
      validity,
    };
  }

  // current_state with freshness required but no max age → incomplete
  if (validity.scope === VALIDITY_SCOPE.CURRENT_STATE &&
      validity.freshness_required &&
      (!Number.isFinite(validity.max_evidence_age_seconds) ||
       validity.max_evidence_age_seconds <= 0)) {
    return {
      valid: false,
      reason_code: 'missing_freshness_requirement',
      validity,
    };
  }

  // historical_interval without interval boundaries → incomplete
  // Accepts either absolute (valid_from/valid_until) or offset-based
  // (valid_from_offset/valid_until_offset with offset_unit) intervals.
  if (validity.scope === VALIDITY_SCOPE.HISTORICAL_INTERVAL && claim.validity) {
    const hasAbsolute = validity.valid_from && validity.valid_until;
    const hasOffset = validity.valid_from_offset != null &&
                      validity.valid_until_offset != null &&
                      validity.offset_unit;
    if (!hasAbsolute && !hasOffset) {
      return {
        valid: false,
        reason_code: 'missing_validity_interval',
        validity,
      };
    }
  }

  // Validate absolute timestamp ordering if both are present
  if (validity.valid_from && validity.valid_until) {
    const from = new Date(validity.valid_from).getTime();
    const until = new Date(validity.valid_until).getTime();
    if (isNaN(from) || isNaN(until)) {
      return {
        valid: false,
        reason_code: 'invalid_validity_timestamps',
        validity,
      };
    }
    if (from > until) {
      return {
        valid: false,
        reason_code: 'inverted_validity_interval',
        validity,
      };
    }
  }

  // Validate offset boundaries: must be finite non-negative numbers
  if (validity.valid_from_offset != null || validity.valid_until_offset != null) {
    if (validity.valid_from_offset != null && !isValidOffset(validity.valid_from_offset)) {
      return {
        valid: false,
        reason_code: 'invalid_validity_offset',
        validity,
      };
    }
    if (validity.valid_until_offset != null && !isValidOffset(validity.valid_until_offset)) {
      return {
        valid: false,
        reason_code: 'invalid_validity_offset',
        validity,
      };
    }
    // Order check
    if (validity.valid_from_offset != null && validity.valid_until_offset != null) {
      if (validity.valid_from_offset > validity.valid_until_offset) {
        return {
          valid: false,
          reason_code: 'inverted_validity_interval',
          validity,
        };
      }
    }
  }

  return { valid: true, validity };
}

// Backward-compat alias
function resolveValidity(claim) {
  const result = resolveClaimValidity(claim);
  return result.validity;
}

// Temporal alignment: does the evidence describe the relevant period?
// Uses captured_at (when evidence was observed) — NOT validated_at (when
// the assessment was produced). Late ingestion must not invalidate evidence.
// Validate a numeric value: must be finite and non-negative.
function isValidOffset(v) {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0;
}

// Validate a parsed timestamp (from Date.getTime()): must not be NaN.
function isValidTimestamp(ms) {
  return typeof ms === 'number' && !isNaN(ms);
}

// Collect ALL capture times from an assessment's evidence items.
// Returns an array of valid millisecond timestamps. Empty if none found.
function collectEvidenceCaptureTimes(assessment, { allowValidatedAtFallback = false } = {}) {
  const times = [];

  // Assessment-level captured_at
  if (assessment.captured_at) {
    const ms = new Date(assessment.captured_at).getTime();
    if (isValidTimestamp(ms)) times.push(ms);
  }

  // Evidence-item-level captured_at
  for (const ev of (assessment.evidence || [])) {
    if (ev.captured_at) {
      const ms = new Date(ev.captured_at).getTime();
      if (isValidTimestamp(ms)) times.push(ms);
    }
  }

  // validated_at fallback: only for non-historical claims
  if (times.length === 0 && allowValidatedAtFallback && assessment.validated_at) {
    const ms = new Date(assessment.validated_at).getTime();
    if (isValidTimestamp(ms)) times.push(ms);
  }

  return times;
}

// Collect ALL recording offsets from an assessment's evidence items.
// Returns an array of valid offset values. Empty if none found.
function collectEvidenceRecordingOffsets(assessment) {
  const offsets = [];

  if (isValidOffset(assessment.recording_offset)) {
    offsets.push(assessment.recording_offset);
  }

  for (const ev of (assessment.evidence || [])) {
    if (isValidOffset(ev.recording_offset)) {
      offsets.push(ev.recording_offset);
    }
  }

  return offsets;
}

const HISTORICAL_SCOPES = new Set([
  VALIDITY_SCOPE.HISTORICAL_EVENT,
  VALIDITY_SCOPE.HISTORICAL_INTERVAL,
]);

// Evaluate temporal alignment for each evidence item independently.
// Returns { aligned: bool, results: [...per-item...] }.
// Each result carries evidence_id, outcome, and a reason_code when not aligned.
function evaluateEvidenceAlignment(assessment, validity) {
  if (!validity.temporal_alignment_required) {
    return { aligned: true, results: [] };
  }

  const hasAbsoluteInterval = validity.valid_from || validity.valid_until || validity.as_of;
  const hasOffsetInterval = validity.valid_from_offset != null || validity.valid_until_offset != null;

  if (!hasAbsoluteInterval && !hasOffsetInterval) {
    return { aligned: true, results: [] };
  }

  const isHistorical = HISTORICAL_SCOPES.has(validity.scope);
  const evidenceItems = assessment.evidence || [];
  const results = [];

  // ── Offset-based comparison (recording-relative) ──
  if (hasOffsetInterval && validity.offset_unit === 'seconds_from_recording_start') {
    // Assessment-level offset
    if (isValidOffset(assessment.recording_offset)) {
      results.push(evaluateOffsetItem(
        { evidence_id: '_assessment', recording_offset: assessment.recording_offset },
        validity
      ));
    }

    for (const ev of evidenceItems) {
      if (isValidOffset(ev.recording_offset)) {
        results.push(evaluateOffsetItem(ev, validity));
      } else if (ev.recording_offset != null) {
        results.push({
          evidence_id: ev.evidence_id || '_unknown',
          eligibility: EVIDENCE_ELIGIBILITY.INELIGIBLE,
          check: 'temporal_alignment',
          reason_code: 'invalid_recording_offset',
          recording_offset: ev.recording_offset,
        });
      }
    }

    if (results.length === 0) {
      return { aligned: !isHistorical, results: [] };
    }

    const allAligned = results.every(r => r.eligibility === EVIDENCE_ELIGIBILITY.ELIGIBLE);
    return { aligned: allAligned, results };
  }

  // ── Absolute timestamp comparison (ISO dates) ──
  if (hasAbsoluteInterval) {
    // Assessment-level captured_at
    if (assessment.captured_at) {
      results.push(evaluateTimestampItem(
        { evidence_id: '_assessment', captured_at: assessment.captured_at },
        validity
      ));
    }

    for (const ev of evidenceItems) {
      if (ev.captured_at) {
        results.push(evaluateTimestampItem(ev, validity));
      }
    }

    // validated_at fallback: only for non-historical claims, only when no timestamps found
    if (results.length === 0 && !isHistorical && assessment.validated_at) {
      results.push(evaluateTimestampItem(
        { evidence_id: '_validated_at_fallback', captured_at: assessment.validated_at },
        validity
      ));
    }

    if (results.length === 0) {
      return { aligned: false, results: [] };
    }

    const allAligned = results.every(r => r.eligibility === EVIDENCE_ELIGIBILITY.ELIGIBLE);
    return { aligned: allAligned, results };
  }

  // Offset interval present but unit unknown — can't compare
  return { aligned: false, results: [] };
}

function evaluateOffsetItem(ev, validity) {
  const offset = ev.recording_offset;
  const id = ev.evidence_id || '_unknown';

  if (validity.valid_from_offset != null && offset < validity.valid_from_offset) {
    return {
      evidence_id: id, eligibility: EVIDENCE_ELIGIBILITY.INELIGIBLE,
      check: 'temporal_alignment',
      reason_code: 'offset_before_validity_interval', recording_offset: offset,
    };
  }
  if (validity.valid_until_offset != null && offset > validity.valid_until_offset) {
    return {
      evidence_id: id, eligibility: EVIDENCE_ELIGIBILITY.INELIGIBLE,
      check: 'temporal_alignment',
      reason_code: 'offset_after_validity_interval', recording_offset: offset,
    };
  }
  return {
    evidence_id: id, eligibility: EVIDENCE_ELIGIBILITY.ELIGIBLE,
    check: 'temporal_alignment', recording_offset: offset,
  };
}

function evaluateTimestampItem(ev, validity) {
  const id = ev.evidence_id || '_unknown';
  const ms = new Date(ev.captured_at).getTime();

  if (!isValidTimestamp(ms)) {
    return {
      evidence_id: id, eligibility: EVIDENCE_ELIGIBILITY.INELIGIBLE,
      check: 'temporal_alignment',
      reason_code: 'invalid_captured_at', captured_at: ev.captured_at,
    };
  }

  if (validity.valid_from) {
    const from = new Date(validity.valid_from).getTime();
    if (!isValidTimestamp(from) || ms < from) {
      return {
        evidence_id: id, eligibility: EVIDENCE_ELIGIBILITY.INELIGIBLE,
        check: 'temporal_alignment',
        reason_code: 'captured_before_validity_interval', captured_at: ev.captured_at,
      };
    }
  }
  if (validity.valid_until) {
    const until = new Date(validity.valid_until).getTime();
    if (!isValidTimestamp(until) || ms > until) {
      return {
        evidence_id: id, eligibility: EVIDENCE_ELIGIBILITY.INELIGIBLE,
        check: 'temporal_alignment',
        reason_code: 'captured_after_validity_interval', captured_at: ev.captured_at,
      };
    }
  }
  return {
    evidence_id: id, eligibility: EVIDENCE_ELIGIBILITY.ELIGIBLE,
    check: 'temporal_alignment', captured_at: ev.captured_at,
  };
}

// Backward-compat wrapper for callers that only need a boolean
function checkTemporalAlignment(assessment, validity) {
  const { aligned } = evaluateEvidenceAlignment(assessment, validity);
  return aligned;
}

// Evaluate source identity per evidence item. Returns per-item eligibility
// with reason_codes. Assessment-level source_id is a fallback only when no
// evidence items carry their own identity — it must not override evidence-level
// source_recording_id.
function evaluateSourceIdentity(assessment, validity) {
  if (!validity.source_recording_id) {
    return { results: [] };
  }

  const evidenceItems = assessment.evidence || [];
  const results = [];

  if (evidenceItems.length > 0) {
    for (const ev of evidenceItems) {
      const id = ev.evidence_id || '_unknown';
      if (ev.source_recording_id) {
        if (ev.source_recording_id === validity.source_recording_id) {
          results.push({
            evidence_id: id,
            eligibility: EVIDENCE_ELIGIBILITY.ELIGIBLE,
            check: 'source_identity',
          });
        } else {
          results.push({
            evidence_id: id,
            eligibility: EVIDENCE_ELIGIBILITY.INELIGIBLE,
            check: 'source_identity',
            reason_code: 'source_recording_mismatch',
            source_recording_id: ev.source_recording_id,
          });
        }
      } else {
        results.push({
          evidence_id: id,
          eligibility: EVIDENCE_ELIGIBILITY.INDETERMINATE,
          check: 'source_identity',
          reason_code: 'missing_source_identity',
        });
      }
    }
    return { results };
  }

  // No evidence items — check assessment-level fallback
  if (!assessment.source_id) {
    return {
      results: [{
        evidence_id: '_assessment',
        eligibility: EVIDENCE_ELIGIBILITY.INDETERMINATE,
        check: 'source_identity',
        reason_code: 'missing_source_identity',
      }],
    };
  }
  if (assessment.source_id === validity.source_recording_id) {
    return {
      results: [{
        evidence_id: '_assessment',
        eligibility: EVIDENCE_ELIGIBILITY.ELIGIBLE,
        check: 'source_identity',
      }],
    };
  }
  return {
    results: [{
      evidence_id: '_assessment',
      eligibility: EVIDENCE_ELIGIBILITY.INELIGIBLE,
      check: 'source_identity',
      reason_code: 'source_recording_mismatch',
      source_recording_id: assessment.source_id,
    }],
  };
}

// Backward-compat boolean wrapper (all_required semantics)
function checkSourceIdentity(assessment, validity) {
  if (!validity.source_recording_id) return true;
  const { results } = evaluateSourceIdentity(assessment, validity);
  if (results.length === 0) return true;
  return results.every(r => r.eligibility === EVIDENCE_ELIGIBILITY.ELIGIBLE);
}

// ─── Combined Evidence Eligibility ────────────────────────────────
// Evaluates each evidence item against source identity, temporal alignment,
// and freshness. Returns one eligibility record per evidence item, merging
// results from all checks.

function evaluateEvidenceEligibility(assessment, validity) {
  const sourceResults = evaluateSourceIdentity(assessment, validity).results;
  const { aligned: temporalAligned, results: temporalResults } = evaluateEvidenceAlignment(assessment, validity);

  const temporalRequired = validity.temporal_alignment_required &&
    (validity.valid_from || validity.valid_until || validity.as_of ||
     validity.valid_from_offset != null || validity.valid_until_offset != null);

  // Merge by evidence_id: an item must pass ALL checks to be eligible
  const evidenceIds = new Set([
    ...sourceResults.map(r => r.evidence_id),
    ...temporalResults.map(r => r.evidence_id),
  ]);

  // Also include evidence items that weren't evaluated by either check
  for (const ev of (assessment.evidence || [])) {
    evidenceIds.add(ev.evidence_id || '_unknown');
  }

  // If no evidence items and no assessment-level IDs, add _assessment
  if (evidenceIds.size === 0) {
    evidenceIds.add('_assessment');
  }

  const results = [];
  for (const id of evidenceIds) {
    const source = sourceResults.find(r => r.evidence_id === id);
    const temporal = temporalResults.find(r => r.evidence_id === id);
    const checks = [];
    if (source) checks.push(source);
    if (temporal) checks.push(temporal);

    // If temporal alignment is required but this item has no temporal result,
    // it means the item had no temporal coordinate to evaluate → indeterminate
    // for historical scopes, eligible for non-historical (the alignment function
    // already handles this for the overall result, but we need it per-item)
    if (temporalRequired && !temporal) {
      const isHistorical = HISTORICAL_SCOPES.has(validity.scope);
      if (isHistorical) {
        checks.push({
          evidence_id: id,
          eligibility: EVIDENCE_ELIGIBILITY.INDETERMINATE,
          check: 'temporal_alignment',
          reason_code: 'missing_temporal_coordinate',
        });
      }
    }

    // Overall eligibility: ineligible if ANY check says ineligible,
    // indeterminate if any check says indeterminate (and none ineligible),
    // eligible only if all checks pass (and at least one check ran)
    const hasIneligible = checks.some(c => c.eligibility === EVIDENCE_ELIGIBILITY.INELIGIBLE);
    const hasIndeterminate = checks.some(c => c.eligibility === EVIDENCE_ELIGIBILITY.INDETERMINATE);

    let eligibility;
    let reason_code;
    if (hasIneligible) {
      eligibility = EVIDENCE_ELIGIBILITY.INELIGIBLE;
      reason_code = checks.find(c => c.eligibility === EVIDENCE_ELIGIBILITY.INELIGIBLE).reason_code;
    } else if (hasIndeterminate) {
      eligibility = EVIDENCE_ELIGIBILITY.INDETERMINATE;
      reason_code = checks.find(c => c.eligibility === EVIDENCE_ELIGIBILITY.INDETERMINATE).reason_code;
    } else if (checks.length === 0) {
      // No checks ran — if temporal was required, this is indeterminate
      eligibility = temporalRequired && HISTORICAL_SCOPES.has(validity.scope)
        ? EVIDENCE_ELIGIBILITY.INDETERMINATE
        : EVIDENCE_ELIGIBILITY.ELIGIBLE;
      if (eligibility === EVIDENCE_ELIGIBILITY.INDETERMINATE) {
        reason_code = 'no_eligibility_checks_applicable';
      }
    } else {
      eligibility = EVIDENCE_ELIGIBILITY.ELIGIBLE;
    }

    results.push({
      evidence_id: id,
      eligibility,
      ...(reason_code ? { reason_code } : {}),
      checks,
    });
  }

  return { results };
}

// ─── Evidence Sufficiency ─────────────────────────────────────────
// Evaluates whether each eligible evidence item provides enough
// information to support or refute the claim. Distinct from eligibility
// (can the evidence be considered?) and interpretation (what does it say?).

function evaluateEvidenceSufficiency(assessment, eligibilityResults) {
  const evidenceItems = assessment.evidence || [];
  const results = [];

  for (const er of eligibilityResults) {
    const id = er.evidence_id;

    // Pseudo-evidence items: _assessment is a placeholder for assessment-level
    // data. It CANNOT be independently sufficient when:
    //   1. Real evidence items exist alongside it (provenance gap)
    //   2. Source identity checks ran against it (the system expected
    //      per-item evidence with source_recording_id but found none)
    // It CAN inherit from the assessment outcome when only temporal
    // alignment checks ran (legacy-style assessment) or no checks ran.
    if (id === '_assessment' || id === '_validated_at_fallback' || id === '_unknown') {
      const hasRealEvidence = (assessment.evidence || []).length > 0;
      const hasSourceIdentityCheck = er.checks?.some(c => c.check === 'source_identity');
      if (hasRealEvidence || hasSourceIdentityCheck) {
        results.push({
          evidence_id: id,
          sufficiency: EVIDENCE_SUFFICIENCY.UNKNOWN,
          reason_code: hasRealEvidence ? 'pseudo_evidence' : 'evidence_items_expected',
        });
        continue;
      }
      // Legacy pass-through: temporal alignment or no checks
      if (assessment.outcome === VERDICT.SUPPORTED || assessment.outcome === VERDICT.UNSUPPORTED) {
        results.push({
          evidence_id: id,
          sufficiency: EVIDENCE_SUFFICIENCY.SUFFICIENT,
          reason_code: 'assessment_level_fallback',
        });
      } else {
        results.push({
          evidence_id: id,
          sufficiency: EVIDENCE_SUFFICIENCY.UNKNOWN,
          reason_code: 'indeterminate_assessment',
        });
      }
      continue;
    }

    // Ineligible evidence — sufficiency is moot but tracked
    if (er.eligibility !== EVIDENCE_ELIGIBILITY.ELIGIBLE) {
      results.push({
        evidence_id: id,
        sufficiency: EVIDENCE_SUFFICIENCY.UNKNOWN,
        reason_code: 'ineligible_evidence',
      });
      continue;
    }

    // Check for explicit sufficiency on the evidence item
    const ev = evidenceItems.find(e => (e.evidence_id || '_unknown') === id);
    if (ev?.sufficiency) {
      results.push({
        evidence_id: id,
        sufficiency: ev.sufficiency,
        ...(ev.sufficiency === EVIDENCE_SUFFICIENCY.INSUFFICIENT
          ? { reason_code: 'declared_insufficient' }
          : {}),
      });
      continue;
    }

    // Default: infer from assessment outcome.
    // A supported/unsupported assessment implies its evidence was sufficient
    // for the validator to reach that conclusion.
    if (assessment.outcome === VERDICT.SUPPORTED || assessment.outcome === VERDICT.UNSUPPORTED) {
      results.push({
        evidence_id: id,
        sufficiency: EVIDENCE_SUFFICIENCY.SUFFICIENT,
      });
    } else {
      results.push({
        evidence_id: id,
        sufficiency: EVIDENCE_SUFFICIENCY.UNKNOWN,
        reason_code: 'indeterminate_assessment',
      });
    }
  }

  return { results };
}

// ─── Evidence Aggregation ─────────────────────────────────────────
// Applies the aggregation policy to per-evidence eligibility results.
// Determines whether the assessment contributes to adjudication and
// which evidence items were included vs excluded.
//
// Policies:
//   all_required:   assessment excluded if ANY evidence is ineligible/indeterminate
//   any_sufficient:  assessment survives if ≥1 eligible item exists
//   partial:        assessment always survives, records excluded items

function resolveAggregationPolicy(claim, policy) {
  if (claim.adjudication?.evidence_aggregation) {
    return claim.adjudication.evidence_aggregation;
  }
  return policy.evidence_aggregation || EVIDENCE_AGGREGATION.ALL_REQUIRED;
}

function aggregateAssessmentEvidence(assessment, eligibilityResults, aggregationPolicy, sufficiencyResults) {
  const evidenceItems = assessment.evidence || [];

  // If no sufficiency results provided, compute them
  if (!sufficiencyResults) {
    sufficiencyResults = evaluateEvidenceSufficiency(assessment, eligibilityResults).results;
  }

  // Build combined per-item records
  const isPseudo = id => id === '_assessment' || id === '_validated_at_fallback';
  const combined = eligibilityResults.map(er => {
    const sr = sufficiencyResults.find(s => s.evidence_id === er.evidence_id);
    const ev = evidenceItems.find(e => (e.evidence_id || '_unknown') === er.evidence_id);
    return {
      evidence_id: er.evidence_id,
      eligibility: er.eligibility,
      sufficiency: sr?.sufficiency || EVIDENCE_SUFFICIENCY.UNKNOWN,
      required: ev?.required ?? null,
      role: ev?.role || null,
      reason_code: er.reason_code,
      checks: er.checks,
    };
  });

  // A pseudo-evidence item with no eligibility checks means the assessment
  // has no evidence items AND no checks ran — it passes through on its own
  // merit (backward compat). When checks DID run against _assessment AND
  // no real evidence items exist, it represents a provenance gap and cannot
  // independently support. When real evidence items exist alongside
  // _assessment, the pseudo-evidence is NOT included as a real item —
  // the real items determine sufficiency.
  const hasRealEvidenceItems = combined.some(r => !isPseudo(r.evidence_id));
  const pseudoWithChecks = id => isPseudo(id) &&
    !hasRealEvidenceItems &&
    combined.find(r => r.evidence_id === id)?.checks?.length > 0;
  const realItems = combined.filter(r =>
    !isPseudo(r.evidence_id) || pseudoWithChecks(r.evidence_id)
  );
  // Assessment-level pass-through: no real evidence, no checks ran
  const assessmentLevelOnly = combined.length === 1 &&
    isPseudo(combined[0].evidence_id) &&
    (!combined[0].checks || combined[0].checks.length === 0);

  const eligible = combined.filter(r => r.eligibility === EVIDENCE_ELIGIBILITY.ELIGIBLE);
  const eligibleAndSufficient = assessmentLevelOnly
    ? eligible // Assessment-level: eligibility alone determines contribution
    : eligible.filter(r => r.sufficiency === EVIDENCE_SUFFICIENCY.SUFFICIENT);
  const ineligible = combined.filter(r => r.eligibility === EVIDENCE_ELIGIBILITY.INELIGIBLE);
  const indeterminate = combined.filter(r => r.eligibility === EVIDENCE_ELIGIBILITY.INDETERMINATE);

  const record = {
    assessment_id: assessment.assessment_id,
    aggregation_policy: aggregationPolicy,
    evidence_results: combined,
    summary: {
      eligible: eligible.length,
      sufficient: eligibleAndSufficient.length,
      ineligible: ineligible.length,
      indeterminate: indeterminate.length,
    },
  };

  switch (aggregationPolicy) {
    case EVIDENCE_AGGREGATION.ALL_REQUIRED: {
      // Assessment-level pass-through: no real evidence items, no checks ran
      if (assessmentLevelOnly) {
        const item = combined[0];
        if (item.eligibility === EVIDENCE_ELIGIBILITY.ELIGIBLE) {
          return { ...record, contributes: true };
        }
        return { ...record, contributes: false, reason: 'not_all_eligible' };
      }

      // Find required items: explicitly marked, or all real items if none marked
      const explicitlyRequired = realItems.filter(r => r.required === true);
      const requiredItems = explicitlyRequired.length > 0
        ? explicitlyRequired
        : realItems;

      // Empty required set cannot be automatically sufficient
      if (requiredItems.length === 0) {
        return { ...record, contributes: false, reason: 'empty_required_set' };
      }

      const allEligible = requiredItems.every(r => r.eligibility === EVIDENCE_ELIGIBILITY.ELIGIBLE);
      if (!allEligible) {
        return { ...record, contributes: false, reason: 'not_all_eligible' };
      }

      const allSufficient = requiredItems.every(r => r.sufficiency === EVIDENCE_SUFFICIENCY.SUFFICIENT);
      if (!allSufficient) {
        return { ...record, contributes: false, reason: 'not_all_sufficient' };
      }

      return { ...record, contributes: true };
    }

    case EVIDENCE_AGGREGATION.ANY_SUFFICIENT: {
      // Assessment-level pass-through
      if (assessmentLevelOnly && eligible.length > 0) {
        return { ...record, contributes: true, eligible_subset: eligible.map(r => r.evidence_id) };
      }
      if (eligibleAndSufficient.length > 0) {
        return { ...record, contributes: true, eligible_subset: eligibleAndSufficient.map(r => r.evidence_id) };
      }
      if (eligible.length > 0) {
        return { ...record, contributes: false, reason: 'eligible_but_insufficient' };
      }
      return { ...record, contributes: false, reason: 'no_eligible_evidence' };
    }

    case EVIDENCE_AGGREGATION.PARTIAL: {
      // Assessment-level pass-through
      if (assessmentLevelOnly && eligible.length > 0) {
        return { ...record, contributes: true, partial: false, eligible_subset: eligible.map(r => r.evidence_id), excluded: [] };
      }
      return {
        ...record,
        contributes: eligibleAndSufficient.length > 0,
        partial: ineligible.length > 0 || indeterminate.length > 0 || eligible.length > eligibleAndSufficient.length,
        eligible_subset: eligibleAndSufficient.map(r => r.evidence_id),
        excluded: combined.filter(r =>
          r.eligibility !== EVIDENCE_ELIGIBILITY.ELIGIBLE ||
          r.sufficiency !== EVIDENCE_SUFFICIENCY.SUFFICIENT
        ).map(r => r.evidence_id),
      };
    }

    default:
      return { ...record, contributes: false, reason: 'unknown_aggregation_policy' };
  }
}

// Collect capture times from an assessment, filtered by the aggregation
// policy and sufficiency results. For any_sufficient/partial, only sufficient
// items matter. For all_required, only required items matter.
function collectPolicyAwareFreshnessTimes(assessment, aggRecord, aggregationPolicy, isHistorical) {
  const evidenceItems = assessment.evidence || [];
  const times = [];
  const isPseudo = id => id === '_assessment' || id === '_validated_at_fallback';

  // Determine which evidence IDs to check freshness for
  const relevantIds = new Set();
  if (aggregationPolicy === EVIDENCE_AGGREGATION.ALL_REQUIRED) {
    const realItems = aggRecord.evidence_results.filter(r => !isPseudo(r.evidence_id));
    const explicitlyRequired = realItems.filter(r => r.required === true);
    const required = explicitlyRequired.length > 0 ? explicitlyRequired : realItems;
    for (const r of required) relevantIds.add(r.evidence_id);
  } else {
    // any_sufficient or partial: use sufficient items only
    const sufficient = aggRecord.evidence_results.filter(r =>
      r.eligibility === EVIDENCE_ELIGIBILITY.ELIGIBLE &&
      r.sufficiency === EVIDENCE_SUFFICIENCY.SUFFICIENT
    );
    for (const r of sufficient) relevantIds.add(r.evidence_id);
  }

  if (relevantIds.has('_assessment') && assessment.captured_at) {
    const ms = new Date(assessment.captured_at).getTime();
    if (isValidTimestamp(ms)) times.push(ms);
  }

  for (const ev of evidenceItems) {
    const evId = ev.evidence_id || '_unknown';
    if (!relevantIds.has(evId)) continue;
    if (ev.captured_at) {
      const ms = new Date(ev.captured_at).getTime();
      if (isValidTimestamp(ms)) times.push(ms);
    }
  }

  // validated_at fallback for non-historical
  if (times.length === 0 && !isHistorical && assessment.validated_at) {
    const ms = new Date(assessment.validated_at).getTime();
    if (isValidTimestamp(ms)) times.push(ms);
  }

  return times;
}

// ─── Temporal Relevance ──────────────────────────────────────────
// Determines whether each contributing assessment is temporally relevant
// to the claim's proposition. Distinct from freshness (is it recent enough?)
// and eligibility (can it be considered at all?).
//
// Temporal relevance answers: does this observation refer to the time or
// interval the claim asserts?
//
// For current_state claims: state can change. Observations at different
// times may describe different states. Only observations within a concurrency
// window (configured separately from freshness) can genuinely conflict.
// Older observations are superseded by newer ones.
//
// For historical claims: observations must fall within the claimed interval.
// Those inside are relevant; those outside are not_relevant (even if eligible).
//
// IMPORTANT: observation time is derived from evidence items that survived
// eligibility and sufficiency — not from ineligible/insufficient items whose
// timestamps could be misleading, and never from validated_at (which records
// when the system processed the assessment, not when the state was observed).

// Per-evidence observation time records. Returns an array of
// { evidence_id, observation_time } for each eligible+sufficient evidence item.
// Assessment-level captured_at is a fallback only when no evidence items exist.
// validated_at is NEVER used as observation time.
function getPerEvidenceObservationTimes(assessment, aggregationRecord) {
  if (!aggregationRecord) return [];

  const evidenceItems = assessment.evidence || [];
  const isPseudo = id => id === '_assessment' || id === '_validated_at_fallback';
  const records = [];

  for (const er of aggregationRecord.evidence_results) {
    if (isPseudo(er.evidence_id)) continue;
    if (er.eligibility !== EVIDENCE_ELIGIBILITY.ELIGIBLE) continue;
    if (er.sufficiency !== EVIDENCE_SUFFICIENCY.SUFFICIENT) continue;

    const ev = evidenceItems.find(e => (e.evidence_id || '_unknown') === er.evidence_id);
    if (ev?.captured_at) {
      const ms = new Date(ev.captured_at).getTime();
      if (isValidTimestamp(ms)) {
        records.push({ evidence_id: er.evidence_id, observation_time: ms });
        continue;
      }
    }
    records.push({ evidence_id: er.evidence_id, observation_time: null });
  }

  // Fallback: assessment-level captured_at when no evidence items exist
  if (records.length === 0 && assessment.captured_at) {
    const ms = new Date(assessment.captured_at).getTime();
    if (isValidTimestamp(ms)) {
      records.push({ evidence_id: '_assessment', observation_time: ms });
    }
  }

  return records;
}

// Backward-compat wrapper: single assessment-level observation time
function getEligibleObservationTime(assessment, aggregationRecord) {
  const perEvidence = getPerEvidenceObservationTimes(assessment, aggregationRecord);
  const known = perEvidence.filter(r => r.observation_time !== null);
  if (known.length > 0) return Math.max(...known.map(r => r.observation_time));
  return null;
}

function resolveToleranceMs(validityReq) {
  const raw = validityReq.temporal_comparison?.concurrency_tolerance_seconds;
  if (raw == null) return { valid: true, ms: 60 * 1000 };
  if (typeof raw !== 'number' || !Number.isFinite(raw) || raw < 0) {
    return { valid: false, ms: null, reason: 'invalid_temporal_policy', field: 'concurrency_tolerance_seconds', value: raw };
  }
  return { valid: true, ms: raw * 1000 };
}

// Per-evidence temporal relevance for a single assessment.
// Returns { assessment_id, per_evidence: [...], assessment_temporal_relevance, assessment_observation_time }
function evaluatePerEvidenceTemporalRelevance(assessment, validityReq, aggregationRecord) {
  const scope = validityReq.scope;
  const isCurrentState = scope === VALIDITY_SCOPE.CURRENT_STATE;
  const isHistorical = HISTORICAL_SCOPES.has(scope);
  const perEvTimes = getPerEvidenceObservationTimes(assessment, aggregationRecord);

  if (perEvTimes.length === 0) {
    return {
      assessment_id: assessment.assessment_id,
      per_evidence: [],
      assessment_temporal_relevance: TEMPORAL_RELEVANCE.UNKNOWN,
      assessment_observation_time: null,
      reason_code: 'no_observation_time',
    };
  }

  const now = Date.now();
  const perEvidence = [];

  if (isHistorical) {
    const hasAbsoluteInterval = validityReq.valid_from || validityReq.valid_until;
    const fromMs = validityReq.valid_from ? new Date(validityReq.valid_from).getTime() : -Infinity;
    const untilMs = validityReq.valid_until ? new Date(validityReq.valid_until).getTime() : Infinity;

    for (const rec of perEvTimes) {
      if (rec.observation_time === null) {
        perEvidence.push({ evidence_id: rec.evidence_id, observation_time: null, temporal_relevance: TEMPORAL_RELEVANCE.UNKNOWN, reason_code: 'no_observation_time' });
      } else if (!hasAbsoluteInterval) {
        perEvidence.push({ evidence_id: rec.evidence_id, observation_time: rec.observation_time, temporal_relevance: TEMPORAL_RELEVANCE.RELEVANT });
      } else if (rec.observation_time >= fromMs && rec.observation_time <= untilMs) {
        perEvidence.push({ evidence_id: rec.evidence_id, observation_time: rec.observation_time, temporal_relevance: TEMPORAL_RELEVANCE.RELEVANT });
      } else {
        perEvidence.push({ evidence_id: rec.evidence_id, observation_time: rec.observation_time, temporal_relevance: TEMPORAL_RELEVANCE.NOT_RELEVANT, reason_code: 'outside_claimed_interval' });
      }
    }
  } else if (isCurrentState) {
    // Future-dated observations → UNKNOWN
    for (const rec of perEvTimes) {
      if (rec.observation_time !== null && rec.observation_time > now) {
        perEvidence.push({ evidence_id: rec.evidence_id, observation_time: rec.observation_time, temporal_relevance: TEMPORAL_RELEVANCE.UNKNOWN, reason_code: 'future_dated_observation' });
      } else if (rec.observation_time === null) {
        perEvidence.push({ evidence_id: rec.evidence_id, observation_time: null, temporal_relevance: TEMPORAL_RELEVANCE.UNKNOWN, reason_code: 'no_observation_time' });
      } else {
        perEvidence.push({ evidence_id: rec.evidence_id, observation_time: rec.observation_time, temporal_relevance: null }); // resolved below
      }
    }
  } else {
    // claim_defined, production_artifact: all relevant
    for (const rec of perEvTimes) {
      if (rec.observation_time === null) {
        perEvidence.push({ evidence_id: rec.evidence_id, observation_time: null, temporal_relevance: TEMPORAL_RELEVANCE.UNKNOWN, reason_code: 'no_observation_time' });
      } else {
        perEvidence.push({ evidence_id: rec.evidence_id, observation_time: rec.observation_time, temporal_relevance: TEMPORAL_RELEVANCE.RELEVANT });
      }
    }
  }

  // Derive assessment-level observation time from known per-evidence times
  const knownTimes = perEvTimes.filter(r => r.observation_time !== null).map(r => r.observation_time);
  const assessmentTime = knownTimes.length > 0 ? Math.max(...knownTimes) : null;

  // Derive assessment-level temporal relevance from per-evidence records
  const relevances = perEvidence.map(r => r.temporal_relevance).filter(r => r !== null);
  let assessmentRelevance;
  if (relevances.length === 0) {
    assessmentRelevance = TEMPORAL_RELEVANCE.UNKNOWN;
  } else if (relevances.includes(TEMPORAL_RELEVANCE.RELEVANT)) {
    assessmentRelevance = TEMPORAL_RELEVANCE.RELEVANT;
  } else if (relevances.includes(TEMPORAL_RELEVANCE.NOT_RELEVANT)) {
    assessmentRelevance = TEMPORAL_RELEVANCE.NOT_RELEVANT;
  } else if (relevances.includes(TEMPORAL_RELEVANCE.SUPERSEDED)) {
    assessmentRelevance = TEMPORAL_RELEVANCE.SUPERSEDED;
  } else {
    assessmentRelevance = TEMPORAL_RELEVANCE.UNKNOWN;
  }

  return {
    assessment_id: assessment.assessment_id,
    per_evidence: perEvidence,
    assessment_temporal_relevance: assessmentRelevance,
    assessment_observation_time: assessmentTime,
  };
}

function evaluateTemporalRelevance(contributing, validityReq, aggregationRecords) {
  const scope = validityReq.scope;
  const isCurrentState = scope === VALIDITY_SCOPE.CURRENT_STATE;

  // Build per-assessment records with per-evidence detail
  const perAssessment = contributing.map(a => {
    const aggRecord = aggregationRecords.find(r => r.assessment_id === a.assessment_id);
    return evaluatePerEvidenceTemporalRelevance(a, validityReq, aggRecord);
  });

  // For non-current-state scopes, per-evidence evaluation already set
  // the final temporal_relevance on each record. Return assessment-level summaries.
  if (!isCurrentState) {
    return perAssessment.map(pa => ({
      assessment_id: pa.assessment_id,
      temporal_relevance: pa.assessment_temporal_relevance,
      observation_time: pa.assessment_observation_time,
      per_evidence: pa.per_evidence,
      ...(pa.reason_code ? { reason_code: pa.reason_code } : {}),
    }));
  }

  // Current-state: cross-assessment supersession comparison
  const tolerance = resolveToleranceMs(validityReq);

  if (!tolerance.valid) {
    return perAssessment.map(pa => ({
      assessment_id: pa.assessment_id,
      temporal_relevance: TEMPORAL_RELEVANCE.UNKNOWN,
      observation_time: pa.assessment_observation_time,
      per_evidence: pa.per_evidence.map(ev => ({
        ...ev,
        temporal_relevance: TEMPORAL_RELEVANCE.UNKNOWN,
        reason_code: 'invalid_temporal_policy',
      })),
      reason_code: 'invalid_temporal_policy',
      invalid_policy: { field: tolerance.field, value: tolerance.value },
    }));
  }

  const windowMs = tolerance.ms;
  const requireSameSource = validityReq.temporal_comparison?.require_same_source === true;

  // Collect valid (non-null, non-future) assessment-level times
  const withTimes = perAssessment.map((pa, i) => ({
    pa,
    assessment: contributing[i],
    time: pa.assessment_observation_time,
  }));

  // Filter to items whose per-evidence records are not all UNKNOWN
  const now = Date.now();
  const validTime = withTimes.filter(w =>
    w.time !== null && w.time <= now
  );

  if (validTime.length === 0) {
    // All assessments have unknown observation times
    return perAssessment.map(pa => ({
      assessment_id: pa.assessment_id,
      temporal_relevance: TEMPORAL_RELEVANCE.UNKNOWN,
      observation_time: pa.assessment_observation_time,
      per_evidence: pa.per_evidence,
      reason_code: pa.reason_code || 'no_observation_time',
    }));
  }

  if (requireSameSource) {
    // Group by source_id; supersession only within same source
    const groups = new Map();
    for (const w of withTimes) {
      const src = w.assessment.source_id || 'default';
      if (!groups.has(src)) groups.set(src, []);
      groups.get(src).push(w);
    }

    const resultMap = new Map();
    for (const [, group] of groups) {
      const groupValid = group.filter(w => w.time !== null && w.time <= now);
      const newestTime = groupValid.length > 0
        ? Math.max(...groupValid.map(w => w.time))
        : null;

      for (const w of group) {
        resultMap.set(w.pa.assessment_id, resolveCurrentStateRelevance(w, newestTime, windowMs, now));
      }
    }

    return perAssessment.map(pa => resultMap.get(pa.assessment_id));
  }

  // No source grouping: global supersession
  const newestTime = Math.max(...validTime.map(w => w.time));

  return withTimes.map(w => resolveCurrentStateRelevance(w, newestTime, windowMs, now));
}

function resolveCurrentStateRelevance(w, newestTime, windowMs, now) {
  const pa = w.pa;
  if (w.time === null) {
    return {
      assessment_id: pa.assessment_id,
      temporal_relevance: TEMPORAL_RELEVANCE.UNKNOWN,
      observation_time: null,
      per_evidence: pa.per_evidence,
      reason_code: pa.reason_code || 'no_observation_time',
    };
  }

  if (w.time > now) {
    return {
      assessment_id: pa.assessment_id,
      temporal_relevance: TEMPORAL_RELEVANCE.UNKNOWN,
      observation_time: w.time,
      per_evidence: pa.per_evidence,
      reason_code: 'future_dated_observation',
    };
  }

  if (newestTime === null || (newestTime - w.time) <= windowMs) {
    // Within concurrency window — resolve per-evidence items that were deferred
    const resolvedEvidence = pa.per_evidence.map(ev =>
      ev.temporal_relevance === null
        ? { ...ev, temporal_relevance: TEMPORAL_RELEVANCE.RELEVANT }
        : ev
    );
    return {
      assessment_id: pa.assessment_id,
      temporal_relevance: TEMPORAL_RELEVANCE.RELEVANT,
      observation_time: w.time,
      per_evidence: resolvedEvidence,
    };
  }

  // Superseded — resolve per-evidence items as superseded
  const resolvedEvidence = pa.per_evidence.map(ev =>
    ev.temporal_relevance === null
      ? { ...ev, temporal_relevance: TEMPORAL_RELEVANCE.SUPERSEDED, reason_code: 'superseded_by_newer_observation' }
      : ev
  );
  return {
    assessment_id: pa.assessment_id,
    temporal_relevance: TEMPORAL_RELEVANCE.SUPERSEDED,
    observation_time: w.time,
    per_evidence: resolvedEvidence,
    reason_code: 'superseded_by_newer_observation',
  };
}

export function adjudicate(claim, assessments, policy = new AdjudicationPolicy()) {
  const claimId = claim.claim_id;
  const claimType = claim.type;
  const validityResolution = resolveClaimValidity(claim);
  const validityReq = validityResolution.validity;

  // If validity metadata is incomplete, the adjudicator cannot proceed
  if (!validityResolution.valid) {
    return buildAdjudication({
      claim_id: claimId,
      outcome: VERDICT.INDETERMINATE,
      reason_code: validityResolution.reason_code,
      reason: `Claim validity metadata is incomplete: ${validityResolution.reason_code}`,
      assessments: [],
      policy,
      validity: validityReq,
    });
  }

  // Filter to active assessments for this claim
  const active = assessments.filter(a =>
    a.claim_id === claimId && a.active !== false
  );

  if (active.length === 0) {
    return buildAdjudication({
      claim_id: claimId,
      outcome: VERDICT.INDETERMINATE,
      reason_code: 'no_active_assessments',
      reason: 'No active assessments available for this claim',
      assessments: [],
      policy,
    });
  }

  // Reject assessments from wrong source if claim specifies a required source
  const sourceFiltered = claim.required_source_id
    ? active.filter(a => a.source_id === claim.required_source_id)
    : active;

  if (sourceFiltered.length === 0) {
    return buildAdjudication({
      claim_id: claimId,
      outcome: VERDICT.INDETERMINATE,
      reason_code: 'wrong_source',
      reason: `All assessments are from source(s) other than required: ${claim.required_source_id}`,
      assessments: active,
      policy,
    });
  }

  // Deduplicate — same source + same outcome + same reason = one assessment
  const deduplicated = deduplicateEvidence(sourceFiltered);

  // ── Evidence eligibility + aggregation ──
  // Evaluate each evidence item independently against source identity and
  // temporal alignment. Apply the aggregation policy to decide whether the
  // assessment contributes. Preserve per-item results for the audit trail.
  const aggregationMode = resolveAggregationPolicy(claim, policy);
  const aggregationRecords = [];
  const contributing = [];

  for (const a of deduplicated) {
    const { results: eligibilityResults } = evaluateEvidenceEligibility(a, validityReq);
    const { results: sufficiencyResults } = evaluateEvidenceSufficiency(a, eligibilityResults);
    const aggregation = aggregateAssessmentEvidence(a, eligibilityResults, aggregationMode, sufficiencyResults);
    aggregationRecords.push(aggregation);
    if (aggregation.contributes) {
      contributing.push(a);
    }
  }

  if (contributing.length === 0 && deduplicated.length > 0) {
    // Determine the most specific rejection reason from aggregation records
    const hasSourceMismatch = aggregationRecords.some(r =>
      r.evidence_results.some(e => e.reason_code === 'source_recording_mismatch')
    );
    const temporalReasons = new Set([
      'offset_before_validity_interval', 'offset_after_validity_interval',
      'captured_before_validity_interval', 'captured_after_validity_interval',
      'invalid_recording_offset', 'invalid_captured_at',
      'missing_temporal_coordinate', 'no_eligibility_checks_applicable',
    ]);
    const hasTemporalMismatch = aggregationRecords.some(r =>
      r.evidence_results.some(e => temporalReasons.has(e.reason_code))
    );
    const hasMissingIdentity = aggregationRecords.some(r =>
      r.evidence_results.some(e => e.reason_code === 'missing_source_identity')
    );

    let reason_code = 'evidence_ineligible';
    let reason = 'All assessments contain ineligible evidence under the current aggregation policy';
    if (hasSourceMismatch && !hasTemporalMismatch) {
      reason_code = 'source_identity_mismatch';
      reason = `All assessments are from recordings other than "${validityReq.source_recording_id}"`;
    } else if (hasTemporalMismatch && !hasSourceMismatch) {
      reason_code = 'temporal_misalignment';
      reason = 'All assessments fall outside the claim\'s validity interval';
    } else if (hasMissingIdentity && !hasSourceMismatch && !hasTemporalMismatch) {
      reason_code = 'source_identity_mismatch';
      reason = 'Evidence lacks source recording identity';
    }

    return buildAdjudication({
      claim_id: claimId,
      outcome: VERDICT.INDETERMINATE,
      reason_code,
      reason,
      assessments: deduplicated,
      policy,
      validity: validityReq,
      evidence_alignment: aggregationRecords,
    });
  }

  // ── Temporal relevance + Conflict detection ──
  // Before checking for conflicts, determine which assessments are
  // temporally relevant to the claim's proposition.
  //
  // For current_state claims: newer observations supersede older ones.
  // "SSH was open yesterday" does not conflict with "SSH is closed now" —
  // the state changed. Only concurrent observations can genuinely conflict.
  //
  // For historical claims: all contributing assessments that passed
  // eligibility are relevant — contradictions within the same interval
  // are genuine conflicts.
  const temporalRelevanceResults = evaluateTemporalRelevance(contributing, validityReq, aggregationRecords);

  const hasInvalidPolicy = temporalRelevanceResults.some(r => r.reason_code === 'invalid_temporal_policy');
  if (hasInvalidPolicy) {
    const invalidDetail = temporalRelevanceResults.find(r => r.invalid_policy);
    return buildAdjudication({
      claim_id: claimId,
      outcome: VERDICT.INDETERMINATE,
      reason_code: 'invalid_temporal_policy',
      reason: `${invalidDetail?.invalid_policy?.field || 'concurrency_tolerance_seconds'} must be finite and non-negative`,
      assessments: contributing,
      policy,
      evidence_alignment: aggregationRecords,
      temporal_relevance: temporalRelevanceResults,
    });
  }

  const temporallyRelevant = contributing.filter(a => {
    const tr = temporalRelevanceResults.find(r => r.assessment_id === a.assessment_id);
    return tr && tr.temporal_relevance === TEMPORAL_RELEVANCE.RELEVANT;
  });

  const superseded = contributing.filter(a => {
    const tr = temporalRelevanceResults.find(r => r.assessment_id === a.assessment_id);
    return tr && tr.temporal_relevance === TEMPORAL_RELEVANCE.SUPERSEDED;
  });

  const temporallyUnknown = contributing.filter(a => {
    const tr = temporalRelevanceResults.find(r => r.assessment_id === a.assessment_id);
    return tr && tr.temporal_relevance === TEMPORAL_RELEVANCE.UNKNOWN;
  });

  // Determine which assessments participate in conflict detection.
  // - RELEVANT items: always participate
  // - UNKNOWN items: participate ONLY when no RELEVANT items exist
  //   (temporal dimension is uninformable — all timestamps missing)
  // - SUPERSEDED items: never participate
  // When some are RELEVANT and some UNKNOWN, only RELEVANT participate
  // (UNKNOWN can't be compared temporally, don't put them in conflict detection).
  const forClassification = temporallyRelevant.length > 0
    ? temporallyRelevant
    : temporallyUnknown;

  // If all temporally relevant assessments were filtered and only superseded
  // remain (no UNKNOWN either), the superseded ones don't establish current state
  if (forClassification.length === 0 && superseded.length > 0) {
    return buildAdjudication({
      claim_id: claimId,
      outcome: VERDICT.INDETERMINATE,
      reason_code: 'all_evidence_superseded',
      reason: `All ${superseded.length} assessment(s) have been superseded by newer observations`,
      assessments: contributing,
      policy,
      evidence_alignment: aggregationRecords,
      temporal_relevance: temporalRelevanceResults,
    });
  }

  // No assessments survived temporal filtering at all
  if (forClassification.length === 0) {
    return buildAdjudication({
      claim_id: claimId,
      outcome: VERDICT.INDETERMINATE,
      reason_code: 'temporal_relevance_unknown',
      reason: 'No assessments with known temporal relevance available',
      assessments: contributing,
      policy,
      evidence_alignment: aggregationRecords,
      temporal_relevance: temporalRelevanceResults,
    });
  }

  // Classify assessments by outcome for conflict detection
  // UNKNOWN temporal relevance items only participate when no RELEVANT items exist
  const supporting = forClassification.filter(a => a.outcome === VERDICT.SUPPORTED);
  const contradicting = forClassification.filter(a => a.outcome === VERDICT.UNSUPPORTED);
  const indeterminateAssessments = forClassification.filter(a =>
    a.outcome === VERDICT.INDETERMINATE || a.outcome === VERDICT.UNVERIFIABLE
  );

  // Genuine conflict: temporally relevant assessments disagree
  if (supporting.length > 0 && contradicting.length > 0) {
    return buildAdjudication({
      claim_id: claimId,
      outcome: VERDICT.INDETERMINATE,
      reason_code: 'conflicting_active_evidence',
      reason: `${supporting.length} supporting and ${contradicting.length} contradicting assessment(s) at the same relevant time — conflict requires resolution`,
      assessments: contributing,
      policy,
      evidence_alignment: aggregationRecords,
      temporal_relevance: temporalRelevanceResults,
    });
  }

  // ── Freshness: evaluated after temporal relevance + conflict detection ──
  // Freshness applies to assessments participating in classification.
  if (validityReq.freshness_required && policy.freshness_strict) {
    const unknownFreshness = forClassification.filter(a =>
      a.evidence_freshness === EVIDENCE_FRESHNESS.UNKNOWN ||
      a.evidence_freshness === EVIDENCE_FRESHNESS.MISSING
    );
    if (unknownFreshness.length === forClassification.length) {
      return buildAdjudication({
        claim_id: claimId,
        outcome: VERDICT.INDETERMINATE,
        reason_code: 'freshness_required_but_unknown',
        reason: `Claim type "${claimType}" requires fresh evidence, but all assessments have unknown or missing freshness`,
        assessments: contributing,
        policy,
        temporal_relevance: temporalRelevanceResults,
      });
    }
    if (validityReq.max_evidence_age_seconds) {
      const now = Date.now();
      const isHistorical = HISTORICAL_SCOPES.has(validityReq.scope);

      const staleAssessments = forClassification.filter(a => {
        const aggRecord = aggregationRecords.find(r => r.assessment_id === a.assessment_id);
        if (!aggRecord) return true;

        const times = collectPolicyAwareFreshnessTimes(a, aggRecord, aggregationMode, isHistorical);
        if (times.length === 0) return true;

        const referenceTime = aggregationMode === EVIDENCE_AGGREGATION.ALL_REQUIRED
          ? Math.min(...times)
          : Math.max(...times);

        const age = (now - referenceTime) / 1000;
        return age > validityReq.max_evidence_age_seconds;
      });
      if (staleAssessments.length === forClassification.length) {
        return buildAdjudication({
          claim_id: claimId,
          outcome: VERDICT.INDETERMINATE,
          reason_code: 'evidence_too_old',
          reason: `All assessments exceed max age of ${validityReq.max_evidence_age_seconds}s`,
          assessments: contributing,
          policy,
          temporal_relevance: temporalRelevanceResults,
        });
      }
    }
  }

  // ── Policy checks and final classification ──
  // These operate on assessments that passed temporal filtering
  const modelAssessments = forClassification.filter(a => a.assessor_type === ASSESSOR_TYPE.MODEL);
  const deterministicAssessments = forClassification.filter(a => a.assessor_type === ASSESSOR_TYPE.DETERMINISTIC);

  if (policy.require_deterministic_for_support &&
      supporting.length > 0 &&
      !supporting.some(a => a.assessor_type === ASSESSOR_TYPE.DETERMINISTIC)) {
    return buildAdjudication({
      claim_id: claimId,
      outcome: VERDICT.INDETERMINATE,
      reason_code: 'no_deterministic_support',
      reason: 'Policy requires deterministic evidence for support, but only model assessments are supporting',
      assessments: contributing,
      policy,
      temporal_relevance: temporalRelevanceResults,
    });
  }

  if (!policy.model_can_promote &&
      supporting.length > 0 &&
      supporting.every(a => a.assessor_type === ASSESSOR_TYPE.MODEL) &&
      deterministicAssessments.every(a => a.outcome !== VERDICT.SUPPORTED)) {
    return buildAdjudication({
      claim_id: claimId,
      outcome: VERDICT.INDETERMINATE,
      reason_code: 'model_only_support',
      reason: 'Only model assessments support this claim; deterministic evidence is insufficient',
      assessments: contributing,
      policy,
      temporal_relevance: temporalRelevanceResults,
    });
  }

  // Clear contradiction with no support (among temporally relevant)
  if (contradicting.length > 0 && supporting.length === 0) {
    return buildAdjudication({
      claim_id: claimId,
      outcome: VERDICT.UNSUPPORTED,
      reason_code: 'contradicted',
      reason: `${contradicting.length} contradicting assessment(s), no support`,
      assessments: contributing,
      policy,
      evidence_alignment: aggregationRecords,
      temporal_relevance: temporalRelevanceResults,
    });
  }

  // Clear support with no contradiction (among temporally relevant)
  if (supporting.length > 0 && contradicting.length === 0) {
    return buildAdjudication({
      claim_id: claimId,
      outcome: VERDICT.SUPPORTED,
      reason_code: 'supported',
      reason: `${supporting.length} supporting assessment(s), no contradiction`,
      assessments: contributing,
      policy,
      evidence_alignment: aggregationRecords,
      temporal_relevance: temporalRelevanceResults,
    });
  }

  // Everything is indeterminate
  return buildAdjudication({
    claim_id: claimId,
    outcome: VERDICT.INDETERMINATE,
    reason_code: 'insufficient_evidence',
    reason: `${indeterminateAssessments.length} indeterminate assessment(s), no definitive evidence`,
    assessments: contributing,
    policy,
    evidence_alignment: aggregationRecords,
    temporal_relevance: temporalRelevanceResults,
  });
}

function buildAdjudication({ claim_id, outcome, reason_code, reason, assessments, policy, validity, evidence_alignment, temporal_relevance }) {
  const inputIds = assessments.map(a => a.assessment_id);
  const record = {
    claim_id,
    outcome,
    reason_code,
    reason,
    adjudication: {
      policy: policy.name,
      policy_version: policy.version,
      input_assessment_ids: inputIds,
      input_set_hash: computeInputHash(assessments),
      adjudicated_at: new Date().toISOString(),
    },
    input_assessments: assessments,
  };
  if (validity) {
    record.adjudication.resolved_validity = {
      scope: validity.scope,
      freshness_required: validity.freshness_required,
      source: validity._source,
    };
  }
  if (evidence_alignment) {
    record.adjudication.evidence_alignment = evidence_alignment;
  }
  if (temporal_relevance) {
    record.adjudication.temporal_relevance = temporal_relevance;
  }
  return record;
}

export {
  resolveClaimValidity, resolveValidity,
  evaluateEvidenceAlignment, evaluateSourceIdentity,
  evaluateEvidenceEligibility, evaluateEvidenceSufficiency,
  evaluateTemporalRelevance, getEligibleObservationTime,
  evaluatePerEvidenceTemporalRelevance, getPerEvidenceObservationTimes,
  aggregateAssessmentEvidence,
  EVIDENCE_ELIGIBILITY, EVIDENCE_AGGREGATION,
  EVIDENCE_SUFFICIENCY, EVIDENCE_ROLE,
  TEMPORAL_RELEVANCE,
};

// ─── Re-adjudication after retraction ──────────────────────────────

export function retractAssessment(assessments, assessmentId) {
  return assessments.map(a =>
    a.assessment_id === assessmentId ? { ...a, active: false } : a
  );
}

export function readjudicate(claim, assessments, policy) {
  return adjudicate(claim, assessments, policy);
}
