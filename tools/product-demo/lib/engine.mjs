/**
 * Core engine adapter — single entry point for CLI, API and MCP.
 *
 * Wraps claim-adjudicator.mjs and claim-validator.mjs exports into
 * a stable interface that all three surfaces consume identically.
 */

import {
  adjudicate,
  AdjudicationPolicy,
  createAssessment,
  resolveClaimValidity,
  evaluateEvidenceEligibility,
  evaluateEvidenceSufficiency,
  aggregateAssessmentEvidence,
  EVIDENCE_ELIGIBILITY,
  EVIDENCE_SUFFICIENCY,
  EVIDENCE_AGGREGATION,
  TEMPORAL_RELEVANCE,
} from '../scripts/claim-adjudicator.mjs';

import {
  validateClaim,
  CLAIM_TYPES,
  VALIDITY_SCOPE,
  VERDICT,
  EVIDENCE_FRESHNESS,
  EVIDENCE_COMPLETENESS,
  ASSESSOR_TYPE,
} from '../scripts/claim-validator.mjs';

export {
  CLAIM_TYPES, VALIDITY_SCOPE, VERDICT, EVIDENCE_FRESHNESS,
  EVIDENCE_COMPLETENESS, ASSESSOR_TYPE,
  EVIDENCE_ELIGIBILITY, EVIDENCE_SUFFICIENCY, EVIDENCE_AGGREGATION,
  TEMPORAL_RELEVANCE,
  AdjudicationPolicy,
};

/**
 * Validate claims against evidence.
 *
 * Validation policy comes from each claim's own validity metadata.
 * For external policy overrides, use adjudicateClaims() instead.
 *
 * @param {object[]} claims - Array of claim objects
 * @param {object} evidence - Evidence bundle (catalog, actionLog, screenshots, etc.)
 * @returns {{ results: object[], summary: object }}
 */
export function validateClaims(claims, evidence) {
  const results = [];
  for (const claim of claims) {
    try {
      const result = validateClaim(claim, evidence);
      results.push(result);
    } catch (err) {
      results.push({
        claim_id: claim.claim_id,
        outcome: VERDICT.INDETERMINATE,
        reason_code: 'validation_error',
        reason: err.message,
      });
    }
  }

  const summary = {
    total: results.length,
    supported: results.filter(r => r.outcome === VERDICT.SUPPORTED).length,
    unsupported: results.filter(r => r.outcome === VERDICT.UNSUPPORTED).length,
    indeterminate: results.filter(r => r.outcome === VERDICT.INDETERMINATE).length,
    unverifiable: results.filter(r => r.outcome === VERDICT.UNVERIFIABLE).length,
  };

  return { results, summary };
}

/**
 * Adjudicate claims given their assessments.
 * @param {object[]} claims - Array of claim objects
 * @param {object[]} assessments - Array of assessment objects
 * @param {object} [policyConfig] - Optional policy configuration
 * @returns {{ results: object[], summary: object }}
 */
export function adjudicateClaims(claims, assessments, policyConfig) {
  const policy = policyConfig
    ? new AdjudicationPolicy(policyConfig)
    : new AdjudicationPolicy();

  const results = [];
  for (const claim of claims) {
    const claimAssessments = assessments.filter(a => a.claim_id === claim.claim_id);
    try {
      const result = adjudicate(claim, claimAssessments, policy);
      results.push(result);
    } catch (err) {
      results.push({
        claim_id: claim.claim_id,
        outcome: VERDICT.INDETERMINATE,
        reason_code: 'adjudication_error',
        reason: err.message,
      });
    }
  }

  const summary = {
    total: results.length,
    supported: results.filter(r => r.outcome === VERDICT.SUPPORTED).length,
    unsupported: results.filter(r => r.outcome === VERDICT.UNSUPPORTED).length,
    indeterminate: results.filter(r => r.outcome === VERDICT.INDETERMINATE).length,
  };

  return { results, summary };
}

const REQUIRED_EVIDENCE_FIELDS = ['evidence_id'];
const RECOMMENDED_EVIDENCE_FIELDS = ['source_recording_id', 'captured_at'];

/**
 * Inspect evidence items for metadata completeness.
 * @param {object[]} evidence - Array of evidence item objects
 * @returns {{ items: object[], summary: object }}
 */
export function inspectEvidence(evidence) {
  const items = evidence.map(ev => {
    const issues = [];
    for (const field of REQUIRED_EVIDENCE_FIELDS) {
      if (!ev[field]) {
        issues.push({ field, severity: 'error', message: `Missing required field: ${field}` });
      }
    }
    for (const field of RECOMMENDED_EVIDENCE_FIELDS) {
      if (!ev[field]) {
        issues.push({ field, severity: 'warning', message: `Missing recommended field: ${field}` });
      }
    }

    if (ev.captured_at) {
      const ms = new Date(ev.captured_at).getTime();
      if (isNaN(ms)) {
        issues.push({ field: 'captured_at', severity: 'error', message: 'Invalid ISO 8601 timestamp' });
      } else if (ms > Date.now() + 300_000) {
        issues.push({ field: 'captured_at', severity: 'warning', message: 'Timestamp is in the future' });
      }
    }

    if (ev.recording_offset != null && (typeof ev.recording_offset !== 'number' || ev.recording_offset < 0)) {
      issues.push({ field: 'recording_offset', severity: 'error', message: 'recording_offset must be a non-negative number' });
    }

    if (ev.sufficiency && !['sufficient', 'insufficient', 'unknown'].includes(ev.sufficiency)) {
      issues.push({ field: 'sufficiency', severity: 'error', message: `Invalid sufficiency value: ${ev.sufficiency}` });
    }

    return {
      evidence_id: ev.evidence_id || '(missing)',
      valid: issues.filter(i => i.severity === 'error').length === 0,
      issues,
    };
  });

  const summary = {
    total: items.length,
    valid: items.filter(i => i.valid).length,
    errors: items.filter(i => !i.valid).length,
    warnings: items.filter(i => i.issues.some(iss => iss.severity === 'warning')).length,
  };

  return { items, summary };
}

/**
 * Produce a human-readable explanation of an adjudication result.
 * @param {object} adjudication - An adjudication result object
 * @returns {{ text: string, sections: object[] }}
 */
export function explainAdjudication(adjResult) {
  const sections = [];

  sections.push({
    heading: 'Outcome',
    text: `Claim ${adjResult.claim_id}: ${adjResult.outcome.toUpperCase()}`,
  });

  sections.push({
    heading: 'Reason',
    text: `${adjResult.reason_code}: ${adjResult.reason}`,
  });

  const adj = adjResult.adjudication;
  if (adj) {
    sections.push({
      heading: 'Policy',
      text: `${adj.policy} v${adj.policy_version}, adjudicated at ${adj.adjudicated_at}`,
    });

    if (adj.evidence_alignment) {
      for (const ea of adj.evidence_alignment) {
        const contrib = ea.contributes ? 'CONTRIBUTES' : `EXCLUDED (${ea.reason || 'unknown'})`;
        const evidenceLines = ea.evidence_results.map(er => {
          const parts = [
            `    ${er.evidence_id}:`,
            `eligibility=${er.eligibility}`,
            `sufficiency=${er.sufficiency}`,
          ];
          if (er.reason_code) parts.push(`reason=${er.reason_code}`);
          return parts.join(' ');
        });
        sections.push({
          heading: `Assessment ${ea.assessment_id}`,
          text: `${contrib}\n${evidenceLines.join('\n')}`,
        });
      }
    }

    if (adj.temporal_relevance) {
      const lines = [];
      for (const tr of adj.temporal_relevance) {
        const parts = [`  ${tr.assessment_id}: ${tr.temporal_relevance}`];
        if (tr.observation_time) {
          parts.push(`observed=${new Date(tr.observation_time).toISOString()}`);
        }
        if (tr.reason_code) parts.push(`(${tr.reason_code})`);
        lines.push(parts.join(' '));

        if (tr.per_evidence) {
          for (const pe of tr.per_evidence) {
            const peParts = [`    ${pe.evidence_id}: ${pe.temporal_relevance}`];
            if (pe.observation_time) {
              peParts.push(`(${new Date(pe.observation_time).toISOString()})`);
            } else {
              peParts.push('(no observation time)');
            }
            if (pe.reason_code) peParts.push(`reason=${pe.reason_code}`);
            lines.push(peParts.join(' '));
          }
        }
      }
      sections.push({
        heading: 'Temporal Relevance',
        text: lines.join('\n'),
      });
    }
  }

  if (adjResult.input_assessments) {
    sections.push({
      heading: 'Input Assessments',
      text: `${adjResult.input_assessments.length} assessment(s) considered`,
    });
  }

  const text = sections.map(s => `## ${s.heading}\n${s.text}`).join('\n\n');
  return { text, sections };
}
