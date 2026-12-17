/**
 * JSON schemas for input validation.
 * Used by the API and MCP server to validate requests.
 */

export const ClaimSchema = {
  type: 'object',
  required: ['claim_id'],
  properties: {
    claim_id: { type: 'string' },
    type: { type: 'string' },
    text: { type: 'string' },
    proposition: { type: 'object' },
    validity: {
      type: 'object',
      properties: {
        scope: { type: 'string', enum: ['historical_event', 'historical_interval', 'current_state', 'claim_defined', 'production_artifact'] },
        freshness_required: { type: 'boolean' },
        max_evidence_age_seconds: { type: 'number' },
        source_recording_id: { type: 'string' },
        temporal_alignment_required: { type: 'boolean' },
        valid_from: { type: 'string' },
        valid_until: { type: 'string' },
        valid_from_offset: { type: 'number' },
        valid_until_offset: { type: 'number' },
        offset_unit: { type: 'string' },
        temporal_comparison: {
          type: 'object',
          properties: {
            concurrency_tolerance_seconds: { type: 'number' },
          },
        },
      },
    },
    adjudication: {
      type: 'object',
      properties: {
        evidence_aggregation: { type: 'string', enum: ['all_required', 'any_sufficient', 'partial'] },
      },
    },
  },
};

export const EvidenceItemSchema = {
  type: 'object',
  required: ['evidence_id'],
  properties: {
    evidence_id: { type: 'string' },
    source_recording_id: { type: 'string' },
    captured_at: { type: 'string', format: 'date-time' },
    recording_offset: { type: 'number' },
    sufficiency: { type: 'string', enum: ['sufficient', 'insufficient', 'unknown'] },
    required: { type: 'boolean' },
    role: { type: 'string', enum: ['primary', 'supporting', 'contextual'] },
  },
};

export const AssessmentSchema = {
  type: 'object',
  required: ['assessment_id', 'claim_id', 'outcome'],
  properties: {
    assessment_id: { type: 'string' },
    claim_id: { type: 'string' },
    source_id: { type: 'string' },
    outcome: { type: 'string', enum: ['supported', 'unsupported', 'indeterminate', 'unverifiable'] },
    assessor_type: { type: 'string', enum: ['deterministic', 'model', 'human'] },
    evidence_freshness: { type: 'string', enum: ['fresh', 'stale', 'missing', 'unknown'] },
    evidence_completeness: { type: 'string', enum: ['full', 'partial', 'minimal', 'unknown'] },
    reason_code: { type: 'string' },
    reason: { type: 'string' },
    evidence: { type: 'array', items: EvidenceItemSchema },
    validated_at: { type: 'string', format: 'date-time' },
    captured_at: { type: 'string', format: 'date-time' },
    active: { type: 'boolean' },
  },
};

export const PolicySchema = {
  type: 'object',
  properties: {
    name: { type: 'string' },
    version: { type: 'string' },
    freshness_strict: { type: 'boolean' },
    model_can_promote: { type: 'boolean' },
    require_deterministic_for_support: { type: 'boolean' },
    evidence_aggregation: { type: 'string', enum: ['all_required', 'any_sufficient', 'partial'] },
  },
};

export const AdjudicationOutputSchema = {
  type: 'object',
  required: ['claim_id', 'outcome', 'reason_code'],
  properties: {
    claim_id: { type: 'string' },
    outcome: { type: 'string', enum: ['supported', 'unsupported', 'indeterminate', 'unverifiable'] },
    reason_code: { type: 'string' },
    reason: { type: 'string' },
    adjudication: {
      type: 'object',
      properties: {
        policy: { type: 'string' },
        policy_version: { type: 'string' },
        input_assessment_ids: { type: 'array', items: { type: 'string' } },
        adjudicated_at: { type: 'string', format: 'date-time' },
        evidence_alignment: { type: 'array' },
        temporal_relevance: { type: 'array' },
      },
    },
    input_assessments: { type: 'array' },
  },
};

/**
 * Lightweight validator: checks required fields and types.
 * Not a full JSON Schema validator — just enough for input gating.
 */
export function validateInput(data, schema) {
  const errors = [];

  if (schema.type === 'object' && (typeof data !== 'object' || data === null || Array.isArray(data))) {
    errors.push({ path: '', message: 'Expected an object' });
    return { valid: false, errors };
  }

  if (schema.type === 'array' && !Array.isArray(data)) {
    errors.push({ path: '', message: 'Expected an array' });
    return { valid: false, errors };
  }

  if (schema.required) {
    for (const field of schema.required) {
      if (data[field] === undefined || data[field] === null) {
        errors.push({ path: field, message: `Missing required field: ${field}` });
      }
    }
  }

  if (schema.properties) {
    for (const [key, propSchema] of Object.entries(schema.properties)) {
      const val = data[key];
      if (val === undefined || val === null) continue;

      if (propSchema.type === 'string' && typeof val !== 'string') {
        errors.push({ path: key, message: `Expected string, got ${typeof val}` });
      } else if (propSchema.type === 'number' && typeof val !== 'number') {
        errors.push({ path: key, message: `Expected number, got ${typeof val}` });
      } else if (propSchema.type === 'boolean' && typeof val !== 'boolean') {
        errors.push({ path: key, message: `Expected boolean, got ${typeof val}` });
      }

      if (propSchema.enum && !propSchema.enum.includes(val)) {
        errors.push({ path: key, message: `Invalid value "${val}", must be one of: ${propSchema.enum.join(', ')}` });
      }
    }
  }

  return { valid: errors.length === 0, errors };
}
