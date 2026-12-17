/**
 * Cybersecurity domain adapter for the claim verification engine.
 *
 * Translates structured scan assessments into the engine's claim/evidence
 * model, then delegates adjudication to the shared verification engine.
 *
 * The core engine does not know what Nmap is. This adapter does.
 *
 * Semantic definitions:
 *   - "Exposed services" = open TCP ports by unique host:port combination
 *   - Filtered ports are NOT counted as exposed
 *   - UDP ports are excluded unless the metric explicitly includes them
 *   - Percentage comparison uses the same metric definition for both scans
 *   - Tolerance is symmetric (±1% by default)
 */

import { createHash } from 'node:crypto';
import { adjudicateClaims, explainAdjudication } from '../../lib/engine.mjs';
import { validateScanAssessment } from './schemas.mjs';

// ─── Metric definitions ──────────────────────────────────────────

const METRIC_DEFINITIONS = {
  open_tcp_ports: {
    description: 'Count of unique host:port combinations with TCP state "open"',
    extract(parsed) {
      return parsed.hosts.flatMap(h =>
        (h.ports || [])
          .filter(p => p.state === 'open' && p.protocol === 'tcp')
          .map(p => ({ host: h.address, port: p.port, service: p.service?.name || null }))
      );
    },
    count(items) { return items.length; },
  },
  open_services: {
    description: 'Count of unique service names across all open TCP ports',
    extract(parsed) {
      const names = new Set();
      for (const h of parsed.hosts) {
        for (const p of (h.ports || [])) {
          if (p.state === 'open' && p.protocol === 'tcp' && p.service?.name) {
            names.add(p.service.name);
          }
        }
      }
      return [...names].map(name => ({ service: name }));
    },
    count(items) { return items.length; },
  },
  exposed_hosts: {
    description: 'Count of hosts with at least one open TCP port',
    extract(parsed) {
      return parsed.hosts
        .filter(h => (h.ports || []).some(p => p.state === 'open' && p.protocol === 'tcp'))
        .map(h => ({ host: h.address, hostname: h.hostname || null }));
    },
    count(items) { return items.length; },
  },
};

export { METRIC_DEFINITIONS };

// ─── Parsing ─────────────────────────────────────────────────────

export function parseScanAssessment(scanData) {
  const validation = validateScanAssessment(scanData);
  if (!validation.valid) {
    return { valid: false, errors: validation.errors, hosts: [], metadata: null };
  }

  const hosts = (scanData.hosts || []).map(h => ({
    address: h.address,
    hostname: h.hostname || null,
    status: h.status,
    ports: (h.ports || []).map(p => ({
      port: p.port,
      protocol: p.protocol,
      state: p.state,
      service: p.service || null,
    })),
  }));

  const metadata = {
    scan_id: scanData.scan_id,
    scan_type: scanData.scan_type,
    scanner: scanData.scanner,
    scanner_version: scanData.scanner_version || null,
    target_scope: scanData.target_scope,
    performed_at: scanData.performed_at,
    completed_at: scanData.completed_at || null,
  };

  return { valid: true, errors: [], hosts, metadata };
}

// ─── Metric extraction ───────────────────────────────────────────

export function extractMetric(parsed, metricName) {
  const def = METRIC_DEFINITIONS[metricName];
  if (!def) {
    return { valid: false, error: `Unknown metric: ${metricName}`, value: null, items: [], measurement: null };
  }
  if (!parsed.valid) {
    return { valid: false, error: 'Invalid scan assessment', value: null, items: [], measurement: null };
  }

  const items = def.extract(parsed);
  const value = def.count(items);

  return {
    valid: true,
    value,
    items,
    measurement: {
      metric: metricName,
      description: def.description,
      scan_id: parsed.metadata.scan_id,
      performed_at: parsed.metadata.performed_at,
    },
  };
}

// ─── Comparability ───────────────────────────────────────────────

export function checkComparability(baseline, current) {
  const reasons = [];

  if (!baseline.valid) {
    reasons.push({ field: 'baseline', message: 'Baseline scan assessment is invalid', details: baseline.errors });
  }
  if (!current.valid) {
    reasons.push({ field: 'current', message: 'Current scan assessment is invalid', details: current.errors });
  }
  if (reasons.length > 0) {
    return { comparable: false, reasons };
  }

  const bScope = baseline.metadata.target_scope;
  const cScope = current.metadata.target_scope;

  const bNets = [...(bScope.networks || [])].sort().join(',');
  const cNets = [...(cScope.networks || [])].sort().join(',');
  if (bNets !== cNets) {
    reasons.push({
      field: 'target_scope.networks',
      message: 'Different target networks',
      baseline: bScope.networks,
      current: cScope.networks,
    });
  }

  if (bScope.port_range !== cScope.port_range) {
    reasons.push({
      field: 'target_scope.port_range',
      message: 'Different port ranges',
      baseline: bScope.port_range,
      current: cScope.port_range,
    });
  }

  if (baseline.metadata.scan_type !== current.metadata.scan_type) {
    reasons.push({
      field: 'scan_type',
      message: 'Different scan methodologies',
      baseline: baseline.metadata.scan_type,
      current: current.metadata.scan_type,
    });
  }

  if (!baseline.metadata.performed_at) {
    reasons.push({ field: 'baseline.performed_at', message: 'Baseline scan has no timestamp' });
  }
  if (!current.metadata.performed_at) {
    reasons.push({ field: 'current.performed_at', message: 'Current scan has no timestamp' });
  }

  if (baseline.hosts.length === 0) {
    reasons.push({ field: 'baseline.hosts', message: 'Baseline scan has no host results' });
  }
  if (current.hosts.length === 0) {
    reasons.push({ field: 'current.hosts', message: 'Current scan has no host results' });
  }

  return { comparable: reasons.length === 0, reasons };
}

// ─── Percentage calculation ──────────────────────────────────────

export function calculateChange(baselineValue, currentValue) {
  if (baselineValue === 0) {
    return {
      valid: false,
      change_percent: null,
      direction: null,
      reason: 'Baseline value is zero — percentage change is undefined',
    };
  }

  const change_percent = ((currentValue - baselineValue) / baselineValue) * 100;
  let direction;
  if (change_percent > 0) direction = 'increase';
  else if (change_percent < 0) direction = 'decrease';
  else direction = 'unchanged';

  return { valid: true, change_percent, direction };
}

// ─── Build verification request ──────────────────────────────────

function hashScanData(scanData) {
  return createHash('sha256').update(JSON.stringify(scanData)).digest('hex');
}

export function buildVerificationRequest(claim, baselineParsed, currentParsed, metricName, baselineRaw, currentRaw) {
  const tolerancePercent = claim.tolerance_percent ?? 1.0;
  const expectedChange = claim.expected_change_percent;

  const baselineMetric = extractMetric(baselineParsed, metricName);
  const currentMetric = extractMetric(currentParsed, metricName);
  const comparability = checkComparability(baselineParsed, currentParsed);
  const change = calculateChange(baselineMetric.value, currentMetric.value);

  const baselineHash = baselineRaw ? hashScanData(baselineRaw) : null;
  const currentHash = currentRaw ? hashScanData(currentRaw) : null;
  const now = new Date().toISOString();

  const claimObj = {
    claim_id: claim.claim_id,
    type: 'metric_comparison',
    text: claim.statement || `${metricName} changed by ${expectedChange}%`,
    validity: {
      scope: 'current_state',
      freshness_required: false,
      temporal_comparison: { concurrency_tolerance_seconds: 86400 },
    },
    adjudication: { evidence_aggregation: 'all_required' },
  };

  if (!comparability.comparable) {
    const assessment = {
      assessment_id: `asmt_incomparable_${Date.now()}`,
      claim_id: claim.claim_id,
      source_id: 'cybersecurity_adapter',
      outcome: 'indeterminate',
      assessor_type: 'deterministic',
      evidence_freshness: 'unknown',
      evidence_completeness: 'unknown',
      reason_code: 'incomparable_assessments',
      reason: comparability.reasons.map(r => r.message).join('; '),
      captured_at: now,
      active: true,
      evidence: [{
        evidence_id: 'ev_comparability_check',
        source_recording_id: 'comparability_analysis',
        captured_at: now,
        sufficiency: 'sufficient',
        role: 'primary',
      }],
      details: {
        comparability_check: comparability,
        baseline_scan_id: baselineParsed.metadata?.scan_id,
        current_scan_id: currentParsed.metadata?.scan_id,
      },
    };

    return { claims: [claimObj], assessments: [assessment], analysis: { comparability, change: null } };
  }

  if (!baselineMetric.valid || !currentMetric.valid) {
    const assessment = {
      assessment_id: `asmt_extraction_failed_${Date.now()}`,
      claim_id: claim.claim_id,
      source_id: 'cybersecurity_adapter',
      outcome: 'indeterminate',
      assessor_type: 'deterministic',
      evidence_freshness: 'unknown',
      evidence_completeness: 'unknown',
      reason_code: 'metric_extraction_failed',
      reason: baselineMetric.error || currentMetric.error || 'Metric extraction failed',
      captured_at: now,
      active: true,
      evidence: [{
        evidence_id: 'ev_extraction_check',
        source_recording_id: 'metric_extraction',
        captured_at: now,
        sufficiency: 'insufficient',
        role: 'primary',
      }],
    };
    return { claims: [claimObj], assessments: [assessment], analysis: { comparability, change: null } };
  }

  if (!change.valid) {
    const assessment = {
      assessment_id: `asmt_zero_baseline_${Date.now()}`,
      claim_id: claim.claim_id,
      source_id: 'cybersecurity_adapter',
      outcome: 'indeterminate',
      assessor_type: 'deterministic',
      evidence_freshness: 'fresh',
      evidence_completeness: 'full',
      reason_code: 'zero_baseline',
      reason: change.reason,
      captured_at: now,
      active: true,
      evidence: [{
        evidence_id: 'ev_baseline_measurement',
        source_recording_id: baselineParsed.metadata.scan_id,
        captured_at: baselineParsed.metadata.performed_at,
        sufficiency: 'sufficient',
        role: 'primary',
      }],
      details: {
        baseline_value: baselineMetric.value,
        current_value: currentMetric.value,
        metric: metricName,
      },
    };
    return { claims: [claimObj], assessments: [assessment], analysis: { comparability, change } };
  }

  const withinTolerance = Math.abs(change.change_percent - expectedChange) <= tolerancePercent;
  const outcome = withinTolerance ? 'supported' : 'unsupported';
  const reason_code = withinTolerance ? 'metric_change_confirmed' : 'metric_change_mismatch';
  const reason = withinTolerance
    ? `Actual change ${change.change_percent.toFixed(2)}% is within ±${tolerancePercent}% tolerance of claimed ${expectedChange}%`
    : `Actual change ${change.change_percent.toFixed(2)}% differs from claimed ${expectedChange}% (tolerance ±${tolerancePercent}%)`;

  const assessment = {
    assessment_id: `asmt_metric_comparison_${Date.now()}`,
    claim_id: claim.claim_id,
    source_id: 'cybersecurity_adapter',
    outcome,
    assessor_type: 'deterministic',
    evidence_freshness: 'fresh',
    evidence_completeness: 'full',
    reason_code,
    reason,
    captured_at: now,
    active: true,
    evidence: [
      {
        evidence_id: 'ev_baseline_scan',
        source_recording_id: baselineParsed.metadata.scan_id,
        captured_at: baselineParsed.metadata.performed_at,
        sufficiency: 'sufficient',
        required: true,
        role: 'primary',
      },
      {
        evidence_id: 'ev_current_scan',
        source_recording_id: currentParsed.metadata.scan_id,
        captured_at: currentParsed.metadata.performed_at,
        sufficiency: 'sufficient',
        required: true,
        role: 'primary',
      },
    ],
    details: {
      metric: metricName,
      metric_description: METRIC_DEFINITIONS[metricName].description,
      baseline_value: baselineMetric.value,
      current_value: currentMetric.value,
      actual_change_percent: change.change_percent,
      expected_change_percent: expectedChange,
      tolerance_percent: tolerancePercent,
      within_tolerance: withinTolerance,
      direction: change.direction,
      baseline_items: baselineMetric.items,
      current_items: currentMetric.items,
      provenance: {
        baseline_scan_id: baselineParsed.metadata.scan_id,
        baseline_sha256: baselineHash,
        current_scan_id: currentParsed.metadata.scan_id,
        current_sha256: currentHash,
      },
    },
  };

  return {
    claims: [claimObj],
    assessments: [assessment],
    analysis: { comparability, change, baselineMetric, currentMetric },
  };
}

// ─── Top-level verification ──────────────────────────────────────

export function verifyClaim(claim, baselineScan, currentScan) {
  const metricName = claim.metric || 'open_tcp_ports';
  const baselineParsed = parseScanAssessment(baselineScan);
  const currentParsed = parseScanAssessment(currentScan);

  const request = buildVerificationRequest(
    claim, baselineParsed, currentParsed, metricName, baselineScan, currentScan,
  );

  const result = adjudicateClaims(request.claims, request.assessments);

  return {
    ...result,
    adapter: 'cybersecurity',
    analysis: request.analysis,
    provenance: {
      baseline_scan_id: baselineScan.scan_id,
      baseline_sha256: hashScanData(baselineScan),
      current_scan_id: currentScan.scan_id,
      current_sha256: hashScanData(currentScan),
    },
  };
}
