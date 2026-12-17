import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  parseScanAssessment,
  extractMetric,
  checkComparability,
  calculateChange,
  buildVerificationRequest,
  verifyClaim,
  METRIC_DEFINITIONS,
} from '../adapters/cybersecurity/adapter.mjs';

import { validateScanAssessment } from '../adapters/cybersecurity/schemas.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
function loadFixture(name) {
  return JSON.parse(readFileSync(resolve(__dirname, 'fixtures', 'cybersecurity', name), 'utf-8'));
}

const baseline = loadFixture('scan-baseline.json');
const current18 = loadFixture('scan-current-18pct.json');
const current25 = loadFixture('scan-current-25pct.json');
const incomparable = loadFixture('scan-incomparable.json');

// ═══════════════════════════════════════════════════════════════════
// Section 1: Schema validation
// ═══════════════════════════════════════════════════════════════════

describe('Schema validation', () => {
  it('validates a well-formed scan assessment', () => {
    const result = validateScanAssessment(baseline);
    assert.equal(result.valid, true);
    assert.equal(result.errors.length, 0);
  });

  it('rejects null input', () => {
    const result = validateScanAssessment(null);
    assert.equal(result.valid, false);
  });

  it('rejects missing required fields', () => {
    const result = validateScanAssessment({ scan_id: 'test' });
    assert.equal(result.valid, false);
    assert.ok(result.errors.length >= 4);
  });

  it('rejects invalid timestamp', () => {
    const bad = { ...baseline, performed_at: 'not-a-date' };
    const result = validateScanAssessment(bad);
    assert.equal(result.valid, false);
    assert.ok(result.errors.some(e => e.path === 'performed_at'));
  });

  it('rejects empty networks array', () => {
    const bad = { ...baseline, target_scope: { ...baseline.target_scope, networks: [] } };
    const result = validateScanAssessment(bad);
    assert.equal(result.valid, false);
    assert.ok(result.errors.some(e => e.path === 'target_scope.networks'));
  });
});

// ═══════════════════════════════════════════════════════════════════
// Section 2: Scan parsing
// ═══════════════════════════════════════════════════════════════════

describe('Scan parsing', () => {
  it('parses a valid scan assessment', () => {
    const parsed = parseScanAssessment(baseline);
    assert.equal(parsed.valid, true);
    assert.equal(parsed.hosts.length, 5);
    assert.equal(parsed.metadata.scan_id, 'scan_2026_q3');
    assert.equal(parsed.metadata.scanner, 'nmap');
  });

  it('returns invalid for broken input', () => {
    const parsed = parseScanAssessment({ scan_id: 'x' });
    assert.equal(parsed.valid, false);
    assert.ok(parsed.errors.length > 0);
    assert.equal(parsed.hosts.length, 0);
  });

  it('preserves port and service details', () => {
    const parsed = parseScanAssessment(baseline);
    const webPorts = parsed.hosts.find(h => h.address === '192.168.1.10').ports;
    assert.equal(webPorts.length, 2);
    assert.equal(webPorts[0].service.name, 'http');
    assert.equal(webPorts[0].state, 'open');
  });
});

// ═══════════════════════════════════════════════════════════════════
// Section 3: Metric extraction
// ═══════════════════════════════════════════════════════════════════

describe('Metric extraction', () => {
  const baselineParsed = parseScanAssessment(baseline);
  const current18Parsed = parseScanAssessment(current18);

  it('counts open_tcp_ports correctly for baseline', () => {
    const result = extractMetric(baselineParsed, 'open_tcp_ports');
    assert.equal(result.valid, true);
    assert.equal(result.value, 11);
  });

  it('counts open_tcp_ports correctly for 18% scan', () => {
    const result = extractMetric(current18Parsed, 'open_tcp_ports');
    assert.equal(result.valid, true);
    assert.equal(result.value, 13);
  });

  it('counts open_services as unique service names', () => {
    const result = extractMetric(baselineParsed, 'open_services');
    assert.equal(result.valid, true);
    const names = result.items.map(i => i.service).sort();
    assert.deepEqual(names, ['http', 'https', 'mysql', 'prometheus', 'redis', 'ssh']);
    assert.equal(result.value, 6);
  });

  it('counts exposed_hosts correctly', () => {
    const result = extractMetric(baselineParsed, 'exposed_hosts');
    assert.equal(result.valid, true);
    assert.equal(result.value, 5);
  });

  it('rejects unknown metric name', () => {
    const result = extractMetric(baselineParsed, 'nonexistent_metric');
    assert.equal(result.valid, false);
    assert.ok(result.error.includes('Unknown metric'));
  });

  it('rejects extraction from invalid parse', () => {
    const invalid = parseScanAssessment({ scan_id: 'x' });
    const result = extractMetric(invalid, 'open_tcp_ports');
    assert.equal(result.valid, false);
  });

  it('includes measurement provenance', () => {
    const result = extractMetric(baselineParsed, 'open_tcp_ports');
    assert.equal(result.measurement.scan_id, 'scan_2026_q3');
    assert.equal(result.measurement.performed_at, '2026-09-15T08:00:00Z');
    assert.equal(result.measurement.metric, 'open_tcp_ports');
  });
});

// ═══════════════════════════════════════════════════════════════════
// Section 4: Comparability checks
// ═══════════════════════════════════════════════════════════════════

describe('Comparability checks', () => {
  it('comparable scans with same scope pass', () => {
    const bp = parseScanAssessment(baseline);
    const cp = parseScanAssessment(current18);
    const result = checkComparability(bp, cp);
    assert.equal(result.comparable, true);
    assert.equal(result.reasons.length, 0);
  });

  it('different networks are incomparable', () => {
    const bp = parseScanAssessment(baseline);
    const ip = parseScanAssessment(incomparable);
    const result = checkComparability(bp, ip);
    assert.equal(result.comparable, false);
    assert.ok(result.reasons.some(r => r.field === 'target_scope.networks'));
  });

  it('different port ranges are incomparable', () => {
    const bp = parseScanAssessment(baseline);
    const ip = parseScanAssessment(incomparable);
    const result = checkComparability(bp, ip);
    assert.ok(result.reasons.some(r => r.field === 'target_scope.port_range'));
  });

  it('different scan types are incomparable', () => {
    const bp = parseScanAssessment(baseline);
    const ip = parseScanAssessment(incomparable);
    const result = checkComparability(bp, ip);
    assert.ok(result.reasons.some(r => r.field === 'scan_type'));
  });

  it('invalid baseline is incomparable', () => {
    const invalid = parseScanAssessment({ scan_id: 'x' });
    const cp = parseScanAssessment(current18);
    const result = checkComparability(invalid, cp);
    assert.equal(result.comparable, false);
    assert.ok(result.reasons.some(r => r.field === 'baseline'));
  });
});

// ═══════════════════════════════════════════════════════════════════
// Section 5: Percentage calculation
// ═══════════════════════════════════════════════════════════════════

describe('Percentage calculation', () => {
  it('calculates increase correctly', () => {
    const result = calculateChange(11, 13);
    assert.equal(result.valid, true);
    assert.ok(Math.abs(result.change_percent - 18.18) < 0.1);
    assert.equal(result.direction, 'increase');
  });

  it('calculates decrease correctly', () => {
    const result = calculateChange(13, 11);
    assert.equal(result.valid, true);
    assert.ok(result.change_percent < 0);
    assert.equal(result.direction, 'decrease');
  });

  it('detects unchanged', () => {
    const result = calculateChange(11, 11);
    assert.equal(result.valid, true);
    assert.equal(result.change_percent, 0);
    assert.equal(result.direction, 'unchanged');
  });

  it('rejects zero baseline', () => {
    const result = calculateChange(0, 5);
    assert.equal(result.valid, false);
    assert.equal(result.change_percent, null);
    assert.ok(result.reason.includes('zero'));
  });
});

// ═══════════════════════════════════════════════════════════════════
// Section 6: Scenario 1 — 18% increase SUPPORTED
// ═══════════════════════════════════════════════════════════════════

describe('Scenario 1: 18% increase in exposed services → supported', () => {
  const claim = {
    claim_id: 'claim_exposed_services_18pct',
    statement: 'Exposed services increased by 18% between Q3 and Q4 2026',
    metric: 'open_tcp_ports',
    expected_change_percent: 18,
    tolerance_percent: 1.0,
  };

  const result = verifyClaim(claim, baseline, current18);

  it('produces supported verdict', () => {
    assert.equal(result.results[0].outcome, 'supported');
  });

  it('actual change is within tolerance of claimed 18%', () => {
    const details = result.results[0].adjudication?.evidence_alignment?.[0]?.evidence_results;
    const analysis = result.analysis;
    assert.ok(analysis.change);
    assert.ok(Math.abs(analysis.change.change_percent - 18) <= claim.tolerance_percent);
  });

  it('records baseline and current metric values', () => {
    assert.ok(result.analysis.baselineMetric);
    assert.ok(result.analysis.currentMetric);
    assert.equal(result.analysis.baselineMetric.value, 11);
    assert.equal(result.analysis.currentMetric.value, 13);
  });

  it('includes provenance with scan IDs and hashes', () => {
    assert.ok(result.provenance);
    assert.equal(result.provenance.baseline_scan_id, 'scan_2026_q3');
    assert.equal(result.provenance.current_scan_id, 'scan_2026_q4');
    assert.ok(result.provenance.baseline_sha256);
    assert.ok(result.provenance.current_sha256);
    assert.notEqual(result.provenance.baseline_sha256, result.provenance.current_sha256);
  });

  it('adapter field is set', () => {
    assert.equal(result.adapter, 'cybersecurity');
  });
});

// ═══════════════════════════════════════════════════════════════════
// Section 7: Scenario 2 — different increase UNSUPPORTED
// ═══════════════════════════════════════════════════════════════════

describe('Scenario 2: 18% claim vs 27% actual increase → unsupported', () => {
  const claim = {
    claim_id: 'claim_exposed_services_18pct_wrong',
    statement: 'Exposed services increased by 18% between Q3 and Q4 2026',
    metric: 'open_tcp_ports',
    expected_change_percent: 18,
    tolerance_percent: 1.0,
  };

  const result = verifyClaim(claim, baseline, current25);

  it('produces unsupported verdict', () => {
    assert.equal(result.results[0].outcome, 'unsupported');
  });

  it('actual change exceeds tolerance', () => {
    const change = result.analysis.change;
    assert.ok(change.valid);
    assert.ok(Math.abs(change.change_percent - 18) > 1.0);
  });

  it('records the actual change percentage', () => {
    const change = result.analysis.change;
    assert.ok(Math.abs(change.change_percent - 27.27) < 0.1);
    assert.equal(change.direction, 'increase');
  });

  it('reason explains the mismatch', () => {
    const r = result.results[0];
    const reason = r.reason;
    const reasonCode = r.reason_code;
    const details = r.adjudication?.evidence_alignment?.[0]?.evidence_results;
    assert.ok(
      reason.includes('differs') || reason.includes('mismatch') ||
      reason.includes('contradicting') || reasonCode === 'contradicted' ||
      reasonCode.includes('unsupported') || reasonCode === 'metric_change_mismatch',
      `Expected mismatch indication, got reason="${reason}" code="${reasonCode}"`
    );
  });
});

// ═══════════════════════════════════════════════════════════════════
// Section 8: Scenario 3 — incomparable scans → INDETERMINATE
// ═══════════════════════════════════════════════════════════════════

describe('Scenario 3: incomparable scans → indeterminate', () => {
  const claim = {
    claim_id: 'claim_incomparable',
    statement: 'Exposed services increased by 18%',
    metric: 'open_tcp_ports',
    expected_change_percent: 18,
    tolerance_percent: 1.0,
  };

  const result = verifyClaim(claim, baseline, incomparable);

  it('produces indeterminate verdict', () => {
    assert.equal(result.results[0].outcome, 'indeterminate');
  });

  it('reason references incomparability', () => {
    const r = result.results[0];
    const reason = r.reason;
    const reasonCode = r.reason_code;
    const asmtReason = r.adjudication?.evidence_alignment?.[0]?.evidence_results?.[0]?.reason_code;
    assert.ok(
      reason.includes('incomparable') || reason.includes('Different') || reason.includes('networks') ||
      reason.includes('indeterminate') || reasonCode === 'incomparable_assessments' ||
      reasonCode === 'indeterminate',
      `Expected incomparability reason, got reason="${reason}" code="${reasonCode}"`
    );
  });

  it('analysis shows comparability failure', () => {
    assert.equal(result.analysis.comparability.comparable, false);
    assert.ok(result.analysis.comparability.reasons.length >= 1);
  });

  it('identifies specific incomparability reasons', () => {
    const reasons = result.analysis.comparability.reasons;
    const fields = reasons.map(r => r.field);
    assert.ok(fields.includes('target_scope.networks'));
    assert.ok(fields.includes('target_scope.port_range'));
    assert.ok(fields.includes('scan_type'));
  });
});

// ═══════════════════════════════════════════════════════════════════
// Section 9: Acceptance criteria (cross-cutting)
// ═══════════════════════════════════════════════════════════════════

describe('Acceptance criteria', () => {
  it('AC1: adapter uses only public engine API (no core engine modification)', async () => {
    const adapterSrc = readFileSync(
      resolve(__dirname, '..', 'adapters', 'cybersecurity', 'adapter.mjs'), 'utf-8'
    );
    assert.ok(adapterSrc.includes("from '../../lib/engine.mjs'"));
    assert.ok(!adapterSrc.includes("from '../../scripts/claim-adjudicator.mjs'"));
    assert.ok(!adapterSrc.includes("from '../../scripts/claim-validator.mjs'"));
  });

  it('AC2: all three scenarios produce correct verdicts', () => {
    const claim18 = {
      claim_id: 'ac2_18', statement: '18% increase', metric: 'open_tcp_ports',
      expected_change_percent: 18, tolerance_percent: 1.0,
    };
    const r1 = verifyClaim(claim18, baseline, current18);
    assert.equal(r1.results[0].outcome, 'supported');

    const r2 = verifyClaim(claim18, baseline, current25);
    assert.equal(r2.results[0].outcome, 'unsupported');

    const r3 = verifyClaim(claim18, baseline, incomparable);
    assert.equal(r3.results[0].outcome, 'indeterminate');
  });

  it('AC3: engine verdict is deterministic — same input, same output', () => {
    const claim = {
      claim_id: 'ac3_deterministic', statement: '18% increase', metric: 'open_tcp_ports',
      expected_change_percent: 18, tolerance_percent: 1.0,
    };
    const r1 = verifyClaim(claim, baseline, current18);
    const r2 = verifyClaim(claim, baseline, current18);
    assert.equal(r1.results[0].outcome, r2.results[0].outcome);
    assert.equal(r1.results[0].reason_code, r2.results[0].reason_code);
  });

  it('AC4: provenance hashes are stable and unique per scan', () => {
    const claim = {
      claim_id: 'ac4_provenance', statement: 'test', metric: 'open_tcp_ports',
      expected_change_percent: 18, tolerance_percent: 1.0,
    };
    const r1 = verifyClaim(claim, baseline, current18);
    const r2 = verifyClaim(claim, baseline, current18);
    assert.equal(r1.provenance.baseline_sha256, r2.provenance.baseline_sha256);
    assert.equal(r1.provenance.current_sha256, r2.provenance.current_sha256);
    assert.notEqual(r1.provenance.baseline_sha256, r1.provenance.current_sha256);
  });

  it('AC5: metric definition is explicit and reproducible', () => {
    const def = METRIC_DEFINITIONS.open_tcp_ports;
    assert.ok(def.description.includes('host:port'));
    assert.ok(def.description.includes('TCP'));
    assert.ok(def.description.includes('open'));
    assert.equal(typeof def.extract, 'function');
    assert.equal(typeof def.count, 'function');
  });

  it('AC6: filtered ports are NOT counted as exposed', () => {
    const scanWithFiltered = {
      ...baseline,
      scan_id: 'filtered_test',
      hosts: [{
        address: '192.168.1.100',
        status: 'up',
        ports: [
          { port: 80, protocol: 'tcp', state: 'open', service: { name: 'http' } },
          { port: 443, protocol: 'tcp', state: 'filtered', service: { name: 'https' } },
          { port: 22, protocol: 'tcp', state: 'closed', service: { name: 'ssh' } },
        ],
      }],
    };
    const parsed = parseScanAssessment(scanWithFiltered);
    const result = extractMetric(parsed, 'open_tcp_ports');
    assert.equal(result.value, 1);
  });

  it('AC7: tolerance boundary is symmetric', () => {
    const claim = {
      claim_id: 'ac7_tolerance', statement: 'boundary', metric: 'open_tcp_ports',
      expected_change_percent: 18, tolerance_percent: 1.0,
    };
    const bp = parseScanAssessment(baseline);
    const cp18 = parseScanAssessment(current18);

    const req = buildVerificationRequest(claim, bp, cp18, 'open_tcp_ports', baseline, current18);
    const details = req.assessments[0].details;
    assert.ok(details.within_tolerance !== undefined);
    assert.ok(Math.abs(details.actual_change_percent - details.expected_change_percent) <= details.tolerance_percent);
  });
});

// ═══════════════════════════════════════════════════════════════════
// Section 10: Edge cases
// ═══════════════════════════════════════════════════════════════════

describe('Edge cases', () => {
  it('zero baseline produces indeterminate, not division error', () => {
    const emptyScan = {
      ...baseline,
      scan_id: 'empty_scan',
      hosts: [],
    };
    const claim = {
      claim_id: 'zero_baseline', statement: 'test', metric: 'open_tcp_ports',
      expected_change_percent: 18, tolerance_percent: 1.0,
    };
    const result = verifyClaim(claim, emptyScan, current18);
    assert.equal(result.results[0].outcome, 'indeterminate');
  });

  it('exposed_hosts metric for 18% scenario', () => {
    const claim = {
      claim_id: 'hosts_metric', statement: 'exposed hosts change',
      metric: 'exposed_hosts', expected_change_percent: 20, tolerance_percent: 1.0,
    };
    const result = verifyClaim(claim, baseline, current18);
    assert.equal(result.analysis.baselineMetric.value, 5);
    assert.equal(result.analysis.currentMetric.value, 6);
  });

  it('open_services metric counts unique names', () => {
    const claim = {
      claim_id: 'services_metric', statement: 'service count change',
      metric: 'open_services', expected_change_percent: 14, tolerance_percent: 1.0,
    };
    const result = verifyClaim(claim, baseline, current18);
    assert.equal(result.analysis.baselineMetric.value, 6);
    assert.equal(result.analysis.currentMetric.value, 7);
  });

  it('UDP ports are excluded from open_tcp_ports', () => {
    const scanWithUDP = {
      ...baseline,
      scan_id: 'udp_test',
      hosts: [{
        address: '192.168.1.100',
        status: 'up',
        ports: [
          { port: 80, protocol: 'tcp', state: 'open', service: { name: 'http' } },
          { port: 53, protocol: 'udp', state: 'open', service: { name: 'dns' } },
        ],
      }],
    };
    const parsed = parseScanAssessment(scanWithUDP);
    const result = extractMetric(parsed, 'open_tcp_ports');
    assert.equal(result.value, 1);
  });
});
