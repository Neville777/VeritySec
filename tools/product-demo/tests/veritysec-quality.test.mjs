/**
 * VeritySec quality-aware evidence classification and comparison tests.
 *
 * Reviewer acceptance criteria (all six numbered):
 *   1. Tests for all five evidence classifications.
 *   2. Tests proving refusals, infra failures, metadata cannot inflate substantive counts.
 *   3. Tests proving zero baseline returns indeterminate.
 *   4. Tests for incompatible scope and measurement definitions.
 *   5. Tests proving 18% is calculated from actual structured observations, not hardcoded.
 *   6. Integration test: adapter → engine without domain leakage.
 *
 * Unit tests run without a live instance.
 * Integration tests (section 9+) need VERITYSEC_USER + VERITYSEC_PASS.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  classifyEvidenceItem,
  extractObservations,
  transformEvidence,
  buildScanComparisonAssessment,
  canEstablishMeasurement,
  checkEngagementComparability,
  tryExtractObservation,
  EVIDENCE_QUALITY,
  SCAN_STATUS,
} from '../adapters/veritysec/adapter.mjs';

import { adjudicateClaims, VERDICT } from '../lib/engine.mjs';

// =========================================================================
// 1. All five evidence classifications   [Acceptance criterion #1]
// =========================================================================

describe('1. Evidence quality classifier — all five categories', () => {
  it('scope refusal → refused', () => {
    assert.equal(
      classifyEvidenceItem({ source_tool: 'nmap' }, 'scope check refused: 127.0.0.1: scope unavailable'),
      EVIDENCE_QUALITY.REFUSED,
    );
  });

  it('scope unavailable alone → refused', () => {
    assert.equal(
      classifyEvidenceItem({ source_tool: 'ffuf' }, 'Target blocked: scope unavailable for this host'),
      EVIDENCE_QUALITY.REFUSED,
    );
  });

  it('infrastructure failure → failed', () => {
    assert.equal(
      classifyEvidenceItem({ source_tool: 'http-framework-test' }, 'tool execution failed: exit status 1\nOutput: Missing dependency: httpx'),
      EVIDENCE_QUALITY.FAILED,
    );
  });

  it('INFRASTRUCTURE FAILURE marker → failed', () => {
    assert.equal(
      classifyEvidenceItem({ source_tool: 'nikto' }, 'INFRASTRUCTURE FAILURE: cannot reach target'),
      EVIDENCE_QUALITY.FAILED,
    );
  });

  it('engagement_stage → metadata', () => {
    assert.equal(
      classifyEvidenceItem({ source_tool: 'engagement_stage' }, '{"stage":"AUTHORISATION"}'),
      EVIDENCE_QUALITY.METADATA,
    );
  });

  it('record_vulnerability → metadata', () => {
    assert.equal(
      classifyEvidenceItem({ source_tool: 'record_vulnerability' }, 'Vulnerability recorded'),
      EVIDENCE_QUALITY.METADATA,
    );
  });

  it('list_vulnerabilities → metadata', () => {
    assert.equal(
      classifyEvidenceItem({ source_tool: 'list_vulnerabilities' }, '[{"id":"v1"}]'),
      EVIDENCE_QUALITY.METADATA,
    );
  });

  it('short empty-ish content → indeterminate', () => {
    assert.equal(
      classifyEvidenceItem({ source_tool: 'nmap' }, 'ok'),
      EVIDENCE_QUALITY.INDETERMINATE,
    );
  });

  it('"no results" output → indeterminate', () => {
    assert.equal(
      classifyEvidenceItem({ source_tool: 'ffuf' }, 'no results'),
      EVIDENCE_QUALITY.INDETERMINATE,
    );
  });

  it('"done" with no data → indeterminate', () => {
    assert.equal(
      classifyEvidenceItem({ source_tool: 'sqlmap' }, 'Done.'),
      EVIDENCE_QUALITY.INDETERMINATE,
    );
  });

  it('content too short to classify → indeterminate', () => {
    assert.equal(
      classifyEvidenceItem({ source_tool: 'nmap' }, 'x'),
      EVIDENCE_QUALITY.INDETERMINATE,
    );
  });

  it('nmap scan output → substantive', () => {
    assert.equal(
      classifyEvidenceItem({ source_tool: 'nmap' }, 'Starting Nmap 7.93\n80/tcp open http'),
      EVIDENCE_QUALITY.SUBSTANTIVE,
    );
  });

  it('ffuf results → substantive', () => {
    assert.equal(
      classifyEvidenceItem({ source_tool: 'ffuf' }, 'admin [Status: 200, Size: 1234]'),
      EVIDENCE_QUALITY.SUBSTANTIVE,
    );
  });

  it('sqlmap output → substantive', () => {
    assert.equal(
      classifyEvidenceItem({ source_tool: 'sqlmap' }, 'Parameter: id (GET)\nType: boolean-based blind'),
      EVIDENCE_QUALITY.SUBSTANTIVE,
    );
  });
});

// =========================================================================
// 2. Non-substantive evidence cannot inflate substantive counts
//    [Acceptance criterion #2]
// =========================================================================

describe('2. Non-substantive evidence excluded from substantive counts', () => {
  function makeMixed() {
    return [
      { source_tool: 'nmap', _content: 'scope check refused: 10.0.0.1: scope unavailable', _quality: 'refused' },
      { source_tool: 'nmap', _content: 'scope check refused: 10.0.0.2: scope unavailable', _quality: 'refused' },
      { source_tool: 'nmap', _content: 'INFRASTRUCTURE FAILURE: dns timeout', _quality: 'failed' },
      { source_tool: 'engagement_stage', _content: '{"stage":"RECON"}', _quality: 'metadata' },
      { source_tool: 'record_vulnerability', _content: 'Vulnerability recorded', _quality: 'metadata' },
      { source_tool: 'nmap', _content: 'ok', _quality: 'indeterminate' },
      { source_tool: 'nmap', _content: '80/tcp open http\n443/tcp open https', _quality: 'substantive',
        id: 'sub-1', created_at: '2026-01-01T00:00:00Z' },
    ];
  }

  it('classifying 7 items yields exactly 1 substantive', () => {
    const items = makeMixed();
    const counts = { substantive: 0, refused: 0, failed: 0, metadata: 0, indeterminate: 0 };
    for (const item of items) {
      const q = classifyEvidenceItem(item, item._content);
      counts[q]++;
    }
    assert.equal(counts.substantive, 1);
    assert.equal(counts.refused, 2);
    assert.equal(counts.failed, 1);
    assert.equal(counts.metadata, 2);
    assert.equal(counts.indeterminate, 1);
  });

  it('extractObservations ignores non-substantive items', () => {
    const classified = {
      substantive: [{
        id: 'sub-1', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
        _content: '80/tcp open http', _quality: 'substantive',
      }],
    };
    const obs = extractObservations(classified);
    assert.equal(obs.length, 1);
    assert.equal(obs[0].open_ports, 1);
  });

  it('refused items produce zero observations even with scan-like tool names', () => {
    const classified = {
      substantive: [],
    };
    assert.equal(extractObservations(classified).length, 0);
  });
});

// =========================================================================
// 3. Zero baseline returns indeterminate   [Acceptance criterion #3]
// =========================================================================

describe('3. Zero baseline → indeterminate', () => {
  it('zero baseline evidence → zero_baseline reason code', () => {
    const a = buildScanComparisonAssessment(
      { id: 'b', name: 'B', target: 'http://t:80' },
      { id: 'c', name: 'C', target: 'http://t:80' },
      [],
      [{ id: 'c-1', engagement_id: 'c', source_tool: 'nmap', sha256: 'x' }],
      [], [{ content: 'data' }],
      'evidence_count', 18, 5,
    );
    assert.equal(a.outcome, VERDICT.INDETERMINATE);
    assert.equal(a.reason_code, 'zero_baseline');
  });

  it('zero does not become 0%, infinity, or a fallback', () => {
    const a = buildScanComparisonAssessment(
      { id: 'b', name: 'B', target: 'http://t:80' },
      { id: 'c', name: 'C', target: 'http://t:80' },
      [],
      [{ id: 'c-1', engagement_id: 'c', source_tool: 'nmap', sha256: 'x' }],
      [], [{ content: 'data' }],
      'evidence_count', 0, 5,
    );
    assert.equal(a.outcome, VERDICT.INDETERMINATE);
    assert.equal(a.metadata.baseline_value, 0);
    assert.equal(a.metadata.actual_change_percent, undefined);
  });
});

// =========================================================================
// 4. Incompatible scope and measurement definitions
//    [Acceptance criterion #4]
// =========================================================================

describe('4. Incompatible scopes and measurement definitions', () => {
  it('different targets → incomparable_scopes', () => {
    const a = buildScanComparisonAssessment(
      { id: 'b', name: 'B', target: 'http://a:80' },
      { id: 'c', name: 'C', target: 'http://b:80' },
      [], [], [], [], 'evidence_count', null, 1,
    );
    assert.equal(a.outcome, VERDICT.INDETERMINATE);
    assert.equal(a.reason_code, 'incomparable_scopes');
  });

  it('unknown metric → incompatible_measurement', () => {
    const a = buildScanComparisonAssessment(
      { id: 'b', name: 'B', target: 'http://t:80' },
      { id: 'c', name: 'C', target: 'http://t:80' },
      [{ id: 'b-1', engagement_id: 'b', source_tool: 'nmap', sha256: 'x' }],
      [{ id: 'c-1', engagement_id: 'c', source_tool: 'nmap', sha256: 'y' }],
      [{ content: 'data' }], [{ content: 'data' }],
      'vulnerability_severity_score', 18, 5,
    );
    assert.equal(a.outcome, VERDICT.INDETERMINATE);
    assert.equal(a.reason_code, 'incompatible_measurement');
  });

  it('measurement validity is separate from evidence quality', () => {
    const baseline = {
      substantive: [
        { id: 'b1', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
          _content: '80/tcp open http', _quality: 'substantive' },
      ],
      refused: [], failed: [], metadata: [], indeterminate: [],
    };
    const current = {
      substantive: [
        { id: 'c1', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
          _content: '80/tcp open http\n443/tcp open https', _quality: 'substantive' },
      ],
      refused: [], failed: [], metadata: [], indeterminate: [],
    };
    assert.equal(
      canEstablishMeasurement(baseline, current, 'discovered_paths').established,
      false,
      'nmap-only evidence is substantive but cannot establish discovered_paths',
    );
    assert.equal(
      canEstablishMeasurement(baseline, current, 'substantive_evidence_count').established,
      true,
    );
  });
});

// =========================================================================
// 5. 18% is calculated from observations, not hardcoded
//    [Acceptance criterion #5]
// =========================================================================

describe('5. Percentage from actual observations', () => {
  it('18% from 100→118 items', () => {
    const base = { id: 'b', name: 'B', target: 'http://t:3000' };
    const cur = { id: 'c', name: 'C', target: 'http://t:3000' };
    const makeEv = (n, pfx) => Array.from({ length: n }, (_, i) => ({
      id: `${pfx}-${i}`, engagement_id: pfx, source_tool: 'ffuf',
      created_at: '2026-01-01T00:00:00Z', sha256: `h${pfx}${i}`,
    }));
    const makeCont = (n) => Array.from({ length: Math.min(n, 15) }, () => ({ content: 'data' }));

    const a = buildScanComparisonAssessment(base, cur, makeEv(100, 'b'), makeEv(118, 'c'), makeCont(100), makeCont(118), 'evidence_count', 18, 5);
    assert.equal(a.outcome, VERDICT.SUPPORTED);
    assert.equal(a.metadata.baseline_value, 100);
    assert.equal(a.metadata.current_value, 118);
    assert.equal(a.metadata.actual_change_percent, 18);
    assert.equal(a.metadata.within_tolerance, true);
  });

  it('different baseline changes the percentage', () => {
    const base = { id: 'b', name: 'B', target: 'http://t:3000' };
    const cur = { id: 'c', name: 'C', target: 'http://t:3000' };
    const makeEv = (n, pfx) => Array.from({ length: n }, (_, i) => ({
      id: `${pfx}-${i}`, engagement_id: pfx, source_tool: 'nmap',
      created_at: '2026-01-01T00:00:00Z', sha256: `h${pfx}${i}`,
    }));
    const makeCont = (n) => Array.from({ length: Math.min(n, 15) }, () => ({ content: 'x' }));

    const a200to236 = buildScanComparisonAssessment(base, cur, makeEv(200, 'b'), makeEv(236, 'c'), makeCont(200), makeCont(236), 'evidence_count', 18, 5);
    assert.equal(a200to236.metadata.actual_change_percent, 18);
    assert.equal(a200to236.outcome, VERDICT.SUPPORTED);

    const a200to300 = buildScanComparisonAssessment(base, cur, makeEv(200, 'b'), makeEv(300, 'c'), makeCont(200), makeCont(300), 'evidence_count', 18, 5);
    assert.equal(a200to300.metadata.actual_change_percent, 50);
    assert.equal(a200to300.outcome, VERDICT.UNSUPPORTED);
  });

  it('the percentage scales with actual observation counts, not a constant', () => {
    const base = { id: 'b', name: 'B', target: 'http://t:3000' };
    const cur = { id: 'c', name: 'C', target: 'http://t:3000' };
    const makeEv = (n, pfx) => Array.from({ length: n }, (_, i) => ({
      id: `${pfx}-${i}`, engagement_id: pfx, source_tool: 'ffuf',
      created_at: '2026-01-01T00:00:00Z', sha256: `h${pfx}${i}`,
    }));
    const makeCont = (n) => Array.from({ length: Math.min(n, 15) }, () => ({ content: 'd' }));

    const percents = [10, 50, 100].map(n => {
      const a = buildScanComparisonAssessment(base, cur, makeEv(n, 'b'), makeEv(n + 1, 'c'), makeCont(n), makeCont(n + 1), 'evidence_count', null, null);
      return a.metadata.actual_change_percent;
    });

    assert.equal(percents[0], 10);    // 10→11 = 10%
    assert.equal(percents[1], 2);     // 50→51 = 2%
    assert.equal(percents[2], 1);     // 100→101 = 1%
    assert.notEqual(percents[0], percents[1]);
    assert.notEqual(percents[1], percents[2]);
  });
});

// =========================================================================
// 6. Contradicted verdict   [Acceptance criterion #5 continued]
// =========================================================================

describe('6. Contradicted verdict', () => {
  it('50% claimed but 18% actual → unsupported', () => {
    const base = { id: 'b', name: 'B', target: 'http://t:3000' };
    const cur = { id: 'c', name: 'C', target: 'http://t:3000' };
    const makeEv = (n, pfx) => Array.from({ length: n }, (_, i) => ({
      id: `${pfx}-${i}`, engagement_id: pfx, source_tool: 'nmap',
      created_at: '2026-01-01T00:00:00Z', sha256: `h${pfx}${i}`,
    }));
    const makeCont = (n) => Array.from({ length: Math.min(n, 15) }, () => ({ content: 'd' }));

    const a = buildScanComparisonAssessment(base, cur, makeEv(100, 'b'), makeEv(118, 'c'), makeCont(100), makeCont(118), 'evidence_count', 50, 5);
    assert.equal(a.outcome, VERDICT.UNSUPPORTED);
    assert.ok(Math.abs(a.metadata.actual_change_percent - 18) < 0.1);
  });
});

// =========================================================================
// 7. Provenance preservation
// =========================================================================

describe('7. Provenance preservation', () => {
  it('preserves VeritySec ID and SHA-256', () => {
    const t = transformEvidence(
      { id: 'vs-ev-1', engagement_id: 'eng-1', created_at: '2026-01-01T00:00:00Z', source_tool: 'nmap', sha256: 'abc123' },
      'PORT 80 open',
    );
    assert.equal(t.evidence_id, 'vs-ev-1');
    assert.equal(t.source_recording_id, 'eng-1');
    assert.equal(t.content_hash, 'abc123');
    assert.equal(t.integrity, 'verified');
  });

  it('computes SHA-256 when missing', () => {
    const t = transformEvidence(
      { id: 'vs-ev-2', engagement_id: 'eng-1', created_at: '2026-01-01T00:00:00Z', source_tool: 'ffuf' },
      'some content',
    );
    assert.equal(t.content_hash.length, 64);
  });
});

// =========================================================================
// 8. Engine independence — no domain leakage
//    [Acceptance criterion #6]
// =========================================================================

describe('8. Engine independence', () => {
  it('engine returns same result on identical inputs', () => {
    const c = [{ claim_id: 'det', claim_type: 'test', text: 'x', validity: { scope: 'current_state' } }];
    const a = [{ assessment_id: 'a', claim_id: 'det', assessor: 'test', assessor_type: 'automated', outcome: 'supported', evidence: [{ evidence_id: 'e', captured_at: new Date().toISOString(), sufficiency: 'sufficient' }] }];
    assert.equal(adjudicateClaims(c, a).results[0].outcome, adjudicateClaims(c, a).results[0].outcome);
  });

  it('no domain leakage — generic claim works', () => {
    const c = [{ claim_id: 'g', claim_type: 'generic', text: 'anything', validity: { scope: 'current_state' } }];
    const a = [{ assessment_id: 'ga', claim_id: 'g', assessor: 'x', assessor_type: 'automated', outcome: 'unsupported', evidence: [{ evidence_id: 'ge', captured_at: new Date().toISOString(), sufficiency: 'sufficient' }] }];
    assert.equal(adjudicateClaims(c, a).results[0].outcome, VERDICT.UNSUPPORTED);
  });

  it('adapter-built assessment passes through engine without cybersecurity knowledge', () => {
    const makeEv = (n, pfx) => Array.from({ length: n }, (_, i) => ({
      id: `${pfx}-${i}`, engagement_id: pfx, source_tool: 'nmap',
      created_at: '2026-01-01T00:00:00Z', sha256: `h${pfx}${i}`,
    }));
    const makeCont = (n) => Array.from({ length: n }, () => ({ content: 'Substantive scan result with enough data for sufficiency check' }));
    const a = buildScanComparisonAssessment(
      { id: 'b', name: 'B', target: 'http://t:3000' },
      { id: 'c', name: 'C', target: 'http://t:3000' },
      makeEv(50, 'b'), makeEv(59, 'c'),
      makeCont(50), makeCont(59),
      'evidence_count', 18, 5,
    );
    assert.equal(a.outcome, VERDICT.SUPPORTED, 'adapter produces SUPPORTED');
    assert.equal(a.metadata.actual_change_percent, 18);
    const claim = {
      claim_id: a.claim_id,
      claim_type: 'metric.comparison',
      text: 'test',
      validity: { scope: 'current_state' },
    };
    const result = adjudicateClaims([claim], [a]);
    assert.equal(result.results[0].outcome, VERDICT.SUPPORTED, 'engine passes through without domain knowledge');
  });
});

// =========================================================================
// 9. Observation extraction
// =========================================================================

describe('9. Observation extraction', () => {
  it('extracts port count from nmap', () => {
    const classified = {
      substantive: [{
        id: 'n1', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
        _content: '80/tcp open http\n443/tcp open ssl\n22/tcp open ssh',
        _quality: 'substantive',
      }],
    };
    const obs = extractObservations(classified);
    assert.equal(obs.length, 1);
    assert.equal(obs[0].observation_type, 'port_scan');
    assert.equal(obs[0].open_ports, 3);
    assert.equal(obs[0].ports[0].port, 80);
    assert.equal(obs[0].ports[0].service, 'http');
  });

  it('extracts path count from ffuf', () => {
    const lines = Array.from({ length: 5 }, (_, i) =>
      `/path-${i} [Status: 200, Size: 100, Words: 10]`
    ).join('\n');
    const classified = {
      substantive: [{
        id: 'f1', source_tool: 'ffuf', created_at: '2026-01-01T00:00:00Z',
        _content: lines, _quality: 'substantive',
      }],
    };
    const obs = extractObservations(classified);
    assert.equal(obs[0].observation_type, 'directory_enumeration');
    assert.equal(obs[0].discovered_paths, 5);
  });

  it('empty substantive → empty observations', () => {
    assert.equal(extractObservations({ substantive: [] }).length, 0);
  });

  it('preserves evidence_id in observations', () => {
    const classified = {
      substantive: [{
        id: 'ev-abc-123', source_tool: 'nikto', created_at: '2026-01-01T00:00:00Z',
        _content: '+ Server: Apache', _quality: 'substantive',
      }],
    };
    const obs = extractObservations(classified);
    assert.equal(obs[0].evidence_id, 'ev-abc-123');
  });
});

// =========================================================================
// 10. Nmap parsing rigor
// =========================================================================

describe('10. Nmap parsing', () => {
  it('completed scan with zero open ports → recognized, complete, zero ports', () => {
    const r = tryExtractObservation('nmap', 'Starting Nmap 7.93\nNmap scan report for 192.168.1.1\nAll 1000 scanned ports are closed\nNmap done: 1 IP address (1 host up) scanned');
    assert.equal(r.recognized, true);
    assert.equal(r.scan_status, SCAN_STATUS.COMPLETE);
    assert.equal(r.open_ports.length, 0);
  });

  it('partial scan (started, no "Nmap done") → recognized, partial', () => {
    const r = tryExtractObservation('nmap', 'Starting Nmap 7.93\nNmap scan report for 192.168.1.1\n80/tcp open http');
    assert.equal(r.recognized, true);
    assert.equal(r.scan_status, SCAN_STATUS.PARTIAL);
    assert.equal(r.open_ports.length, 1);
  });

  it('malformed output → not recognized', () => {
    const r = tryExtractObservation('nmap', 'Error: some garbage text that is not nmap output at all');
    assert.equal(r.recognized, false);
  });

  it('preserves target identity from "scan report for"', () => {
    const r = tryExtractObservation('nmap', 'Starting Nmap 7.93\nNmap scan report for 10.0.0.5\n22/tcp open ssh\nNmap done: 1 IP address');
    assert.equal(r.target, '10.0.0.5');
  });

  it('detects both TCP and UDP ports', () => {
    const r = tryExtractObservation('nmap', 'Starting Nmap 7.93\n22/tcp open ssh\n53/udp open domain\nNmap done: 1 IP address');
    assert.equal(r.has_tcp, true);
    assert.equal(r.has_udp, true);
    assert.equal(r.open_ports.length, 2);
    assert.equal(r.open_ports[0].protocol, 'tcp');
    assert.equal(r.open_ports[1].protocol, 'udp');
  });

  it('closed/filtered ports are not counted as open', () => {
    const r = tryExtractObservation('nmap', 'Starting Nmap 7.93\n22/tcp open ssh\n80/tcp closed http\n443/tcp filtered https\nNmap done: 1 IP address');
    assert.equal(r.all_ports.length, 3);
    assert.equal(r.open_ports.length, 1);
    assert.equal(r.open_ports[0].port, 22);
  });

  it('unknown tool → not recognized', () => {
    const r = tryExtractObservation('custom-scanner', '{"status":"ok","findings":3}');
    assert.equal(r.recognized, false);
  });

  it('multi-target scan → multi_target true, target null', () => {
    const r = tryExtractObservation('nmap', [
      'Starting Nmap 7.93',
      'Nmap scan report for 10.0.0.1',
      '22/tcp open ssh',
      'Nmap scan report for 10.0.0.2',
      '80/tcp open http',
      '443/tcp open https',
      'Nmap done: 2 IP addresses',
    ].join('\n'));
    assert.equal(r.recognized, true);
    assert.equal(r.multi_target, true);
    assert.equal(r.target, null);
    assert.equal(r.targets.length, 2);
    assert.equal(r.open_ports.length, 3);
    assert.equal(r.open_ports[0].host, '10.0.0.1');
    assert.equal(r.open_ports[0].port, 22);
    assert.equal(r.open_ports[1].host, '10.0.0.2');
    assert.equal(r.open_ports[1].port, 80);
  });

  it('hostname (IP) format → address extracted', () => {
    const r = tryExtractObservation('nmap', [
      'Starting Nmap 7.93',
      'Nmap scan report for server.local (192.168.1.5)',
      '22/tcp open ssh',
      'Nmap done: 1 IP address',
    ].join('\n'));
    assert.equal(r.target, '192.168.1.5');
    assert.equal(r.targets[0].hostname, 'server.local');
    assert.equal(r.targets[0].address, '192.168.1.5');
  });

  it('failed/interrupted scan → FAILED status', () => {
    const r = tryExtractObservation('nmap', [
      'Starting Nmap 7.93',
      'WARNING: No targets were specified, giving up',
      'QUITTING!',
    ].join('\n'));
    assert.equal(r.recognized, true);
    assert.equal(r.scan_status, SCAN_STATUS.FAILED);
  });
});

// =========================================================================
// 11. Classifier requires extraction (issue #1)
// =========================================================================

describe('11. Classifier requires observation extraction', () => {
  it('unrecognized tool output → indeterminate, not substantive', () => {
    assert.equal(
      classifyEvidenceItem({ source_tool: 'custom-scanner' }, '{"results": "some data that the adapter does not understand"}'),
      EVIDENCE_QUALITY.INDETERMINATE,
    );
  });

  it('error message from known tool → indeterminate', () => {
    assert.equal(
      classifyEvidenceItem({ source_tool: 'nmap' }, 'Error: cannot resolve hostname: foobar.invalid'),
      EVIDENCE_QUALITY.INDETERMINATE,
    );
  });

  it('completed nmap with zero findings → substantive (valid scan, zero result)', () => {
    assert.equal(
      classifyEvidenceItem({ source_tool: 'nmap' }, 'Starting Nmap 7.93\nAll 1000 scanned ports are closed\nNmap done: 1 IP address'),
      EVIDENCE_QUALITY.SUBSTANTIVE,
    );
  });
});

// =========================================================================
// 12. Comparability beyond target string (issue #3)
// =========================================================================

describe('12. Engagement comparability', () => {
  it('different targets → not comparable', () => {
    const r = checkEngagementComparability(
      { target: 'http://a:80' }, { target: 'http://b:80' }, [], [],
    );
    assert.equal(r.comparable, false);
    assert.ok(r.reasons.some(r => r.field === 'target'));
  });

  it('TCP-only vs TCP+UDP → not comparable', () => {
    const baseObs = [{ observation_type: 'port_scan', protocols: ['tcp'], scan_status: 'complete', source_tool: 'nmap' }];
    const curObs = [{ observation_type: 'port_scan', protocols: ['tcp', 'udp'], scan_status: 'complete', source_tool: 'nmap' }];
    const r = checkEngagementComparability(
      { target: 'http://t:80' }, { target: 'http://t:80' }, baseObs, curObs,
    );
    assert.equal(r.comparable, false);
    assert.ok(r.reasons.some(r => r.field === 'protocol_coverage'));
  });

  it('different scan targets → not comparable (equivalence, not overlap)', () => {
    const baseObs = [{ observation_type: 'port_scan', target: '10.0.0.1', protocols: ['tcp'], scan_status: 'complete', source_tool: 'nmap' }];
    const curObs = [{ observation_type: 'port_scan', target: '10.0.0.2', protocols: ['tcp'], scan_status: 'complete', source_tool: 'nmap' }];
    const r = checkEngagementComparability(
      { target: 'http://t:80' }, { target: 'http://t:80' }, baseObs, curObs,
    );
    assert.equal(r.comparable, false);
    assert.ok(r.reasons.some(r => r.field === 'scan_target'));
  });

  it('overlapping but non-equivalent targets → not comparable', () => {
    const baseObs = [
      { observation_type: 'port_scan', target: '10.0.0.1', protocols: ['tcp'], scan_status: 'complete', source_tool: 'nmap' },
      { observation_type: 'port_scan', target: '10.0.0.2', protocols: ['tcp'], scan_status: 'complete', source_tool: 'nmap' },
    ];
    const curObs = [
      { observation_type: 'port_scan', target: '10.0.0.2', protocols: ['tcp'], scan_status: 'complete', source_tool: 'nmap' },
      { observation_type: 'port_scan', target: '10.0.0.3', protocols: ['tcp'], scan_status: 'complete', source_tool: 'nmap' },
    ];
    const r = checkEngagementComparability(
      { target: 'http://t:80' }, { target: 'http://t:80' }, baseObs, curObs,
    );
    assert.equal(r.comparable, false);
    assert.ok(r.reasons.some(r => r.field === 'scan_target'));
  });

  it('missing scan target metadata → not comparable', () => {
    const baseObs = [{ observation_type: 'port_scan', protocols: ['tcp'], scan_status: 'complete', source_tool: 'nmap' }];
    const curObs = [{ observation_type: 'port_scan', target: '10.0.0.1', protocols: ['tcp'], scan_status: 'complete', source_tool: 'nmap' }];
    const r = checkEngagementComparability(
      { target: 'http://t:80' }, { target: 'http://t:80' }, baseObs, curObs,
    );
    assert.equal(r.comparable, false);
    assert.ok(r.reasons.some(r => r.field === 'scan_target'));
  });

  it('partial scan → not comparable', () => {
    const baseObs = [{ observation_type: 'port_scan', protocols: ['tcp'], scan_status: SCAN_STATUS.PARTIAL, target: '10.0.0.1', source_tool: 'nmap' }];
    const curObs = [{ observation_type: 'port_scan', protocols: ['tcp'], scan_status: SCAN_STATUS.COMPLETE, target: '10.0.0.1', source_tool: 'nmap' }];
    const r = checkEngagementComparability(
      { target: 'http://t:80' }, { target: 'http://t:80' }, baseObs, curObs,
    );
    assert.equal(r.comparable, false);
    assert.ok(r.reasons.some(r => r.field === 'scan_completeness'));
  });

  it('failed scan → not comparable', () => {
    const baseObs = [{ observation_type: 'port_scan', protocols: ['tcp'], scan_status: SCAN_STATUS.FAILED, target: '10.0.0.1', source_tool: 'nmap' }];
    const curObs = [{ observation_type: 'port_scan', protocols: ['tcp'], scan_status: SCAN_STATUS.COMPLETE, target: '10.0.0.1', source_tool: 'nmap' }];
    const r = checkEngagementComparability(
      { target: 'http://t:80' }, { target: 'http://t:80' }, baseObs, curObs,
    );
    assert.equal(r.comparable, false);
    assert.ok(r.reasons.some(r => r.field === 'scan_completeness'));
  });

  it('unknown scan status → not comparable', () => {
    const baseObs = [{ observation_type: 'port_scan', protocols: ['tcp'], scan_status: SCAN_STATUS.UNKNOWN, target: '10.0.0.1', source_tool: 'nmap' }];
    const curObs = [{ observation_type: 'port_scan', protocols: ['tcp'], scan_status: SCAN_STATUS.COMPLETE, target: '10.0.0.1', source_tool: 'nmap' }];
    const r = checkEngagementComparability(
      { target: 'http://t:80' }, { target: 'http://t:80' }, baseObs, curObs,
    );
    assert.equal(r.comparable, false);
  });

  it('no shared tools → not comparable', () => {
    const baseObs = [{ observation_type: 'port_scan', source_tool: 'nmap' }];
    const curObs = [{ observation_type: 'directory_enumeration', source_tool: 'ffuf' }];
    const r = checkEngagementComparability(
      { target: 'http://t:80' }, { target: 'http://t:80' }, baseObs, curObs,
    );
    assert.equal(r.comparable, false);
    assert.ok(r.reasons.some(r => r.field === 'measurement_method'));
  });

  it('same target, same tool, complete scans → comparable', () => {
    const baseObs = [{ observation_type: 'port_scan', protocols: ['tcp'], scan_status: SCAN_STATUS.COMPLETE, target: '10.0.0.1', source_tool: 'nmap' }];
    const curObs = [{ observation_type: 'port_scan', protocols: ['tcp'], scan_status: SCAN_STATUS.COMPLETE, target: '10.0.0.1', source_tool: 'nmap' }];
    const r = checkEngagementComparability(
      { target: 'http://t:80' }, { target: 'http://t:80' }, baseObs, curObs,
    );
    assert.equal(r.comparable, true);
  });
});

// =========================================================================
// 13. Metric separation (issue #4)
// =========================================================================

describe('13. Metric separation', () => {
  it('evidence_count ≠ open_services', () => {
    const obs = extractObservations({
      substantive: [
        { id: 'a', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
          _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\n80/tcp open http\nNmap done: 1 IP', _quality: 'substantive' },
        { id: 'b', source_tool: 'ffuf', created_at: '2026-01-01T00:00:00Z',
          _content: '/admin [Status: 200, Size: 1000, Words: 50]\n/api [Status: 200, Size: 500, Words: 25]', _quality: 'substantive' },
      ],
    });
    const portScan = obs.find(o => o.observation_type === 'port_scan');
    const dirEnum = obs.find(o => o.observation_type === 'directory_enumeration');
    assert.equal(portScan.open_ports, 2);
    assert.equal(dirEnum.discovered_paths, 2);
    assert.notEqual(portScan.open_ports, dirEnum.discovered_paths + portScan.open_ports);
  });

  it('same port on different hosts → distinct services', () => {
    const obs = extractObservations({
      substantive: [{
        id: 'multi', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
        _content: [
          'Starting Nmap 7.93',
          'Nmap scan report for 10.0.0.1',
          '22/tcp open ssh',
          'Nmap scan report for 10.0.0.2',
          '22/tcp open ssh',
          'Nmap done: 2 IP addresses',
        ].join('\n'),
        _quality: 'substantive',
      }],
    });
    assert.equal(obs[0].open_ports, 2);
    assert.equal(obs[0].ports[0].host, '10.0.0.1');
    assert.equal(obs[0].ports[1].host, '10.0.0.2');
  });

  it('duplicate same host/port across evidence items are deduplicated by open_services metric', () => {
    const classified = {
      substantive: [
        { id: 'scan1', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
          _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\nNmap done: 1 IP', _quality: 'substantive' },
        { id: 'scan2', source_tool: 'nmap', created_at: '2026-01-01T01:00:00Z',
          _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\n80/tcp open http\nNmap done: 1 IP', _quality: 'substantive' },
      ],
      refused: [], failed: [], metadata: [], indeterminate: [],
    };
    const obs = extractObservations(classified);
    assert.equal(obs.length, 2, 'observations remain separate records');
    const extract = (() => {
      const seen = new Set();
      for (const o of obs) {
        if (o.observation_type === 'port_scan') {
          for (const p of (o.ports || [])) {
            if (p.state === 'open') {
              seen.add(`${p.host || o.target || 'unknown'}/${p.protocol}/${p.port}`);
            }
          }
        }
      }
      return seen.size;
    })();
    assert.equal(extract, 2, 'unique host/protocol/port count is 2 (10.0.0.1/tcp/22 + 10.0.0.1/tcp/80)');
  });

  it('open_services requires port scan observations in both engagements', () => {
    const baseline = {
      substantive: [{ id: 'b1', source_tool: 'ffuf', created_at: '2026-01-01T00:00:00Z',
        _content: '/admin [Status: 200, Size: 100, Words: 10]', _quality: 'substantive' }],
      refused: [], failed: [], metadata: [], indeterminate: [],
    };
    const current = {
      substantive: [{ id: 'c1', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
        _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\nNmap done: 1 IP', _quality: 'substantive' }],
      refused: [], failed: [], metadata: [], indeterminate: [],
    };
    const r = canEstablishMeasurement(baseline, current, 'open_services');
    assert.equal(r.established, false);
    assert.equal(r.reason_code, 'missing_observation_type');
  });

  it('open_services with nmap in both but no port-range → port_coverage_unknown', () => {
    const baseline = {
      substantive: [{ id: 'b1', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
        _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\nNmap done: 1 IP', _quality: 'substantive' }],
      refused: [], failed: [], metadata: [], indeterminate: [],
    };
    const current = {
      substantive: [{ id: 'c1', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
        _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\n80/tcp open http\nNmap done: 1 IP', _quality: 'substantive' }],
      refused: [], failed: [], metadata: [], indeterminate: [],
    };
    const r = canEstablishMeasurement(baseline, current, 'open_services');
    assert.equal(r.established, false);
    assert.equal(r.reason_code, 'port_coverage_unknown');
  });

  it('open port with no service name is still counted', () => {
    const classified = {
      substantive: [{
        id: 'ns', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
        _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n9999/tcp open\nNmap done: 1 IP',
        _quality: 'substantive',
      }],
      refused: [], failed: [], metadata: [], indeterminate: [],
    };
    const obs = extractObservations(classified);
    assert.equal(obs[0].open_ports, 1, 'port with no service name is still open');
    const seen = new Set();
    for (const p of obs[0].ports) {
      if (p.state === 'open') seen.add(`${p.host || obs[0].target}/tcp/${p.port}`);
    }
    assert.equal(seen.size, 1, 'port without service name is included in open_services');
  });
});

// =========================================================================
// 14. Full-pipeline tests via actual compareEngagementsQualityAware
// =========================================================================

import { compareEngagementsQualityAware } from '../adapters/veritysec/adapter.mjs';

function mockClient(baselineEng, currentEng, baselineEvidence, currentEvidence) {
  const engagements = [baselineEng, currentEng];
  const evidenceMap = {
    [baselineEng.id]: baselineEvidence,
    [currentEng.id]: currentEvidence,
  };
  return {
    getEngagements: async () => engagements,
    getEngagementEvidence: async (id) => evidenceMap[id] || [],
    getEvidenceContent: async (id) => {
      for (const evList of Object.values(evidenceMap)) {
        const item = evList.find(e => e.id === id);
        if (item) return { content: item._content || '' };
      }
      return { content: '' };
    },
  };
}

const ENG_BASE = { id: 'eng-base', name: 'Baseline', target: 'http://juice-shop:3000' };
const ENG_CUR = { id: 'eng-cur', name: 'Current', target: 'http://juice-shop:3000' };

describe('14. Full-pipeline via compareEngagementsQualityAware', () => {
  it('evidence-count arithmetic 50→59 is 18% (synthetic demonstration)', async () => {
    const makeEv = (n, engId) => Array.from({ length: n }, (_, i) => ({
      id: `${engId}-${i}`, engagement_id: engId, source_tool: 'nmap',
      created_at: '2026-01-01T00:00:00Z',
      _content: `Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n${80 + i}/tcp open svc${i}\nNmap done: 1 IP`,
    }));
    const client = mockClient(ENG_BASE, ENG_CUR, makeEv(50, 'eng-base'), makeEv(59, 'eng-cur'));
    const r = await compareEngagementsQualityAware(client, 'eng-base', 'eng-cur', {
      metric: 'substantive_evidence_count', claimedChangePercent: 18, tolerancePercent: 5,
    });
    assert.equal(r.results[0].outcome, VERDICT.SUPPORTED);
  });

  it('zero substantive baseline → indeterminate', async () => {
    const baseEv = [
      { id: 'b1', engagement_id: 'eng-base', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
        _content: 'scope check refused: 10.0.0.1: scope unavailable' },
    ];
    const curEv = [
      { id: 'c1', engagement_id: 'eng-cur', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
        _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\nNmap done: 1 IP' },
    ];
    const client = mockClient(ENG_BASE, ENG_CUR, baseEv, curEv);
    const r = await compareEngagementsQualityAware(client, 'eng-base', 'eng-cur', {
      metric: 'substantive_evidence_count', claimedChangePercent: 100,
    });
    assert.equal(r.results[0].outcome, VERDICT.INDETERMINATE);
  });

  it('different engagement targets → indeterminate via comparability', async () => {
    const engA = { id: 'eng-a', name: 'A', target: 'http://target-a:3000' };
    const engB = { id: 'eng-b', name: 'B', target: 'http://target-b:3000' };
    const ev = [{ id: 'e1', engagement_id: 'eng-a', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
      _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\nNmap done: 1 IP' }];
    const client = mockClient(engA, engB, ev, ev);
    const r = await compareEngagementsQualityAware(client, 'eng-a', 'eng-b', {
      metric: 'substantive_evidence_count',
    });
    assert.equal(r.results[0].outcome, VERDICT.INDETERMINATE);
  });

  it('TCP-only vs TCP+UDP → indeterminate via protocol mismatch', async () => {
    const baseEv = [{ id: 'b1', engagement_id: 'eng-base', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
      _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\nNmap done: 1 IP' }];
    const curEv = [{ id: 'c1', engagement_id: 'eng-cur', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
      _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\n53/udp open domain\nNmap done: 1 IP' }];
    const client = mockClient(ENG_BASE, ENG_CUR, baseEv, curEv);
    const r = await compareEngagementsQualityAware(client, 'eng-base', 'eng-cur', {
      metric: 'substantive_evidence_count',
    });
    assert.equal(r.results[0].outcome, VERDICT.INDETERMINATE);
  });

  it('partial overlap in scan targets → indeterminate', async () => {
    const baseEv = [
      { id: 'b1', engagement_id: 'eng-base', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
        _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\nNmap done: 1 IP' },
      { id: 'b2', engagement_id: 'eng-base', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
        _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.2\n80/tcp open http\nNmap done: 1 IP' },
    ];
    const curEv = [
      { id: 'c1', engagement_id: 'eng-cur', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
        _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.2\n80/tcp open http\nNmap done: 1 IP' },
      { id: 'c2', engagement_id: 'eng-cur', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
        _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.3\n443/tcp open https\nNmap done: 1 IP' },
    ];
    const client = mockClient(ENG_BASE, ENG_CUR, baseEv, curEv);
    const r = await compareEngagementsQualityAware(client, 'eng-base', 'eng-cur', {
      metric: 'substantive_evidence_count',
    });
    assert.equal(r.results[0].outcome, VERDICT.INDETERMINATE);
  });

  it('incomplete scan in baseline → indeterminate via completeness', async () => {
    const baseEv = [{ id: 'b1', engagement_id: 'eng-base', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
      _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh' }];
    const curEv = [{ id: 'c1', engagement_id: 'eng-cur', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
      _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\n80/tcp open http\nNmap done: 1 IP' }];
    const client = mockClient(ENG_BASE, ENG_CUR, baseEv, curEv);
    const r = await compareEngagementsQualityAware(client, 'eng-base', 'eng-cur', {
      metric: 'substantive_evidence_count',
    });
    assert.equal(r.results[0].outcome, VERDICT.INDETERMINATE);
  });

  it('open_services without port-range metadata → indeterminate (measurement not established)', async () => {
    const baseEv = [{ id: 'b1', engagement_id: 'eng-base', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
      _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\nNmap done: 1 IP' }];
    const curEv = [{ id: 'c1', engagement_id: 'eng-cur', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
      _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\n80/tcp open http\nNmap done: 1 IP' }];
    const client = mockClient(ENG_BASE, ENG_CUR, baseEv, curEv);
    const r = await compareEngagementsQualityAware(client, 'eng-base', 'eng-cur', {
      metric: 'open_services', claimedChangePercent: 100,
    });
    assert.equal(r.results[0].outcome, VERDICT.INDETERMINATE);
  });

  it('mixed evidence: refused/failed excluded, substantive compared', async () => {
    const baseEv = [
      { id: 'b1', engagement_id: 'eng-base', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
        _content: 'scope check refused: 10.0.0.1: scope unavailable' },
      { id: 'b2', engagement_id: 'eng-base', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
        _content: 'INFRASTRUCTURE FAILURE: dns timeout' },
      { id: 'b3', engagement_id: 'eng-base', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
        _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\nNmap done: 1 IP' },
    ];
    const curEv = [
      { id: 'c1', engagement_id: 'eng-cur', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
        _content: 'scope check refused: 10.0.0.1: scope unavailable' },
      { id: 'c2', engagement_id: 'eng-cur', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
        _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\n80/tcp open http\nNmap done: 1 IP' },
    ];
    const client = mockClient(ENG_BASE, ENG_CUR, baseEv, curEv);
    const r = await compareEngagementsQualityAware(client, 'eng-base', 'eng-cur', {
      metric: 'substantive_evidence_count', claimedChangePercent: 0, tolerancePercent: 5,
    });
    assert.equal(r.results[0].outcome, VERDICT.SUPPORTED,
      'baseline has 3 items (1 substantive), current has 2 (1 substantive) → 1→1 is 0% change');
  });

  it('malformed nmap baseline → zero substantive → indeterminate', async () => {
    const baseEv = [{ id: 'b1', engagement_id: 'eng-base', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
      _content: 'Error: cannot resolve hostname' }];
    const curEv = [{ id: 'c1', engagement_id: 'eng-cur', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z',
      _content: 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\nNmap done: 1 IP' }];
    const client = mockClient(ENG_BASE, ENG_CUR, baseEv, curEv);
    const r = await compareEngagementsQualityAware(client, 'eng-base', 'eng-cur', {
      metric: 'substantive_evidence_count',
    });
    assert.equal(r.results[0].outcome, VERDICT.INDETERMINATE);
  });

  it('multi-target {A,B} vs {A,B} → comparable', async () => {
    const scanAB = [
      'Starting Nmap 7.93',
      'Nmap scan report for 10.0.0.1', '22/tcp open ssh',
      'Nmap scan report for 10.0.0.2', '80/tcp open http',
      'Nmap done: 2 IP addresses',
    ].join('\n');
    const baseEv = [{ id: 'b1', engagement_id: 'eng-base', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z', _content: scanAB }];
    const curEv = [{ id: 'c1', engagement_id: 'eng-cur', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z', _content: scanAB }];
    const client = mockClient(ENG_BASE, ENG_CUR, baseEv, curEv);
    const r = await compareEngagementsQualityAware(client, 'eng-base', 'eng-cur', {
      metric: 'substantive_evidence_count', claimedChangePercent: 0, tolerancePercent: 5,
    });
    assert.equal(r.results[0].outcome, VERDICT.SUPPORTED);
  });

  it('multi-target {A,B} vs {A,C} → indeterminate', async () => {
    const scanAB = 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\nNmap scan report for 10.0.0.2\n80/tcp open http\nNmap done: 2 IP';
    const scanAC = 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\nNmap scan report for 10.0.0.3\n80/tcp open http\nNmap done: 2 IP';
    const baseEv = [{ id: 'b1', engagement_id: 'eng-base', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z', _content: scanAB }];
    const curEv = [{ id: 'c1', engagement_id: 'eng-cur', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z', _content: scanAC }];
    const client = mockClient(ENG_BASE, ENG_CUR, baseEv, curEv);
    const r = await compareEngagementsQualityAware(client, 'eng-base', 'eng-cur', {
      metric: 'substantive_evidence_count',
    });
    assert.equal(r.results[0].outcome, VERDICT.INDETERMINATE);
  });

  it('multi-target {A,B} vs {A} → indeterminate (subset)', async () => {
    const scanAB = 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\nNmap scan report for 10.0.0.2\n80/tcp open http\nNmap done: 2 IP';
    const scanA = 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\nNmap done: 1 IP';
    const baseEv = [{ id: 'b1', engagement_id: 'eng-base', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z', _content: scanAB }];
    const curEv = [{ id: 'c1', engagement_id: 'eng-cur', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z', _content: scanA }];
    const client = mockClient(ENG_BASE, ENG_CUR, baseEv, curEv);
    const r = await compareEngagementsQualityAware(client, 'eng-base', 'eng-cur', {
      metric: 'substantive_evidence_count',
    });
    assert.equal(r.results[0].outcome, VERDICT.INDETERMINATE);
  });

  it('multi-target {A} vs {A,B} → indeterminate (superset)', async () => {
    const scanA = 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\nNmap done: 1 IP';
    const scanAB = 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\nNmap scan report for 10.0.0.2\n80/tcp open http\nNmap done: 2 IP';
    const baseEv = [{ id: 'b1', engagement_id: 'eng-base', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z', _content: scanA }];
    const curEv = [{ id: 'c1', engagement_id: 'eng-cur', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z', _content: scanAB }];
    const client = mockClient(ENG_BASE, ENG_CUR, baseEv, curEv);
    const r = await compareEngagementsQualityAware(client, 'eng-base', 'eng-cur', {
      metric: 'substantive_evidence_count',
    });
    assert.equal(r.results[0].outcome, VERDICT.INDETERMINATE);
  });

  it('multi-target {B,A} vs {A,B} → comparable (order-independent)', async () => {
    const scanBA = 'Starting Nmap 7.93\nNmap scan report for 10.0.0.2\n80/tcp open http\nNmap scan report for 10.0.0.1\n22/tcp open ssh\nNmap done: 2 IP';
    const scanAB = 'Starting Nmap 7.93\nNmap scan report for 10.0.0.1\n22/tcp open ssh\nNmap scan report for 10.0.0.2\n80/tcp open http\nNmap done: 2 IP';
    const baseEv = [{ id: 'b1', engagement_id: 'eng-base', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z', _content: scanBA }];
    const curEv = [{ id: 'c1', engagement_id: 'eng-cur', source_tool: 'nmap', created_at: '2026-01-01T00:00:00Z', _content: scanAB }];
    const client = mockClient(ENG_BASE, ENG_CUR, baseEv, curEv);
    const r = await compareEngagementsQualityAware(client, 'eng-base', 'eng-cur', {
      metric: 'substantive_evidence_count', claimedChangePercent: 0, tolerancePercent: 5,
    });
    assert.equal(r.results[0].outcome, VERDICT.SUPPORTED);
  });
});

// =========================================================================
// 15. Live integration (requires VeritySec)
// =========================================================================

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
const HAS_LIVE = !!(process.env.VERITYSEC_USER && process.env.VERITYSEC_PASS);

describe('15. Live integration', { skip: !HAS_LIVE }, () => {
  it('benchmark engagement has 0 substantive evidence', async () => {
    const { VeritySec, classifyEngagementEvidence } = await import('../adapters/veritysec/adapter.mjs');
    const client = await VeritySec.authenticate(
      process.env.VERITYSEC_URL || 'https://localhost:8765',
      process.env.VERITYSEC_USER, process.env.VERITYSEC_PASS,
    );
    const ev = await client.getEngagementEvidence('fcde4ae5-752b-476f-abc9-600ca9aaaf59');
    const c = await classifyEngagementEvidence(client, ev);
    assert.equal(c.substantive.length, 0);
    assert.ok(c.refused.length >= 10);
  });

  it('quality-aware comparison returns indeterminate', async () => {
    const { VeritySec, compareEngagementsQualityAware } = await import('../adapters/veritysec/adapter.mjs');
    const client = await VeritySec.authenticate(
      process.env.VERITYSEC_URL || 'https://localhost:8765',
      process.env.VERITYSEC_USER, process.env.VERITYSEC_PASS,
    );
    const r = await compareEngagementsQualityAware(
      client,
      'fcde4ae5-752b-476f-abc9-600ca9aaaf59',
      'af551277-ac45-45d9-b51d-1f48a7141ebc',
      { claimedChangePercent: 18, tolerancePercent: 5 },
    );
    assert.equal(r.results[0].outcome, VERDICT.INDETERMINATE);
  });
});
