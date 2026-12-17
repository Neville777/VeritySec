/**
 * VeritySec adapter — connects the claim verification engine to live
 * VeritySec engagement data.
 *
 * Pulls vulnerabilities, evidence, and findings from the VeritySec API,
 * transforms them into structured claims and assessments, and feeds them
 * through the engine for independent verification.
 *
 * The engine never learns about VeritySec's data model — this adapter
 * is the boundary.
 */

import { createHash } from 'node:crypto';
import {
  adjudicateClaims,
  inspectEvidence,
  explainAdjudication,
  VERDICT,
} from '../../lib/engine.mjs';

// Assessment outcome values must match what the adjudicator expects
const OUTCOME = {
  SUPPORTS: VERDICT.SUPPORTED,       // 'supported'
  CONTRADICTS: VERDICT.UNSUPPORTED,   // 'unsupported'
  INDETERMINATE: VERDICT.INDETERMINATE, // 'indeterminate'
};

// ---------------------------------------------------------------------------
// API client
// ---------------------------------------------------------------------------

export class VeritySec {
  #baseUrl;
  #token;

  constructor(baseUrl, token) {
    this.#baseUrl = baseUrl.replace(/\/+$/, '');
    this.#token = token;
  }

  static async authenticate(baseUrl, username, password) {
    const url = `${baseUrl.replace(/\/+$/, '')}/api/auth/login`;
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    if (!res.ok) throw new Error(`Auth failed: ${res.status}`);
    const data = await res.json();
    if (!data.token) throw new Error('No token in auth response');
    return new VeritySec(baseUrl, data.token);
  }

  async #get(path) {
    const res = await fetch(`${this.#baseUrl}${path}`, {
      headers: { Authorization: `Bearer ${this.#token}` },
    });
    if (!res.ok) throw new Error(`API ${path}: ${res.status}`);
    return res.json();
  }

  async getEngagements() {
    const data = await this.#get('/api/engagements');
    return data.engagements || [];
  }

  async getEngagementEvidence(engagementId) {
    const data = await this.#get(`/api/engagements/${engagementId}/evidence`);
    return data.evidence || [];
  }

  async getEngagementFindings(engagementId) {
    const data = await this.#get(`/api/engagements/${engagementId}/findings`);
    return data.findings || [];
  }

  async getEvidenceContent(evidenceId) {
    return this.#get(`/api/evidence/${evidenceId}`);
  }

  async getVulnerabilities(limit = 50) {
    const data = await this.#get(`/api/vulnerabilities?limit=${limit}`);
    return data.vulnerabilities || [];
  }

  async getVulnerability(vulnId) {
    return this.#get(`/api/vulnerabilities/${vulnId}`);
  }

  async getHealth() {
    return this.#get('/api/health');
  }
}

// ---------------------------------------------------------------------------
// Evidence transformer — VeritySec evidence → engine evidence items
// ---------------------------------------------------------------------------

function hashContent(content) {
  return createHash('sha256').update(content).digest('hex');
}

export function transformEvidence(vsEvidence, content) {
  const contentStr = typeof content === 'string' ? content : JSON.stringify(content);
  return {
    evidence_id: vsEvidence.id,
    source_recording_id: vsEvidence.engagement_id,
    captured_at: vsEvidence.created_at,
    source_tool: vsEvidence.source_tool,
    kind: vsEvidence.kind,
    content_hash: vsEvidence.sha256 || hashContent(contentStr),
    content_size_bytes: vsEvidence.size_bytes,
    integrity: 'verified',
    stage: vsEvidence.stage || 'unknown',
    sufficiency: contentStr.length > 10 ? 'sufficient' : 'unknown',
  };
}

// ---------------------------------------------------------------------------
// Evidence quality classifier
// ---------------------------------------------------------------------------

const METADATA_TOOLS = new Set([
  'engagement_stage', 'list_project_facts', 'search_project_facts',
  'upsert_project_fact', 'list_vulnerabilities', 'get_vulnerability',
  'update_vulnerability_status', 'get_tool_execution', 'query_execution_result',
  'create_asset', 'record_vulnerability',
]);

export const EVIDENCE_QUALITY = {
  SUBSTANTIVE:   'substantive',
  REFUSED:       'refused',
  FAILED:        'failed',
  METADATA:      'metadata',
  INDETERMINATE: 'indeterminate',
};

export function classifyEvidenceItem(vsEvidence, contentStr) {
  if (contentStr.includes('scope check refused') || contentStr.includes('scope unavailable'))
    return EVIDENCE_QUALITY.REFUSED;
  if (contentStr.includes('INFRASTRUCTURE FAILURE') ||
      (contentStr.includes('exit status 1') && contentStr.includes('Missing dependency')))
    return EVIDENCE_QUALITY.FAILED;
  if (METADATA_TOOLS.has(vsEvidence.source_tool))
    return EVIDENCE_QUALITY.METADATA;
  if (contentStr.length < 10 ||
      /^(ok|done|success|completed|no results?)\.?\s*$/i.test(contentStr.trim()))
    return EVIDENCE_QUALITY.INDETERMINATE;

  const extracted = tryExtractObservation(vsEvidence.source_tool, contentStr);
  if (!extracted.recognized)
    return EVIDENCE_QUALITY.INDETERMINATE;
  return EVIDENCE_QUALITY.SUBSTANTIVE;
}

export async function classifyEngagementEvidence(client, evidenceItems) {
  const result = {
    substantive: [], refused: [], failed: [], metadata: [], indeterminate: [],
    all: evidenceItems,
  };
  for (const e of evidenceItems) {
    const c = await client.getEvidenceContent(e.id).catch(() => ({ content: '' }));
    const content = c.content || '';
    const quality = classifyEvidenceItem(e, content);
    result[quality].push({ ...e, _content: content, _quality: quality });
  }
  return result;
}

// ---------------------------------------------------------------------------
// Structured observation extraction
// ---------------------------------------------------------------------------

export const SCAN_STATUS = {
  COMPLETE: 'complete',
  PARTIAL:  'partial',
  FAILED:   'failed',
  UNKNOWN:  'unknown',
};

function parseNmapOutput(content) {
  const lines = content.split('\n');

  const startLine = lines.find(l => /^Starting Nmap/.test(l.trim()));
  const completionLine = lines.find(l => /^Nmap done:/.test(l.trim()));
  const hasError = lines.some(l =>
    /^(QUITTING|ERROR|RTTVAR|WARNING:.*giving up)/i.test(l.trim()));

  let scanStatus;
  if (hasError)                            scanStatus = SCAN_STATUS.FAILED;
  else if (completionLine && startLine)    scanStatus = SCAN_STATUS.COMPLETE;
  else if (startLine)                      scanStatus = SCAN_STATUS.PARTIAL;
  else                                     scanStatus = SCAN_STATUS.UNKNOWN;

  const targetBlocks = [...content.matchAll(/Nmap scan report for\s+(?:(\S+)\s+\(([^)]+)\)|(\S+))/g)];
  const targets = targetBlocks.map(m => ({
    hostname: m[1] || null,
    address: m[2] || m[3],
  }));
  const target = targets.length === 1 ? (targets[0].address || targets[0].hostname) : null;

  const portLines = lines.filter(l =>
    /^\d+\/(tcp|udp)\s+(open|closed|filtered)/.test(l.trim())
  );

  let currentTarget = targets.length === 1 ? targets[0].address : null;
  const ports = [];
  for (const line of lines) {
    const reportMatch = line.match(/Nmap scan report for\s+(?:\S+\s+\(([^)]+)\)|(\S+))/);
    if (reportMatch) {
      currentTarget = reportMatch[1] || reportMatch[2];
      continue;
    }
    const m = line.trim().match(/^(\d+)\/(tcp|udp)\s+(\w+)(?:\s+(\S+))?/);
    if (m) {
      ports.push({
        host: currentTarget,
        port: +m[1],
        protocol: m[2],
        state: m[3],
        service: m[4] || null,
      });
    }
  }

  const openPorts = ports.filter(p => p.state === 'open');
  const protocols = new Set(ports.map(p => p.protocol));

  return {
    recognized: startLine != null || portLines.length > 0,
    scan_status: scanStatus,
    target,
    targets,
    multi_target: targets.length > 1,
    all_ports: ports,
    open_ports: openPorts,
    protocols: [...protocols],
    has_tcp: protocols.has('tcp'),
    has_udp: protocols.has('udp'),
  };
}

function parseFfufOutput(content) {
  const lines = content.split('\n')
    .filter(l => l.includes('Status:') && l.includes('Size:'));
  return {
    recognized: lines.length > 0 || /^FUZZ|^\[Status/.test(content.trim()),
    discovered_paths: lines.length,
  };
}

function parseSqlmapOutput(content) {
  const hasParam = /Parameter:\s/.test(content);
  const hasType = /Type:\s/.test(content);
  return { recognized: hasParam || hasType };
}

function parseNiktoOutput(content) {
  const hasFindings = /^\+\s/.test(content.trim()) || /Server:/.test(content);
  return { recognized: hasFindings };
}

export function tryExtractObservation(tool, content) {
  switch (tool) {
    case 'nmap':    return parseNmapOutput(content);
    case 'ffuf':    return parseFfufOutput(content);
    case 'sqlmap':  return parseSqlmapOutput(content);
    case 'nikto':   return parseNiktoOutput(content);
    default:        return { recognized: false };
  }
}

export function extractObservations(classifiedEvidence) {
  const observations = [];
  for (const e of classifiedEvidence.substantive) {
    const obs = {
      evidence_id: e.id,
      source_tool: e.source_tool,
      captured_at: e.created_at,
      quality: EVIDENCE_QUALITY.SUBSTANTIVE,
    };

    if (e.source_tool === 'nmap') {
      const parsed = parseNmapOutput(e._content || '');
      obs.observation_type = 'port_scan';
      obs.scan_status = parsed.scan_status;
      obs.target = parsed.target;
      obs.targets = parsed.targets;
      obs.multi_target = parsed.multi_target;
      obs.open_ports = parsed.open_ports.length;
      obs.ports = parsed.open_ports;
      obs.protocols = parsed.protocols;
    } else if (e.source_tool === 'ffuf') {
      const parsed = parseFfufOutput(e._content || '');
      obs.observation_type = 'directory_enumeration';
      obs.discovered_paths = parsed.discovered_paths;
    } else if (e.source_tool === 'nikto') {
      obs.observation_type = 'web_vulnerability_scan';
    } else if (e.source_tool === 'sqlmap') {
      obs.observation_type = 'sql_injection_test';
    } else {
      obs.observation_type = 'tool_output';
    }
    observations.push(obs);
  }
  return observations;
}

// ---------------------------------------------------------------------------
// Measurement validity — separate from evidence quality
// ---------------------------------------------------------------------------

const MEASUREMENT_OK = { established: true, reason_code: null, reason: null };

export function canEstablishMeasurement(baselineClassified, currentClassified, metric) {
  const baseObs = extractObservations(baselineClassified);
  const curObs = extractObservations(currentClassified);
  switch (metric) {
    case 'discovered_paths': {
      const ok = baseObs.some(o => o.observation_type === 'directory_enumeration')
          && curObs.some(o => o.observation_type === 'directory_enumeration');
      return ok ? MEASUREMENT_OK : {
        established: false,
        reason_code: 'missing_observation_type',
        reason: 'Both assessments must contain directory enumeration observations',
      };
    }
    case 'open_services': {
      const hasBaseScans = baseObs.some(o => o.observation_type === 'port_scan');
      const hasCurScans = curObs.some(o => o.observation_type === 'port_scan');
      if (!hasBaseScans || !hasCurScans) return {
        established: false,
        reason_code: 'missing_observation_type',
        reason: 'Both assessments must contain port scan observations',
      };
      const hasPortCoverage = (obs) => obs
        .filter(o => o.observation_type === 'port_scan')
        .every(o => o.port_range != null);
      if (!hasPortCoverage(baseObs) || !hasPortCoverage(curObs)) return {
        established: false,
        reason_code: 'port_coverage_unknown',
        reason: 'Port-range metadata is missing — cannot establish equivalent scan coverage',
      };
      return MEASUREMENT_OK;
    }
    case 'unique_tools':
    case 'substantive_evidence_count':
      return MEASUREMENT_OK;
    default:
      return {
        established: false,
        reason_code: 'unknown_metric',
        reason: `Unknown metric: ${metric}`,
      };
  }
}

export function checkEngagementComparability(baselineEng, currentEng, baselineObs, currentObs) {
  const reasons = [];

  if (baselineEng.target !== currentEng.target) {
    reasons.push({
      field: 'target',
      message: 'Different engagement targets',
      baseline: baselineEng.target,
      current: currentEng.target,
    });
  }

  const baseScans = baselineObs.filter(o => o.observation_type === 'port_scan');
  const curScans = currentObs.filter(o => o.observation_type === 'port_scan');
  if (baseScans.length > 0 && curScans.length > 0) {
    const baseProto = new Set(baseScans.flatMap(s => s.protocols || []));
    const curProto = new Set(curScans.flatMap(s => s.protocols || []));
    if (baseProto.size !== curProto.size || ![...baseProto].every(p => curProto.has(p))) {
      reasons.push({
        field: 'protocol_coverage',
        message: 'Different protocol coverage (e.g. TCP-only vs TCP+UDP)',
        baseline: [...baseProto],
        current: [...curProto],
      });
    }

    const collectScanTargets = (scans) => {
      const targets = new Set();
      for (const s of scans) {
        if (s.target) targets.add(s.target);
        if (s.targets) {
          for (const t of s.targets) {
            if (t.address) targets.add(t.address);
            else if (t.hostname) targets.add(t.hostname);
          }
        }
      }
      return targets;
    };
    const baseScanTargets = collectScanTargets(baseScans);
    const curScanTargets = collectScanTargets(curScans);
    if (baseScanTargets.size === 0 || curScanTargets.size === 0) {
      reasons.push({
        field: 'scan_target',
        message: 'Missing scan target metadata — cannot establish asset scope equivalence',
        baseline: [...baseScanTargets],
        current: [...curScanTargets],
      });
    } else {
      const baseArr = [...baseScanTargets].sort();
      const curArr = [...curScanTargets].sort();
      const equivalent = baseArr.length === curArr.length && baseArr.every((t, i) => t === curArr[i]);
      if (!equivalent) {
        reasons.push({
          field: 'scan_target',
          message: 'Different asset scopes — targets must be equivalent, not merely overlapping',
          baseline: baseArr,
          current: curArr,
        });
      }
    }

    const baseIncomplete = baseScans.some(s =>
      s.scan_status !== SCAN_STATUS.COMPLETE);
    const curIncomplete = curScans.some(s =>
      s.scan_status !== SCAN_STATUS.COMPLETE);
    if (baseIncomplete || curIncomplete) {
      reasons.push({
        field: 'scan_completeness',
        message: 'One or both scans did not complete successfully',
        baseline_complete: !baseIncomplete,
        current_complete: !curIncomplete,
      });
    }
  }

  const baseTools = new Set(baselineObs.map(o => o.source_tool));
  const curTools = new Set(currentObs.map(o => o.source_tool));
  const sharedTools = [...baseTools].filter(t => curTools.has(t));
  if (baseTools.size > 0 && curTools.size > 0 && sharedTools.length === 0) {
    reasons.push({
      field: 'measurement_method',
      message: 'No shared tools between assessments — measurement methods differ',
      baseline: [...baseTools],
      current: [...curTools],
    });
  }

  return { comparable: reasons.length === 0, reasons };
}

// ---------------------------------------------------------------------------
// Claim builders
// ---------------------------------------------------------------------------

/**
 * Build a "vulnerability exists" claim from a VeritySec vulnerability.
 */
export function buildVulnerabilityExistsClaim(vuln) {
  return {
    claim_id: `vuln_exists_${vuln.id}`,
    claim_type: 'vulnerability.exists',
    text: vuln.title,
    expected: {
      severity: vuln.severity,
      type: vuln.type,
      target: vuln.target,
    },
    validity: {
      scope: 'current_state',
      temporal_comparison: {
        concurrency_tolerance_seconds: 86400, // 24h — vuln checks are daily-fresh
      },
    },
  };
}

/**
 * Build a "vulnerability confirmed" claim — requires validated/confirmed evidence.
 */
export function buildVulnerabilityConfirmedClaim(vuln) {
  return {
    claim_id: `vuln_confirmed_${vuln.id}`,
    claim_type: 'vulnerability.confirmed',
    text: `${vuln.title} is confirmed exploitable`,
    expected: {
      confidence: vuln.confidence,
      status: vuln.status,
      severity: vuln.severity,
    },
    validity: {
      scope: 'current_state',
      temporal_comparison: {
        concurrency_tolerance_seconds: 86400,
      },
    },
  };
}

/**
 * Build a "scan coverage" claim comparing two engagements' evidence counts.
 */
export function buildScanComparisonClaim(baselineEng, currentEng, metric) {
  return {
    claim_id: `scan_comparison_${baselineEng.id}_${currentEng.id}_${metric}`,
    claim_type: 'metric.comparison',
    text: `${metric} changed between engagement ${baselineEng.name} and ${currentEng.name}`,
    expected: {
      metric,
      baseline_engagement: baselineEng.id,
      current_engagement: currentEng.id,
    },
    validity: {
      scope: 'current_state',
      temporal_comparison: {
        concurrency_tolerance_seconds: 86400 * 30, // 30 days — engagements may span weeks
      },
    },
  };
}

// ---------------------------------------------------------------------------
// Assessment builders
// ---------------------------------------------------------------------------

/**
 * Build an assessment for a vulnerability existence claim from VeritySec data.
 */
export function buildVulnExistsAssessment(vuln, evidenceItems, evidenceContents) {
  const evidenceRecords = evidenceItems.map((ev, i) => {
    const content = evidenceContents[i];
    return transformEvidence(ev, content?.content || '');
  });

  const hasSubstantiveEvidence = evidenceRecords.some(e => e.sufficiency === 'sufficient');
  const hasReproSteps = vuln.reproduction_steps && vuln.reproduction_steps.length > 20;
  const hasEvidenceText = vuln.evidence && vuln.evidence.length > 20;

  let outcome;
  if (hasSubstantiveEvidence && hasReproSteps && hasEvidenceText) {
    outcome = OUTCOME.SUPPORTS;
  } else if (hasSubstantiveEvidence || hasEvidenceText) {
    outcome = OUTCOME.SUPPORTS;
  } else {
    outcome = OUTCOME.INDETERMINATE;
  }

  return {
    assessment_id: `assess_vuln_${vuln.id}`,
    claim_id: `vuln_exists_${vuln.id}`,
    assessor: 'veritysec_adapter',
    assessor_type: 'automated',
    outcome,
    captured_at: vuln.updated_at || vuln.created_at,
    evidence: evidenceRecords,
    metadata: {
      vulnerability_id: vuln.id,
      confidence: vuln.confidence,
      status: vuln.status,
      has_reproduction_steps: hasReproSteps,
      has_evidence_text: hasEvidenceText,
      evidence_count: evidenceRecords.length,
    },
  };
}

/**
 * Build an assessment for vulnerability confirmation.
 */
export function buildVulnConfirmedAssessment(vuln, evidenceItems, evidenceContents) {
  const evidenceRecords = evidenceItems.map((ev, i) => {
    const content = evidenceContents[i];
    return transformEvidence(ev, content?.content || '');
  });

  const isConfirmed = vuln.confidence === 'confirmed' || vuln.confidence === 'validated';
  const hasLinkedEvidence = vuln.source_status === 'linked';

  let outcome;
  if (isConfirmed && hasLinkedEvidence && evidenceRecords.length > 0) {
    outcome = OUTCOME.SUPPORTS;
  } else if (vuln.confidence === 'potential') {
    outcome = OUTCOME.INDETERMINATE;
  } else {
    outcome = OUTCOME.INDETERMINATE;
  }

  return {
    assessment_id: `assess_confirmed_${vuln.id}`,
    claim_id: `vuln_confirmed_${vuln.id}`,
    assessor: 'veritysec_adapter',
    assessor_type: 'automated',
    outcome,
    captured_at: vuln.updated_at || vuln.created_at,
    evidence: evidenceRecords,
    metadata: {
      vulnerability_id: vuln.id,
      confidence: vuln.confidence,
      source_status: vuln.source_status,
    },
  };
}

/**
 * Build a scan comparison assessment from two engagements' evidence.
 */
export function buildScanComparisonAssessment(
  baselineEng, currentEng,
  baselineEvidence, currentEvidence,
  baselineContents, currentContents,
  metric, claimedChangePercent, tolerancePercent = 1.0,
) {
  // Transform only evidence items we have content for (sliced subset)
  const baselineItems = baselineEvidence
    .filter((_, i) => i < baselineContents.length)
    .map((ev, i) => transformEvidence(ev, baselineContents[i]?.content || ''));
  const currentItems = currentEvidence
    .filter((_, i) => i < currentContents.length)
    .map((ev, i) => transformEvidence(ev, currentContents[i]?.content || ''));

  const scopeComparable = baselineEng.target === currentEng.target;

  if (!scopeComparable) {
    return {
      assessment_id: `assess_scan_${baselineEng.id}_${currentEng.id}`,
      claim_id: `scan_comparison_${baselineEng.id}_${currentEng.id}_${metric}`,
      assessor: 'veritysec_adapter',
      assessor_type: 'automated',
      outcome: OUTCOME.INDETERMINATE,
      reason_code: 'incomparable_scopes',
      captured_at: new Date().toISOString(),
      evidence: [...baselineItems, ...currentItems],
      metadata: {
        baseline_target: baselineEng.target,
        current_target: currentEng.target,
        reason: 'Different engagement targets — scopes are not comparable',
      },
    };
  }

  const KNOWN_RAW_METRICS = new Set(['evidence_count', 'tool_count', 'finding_coverage']);
  if (!KNOWN_RAW_METRICS.has(metric)) {
    return {
      assessment_id: `assess_scan_${baselineEng.id}_${currentEng.id}`,
      claim_id: `scan_comparison_${baselineEng.id}_${currentEng.id}_${metric}`,
      assessor: 'veritysec_adapter',
      assessor_type: 'automated',
      outcome: OUTCOME.INDETERMINATE,
      reason_code: 'incompatible_measurement',
      captured_at: new Date().toISOString(),
      evidence: [...baselineItems, ...currentItems],
      metadata: {
        metric,
        reason: `Measurement definition "${metric}" is not supported by this comparison`,
      },
    };
  }

  const extract = (evidence) => {
    switch (metric) {
      case 'evidence_count':
        return evidence.length;
      case 'tool_count':
        return new Set(evidence.map(e => e.source_tool)).size;
      case 'finding_coverage':
        return evidence.filter(e => e.sufficiency === 'sufficient').length;
      default:
        return evidence.length;
    }
  };

  const baselineValue = extract(baselineEvidence);
  const currentValue = extract(currentEvidence);

  if (baselineValue === 0) {
    return {
      assessment_id: `assess_scan_${baselineEng.id}_${currentEng.id}`,
      claim_id: `scan_comparison_${baselineEng.id}_${currentEng.id}_${metric}`,
      assessor: 'veritysec_adapter',
      assessor_type: 'automated',
      outcome: OUTCOME.INDETERMINATE,
      reason_code: 'zero_baseline',
      captured_at: new Date().toISOString(),
      evidence: [...baselineItems, ...currentItems],
      metadata: { baseline_value: 0, current_value: currentValue },
    };
  }

  const actualChange = ((currentValue - baselineValue) / baselineValue) * 100;
  const withinTolerance = claimedChangePercent != null
    ? Math.abs(actualChange - claimedChangePercent) <= tolerancePercent
    : true;

  return {
    assessment_id: `assess_scan_${baselineEng.id}_${currentEng.id}`,
    claim_id: `scan_comparison_${baselineEng.id}_${currentEng.id}_${metric}`,
    assessor: 'veritysec_adapter',
    assessor_type: 'automated',
    outcome: withinTolerance ? OUTCOME.SUPPORTS : OUTCOME.CONTRADICTS,
    captured_at: new Date().toISOString(),
    evidence: [...baselineItems, ...currentItems],
    metadata: {
      metric,
      baseline_value: baselineValue,
      current_value: currentValue,
      actual_change_percent: Math.round(actualChange * 100) / 100,
      claimed_change_percent: claimedChangePercent,
      tolerance_percent: tolerancePercent,
      within_tolerance: withinTolerance,
    },
  };
}

// ---------------------------------------------------------------------------
// High-level verification flows
// ---------------------------------------------------------------------------

/**
 * Verify all vulnerabilities from VeritySec.
 * Pulls each vulnerability, fetches its linked evidence, builds claims
 * and assessments, and runs them through the engine.
 */
export async function verifyVulnerabilities(client) {
  const vulns = await client.getVulnerabilities();
  const claims = [];
  const assessments = [];

  // Pre-fetch engagement metadata once
  const engagements = await client.getEngagements();
  const engFindingsCache = new Map();
  for (const eng of engagements) {
    const findings = await client.getEngagementFindings(eng.id);
    engFindingsCache.set(eng.id, findings);
  }

  for (const vuln of vulns) {
    claims.push(buildVulnerabilityExistsClaim(vuln));

    let evidenceItems = [];
    let evidenceContents = [];

    // Find linked engagement evidence
    for (const eng of engagements) {
      const findings = engFindingsCache.get(eng.id) || [];
      if (findings.some(f => f.id === vuln.id || f.title === vuln.title)) {
        evidenceItems = await client.getEngagementEvidence(eng.id);
        evidenceContents = await Promise.all(
          evidenceItems.slice(0, 10).map(ev =>
            client.getEvidenceContent(ev.id).catch(() => ({ content: '' }))
          )
        );
        evidenceItems = evidenceItems.slice(0, 10);
        break;
      }
    }

    // If no engagement evidence, use the vuln's own evidence text as a synthetic item
    if (evidenceItems.length === 0 && vuln.evidence && vuln.evidence.length > 20) {
      evidenceItems = [{
        id: `synth_${vuln.id}`,
        engagement_id: vuln.project_id || 'unknown',
        source_tool: 'vulnerability_record',
        kind: 'vulnerability_evidence',
        sha256: hashContent(vuln.evidence),
        size_bytes: vuln.evidence.length,
        created_at: vuln.created_at,
        stage: 'REPORTING',
      }];
      evidenceContents = [{ content: vuln.evidence }];
    }

    assessments.push(buildVulnExistsAssessment(vuln, evidenceItems, evidenceContents));

    if (vuln.confidence === 'confirmed' || vuln.confidence === 'validated') {
      claims.push(buildVulnerabilityConfirmedClaim(vuln));
      assessments.push(buildVulnConfirmedAssessment(vuln, evidenceItems, evidenceContents));
    }
  }

  return adjudicateClaims(claims, assessments);
}

/**
 * Compare evidence coverage between two engagements.
 */
export async function compareEngagements(client, baselineId, currentId, opts = {}) {
  const { metric = 'evidence_count', claimedChangePercent, tolerancePercent = 1.0 } = opts;

  const engagements = await client.getEngagements();
  const baselineEng = engagements.find(e => e.id === baselineId);
  const currentEng = engagements.find(e => e.id === currentId);

  if (!baselineEng) throw new Error(`Baseline engagement ${baselineId} not found`);
  if (!currentEng) throw new Error(`Current engagement ${currentId} not found`);

  const baselineEvidence = await client.getEngagementEvidence(baselineId);
  const currentEvidence = await client.getEngagementEvidence(currentId);

  const baselineContents = await Promise.all(
    baselineEvidence.slice(0, 15).map(ev =>
      client.getEvidenceContent(ev.id).catch(() => ({ content: '' }))
    )
  );
  const currentContents = await Promise.all(
    currentEvidence.slice(0, 15).map(ev =>
      client.getEvidenceContent(ev.id).catch(() => ({ content: '' }))
    )
  );

  const claim = buildScanComparisonClaim(baselineEng, currentEng, metric);
  const assessment = buildScanComparisonAssessment(
    baselineEng, currentEng,
    baselineEvidence, currentEvidence,
    baselineContents, currentContents,
    metric, claimedChangePercent, tolerancePercent,
  );

  return adjudicateClaims([claim], [assessment]);
}

/**
 * Quality-aware engagement comparison.
 *
 * Unlike compareEngagements (raw counts), this classifies every evidence item
 * and compares only substantive scan/test results, refusing to produce a
 * percentage from a zero-evidence baseline.
 */
export async function compareEngagementsQualityAware(client, baselineId, currentId, opts = {}) {
  const {
    metric = 'substantive_evidence_count',
    claimedChangePercent,
    tolerancePercent = 5.0,
  } = opts;

  const engagements = await client.getEngagements();
  const baselineEng = engagements.find(e => e.id === baselineId);
  const currentEng = engagements.find(e => e.id === currentId);
  if (!baselineEng) throw new Error(`Baseline engagement ${baselineId} not found`);
  if (!currentEng) throw new Error(`Current engagement ${currentId} not found`);

  const baselineEvidence = await client.getEngagementEvidence(baselineId);
  const currentEvidence = await client.getEngagementEvidence(currentId);

  const baselineClassified = await classifyEngagementEvidence(client, baselineEvidence);
  const currentClassified = await classifyEngagementEvidence(client, currentEvidence);

  const baselineObs = extractObservations(baselineClassified);
  const currentObs = extractObservations(currentClassified);

  const scopeComparable = baselineEng.target === currentEng.target;
  const claimId = `quality_comparison_${baselineEng.id}_${currentEng.id}_${metric}`;

  const claim = {
    claim_id: claimId,
    claim_type: 'metric.comparison',
    text: `${metric} changed between engagement ${baselineEng.name} and ${currentEng.name}`,
    expected: { metric, baseline_engagement: baselineEng.id, current_engagement: currentEng.id },
    validity: {
      scope: 'current_state',
      temporal_comparison: { concurrency_tolerance_seconds: 86400 * 30 },
    },
  };

  const allTransformed = [
    ...baselineClassified.substantive.map(e => transformEvidence(e, e._content)),
    ...currentClassified.substantive.map(e => transformEvidence(e, e._content)),
  ];

  const qualityBreakdown = {
    baseline: {
      total: baselineEvidence.length,
      substantive: baselineClassified.substantive.length,
      refused: baselineClassified.refused.length,
      failed: baselineClassified.failed.length,
      metadata: baselineClassified.metadata.length,
      indeterminate: baselineClassified.indeterminate.length,
    },
    current: {
      total: currentEvidence.length,
      substantive: currentClassified.substantive.length,
      refused: currentClassified.refused.length,
      failed: currentClassified.failed.length,
      metadata: currentClassified.metadata.length,
      indeterminate: currentClassified.indeterminate.length,
    },
  };

  // --- Comparability gate (beyond target string) ---
  const comparability = checkEngagementComparability(baselineEng, currentEng, baselineObs, currentObs);
  if (!comparability.comparable) {
    const assessment = {
      assessment_id: `assess_quality_${claimId}`,
      claim_id: claimId,
      assessor: 'veritysec_adapter',
      assessor_type: 'automated',
      outcome: OUTCOME.INDETERMINATE,
      reason_code: 'incomparable_assessments',
      captured_at: new Date().toISOString(),
      evidence: allTransformed,
      metadata: {
        comparability_reasons: comparability.reasons,
        quality_breakdown: qualityBreakdown,
        reason: comparability.reasons.map(r => r.message).join('; '),
      },
    };
    return adjudicateClaims([claim], [assessment]);
  }

  // --- Measurement definition gate ---
  const KNOWN_METRICS = new Set([
    'substantive_evidence_count', 'unique_tools', 'discovered_paths', 'open_services',
  ]);
  if (!KNOWN_METRICS.has(metric)) {
    const assessment = {
      assessment_id: `assess_quality_${claimId}`,
      claim_id: claimId,
      assessor: 'veritysec_adapter',
      assessor_type: 'automated',
      outcome: OUTCOME.INDETERMINATE,
      reason_code: 'incompatible_measurement',
      captured_at: new Date().toISOString(),
      evidence: allTransformed,
      metadata: {
        metric,
        reason: `Measurement definition "${metric}" is not supported by this adapter`,
      },
    };
    return adjudicateClaims([claim], [assessment]);
  }

  // --- Extract metric values ---
  const extract = (classified) => {
    switch (metric) {
      case 'substantive_evidence_count':
        return classified.substantive.length;
      case 'unique_tools':
        return new Set(classified.substantive.map(e => e.source_tool)).size;
      case 'discovered_paths':
        return extractObservations(classified)
          .filter(o => o.observation_type === 'directory_enumeration')
          .reduce((sum, o) => sum + o.discovered_paths, 0);
      case 'open_services': {
        const obs = extractObservations(classified);
        const seen = new Set();
        for (const o of obs) {
          if (o.observation_type === 'port_scan') {
            for (const p of (o.ports || [])) {
              if (p.state === 'open') {
                const host = p.host || o.target || 'unknown';
                seen.add(`${host}/${p.protocol || 'tcp'}/${p.port}`);
              }
            }
          }
        }
        return seen.size;
      }
      default:
        return classified.substantive.length;
    }
  };

  const baselineValue = extract(baselineClassified);
  const currentValue = extract(currentClassified);

  // --- Measurement validity gate (evidence quality != measurement validity) ---
  const measurementCheck = canEstablishMeasurement(baselineClassified, currentClassified, metric);
  if (!measurementCheck.established) {
    const assessment = {
      assessment_id: `assess_quality_${claimId}`,
      claim_id: claimId,
      assessor: 'veritysec_adapter',
      assessor_type: 'automated',
      outcome: OUTCOME.INDETERMINATE,
      reason_code: measurementCheck.reason_code,
      captured_at: new Date().toISOString(),
      evidence: allTransformed,
      metadata: {
        metric,
        baseline_value: baselineValue,
        current_value: currentValue,
        quality_breakdown: qualityBreakdown,
        reason: measurementCheck.reason,
      },
    };
    return adjudicateClaims([claim], [assessment]);
  }

  if (baselineValue === 0) {
    const assessment = {
      assessment_id: `assess_quality_${claimId}`,
      claim_id: claimId,
      assessor: 'veritysec_adapter',
      assessor_type: 'automated',
      outcome: OUTCOME.INDETERMINATE,
      reason_code: 'zero_baseline',
      captured_at: new Date().toISOString(),
      evidence: allTransformed,
      metadata: {
        metric,
        baseline_value: 0,
        current_value: currentValue,
        quality_breakdown: qualityBreakdown,
        baseline_observations: baselineObs,
        current_observations: currentObs,
        reason: `Baseline has zero ${metric} — percentage change is undefined`,
      },
    };
    return adjudicateClaims([claim], [assessment]);
  }

  const actualChange = ((currentValue - baselineValue) / baselineValue) * 100;
  const withinTolerance = claimedChangePercent != null
    ? Math.abs(actualChange - claimedChangePercent) <= tolerancePercent
    : true;

  const assessment = {
    assessment_id: `assess_quality_${claimId}`,
    claim_id: claimId,
    assessor: 'veritysec_adapter',
    assessor_type: 'automated',
    outcome: withinTolerance ? OUTCOME.SUPPORTS : OUTCOME.CONTRADICTS,
    captured_at: new Date().toISOString(),
    evidence: allTransformed,
    metadata: {
      metric,
      baseline_value: baselineValue,
      current_value: currentValue,
      actual_change_percent: Math.round(actualChange * 100) / 100,
      claimed_change_percent: claimedChangePercent,
      tolerance_percent: tolerancePercent,
      within_tolerance: withinTolerance,
      quality_breakdown: qualityBreakdown,
      baseline_observations: baselineObs,
      current_observations: currentObs,
    },
  };

  return adjudicateClaims([claim], [assessment]);
}

/**
 * Verify a specific vulnerability by ID.
 */
export async function verifySingleVulnerability(client, vulnId) {
  const vuln = await client.getVulnerability(vulnId);
  const claims = [
    buildVulnerabilityExistsClaim(vuln),
    buildVulnerabilityConfirmedClaim(vuln),
  ];

  const engagements = await client.getEngagements();
  let evidenceItems = [];
  let evidenceContents = [];

  for (const eng of engagements) {
    const findings = await client.getEngagementFindings(eng.id);
    if (findings.some(f => f.id === vulnId || f.title === vuln.title)) {
      evidenceItems = await client.getEngagementEvidence(eng.id);
      evidenceContents = await Promise.all(
        evidenceItems.slice(0, 10).map(ev =>
          client.getEvidenceContent(ev.id).catch(() => ({ content: '' }))
        )
      );
      evidenceItems = evidenceItems.slice(0, 10);
      break;
    }
  }

  // If no engagement evidence, use the vuln's own evidence text
  if (evidenceItems.length === 0 && vuln.evidence && vuln.evidence.length > 20) {
    evidenceItems = [{
      id: `synth_${vuln.id}`,
      engagement_id: vuln.project_id || 'unknown',
      source_tool: 'vulnerability_record',
      kind: 'vulnerability_evidence',
      sha256: hashContent(vuln.evidence),
      size_bytes: vuln.evidence.length,
      created_at: vuln.created_at,
      stage: 'REPORTING',
    }];
    evidenceContents = [{ content: vuln.evidence }];
  }

  const assessments = [
    buildVulnExistsAssessment(vuln, evidenceItems, evidenceContents),
    buildVulnConfirmedAssessment(vuln, evidenceItems, evidenceContents),
  ];

  const result = adjudicateClaims(claims, assessments);
  result.explanations = result.results.map(r => explainAdjudication(r));

  return result;
}
