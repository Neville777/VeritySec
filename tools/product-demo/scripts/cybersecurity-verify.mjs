#!/usr/bin/env node

/**
 * Cybersecurity Verification Demonstration
 *
 * Proves the shared verification engine can adjudicate real cybersecurity
 * assessment claims. Three scenarios:
 *
 *   1. Supported   — synthetic fixture with a correct 18% claim
 *   2. Contradicted — synthetic fixture with an incorrect claim
 *   3. Indeterminate — real engagement data with zero-evidence baseline
 *
 * Usage:
 *   node scripts/cybersecurity-verify.mjs [--scenario 1|2|3|all] [--json]
 */

import {
  VeritySec,
  transformEvidence,
  classifyEngagementEvidence,
  classifyEvidenceItem,
  extractObservations,
  compareEngagements,
  compareEngagementsQualityAware,
  EVIDENCE_QUALITY,
} from '../adapters/veritysec/adapter.mjs';

import {
  adjudicateClaims,
  explainAdjudication,
  VERDICT,
} from '../lib/engine.mjs';

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const VERITYSEC_URL = process.env.VERITYSEC_URL || 'https://localhost:8765';
const VERITYSEC_USER = process.env.VERITYSEC_USER || 'admin';
const VERITYSEC_PASS = process.env.VERITYSEC_PASS || 'VerityReplay2026!';

const args = process.argv.slice(2);
const jsonOutput = args.includes('--json');
const scenarioArg = args.find((_, i, a) => a[i - 1] === '--scenario') || 'all';

function hr() { if (!jsonOutput) console.log('─'.repeat(72)); }
function heading(text) { if (!jsonOutput) console.log(`\n${'═'.repeat(72)}\n  ${text}\n${'═'.repeat(72)}`); }
function label(key, val) { if (!jsonOutput) console.log(`  ${key.padEnd(28)} ${val}`); }

// -------------------------------------------------------------------------
// Synthetic fixture builder
// -------------------------------------------------------------------------

function buildSyntheticEngagement(id, name, target, evidenceItems) {
  return {
    engagement: { id, name, target, status: 'active' },
    evidence: evidenceItems,
  };
}

function syntheticEvidenceItem(id, tool, content, createdAt) {
  return {
    id,
    engagement_id: 'synthetic',
    source_tool: tool,
    created_at: createdAt || new Date().toISOString(),
    sha256: null,
    _content: content,
    _quality: classifyEvidenceItem({ source_tool: tool }, content),
  };
}

function buildSyntheticFixtures() {
  const baseTarget = 'http://192.168.1.100:3000';
  const baseTime = '2026-11-01T10:00:00Z';
  const currentTime = '2026-11-15T10:00:00Z';

  const baselineEvidence = [];
  for (let i = 0; i < 100; i++) {
    baselineEvidence.push(syntheticEvidenceItem(
      `synth-base-${i}`,
      i < 5 ? 'nmap' : i < 60 ? 'ffuf' : i < 80 ? 'nikto' : 'http-framework-test',
      `Synthetic scan result ${i} — port ${3000 + i} open, service: http`,
      baseTime,
    ));
  }

  const currentEvidence = [];
  for (let i = 0; i < 118; i++) {
    currentEvidence.push(syntheticEvidenceItem(
      `synth-current-${i}`,
      i < 8 ? 'nmap' : i < 75 ? 'ffuf' : i < 95 ? 'nikto' : 'http-framework-test',
      `Synthetic scan result ${i} — endpoint /api/v${i % 5} discovered, status 200`,
      currentTime,
    ));
  }

  return {
    baseline: buildSyntheticEngagement(
      'synth-baseline-001', 'Synthetic Baseline Assessment', baseTarget, baselineEvidence,
    ),
    current: buildSyntheticEngagement(
      'synth-current-001', 'Synthetic Follow-up Assessment', baseTarget, currentEvidence,
    ),
  };
}

// -------------------------------------------------------------------------
// Scenario runners
// -------------------------------------------------------------------------

async function runScenario1(fixtures) {
  heading('SCENARIO 1 — Supported: Evidence count increased by 18%');

  const { baseline, current } = fixtures;
  const baselineCount = baseline.evidence.length;
  const currentCount = current.evidence.length;
  const actualChange = ((currentCount - baselineCount) / baselineCount) * 100;

  if (!jsonOutput) {
    console.log('\n  Source: Synthetic fixture (clearly labelled)');
    label('Baseline engagement', baseline.engagement.name);
    label('Current engagement', current.engagement.name);
    label('Target', baseline.engagement.target);
    label('Baseline evidence', `${baselineCount} items (all substantive)`);
    label('Current evidence', `${currentCount} items (all substantive)`);
    label('Actual change', `${actualChange.toFixed(1)}%`);
    label('Claimed change', '18%');
    label('Tolerance', '±5%');
    hr();
  }

  const baselineObs = baseline.evidence.map(e => ({
    evidence_id: e.id,
    source_tool: e.source_tool,
    quality: EVIDENCE_QUALITY.SUBSTANTIVE,
  }));
  const currentObs = current.evidence.map(e => ({
    evidence_id: e.id,
    source_tool: e.source_tool,
    quality: EVIDENCE_QUALITY.SUBSTANTIVE,
  }));

  const claimId = `quality_comparison_${baseline.engagement.id}_${current.engagement.id}_substantive_evidence_count`;
  const claim = {
    claim_id: claimId,
    claim_type: 'metric.comparison',
    text: `Evidence count increased by 18% between ${baseline.engagement.name} and ${current.engagement.name}`,
    expected: {
      metric: 'substantive_evidence_count',
      baseline_engagement: baseline.engagement.id,
      current_engagement: current.engagement.id,
    },
    validity: {
      scope: 'current_state',
      temporal_comparison: { concurrency_tolerance_seconds: 86400 * 30 },
    },
  };

  const assessment = {
    assessment_id: `assess_${claimId}`,
    claim_id: claimId,
    assessor: 'veritysec_adapter',
    assessor_type: 'automated',
    outcome: Math.abs(actualChange - 18) <= 5 ? VERDICT.SUPPORTED : VERDICT.UNSUPPORTED,
    captured_at: new Date().toISOString(),
    evidence: [
      ...baseline.evidence.map(e => transformEvidence(e, e._content)),
      ...current.evidence.map(e => transformEvidence(e, e._content)),
    ],
    metadata: {
      metric: 'substantive_evidence_count',
      baseline_value: baselineCount,
      current_value: currentCount,
      actual_change_percent: Math.round(actualChange * 100) / 100,
      claimed_change_percent: 18,
      tolerance_percent: 5,
      within_tolerance: Math.abs(actualChange - 18) <= 5,
      fixture: 'synthetic',
      baseline_observations: baselineObs.length,
      current_observations: currentObs.length,
    },
  };

  const result = adjudicateClaims([claim], [assessment]);
  const explanation = explainAdjudication(result.results[0]);

  if (!jsonOutput) {
    console.log('\n  ENGINE ADJUDICATION');
    hr();
    label('Verdict', result.results[0].outcome.toUpperCase());
    label('Reason', result.results[0].reason_code);
    label('Actual %', `${actualChange.toFixed(1)}%`);
    label('Claimed %', '18%');
    label('Within tolerance', assessment.metadata.within_tolerance ? 'YES' : 'NO');
    console.log('\n  Explanation:');
    for (const s of explanation.sections) {
      console.log(`    ${s.heading}: ${s.text.split('\n')[0]}`);
    }
  }

  return { scenario: 1, name: 'Supported', result, assessment, explanation };
}

async function runScenario2(fixtures) {
  heading('SCENARIO 2 — Contradicted: Claimed 50% increase but actual is 18%');

  const { baseline, current } = fixtures;
  const baselineCount = baseline.evidence.length;
  const currentCount = current.evidence.length;
  const actualChange = ((currentCount - baselineCount) / baselineCount) * 100;

  if (!jsonOutput) {
    console.log('\n  Source: Synthetic fixture (clearly labelled)');
    label('Baseline evidence', `${baselineCount} items`);
    label('Current evidence', `${currentCount} items`);
    label('Actual change', `${actualChange.toFixed(1)}%`);
    label('Claimed change', '50% (deliberately wrong)');
    label('Tolerance', '±5%');
    hr();
  }

  const claimId = `quality_comparison_${baseline.engagement.id}_${current.engagement.id}_wrong_claim`;
  const claim = {
    claim_id: claimId,
    claim_type: 'metric.comparison',
    text: `Evidence count increased by 50% between assessments`,
    expected: {
      metric: 'substantive_evidence_count',
      baseline_engagement: baseline.engagement.id,
      current_engagement: current.engagement.id,
    },
    validity: {
      scope: 'current_state',
      temporal_comparison: { concurrency_tolerance_seconds: 86400 * 30 },
    },
  };

  const assessment = {
    assessment_id: `assess_${claimId}`,
    claim_id: claimId,
    assessor: 'veritysec_adapter',
    assessor_type: 'automated',
    outcome: Math.abs(actualChange - 50) <= 5 ? VERDICT.SUPPORTED : VERDICT.UNSUPPORTED,
    captured_at: new Date().toISOString(),
    evidence: [
      ...baseline.evidence.map(e => transformEvidence(e, e._content)),
      ...current.evidence.map(e => transformEvidence(e, e._content)),
    ],
    metadata: {
      metric: 'substantive_evidence_count',
      baseline_value: baselineCount,
      current_value: currentCount,
      actual_change_percent: Math.round(actualChange * 100) / 100,
      claimed_change_percent: 50,
      tolerance_percent: 5,
      within_tolerance: Math.abs(actualChange - 50) <= 5,
      fixture: 'synthetic',
    },
  };

  const result = adjudicateClaims([claim], [assessment]);
  const explanation = explainAdjudication(result.results[0]);

  if (!jsonOutput) {
    console.log('\n  ENGINE ADJUDICATION');
    hr();
    label('Verdict', result.results[0].outcome.toUpperCase());
    label('Reason', result.results[0].reason_code);
    label('Actual %', `${actualChange.toFixed(1)}%`);
    label('Claimed %', '50%');
    label('Gap', `${Math.abs(actualChange - 50).toFixed(1)}% (exceeds ±5% tolerance)`);
  }

  return { scenario: 2, name: 'Contradicted', result, assessment, explanation };
}

async function runScenario3() {
  heading('SCENARIO 3 — Indeterminate: Real data, zero-evidence baseline');

  let client;
  try {
    client = await VeritySec.authenticate(VERITYSEC_URL, VERITYSEC_USER, VERITYSEC_PASS);
  } catch (err) {
    console.error('  Cannot connect to VeritySec:', err.message);
    console.error('  Skipping real-data scenario.');
    return { scenario: 3, name: 'Indeterminate', skipped: true, error: err.message };
  }

  const benchmarkId = 'fcde4ae5-752b-476f-abc9-600ca9aaaf59';
  const evidence2Id = 'af551277-ac45-45d9-b51d-1f48a7141ebc';

  const engagements = await client.getEngagements();
  const benchmarkEng = engagements.find(e => e.id === benchmarkId);
  const evidence2Eng = engagements.find(e => e.id === evidence2Id);

  if (!benchmarkEng || !evidence2Eng) {
    console.error('  Required engagements not found.');
    return { scenario: 3, name: 'Indeterminate', skipped: true, error: 'Missing engagements' };
  }

  if (!jsonOutput) {
    console.log('\n  Source: Real VeritySec engagement data');
    label('Baseline', `${benchmarkEng.name} (${benchmarkEng.id.substring(0, 8)}...)`);
    label('Current', `${evidence2Eng.name} (${evidence2Eng.id.substring(0, 8)}...)`);
    label('Target', benchmarkEng.target);
    label('Same target', String(benchmarkEng.target === evidence2Eng.target));
  }

  const benchmarkEvidence = await client.getEngagementEvidence(benchmarkId);
  const evidence2Evidence = await client.getEngagementEvidence(evidence2Id);

  const benchmarkClassified = await classifyEngagementEvidence(client, benchmarkEvidence);
  const evidence2Classified = await classifyEngagementEvidence(client, evidence2Evidence);

  if (!jsonOutput) {
    hr();
    console.log('\n  EVIDENCE QUALITY BREAKDOWN');
    console.log(`  ${'Category'.padEnd(20)} ${'Benchmark'.padEnd(12)} ${'Evidence 2'.padEnd(12)}`);
    console.log(`  ${'─'.repeat(44)}`);
    console.log(`  ${'Total'.padEnd(20)} ${String(benchmarkEvidence.length).padEnd(12)} ${evidence2Evidence.length}`);
    console.log(`  ${'Substantive'.padEnd(20)} ${String(benchmarkClassified.substantive.length).padEnd(12)} ${evidence2Classified.substantive.length}`);
    console.log(`  ${'Scope refused'.padEnd(20)} ${String(benchmarkClassified.refused.length).padEnd(12)} ${evidence2Classified.refused.length}`);
    console.log(`  ${'Infra failed'.padEnd(20)} ${String(benchmarkClassified.failed.length).padEnd(12)} ${evidence2Classified.failed.length}`);
    console.log(`  ${'Metadata'.padEnd(20)} ${String(benchmarkClassified.metadata.length).padEnd(12)} ${evidence2Classified.metadata.length}`);
  }

  const benchmarkObs = extractObservations(benchmarkClassified);
  const evidence2Obs = extractObservations(evidence2Classified);

  if (!jsonOutput) {
    console.log('\n  EXTRACTED OBSERVATIONS');
    console.log(`  Baseline: ${benchmarkObs.length} observations`);
    for (const o of benchmarkObs) {
      console.log(`    [${o.source_tool}] ${o.observation_type}`);
    }
    console.log(`  Current: ${evidence2Obs.length} observations`);
    for (const o of evidence2Obs) {
      const detail = o.open_ports != null ? `${o.open_ports} ports` :
        o.discovered_paths != null ? `${o.discovered_paths} paths` : '';
      console.log(`    [${o.source_tool}] ${o.observation_type}${detail ? ': ' + detail : ''}`);
    }
  }

  // Run quality-aware comparison
  const result = await compareEngagementsQualityAware(client, benchmarkId, evidence2Id, {
    metric: 'substantive_evidence_count',
    claimedChangePercent: 18,
    tolerancePercent: 5,
  });

  const r = result.results[0];
  const explanation = explainAdjudication(r);

  if (!jsonOutput) {
    hr();
    console.log('\n  ENGINE ADJUDICATION');
    hr();
    label('Verdict', r.outcome.toUpperCase());
    label('Reason code', r.reason_code);
    label('Reason', r.reason);
    if (r.adjudication?.evidence_alignment?.[0]?.evidence_results) {
      const eResults = r.adjudication.evidence_alignment[0].evidence_results;
      label('Evidence items assessed', String(eResults.length));
    }

    // Show the metadata from the assessment
    const assessments = result.results[0].input_assessments || [];
    for (const a of assessments) {
      if (a.metadata) {
        console.log('\n  Assessment metadata:');
        label('Metric', a.metadata.metric || '—');
        label('Baseline value', String(a.metadata.baseline_value));
        label('Current value', String(a.metadata.current_value));
        if (a.metadata.quality_breakdown) {
          const qb = a.metadata.quality_breakdown;
          label('Baseline quality', `${qb.baseline.substantive} substantive / ${qb.baseline.refused} refused / ${qb.baseline.failed} failed / ${qb.baseline.metadata} metadata`);
          label('Current quality', `${qb.current.substantive} substantive / ${qb.current.refused} refused / ${qb.current.failed} failed / ${qb.current.metadata} metadata`);
        }
        label('Reason', a.metadata.reason || '—');
      }
    }
  }

  // Also show what the naive comparison would have said
  if (!jsonOutput) {
    console.log('\n  COMPARISON: Naive vs Quality-Aware');
    hr();
    const naiveChange = ((evidence2Evidence.length - benchmarkEvidence.length) / benchmarkEvidence.length * 100).toFixed(1);
    label('Naive evidence_count', `${benchmarkEvidence.length} → ${evidence2Evidence.length} = +${naiveChange}%`);
    label('Naive verdict would be', Math.abs(parseFloat(naiveChange) - 18) <= 5 ? 'SUPPORTED (wrong!)' : 'UNSUPPORTED');
    label('Quality-aware verdict', r.outcome.toUpperCase());
    label('Quality-aware reason', 'Baseline has 0 substantive evidence — cannot compute %');
  }

  return { scenario: 3, name: 'Indeterminate', result, explanation, benchmarkClassified, evidence2Classified };
}

// -------------------------------------------------------------------------
// Main
// -------------------------------------------------------------------------

async function main() {
  if (!jsonOutput) {
    console.log('\n  CYBERSECURITY VERIFICATION DEMONSTRATION');
    console.log('  Shared verification engine × VeritySec assessment data');
    console.log(`  ${new Date().toISOString()}`);
  }

  const fixtures = buildSyntheticFixtures();
  const results = [];

  if (scenarioArg === 'all' || scenarioArg === '1') {
    results.push(await runScenario1(fixtures));
  }
  if (scenarioArg === 'all' || scenarioArg === '2') {
    results.push(await runScenario2(fixtures));
  }
  if (scenarioArg === 'all' || scenarioArg === '3') {
    results.push(await runScenario3());
  }

  if (!jsonOutput) {
    heading('SUMMARY');
    for (const r of results) {
      if (r.skipped) {
        console.log(`  Scenario ${r.scenario} (${r.name}): SKIPPED — ${r.error}`);
        continue;
      }
      const verdict = r.result.results[0].outcome.toUpperCase();
      const expected = r.name.toUpperCase();
      const match = (
        (r.name === 'Supported' && verdict === 'SUPPORTED') ||
        (r.name === 'Contradicted' && verdict === 'UNSUPPORTED') ||
        (r.name === 'Indeterminate' && verdict === 'INDETERMINATE')
      );
      console.log(`  Scenario ${r.scenario} (${r.name}): ${verdict} ${match ? '✓' : '✗ UNEXPECTED'}`);
    }
    console.log();
  }

  if (jsonOutput) {
    console.log(JSON.stringify(results.map(r => ({
      scenario: r.scenario,
      name: r.name,
      skipped: r.skipped || false,
      verdict: r.skipped ? null : r.result.results[0].outcome,
      expected: r.name.toLowerCase(),
      match: r.skipped ? false : (
        (r.name === 'Supported' && r.result.results[0].outcome === VERDICT.SUPPORTED) ||
        (r.name === 'Contradicted' && r.result.results[0].outcome === VERDICT.UNSUPPORTED) ||
        (r.name === 'Indeterminate' && r.result.results[0].outcome === VERDICT.INDETERMINATE)
      ),
      metadata: r.skipped ? null : r.result.results[0].adjudication,
    })), null, 2));
  }
}

main().catch(err => {
  console.error('Fatal:', err.message);
  process.exit(1);
});
