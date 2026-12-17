#!/usr/bin/env node

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyClaim, parseScanAssessment, extractMetric, checkComparability, METRIC_DEFINITIONS } from './adapter.mjs';
import { explainAdjudication } from '../../lib/engine.mjs';

function usage() {
  return `
cybersecurity-verify — Verify metric claims against scan data

USAGE
  node cli.mjs verify   --claim <file> --baseline <file> --current <file>
  node cli.mjs compare  --baseline <file> --current <file> [--metric <name>]
  node cli.mjs extract  --scan <file> --metric <name>
  node cli.mjs metrics

COMMANDS
  verify    Verify a metric claim against baseline and current scans
  compare   Compare two scans without a claim (shows raw metrics)
  extract   Extract a single metric from a scan
  metrics   List available metric definitions

OPTIONS
  --claim     Path to claim JSON file
  --baseline  Path to baseline scan JSON file
  --current   Path to current scan JSON file
  --scan      Path to a single scan JSON file
  --metric    Metric name (default: open_tcp_ports)
  --json      Output raw JSON instead of formatted text
  --help      Show this help
`.trim();
}

function loadJSON(path) {
  return JSON.parse(readFileSync(resolve(path), 'utf-8'));
}

function formatResult(result) {
  const r = result.results[0];
  const lines = [];
  lines.push(`Verdict: ${r.outcome.toUpperCase()}`);
  lines.push(`Reason:  ${r.reason}`);

  if (result.analysis?.change) {
    const c = result.analysis.change;
    lines.push(`Change:  ${c.change_percent?.toFixed(2)}% (${c.direction})`);
  }
  if (result.analysis?.baselineMetric) {
    lines.push(`Baseline: ${result.analysis.baselineMetric.value}`);
    lines.push(`Current:  ${result.analysis.currentMetric.value}`);
  }
  if (result.analysis?.comparability && !result.analysis.comparability.comparable) {
    lines.push(`Incompatible: ${result.analysis.comparability.reasons.map(r => r.message).join('; ')}`);
  }

  lines.push(`Scan IDs: ${result.provenance.baseline_scan_id} → ${result.provenance.current_scan_id}`);

  const explanation = explainAdjudication(r);
  lines.push('');
  lines.push(explanation.text);

  return lines.join('\n');
}

async function main() {
  const args = process.argv.slice(2);
  const command = args[0];

  if (!command || command === '--help' || command === '-h') {
    console.log(usage());
    process.exit(0);
  }

  function getArg(name) {
    const idx = args.indexOf(`--${name}`);
    return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : null;
  }
  const jsonOutput = args.includes('--json');

  if (command === 'metrics') {
    for (const [name, def] of Object.entries(METRIC_DEFINITIONS)) {
      console.log(`${name}: ${def.description}`);
    }
    process.exit(0);
  }

  if (command === 'extract') {
    const scanPath = getArg('scan');
    const metric = getArg('metric') || 'open_tcp_ports';
    if (!scanPath) { console.error('--scan required'); process.exit(1); }

    const scanData = loadJSON(scanPath);
    const parsed = parseScanAssessment(scanData);
    if (!parsed.valid) {
      console.error('Invalid scan:', parsed.errors);
      process.exit(1);
    }
    const result = extractMetric(parsed, metric);
    if (jsonOutput) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(`Metric:  ${metric}`);
      console.log(`Value:   ${result.value}`);
      console.log(`Scan:    ${result.measurement.scan_id}`);
      console.log(`Date:    ${result.measurement.performed_at}`);
    }
    process.exit(0);
  }

  if (command === 'compare') {
    const baselinePath = getArg('baseline');
    const currentPath = getArg('current');
    const metric = getArg('metric') || 'open_tcp_ports';
    if (!baselinePath || !currentPath) { console.error('--baseline and --current required'); process.exit(1); }

    const baselineData = loadJSON(baselinePath);
    const currentData = loadJSON(currentPath);
    const bp = parseScanAssessment(baselineData);
    const cp = parseScanAssessment(currentData);

    const comparability = checkComparability(bp, cp);
    if (!comparability.comparable) {
      console.error('Scans are not comparable:');
      for (const r of comparability.reasons) console.error(`  - ${r.message}`);
      process.exit(1);
    }

    const bm = extractMetric(bp, metric);
    const cm = extractMetric(cp, metric);

    if (jsonOutput) {
      console.log(JSON.stringify({ baseline: bm, current: cm, comparability }, null, 2));
    } else {
      console.log(`Metric:   ${metric}`);
      console.log(`Baseline: ${bm.value} (${bm.measurement.scan_id}, ${bm.measurement.performed_at})`);
      console.log(`Current:  ${cm.value} (${cm.measurement.scan_id}, ${cm.measurement.performed_at})`);
      if (bm.value > 0) {
        const pct = ((cm.value - bm.value) / bm.value * 100).toFixed(2);
        console.log(`Change:   ${pct}%`);
      }
    }
    process.exit(0);
  }

  if (command === 'verify') {
    const claimPath = getArg('claim');
    const baselinePath = getArg('baseline');
    const currentPath = getArg('current');
    if (!claimPath || !baselinePath || !currentPath) {
      console.error('--claim, --baseline, and --current required');
      process.exit(1);
    }

    const claim = loadJSON(claimPath);
    const baselineData = loadJSON(baselinePath);
    const currentData = loadJSON(currentPath);

    const result = verifyClaim(claim, baselineData, currentData);

    if (jsonOutput) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(formatResult(result));
    }

    const outcome = result.results[0].outcome;
    process.exit(outcome === 'supported' || outcome === 'unsupported' ? 0 : 1);
  }

  console.error(`Unknown command: ${command}`);
  console.log(usage());
  process.exit(1);
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1]);
if (isMain) {
  await main();
}
