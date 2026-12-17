#!/usr/bin/env node
/**
 * CLI entry point for the video claim validator.
 *
 * Usage:
 *   node scripts/claim-validator-cli.mjs output/chat-nmap-scan-2026-12-15T04-59-59/ \
 *     --storyboard storyboard-curiosity-hook.json [--judge]
 */

import { fileURLToPath } from 'node:url';
import { resolve, basename } from 'node:path';
import { readdirSync } from 'node:fs';
import { validateProduction, VERDICT, ASSESSOR_TYPE } from './claim-validator.mjs';

const isMain =
  process.argv[1] &&
  fileURLToPath(import.meta.url) === resolve(process.argv[1]);

if (isMain) {
  const args = process.argv.slice(2);
  if (args.length === 0 || args[0].startsWith('-')) {
    console.error('Usage: claim-validator-cli.mjs <recording-dir> [--storyboard <name>] [--judge]');
    process.exit(1);
  }

  const recordingDir = args[0];
  const storyboardFlag = args.indexOf('--storyboard');
  let storyboardName = storyboardFlag >= 0 ? args[storyboardFlag + 1] : null;
  const useJudge = args.includes('--judge');

  if (!storyboardName) {
    const storyboards = readdirSync(recordingDir).filter(f => f.startsWith('storyboard-') && f.endsWith('.json'));
    if (storyboards.length === 0) {
      console.error('No storyboards found in', recordingDir);
      process.exit(1);
    }
    storyboardName = storyboards[0];
    console.log(`Using storyboard: ${storyboardName}`);
  }

  const report = await validateProduction(recordingDir, storyboardName, { judge: useJudge });

  console.log('\n══ Claim Validation Report ══\n');
  console.log(`Storyboard: ${storyboardName}`);
  console.log(`Recording:  ${basename(recordingDir)}`);
  if (report.summary.filter_file) {
    console.log(`Filter:     ${report.summary.filter_file} (SHA-256: ${report.summary.filter_file_hash?.slice(0, 16)}...)`);
  }
  if (report.summary.video_file) {
    console.log(`Video:      ${report.summary.video_file}`);
  }
  console.log(`\nSummary: ${report.summary.total} claims`);
  console.log(`  ✓ Supported:        ${report.summary.supported}`);
  console.log(`  ✗ Unsupported:      ${report.summary.unsupported}`);
  console.log(`  ~ Indeterminate:    ${report.summary.indeterminate}`);
  console.log(`  ? Unverifiable:     ${report.summary.unverifiable}`);
  if (report.summary.frame_verified > 0) {
    console.log(`  🎞 Frame verified:   ${report.summary.frame_verified} (subset of supported)`);
  }
  if (report.summary.by_freshness.stale > 0) {
    console.log(`  ⌛ Stale evidence:   ${report.summary.by_freshness.stale}`);
  }
  if (report.summary.by_freshness.unknown > 0) {
    console.log(`  ❓ Unknown freshness: ${report.summary.by_freshness.unknown}`);
  }
  if (report.summary.by_completeness.partial > 0 || report.summary.by_completeness.minimal > 0) {
    console.log(`  📋 Partial evidence: ${report.summary.by_completeness.partial}, Minimal: ${report.summary.by_completeness.minimal}`);
  }
  if (report.summary.by_method.model_judgment > 0) {
    console.log(`  🤖 Model judged:     ${report.summary.by_method.model_judgment}`);
  }
  if (report.summary.needs_model_judge > 0) {
    console.log(`  ⚠ Needs model judge: ${report.summary.needs_model_judge}${useJudge ? '' : ' (run with --judge)'}`);
  }

  const issues = report.claims.filter(c =>
    c.result.verdict !== VERDICT.SUPPORTED
  );

  if (issues.length > 0) {
    console.log('\n── Issues ──\n');
    for (const issue of issues) {
      const v = issue.result.verdict;
      const src = issue.result.assessor_type;
      const icon = v === VERDICT.UNSUPPORTED ? (src === ASSESSOR_TYPE.MODEL ? '🤖✗' : '✗')
        : v === VERDICT.UNVERIFIABLE ? '?'
        : v === VERDICT.INDETERMINATE ? '~'
        : v === VERDICT.SUPPORTED && src === ASSESSOR_TYPE.MODEL ? '🤖✓'
        : '◐';
      console.log(`${icon} ${issue.claim_id} [${issue.type}]`);
      console.log(`  ${issue.result.reason}`);
      if (issue.result.validator) {
        console.log(`  Validator: ${issue.result.validator.name} v${issue.result.validator.version}`);
      }
      if (issue.classification) {
        const c = issue.classification;
        console.log(`  Classification: ${c.reason} → ${c.strategy}`);
        console.log(`  ${c.detail}`);
      }
      const ma = issue.result.details?.model_assessment || issue.result.model_assessment;
      if (ma) {
        if (ma.confidence !== undefined) {
          console.log(`  Model assessment: ${ma.verdict} (${(ma.confidence * 100).toFixed(0)}% confidence)`);
          console.log(`  Model reasoning: ${ma.reasoning || ma.evidence}`);
          if (ma.input_reference) {
            console.log(`  Input: ${ma.input_reference.screenshot} (SHA-256: ${ma.input_reference.screenshot_sha256?.slice(0, 16)}...)`);
          }
          if (ma.human_review_required) {
            console.log(`  ⚠ Human review required`);
          }
        }
      }
      if (issue.result.checks) {
        for (const c of issue.result.checks.filter(c => !c.pass)) {
          console.log(`    - ${c.check}: ${c.actual || c.reason}`);
        }
      }
    }
  }

  const supported = report.claims.filter(c => c.result.verdict === VERDICT.SUPPORTED);
  if (supported.length > 0) {
    console.log('\n── Supported ──\n');
    for (const s of supported) {
      const frameTag = s.result.checks?.some(c => c.check === 'frame_pixels' && c.pass) ? ' [frame ✓]' : '';
      console.log(`✓ ${s.claim_id} [${s.type.split('.')[1]}] ${s.result.reason.slice(0, 72)}${frameTag}`);
    }
  }

  console.log('');
}
