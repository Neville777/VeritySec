#!/usr/bin/env node
/**
 * claimcheck — CLI for the claim verification engine.
 *
 * Commands:
 *   validate    — Validate claims against evidence
 *   adjudicate  — Adjudicate claims given assessments
 *   inspect     — Check evidence metadata completeness
 *   explain     — Human-readable explanation of an adjudication
 *
 * Usage:
 *   claimcheck validate   --claims claims.json --evidence evidence.json [--output out.json]
 *   claimcheck adjudicate --claims claims.json --assessments assessments.json [--policy policy.json] [--output out.json]
 *   claimcheck inspect    --evidence evidence.json [--output out.json]
 *   claimcheck explain    --adjudication result.json [--output out.txt]
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { resolve } from 'node:path';
import {
  validateClaims,
  adjudicateClaims,
  inspectEvidence,
  explainAdjudication,
} from '../lib/engine.mjs';

const COMMANDS = ['validate', 'adjudicate', 'inspect', 'explain', 'help'];

function readJSON(filePath) {
  const abs = resolve(filePath);
  const raw = readFileSync(abs, 'utf-8');
  return JSON.parse(raw);
}

function readStdin() {
  return new Promise((resolve, reject) => {
    const chunks = [];
    process.stdin.setEncoding('utf-8');
    process.stdin.on('data', chunk => chunks.push(chunk));
    process.stdin.on('end', () => {
      try {
        resolve(JSON.parse(chunks.join('')));
      } catch (e) {
        reject(new Error(`Invalid JSON on stdin: ${e.message}`));
      }
    });
    process.stdin.on('error', reject);
  });
}

function outputResult(result, outputPath, asText = false) {
  const content = asText && typeof result === 'string'
    ? result
    : JSON.stringify(result, null, 2);

  if (outputPath) {
    writeFileSync(resolve(outputPath), content, 'utf-8');
    process.stderr.write(`Written to ${outputPath}\n`);
  } else {
    process.stdout.write(content + '\n');
  }
}

function ensureArray(data) {
  return Array.isArray(data) ? data : [data];
}

function printUsage() {
  const usage = `
claimcheck — Claim verification engine CLI

Commands:
  validate     Validate claims against evidence
  adjudicate   Adjudicate claims given assessments
  inspect      Check evidence metadata completeness
  explain      Human-readable explanation of an adjudication
  help         Show this help

Options:
  --claims <file>         Claims JSON file (array or single object)
  --evidence <file>       Evidence JSON file (array or bundle)
  --assessments <file>    Assessments JSON file (array)
  --adjudication <file>   Adjudication result JSON file
  --policy <file>         Adjudication policy JSON file (adjudicate only)
  --output <file>         Output file (default: stdout)

Exit codes:
  0  Definitive result (all supported or all unsupported)
  1  Indeterminate result, error, or mixed outcomes
`.trim();
  console.log(usage);
}

async function main() {
  const args = process.argv.slice(2);
  const command = args[0];

  if (!command || command === 'help' || command === '--help' || command === '-h') {
    printUsage();
    process.exit(0);
  }

  if (!COMMANDS.includes(command)) {
    process.stderr.write(`Unknown command: ${command}\nRun 'claimcheck help' for usage.\n`);
    process.exit(1);
  }

  const optionArgs = args.slice(1);
  const { values } = parseArgs({
    args: optionArgs,
    options: {
      claims: { type: 'string' },
      evidence: { type: 'string' },
      assessments: { type: 'string' },
      adjudication: { type: 'string' },
      policy: { type: 'string' },
      output: { type: 'string' },
    },
    strict: false,
  });

  try {
    switch (command) {
      case 'validate': {
        if (!values.claims) {
          process.stderr.write('Error: --claims is required for validate\n');
          process.exit(1);
        }
        if (!values.evidence) {
          process.stderr.write('Error: --evidence is required for validate\n');
          process.exit(1);
        }
        const claims = ensureArray(readJSON(values.claims));
        const evidence = readJSON(values.evidence);
        const result = validateClaims(claims, evidence);
        outputResult(result, values.output);
        const allDefinitive = result.results.every(r =>
          r.outcome === 'supported' || r.outcome === 'unsupported'
        );
        process.exit(allDefinitive ? 0 : 1);
        break;
      }

      case 'adjudicate': {
        if (!values.claims) {
          process.stderr.write('Error: --claims is required for adjudicate\n');
          process.exit(1);
        }
        if (!values.assessments) {
          process.stderr.write('Error: --assessments is required for adjudicate\n');
          process.exit(1);
        }
        const claims = ensureArray(readJSON(values.claims));
        const assessments = ensureArray(readJSON(values.assessments));
        const policy = values.policy ? readJSON(values.policy) : undefined;
        const result = adjudicateClaims(claims, assessments, policy);
        outputResult(result, values.output);
        const allDefinitive = result.results.every(r =>
          r.outcome === 'supported' || r.outcome === 'unsupported'
        );
        process.exit(allDefinitive ? 0 : 1);
        break;
      }

      case 'inspect': {
        if (!values.evidence) {
          process.stderr.write('Error: --evidence is required for inspect\n');
          process.exit(1);
        }
        const evidence = ensureArray(readJSON(values.evidence));
        const result = inspectEvidence(evidence);
        outputResult(result, values.output);
        process.exit(result.summary.errors > 0 ? 1 : 0);
        break;
      }

      case 'explain': {
        if (!values.adjudication) {
          process.stderr.write('Error: --adjudication is required for explain\n');
          process.exit(1);
        }
        const adjResult = readJSON(values.adjudication);
        const result = explainAdjudication(adjResult);
        outputResult(result.text, values.output, true);
        process.exit(0);
        break;
      }
    }
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(1);
  }
}

main();
