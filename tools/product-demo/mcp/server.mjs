#!/usr/bin/env node
/**
 * MCP server for the claim verification engine.
 *
 * Exposes verification capabilities as MCP tools over stdio transport.
 * AI agents discover and invoke these tools through the MCP protocol.
 *
 * Tools:
 *   validate_claim       — Evaluate claims against evidence
 *   adjudicate_claim     — Adjudicate claims given assessments
 *   inspect_evidence     — Check evidence metadata completeness
 *   explain_adjudication — Human-readable explanation of a result
 *   list_audit_history   — Retrieve the server's operation audit log
 *
 * Usage:
 *   node mcp/server.mjs            (stdio transport)
 *
 * Programmatic:
 *   import { createClaimCheckServer } from './mcp/server.mjs';
 *   const { server, auditLog } = createClaimCheckServer();
 *   await server.connect(transport);
 *
 * Environment:
 *   CLAIMCHECK_POLICY — Path to default policy JSON file
 */

import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import {
  validateClaims,
  adjudicateClaims,
  inspectEvidence,
  explainAdjudication,
} from '../lib/engine.mjs';
import {
  ListToolsRequestSchema,
  CallToolRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';

function loadDefaultPolicy() {
  const policyPath = process.env.CLAIMCHECK_POLICY;
  if (!policyPath) return undefined;
  try {
    const raw = readFileSync(resolve(policyPath), 'utf-8');
    return JSON.parse(raw);
  } catch (e) {
    console.error(`Warning: Could not load policy from ${policyPath}: ${e.message}`);
    return undefined;
  }
}

function ensureArray(data) {
  if (!data) return [];
  return Array.isArray(data) ? data : [data];
}

function inputFingerprint(args) {
  return createHash('sha256').update(JSON.stringify(args)).digest('hex').slice(0, 16);
}

const TOOL_DEFINITIONS = [
  {
    name: 'validate_claim',
    description: 'Validate one or more claims against supplied evidence. Returns per-claim assessment results with verdict, evidence freshness, and reason codes.',
    inputSchema: {
      type: 'object',
      required: ['claims', 'evidence'],
      properties: {
        claims: {
          oneOf: [
            { type: 'object', description: 'A single claim' },
            { type: 'array', items: { type: 'object' }, description: 'Array of claims' },
          ],
        },
        evidence: {
          type: 'object',
          description: 'Evidence bundle containing catalog, actionLog, screenshots, etc.',
        },
      },
    },
  },
  {
    name: 'adjudicate_claim',
    description: 'Adjudicate one or more claims given their assessment results. Evaluates evidence eligibility, sufficiency, temporal relevance, and applies aggregation policy. Returns structured adjudication with full audit trail.',
    inputSchema: {
      type: 'object',
      required: ['claims', 'assessments'],
      properties: {
        claims: {
          oneOf: [
            { type: 'object', description: 'A single claim' },
            { type: 'array', items: { type: 'object' }, description: 'Array of claims' },
          ],
        },
        assessments: {
          type: 'array',
          items: { type: 'object' },
          description: 'Array of assessment objects, each with claim_id, outcome, evidence, etc.',
        },
        policy: {
          type: 'object',
          description: 'Optional adjudication policy configuration',
        },
      },
    },
  },
  {
    name: 'inspect_evidence',
    description: 'Check evidence items for metadata completeness. Reports missing required fields, invalid timestamps, and other data quality issues.',
    inputSchema: {
      type: 'object',
      required: ['evidence'],
      properties: {
        evidence: {
          type: 'array',
          items: { type: 'object' },
          description: 'Array of evidence item objects to inspect',
        },
      },
    },
  },
  {
    name: 'explain_adjudication',
    description: 'Produce a human-readable explanation of an adjudication result. Shows outcome, reasoning, evidence considered, what was excluded and why.',
    inputSchema: {
      type: 'object',
      required: ['adjudication'],
      properties: {
        adjudication: {
          type: 'object',
          description: 'An adjudication result object (output of adjudicate_claim)',
        },
      },
    },
  },
  {
    name: 'list_audit_history',
    description: 'Retrieve the audit log of all verification operations performed in this session. Each entry records the tool called, timestamp, input fingerprint, claim IDs involved, and the outcome summary.',
    inputSchema: {
      type: 'object',
      properties: {
        limit: {
          type: 'number',
          description: 'Maximum number of entries to return (default: all)',
        },
        tool: {
          type: 'string',
          description: 'Filter by tool name',
        },
      },
    },
  },
];

/**
 * Create a configured MCP Server instance with audit logging.
 * Does NOT connect a transport — the caller does that.
 */
export function createClaimCheckServer() {
  const { Server } = await_import_cache;

  const auditLog = [];
  const defaultPolicy = loadDefaultPolicy();

  const server = new Server(
    { name: 'claimcheck', version: '2.0.0' },
    { capabilities: { tools: {} } },
  );

  function recordAudit(toolName, args, result, error) {
    const entry = {
      id: `audit_${Date.now()}_${auditLog.length}`,
      timestamp: new Date().toISOString(),
      tool: toolName,
      input_fingerprint: inputFingerprint(args),
      claim_ids: extractClaimIds(args),
      success: !error,
      outcome_summary: error ? `error: ${error}` : summarizeOutcome(toolName, result),
    };
    auditLog.push(entry);
    return entry;
  }

  function extractClaimIds(args) {
    if (args.claims) {
      const claims = ensureArray(args.claims);
      return claims.map(c => c.claim_id).filter(Boolean);
    }
    if (args.adjudication) {
      return [args.adjudication.claim_id].filter(Boolean);
    }
    return [];
  }

  function summarizeOutcome(toolName, result) {
    if (!result) return 'no result';
    switch (toolName) {
      case 'validate_claim':
      case 'adjudicate_claim': {
        if (result.summary) {
          const s = result.summary;
          return `${s.total} claim(s): ${s.supported || 0} supported, ${s.unsupported || 0} unsupported, ${s.indeterminate || 0} indeterminate`;
        }
        return 'completed';
      }
      case 'inspect_evidence':
        return result.summary
          ? `${result.summary.total} items: ${result.summary.valid} valid, ${result.summary.errors} errors`
          : 'completed';
      case 'explain_adjudication':
        return 'explanation generated';
      default:
        return 'completed';
    }
  }

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: TOOL_DEFINITIONS,
  }));

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { name, arguments: args } = request.params;

    try {
      switch (name) {
        case 'validate_claim': {
          const claims = ensureArray(args.claims);
          const result = validateClaims(claims, args.evidence);
          recordAudit(name, args, result, null);
          return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
        }

        case 'adjudicate_claim': {
          const claims = ensureArray(args.claims);
          const assessments = ensureArray(args.assessments);
          const policy = args.policy || defaultPolicy;
          const result = adjudicateClaims(claims, assessments, policy);
          recordAudit(name, args, result, null);
          return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
        }

        case 'inspect_evidence': {
          const evidence = ensureArray(args.evidence);
          const result = inspectEvidence(evidence);
          recordAudit(name, args, result, null);
          return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
        }

        case 'explain_adjudication': {
          const result = explainAdjudication(args.adjudication);
          recordAudit(name, args, result, null);
          return { content: [{ type: 'text', text: result.text }] };
        }

        case 'list_audit_history': {
          let entries = [...auditLog];
          if (args.tool) entries = entries.filter(e => e.tool === args.tool);
          if (args.limit) entries = entries.slice(-args.limit);
          return { content: [{ type: 'text', text: JSON.stringify(entries, null, 2) }] };
        }

        default:
          return {
            content: [{ type: 'text', text: `Unknown tool: ${name}` }],
            isError: true,
          };
      }
    } catch (err) {
      recordAudit(name, args, null, err.message);
      return {
        content: [{ type: 'text', text: `Error: ${err.message}` }],
        isError: true,
      };
    }
  });

  return { server, auditLog };
}

// Cache for the dynamic imports — resolved once on first use
let await_import_cache;

async function loadSdk() {
  const mcpSdk = await import('@modelcontextprotocol/sdk/server/index.js');
  return { Server: mcpSdk.Server };
}

// When run directly as a script, start the stdio server
const isMainModule = process.argv[1] && (
  process.argv[1].endsWith('/mcp/server.mjs') ||
  process.argv[1].endsWith('\\mcp\\server.mjs')
);

await_import_cache = await loadSdk();

if (isMainModule) {
  const { StdioServerTransport } = await import('@modelcontextprotocol/sdk/server/stdio.js');
  const { server } = createClaimCheckServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
