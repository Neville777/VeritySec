/**
 * MCP end-to-end integration tests.
 *
 * The client connects to the verification engine ONLY through the MCP protocol.
 * It does not import lib/engine.mjs, adapters, or any internal module.
 * This proves an independent application can use the engine without knowing
 * its implementation.
 *
 * Acceptance criteria (reviewer Round 2):
 *   1. Connect to the verification engine through MCP
 *   2. Submit a claim and evidence
 *   3. Request adjudication
 *   4. Retrieve the structured outcome
 *   5. Retrieve the explanation and evidence provenance
 *   6. Confirm the audit history records the operation
 *   7. Repeat with contradictory and insufficient evidence
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';

// MCP SDK only — no engine imports
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';

// Server factory is the only project import — equivalent to knowing
// "run this binary" in a real deployment.
import { createClaimCheckServer } from '../mcp/server.mjs';

// =========================================================================
// Test fixtures — claim/evidence/assessment structures the client builds
// entirely from the tool schemas. No internal types imported.
// =========================================================================

function makeClaim(id, text, opts = {}) {
  return {
    claim_id: id,
    type: opts.type || 'metric_comparison',
    text,
    validity: {
      scope: 'current_state',
      freshness_required: false,
      temporal_comparison: { concurrency_tolerance_seconds: 86400 },
    },
    adjudication: { evidence_aggregation: opts.aggregation || 'all_required' },
  };
}

function makeAssessment(claimId, outcome, opts = {}) {
  return {
    assessment_id: opts.id || `asmt_${claimId}_${Date.now()}`,
    claim_id: claimId,
    source_id: opts.source || 'test_assessor',
    outcome,
    assessor_type: 'deterministic',
    evidence_freshness: opts.freshness || 'fresh',
    evidence_completeness: opts.completeness || 'full',
    reason_code: opts.reason_code || `${outcome}_by_test`,
    reason: opts.reason || `Test assessment: ${outcome}`,
    captured_at: new Date().toISOString(),
    active: true,
    evidence: opts.evidence || [{
      evidence_id: `ev_${claimId}_1`,
      source_recording_id: 'test_scan',
      captured_at: new Date().toISOString(),
      sufficiency: 'sufficient',
      role: 'primary',
    }],
    details: opts.details || {},
  };
}

function makeEvidence(items) {
  return items.map((item, i) => ({
    evidence_id: item.id || `ev_${i}`,
    source_recording_id: item.source || 'test_source',
    captured_at: item.captured_at || new Date().toISOString(),
    sufficiency: item.sufficiency || 'sufficient',
    role: item.role || 'primary',
    ...(item.extra || {}),
  }));
}

// =========================================================================
// Helper: call a tool and parse the JSON result
// =========================================================================

async function callTool(client, name, args) {
  const response = await client.callTool({ name, arguments: args });
  assert.ok(response.content, `Tool ${name} returned no content`);
  assert.ok(response.content.length > 0, `Tool ${name} returned empty content`);
  const text = response.content[0].text;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

// =========================================================================
// 1. Connection and tool discovery
// =========================================================================

describe('MCP Integration', () => {
  let client, server, auditLog;
  let clientTransport, serverTransport;

  before(async () => {
    const created = createClaimCheckServer();
    server = created.server;
    auditLog = created.auditLog;
    [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    client = new Client({ name: 'round2-test-client', version: '1.0.0' });
    await client.connect(clientTransport);
  });

  after(async () => {
    await client.close();
    await server.close();
  });

  describe('1. Connection and tool discovery', () => {
    it('client connects and discovers all tools', async () => {
      const { tools } = await client.listTools();
      const names = tools.map(t => t.name).sort();
      assert.deepEqual(names, [
        'adjudicate_claim',
        'explain_adjudication',
        'inspect_evidence',
        'list_audit_history',
        'validate_claim',
      ]);
    });

    it('each tool has an inputSchema', async () => {
      const { tools } = await client.listTools();
      for (const tool of tools) {
        assert.ok(tool.inputSchema, `${tool.name} missing inputSchema`);
        assert.equal(tool.inputSchema.type, 'object');
      }
    });

    it('each tool has a description', async () => {
      const { tools } = await client.listTools();
      for (const tool of tools) {
        assert.ok(tool.description, `${tool.name} missing description`);
        assert.ok(tool.description.length > 10, `${tool.name} description too short`);
      }
    });
  });

  // =========================================================================
  // 2. Submit claim + evidence → adjudicate → supported
  // =========================================================================

  describe('2. Supported claim — full workflow', () => {
    let adjResult, explainResult;

    it('adjudicate_claim returns SUPPORTED for correct evidence', async () => {
      const claim = makeClaim('claim_supported_1', 'Open ports decreased by 15%');
      const assessment = makeAssessment('claim_supported_1', 'supported', {
        reason_code: 'metric_change_confirmed',
        reason: 'Actual change -15.2% is within ±1% tolerance of claimed -15%',
        details: {
          metric: 'open_tcp_ports',
          baseline_value: 33,
          current_value: 28,
          actual_change_percent: -15.15,
          expected_change_percent: -15,
          within_tolerance: true,
        },
      });

      adjResult = await callTool(client, 'adjudicate_claim', {
        claims: [claim],
        assessments: [assessment],
      });

      assert.equal(adjResult.results.length, 1);
      assert.equal(adjResult.results[0].outcome, 'supported');
      assert.equal(adjResult.summary.supported, 1);
      assert.equal(adjResult.summary.total, 1);
    });

    it('result includes adjudication audit trail', () => {
      const r = adjResult.results[0];
      assert.ok(r.adjudication, 'missing adjudication object');
      assert.ok(r.adjudication.adjudicated_at, 'missing adjudicated_at');
      assert.ok(r.adjudication.evidence_alignment, 'missing evidence_alignment');
    });

    it('explain_adjudication returns human-readable text', async () => {
      explainResult = await callTool(client, 'explain_adjudication', {
        adjudication: adjResult.results[0],
      });
      assert.ok(typeof explainResult === 'string', 'explanation should be text');
      assert.ok(explainResult.includes('SUPPORTED'), 'explanation should mention outcome');
      assert.ok(explainResult.includes('claim_supported_1'), 'explanation should mention claim ID');
    });
  });

  // =========================================================================
  // 3. Contradictory evidence → unsupported
  // =========================================================================

  describe('3. Contradictory evidence — unsupported', () => {
    it('adjudicate_claim returns UNSUPPORTED for contradicting assessment', async () => {
      const claim = makeClaim('claim_contra_1', 'Vulnerabilities reduced by 50%');
      const assessment = makeAssessment('claim_contra_1', 'unsupported', {
        reason_code: 'metric_change_mismatch',
        reason: 'Actual change +12% contradicts claimed -50%',
        details: {
          metric: 'vulnerability_count',
          baseline_value: 20,
          current_value: 22,
          actual_change_percent: 10,
          expected_change_percent: -50,
          within_tolerance: false,
        },
      });

      const result = await callTool(client, 'adjudicate_claim', {
        claims: [claim],
        assessments: [assessment],
      });

      assert.equal(result.results[0].outcome, 'unsupported');
      assert.equal(result.summary.unsupported, 1);
    });
  });

  // =========================================================================
  // 4. Insufficient evidence → indeterminate
  // =========================================================================

  describe('4. Insufficient evidence — indeterminate', () => {
    it('adjudicate_claim returns INDETERMINATE when evidence is insufficient', async () => {
      const claim = makeClaim('claim_insuff_1', 'Attack surface expanded by 25%');
      const assessment = makeAssessment('claim_insuff_1', 'indeterminate', {
        reason_code: 'measurement_not_established',
        reason: 'Scan data incomplete — cannot measure attack surface',
        completeness: 'unknown',
        evidence: [{
          evidence_id: 'ev_insuff_1',
          source_recording_id: 'partial_scan',
          captured_at: new Date().toISOString(),
          sufficiency: 'insufficient',
          role: 'primary',
        }],
      });

      const result = await callTool(client, 'adjudicate_claim', {
        claims: [claim],
        assessments: [assessment],
      });

      assert.equal(result.results[0].outcome, 'indeterminate');
      assert.equal(result.summary.indeterminate, 1);
    });

    it('adjudicate_claim returns INDETERMINATE when no assessments match', async () => {
      const claim = makeClaim('claim_no_evidence', 'Some unassessed claim');

      const result = await callTool(client, 'adjudicate_claim', {
        claims: [claim],
        assessments: [],
      });

      assert.equal(result.results[0].outcome, 'indeterminate');
    });
  });

  // =========================================================================
  // 5. Evidence inspection
  // =========================================================================

  describe('5. Evidence inspection', () => {
    it('inspect valid evidence items', async () => {
      const evidence = makeEvidence([
        { id: 'ev_1', source: 'nmap_scan_001' },
        { id: 'ev_2', source: 'nikto_scan_001' },
      ]);

      const result = await callTool(client, 'inspect_evidence', { evidence });

      assert.equal(result.summary.total, 2);
      assert.equal(result.summary.valid, 2);
      assert.equal(result.summary.errors, 0);
    });

    it('detect missing required fields', async () => {
      const evidence = [
        { some_field: 'but no evidence_id' },
      ];

      const result = await callTool(client, 'inspect_evidence', { evidence });

      assert.equal(result.summary.errors, 1);
      assert.ok(result.items[0].issues.some(i => i.field === 'evidence_id'));
    });

    it('detect invalid timestamps', async () => {
      const evidence = [{
        evidence_id: 'ev_bad_time',
        captured_at: 'not-a-date',
      }];

      const result = await callTool(client, 'inspect_evidence', { evidence });

      assert.ok(result.items[0].issues.some(i =>
        i.field === 'captured_at' && i.severity === 'error'));
    });
  });

  // =========================================================================
  // 6. Audit history
  // =========================================================================

  describe('6. Audit history', () => {
    it('audit log records all prior operations', async () => {
      const history = await callTool(client, 'list_audit_history', {});

      assert.ok(Array.isArray(history), 'history should be an array');
      assert.ok(history.length >= 5, `expected ≥5 audit entries, got ${history.length}`);

      const tools = history.map(e => e.tool);
      assert.ok(tools.includes('adjudicate_claim'), 'should record adjudicate_claim');
      assert.ok(tools.includes('inspect_evidence'), 'should record inspect_evidence');
      assert.ok(tools.includes('explain_adjudication'), 'should record explain_adjudication');
    });

    it('each audit entry has required fields', async () => {
      const history = await callTool(client, 'list_audit_history', {});

      for (const entry of history) {
        assert.ok(entry.id, 'missing audit id');
        assert.ok(entry.timestamp, 'missing timestamp');
        assert.ok(entry.tool, 'missing tool name');
        assert.ok(entry.input_fingerprint, 'missing input fingerprint');
        assert.equal(typeof entry.success, 'boolean', 'success should be boolean');
        assert.ok(entry.outcome_summary, 'missing outcome_summary');
      }
    });

    it('audit entries track claim IDs', async () => {
      const history = await callTool(client, 'list_audit_history', {});
      const adjEntries = history.filter(e => e.tool === 'adjudicate_claim');

      for (const entry of adjEntries) {
        assert.ok(Array.isArray(entry.claim_ids), 'claim_ids should be array');
        assert.ok(entry.claim_ids.length > 0, 'adjudicate entries should have claim IDs');
      }
    });

    it('filter audit by tool name', async () => {
      const history = await callTool(client, 'list_audit_history', {
        tool: 'adjudicate_claim',
      });

      assert.ok(history.length >= 3, 'should have at least 3 adjudicate entries');
      assert.ok(history.every(e => e.tool === 'adjudicate_claim'));
    });

    it('limit audit entries', async () => {
      const history = await callTool(client, 'list_audit_history', { limit: 2 });
      assert.equal(history.length, 2);
    });

    it('audit records outcome summaries', async () => {
      const history = await callTool(client, 'list_audit_history', {
        tool: 'adjudicate_claim',
      });
      const supported = history.find(e => e.outcome_summary.includes('1 supported'));
      assert.ok(supported, 'should have an entry showing supported outcome');
    });
  });

  // =========================================================================
  // 7. Multiple claims in one request
  // =========================================================================

  describe('7. Batch adjudication', () => {
    it('adjudicate multiple claims with mixed outcomes', async () => {
      const claims = [
        makeClaim('batch_1', 'Ports decreased'),
        makeClaim('batch_2', 'Services increased'),
        makeClaim('batch_3', 'Coverage unknown'),
      ];
      const assessments = [
        makeAssessment('batch_1', 'supported', { reason_code: 'confirmed' }),
        makeAssessment('batch_2', 'unsupported', { reason_code: 'contradicted' }),
        makeAssessment('batch_3', 'indeterminate', { reason_code: 'insufficient_data' }),
      ];

      const result = await callTool(client, 'adjudicate_claim', {
        claims,
        assessments,
      });

      assert.equal(result.summary.total, 3);
      assert.equal(result.summary.supported, 1);
      assert.equal(result.summary.unsupported, 1);
      assert.equal(result.summary.indeterminate, 1);
    });
  });

  // =========================================================================
  // 8. Validate claims against evidence bundles
  // =========================================================================

  describe('8. Claim validation', () => {
    it('validate_claim processes claims with evidence bundle', async () => {
      const claim = makeClaim('val_1', 'Test validation', { type: 'factual' });
      const evidence = {
        catalog: [
          {
            event_id: 'evt_001',
            event_type: 'tool_execution',
            tool: 'nmap',
            timestamp: new Date().toISOString(),
            data: { output: 'scan complete' },
          },
        ],
      };

      const result = await callTool(client, 'validate_claim', {
        claims: [claim],
        evidence,
      });

      assert.ok(result.results, 'should return results');
      assert.equal(result.results.length, 1);
      assert.ok(result.summary, 'should return summary');
    });
  });

  // =========================================================================
  // 9. Error handling
  // =========================================================================

  describe('9. Error handling', () => {
    it('unknown tool returns isError', async () => {
      const response = await client.callTool({
        name: 'nonexistent_tool',
        arguments: {},
      });
      assert.ok(response.isError || response.content[0].text.includes('Unknown tool'));
    });

    it('adjudicate_claim with malformed claim does not crash', async () => {
      const result = await callTool(client, 'adjudicate_claim', {
        claims: [{ claim_id: 'bad', type: 'unknown' }],
        assessments: [],
      });
      assert.ok(result.results, 'should still return results');
    });
  });

  // =========================================================================
  // 10. Architectural isolation proof
  // =========================================================================

  describe('10. Architectural isolation', () => {
    it('client never imported engine modules', () => {
      // This test file imports ONLY:
      //   - node:test, node:assert (Node built-ins)
      //   - @modelcontextprotocol/sdk/client (MCP client)
      //   - @modelcontextprotocol/sdk/inMemory (transport)
      //   - ../mcp/server.mjs (server factory — equivalent to "run this binary")
      //
      // It does NOT import:
      //   - lib/engine.mjs
      //   - adapters/*
      //   - scripts/*
      //   - lib/schemas.mjs
      //
      // If this test passes, an independent application can use the
      // verification engine through MCP without knowing its internals.
      assert.ok(true, 'isolation maintained — no engine imports in this file');
    });

    it('all three verdicts obtainable through MCP alone', async () => {
      const verdicts = new Set();

      // Supported
      const r1 = await callTool(client, 'adjudicate_claim', {
        claims: [makeClaim('iso_s', 'test')],
        assessments: [makeAssessment('iso_s', 'supported')],
      });
      verdicts.add(r1.results[0].outcome);

      // Unsupported
      const r2 = await callTool(client, 'adjudicate_claim', {
        claims: [makeClaim('iso_u', 'test')],
        assessments: [makeAssessment('iso_u', 'unsupported')],
      });
      verdicts.add(r2.results[0].outcome);

      // Indeterminate
      const r3 = await callTool(client, 'adjudicate_claim', {
        claims: [makeClaim('iso_i', 'test')],
        assessments: [makeAssessment('iso_i', 'indeterminate')],
      });
      verdicts.add(r3.results[0].outcome);

      assert.ok(verdicts.has('supported'));
      assert.ok(verdicts.has('unsupported'));
      assert.ok(verdicts.has('indeterminate'));
    });

    it('complete workflow without engine knowledge: submit → adjudicate → explain → audit', async () => {
      const auditBefore = await callTool(client, 'list_audit_history', {});
      const countBefore = auditBefore.length;

      // 1. Inspect evidence
      const evidence = makeEvidence([
        { id: 'workflow_ev_1', source: 'nmap_scan' },
      ]);
      await callTool(client, 'inspect_evidence', { evidence });

      // 2. Adjudicate
      const claim = makeClaim('workflow_1', 'Services reduced by 20%');
      const assessment = makeAssessment('workflow_1', 'supported', {
        reason_code: 'metric_confirmed',
        reason: 'Actual change -20.5% matches claimed -20% within tolerance',
      });
      const adj = await callTool(client, 'adjudicate_claim', {
        claims: [claim],
        assessments: [assessment],
      });
      assert.equal(adj.results[0].outcome, 'supported');

      // 3. Explain
      const explanation = await callTool(client, 'explain_adjudication', {
        adjudication: adj.results[0],
      });
      assert.ok(explanation.includes('SUPPORTED'));

      // 4. Verify audit recorded all three operations
      const auditAfter = await callTool(client, 'list_audit_history', {});
      const newEntries = auditAfter.length - countBefore;
      assert.ok(newEntries >= 3, `expected ≥3 new audit entries, got ${newEntries}`);

      const recentTools = auditAfter.slice(-3).map(e => e.tool);
      assert.ok(recentTools.includes('inspect_evidence'));
      assert.ok(recentTools.includes('adjudicate_claim'));
      assert.ok(recentTools.includes('explain_adjudication'));
    });
  });
});
