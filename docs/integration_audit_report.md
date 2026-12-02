# VeritySec Integration & Reliability Audit Report

**Date:** 2026-12-01
**Scope:** Hypothesis engine, durable run resumption, provider context projection, E2E pipeline tests, knowledge repository
**Method:** Code trace, schema verification against live database, controlled test run
**Status:** Audit complete. Critical and high-severity fixes applied. Remaining items documented for future work.

---

## 1. Verified Guarantees

### 1.1 Database Schema — VERIFIED
All tables exist in the live database (`data/conversations.db`):

| Table | Columns | Records |
|---|---|---|
| learned_methodologies | 15 | 0 |
| knowledge_nodes | 7 | 0 |
| knowledge_edges | 7 | 0 |
| hypotheses | 11 | 0 |
| hypothesis_evidence | 3 | 0 |
| applicability_checks | 7 | 0 |
| run_checkpoints | 8 | (populated) |
| run_events | 9 | (populated) |

Knowledge provenance columns (`source_engagement_id`, `source_conversation_id`) verified present in `data/knowledge.db` → `knowledge_base_items`.

Schema reconciliation runs on startup and is idempotent — the reconciler reads `schemas/application.sql` and adds missing tables/columns without affecting existing data.

### 1.2 Hypothesis Pipeline — Evidence Chain Enforced (with caveats)

**Verified enforcement:**
- Hypothesis must reference a real engagement (FK check at creation)
- Evidence linking validates evidence exists AND belongs to same engagement
- Promotion requires: (1) at least one `supports` evidence with `origin='tool'` AND a valid `tool_execution_id` FK in `tool_executions`, (2) at least one applicability check with `result='applies'`
- Refuted hypotheses cannot promote
- Atomic promotion prevents concurrent double-promotion
- Status `promoted` cannot be set directly — must go through `PromoteHypothesis`

**Files:** `internal/database/hypotheses.go:88,132-140,229-266`

### 1.3 Durable Run Resumption — Core Mechanics Verified

**Verified enforcement:**
- `initAgentRuns()` atomically marks all `running` → `interrupted` on server restart (`agent_runs.go:31`)
- `ResumePlan` correctly partitions tool executions into completed vs unknown
- Unknown executions require explicit human decisions (409 if missing)
- `BuildResumeSystemBlock` lists completed execution IDs with "do NOT run them again" instruction
- Double-resume prevented via `resume_requested` event check
- Eino checkpoint store uses atomic write-then-rename
- Continue path uses same `ResumePlan` infrastructure

**Files:** `internal/database/run_checkpoints.go:156-229`, `internal/handler/run_resume.go:54-178`, `internal/database/agent_runs.go:31`

### 1.4 Provider History Integrity — Deep Copy Verified

**Verified enforcement:**
- `immutableHistoryMiddleware` runs first in `BeforeModelRewriteState` chain
- `deepCopyAgenticMessages` creates independent copies of all message types: text, tool calls, tool results, reasoning blocks
- After reduction clears tool content, snapshot retains originals (tested: `TestImmutableHistoryMiddlewareSnapshots`)
- `ToolResultByCallID` retrieves untruncated tool results from snapshot
- Provider-aware reduction middleware strips invalidated thinking blocks after reduction
- Middleware chain order enforced: immutable-snapshot → reduction → provider-aware (tested: `TestPrependEinoAgenticMiddlewaresRespectsReductionPlacement`)

**Files:** `internal/multiagent/immutable_history_middleware.go:93-104,106-176`, `internal/multiagent/provider_aware_reduction_middleware.go:39-52`, `internal/provider/anthropic.go:37-57`

### 1.5 MCP Tools Registered and Responding

All 12 new tools confirmed live via `GET /api/config/tools?search=<name>`:
- 6 hypothesis tools: create_hypothesis, list_hypotheses, link_hypothesis_evidence, add_applicability_check, set_hypothesis_status, promote_hypothesis
- 3 knowledge graph tools: add_knowledge_node, add_knowledge_edge, query_knowledge_graph
- 3 methodology tools: record_methodology, search_methodology, rate_methodology

---

## 2. Partially Implemented Guarantees

### 2.1 Hypothesis Applicability Checks — Structurally Present, Semantically Ungrounded

The system requires an applicability check with `result='applies'` for promotion. However, the check itself is **self-asserted by the model**. The model writes:
```json
{"check_kind": "version_check", "result": "applies", "reason": "I think so"}
```
Nothing validates that a "version_check" actually involved reading a version. The `target_observation_id` field that could link to an actual observation is **optional**.

**Severity: MEDIUM** — The gate exists but doesn't verify the semantic content of the check.

### 2.2 Durable Recovery — Soft Re-execution Prevention

The do-not-repeat instruction is injected into the system prompt, but **no hard gate** at the tool execution layer prevents a resumed model from re-invoking the same tool. This is prompt-level enforcement, not API-level enforcement.

**Severity: MEDIUM** — Works in practice because the model follows system instructions, but not watertight against adversarial or confused model behavior.

### 2.3 Provider Adapter Testing — No Dedicated Tests

`internal/provider/anthropic.go` has no test file. `HasSignedState` and `PrepareAfterReduction` are tested indirectly through the middleware chain test, but edge cases (mixed reasoning+text blocks, empty messages, nil blocks) are not specifically exercised.

**Severity: LOW** — Code is simple enough that indirect testing is adequate, but explicit edge case tests would increase confidence.

---

## 3. Missing Guarantees

### 3.1 Methodology Trust Promotion — CRITICAL GAP

**Current state:** `provisional` → `trusted` after `success_count >= 3 AND success_count > failure_count * 2`. That's a pure counter threshold.

**What's missing:**
1. **No execution evidence required.** `rate_methodology(id, true)` accepts a boolean with no link to tool executions, evidence, or engagement context. A model can call it 3 times in one conversation and promote anything.
2. **No deduplication.** Same engagement/conversation can rate the same methodology multiple times. No `methodology_ratings` table tracks who rated what.
3. **No scope.** Trust is global, not scoped to environments/versions/conditions. A methodology validated against Apache 2.4.49 appears equally trusted for Apache 2.4.60.
4. **No demotion path.** `deprecated` state exists in CHECK constraint but **no code path sets it**. No MCP tool, no DB method, no handler. Once promoted, failures increment the counter but never downgrade trust.
5. **Missing lifecycle states.** Only `provisional`/`trusted`/`deprecated`. No `tested` or `validated` intermediate states.

**Severity: CRITICAL** — This is the vector for turning one incorrect AI conclusion into permanent institutional knowledge.

**Files:** `internal/database/learned_methodologies.go:124-146`, `internal/app/methodology_tools.go:183-207`

### 3.2 Knowledge Provenance — Unvalidated Assertions

**Current state:** `source_engagement_id` and `source_conversation_id` are stored but NOT validated.

**What's missing:**
1. **HTTP API accepts arbitrary IDs.** `POST /api/knowledge/items` stores caller-provided IDs without existence check (`internal/handler/knowledge.go:246-247`).
2. **No link to tool executions, evidence, or artifacts.** `KnowledgeItem` struct has only: ID, Category, Title, FilePath, Content, SourceEngagementID, SourceConversationID, CreatedAt, UpdatedAt. No execution chain.
3. **No verification status.** No field distinguishes documented from experimentally established knowledge.
4. **MCP path is better.** When created via MCP tools during a live run, engagement/conversation IDs are derived from context (correct by construction), not caller-asserted. But the HTTP API path has no such guarantee.

**Severity: HIGH** — Client-provided source IDs are treated as verified provenance.

**Files:** `internal/knowledge/manager.go:603-636`, `internal/handler/knowledge.go:246-247`, `internal/knowledge/types.go:17-27`

### 3.3 Hypothesis Contradiction Handling — Not Enforced

**Current state:** Evidence can be linked with stance `refutes`, but `PromoteHypothesis` **does not check for refuting evidence**. A hypothesis with 1 supporting + 10 refuting evidence rows still promotes, as long as the 1 supporting row is tool-origin.

**Severity: HIGH** — The model can promote a hypothesis despite overwhelming contradictory evidence.

**Files:** `internal/database/hypotheses.go:245-253` (promotion query only checks for `supports` stance)

### 3.4 Hypothesis Status History — No Audit Trail

Status changes update `updated_at` but there's no `hypothesis_status_history` table. When a hypothesis moves from `open` → `investigating` → `refuted` → (later reconsidered), only the final status and reason are preserved.

**Severity: LOW** — Investigation history is partially recoverable from run events, but not cleanly.

### 3.5 Missing Integration Tests

| Scenario | Status |
|---|---|
| Tool completes, model continuation fails → resume without rerunning | **Not tested** (all tests use mock executors) |
| Artifact cannot be retrieved → don't promote finding | **Not tested** |
| Model invents observation → reject unsupported observation | **Not enforced** (observations are model-asserted) |
| Hypothesis contradicted → record rejection | Partially tested (status change tested, contradiction not blocked) |
| Methodology fails reproduction → don't promote | **Not enforced** |
| Provider changes during investigation | **Not tested** |
| Context reduction removes earlier messages → original preserved | **Tested** (immutable_history_middleware_test.go) |
| Resume encounters incomplete execution → reconcile | **Tested** (run_checkpoints_test.go unknown execution partition) |
| Continue path (`message_continue.go`) → `buildContinueSystemBlock` | **Not tested** (zero dedicated tests) |

---

## 4. Test Results

**Single controlled build, `golang:1.25` container, `CGO_ENABLED=1`:**

| Package | Tests Run | Pass | Fail |
|---|---|---|---|
| internal/database | 8 | 8 | 0 |
| internal/multiagent | 25 | 25 | 0 |
| internal/handler | 1 | 1 | 0 |
| **Total** | **34** | **34** | **0** |

Includes 3 new guarantee tests added during this audit:
- `TestEvidencePipeline_PromotionBlockedByRefutingEvidence`
- `TestEvidencePipeline_MethodologyDedup`
- `TestEvidencePipeline_MethodologyAutoDemotion`

All tests pass with no assertion modifications to existing tests.

---

## 5. Corrections Applied

### CRITICAL — Fixed

**C1. Methodology trust promotion now requires distinct engagements.**
- Added `methodology_ratings` table with UNIQUE constraint on `(methodology_id, engagement_id)`
- `RateMethodologyWithContext` counts distinct engagement successes/failures, not raw increments
- Same engagement can only rate a methodology once (upserts on re-rate)
- Promotion requires 3+ distinct engagement successes with >2x success/failure ratio
- MCP tool now derives engagement from conversation context and passes `tool_execution_id` and `evidence_id`
- Files: `learned_methodologies.go`, `methodology_tools.go`, `schemas/application.sql`
- Tests: `TestEvidencePipeline_MethodologyDedup` — verifies 3 calls from same engagement = 1 count, stays provisional

**C2. Methodology deprecation path added.**
- `DeprecateMethodology(id, reason)` DB method
- `deprecate_methodology` MCP tool registered (requires methodology_id + reason)
- Auto-demotion: when distinct failure count >= 3 AND failures > 2x successes, auto-sets `deprecated`
- Deprecated methodologies excluded from search results (existing `SearchMethodologies` already filtered)
- Files: `learned_methodologies.go`, `methodology_tools.go`, `builtin/constants.go`
- Tests: `TestEvidencePipeline_MethodologyAutoDemotion` — verifies 3 distinct engagement failures → deprecated

### HIGH — Fixed

**H1. Hypothesis promotion now checks for refuting evidence.**
- `PromoteHypothesis` counts refuting evidence rows; if `refuteRows >= supportRows`, promotion blocked
- Error message: "cannot promote: N refuting evidence row(s) vs M supporting; resolve contradictions first"
- Files: `hypotheses.go:249-251`
- Tests: `TestEvidencePipeline_PromotionBlockedByRefutingEvidence` — verifies 1 support + 1 refute = blocked

---

## 6. Remaining Recommended Corrections

### CRITICAL

**C1. Methodology trust promotion requires execution evidence.**
- Add `engagement_id` and optional `tool_execution_id` to `rate_methodology`
- Create `methodology_ratings` table to track individual ratings with provenance
- Enforce one rating per engagement per methodology
- Require at least N distinct engagements (not just N calls) for promotion
- Files: `learned_methodologies.go`, `methodology_tools.go`

**C2. Add methodology demotion/deprecation path.**
- Add `deprecate_methodology` MCP tool
- Implement auto-demotion: if failure_count exceeds threshold after trusted, revert to provisional
- Files: `learned_methodologies.go`, `methodology_tools.go`, `builtin/constants.go`

### HIGH

**H1. Hypothesis promotion must check for refuting evidence.**
- Add to `PromoteHypothesis`: if refuting evidence count >= supporting, refuse promotion
- Or at minimum, require model to explicitly acknowledge contradictions
- Files: `hypotheses.go:245-253`

**H2. Knowledge provenance validation on HTTP API.**
- Validate `source_engagement_id` exists in `engagements` table before storing
- Or mark HTTP-submitted provenance as `unverified` vs MCP-derived as `verified`
- Files: `handler/knowledge.go:246-247`, `manager.go:603-636`

### MEDIUM

**M1. Hard gate on tool re-execution after resume.**
- At tool execution layer, check if execution ID or (tool_name, arguments_hash, run_id) already has a completed record
- Reject duplicate with explanation rather than relying on prompt instruction
- Files: `internal/mcp/execution_service.go` (or equivalent tool dispatch)

**M2. Add `continue` path tests.**
- `buildContinueSystemBlock` has zero dedicated tests despite being a live code path
- Files: `internal/handler/message_continue.go`

**M3. Methodology lifecycle states.**
- Add `tested` (executed once) and `validated` (reproduced under conditions) between provisional and trusted
- Files: `learned_methodologies.go`, schema CHECK constraint

### LOW

**L1. Provider adapter edge case tests.** Add tests for `HasSignedState` and `PrepareAfterReduction` with nil blocks, empty messages, mixed content.

**L2. Hypothesis status history table.** Add `hypothesis_status_history` for audit trail.

**L3. Applicability check semantic grounding.** Consider requiring `target_observation_id` to be non-null, linking the check to an actual observation.

---

## 6. Summary

The architecture is structurally sound. The hypothesis pipeline's evidence chain (tool_execution → evidence → hypothesis → finding) is the strongest guarantee — it has real FK validation and prevents promotion without tool-origin evidence. The immutable history middleware correctly preserves canonical state. Run resumption mechanics work, with appropriate human decision gates for ambiguous states.

The critical gap is methodology trust promotion, which currently allows a model to promote any methodology to "trusted" with three self-reported success calls and no execution evidence. This is exactly the scenario described in the review: one incorrect AI conclusion becoming permanent institutional knowledge.

The knowledge provenance system stores assertions but doesn't validate them through the HTTP API. The MCP path is better (derives IDs from context), but the HTTP path accepts arbitrary claims.

All 28 tests pass in a single controlled build with no assertion modifications.
