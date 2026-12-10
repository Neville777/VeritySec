# Milestone: Environment-Owned Execution v2 — Unified Authorization and Resource Reservations

Status: implemented on `feature/investigations`.
Previous milestone: `environment-owned-execution-v1`, which introduced
environment-owned policy, capability state, approvals and governance audit.

## What this milestone changes

v1 governed agent/chat tool dispatch but left three gaps: the direct MCP
`/api/mcp` route did not carry environment context, an approval was bound only
to `(environment, tool, arguments_hash)` without the requesting context, and
budget/concurrency were dispatch-time *checks* rather than reservations. v2
closes those three control-plane gaps.

| Concern | v1 | v2 |
|---|---|---|
| Direct MCP `tools/call` | Executed with no environment context | Requires `X-Conversation-ID`, `X-Environment-ID` or `X-Engagement-ID`; fails closed for non-metadata tools and records a denial audit event |
| Environment resolution | Conversation → project/environment | Exactly one authorized environment; conversation and explicit header must agree; membership/ownership is the access path |
| Approval binding | Environment + tool + argument hash | Environment + conversation + requester + tool + canonical argument hash + policy version + capability version |
| Approval consumption | Single-use UPDATE | Same, plus execution ID recorded (`used_by_execution_id`) and `approval.consumed` audit event |
| Budget | Per-run cap from policy | Shared environment token pool with per-run reservation and reconciliation on completion |
| Concurrency | Count of running executions at dispatch | Reservation row claimed in one `INSERT ... SELECT`, released by a completion hook |
| Audit | Append-only rows | Hash-chained rows (`prev_hash`, `hash`) with `GET /api/environments/:id/audit/verify` |
| Execution identity | Assigned during dispatch | Allocated before authorization and visible to the authorizer |

## Enforcement points

- `internal/mcp/server.go`
  - `SetToolCompletionHook` runs after every authorized dispatch (success or
    failure) so concurrency reservations are released even when a tool errors.
  - `HandleHTTP` resolves the request principal and requires environment
    context for `tools/call`; the execution ID is created before
    authorization and placed in the request context.
  - `CallTool` stamps `ToolExecution.EnvironmentID` from the resolved
    environment, not from the request body.
- `internal/app/mcp_authorization.go`
  - `resolveExecutionEnvironment` returns exactly one authorized environment or
    an error. A conversation and an `X-Environment-ID` header that disagree are
    rejected. A direct call with neither an environment nor an engagement fails
    closed for non-metadata tools.
  - `authorizeEnvironmentToolUse`: capability/allowlist check → concurrency
    reservation → approval gate. A held approval immediately releases its
    concurrency slot because no dispatch will occur.
  - `authorizeEnvironmentApproval` consumes an approval bound to the exact
    request or records a new pending request.
  - Every decision writes `execution.authorized`, `execution.denied`,
    `approval.requested` or `approval.consumed` to the environment audit chain.
- `internal/database/environment_approvals.go`
  - Request key includes environment, conversation, requester, tool, argument
    hash, policy version and capability version. Consumption is a single
    conditional UPDATE that also records the consuming execution ID.
  - A newer request for the same conversation/tool supersedes older
    pending/approved decisions that were never used.
- `internal/database/environment_reservations.go`
  - `ReserveEnvironmentConcurrency` and `ReserveEnvironmentTokens` claim rows
    with one `INSERT ... SELECT` that re-evaluates the limit inside the same
    statement, so two processes sharing the SQLite database cannot both
    overbook.
  - `CommitEnvironmentTokens` reconciles actual usage idempotently and adds the
    used tokens to `environment_policies.budget_used`; unused tokens are
    released.
  - Reservations persist in the database and survive restart; a reservation that
    is never released (crash/kill) is reclaimed after a 2h TTL.
- `internal/multiagent/run_token_budget.go`
  - IDE-mode runs reserve from the shared environment token pool and commit
    actual usage when the run ends; the environment may lower, never raise, the
    application budget.
- `internal/database/environment_policy.go`
  - `AppendEnvironmentAudit` writes hash-linked rows under a mutex;
    `VerifyEnvironmentAudit` reports the first broken link.

## Acceptance criteria

| # | Criterion | Status |
|---|---|---|
| 1 | No tool execution route bypasses environment authorization | Implemented for agent/chat dispatch, external MCP and direct `/api/mcp` `tools/call`; other routes that dispatch tools go through `CallTool` and the same authorizer |
| 2 | Every execution resolves to exactly one authorized environment | Implemented; conversation, header and engagement must resolve to one environment the principal can reach |
| 3 | Approval bound to the exact execution request and consumed atomically | Implemented; request key includes policy/capability version and requester context; consumption is one conditional UPDATE |
| 4 | Concurrent requests cannot exceed reserved budget or concurrency limits | Implemented for a shared SQLite database via single-statement reservations; see partials for distributed/lease caveats |
| 5 | Revoked users and quarantined capabilities cannot execute through existing approvals | Implemented; access and capability are revalidated at consumption |
| 6 | Every authorization decision has a traceable audit event | Implemented; hash-chained and verifiable through the API |
| 7 | Restart does not lose outstanding reservations or approvals | Implemented; stored in SQLite and covered by a reopen test |
| 8 | Tests cover simultaneous dispatch, replay, policy changes and failure between authorization and execution | Implemented; see tests below |

## Tests

| Test | Result |
|---|---|
| `internal/database/environment_approvals_test.go` | pass |
| `internal/database/environment_reservations_test.go` | pass |
| `internal/database/environment_audit_chain_test.go` | pass |
| `internal/app/environment_policy_enforcement_test.go` | pass |
| `internal/app/mcp_authorization_test.go` | pass |
| `internal/app/environment_budget_test.go` | pass |
| `internal/mcp/direct_route_context_test.go` | pass |
| `internal/mcp/tool_call_guard_test.go` | pass |
| `internal/handler/environment_policy_handler_test.go` | pass |
| `internal/handler/environment_authorization_test.go` | pass |
| `internal/multiagent/environment_budget_test.go` | pass |
| `go build ./...` | pass (this run; see limitations) |
| `go test ./internal/database/ ./internal/app/ ./internal/handler/ ./internal/multiagent/ ./internal/mcp/ ./internal/security/` | pass, except one pre-existing test that binds a TCP socket |

The new tests cover: direct calls failing closed without environment context;
explicit environment headers; authorizer visibility of the execution ID;
completion hooks on success and failure; held approvals not consuming
concurrency slots; replay of a consumed approval; changed arguments and changed
capability versions requiring a new approval; quarantine, policy and membership
revocation after a decision; concurrent token reservations not exceeding the
pool; concurrent concurrency reservations respecting the cap; commit
reconciliation; reservation survival across database reopen; and audit-chain
tamper detection.

## Implemented / partial / not implemented

Implemented:
- Environment context on the direct MCP route, fail-closed without it.
- One-environment-per-execution resolution with header/conversation agreement.
- Request-bound approvals with policy/capability versions and atomic
  single-use consumption tied to the execution ID.
- Shared token pool and concurrency reservations claimed atomically.
- Hash-chained environment audit with a verification endpoint.
- Completion hook releasing concurrency slots on success and failure.

Partial:
- Reservations are atomic for processes sharing the SQLite file, but there is
  no external lease service or heartbeats; an execution killed mid-run keeps its
  slot until the 2h TTL or completion hook.
- Token budget is a per-run reservation reconciled at completion; there is no
  mid-run streaming accounting, so a run may temporarily reserve more than it
  uses.
- Audit integrity is a local hash chain. There are no signed checkpoints or
  external export, so an operator with database write access can rewrite the
  whole chain consistently.
- `unverified` capability trust is still allowed; there is no validation
  workflow that promotes trust.

Not implemented:
- Capability trust promotion lifecycle (discover → install → validate →
  approve → activate → revoke).
- Five persistent domains as first-class data models.
- Distributed multi-instance coordination beyond SQLite transactional
  semantics.

## Known limitations

- The `veritysec`/`veritysec-self` containers were still running the v1 image
  when this milestone was written; Docker access was not available inside the
  working sandbox, so live rebuild/login verification was not performed for v2.
- One app test (`TestMainServerMuxHTTPRedirectAndHTTPS`) binds `127.0.0.1:0`
  and fails with `socket: operation not permitted` inside the restricted
  sandbox; it is unrelated to this milestone.
- The Claude channel's empty-completion path is unchanged; use a second model
  such as `glm-silk` for cross-model acceptance runs.
