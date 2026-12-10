# Milestone: Environment-Owned Execution and Governance v1

Status: implemented on `feature/investigations` (uncommitted at time of writing)
Previous milestone: `environment-foundation-v1` (frozen; cross-model acceptance
test preserved in `scripts/acceptance/cross_model_resume.sh`).

## What this milestone changes

Execution policy, capability state, approvals and governance audit move from
application-global configuration into the environment. A conversation, agent
or model that enters an environment now inherits that environment's policy at
dispatch time; none of these settings belong to the transcript.

| Concern | Before | Now |
|---|---|---|
| Run token budget | Application config only | Environment cap lowers it per run (`environment_policies.run_token_budget`) |
| Capability availability | Global tool registry | Per-environment status/trust overrides applied at dispatch |
| Tool allowlist | None | Per-environment allowlist; metadata/control-plane tools stay usable |
| Approval | Engagement-scoped HITL only | `approval_mode=required` holds each exact tool call until an environment member approves it |
| Concurrency | External MCP limits only | `max_concurrent_executions` checked against running executions in the environment |
| Governance audit | Not present | `environment_audit_events` for policy, capability, membership and approval changes |
| Configuration write | Application config | `PUT /api/environments/:id/policy` with optimistic versioning |

The policy is resolved from the conversation that is doing the work
(`ResolveEnvironmentForConversation`), not from a request-body ID, so an agent
cannot choose its own budget or capability state.

## Data model

New tables, created idempotently with `CREATE TABLE IF NOT EXISTS`:

- `environment_policies` — `run_token_budget`, `max_concurrent_executions`,
  `approval_mode` (`inherit|auto|required`), `allowed_tools` (JSON),
  `version`, `updated_by`, `updated_at`. Primary key `environment_id`.
- `environment_capabilities` — per-environment `status`
  (`available|disabled|quarantined`) and `trust`
  (`trusted|unverified|untrusted`), keyed by `(environment_id, tool_name)`.
- `environment_approvals` — one row per exact call awaiting/recording a
  person's decision (`environment_id`, `conversation_id`, `tool_name`,
  `arguments_hash`, `status`, `expires_at`, `decided_*`, `used_at`).
- `environment_audit_events` — append-only governance audit.

## Enforcement points

- `internal/app/mcp_authorization.go`
  - `authorizeEnvironmentToolUse` runs before every built-in and external MCP
    tool call. It resolves the environment from the conversation, then applies
    capability status/trust, the allowlist, the concurrency limit and the
    approval gate.
  - Disabled, quarantined or untrusted capabilities are refused with the
    environment ID in the message; a non-empty allowlist refuses other tools;
    `tool_search`, `environment_*`, investigation and evidence-reading tools
    remain usable so an agent can observe and report while restricted.
  - Approval is consumed atomically: one approval authorizes one call with
    identical arguments. A retry with different arguments requests a new
    approval.
- `internal/multiagent/run_token_budget.go`
  - `environmentBudgetConfig` narrows the effective run budget. The
    environment can only lower the application budget, never raise it.
- `internal/handler/project.go` and `internal/app/app.go`
  - `GET/PUT /api/environments/:id/policy`
  - `GET /api/environments/:id/capabilities`,
    `PUT /api/environments/:id/capabilities/:tool`
  - `GET /api/environments/:id/approvals`,
    `POST /api/environments/:id/approvals/:approvalId/approve|deny`
  - `GET /api/environments/:id/audit`
  - RBAC: reads require `project:read`, writes `project:write`, plus
    environment membership/ownership resource authorization.
- `internal/app/environment_tools.go`
  - `environment_policy` agent tool projects the policy, capability overrides
    and pending approvals into the agent's context on demand.
- `web/static/js/environment.js`, `web/templates/index.html`
  - The environment panel shows run budget and approval mode, pending
    approvals with approve/deny actions, and an editor for the policy.

## Tests

| Test | Result |
|---|---|
| `internal/database/environment_policy_test.go` | pass |
| `internal/database/environment_approvals_test.go` | pass |
| `internal/app/environment_policy_enforcement_test.go` | pass |
| `internal/app/environment_budget_test.go` | pass |
| `internal/handler/environment_policy_handler_test.go` | pass |
| `internal/handler/environment_authorization_test.go` | pass |
| `go build ./internal/... ./cmd/...` | pass |
| `go test ./internal/database/ ./internal/app/ ./internal/handler/ ./internal/security/ ./internal/multiagent/` | pass |

The enforcement tests cover: disabled capability refused at dispatch;
allowlist admitted/refused; metadata tool exempt; approval required holds then
consumes exactly one identical call; changed arguments need a new approval;
concurrency limit refuses a new run until a running execution finishes;
policy/capability/approval writes require editor-or-owner membership and are
audited; version conflicts return 409.

## Live verification (docker `veritysec:latest`, dev instance :8765)

- `GET /policy` returned the default `inherit`, version 0 policy.
- `PUT /policy` with `run_token_budget=120000`, `approval_mode=auto`,
  `allowed_tools=[curl,ffuf,nmap]` persisted and returned version 1.
- `PUT /capabilities/ffuf` set `quarantined`; the audit returned
  `policy.updated` and `capability.updated`.
- An admin chat in that environment called `environment_policy` successfully
  (environment state reachable through the agent without relying on the
  transcript).
- The same chat was asked to run `ffuf`; the model reported the exact
  dispatch refusal `capability ffuf is quarantined in environment
  db6fd122-…` and the environment activity panel reconstructed the failed
  execution from durable `tool_executions`.
- The environment panel rendered the policy (`Run budget: 120000`,
  `Approval: auto`) and the governance section.

## Implemented / partial / not implemented

Implemented:
- Environment-owned run budget cap (per run).
- Environment-owned capability status/trust with dispatch enforcement.
- Environment-owned allowlist with control-plane exemptions.
- Environment-owned approval mode with exact-call approval and atomic
  consumption, plus approve/deny API and panel controls.
- Environment-owned concurrency cap checked at dispatch.
- Governance audit for policy, capability, membership and approval events.
- Optimistic concurrency for policy writes.

Partial:
- Concurrency is checked before dispatch against running executions; it is not
  a hard distributed semaphore, so concurrent dispatches can briefly exceed it.
- Budget is a per-run cap. There is no lifetime environment budget accounting
  or reservation across simultaneous runs.
- `unverified` capability trust is allowed; only `untrusted` is blocked. There
  is no validation workflow that promotes trust.
- The global tool registry listing still shows process-wide capabilities; the
  environment filters them at dispatch, not at listing time.

Not implemented:
- Environment-owned capability installation/acquisition/revocation lifecycle
  (discovery, install, test, register). Only availability/trust state exists.
- Five persistent domains as first-class data models (System Memory, Knowledge
  Memory, Work Memory, Capability System beyond overrides, Governance beyond
  the controls above).
- Cross-environment approval delegation or policy inheritance between
  environments.
- Hard multi-instance coordination for policy versioning beyond SQLite
  transactions.

## Known limitations carried from earlier milestones

- Audit list `EnvironmentActivityItem` count reflects all environment
  executions, not per-investigation replay.
- The Claude channel's empty-completion path is unchanged.
- `go build ./...` may fail when container-owned directories under `data/`
  are not readable by the host user; `go build ./internal/... ./cmd/...` was
  verified for this milestone.
