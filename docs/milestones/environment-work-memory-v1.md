# Milestone: Environment Work Memory + Controlled Context Retrieval v1

Status: implemented on `feature/investigations`.
Previous milestone: `environment-capability-lifecycle-v1`.

## What this milestone changes

The previous milestones made the environment own its identity, execution
policy, approvals and capabilities. Investigation *progress*, however, was
still reachable mainly through investigation-scoped structures and the model's
prompt projection. A new conversation could see that an investigation existed,
but the environment had no general, durable record of:

- what still needs to be done,
- what is being worked on right now and by whom,
- what depends on what,
- what was completed, blocked or abandoned, and why.

This milestone adds **Work Memory** — durable objectives and work items owned by
the environment — and **controlled context retrieval** — a bounded,
provenance-tagged interface for asking the environment for state instead of
injecting a growing summary into every prompt.

The two are connected: the compact `<environment_context>` projection now
points at work memory and tells the agent to claim work before acting and to
retrieve more through the retrieval tools.

## Work memory model

```text
environment
  └── objective (proposed | active | blocked | achieved | abandoned)
        └── work item (open | claimed | blocked | done | cancelled)
              ├── dependencies  (other work items, must be done/cancelled)
              ├── lease         (conversation or worker, expiry)
              └── events        (created, claimed, heartbeat, released,
                                 completed, blocked, unblocked, cancelled,
                                 lease_expired)
```

Tables: `environment_objectives`, `environment_work_items`,
`environment_work_dependencies`, `environment_work_events`.

Key properties:

- Objectives and work items carry `environment_id`; the conversation that
  created them is provenance (`created_from_conversation`), not ownership.
- `ClaimEnvironmentWorkItem` is one conditional `UPDATE ... WHERE status='open'`
  so two conversations cannot both claim an item. Claims carry a lease
  (default 30 minutes, maximum 24 hours) and a claim count.
- An application-level sweeper runs every minute and reclaims expired leases
  in every environment, recording `work.lease_expired` with actor
  `system:lease-sweeper`. Read-path reclamation remains as a fallback; both use
  the same conditional update, so a sweep cannot reclaim a lease that is still
  live.
- `requireWorkClaim` ties heartbeat/release/complete/block to the claiming
  conversation and/or worker; a different conversation gets
  `ErrWorkItemWrongClaimer`.
- An item is *ready* only when every dependency is `done` or `cancelled`.
  Claiming an unready item returns `ErrWorkItemNotReady`.
- Listing and stats reclaim expired leases first, so a crashed agent does not
  strand work; reclamation writes a `work.lease_expired` event.
- Every transition appends to `environment_work_events`. A new conversation can
  reconstruct what was attempted and why it stopped without the old transcript.

## Controlled context retrieval

`RetrieveEnvironmentContext(env, opts, actor, conversation)` takes:

- `kinds` — any of `work`, `objective`, `investigation`, `evidence`, `fact`,
  `hypothesis`, `work_event`, `activity`, `capability`;
- `query` — substring filter within the selected kinds;
- `limit` (default 20, max 100);
- `token_budget` (default 2000, max 16000);
- `since`, `include_closed`, `purpose`.

It returns `EnvironmentContextPack`: items with `kind`, `id`, `title`,
`summary`, `status`, `provenance`, `confidence`, `conversation_id`, plus
counts, omitted count, estimated tokens and the caller's budget. Items that do
not fit the budget are omitted rather than silently exceeding it. Each read
appends a `context.retrieved` governance audit event and does not break the
hash chain.

## API and agent surface

REST (all environment-scoped, RBAC `project:read`/`project:write`, plus
`EnvironmentAccessibleBy`/`UserCanManageEnvironment` resource checks):

- `GET|POST /api/environments/:id/objectives`
- `GET|PATCH /api/environments/:id/objectives/:objectiveId`
- `GET|POST /api/environments/:id/work-items`
- `GET /api/environments/:id/work-items/:workItemId`
- `POST /api/environments/:id/work-items/:workItemId/{claim,heartbeat,release,complete,block,unblock,cancel}`
- `GET /api/environments/:id/work-events`
- `GET /api/environments/:id/retrieve`

Agent tools: `environment_work` (list/create/claim/heartbeat/release/complete/
block/unblock/cancel) and `environment_context` (controlled retrieval). Both
resolve the environment from the conversation context and go through the same
tool authorizer (`conversationScopedAccess`); mutations require `project:write`.

UI: one Work memory section inside the existing environment side panel. It
lists open objectives and work items, shows who holds a claim, offers
claim/complete/release/block/unblock only when the current conversation is
allowed to act, and expands a per-item event timeline fetched from
`GET /work-items/:id`. It is a view of the environment, not a second chat.

## Verification

Passed:

- `go test ./internal/database/ -run 'EnvironmentWork|RetrieveEnvironmentContext'`
  — claim exclusivity across conversations, wrong-claimer rejection, dependency
  readiness, lease expiry reclamation with event, block/unblock/release/cancel,
  environment scoping, kind filtering, budget cap, provenance, audit event and
  chain verification.
- `go test ./internal/app/ -run TestWorkMemoryThroughRealRouter` — login, RBAC,
  environment creation, objective/work creation, dependent item not ready
  (409), chat A claims, chat B gets 409, chat A completes, dependent becomes
  ready, chat B reads the result and events, retrieval respects a 400-token
  budget with provenance, audit verifies, non-member gets 403.
- `internal/database/environment_work_migration_test.go` — opens a copy of the
  real `data/conversations.db`, creates work in an existing environment,
  reopens, and checks that environment/conversation/fact/evidence counts are
  unchanged and the work survived.
- `go test ./internal/database ./internal/handler ./internal/app ./internal/mcp/... ./internal/security ./internal/multiagent`
  — all passing (the socket-binding `TestMainServerMuxHTTPRedirectAndHTTPS` was
  skipped in this sandbox).
- `TestSweepExpiredWorkItemsAcrossEnvironments` — global sweep reclaims
  expired leases in two environments, leaves a live lease claimed, and records
  the sweeper's provenance.
- `TestAppSweeperReclaimsExpiredWorkLeases` — the wired application sweeper
  reclaims an expired lease and leaves a live one.
- `go build ./internal/... ./cmd/...`, `go vet` on the touched packages.

Not run in this environment: a live Docker/model run. The sandbox has no
network sockets, so `scripts/acceptance/work_memory.sh` is provided for a live
instance (`BASE_URL=... ADMIN_PASS=... scripts/acceptance/work_memory.sh`).

## Honest status

Implemented:

- Environment-owned objectives, work items, dependencies and work events.
- Single-claim leases with expiry and reclamation-on-list.
- Cross-conversation visibility of durable results and the work timeline.
- Controlled retrieval with kinds, query, token budget, provenance and audit.
- Compact work-memory projection in the agent context block.
- REST endpoints, agent tools and one panel section.

Partial:

- Retrieval uses substring matching, not embeddings or semantic ranking.
- The panel renders the per-item event timeline on demand; it does not yet
  draw a dependency graph.
- The sweeper interval is fixed at one minute (no configuration).

Not implemented:

- Automatic synchronisation between work items and investigations/plan steps.
- Distributed heartbeats from a scheduler or delegated agents (the sweeper
  reclaims leases; it does not keep a live worker's lease alive).
- Capability-scoped work claims (a claim is not yet bound to a capability
  revision or an execution budget).
- Model-driven acceptance: two different models continuing one work item from
  persisted state.

## Next

- Bind claims to capability revisions and execution reservations.
- Add stale-work notifications (work blocked by a claim that keeps expiring) and a configurable sweep interval.
- Semantic retrieval with freshness and relevance scoring.
- Work-to-investigation/plan synchronisation so resuming an investigation
  resumes its work items.

## Follow-up: campaign bootstrap

`environment_objective` and `campaign_create` are documented in
`docs/milestones/environment-campaign-bootstrap-v1.md`. They let the agent
bootstrap an environment, objective and dependency-ordered work plan, but
capability promotion/approval remains a human decision.
