# Environment Integration Audit

Date: 2026-12-10

Scope: the independent Environment persistence boundary and its integration with
the rest of VeritySec. This audit traces ownership, authorization, record
propagation, lifecycle, migration, API/UI wiring, and architectural use of the
environment. It does not add features or fix findings.

Related: `docs/environment-ownership-audit.md` records the pre-implementation
ownership map.

## Executive verdict

The persistence boundary exists in the schema and in the database layer. It is
**not yet an enforced access boundary** and it is **not the state-resolution
boundary for the application**.

- `environments` has an independent UUID identity and explicit link tables.
- DB-level continuity tests prove that an environment and its investigations,
  tool executions, and evidence survive conversation deletion, and that a
  second conversation can attach and see previous work.
- However, every `/api/environments*` route returns **403** because the RBAC
  middleware has no environment route mapping, so the feature is unreachable
  through HTTP.
- Investigations still bypass resource authorization entirely: a scoped
  operator can read and mutate another user's investigation, and can create an
  investigation inside another user's conversation.
- Several durable records still have no environment owner or lose their
  environment-owned state when a conversation or project is deleted.
- The five domains are counters, not persistent domain implementations.

This is a correct persistence foundation. It is not a complete Agent OS, and
environment ownership is not yet what controls data access.

## Environment-owned execution and governance (next milestone)

See `docs/milestones/environment-owned-execution-v1.md`. Environment policy now
owns the per-run token cap, capability status/trust, tool allowlist, approval
mode, concurrency cap and governance audit, and the dispatch authorizer applies
them from the conversation's resolved environment. Approval is exact-call and
single-use. Concurrency and budget remain per-run checks rather than hard
distributed reservations.

## P0 remediation status (applied after the audit)

The P0 authorization findings from this audit are fixed and covered by
end-to-end tests. The original findings below remain as the audit record; this
table is the current status.

| Finding | Status | Change / evidence |
|---|---|---|
| F-01 environment routes 403 | **Fixed** | `permissionForRequest` maps `/environments` reads to `project:read` and mutations to `project:write`; `resourceAllowed` checks `EnvironmentAccessibleBy`. Route inventory test passes. Live admin list returned 200; operator list returned 200 with only accessible environments. |
| F-02 investigation cross-user read/mutate | **Fixed** | `UserCanAccessInvestigation` checks environment, conversation, project, and engagement. `/investigations/:id` resource checks run in the RBAC middleware. Live operator foreign read/mutate now 403; own investigation 200. |
| F-03 investigation ownership injection | **Fixed** | `InvestigationHandler.Create` authorizes the supplied conversation, project, and engagement before insert. Live operator create in admin conversation now 403; own conversation 200. |
| F-04 attack-chain loss on conversation delete | **Fixed** | `attack_chain_nodes`/`attack_chain_edges` rebuild with nullable conversation FK `ON DELETE SET NULL`; edges carry `environment_id`; `GET /api/environments/:id/attack-chain` reads the surviving chain. Regression: `TestAttackChainSurvivesConversationDeletion`, `TestLegacyEnvironmentTablesMigrateOnStartup`. |
| F-05 fact loss on project delete | **Fixed for preservation; creation still project-scoped** | Facts and fact edges survive project deletion as environment-owned rows; `GET /api/environments/:id/facts` lists them. New facts still require a project. Regression: `TestFactsAndEdgesSurviveProjectDeletion`. |
| F-06 project-less engagement/hypothesis/evidence | **Partially fixed** | An engagement created with `conversation_id` inherits that conversation's environment; hypotheses and evidence then inherit the engagement. An engagement with neither project nor conversation still has no environment. Regression: `TestProjectlessEngagementInheritsConversationEnvironment`. |
| F-07 assets never stamped | **Fixed** | New assets are stamped from their project; assets scanned by a project-less conversation are stamped from that conversation. Regression: `TestAssetUpsertStampsAndKeepsEnvironment`, `TestProjectlessAssetScanStampsConversationEnvironment`. |
| F-08 project unlink detaches conversation | **Fixed** | Unlinking leaves the conversation attached to its current environment; it no longer moves future work. Regression: `TestUnlinkProjectKeepsConversationInEnvironment`. |
| F-09 unlinked environments visible to any user | **Fixed** | The `links == 0` fallback was removed; owner/member/project/conversation paths remain. Regression: `TestUnlinkedEnvironmentIsPrivateToItsOwner`. |
| F-10 environment UI inert | **Partially fixed** | The FAB/panel is reachable, reads the environment summary plus work/evidence/facts, and can attach the current chat to another accessible environment. Chat process cards are still rendered from the stream rather than being reconstructed from durable execution records after a reload. |
| F-11 member roles not enforced | **Partially fixed** | Attach/detach now requires owner/editor or linked-project write; viewers cannot change attachments. There is no membership-management API yet. Regression: `TestEnvironmentMemberRolesControlManagement`. |
| F-12 stale legacy environment pointers | **Partially fixed** | Startup migration now joins `projects` before re-creating links, so a deleted project no longer aborts startup with a FK error. The stale `environments.project_id` column still exists. |
| F-13 `environment_state` unused | Open | No reads or writes. |

Additional P0-adjacent fix: `backfillEnvironmentLinks` no longer inserts an
`environment_projects` row for a project that has already been deleted; this
was an actual startup failure on the self-assessment database.

## P1 continuity status (applied after the P0 fixes)

- Attack chains and facts no longer disappear with their conversation/project.
- Assets are environment-stamped on creation and on project-less scans.
- User-triggered project unlink no longer detaches the conversation from its
  environment, so subsequent work cannot be silently redirected.
- Unlinked environments are private to their owner/members rather than visible
  to every authenticated user.
- Environment member roles gate attachment changes.
- The agent runtime now receives a bounded `<environment_context>` projection of
  the environment's investigations, evidence and facts, so a new chat does not
  depend on the old transcript as its memory.
- One chat remains the only conversation UI. A right-side environment workspace
  shows accumulated state and lets the user attach the current chat to another
  accessible environment.

The remaining limitations are explicit: project-less engagements without any
conversation provenance, environment-native fact authoring, membership
management, durable activity-card reconstruction, and the five full domains.

## Live verification context

The current working tree was built into `veritysec:latest` and both containers
were recreated:

| Instance | URL | State |
|---|---|---|
| `veritysec` | `http://127.0.0.1:8765` | healthy |
| `veritysec-self` | `http://127.0.0.1:8766` | healthy, data at `/tmp/veritysec-self/data` |

Playwright (Chromium, headless) logged in through the UI successfully in all
three cases. The operator identity is the requested
`4306c297-217f-45b2-9b91-954dbf4d3683`.

| Case | User | Scope | Result |
|---|---|---|---|
| dev admin | `admin` | `all` | login OK, overlay hidden, no page errors |
| self admin | `admin` | `all` | login OK, overlay hidden, no page errors |
| self operator | `self-operator` | `assigned` | login OK, overlay hidden, no page errors |

The operator session logs expected 403s for `/api/config` and
`/api/monitor/stats?top=30`, and 503s for the unconfigured C2 endpoints. These
are not environment failures.

### Archietect corroboration

`archietect` was run against the repository as an architectural second opinion:

- `archietect status --compact`: 128 declared concepts, 119 with observed usage.
- `archietect concept environment`: verdict `ACTIVE`, canonical table
  `environments`, with `environment_conversations`, `environment_projects`,
  `environment_members`, and `environment_state` reported as competing
  concepts. Recommendation: extend the canonical table, do not create a second
  implementation.
- `archietect impact environment`: severity "MODERATE — several touchpoints".
  Its static index only reported the audit test and `web/static/js/assets.js`
  as dependents, so it undercounts Go/SQL usage. It is corroboration for the
  canonical concept, not a substitute for the code trace below.

## 1. Ownership enforcement

### Result

Environment membership is **not** an enforced data-access boundary.

`EnvironmentAccessibleBy` (`internal/database/environment.go:439`) treats an
environment as accessible through any of: `all` scope, ownership, explicit
membership, access to a linked project, access to an active attached
conversation, or **having no links at all**. Legacy endpoints do not call it;
they continue to authorize through projects, engagements, and conversations.

The only environment-related endpoint that works over HTTP is
`GET /api/conversations/:id/environment` (it falls under the `/conversations`
RBAC rule). It returned `200` with the environment for an admin conversation.
Every explicit environment route is blocked (see section 5).

### Read/write paths traced

| Path | Environment check | Result |
|---|---|---|
| `GET/POST /api/environments*` | handler checks `EnvironmentAccessibleBy` | handler correct, middleware blocks with 403 |
| `GET /api/investigations/:id` and subroutes | none; only `project:read`/`project:write` route permission | cross-user read and mutation confirmed |
| `POST /api/investigations` | environment derived from body `conversation_id`; no conversation access check | foreign-conversation write confirmed |
| `GET /api/evidence/:id` | engagement access only | environment membership not consulted |
| `GET /api/engagements/:id/evidence` | engagement access only | environment membership not consulted |
| `GET /api/projects/:id/facts` | project access only | environment membership not consulted |
| `GET /api/vulnerabilities/:id` | vulnerability resource access | environment membership not consulted |
| `GET /api/hypotheses/*` | handler checks engagement access | environment membership not consulted |
| `GET /api/assets/:id` | asset resource access | environment membership not consulted |
| `GET /api/attack-chain/:conversationId` | conversation access | environment membership not consulted |

### Confirmed bypasses

**A-1 — Scoped operator reads and mutates another user's investigation.**

Live on `veritysec-self`:

- Admin created conversation `5decf25e-d3c6-4711-bf2f-8a0fbce3500e` and
  investigation `fb35b566-0d10-455c-ac79-36098459857f`.
- `self-operator` received **403** for `GET /api/conversations/5decf25e-...`.
- The same operator received **200** for
  `GET /api/investigations/fb35b566-...` and **200** for
  `POST /api/investigations/fb35b566-.../checks/c1`.

`InvestigationHandler.authorizedWith` (`internal/handler/investigations.go:651`)
checks only that the session holds `project:read` or `project:write`. It never
checks the investigation, conversation, project, engagement, or environment.

**A-2 — Scoped operator creates an investigation inside another user's
conversation.**

The same operator posted an investigation with the admin conversation ID and
received **200**. The response stamped environment
`69933486-c559-40c3-b1d7-b1a24232dbeb` (the admin conversation's environment)
and conversation `5decf25e-...`. `InvestigationHandler.Create`
(`internal/handler/investigations.go:41`) passes the body's `conversation_id`
straight to `CreateInvestigation` (`internal/database/investigations.go:124`),
which derives the environment from it without checking conversation access.

**A-3 — Unlinked environments are readable by any authenticated user.**

Code path only, because the route is blocked: after owner and membership checks,
`EnvironmentAccessibleBy` returns `links == 0`
(`internal/database/environment.go:479`). An environment with an owner but no
members, project links, or active attachments is therefore accessible to every
authenticated caller, not just its owner. This behavior should be made
explicit or changed.

### Detachment semantics

Detaching removes the conversation-derived access path immediately. Records
previously produced in the environment remain readable through their legacy
IDs regardless of attachment. In other words, attachment does not gate legacy
data access at all; detaching neither grants nor revokes legacy access, while
it does remove the environment-management path for a user whose only access was
the conversation.

## 2. Record creation and propagation

| Record | Creation path | Environment source | Status |
|---|---|---|---|
| Investigation | `CreateInvestigation` | `environmentIDForConversation`, then project | stamped; conversation access not validated |
| Tool execution | `monitor.go:58` | `environmentIDForConversation` | stamped, including project-less conversations |
| Evidence | `InsertEvidence` | engagement environment, then tool execution | stamped for project engagements; empty for project-less engagements |
| Fact | `UpsertProjectFact`, `SaveContextCheckpoint` | project environment | project-only; no environment-native facts |
| Engagement | `CreateEngagement` | project environment only | project-less engagement has empty environment |
| Hypothesis | `CreateHypothesis` | engagement environment | project-less engagement has empty environment |
| Vulnerability | `CreateVulnerability` | conversation, then project | stamped; create handler validates conversation/project for scoped users |
| Attack-chain node | `SaveAttackChainNode` | conversation environment | stamped, but deleted with the conversation |
| Asset | `UpsertAssets` | none | **not stamped** even for project assets |

Environment IDs are mostly derived from server-side relationships. The notable
exception is investigation creation, where the environment comes from a
client-supplied conversation ID that is not authorized (A-2).

Live evidence for project-less propagation:

- `/tmp/veritysec-self/data/conversations.db`: engagement
  `790c2ae2-437a-4c2a-8a70-98845a27f4c2` and evidence
  `7a457853-436d-447b-8107-b964e7e2f7ea` both have `environment_id = ''`.
- Real-DB migration copy: 24 of 54 evidence rows remain unowned because their
  engagement is project-less.

### Missing propagation paths

- Assets never receive an environment ID (`internal/database/asset.go:336`).
- Project-less engagements, hypotheses, and evidence are never stamped; there
  is no environment to resolve for them.
- Investigation creation derives the environment from an unauthorized
  client-supplied conversation ID instead of an authorized context.
- Attack-chain nodes are stamped but not environment-owned; the conversation
  remains their durable parent.
- Facts exist only under a project; there is no environment-native fact store,
  and project deletion removes them.
- `environment_state` is never written, so no domain state is actually attached
  to an environment beyond foreign-key stamps.
- Capabilities, tool registry entries, and governance decisions have no
  environment ownership or scope at all.

## 3. Lifecycle independence

Verified by DB tests unless noted.

| Scenario | Result |
|---|---|
| Delete conversation | environment, investigation, tool execution, and evidence survive; attachment row is removed |
| Delete conversation with attack chain | environment stamp does not help: nodes and edges are FK-cascade deleted |
| Detach conversation | environment and records survive; environment access through that conversation is removed |
| Delete project | environment, investigation, evidence, and engagement survive with environment IDs; project link is removed; environment legacy `project_id` is left stale |
| Delete project facts | **not preserved**: `project_facts` is FK-cascaded with the project (`schemas/application.sql:494`); test asserts zero facts remain |
| Unlink a project from a conversation | `SetConversationProjectID("", ...)` detaches the conversation from its project environment; the next resolve can create a new independent environment, leaving the old environment behind |
| Attach a second conversation and resume | DB test passes: the second conversation resolves to the shared environment and sees the first investigation |
| Multiple conversations in one environment | sequential DB test covers two; no concurrent test |
| Multiple environments owned by one user | schema permits it; no dedicated test |

The DB test `TestProjectDeletionKeepsEnvironmentInvestigationAndEvidence`
explicitly records that project facts are lost. The attack-chain loss is
confirmed by the `ON DELETE CASCADE` foreign key and `DeleteConversation`
(`internal/database/conversation.go:741`); there is currently no test asserting
attack-chain survival.

## 4. Migration integrity

### Idempotency on a real-database copy

A copy of the real database was opened three times through `NewDB`. All three
passes produced identical counts:

```json
{"projects":45,"conversations":82,"investigations":0,"evidence":54,"tool_executions":1015,"project_facts":25,"engagements":2,"environments":45,"environment_projects":45,"active_attachments":51,"stamped_investigations":0,"stamped_evidence":30,"stamped_facts":25,"stamped_engagements":1}
```

This matches the earlier baseline in `/tmp/audit-before.json`. No duplicate
project links or active attachments appeared.

### Orphans and provenance

- `TestMigrationLeavesUnresolvableInvestigationsUnowned` passes: an
  investigation with a missing conversation remains unowned instead of being
  assigned arbitrarily.
- `TestEnvironmentMigrationIsIdempotent` passes: three migration passes create
  no duplicate environments, links, or active attachments.
- 24 evidence rows and 1 engagement remain unowned in the real-DB copy because
  their engagement has no project. This is explicit and not an arbitrary
  assignment, but those rows are not reachable through an environment.
- Cross-environment assignment was not observed. The backfill only fills NULL
  ownership and is scoped through the environment's own links
  (`internal/database/environment.go:223`).

### Concurrent startup

An earlier run opened two `NewDB` instances simultaneously on a database whose
environments had been removed. Result: 45 environments, 45 project links, 51
active attachments, zero duplicate project links, zero duplicate active
attachments.

There is no explicit mutex or retry around `getOrCreateProjectEnvironment`.
Two processes that both read "no environment" before either commits can race on
the unique project-link index. The observed run passed; exact simultaneous
first-start safety is not proven.

### Interrupted migration

The backfill executes independent `UPDATE ... WHERE environment_id IS NULL`
statements. Re-running is safe because it only fills NULLs. A crash between
statements leaves the remaining rows for the next pass. No kill-mid-migration
test was run.

## 5. Environment API and UI consistency

### Route registration and RBAC

All environment routes are registered in `internal/app/app.go:1760`:

```text
GET    /api/environments
POST   /api/environments
GET    /api/environments/:id
GET    /api/environments/:id/summary
GET    /api/environments/:id/conversations
POST   /api/environments/:id/conversations
DELETE /api/environments/:id/conversations/:conversationId
GET    /api/environments/:id/investigations
GET    /api/environments/:id/evidence
```

The RBAC middleware `permissionForRequest`
(`internal/security/rbac_middleware.go:91`) has no `/environments` case, so
every route returns:

```json
{"error":"Access permissions are not configured"}
```

This is true for admin (`scope=all`) on both instances, not just scoped users.
The route inventory test detects it:

```text
go test ./internal/security/ -run TestEveryProtectedRouteHasCatalogPermission
--- FAIL
unmapped protected route: GET /environments
unmapped protected route: POST /environments
unmapped protected route: GET /environments/:id
... 9 routes in total
```

`ListEnvironmentsForUser` itself lists all environments and filters through
`EnvironmentAccessibleBy`, so project-linked and conversation-linked
environments are considered. It cannot be exercised over HTTP until the RBAC
mapping exists.

### Frontend

The Environment button is inert:

- `web/templates/index.html:1308` sets `disabled` and calls
  `toggleEnvironmentPanel()`.
- `toggleEnvironmentPanel` is not defined anywhere in `web/`.
- Playwright reports `{exists: true, disabled: true, has_handler: "undefined",
  panel_hidden: "none"}`.
- No frontend code calls `/api/environments`.

### Current frontend model: one chat, no workspace

The live admin test confirms the current UI has a single AI chat. The layout is
the existing left navigation/conversation sidebar plus one centre chat
(`#chat-messages`). Tool activity is rendered as process cards inside that
chat; there is no second chat and no persistent environment workspace.

The environment panel markup exists but is an unfinished stub: the button is
disabled, `toggleEnvironmentPanel` is undefined, and the panel is hidden. The
five domain labels in the markup are counters, not live environment state.

The browser test sent a message as admin, the task started and finished, and
the AI replied `4` in about 7 seconds. One user bubble, one assistant reply,
and one tool/process card were rendered. This proves the normal chat path still
works after the P0 changes; it does not prove environment-aware chat.

The intended model is one chat, not two: the centre stays the AI conversation;
the right side becomes the persistent environment workspace (overview, system,
knowledge, work, capabilities, governance); and operational activity is
rendered as durable activity cards, not another conversation. Chat is an
interface into the environment, not the source of truth.

## 6. Architectural integration

Adding `environment_id` to a table does not make the subsystem environment-aware.

| Subsystem | Current resolution | Environment-aware? |
|---|---|---|
| Investigation handler/planner | active investigation by `conversation_id` (`ActiveInvestigationForConversation`, `internal/database/investigations.go:245`) | no |
| Investigation context injection | conversation ID (`internal/handler/investigations.go:664`) | no |
| Execution dispatcher / tool executions | conversation ID, environment only stamped | stamping only |
| Evidence system | engagement ID | no; environment only stamped |
| Knowledge base/nodes | engagement ID | no |
| Fact graph | project ID | no |
| Tool registry/capabilities | installation-wide registry (`internal/security/toolintegrity.go`) | no |
| RBAC/governance | global user/role permissions | no environment-specific role enforcement |
| Environment summary | counters over stamped rows | visibility only |

`environment_members` roles (`owner`, `editor`, viewer) are written but never
consulted for authorization. There is no API to add or remove members.
`environment_state` is created in the schema but never written or read.

## 7. Five-domain status

| Domain | Status | What exists | What is missing |
|---|---|---|---|
| System Memory | Partial | project facts; environment counter | structural model of systems, dependencies, infrastructure, services |
| Knowledge Memory | Partial | evidence, hypotheses, vulnerabilities; environment stamps | validated knowledge, confidence/applicability retrieval, environment-scoped provenance, project-less support |
| Work Memory | Partial | investigations, objectives, plan steps, run state | environment-scoped recovery; work is still resolved by conversation; API blocked; attack chains deleted |
| Capability System | Not implemented | install-wide tool integrity registry | environment capability discovery, installation, registration, testing, revocation |
| Governance and Trust | Partial | global RBAC, environment members table, budget counter | enforced environment membership/roles, isolation, environment budgets/approvals, audit integrity across environments |

## Confirmed findings

| ID | Severity | Finding | Verification |
|---|---|---|---|
| F-01 | Blocker | All `/api/environments*` routes return 403 because RBAC has no environment mapping | live 403 for admin; route inventory test fails with 9 routes |
| F-02 | High | Scoped operator reads and mutates another user's investigation | live 200 read and 200 check update while conversation GET was 403 |
| F-03 | High | Scoped operator creates an investigation in another user's conversation and stamps work into that environment | live 200 with the admin environment ID |
| F-04 | High | Attack-chain nodes/edges are deleted with the conversation despite environment stamps | FK `ON DELETE CASCADE`; no environment-aware deletion path |
| F-05 | Medium | Project deletion destroys project facts, losing environment knowledge | FK cascade; `TestProjectDeletionKeepsEnvironmentInvestigationAndEvidence` |
| F-06 | Medium | Project-less engagements, hypotheses, and evidence have no environment | live DB: 1 engagement and 1 evidence row empty; 24/54 evidence unowned in real-DB copy |
| F-07 | Medium | Assets are created without `environment_id` | `internal/database/asset.go:336`; `TestAssetCreationDoesNotStampEnvironment` |
| F-08 | Medium | Unlinking a project detaches the conversation and can move subsequent work to a new environment | `SetConversationProjectID` (`internal/database/project.go:380`) |
| F-09 | Low | Unlinked environments are visible to every authenticated user | `EnvironmentAccessibleBy` `links == 0` branch |
| F-10 | Low | Environment UI is disabled and its handler is undefined | Playwright; `web/templates/index.html:1308` |
| F-11 | Low | Environment member roles are not enforced and membership is not manageable | `environment_members` only read for existence |
| F-12 | Low | Legacy `environments.project_id`/`conversation_id` columns become stale after deletion | link tables are authoritative; columns are not cleared |
| F-13 | Low | `environment_state` is unused; capabilities/governance are counters or global systems | code search |

## Tests added and results

Audit tests added in `internal/database/environment_audit_test.go`:

| Test | Asserts |
|---|---|
| `TestEnvironmentMigrationIsIdempotent` | three migration passes produce no duplicate environments, links, or attachments |
| `TestProjectDeletionKeepsEnvironmentInvestigationAndEvidence` | environment, investigation, and evidence survive; project link removed; facts are currently lost |
| `TestMigrationLeavesUnresolvableInvestigationsUnowned` | unresolvable investigation remains unowned rather than assigned arbitrarily |
| `TestAssetCreationDoesNotStampEnvironment` | current asset stamping gap is recorded |
| `TestProjectlessEngagementEvidenceHasNoEnvironment` | current project-less evidence gap is recorded |
| `TestMigrationSkipsEnvironmentsWhoseProjectWasDeleted` | startup migration does not recreate a link to a deleted project; prevents the FK startup failure |

End-to-end authorization tests added in
`internal/handler/environment_authorization_test.go`:

| Test | Acceptance coverage |
|---|---|
| `TestInvestigationAndEnvironmentResourceAuthorization` | 1) foreign investigation read/mutate returns 403; 2) foreign-conversation create returns 403; 3) foreign environment attach returns 403 then 200 after membership; 4) foreign evidence returns 403 then 200 after assignment; `/api/environments` is reachable and filtered |
| `TestEnvironmentLifecycleAuthorizationContinuity` | 5) investigation/evidence survive conversation deletion; 6) environment and work remain accessible by membership after project deletion; 7) project unlink does not change the investigation's environment |

RBAC regression test added in `internal/security/rbac_middleware_test.go`:
`TestEnvironmentRoutesMapToProjectPermissions` locks reads to `project:read`
and all environment mutations (including detach) to `project:write`.

Continuity tests present in `internal/database/environment_continuity_test.go`:

- `TestEnvironmentSurvivesConversationDeletion`
- `TestSecondConversationAttachesAndResumesWork`
- `TestIndependentEnvironmentNeedsNoProjectOrConversation`
- `TestProjectEnvironmentHasItsOwnIdentity`

Results:

| Check | Result |
|---|---|
| `go test ./internal/database/ -count=1` | PASS (53.4s) |
| Targeted environment/audit tests | PASS (1.6s) |
| `go test ./internal/handler/ ./internal/security/ ./internal/database/ ./internal/app/` after P0 fixes | PASS outside the sandbox (77.3s / 8.2s / 70.3s / 6.2s) |
| `go test ./internal/security/ -run TestEveryProtectedRouteHasCatalogPermission` | PASS after mapping `/environments` |
| `go build ./internal/... ./cmd/...` | PASS |
| `go build ./...` | PASS after restoring read/execute on container-owned runtime artifact directories |
| Docker image build and container recreation | PASS after retrying a transient Go proxy error; both containers healthy |
| Playwright UI login, three accounts | PASS 3/3 |
| Live environment API | PASS: admin `/api/environments` 200; operator 200 with only accessible environments |
| Live P0 replay | PASS: operator foreign investigation GET/POST 403; foreign-conversation create 403; own-conversation create 200; foreign environment attach 403 |
| Admin chat through Playwright | PASS: message sent, task started/finished, AI replied `4` in 12.2s; one chat window, one tool/process card |
| Environment workspace panel | PASS: FAB opened the panel; summary and work/evidence/facts loaded from `/api/environments/:id/*`; an investigation created only through the API appeared in the panel and not in the chat |
| Cross-conversation resume UI | PASS: a second conversation created via API was opened in the UI, attached to the first chat's environment, and the earlier investigation title appeared in the panel |
| Operator chat and panel | PASS: `self-operator` replied `2`; the panel opened on the operator's own environment with no page errors |
| Real-database migration | PASS on both instances; dev retained 25 facts and 6 fact edges after conversation/project FK rebuilds, with 48 environments and 54 active attachments; self logged both attack-chain and fact migrations |
| Migration replay, three passes | identical counts |
| Concurrent startup run | no duplicates observed |

The full `go build ./...` result is verified. Runtime artifact directories under
`data/` and `tmp/` were made group/world-readable without changing stored data.

## Implemented / partially integrated / not implemented

| Status | Components |
|---|---|
| Implemented | environment identity; link tables; attach/detach; NULL-only migration backfill; environment stamps on investigations, tool executions, evidence, vulnerabilities, attack-chain nodes and edges, facts and fact edges, engagements, hypotheses, assets; attack-chain and fact durability migrations; conversation-only engagement environment inheritance; environment RBAC mapping and resource checks; investigation resource authorization; authorized parent checks on investigation creation; membership roles for attach/detach; unlinked-environment privacy; stale-project startup migration fix; bounded environment context projection to the agent; one-chat environment workspace panel with summary, work/evidence/facts/activity and attach-to-environment; durable activity API and panel section reconstructed from tool_executions; environment membership management API (list/add/update/revoke with owner protection); investigation resume attachments (`investigation_conversations`, resume provenance event); agent retrieval tools `environment_activity` and `environment_investigations`; project-unbound conversations in an environment resolve fact scope through the environment's project; cross-model resume demonstrated (DeepSeek origin detached, GLM resumed and completed the remaining check from durable activity); DB continuity, migration, handler authorization, membership, resume, activity and context-projection tests |
| Partially integrated | environment API handlers (summary is still counters over the five domains); membership management exists as an API but has no panel UI; evidence/facts/hypotheses (stamped but still resolved through engagements/projects); project-less engagements without conversation provenance; environment context projection is a fixed bounded brief plus on-demand activity/investigation tools, without relevance ranking or freshness scoring; activity replay is environment-level only (no per-investigation timeline view) |
| Not implemented | environment-native fact authoring without a project; environment-aware planner/dispatcher/evidence/knowledge/tool registry; capability registry; environment-level governance and budgets; system memory model; full five-domain implementations |

## Recommended next steps

1. ~~Map `/environments` and add investigation resource authorization.~~ Done.
2. ~~Validate `conversation_id` on investigation create.~~ Done.
3. Authorization: environment and investigation resource checks are in place;
   the union model still needs coverage for every remaining legacy record type.
4. ~~Preserve accumulated state across lifecycle events.~~ Attack chains,
   facts and assets now survive conversation/project lifecycle events, and
   unlink no longer detaches the environment.
5. ~~Stamp assets and resolve project-less engagements from conversation
   context.~~ Engagements with a conversation are stamped; engagements with
   neither project nor conversation remain unstamped.
6. ~~Enforce member roles and add a membership management API.~~ Done:
   list/add/update/revoke, owner protection, resource authorization, tests.
7. ~~Wire the environment workspace UI.~~ One chat plus a right-side environment
   panel now works; the panel shows reconstruction from durable
   `tool_executions` records, and a browser test proved work from Chat A is
   discoverable after Chat B attaches. Per-investigation activity replay is
   still open.
8. ~~Fix the artifact-directory ownership so `go build ./...` can be verified.~~ Done.

## Audit limitations

- `claude-sonnet-5-5` returned empty completions (zero completion tokens) in
  conversations carrying the fact-rich environment context while other
  channels answered normally. VeritySec synthesizes the "safety filter"
  notice when a Claude completion is empty, so this looks like a model refusal
  but may be a channel-side empty response. The cross-model demonstration
  therefore used `glm-5.3-flash-uncensored` (via Silk) as the second worker.
  The empty-completion path needs a retry/diagnostic rather than silently
  reporting a refusal.

- P0 authorization and the P1 continuity fixes above were applied after the
  initial audit. Remaining gaps are listed in the remediation table.
- Cross-user environment API and browser tests now run over HTTP.
- The admin and operator chats were tested end-to-end. The environment panel and
  cross-conversation attach flow were tested in Chromium. Activity-card replay
  after a reload is still not reconstructed from durable execution records.
- Concurrent startup was tested once; no kill-mid-migration test was run.
- The five-domain assessment is structural and code-based; there is no domain
  data model to test beyond the counters listed.
