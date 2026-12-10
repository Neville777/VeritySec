# Environment Ownership Audit

Date: 2026-12-10

This audit records the persistence model as it existed before environments were
made an independent ownership boundary. It answers the six questions required
before changing schema: what projects own, what conversations own, what
engagements and investigations own, what cannot be recovered elsewhere, where
`environment_id` is needed, and how a worker discovers or resumes an
environment.

## Executive summary

`environments` is a useful view, but not yet a persistence boundary:

- Project-backed environments are addressed by `environments.project_id` and
  use the project ID as the environment ID. The lifecycle is the project's.
- Unbound conversation environments are addressed by
  `environments.conversation_id`. The lifecycle is the conversation's.
- `ResolveEnvironmentForConversation` derives a scope but records no explicit
  attachment. A second conversation cannot discover the first conversation's
  environment.
- `GetEnvironmentSummary` is implemented as two hand-written scopes (project or
  conversation) rather than environment-scoped queries.
- Facts, evidence, investigations, findings, attack-chain state, engagements,
  and tool executions have no `environment_id`; they are reachable only through
  the project/conversation that happened to produce them.

The implementation that follows introduces an environment identity with
explicit membership, conversation attachment, project linkage, and
environment-stamped records, while retaining the legacy columns and relations
so existing data keeps resolving.

## 1. Records owned by projects

| Record | Ownership column | Notes |
|---|---|---|
| `projects` | self | Organizational construct and existing access boundary |
| `project_facts` | `project_id NOT NULL` | Unique by `(project_id, fact_key)`; project-less conversations cannot write facts |
| `project_fact_edges` | `project_id NOT NULL` | Same limitation as facts |
| `assets` | `project_id`, `conversation_id`, `engagement_id` | Project is the durable parent |
| `engagements` | `project_id` (nullable) | Can exist without a project, but no environment relation |
| `vulnerabilities` | `project_id`, `conversation_id`, `engagement_id` | Multiple parents; nullable |
| `conversations` | `project_id` | Binding drives environment resolution |
| `batch_task_queues`, `c2_listeners`, `webshell_connections`, `workflow_runs` | `project_id` | Operational, project-scoped |
| `model_token_usage`, `vulnerability_retests`, `cicd_tokens` | `project_id` | Reporting/audit state tied to project |

Project deletion therefore has no environment indirection: the environment is
the project row's shadow.

## 2. Records owned by conversations

| Record | Ownership column | Notes |
|---|---|---|
| `conversations` | self | The temporary interaction |
| `messages`, `process_details` | `conversation_id` | Transcript state; conversation-scoped by design |
| `tool_executions` | `conversation_id` | Execution history that should be recoverable from an environment |
| `attack_chain_nodes`, `attack_chain_edges` | `conversation_id` | Produced work that disappears from every other conversation |
| `investigations` | `conversation_id NOT NULL`, optional `project_id` | Work memory pinned to the producing chat |
| `hypotheses` | `conversation_id`, `engagement_id` | Knowledge that cannot be found without the engagement |
| `run_checkpoints`, `run_events` | `conversation_id`, `engagement_id` | Recovery state currently run/chat-scoped |
| `knowledge_retrieval_logs`, `hitl_*`, `model_call_usage` | `conversation_id` | Interaction/runtime telemetry |

`DeleteConversation` cascades messages, process details, and attack-chain
rows, keeps vulnerabilities with a null conversation link, and does not touch
an environment because no environment owns them.

## 3. Records owned by engagements or investigations

| Record | Ownership column | Notes |
|---|---|---|
| `evidence` | `engagement_id NOT NULL` | Primary knowledge artifact; no environment id |
| `finding_claims`, `finding_claim_evidence`, `finding_verifications` | `engagement_id` / evidence | Evidence provenance |
| `assessment_stages`, `stage_tasks`, `stage_plans`, `stage_plan_tasks` | `engagement_id` | Workflow state |
| `engagement_inputs`, `input_indicators`, `input_observations`, `tool_observations` | `engagement_id` | Investigation inputs |
| `hypotheses`, `applicability_checks` | `engagement_id` / hypothesis | Knowledge under test |
| `report_snapshots`, `poc_validations`, `knowledge_nodes`, `knowledge_edges` | `engagement_id` | Reports and knowledge graph |
| `investigation_checks`, `investigation_control`, `investigation_usage`, `investigation_events`, `investigation_objectives`, `investigation_plan_steps` | `investigation_id` | Work memory children |

These relations remain valid. The environment is the durable ancestor that
survives after the engagement or conversation closes.

## 4. State that cannot currently be recovered from another conversation

1. `project_facts` of a project-less environment: there are none, because facts
   require a project.
2. `investigations`: `conversation_id` is required and no environment or
   discovery API exists; a second chat cannot list or resume one.
3. `tool_executions`: reachable only by conversation ID.
4. `evidence`: reachable by engagement ID, or by a tool execution belonging to
   a conversation; a new conversation has no way to obtain that engagement ID.
5. `attack_chain_nodes`/`edges`: conversation-only and deleted with it.
6. `hypotheses`: reachable through an engagement that the next conversation
   has no way to discover from the environment.
7. `knowledge_retrieval_logs`, `run_checkpoints`, `run_events`: operational
   history pinned to the chat/run.
8. `vulnerabilities`: project or conversation reachable, not environment
   reachable.

## 5. Where `environment_id` is required

Environment identity is required on durable state produced by work. Existing
parents are kept for compatibility and provenance.

| Table | Action |
|---|---|
| `project_facts` | Add `environment_id`, backfill through project link; new writes stamp it |
| `investigations` | Add `environment_id`, backfill via conversation attachment/project; new writes stamp it |
| `evidence` | Add `environment_id`, backfill via engagement or producing tool execution; new writes stamp it |
| `vulnerabilities` | Add `environment_id`, backfill via project/conversation; new writes stamp it |
| `attack_chain_nodes` | Add `environment_id`, backfill via conversation attachment; new writes stamp it |
| `tool_executions` | Add `environment_id`, backfill via conversation attachment; new writes stamp it |
| `engagements` | Add `environment_id`, backfill via project link; new writes stamp it |
| `hypotheses` | Add `environment_id`, backfill via engagement; new writes stamp it |
| `assets` | Add `environment_id`, backfill via project link |
| `conversations` | Attach through `environment_conversations`; no exclusive column |

Tables that can remain reachable through existing relationships:

- `messages`, `process_details`, `run_*`, `hitl_*`, `knowledge_retrieval_logs`
  stay conversation-scoped runtime state.
- Investigation children, assessment stages, and evidence-provenance children
  stay reachable through their investigation/engagement ancestors.

## 6. How workers discover, attach, and resume

Before this change there was no discovery or attach mechanism. The only call,
`GET /api/conversations/:id/environment`, resolves a scope for one chat.

After the change:

1. `GET /api/environments` lists environments visible to the caller.
2. `GET /api/environments/:id` and `.../summary` read persistent state.
3. `GET /api/environments/:id/investigations` gives a new conversation the
   work already established in the environment.
4. `POST /api/environments/:id/conversations` explicitly attaches a
   conversation, including a conversation created after the original ended.
5. `GET /api/conversations/:id/environment` resolves the active attachment,
   creating an independent environment only when the conversation has none.
6. `DELETE /api/environments/:id/conversations/:conversationId` detaches
   without deleting the environment or its state.

The invariant to test: closing or deleting conversation A never deletes the
environment, and conversation B can attach to it and see A's investigations,
evidence, executions, and summaries. The model, agent, and chat are therefore
replaceable while the environment and accumulated work persist.

## Remaining gaps

- Facts for a project-less environment still need an environment-native store;
  this change stamps and reaches facts through projects but does not invent a
  second fact concept.
- Five-domain persistence is still summarized by counters. System memory,
  knowledge provenance/confidence, work recovery, capability registry, and
  enforceable governance remain separate implementations.
