# Where exploited data is stored today

Question: after a tool exploits a target and pulls database data, how is it
stored and how is it read back per project?

## Current reality (honest)

There is no first-class "exfiltrated database" record. Data lands in one of
four places, depending on how it was produced:

| Path | What is stored | Survives conversation delete? |
|---|---|---|
| Evidence (`evidence` table) | Metadata row with `sha256`, `size_bytes`, `kind`, `source_tool`, `tool_execution_id`, `environment_id`; content under the evidence root `<engagement_id>/<evidence_id>` | Yes; row outlives the conversation. Engagement and environment stay linked. |
| Tool-output spill (`tmp/reduction/...`) | Oversized tool stdout/stderr, one file per execution, under `projects/<id>` or `conversations/<id>` | Project-bound: yes. Conversation-bound: no, deleted with the conversation. |
| Chat files (`chat_uploads/`, `data/conversation_artifacts/`) | User uploads, agent downloads, summaries and file artifacts | No; deleted with the conversation. |
| Agent workspace (`tmp/workspace/...`) | Files the agent wrote/read while working | Project-bound: yes. Conversation-bound: no. |

Reading it back:

- Evidence: `GET /api/engagements/:id/evidence`, evidence content endpoints,
  and `GET /api/environments/:id/evidence` (environment-owned rows).
- Project view: `GET /api/projects/:id/workspace` returns conversations,
  findings, assets, engagements, evidence metadata, files and report links for
  the project. Files use the `chat-files` download route, which authorizes by
  conversation ownership.
- Chat files: `chat-files` list/download endpoints, scoped to the conversation.

What is *not* there:

- No dedicated artifact type for database dumps, credential dumps, `.sqlite`,
  `.csv` or webshell output.
- No classification, provenance chain, retention class or hash-verification
  view for exfiltrated data in the UI.
- No parsing/indexing of SQL/CSV dumps into Knowledge Memory. The environment
  sees the evidence row, not the tables inside it.
- Evidence content is engagement-scoped on disk, not environment-scoped.

## Proposed design: environment-owned artifacts

Add an `environment_artifacts` record (the evidence table already has most of
the columns; a separate record keeps evidence semantics and file semantics
apart):

```
environment_artifacts
  id, environment_id, project_id (nullable), engagement_id (nullable),
  conversation_id, tool_execution_id, investigation_id (nullable),
  kind        -- db_dump | credential_dump | file_tree | webshell_output | other
  title, media_type, size_bytes, sha256, storage_path,
  classification, retention, created_at, content_deleted_at
```

Rules:

- `environment_id` comes from the resolved execution context, never from the
  request body or model output.
- Content is written once, addressed by `sha256`, under an environment-owned
  root (`data/environments/<env>/artifacts/<sha256>`), so deleting a
  conversation or unlinking a project cannot delete it.
- Reading requires environment membership (`environment:read`), plus
  `project:read` when a project filter is used.
- A project view filters by `project_id`; the environment view shows every
  artifact regardless of project.
- A DB dump can be parsed asynchronously into Knowledge Memory as typed facts
  (`table`, `column`, `row_count`, sample values) with a provenance edge back
  to the artifact and the execution that produced it.
- Credentials are stored in the artifact but summarized as a redacted fact;
  raw values require an explicit `artifact:secret` read, and every read is
  audited.

## Migration order

1. Add `environment_artifacts` and dual-write from the tool-result recorder.
2. Backfill from `evidence` rows that carry an `environment_id` and a tool
   provenance.
3. Expose `GET /api/environments/:id/artifacts` and
   `GET /api/projects/:id/artifacts`.
4. Add an Artifacts sub-section to Knowledge memory in the workspace panel.
5. Only then add SQL/CSV parsing into Knowledge Memory.
