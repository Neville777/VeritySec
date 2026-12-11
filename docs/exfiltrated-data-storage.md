# Where exploited data is stored

Question: after a tool exploits a target and pulls database data, how is it
stored and how is it read back per project?

## Current reality

Shell-based tools (nmap, sqlmap, curl, custom commands, PTY tools) now stream
their output into an **environment-owned artifact** while the tool runs. See
`docs/milestones/environment-streaming-artifacts-v1.md`.

Containerized tools additionally produce one artifact per regular file written
to their isolated work directory (`sqlmap` dumps, nmap XML, downloaded SQLite
files), so a tool that writes a dump instead of printing it is still captured.

| Path | What is stored | Survives conversation delete? |
|---|---|---|
| `environment_artifacts` + `environment_artifact_chunks` + `<artifacts_root>/<env>/objects/<sha>` | Stdout/stderr of an exec/PTY tool plus files written to a container work dir; captured as bounded fsynced segments, classified by kind/format/sensitivity; processing queue parses text formats without touching the bytes; state `complete`, `partial` or `failed` | Yes; environment-owned |
| `evidence` + evidence root | Metadata and content for tool results recorded by the engagement pipeline | Yes |
| `tmp/reduction/...` | Reduction spill used by `read_file` | Project-bound: yes. Conversation-bound: no |
| `chat_uploads/`, `data/conversation_artifacts/` | User uploads, agent downloads, summaries | No; deleted with the conversation |
| `tmp/workspace/...` | Files the agent wrote/read while working | Project-bound: yes. Conversation-bound: no |

Read back:

- Streamed artifacts: `GET /api/environments/:id/artifacts`,
  `.../artifacts/:artifactId/content`,
  and `GET /api/projects/:id/artifacts` for the project view.
- Evidence: `/api/environments/:id/evidence`, `/api/engagements/:id/evidence`.
- Project workspace: `GET /api/projects/:id/workspace`.
- Project artifacts: `GET /api/projects/:id/artifacts`; the workspace response
  also carries `artifacts` and `counts.artifacts`.

Important distinctions:

- The environment is the security boundary. Project filters are verified
  against `environment_projects`; a conversation or project endpoint cannot be
  used to read another environment's artifact.
- An artifact remains readable when the stream was cut short. Its state says
  `partial`; the bytes received up to that point are kept.
- A DB dump produced by a shell tool is typically `kind=db_dump`. It is not yet
  parsed into tables/columns/rows in Knowledge Memory.

## Still missing

- Streaming for external MCP tool bodies, webshell reads and C2 output.
- A dedicated `db_dump` parser that turns tables into typed facts with
  provenance edges.
- Per-environment storage quota, retention classes and encryption at rest.
- Artifacts are captured first and parsed afterwards. `environment_artifact_processing`
  extracts schema/counts from text formats (SQL, CSV, JSON, XML, text) with
  provenance; raw records and credential dumps stay in restricted artifact
  storage rather than being copied into the derived facts. Membership is
  re-checked on every artifact, chunk, processing and verify read.

## Proposed next step

1. Attach the same `artifactstream.Writer` to external MCP and webshell/C2
   result paths, so every execution route has one durability model.
2. Add an async parser worker: `db_dump` → tables, columns, row counts, sample
   values and credential references, written as Knowledge Memory facts with
   `artifact_id` provenance.
3. Add a project/environment artifact browser with retention and delete
   policy, backed by the same membership checks as the existing endpoints.
