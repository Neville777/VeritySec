# Milestone: Environment Artifact Intelligence — Knowledge Memory Integration v1

Status: implemented on `feature/investigations` (uncommitted at the time of
writing). Previous milestones: `environment-streaming-artifacts-v1`,
`environment-artifact-service-v1`.

## Why

Artifact storage preserves collected bytes. Knowledge Memory preserves what was
learned from them. Before this milestone the processing queue produced ephemeral
counts and facts on the processing row; nothing durable and provenance-linked
was available to the environment, and the agent could not retrieve anything the
parser had seen.

This milestone connects processing to a separate observation store without
copying raw records, hashes or credentials, and without letting a parser promote
its own interpretation to established knowledge.

## Architecture

```text
artifact (complete | partial)
        |
        v
integrity verification (sha256 + size must still match)
        |
        v
processing run (parser + version)
        |
        v
format parser: structure / security / inferred relationship candidates
        |
        v
deterministic validation: normalize, dedupe, default confidence, cap 500
        |
        v
environment_artifact_observations  (provenance on every row)
        |
        +--> supersession: older parser versions -> superseded / STALE
        |
        v
retrieval kind `observation` and workspace Knowledge section
```

Raw bytes never enter the observation table. A `password_hash` column is an
observation; its hashes remain in artifact storage.

## Observations

Five categories: `STRUCTURE`, `CONFIGURATION`, `ASSET`,
`SECURITY_OBSERVATION`, `RELATIONSHIP`.

Epistemic states: `OBSERVED`, `INFERRED`, `HYPOTHESIS`, `VALIDATED`, `REFUTED`,
`STALE`. Parsers currently emit only `OBSERVED` and one deterministic
`INFERRED` heuristic (`*_id` column named like a reference). The remaining
states exist for later validation and review but no workflow promotes into them
yet.

Every observation stores `artifact_id`, `environment_id`, `execution_id`
(inherited from the artifact when omitted), parser, parser version, JSON source
location, source record reference, sensitivity, confidence, status and
supersession fields.

The uniqueness key
`(artifact_id, parser, parser_version, type, subject, predicate, object)` makes
re-running the same parser version idempotent. A newer version inserts new rows
and marks the older version `superseded`/`STALE`; history is never overwritten.
`LatestObservationParserVersion` is numeric-aware, so v2 does not supersede v10.

A run is bounded to 500 observations and the existing processing byte budget.
Results summarise structure and counts, not record values.

## Parsers

| Format | Emitted observations |
|---|---|
| SQL | `database contains_table <t>`; `table.<t> contains_column <c>`; credential-looking columns as `contains_credential_column`; `*_id` as inferred `named_like_reference` |
| JSON | top-level keys (or first array element keys) as `document has_field <k>`; credential-looking keys as security observations |
| JSONL | union of keys in the processed prefix as `records has_field <k>` |
| CSV / TSV | header columns as tabular structure and credential observations |
| XML / HTML | root element and distinct shallow element names |
| text | no observations; line count only |

Secret detection is name-based
(`password|passwd|pwd|hash|secret|token|api_key|private_key|salt|credential`)
and does not inspect values. Parsing is deterministic; no model is involved, so
prompt injection inside an artifact is treated as data and cannot invoke tools
or change policy.

## Integrity gate

Before parsing, the processor re-verifies the artifact hash and size through the
artifact service. A mismatch marks the processing run failed with an integrity
error and creates no observations. A failed processing run never changes or
deletes the artifact; reparsing is possible with `verify` and `reprocess`.
Older artifacts without a recorded hash skip the gate.

## API

| Route | Rights | Behaviour |
|---|---|---|
| `GET /api/environments/:id/observations` | member | List/filter active observations, counts by type; `artifact_id`, `type`, `state`, `query`, `limit` |
| `GET /api/environments/:id/artifacts/:artifactId/observations` | member | All observations for one artifact, including superseded |
| `POST /api/environments/:id/artifacts/:artifactId/reprocess` | manage | Reopen the run, optional `parser_version`; 409 while capturing, 422 for formats without a text parser |

All reads resolve environment membership. `artifactForRequest` enforces that the
artifact belongs to the environment in the path. A caller-supplied project ID
is never trusted to establish ownership.

## Retrieval

`environment_context` and `GET /api/environments/:id/retrieve` accept the
`observation` kind. Provenance is `artifact_observation:<artifact_id>`.
Defaults are deliberately conservative: only `OBSERVED` and `VALIDATED`, and
secret-classified observation rows are excluded unless `include_sensitive` is
set. `include_inferred` opts into the relationship heuristic.

Observations remain side by side with `project_facts`. Facts are the curated
blackboard; observations are artifact-derived and always carry source
provenance. They are not auto-merged.

## Implemented

- Environment-owned observation table, indexes and init hook.
- Provenance, sensitivity, epistemic state and supersession columns.
- Idempotent insert, validation, environment ownership check, deterministic
  candidate validation and per-run cap.
- Parser version 2 with SQL column extraction and redacted credential markers.
- Integrity gate before interpretation and failed-run isolation from storage.
- Reprocess API and supersession of older parser versions.
- Observation list/artifact list endpoints, membership scoping and manage-right
  reprocess.
- Retrieval kind with inferred/sensitive opt-ins.
- Workspace Knowledge section and badge/count integration (existing UI regression
  test and a JS syntax check pass; the observation list has no dedicated UI
  assertion yet).
- Tests: SQL provenance and redaction, idempotency, supersession history,
  corrupt artifact, conversation deletion, JSON credential redaction, database
  validation/ownership/query, endpoint authorization, retrieval provenance.

## Partial

- Epistemic states beyond `OBSERVED`/`INFERRED` exist but no review or
  validation workflow writes them.
- SQL parsing is regex- and paren-scan based; quoted identifiers, unusual
  dialects and very large scripts can yield partial schema.
- JSON/JSONL read only a bounded prefix and describe only first-element keys.
- `include_sensitive` is a per-request opt-in, not a per-agent policy.
- Reprocess returns 202 and is asynchronous; the operator polls `/processing`.
- The workspace shows observations as a flat, capped list (10 in the panel).

## Not implemented

- LLM-assisted inference; all extraction is deterministic.
- Archive, SQLite, PCAP, PDF and binary parsers.
- Encryption at rest; credential-bearing artifacts and observation metadata are
  still plaintext on disk.
- Retention enforcement, legal hold and remote replication.
- Observation lifecycle review (validate/refute/retract) and fact promotion.
- Cross-artifact correlation (application -> database -> column chains).
- Capture gaps unchanged: unscoped external MCP calls, WebShell write
  confirmations and C2 tasks without a conversation.

## Verification

```
go build ./...                                              pass
go test ./internal/artifactstream                            pass
go test ./internal/database ./internal/handler \
       ./internal/tooloutput ./internal/security             pass
go test ./internal/agent                                     pass
go test ./internal/app -skip TestMainServerMuxHTTPRedirectAndHTTPS
                                                             pass
node --test web/static/js/environment-workspace-ui.test.cjs  pass
```

`TestMainServerMuxHTTPRedirectAndHTTPS` fails in this sandbox only because
`listen tcp 127.0.0.1:0` returns `operation not permitted`.

## Acceptance mapping

| Required demonstration | Result |
|---|---|
| Captured SQL dump survives independently | yes, artifact untouched by processing |
| Process dump creates schema observations | yes |
| Same dump twice creates no duplicates | yes |
| Newer parser keeps history | yes, superseded rows retained |
| Credentials not copied to Knowledge Memory | yes, names only |
| Prompt injection cannot change policy | yes by construction (no model in parser) |
| Corrupt artifact refuses processing | yes, integrity gate |
| Parser crash leaves artifact intact | yes, run fails, artifact stays |
| Conversation deletion keeps both | yes |
| Cross-environment read denied | yes |
| Agent retrieves schema with source references | yes, via `observation` kind |
