# Milestone: Environment Streaming Artifacts v1.1 (chunked durability + processing)

Status: implemented on `feature/investigations` (uncommitted at the time of writing).
Previous milestones: `environment-workspace-ui-v1`, `environment-streaming-artifacts-v1`.

## Why

Tool output used to be buffered in memory and written to a reduction spill
(`tmp/reduction/...`) at the end of the call. That spill was conversation- or
project-scoped, was deleted with the conversation, and produced no environment
record. If the agent connection dropped, the tool was cancelled or the process
restarted, whatever had already been received had no durable home.

v1 introduced an append-as-you-go artifact stream. v1.1 turns the single part
file into **bounded, independently fsynced segments**, separates the three
artifact properties (kind / format / sensitivity), and adds a durable,
restartable processing queue so interpretation never owns capture.

## Architecture

```text
tool process (stdout/stderr, PTY or pipe)
        |
        v
executor stream loop
        |
        +--> ToolOutputCallback (SSE, unchanged)
        |
        +--> tooloutput.Tee ──> reduction spill (unchanged, read_file)
                 |
                 └────────> artifactstream.Writer
                                 |
             <env>/incoming/<artifact-id>/chunks/NNNNNNNN.part
                bounded (default 8 MiB), fsync + hash per segment;
                a chunk row is written only after the segment is durable
                                 |
                          Finalize(complete, note)
                                 |
             hash segments in order, concatenate, verify each sealed hash
                                 |
             <env>/objects/<sha[:2]>/<sha>   (atomic rename, dedupe)
                                 |
        environment_artifacts row: state complete | partial | failed,
        kind + format + sensitivity, received_bytes / durable_bytes
                                 |
        environment_artifact_processing row (pending) for text formats
                                 |
        background processor reads bounded content, records schema/counts
        (provenance-linked; raw records stay in artifact storage)
```

The environment ID is taken from the authorization-resolved execution context
(`mcp.MCPEnvironmentIDFromContext`, the authorizer's `ResolvedEnvironment`, or
the conversation's attached environment), never from tool arguments or the
request body. Project and conversation IDs are provenance only.

For containerized tools the executor also walks the isolated work directory
before removing it and streams each regular file the tool produced (up to 200
files). A `sqlmap` dump, an nmap XML report or a downloaded SQLite file becomes
its own artifact with the relative path as its title.

## Separate properties

| Property | Values | Meaning |
|---|---|---|
| `kind` | `tool_output`, `db_dump`, `credential_dump`, `file_collection`, `http_capture`, `network_capture`, `archive`, `source_code`, `report`, `unknown` | What the data is |
| `format` | `sql`, `sqlite`, `json`, `jsonl`, `csv`, `xml`, `html`, `pcap`, `zip`, `gzip`, `png`, `pdf`, `text`, `binary`, `unknown` | How it is encoded |
| `sensitivity` | `public`, `internal`, `sensitive`, `secret`, `restricted` | How safely the content may leave the environment |

`Classify` derives kind/format from signatures and bounded content; tool name
and title are hints only (for example, a `file:` title promotes a text stream to
`file_collection`, and PEM headers confirm a `credential_dump`). `sensitivityFor`
maps `credential_dump → secret`, `db_dump → restricted`,
`archive`/`file_collection`/`network_capture → sensitive`, and tool output →
`internal`. Sensitivity is a policy hint; a caller may tighten it.

## Chunk protocol and counters

- `environment_artifact_chunks`: `(artifact_id, sequence)` unique, `offset`,
  `size_bytes`, `sha256`, `storage_key`, `durable_at`, `consolidated_at`.
- A chunk row exists only after `fsync`, so every recorded chunk is trustworthy.
- The artifact row keeps `received_bytes` (accepted from the producer) and
  `durable_bytes` (fsynced: sealed chunks plus the synced prefix of the open
  chunk) separate. Recovery never trusts these counters; it re-reads the disk.
- A per-artifact `manifest.json` lists the sealed chunks with sizes and hashes,
  so recovery and transfer do not depend on the database.
- Segments are folded into the content-addressed object on finalize. Set
  `environment_artifact_retain_chunks: true` to keep the segment files; chunk
  metadata rows are retained either way (`consolidated_at` records folding).

## Lifecycle and failure semantics

- **Network loss / browser disconnect:** the sink does not depend on the SSE
  connection. Capture continues until the process ends.
- **Cancellation or idle timeout:** finalize with `complete=false`; artifact is
  `partial`, the verified prefix is readable, the trailing unsealed segment is
  kept.
- **Crash or restart:** streaming rows are reconciled from disk. Sealed chunks
  are verified in order; the first missing or mismatched chunk ends the
  trusted prefix; unsealed trailing bytes in the last segment are kept as-is.
  The row becomes `partial`. A row whose object was renamed into place before
  the final update is linked from `object_path`. Nothing recoverable is silently
  marked complete; no durable bytes are silently discarded.
- **Durability:** each sealed segment is fsynced; the open segment is fsynced
  every `sync_seconds` (default 1s) or `sync_bytes` (default 1 MiB).
- **Size cap:** one artifact is capped (default 512 MiB). Beyond the cap the
  prefix is kept, `truncated=true`, state `partial`.
- **Dedupe:** identical bytes in the same environment share one object path.
- **Serve safety:** always `Content-Disposition: attachment`, `nosniff`,
  `CSP: sandbox`; target HTML cannot execute in the VeritySec origin. Range
  requests supported through `http.ServeContent`; a streaming artifact is served
  by concatenating its live segments.
- **Parser isolation:** processing opens the finalized bytes read-only. A parser
  failure records `failed` on the processing row and never changes the artifact's
  state, bytes or hash.

## Processing queue

- `environment_artifact_processing`: `artifact_id`, `processor`,
  `processor_version`, `status`, `attempt`, `result`, `error`, timestamps,
  unique per `(artifact_id, processor, processor_version)`.
- Finalize and recovery enqueue a run for text formats
  (`json`, `jsonl`, `csv`, `tsv`, `sql`, `xml`, `html`, `text`).
- `RunProcessor` polls for pending runs; `ResetRunningEnvironmentArtifactProcessing`
  returns interrupted runs to `pending` at startup, so parsing resumes after a
  restart without re-running the tool.
- Results contain schema, names and counts only — SQL table names and insert
  counts, CSV columns and row count, JSON top-level keys, XML root/elements,
  text line count. Raw records (and credentials) stay in artifact storage; a
  db dump or credential dump is not copied into the derived facts.
- Results are provenance-linked by artifact and processing row; merging them
  into Knowledge Memory observations is a later milestone.

## API

| Method | Path | Notes |
|---|---|---|
| GET | `/api/environments/:id/artifacts` | environment membership + `project_id` must be linked |
| GET | `/api/environments/:id/artifacts/:artifactId` | metadata |
| GET | `/api/environments/:id/artifacts/:artifactId/content` | bytes received so far, attachment |
| GET | `/api/environments/:id/artifacts/:artifactId/chunks` | sealed chunk metadata, relationships, counters |
| GET | `/api/environments/:id/artifacts/:artifactId/chunks/:sequence` | one retained segment (`410` if consolidated) |
| GET | `/api/environments/:id/artifacts/:artifactId/processing` | parser runs and results |
| POST | `/api/environments/:id/artifacts/:artifactId/verify` | recompute hash, compare with the row |
| GET | `/api/projects/:id/artifacts` | artifacts stamped with the project, project access required |

Every environment-scoped read resolves membership through the environment, and
the project filter is verified against `environment_projects`.

The workspace panel shows state, kind / format, sensitivity when it is `secret`
or `restricted`, and `durable_bytes` of `received_bytes` for live captures. It
polls every 3s while an artifact is streaming, offers Open / Open received, and
offers Verify for finalized artifacts.

## Configuration

```yaml
agent:
  environment_artifacts_dir: ""              # default <database dir>/environment_artifacts
  environment_artifact_max_bytes: 536870912
  environment_artifact_sync_seconds: 1
  environment_artifact_chunk_bytes: 8388608  # sealed segment size, minimum 64 KiB
  environment_artifact_retain_chunks: false  # keep segments after consolidation
  environment_artifact_process_max_bytes: 33554432
```

## Implemented

- Chunked append-only capture: bounded segments, fsync + hash per segment, chunk
  rows written only after durability, per-artifact manifest.
- Separate `received_bytes` and `durable_bytes`; `size_bytes`/`sha256`
  authoritative after finalize.
- Verified-prefix recovery, trailing-segment recovery, staged-object linking,
  partial finalization on cancellation/timeout, quota truncation.
- Kind / format / sensitivity as independent columns; signature, content and
  name-hint classification.
- Content-addressed consolidation with dedupe; optional segment retention.
- Durable processing queue with claim-safe transitions, interrupted-run retry,
  and parsers for JSON/JSONL/CSV/TSV/SQL/XML/HTML/text (schema and counts only).
- Chunks, processing, verify and per-chunk APIs; membership checks on every read;
  project filter verified against the environment.
- Direct capture (`Store.CaptureBytes`) for results produced without an execution
  stream:
  - external MCP tool results, hooked from `agent.ExecuteMCPToolForConversation`
    (only external tools; internal tools already stream through the executor);
  - WebShell exec and file read/list output, both through the MCP tools and the
    direct HTTP handlers, resolving the environment from the connection's project;
  - C2 task results and result blobs on task completion, resolving the
    environment from the task's conversation.
- Workspace panel: kind/format/sensitivity, live durable counters, 3s polling
  while streaming, Verify action.
- Tests: `internal/artifactstream` (21: chunking, counters, retention, trailing
  and corrupt-chunk recovery, concurrency, verify, streaming reads,
  classification/sensitivity, processing success/failure/retry, plus the v1
  suite), executor stream and file-walk tests, handler membership/scope/verify
  tests, workspace UI tests.

## Partial

- Raw `/api/mcp` calls or direct external-MCP calls made without a conversation
  or project context still produce no artifact: environment resolution refuses to
  guess, so those callers must pass scope.
- WebShell write confirmations and C2 tasks without a conversation (manual/API
  tasks) are not captured.
- File ingestion covers the container work directory. Host-runtime tools write
  into the shared workspace, which the agent must `cat`/`read_file` to stream.
- Homogeneity of stdout and stderr: both are merged into one capture (no separate
  stdout/stderr artifact per execution).
- Parsing is bounded (default 32 MiB); counts for larger artifacts cover the
  processed prefix and set `bounded`.
- There is no per-environment storage quota, retention expiry job, or encryption
  at rest yet; the retention table exists but is not enforced by a sweeper.
- Processing results are not yet merged into Knowledge Memory observations or
  project facts; they remain queryable processing rows.
- No remote replication: the local durable spool is the only copy.

## Not implemented

- Background replication with resumable, idempotent uploads and remote checksum
  verification.
- Content-addressed signed manifests / external audit checkpoints.
- Archive/PCAP/database-binary enrichment (beyond classification).
- Automatic re-processing when a newer parser version is deployed.
- Per-execution separation of stdout and stderr.

## Acceptance evidence

- `TestCaptureIsChunkedAndFullyDurable`: 3+ sealed chunks, offsets contiguous,
  `received == durable == size`, object content identical to the written bytes.
- `TestRecoveryKeepsUnsealedTrailingBytes`: crash after a sealed chunk plus a
  partial segment keeps both, state `partial`.
- `TestRecoveryTrustsOnlyVerifiedSealedChunks`: corrupting a sealed middle chunk
  recovers exactly the verified prefix, nothing after it.
- `TestConcurrentStreamsDoNotShareSegments`: four simultaneous writers produce
  four intact artifacts.
- `TestProcessingExtractsSchemaWithoutRawRecords`: SQL dump yields table facts,
  the inserted row value is absent from the derived result.
- `TestInterruptedProcessingIsRetriedAfterRestart`: an interrupted run resumes
  and completes after a new store instance claims it.
- `TestArtifactChunksProcessingAndVerifyRequireMembership`: non-members get 403
  on chunks/processing/verify; a member gets 200; an artifact in another
  environment is 404.
- `TestCaptureBytesResolvesEnvironmentFromProject`: a webshell-style result with
  only a project context lands in that project's environment, complete.
- `TestWebshellCaptureOutputStampsConnectionProject`: WebShell output resolves
  the connection's project and is readable from the environment.
- `TestC2TaskCompletionCapturesEnvironmentArtifact`: a C2 task result is stored
  in the conversation's environment as `c2_task`.
