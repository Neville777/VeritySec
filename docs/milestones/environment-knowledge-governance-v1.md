# Milestone: Environment Knowledge Governance v1

Status: implemented on `feature/investigations` (uncommitted at the time of
writing). Previous milestone: `environment-artifact-intelligence-v1`.

## Why

Artifact intelligence established what the Environment learned, with provenance.
It did not protect the bytes at rest, let the agent decide its own access to
sensitive observations, or provide any path from `OBSERVED` to `VALIDATED`.
Without those, "provenance-linked knowledge" is still mostly a schema.

This milestone adds three boundaries:

1. Artifact content is encrypted at rest.
2. The Environment, not the request flag, decides sensitive/inferred access.
3. Epistemic promotion is an explicit, evidenced, audited review.

It also adds a durable link record for cross-artifact relationships.

## 1. Artifact encryption at rest

### Format

Encrypted files are self-describing:

```text
"VSA1" | key-id length (1) | key-id | 16-byte IV | AES-256-CTR ciphertext | HMAC-SHA256
```

The HMAC covers the header and ciphertext. Plaintext is never written to a new
chunk or object. Legacy plaintext files remain readable because the reader
checks for the magic prefix and falls back to plaintext.

- Chunks are encrypted while streaming, before fsync.
- The consolidated object is re-encrypted from decrypted chunks; the durable
  segments never exist as plaintext on disk under an enabled keyring.
- Recovery parses plaintext sizes from headers and authenticates segments
  before reuse. If a crash left the sealed flag without a valid trailer, the
  trailing unsealed segment is treated as untagged ciphertext instead of
  failing the whole artifact.
- `Store.Verify` reads through the decrypting reader, so a modified ciphertext
  fails the HMAC before a hash can be trusted.
- Classification (`readArtifactHead`) reads decrypted plaintext, never
  ciphertext.

### Keyring and rotation

```yaml
agent:
  environment_artifact_encryption_key_id: v2
  environment_artifact_encryption_keys:
    v1: <base64 32-byte key>
    v2: <base64 32-byte key>
```

Equivalent environment variables:

```text
VERITYSEC_ARTIFACT_ENCRYPTION_KEY_ID=v2
VERITYSEC_ARTIFACT_ENCRYPTION_KEYS=v1=<base64>;v2=<base64>
VERITYSEC_ARTIFACT_ENCRYPTION_KEY=<base64>   # single-key shorthand, id defaults to v1
```

New writes use the active key. Every configured key stays available for reads,
so rotating the active key does not strand existing artifacts. The key id is in
each file header, not in the database, so a row cannot point at the wrong key.

Keys must be 32 bytes. An empty keyring leaves artifacts plaintext. A malformed
keyring is logged and falls back to plaintext rather than partially working.

## 2. Observation access policy

`environment_observation_policies` holds two modes:

| Mode | Meaning |
|---|---|
| `members` | Any caller with Environment access may opt in (default) |
| `managers` | Owner/editor/manage-capable callers only |
| `disabled` | Nobody may opt in |

`ObservationAccess(environment, user, scope)` intersects membership, role and
policy. `include_sensitive` and `include_inferred` are requests, not grants:

- API retrieval puts the session scope into the decision.
- `environment_context` cannot widen access by argument.
- List/artifact-list endpoints return an `access` block describing the
  effective projection.
- `secret` and `restricted` observations are hidden unless the policy grants
  sensitive access.
- `INFERRED` observations are hidden unless the policy grants inferred access.

Observations now inherit artifact sensitivity when the parser does not set one
(the previous fallback was unreachable). This makes a credential dump's derived
observations `secret` rather than silently `internal`.

The policy is readable by members and changeable only with environment manage
rights. Changes are audited as `observation_policy.updated`.

## 3. Observation review lifecycle

`environment_observation_reviews` stores every transition. Allowed moves:

```text
OBSERVED  -> HYPOTHESIS | VALIDATED | REFUTED
INFERRED  -> HYPOTHESIS | VALIDATED | REFUTED
HYPOTHESIS -> VALIDATED | REFUTED | STALE
VALIDATED -> REFUTED | STALE
REFUTED   -> HYPOTHESIS
STALE     -> HYPOTHESIS
```

Rules:

- Only `active`, non-superseded observations can be reviewed.
- `VALIDATED` and `REFUTED` require `evidence_ref`.
- `evidence_ref` must be `artifact:<id>` or `observation:<id>` in the same
  Environment.
- The update is compare-and-set on the previous state; a concurrent review that
  changes the row first causes a conflict instead of a lost update.
- Review history and an `observation.reviewed` audit event are written in the
  same transaction as the state change.

Reviews are HTTP-only. An attached agent can request retrieval but cannot
promote its own conclusion unless a human (or an HTTP client holding
`project:write`) calls the review endpoint.

## 4. Cross-artifact relationships

`environment_knowledge_links` connects two environment-owned endpoints:

```text
from_kind: artifact | observation
to_kind:   artifact | observation
relation:  free-form, bounded
state:     OBSERVED | INFERRED | HYPOTHESIS
confidence, note, created_by, created_at
```

Both endpoints are verified against the Environment. The unique key prevents
duplicate identical links. Creation requires manage rights and is audited as
`knowledge.link_created`. Links are retrievable as the `link` kind with
`knowledge_link` provenance; `INFERRED` links follow the inferred policy.

Linking does not change either endpoint's epistemic state.

## 5. API

| Route | Rights |
|---|---|
| `GET /api/environments/:id/observation-policy` | member |
| `PUT /api/environments/:id/observation-policy` | manage |
| `POST /api/environments/:id/observations/:observationId/review` | manage |
| `GET /api/environments/:id/observations/:observationId/reviews` | member |
| `GET /api/environments/:id/knowledge-links` | member |
| `POST /api/environments/:id/knowledge-links` | manage |

Observation list routes accept `include_sensitive` and default to excluding
inferred unless policy allows it.

## Implemented

- AES-256-CTR + HMAC-SHA256 for chunks and objects, transparent range reads.
- Keyring with active-key rotation and legacy plaintext fallback.
- Startup configuration through YAML and environment variables.
- Encryption-aware recovery, classification, verification and consolidation.
- Observation access policy with members/managers/disabled modes.
- Policy intersection in API retrieval and MCP retrieval.
- Sensitivity inheritance and `secret`/`restricted` filtering.
- Review transitions, evidence validation, compare-and-set and history.
- Cross-artifact links with ownership validation, audit and retrieval kind.
- Tests: encryption round-trip/range/tamper/recovery/key rotation, policy modes,
  review transitions/evidence/audit, link scoping/duplicates/audit/retrieval,
  endpoint authorization, sensitivity gating.

## Partial

- Rotation is read-compatible, but existing artifacts are not re-encrypted and
  there is no rewrap endpoint or key retirement check. A new artifact whose
  plaintext matches an existing plaintext object reuses that plaintext object
  through content-addressed dedupe.
- The keyring is loaded at startup; adding a key needs a restart.
- HMAC is verified when a sequential read reaches EOF or `Verify` runs. A pure
  range read decrypts without authenticating the returned prefix.
- Access policy is one environment-level setting, not per-agent, per-capability
  or per-purpose.
- Evidence validation proves existence and same-Environment ownership, not that
  the evidence is appropriate to the claim.
- Review and links have no workspace UI; they are API-only.
- The observation list caps and the UI still show a flat, small slice.

## Not implemented

- KMS/HSM integration, per-environment envelope DEKs, rewrap/re-encrypt jobs.
- Key creation, retirement and usage audit events.
- Per-agent identity policy and purpose-scoped projection.
- Explicit `origin` field separating deterministic and model-authored
  observations (parser identity is currently the proxy).
- Automatic cross-artifact correlation; links are manual.
- Retention, legal hold and remote replication.
- Archive, SQLite, PCAP, PDF and binary parsers.
- Previously reported capture gaps remain: unscoped external MCP, WebShell
  write confirmations, C2 tasks without a conversation.

## Verification

```
go build ./...                                              pass
go test ./internal/artifactstream ./internal/database \
       ./internal/handler ./internal/tooloutput ./internal/security
                                                             pass
go test ./internal/agent                                     pass
go test ./internal/app -skip TestMainServerMuxHTTPRedirectAndHTTPS
                                                             pass
node --check web/static/js/environment.js                    pass
node --test web/static/js/environment-workspace-ui.test.cjs  pass
```

`TestMainServerMuxHTTPRedirectAndHTTPS` still fails only because this sandbox
denies `listen 127.0.0.1:0`.

## Acceptance mapping

| Required outcome | Result |
|---|---|
| Sensitive bytes unreadable at rest | yes, chunks and objects |
| Tampered ciphertext detected | yes, HMAC at EOF/Verify |
| Old key remains usable after rotation | yes |
| Agent cannot self-grant sensitive access | yes, policy intersection |
| Viewer cannot change policy | yes |
| Unsupported promotion rejected | yes |
| Validation needs evidence | yes, same-Environment ref required |
| Promotion is audited and replayable | yes, review history + audit |
| Cross-Environment link rejected | yes |
| Duplicate link rejected | yes |
| Links retrievable with provenance | yes |
