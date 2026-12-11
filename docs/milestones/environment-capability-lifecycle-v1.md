# Milestone: Environment Capability Lifecycle v1

Status: implemented on `feature/investigations`.
Previous milestones: `environment-owned-execution-v1` and
`environment-owned-execution-v2`.

## What this milestone changes

Before this milestone the environment could override a capability's status and
trust, but a capability had no independent identity, no provenance, no history
and no separation between discovery, installation, validation, trust, approval
and execution. `SetEnvironmentCapability` could jump straight to "available and
trusted", which made a capability executable without any of the steps in
between.

A capability is now an environment-owned object with its own lifecycle. The
environment can discover, install, validate, promote, approve, activate,
quarantine, restore, revoke and replace it, and every step is recorded.

```text
discovered → installed → validating → unverified → verified → approved → active
                                ↘ (fail) installed
                                             any ──► quarantined ──► (restore)
                                             any ──► revoked ──► discovered (new revision)
```

Each distinction is explicit:

- Discovering a capability records provenance; it does not install it.
- Installing it means the implementation is present; it does not trust it.
- Validating it records a result; it does not authorize it.
- Promoting it trusts the validation; it still does not authorize execution.
- Approving it is a person taking responsibility for it.
- Activating it makes it executable.
- Quarantining, revoking and replacing it take authority away again.

Only the `approved` and `active` states execute. Every other state is refused
at dispatch with the state named in the reason.

## Capability identity and provenance

`environment_capabilities` now carries, in addition to the effective status and
trust derived from the lifecycle state:

- `state` — canonical lifecycle position.
- `source` — where the capability came from (`builtin`, `mcp://server`, a
  package reference, a URL).
- `implementation` and `implementation_version` — what implements it.
- `manifest_hash` — the artifact identity recorded at discovery and checked at
  installation.
- `dependencies` — declared dependencies (JSON list).
- `validation_result`, `validation_detail`, `validated_by`, `validated_at`.
- `installed_by`, `installed_at`, `approved_by`, `approved_at`,
  `activated_by`, `activated_at`.
- `quarantined_from` — the state a quarantine can be restored to.
- `replaced_by`, `reason`.
- `version` — the capability revision. Approvals bind to it, so any lifecycle
  change invalidates decisions made against an older revision.

`environment_capability_versions` stores one immutable snapshot per revision.
The current row is only the latest projection; history survives revocation and
replacement.

## Time and revision

- Discovery is idempotent for the same manifest hash.
- Discovery with a different manifest hash on an existing capability is
  refused; the caller must replace it.
- Every transition bumps `version`, writes a history snapshot and appends
  `capability.discovered|installed|validating|validation_passed|
  validation_failed|promoted|approved|activated|quarantined|restored|revoked`
  to the environment audit chain.
- Replacement revokes the current revision and starts a new revision in
  `discovered`. The replacement must pass the whole lifecycle again.

## API

| Method | Path | Effect |
|---|---|---|
| POST | `/api/environments/:id/capabilities` | Discover (`tool_name`, `source` or `implementation`, versions, `manifest_hash`, `dependencies`) |
| POST | `/api/environments/:id/capabilities/:tool/install` | Discovered → installed |
| POST | `/api/environments/:id/capabilities/:tool/validate` | Installed → validating (no `passed` field) |
| POST | `/api/environments/:id/capabilities/:tool/validate` | Validating → unverified/installed (`passed`, `detail`) |
| POST | `/api/environments/:id/capabilities/:tool/promote` | Unverified → verified |
| POST | `/api/environments/:id/capabilities/:tool/approve` | Verified → approved |
| POST | `/api/environments/:id/capabilities/:tool/activate` | Approved → active |
| POST | `/api/environments/:id/capabilities/:tool/quarantine` | Any non-revoked → quarantined |
| POST | `/api/environments/:id/capabilities/:tool/restore` | Quarantined → previous state |
| POST | `/api/environments/:id/capabilities/:tool/revoke` | Any → revoked |
| POST | `/api/environments/:id/capabilities/:tool/replace` | Revoke + discover a new revision |
| GET | `/api/environments/:id/capabilities/:tool/history` | Immutable revision history |
| PUT | `/api/environments/:id/capabilities/:tool` | Legacy override (kept; now also records lifecycle state) |

Reads require `project:read`; transitions require `project:write` and
environment editor/owner membership. Invalid transitions return `409`, unknown
capabilities `404`.

The agent gains a read-only `environment_capabilities` tool: list lifecycle
state, inspect provenance and read history. Agents can see what they may
execute, but cannot authorize themselves.

The environment panel shows the lifecycle list with actions gated by the
capability's current state (Install, Validate/Pass/Fail, Promote, Approve,
Activate, Quarantine, Restore, Replace, Revoke) plus a discovery form.

## Tests

| Test | Result |
|---|---|
| `internal/database/environment_capabilities_test.go` | pass |
| `internal/app/capability_lifecycle_http_test.go` (real router: login, RBAC, transitions, history, audit) | pass |
| `internal/app/environment_policy_enforcement_test.go` (lifecycle and approval-revision tests) | pass |
| `internal/database/environment_policy_test.go` | pass |
| `internal/app/` (full, excluding the sandbox socket test) | pass |
| `internal/handler/` | pass |
| `internal/mcp/`, `internal/multiagent/`, `internal/security/` | pass |
| `go vet ./internal/database/ ./internal/app/ ./internal/handler/ ./internal/mcp/` | pass |

The tests cover: no dispatch before approval; validation failure returning to
installed; invalid transitions (`409` semantics); quarantine/restore; revocation
being terminal; replacement starting at discovered with a higher revision and a
complete history; provenance requirements; idempotent discovery; legacy rows
keeping their previous execution grant; and approval invalidation when the
capability revision changes after a decision.

## Implemented / partial / not implemented

Implemented:
- Independent capability identity with source, implementation, version,
  manifest hash and dependencies.
- Explicit lifecycle with enforced transitions and derived execution gates.
- Immutable revision history and audit events for every transition.
- Quarantine, restore, revoke and replace.
- Approval decisions bound to the capability revision.
- Read-only agent tool and panel controls.

Partial:
- Separation of duties is not enforced: the same environment member can
  validate, promote and approve. The steps are distinct and recorded, but not
  person-separated.
- Replacement is a revoke followed by a discovery in two transactions. A failure
  between them leaves the capability revoked (safe, but not atomic).
- `manifest_hash` is recorded and compared; the binary/artifact is not hashed by
  the server during installation.
- Validation records an external result. There is no built-in sandboxed
  validation harness that runs the capability and produces the result.
- Discovery is explicit. The environment does not yet scan the tool registry or
  a repository for new capabilities automatically.

Not implemented:
- Automatic acquisition and installation (downloading, building, resolving
  dependencies).
- Signed capability manifests and a trust root above the environment.
- Revocation of already-running executions (revocation affects dispatch).
- Capability inheritance between environments.

## Known limitations

- Docker and browser verification were not possible in the working sandbox
  (the sandbox denies socket syscalls, including localhost). The HTTP surface
  is instead verified in process through the real router with an in-memory
  request recorder: login, RBAC, every lifecycle transition, the 409 for an
  invalid transition, history and audit verification. Still unverified against
  the rebuilt image: the browser panel and model-driven dispatch.
- The running containers remain on the v1 image.
- `TestMainServerMuxHTTPRedirectAndHTTPS` binds a TCP socket and fails with
  `operation not permitted` in the sandbox; unrelated to this milestone.
