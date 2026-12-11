# Milestone: Environment Egress Enforcement and Verification v1

Status: implemented on `feature/investigations`.
Previous milestone: `environment-egress-profile-v1`.
Next milestone (recommended): capability-scoped claims and revocation hardening.

## The question this milestone answers

`environment-egress-profile-v1` proved that a profile *reaches* an execution. It
did not prove that the tool used it. This milestone separates three facts that
were previously collapsed into one audit event:

| Fact | Event | Meaning |
|---|---|---|
| The profile was created or changed | `egress.configured` / `egress.removed` | Configuration history |
| The profile was resolved for a call | `egress.resolved` | The authorizer bound the call to a profile |
| The profile was injected into an execution | `egress.applied` | The executor propagated it, with `execution_id` |
| A resumed execution kept its original revision | `egress.recovered` | Recovery reused the pin |
| The boundary's observed path matched the pin | `egress.verified` / `egress.verification_failed` | Independent observation |

`egress.applied` is propagation. `egress.verified` is observation. Neither one
is the other.

## Implemented

### Pinned revision

- `environment_execution_egress` stores one row per execution: environment,
  conversation, tool, profile name/version, runtime, image/network snapshot.
  `INSERT OR IGNORE` makes it write-once.
- A profile update, a retry, or an execution recovery cannot move an execution
  to a new path. `authorizeEnvironmentToolUse` reads the pin on resume and fills
  the resolved environment from it instead of the current profile, auditing
  `egress.recovered`.

### Container propagation

- `sandbox.Options.Env` is forwarded as validated `docker run --env KEY=VALUE`
  entries (key regex, no newline/NUL, sorted for determinism).
- The executor builds the container environment from the resolved profile:
  proxy variables (upper and lower case), `NO_PROXY`, and the
  `VERITYSEC_EGRESS_*` / `PROXYCHAINS_CONF_FILE` markers. Host and container
  executions now carry the same profile values.

### Tool network compatibility

- `ToolConfig.Network` declares `tcp_proxy`, `raw_socket`, `any` or empty.
- The executor refuses dispatch when:
  - a raw-socket tool has a proxy profile but no `proxychains_conf`;
  - a container runs with `network=none` while the profile needs a proxy or DNS;
  - a tool declares an unknown network mode.
- A refusal returns an error result and never starts a command, so the
  environment cannot report a path the tool never received.

### Boundary verification

- After the profile is pinned, a probe asks the *pinned execution boundary* for
  its public address: a container probe runs `curl` inside the same image and
  network, a host probe uses `curl --proxy`/`--interface` or
  `proxychains4 -f <conf> curl`.
- The result is stored in `environment_egress_verifications` with the
  execution ID, profile name/version, method, observed IP, detail and actor, and
  audited as `egress.verified` or `egress.verification_failed`.
- Verification runs asynchronously so it does not delay the tool. A failed or
  timed-out probe is recorded as `verification_failed`, never as verified.

### Reading the evidence

- `GET /api/environments/:id/egress/verifications[?execution_id=]` — environment
  readers; membership checked, foreign executions return nothing.
- `GET /api/environments/:id/executions/:executionId/egress` — the pin plus its
  observations; an execution pinned to another environment is `404`.
- The `environment_egress` agent tool shows the latest observations
  (`verified`/`verification_failed`, method, `observed_ip`, execution ID) and
  says explicitly when no execution has been verified yet.

## Partially integrated

- **DNS and bind are advisory.** They are forwarded as
  `VERITYSEC_EGRESS_DNS` / `VERITYSEC_EGRESS_BIND` and used by host probes
  (`--interface`), but tools that ignore those flags still use ambient DNS and
  routing. Verification with a proxy proves the proxy egress, not the resolver.
- **Raw-socket proxying is delegated to proxychains.** `nmap`/`masscan` can be
  routed only when the agent invokes `proxychains4`; masscan's raw-packet model
  is not transparently proxied by environment variables.
- **No expected-IP comparison.** `egress.verified` means "the boundary returned
  a public IP through the configured path". It does not compare against an
  expected static egress IP because the profile has no such field yet.
- **Credentials remain plaintext at rest.** Proxy credentials are stored in
  `proxy_url` and passed to containers via `--env` (visible in the host process
  list for the `docker run` invocation). Audit details record only booleans;
  the agent tool redacts the password.
- **Profile editors.** Any environment owner/editor (or linked project writer)
  can change the profile; there is no separate "egress approver" role. Running
  executions are insulated by the pin, but a new execution sees the new profile.
- **Approvals bind the tool and arguments, not the egress revision.** The
  revision is pinned at dispatch. A profile change between approval creation and
  retry means the retry is pinned to the new revision; it is audited, but the
  approval itself does not carry the old revision.
- **Refusals are visible in the execution result.** An incompatible
  tool/profile combination returns an error result and never starts a command;
  the refusal is not yet a separate environment audit event.
- **Container probe depends on the image.** The probe image must contain
  `curl`; a minimal image records a failed verification rather than a false
  pass.

## Not implemented

- Transparent interception of raw-packet tools (no proxychains requirement).
- Enforced resolver and source-address binding for arbitrary tools.
- Static expected-IP / ASN assertions on the observed egress.
- Encrypting proxy credentials at rest or hiding them from `docker run argv`.
- A background re-verification schedule independent of execution.
- Compatibility metadata for DNS behavior, bind support and container
  networking in the capability manifest; only `network` is declared today.

## Verification

Database:

- `TestPinExecutionEgressIsWriteOnce` — a second pin with a new revision is
  ignored; recovery keeps the original.
- `TestRecordEgressVerificationValidatesAndLists` — status validation,
  execution filter, environment isolation.
- `TestEgressEvidenceTablesAreIdempotent` — init can run repeatedly.

Security:

- `TestEgressCompatibilityErrors` — tcp/raw/any/unknown, proxychains required,
  `network=none` fail-closed.
- `TestContainerExecutionReceivesEgressEnv` — the fake `docker` receives
  `--env HTTP_PROXY=...`, `NO_PROXY`, `VERITYSEC_EGRESS_ENVIRONMENT`.
- `TestContainerExecutionRefusesUnpinnableRawSocketProfile` — masscan-style
  raw-socket tool with a proxy and no proxychains is refused before running.
- `TestExecutorPinsThroughObserverBeforeDispatch` /
  `TestEgressObserverFailureRefusesExecution` — pinning precedes dispatch; a
  pin failure blocks execution.
- `TestProbeEgress*` / `TestEgressProbeCommandDryRun` — host, proxychains and
  container probe construction and output parsing.

Sandbox:

- `TestBuildRunArgsForwardsSortedEnv`, `TestBuildRunArgsRejectsUnsafeEnv`.

Application:

- `TestEnvironmentEgressObserverPinsRevisionAuditsAndVerifies` — pin, applied
  audit without credentials, verified audit with observed IP, pin survives a
  profile change.
- `TestEnvironmentEgressObserverRecordsFailedVerification` — failure is
  recorded and audited as failed, never verified.
- `TestResumedExecutionUsesPinnedEgressRevision` — resume uses the pinned
  revision and audits `egress.recovered`.
- `TestEgressToolShowsExecutionsObservationsNotConfiguration` — the agent tool
  does not claim routing before an observation exists.
- `TestEgressVerificationsThroughRealRouter` — endpoints, filters,
  cross-environment `404` and non-member `403`.

## Decision

`docs/decisions/0001-egress-verification-is-observed-not-assumed.md` records
why configuration propagation is not treated as proof of routing.
