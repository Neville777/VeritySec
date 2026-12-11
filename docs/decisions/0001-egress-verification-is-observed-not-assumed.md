# 0001 — Egress verification is observed, not assumed

Status: accepted.
Applies to: `environment-egress-enforcement-v1`.

## Context

The environment owns an egress profile. Injecting it into a command proves that
VeritySec propagated configuration; it does not prove the tool used that route.
A container may not have received the variables, a raw-socket tool may ignore
them, or a proxy may be unreachable. Reporting `egress.applied` as if routing
were verified would let an environment claim a source address it never used.

## Decision

Keep four separate facts and never let one imply another:

1. `egress.configured` / `egress.removed` — the profile changed.
2. `egress.resolved` — a call was bound to a profile revision.
3. `egress.applied` — the revision was injected into one execution
   (`execution_id` is mandatory in the detail).
4. `egress.verified` / `egress.verification_failed` — an independent probe run
   **from the same execution boundary** observed the outbound path and returned
   an IP (or failed).

The probe runs in the pinned container image and network for container
executions, and through the pinned proxy/interface for host executions.
A verification record always carries the execution ID and pinned profile
revision.

## Consequences

- Every execution with a profile pins the exact revision write-once. A resume
  reuses the pin (`egress.recovered`) instead of the current profile.
- Verification is asynchronous: tool latency is unaffected, but a failure, a
  timeout, or a missing `curl` in the image is recorded as
  `verification_failed`.
- `egress.verified` means "the path observed by the probe returned a public IP".
  It does not yet assert an expected IP, resolver, or raw-socket path.

## Rejected alternatives

- **Host-level `curl https://ifconfig.me` as proof.** It verifies the app host,
  not a containerized tool.
- **Treating `egress.applied` as verification.** Declaration is not evidence.
- **Applying the current profile on resume.** That silently changes the network
  path of an execution already approved under another revision.
- **Falling back to ambient networking when propagation is impossible.** A
  container with `network=none` and a proxy profile is refused instead.
