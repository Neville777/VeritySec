# 0002 — Authorization decisions bind their full context

Status: accepted.
Applies to: `environment-execution-authorization-v3`.

## Context

An approval that names only a tool can be replayed under a different policy,
capability revision or network path. The reviewer approved one operation; the
dispatcher may then perform another.

The same applies to revocation: an approved row that survives a quarantine or a
membership removal is authority that no longer corresponds to the live
environment.

## Decision

1. Approval request keys include environment, conversation, requester, tool,
   canonical argument hash, policy version, capability version **and egress
   profile revision**. Every element is part of the SHA-256-derived key.
2. A changed element makes the old approval inapplicable. The dispatcher creates
   a new request and invalidates the old row rather than reusing it.
3. Capability quarantine/revoke and membership removal invalidate outstanding
   approvals and audit the invalidation.
4. Dispatch rechecks the capability gate and environment membership immediately
   before execution; approval consumption is one atomic conditional update.

## Consequences

- A profile edit or capability change requires a human decision again. That is
  intentional friction on the security boundary.
- Revoking access takes effect for the next dispatch without deleting history.
- Invalidated rows remain inspectable; `decision_reason` says why.

## Explicit non-goal

Revocation is **dispatch-scoped**. It does not terminate a process already
running. Killing running work needs its own policy and cancellation plumbing and
must not be implied by "revoked".

## Rejected alternatives

- **Binding only the tool name.** Replayable across revisions.
- **Mutating approvals in place on change.** Loses the decision history.
- **Treating the approval as a session grant.** One approval authorizes one
  execution, not everything that follows.
- **Guessing the egress revision at dispatch.** The pin must come from the same
  resolved context the key was built from.
