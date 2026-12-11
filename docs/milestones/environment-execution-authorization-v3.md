# Milestone: Environment Execution Authorization v3

Status: implemented on `feature/investigations`.
Previous milestone: `environment-egress-enforcement-v1`.

This milestone closes the P0 credential exposure and the P1 approval-binding
gap from the review of `8007197`. It does **not** claim that revocation kills
already-running processes; that distinction is explicit below.

## Implemented

### Credential handling

- **Encrypted at rest.** A proxy URL containing credentials is stored as
  `enc:v1:<base64>` using AES-GCM with a key scoped to
  `secret_key + "|egress/" + environment_id`. The key comes from
  `security.secret_key` (the same secret already used for BYOK). Without a
  configured secret, profiles stay plaintext so development and tests work.
- **Decrypted only for use.** `GetEnvironmentEgress` returns plaintext to the
  authorizer/executor and to authorized profile managers; the raw stored value
  never leaves the database layer.
- **Out of process arguments.** Container egress variables are written to a
  `0600` temporary env file in the sandbox run root and passed as
  `docker run --env-file <path>`. Proxy credentials no longer appear in the
  `docker run` argv visible to `ps`. The file is unlinked when the execution
  ends.
- **Not in audit.** `egress.applied`/`egress.resolved`/verification events keep
  only booleans, status and observed IP. The `environment_egress` agent tool
  still redacts the password with `***`.

### Approval binding

- Approvals now bind `egress_version` in addition to environment, conversation,
  requester, tool, canonical argument hash, policy version and capability
  version. The value is part of the hash-derived request key, so it cannot be
  changed after the fact.
- A profile change between approval and dispatch makes the approved row
  inapplicable. Retrying creates a request for the new revision, invalidates the
  old pending/approved row, and returns an explicit "bound to egress revision N"
  message.
- `approval.requested` records the capability, policy and egress revision when
  the request is created.

### Revocation

- Quarantining or revoking a capability invalidates every outstanding pending or
  approved-unused approval for that tool in the environment.
- Removing an environment member invalidates that user's outstanding approvals
  there.
- Both write an `approval.invalidated` audit event with the count and reason.
- A changed request context (including an egress revision) also audits
  `approval.invalidated` for the superseded rows.
- Dispatch rechecks the capability gate and membership on every call, so a
  revoked user or quarantined capability cannot dispatch even if an approval row
  were still approved.
- Approval consumption remains a single atomic conditional `UPDATE ... WHERE
  used_at IS NULL`, so concurrent dispatch cannot use one approval twice.

### Expected egress identity

- Profiles accept `expected_ips` (exact addresses and CIDR ranges, normalized
  and validated).
- Probe results now record `observed`, `matched`, `mismatched` or
  `verification_failed`. An observation is never labelled matched when no
  expected identity exists.
- Events are `egress.observed`, `egress.matched`, `egress.mismatched` and
  `egress.verification_failed`; details carry the expectation and status.
- `EgressVerificationVerified` remains as an alias for `matched`.

## Partially integrated

- **Revocation is dispatch-scoped.** Revoking a capability or member prevents
  new dispatches. Already-running processes keep running under the authorization
  they started with; they are not signalled. Killing them is a separate
  cancellation policy.
- **Secret rotation is manual.** Changing `security.secret_key` makes existing
  `enc:v1:` proxy rows undecryptable until they are written again (or a
  re-encryption job exists). There is no key version inside the ciphertext.
- **Credentials still enter the container.** The env file is read by the Docker
  daemon; inside the container the proxy URL is ordinary environment. Members
  with environment read access can still retrieve the full profile.
- **Approvals do not pin the resolved profile contents**, only its revision.
  Reusing a revision number after manual database edits would reuse the binding.
- **Revocation does not cancel queued executions** that already passed
  authorization but have not started; the gate is checked per authorization
  attempt.

## Not implemented

- Cancelling running executions on revocation with an explicit policy.
- Key rotation / re-encryption tooling and key versioning in ciphertext.
- OS keystore or external secret manager integration.
- Binding approvals to resolved DNS/bind values in addition to the revision.

## Verification

Database:

- `TestEgressProxyCredentialsAreEncryptedAtRest` — ciphertext prefix, no
  plaintext in storage, decryption after reopen, failure under a wrong secret.
- `TestExpectedEgressIPsValidationAndMatching` — bad entries rejected,
  normalization, exact/CIDR matching.
- `TestApprovalBindsEgressRevision` — revision recorded, revision change blocks
  the approved row, superseded row invalidated.
- `TestCapabilityQuarantineInvalidatesApprovals` — approval invalidated plus
  audit event.
- `TestMembershipRemovalInvalidatesUsersApprovals` — membership revocation
  invalidates and audits.

Security:

- `TestContainerExecutionReceivesEgressThroughEnvFile` — `--env-file` used, no
  credential in argv, file is `0600` and removed after the run.
- `TestWriteEgressEnvFileIsPrivateAndCleaned` — file mode and rejection of
  newline values.

Application:

- `TestEnvironmentEgressObserverComparesExpectedIdentity` — observed, exact
  match, CIDR match and mismatch with the right status/event.
- `TestApprovalIsBoundToEgressRevision` — a revision change forces a new
  approval; the pending request carries the new revision.
- `TestQuarantinedCapabilityBlocksDispatchAndInvalidatesApproval` — quarantine
  invalidates the approval, dispatch fails while quarantined, and restoring the
  capability still requires a fresh approval.
- `TestEnvironmentEgressThroughRealRouter` — `expected_ips` roundtrip and
  invalid-entry `400`.
