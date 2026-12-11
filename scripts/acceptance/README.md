# Acceptance scripts

These scripts drive a live VeritySec server; they are not unit tests.

- `cross_model_resume.sh` — Environment Foundation v1 acceptance: model A starts an
  investigation, its conversation is detached, model B enters the environment and
  completes the remaining check from durable activity.

## Environment-owned execution and governance

`cross_model_resume.sh` remains the frozen acceptance test for
`environment-foundation-v1`. The `environment-owned-execution-v1` milestone
adds environment policy, capability and approval enforcement; see
`docs/milestones/environment-owned-execution-v1.md`.

## Capability lifecycle

`capability_lifecycle.sh` drives the environment-owned capability lifecycle
against a live server: discover → install → validate → promote → approve →
activate, quarantine/restore, revoke and re-discover, replacement with retained
history, invalid transitions, and audit-chain verification. It does not call a
model or a network tool.

```bash
BASE_URL=http://127.0.0.1:8765 ADMIN_PASS='...' scripts/acceptance/capability_lifecycle.sh
```

See `docs/milestones/environment-capability-lifecycle-v1.md`.

The same flow (minus the TCP listener) runs as
`TestCapabilityLifecycleThroughRealRouter` in
`internal/app/capability_lifecycle_http_test.go`, through the real Gin router
with login and RBAC, so the routes can be verified without a running server.
