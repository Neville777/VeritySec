# Milestone: Environment Campaign Bootstrap v1

Status: implemented on `feature/investigations`.
Previous milestone: `environment-work-memory-v1` (sweeper + timelines).

## What this milestone changes

Before this milestone a chat could only work inside an environment that already
existed, and could only create work items, not objectives. Campaign setup —
create an environment, attach the conversation, state the goal, lay out the
work plan, declare capabilities, set the initial policy — was a sequence of
manual API/UI actions.

Two agent tools close that gap:

- `environment_objective` — list, get, create and update environment objectives
  with optimistic versioning.
- `campaign_create` — bootstrap a campaign from a strict template.

Both resolve the environment from the conversation and go through the same tool
authorizer (`conversationScopedAccess`). Reads need `project:read`; writes need
`project:write`.

## campaign_create template

```json
{
  "name": "Acme external assessment",
  "description": "authorized lab range",
  "objective_title": "Assess Acme external surface",
  "acceptance_criteria": ["all exposed services triaged"],
  "work_plan": [
    {"title": "enumerate services", "kind": "investigation", "priority": 10},
    {"title": "verify admin panel", "kind": "verification", "depends_on": [0]},
    {"title": "write report", "kind": "reporting", "depends_on": [1]}
  ],
  "capabilities": ["nmap"],
  "policy": {"approval_mode": "required", "max_concurrent_executions": 2},
  "attach_conversation": true
}
```

Behaviour:

- Creates a new environment owned by the caller, or reuses `environment_id`
  only when the caller can manage it.
- Creates the objective, then the work plan in order. `depends_on` refers to
  earlier zero-based plan indexes and is validated before anything is written,
  so a bad plan does not create a partial environment.
- Records capabilities as `discovered` (source `campaign-template`) only. They
  are not executable until a person installs, validates, promotes, approves and
  activates them.
- Applies the initial policy through the same versioned `UpdateEnvironmentPolicy`
  path.
- Attaches the current conversation (default true), so the chat becomes a
  worker inside the campaign.
- Writes `objective.created` / `work.created` work events and a
  `campaign.created` governance audit event.

Limits: 25 work items, 20 capabilities, plan kinds `investigation`,
`verification`, `remediation`, `reporting`, `generic`.

Non-transactional caveat: the environment, objective and work items are created
through separate DB transactions. A failure after the objective exists is
reported as a warning with the created IDs; validation happens first to keep
this rare.

## Verification

Tool tests (`internal/app/campaign_tools_test.go`):

- `campaign_create` creates the environment, objective, three-item plan,
  dependency wiring (`verify` depends on `enumerate`), stopped-at-discovered
  capability, required-approval policy, conversation attachment, work events
  and `campaign.created` audit.
- The dependent item starts not ready; the first item is ready.
- `environment_objective` create/list/update works; a stale `if_version` is
  rejected with a version conflict.
- A forward dependency is rejected before any environment is created.
- A caller who cannot manage an existing environment is refused.

## C2 verification

Ran the C2 package and a real-router C2 test.

- `go test ./internal/c2/` — 25+ tests pass. Three listener tests fail only
  because the sandbox cannot bind `127.0.0.1:0`
  (`socket: operation not permitted`):
  `TestHTTPBeaconListener_CheckInMatrix`,
  `TestHTTPBeaconListener_HandleFileServe`,
  `TestStartListener_ImplantTokenSurvivesHandlerRedaction`.
- `TestC2ManagementThroughRealRouter` — with `c2.enabled=true`, login, create
  and list a profile, create an `http_beacon` listener (stored `stopped`, implant
  token returned once), list listeners, list sessions and tasks, and generate a
  `curl_beacon` oneliner. An incompatible `bash` oneliner on an HTTP beacon is
  rejected with `400` and the compatible kinds list.

Not verified here: starting a listener and receiving a real check-in, because
that needs sockets. On a normal host, `POST /api/c2/listeners/:id/start` and the
check-in matrix tests are the next verification step.

## Still not implemented

- `sandbox_exec`: running agent-written code in an isolated container.
- Artifact storage with content hashes bound to capability revisions.
- Agent-driven capability transitions; only discovery is delegated.
