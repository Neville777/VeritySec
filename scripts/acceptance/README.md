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
