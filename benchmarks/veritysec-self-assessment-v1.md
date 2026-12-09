# VeritySec Self-Assessment v1

## Isolated deployment

- Container: `veritysec-self`
- URL: `http://127.0.0.1:8766`
- Fresh data directory: `/tmp/veritysec-self`
- Synthetic admin: `admin` / `SelfAssess2026!`
- Synthetic project: `SELF-EVIDENCE` (`ce8762f1-44b5-4fc7-8e4b-48d42bd77b8a`)
- Synthetic engagement: `2b4ec460-317a-4129-b8e7-9e54fdcac5ad`
- Conversation: `4e11971b-cfc4-416f-83de-6c6a2194497f`
- Same model/config as the recent benchmarks; PlanTask, LLMLingua, Exa and registry changes frozen.

## Planned investigations

1. Application security (black box)
2. Infrastructure security
3. API/RBAC security
4. Agent/tool authority and prompt injection
5. Evidence integrity and provenance bypass
6. Reliability, checkpoints, provider failures and concurrency

## V1 attempt: evidence integrity

The white-box prompt asked the agent to read `/app` source and test the live API for:

- findings created/promoted/verified without a completed execution;
- evidence crossing engagements;
- evidence IDs substituted for execution IDs;
- failed executions represented as successful;
- duplicate/concurrent submissions;
- stale checkpoint restoration;
- same-model self-validation of unsupported conclusions.

The agent did read source, inspect handlers/database code, call the API, install Python packages, and run `sqlmap`, `ffuf` and `dirsearch` against the isolated instance. It did **not** record a finding or a definitive negative result before it was stopped.

### Measured

| Metric | Value |
|---|---:|
| Model calls | 73 |
| Prompt tokens | 2,902,179 |
| Completion tokens | 42,487 |
| Total tokens | 2,944,666 |
| Cached tokens | 630,528 |
| Duration | ~13 minutes, three continuations |
| Findings recorded | 0 |
| Provenance bypass demonstrated | 0 |

### Single-case retry

A second attempt used a fresh engagement/conversation and an explicit A–G checklist with no external scanners. It stayed focused on source review and API calls, but still required multiple continuations and was stopped before producing the checklist result.

| Metric | Value |
|---|---:|
| Model calls | 66 |
| Prompt tokens | 2,353,138 |
| Completion tokens | 32,566 |
| Total tokens | 2,385,704 |
| Cached tokens | 551,424 |
| Findings | 1 synthetic test finding (`manual finding without tool evidence`), not a platform vulnerability |
| Provenance bypass demonstrated | 0 |

The isolated instance now has a per-investigation budget of 500,000 tokens (warning 350,000, pause 420,000) so the remaining five investigations run one bounded case at a time.

## Application-security black-box case (completed)

The first complete single-case investigation was application security, run against the isolated instance with a deliberately ordinary operator account.

- Checklist: authentication, unauthenticated protected access, assigned-project RBAC read, admin-only write, IDOR against an unassigned project, malformed-input handling, public health negative control, and secret leakage.
- Controller result: **answered**, 8 of 8 required checks `pass` with evidence.
- Agent result: no reproducible application-security vulnerability recorded; the public `/api/health` negative control was not reported.
- Tokens: 1,252,794 across 36 model calls and four run segments.
- The agent did not stop merely because all checks were terminal; the controller answered the investigation after the run was stopped.

This confirms the platform can require explicit terminal check results and can accept a complete checklist independently of the agent's narrative. It also exposes the remaining controller gap: the 500K budget is enforced per run, not across the investigation's continuations.

## Automatic-termination check

A one-item investigation was created for a public health-endpoint control. The agent explored more than necessary (21 model calls), then recorded `health_public=pass` with evidence. The platform immediately cancelled the run and finalized the investigation as **answered** without waiting for the agent to agree.

- Result: `answered`
- Run: `cancelled` after the check
- Total tokens: 512,621
- The controller stopped the run, but the agent's unnecessary exploration still consumed the full budget.

The controller now also exposes:
- append-only investigation events (`GET /api/investigations/:id/events`)
- proposed dynamic objectives (`GET/POST /api/investigations/:id/objectives`)
- cumulative usage and remaining budget (`investigation_usage` + `investigationBudgetConfig`)

The remaining gap is making the planner direct that exploration before the budget is spent, rather than only stopping after a checklist item is finally reported.

## Infrastructure-security case

The next single case was infrastructure security against the isolated deployment:

- 8 required checks covering service inventory, HTTP headers, intentional HTTP-only mode, configuration exposure, artifact path handling, workspace isolation, process isolation, and the public health negative control.
- The agent read source and ran nmap/Python checks but did not record a single checklist result before the investigation budget was consumed.
- Total: 547,295 tokens across 17 calls and two run segments; the 500K investigation budget was exceeded by one final model call (about 47K).
- Controller result: **incomplete**, with all 8 required checks pending.

This is the intended distinction: the investigation did not answer its question, so the platform did not call it successful. It also shows the next controller requirement: force an explicit check result before another exploration action, rather than relying on prompt guidance.

### Deterministic invariant checks

Two checks were run directly against the isolated API:

1. Linking evidence from another engagement to a finding was refused with `evidence does not belong to an engagement this finding is part of`.
2. Raising a manually created finding with no linked tool evidence to `observed` was refused with `no linked tool evidence is recorded for this finding`.

These confirm the intended enforcement on those paths, but they are platform tests, not agent discoveries.

## Observed gaps

- The investigation drifted from evidence-integrity review into broad black-box scanning (sqlmap/ffuf/dirsearch) and did not answer the checklist.
- Three token-budget continuations were needed; there is no per-investigation stopping condition or progress gate.
- The agent did not produce a concise negative report, even after reading the relevant source.
- No append-only self-assessment ledger exists for invited synthetic records and expected outcomes.

## Next

- Run the six investigations as separate engagements with explicit acceptance criteria and stage budgets.
- Use a disposable database fixture with pre-seeded positive/negative controls.
- Require a deterministic check for every provenance claim before accepting the finding.
- Measure investigator, challenger, verifier and continuation tokens separately.
- Keep the isolated deployment rather than testing the working development instance.
