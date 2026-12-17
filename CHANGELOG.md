# Changelog

## Unreleased

### Added

- Academy exercises now have a server-managed attempt lifecycle: attempts and conversation links,
  progressive hints, server-side criteria/output/evidence/tool-sequence evaluation, best-score and
  competency updates, ownership-scoped attempt/lab APIs, and isolated Docker lab provisioning,
  command execution, evidence capture, and teardown. The Academy UI and chat context menu can
  start and continue a learning session from a conversation.
- Added `POST /api/environments/:id/projects` to link an existing project to an Environment without
  moving or recreating it. Linking is idempotent, rejects cross-Environment project collisions, and
  preserves existing artifacts and conversation history while associating unowned artifacts with
  the project.
- Successful `web_search`, `web_fetch`, `web_browse`, and optional web-provider results are now
  captured as Environment artifacts, while failed calls remain ordinary tool errors.
- Added the `tools/product-demo` ClaimCheck prototype: a deterministic claim/evidence validation
  and adjudication engine with CLI, authenticated HTTP API, MCP server, cybersecurity and
  VeritySec adapters, plus integration and adversarial test suites.
- Added a Docker/tool-sandbox troubleshooting runbook covering Python venv/PATH failures, missing
  scanner binaries, host path translation, config persistence, disk cleanup, and broker-mode limits.

- AI channel `api_key`, `base_url`, and `model` accept `${ENV_VAR}` / `${ENV_VAR:-default}` placeholders, resolved when a channel is turned into a runtime model config, so an environment-held secret is never written back into `config.yaml` by saving settings. Vision and HITL audit credentials, connection tests, and model-list probes expand the same syntax.

- Added a `silkcompute` provider and channel example for Silk Compute (OpenAI-compatible, `/v1` base URL, `reasoning_effort` pass-through); it is also selectable as a per-user BYOK provider.

- AI channels now support custom HTTP request headers, environment variable and session ID placeholders; saved authentication headers can be safely used for connection testing, with independent audit identity isolation from the main channel request headers, and custom headers do not follow cross-origin redirects.

- Support configuring single-agent, multi-agent, workflow, and async task execution timeout via `agent.task_timeout_minutes`: unconfigured defaults to 600 minutes, `0` means no limit, negative values reject loading; resumed runs restart the timer, individual tool timeouts remain independent.

- The single-item download button on the vulnerability list now includes a format selection dialog, supporting Markdown and Word (.docx); Word download reuses the vulnerability read permission and includes only the selected vulnerability (#365).

- Added single-agent and multi-agent async conversation API: returns a task receipt upon acceptance, client disconnection does not stop execution; supports per-user isolated idempotent submission, persistent status and result queries, explicit cancellation, and interrupted status after service restart. Synchronous interfaces remain compatible.

- At startup, automatically check all project management tables using the unified latest SQLite definitions: create missing tables, add missing columns, no need to maintain per-column migration lists; preserves existing data and extra tables/columns, rolls back and blocks startup on structure completion failure. HITL and notification tables are included in unified initialization; historical vulnerability foreign key migration preserves extra columns, indexes, triggers, and dependent records.

### Fixed

- Auxiliary model calls (attack chains, investigation planner/evaluator, vulnerability verifiers,
  HITL audit decisions, and auto-generated project names) now resolve the conversation's serving
  AI channel instead of silently using the default channel. A named channel that is unavailable
  fails closed rather than falling through; configured model/provider identity is injected into
  agent prompts without exposing API keys, so a DeepSeek/Silk Compute conversation no longer claims
  to be Claude. Claude channels use a guardrail-compatible prompt without changing authorization
  or tool availability.
- Run progress is now measured from newly observed, non-duplicate, substantive tool output rather
  than tool-result message counts. Repeated failed/duplicate actions trigger a deterministic
  no-evidence replan instruction, token pauses require sustained stagnation above the pause budget,
  and the budget wrap-up instruction fires only near the hard budget instead of at the warning or
  pause thresholds.
- Reaching `agent.max_iterations` now returns the partial report with status
  `iteration_limit_reached` (completion `incomplete`) instead of a raw runner error; the model gets
  an iteration wrap-up instruction before the ceiling, and finalization does not mark the partial
  result verified.
- Repeated execution-runtime failures (missing Docker image, unavailable daemon, permission denied,
  or sandbox misconfiguration) carry a shared infrastructure marker and trip a per-run circuit
  breaker after three consecutive or five total failures. The run stops without another model
  call, returns `infrastructure_unavailable`, redacts error details, and preserves evidence;
  tool-install errors propagate the same classification.
- `agent.max_input_tokens_per_call` is now enforced as an upper bound on the per-call compaction
  window, and the example configuration uses a 48k cap plus a DeepSeek-compatible summarization
  profile and lower clear/trigger thresholds to stop long investigations re-sending huge prompts.
- Persisted tool output and conversation snapshot paths remain readable after project binding:
  current and legacy participant roots are accepted, conversation artifact roots are allowed,
  `read_file` is kept through reduction, and absolute paths are used verbatim rather than prefixed
  with the workspace. Malformed double-prefixed paths recover only inside an allowed root.
- Light-to-investigation phase escalation now emits an informational transition event instead of
  showing `Failed`/`context canceled`; the Environment button and floating action remain available
  before a conversation exists, and the Environment panel script's empty-state string is escaped so
  the script parses and loads cleanly. Academy progress lists now show best score and total attempts.

- Docker tool sandbox image: Python tools (including `http-framework-test`) now run from the
  `/opt/tools/venv` environment, which is built with `--system-site-packages` and is on `PATH` in
  both the image and `internal/sandbox`'s default `PATH`. The pip tool bundle (arjun, netexec,
  checkov, prowler, kube-hunter, volatility3, ...) is validated at build time instead of being
  silently skipped, `trivy` copies the `.deb`'s real `/usr/bin/trivy` binary, and the rustscan /
  terrascan downloads no longer fail on extraction.
- Direct Docker runs from the app container now translate app-side paths (`/app/data`, `/app/tmp`)
  to the host daemon's paths via `VERITYSEC_HOST_PATH_MAP` (set by `scripts/run-container.sh`).
  This fixes `install_tool` failing with permission errors on `/opt/tools/local/pipx` and tool
  files written to `/work` landing outside the repo's `data/sandbox-runs` (so work-dir capture and
  artifact ingestion read the files the tool actually wrote).
- `scripts/run-container.sh` mounts `config.yaml` read-write in direct mode so Settings saves
  (including the Storage cleanup policy) persist; added `scripts/clean-docker-space.sh` and a
  README note to reclaim space left by repeated image rebuilds.

- The Docker tool sandbox image (`docker/tools`) now really provides the tools the recipes
  reference: radare2 is installed with `ldconfig` so `r2` finds its libraries, `volatility3` is
  exposed under its recipe name (the console script is `vol`), and HashPump is built from the
  maintained fork (`hashpump`; the original repo is gone). Dropping the recursive `chmod` layer
  shrank the image from 8.0 GB to 5.4 GB.
- `install_tool` ran on the host while recipes ran in the container, so agent-installed tools
  never reached the sandbox. Installs now execute inside the image (`pipx`, `go`, `gem`) into
  `data/sandbox-tools`, which every run mounts read-write at `/opt/tools/local` and puts first on
  `PATH`; `list_tool_installs` resolves state in the image too. apt-only tools still need a rebuild.

- On startup with `container_runtime: docker`, the missing-tool check inspects the configured
  image once and logs a single line (or one actionable "image is missing, build it with ...")
  instead of ~30 false "command not installed" warnings for host binaries.

- Fixed per-user BYOK keys for Anthropic never being applied: channels report the provider as `claude` while the UI stores the key as `anthropic`, so the lookup now normalizes provider aliases (`claude`/`anthropic`, empty/`openai_compatible`/`openai`) on both save and resolve.

- Fixed WebShell batch liveness check getting stuck in “checking” due to request construction errors; use the connection's own ID to read saved credentials and restore the button after probe failure, continuing to process other connections.

- Fixed audit Agent failing to send requests to compatible gateways that do not support the thinking field; supports independent compatibility profiles, identifying default behavior by model and address.

- Fixed known officially-supported `none` OpenAI models still using server-default reasoning after disabling reasoning (#366): send by provider, endpoint, and model while preserving explicit disable parameters, overriding Planner and forced tool selection; preserves DeepSeek and third-party compatible gateway behavior, and clearly indicates tool call limitations requiring Responses.

- Prevent built-in admin from losing privileges: refuse to deactivate the built-in `admin` or remove its system administrator role; on failure, preserve original profile, permissions, and sessions; UI synchronously disables corresponding actions.

- Fixed asset management information-gathering sending unsupported `province` response field to FOFA default request causing query failure, unified to use `region`; compatible with legacy form/API field aliases, preserves imported asset provinces, and corrects intelligence field preset to `asn/org`.

- Fixed single-agent, multi-agent, role workflow, and batch tasks misidentifying lower-level call timeouts as whole task timeouts: only mark task timeout when the task context's own deadline expires, lower-level failures preserve original diagnostics; total time limit and existing retry strategy remain unchanged.

- C2 Profile and WebShell deletion of non-existent objects now uniformly returns 404; database failure during deletion returns a generic 500 message without exposing SQL errors; vulnerability and batch task lists return `[]` when no matching records exist, with HTTP contract regression tests added.

- Fixed multi-user editing of interception rules where old drafts overwrite others' modifications: same version can only be saved once successfully, conflicts preserve the draft and prompt refresh; API save must include the ETag/If-Match from the read.

- Fixed platform role update/deletion disconnecting all users: only revoke sessions of affected role members; name, description, and equivalent permission set updates keep sessions valid.

- Fixed Russian and other long-text causing dashboard status card, risk badge, and queue label overflow; sidebar and risk names wrap completely, layout adapts to card available width.

- Self-update recovery strictly validates recovery records, state, commits, and binary pairing before overwriting files; rejects missing, duplicate, or contradictory evidence, preserving recoverable state.
- Editing a stopped external MCP no longer unexpectedly starts the connection; start/stop, configuration editing, and app restart maintain consistent start/stop status.

- Login password show/hide button changed to an eye icon inside the input field; unified input field width and height, supports keyboard focus, 44px touch target, multilingual accessibility labels, and light/dark themes.
