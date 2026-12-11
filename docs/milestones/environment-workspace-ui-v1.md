# Milestone: Environment Workspace UI v1

Status: implemented on `feature/investigations` (uncommitted at time of writing).
Previous milestone: `environment-execution-authorization-v3`.

## What this milestone changes

The environment workspace is still one chat plus one persistent panel. This
milestone makes the panel legible, theme-aware and non-obstructive:

- The panel no longer covers the conversation. On viewports wider than 900px it
  pushes the chat left (`chat-container.environment-open { padding-right: 400px }`).
  Below 900px it remains a full-width overlay, which is the only workable
  layout on a phone.
- The panel is built only from shared theme tokens (`--bg-primary`,
  `--text-primary`, `--border-color`, `--accent-color`, ...), so `data-theme`
  light, dark and system preference all apply without a second stylesheet.
- State is grouped into five numbered domains with consistent semantics:
  `01 Work memory`, `02 Knowledge memory`, `03 System memory`,
  `04 Capabilities`, `05 Governance and trust`. Each card shows one primary
  count and a secondary line; clicking a card opens and scrolls to its section.
- Facts moved out of Knowledge into System memory, so the same record is no
  longer counted in two domains. Knowledge now shows evidence and the attack
  chain; Governance shows members, pending approvals and policy.
- Sections auto-open on the first render of an environment when they have
  content, then stay under the user's control (`<details>` state is not
  re-rendered).
- Updates animate without flashing the whole panel: new rows enter with
  `is-new`, changed counts pop with `is-changed`, the refresh button spins and
  a thin indeterminate bar shows while the environment is fetching,
  `updated HH:MM:SS` is stamped with a short live pulse. All of this is disabled
  under `prefers-reduced-motion`.

## Implemented

- Numbered five-domain hierarchy and jump navigation.
- Theme-token styling; no hardcoded light backgrounds in the panel block.
- Chat push-left layout at `min-width: 901px`.
- Members and attack-chain data are fetched and rendered in their domains.
- Per-environment refresh state, last-updated stamp, `aria-busy`, Escape to
  close, focus moved to the panel title on open.
- Static UI tests in `web/static/js/environment-workspace-ui.test.cjs`
  (8 tests, passing).

## Partial

- Live updates are event-driven (`task:started/completed/failed/cancelled`,
  conversation change, manual refresh). There is no server push; a background
  task that produces no chat event updates on the next poll, not immediately.
- Lists are capped (5 rows by default, 6 for work items). Deeper history needs
  the per-domain pages that do not exist yet.
- Below 900px the panel overlays instead of pushing.
- The panel shows counts and recent rows, not per-item event timelines for
  evidence/facts. Work items already have the timeline endpoint; evidence and
  facts do not.

## Not implemented

- Environment-scoped artifact/evidence browser (`GET /api/environments/:id/artifacts`
  does not exist; see `docs/exfiltrated-data-storage.md`).
- Client-side routing to a canonical environment URL; the panel follows the
  active conversation.
- WebSocket/SSE subscription to environment changes.
- Per-domain accent colors or icons beyond the numbered cards.

## Verification

- `node --check web/static/js/environment.js`
- `node web/static/js/environment-workspace-ui.test.cjs` — 8/8 pass.
- Full `.cjs` suite: 34/49 files pass; the 15 failures are pre-existing
  (`web/static/i18n/zh-CN.json` is missing, plus stale script-order and
  settings-section assertions) and do not import `environment.js`.
- Rendering was checked with a static harness in `wkhtmltoimage` for light and
  dark tokens. A real Chromium/Playwright run was not possible in this sandbox
  (`setsockopt`/`shutdown` are not permitted), so push-left was verified from
  the CSS rule and class toggling rather than a live browser.
