# Chat System Audit (Phase 0)

Scope: factual audit of the existing CyberStrikeAI/VeritySec chat frontend and the Go streaming backend. Everything below was read from the source. Line numbers refer to the files as they exist now. Where something could not be verified it is marked **UNVERIFIED**.

Abbreviations: `index.html` = `web/templates/index.html`, `style.css` = `web/static/css/style.css`, `chat.js` / `monitor.js` / `chat-scroll.js` = `web/static/js/...`, backend paths are relative to `internal/`.

## 0. Headline findings

1. Only **three** of the files listed in the task are actually disabled in `index.html`: `tool-sidebar.js/css`, `widget-system.css` (its JS is also commented out, line 7872) and `chat-enhancements.js`. All the other files in the audit list (`agent-tabs`, `tool-icons`, `vuln-cards`, `attack-graph-3d`, `geoip-map`, `port-matrix`, `mitre-heatmap`, `connection-lines`, `replay-mode`, `glitch-text`, `particles-bg`, `sound-fx`, `cyber-theme`, `theme.js`) are **still loaded** (`index.html:42-72`, `7829-7874`). Several of them still touch the chat DOM (section 5).
2. `einoAgent` exists on most Eino-emitted events but **not on every event** (section 3.5).
3. The frontend already has a complete tool-call timeline, status machine, SSE parser, resume-on-refresh path and persistence. It is just all expressed as a timeline inside a single "progress" assistant message, not as separate per-tool UI blocks.
4. `chat-enhancements.js` has two real bugs (wrong event shape, swapped `addMessage` args), so it could not have worked even without the layout problem (section 5.3).

## 1. Existing chat structure

### 1.1 DOM (index.html)

| Element | Location |
|---|---|
| `#page-chat.page` | `index.html:1091` |
| `.chat-page-layout` (flex row: sidebar + chat) | `index.html:1092` |
| `aside#conversation-sidebar.conversation-sidebar` (history list) | `index.html:1094` |
| `.chat-container` (main chat column) | `index.html:1272` |
| `#conversation-header.conversation-header` (hidden until a conversation is selected; contains only the attack-chain button) | `index.html:1274-1283` |
| `#active-tasks-bar.active-tasks-bar` | `index.html:1284` |
| `#chat-messages.chat-messages` (message list) | `index.html:1285` |
| `#chat-turn-rail` + preview tooltip (turn navigation) | `index.html:1286-1292` |
| `#chat-return-latest` button | `index.html:1293-1300` |
| `#agent-plan-progress` | `index.html:1301` |
| `#chat-input-container.chat-input-container` | `index.html:1303` |
| `#chat-hitl-approval-dock` (inside input container) | `index.html:1420` |
| `#chat-file-list`, `#chat-attachment-progress` | `index.html:1423-1426` |
| `textarea#chat-input` | `index.html:1429` |
| `#chat-send-btn.send-btn` -> `sendMessage()` | `index.html:1531` |
| Hidden session-settings card `#chat-reasoning-wrapper` | `index.html:1201` |

Direct children of `.chat-container`, in DOM order: `#conversation-header`, `#active-tasks-bar`, `#chat-messages`, `#chat-turn-rail`, `#chat-turn-rail-preview`, `#chat-return-latest`, `#agent-plan-progress`, `#chat-input-container`.

### 1.2 Message renderer

Two renderers, both append into `#chat-messages`:

- `addMessage(role, content, mcpExecutionIds, progressId, createdAt, options)` at `chat.js:3560`. Builds `div.message.<role>#msg-<ts>-<n>-<rand>` > `.message-content` > `.message-bubble` + `.message-meta-footer`(`.message-time`). User text is HTML-escaped (`<br>` for newlines); assistant text goes through `window.csMarkdownSanitize.formatMarkdownToHtml(..., {profile:'chat'})` (`sanitize-markdown.js`, marked + DOMPurify from `/static/vendor/`). Stores raw text in `dataset.originalContent`, adds copy button, adds MCP call buttons when `mcpExecutionIds` present and no `progressId`, then calls `VeritySecChatScroll.applyMessageScroll`. Returns the DOM id. Counter is `messageCounter` (`chat.js:3373`).
- `addProgressMessage()` at `monitor.js:1558`. Creates `div.message.assistant.progress-message#progress-<ts>-<n>` whose bubble (`.progress-container`) contains `.progress-header`, `.progress-stage`, `#<id>-timeline.progress-timeline`, `.progress-footer`. This is the live "agent working" container. Sets `dataset.conversationId`, `turnStartedAt(Ms)`, starts `startProgressElapsedClock` (`monitor.js:1546`).
- Final assistant text is written by `upsertTerminalAssistantMessage` / `addMessage('assistant', ...)` / `updateAssistantBubbleContent` (`monitor.js:1057`) from the `response` event; the progress block is then folded into the assistant message by `integrateProgressToMCPSection` (`monitor.js:1751`), which builds `#process-details-<assistantId>` (`.process-details-container`, created in `chat.js:4121-4144`).
- History load: `loadConversation(conversationId)` at `chat.js:6452` fetches `/api/conversations/{id}?include_process_details=0` (`chat.js:6493`), calls `addMessage` per stored message, and lazy-loads details via `/api/messages/{id}/process-details?summary=1|full=1` (`chat.js:4593`, `5140`, `6407`).

### 1.3 Chat input

`#chat-input-container` is a single flex column wrapper holding: `.chat-composer-context` (project selector, role/agent/model shortcuts, HITL shortcut), HITL approval dock, attachment chips/progress, `.chat-input-field > textarea#chat-input`, upload/file buttons, send button. `sendMessage()` is `chat.js:2250`. Enter-key handling is covered by `chat-input-keyboard.test.cjs`. Drafts persist in localStorage (`DRAFT_STORAGE_KEY`). Send button state is `updateChatPrimaryActionState()` (`chat.js:1868`), CSS class `.send-btn.is-task-running` (`style.css:45759-45770`) turns it into a stop button.

### 1.4 Tool-call timeline: `addTimelineItem`

Real function: `addTimelineItem(timeline, type, options)` at `monitor.js:6751` (ends about `7035`). Behavior:

- Creates `div.timeline-item.timeline-item-<type>#timeline-item-<ts>-<rand>`; appended to the passed `timeline` element (`#<progressId>-timeline`, or the `.process-details-content` timeline when restored from DB) at `monitor.js:~7030`, then `pruneLiveTimelineIfNeeded` (live cap `LIVE_TIMELINE_MAX_ITEMS = 150`, prune chunk 50, `monitor.js:600-601`).
- Writes dataset attributes: `timelineType`, `toolName`, `toolIndex`, `toolTotal`, `toolCallId`, `toolExecutionId`, `toolSuccess`, `toolDisplayStatus`, `processDetailId`, `toolResultDetailId`, `einoAgent`, `einoRole`, `einoScope`, `orchestration`, `responseStreamId`, `createdAtIso`, usage-summary counters, HITL `interruptId`.
- For `tool_call`: parses args (`parseToolCallArgsFromData`), optionally merges an already-known result (`options.mergedResult`), and calls `setToolCallDetailState` (`monitor.js:6140`) which renders a collapsible args/result detail panel. Status classes come from `getToolCallStatusPresentation` (`tool-call-running`, `tool-call-incomplete`, completed/failed/blocked/cancelled).
- For `tool_result`: `getToolResultDisplayState` (`monitor.js:6043`) classifies the result (kinds include `blocked`, `background_running`, error, success).
- Other types handled: `thinking`, `reasoning_chain`, `planning`, `eino_agent_reply`, `workflow_*`, `cancelled`, `warning`, `eino_run_retry`, `eino_usage_summary`, `progress`, `user_interrupt_continue`, `iteration` (renders `.timeline-iteration-divider` for main scope), `hitl_*`.
- Agent labelling helpers: `timelineAgentBracketPrefix(data)` (`monitor.js:605`) prefixes titles with `[einoAgent] `; `applyEinoTimelineRole(item, data)` (`monitor.js:612`) adds `timeline-eino-role-orchestrator|sub` and `timeline-eino-scope-main|sub` classes.
- Live status transitions: `toolCallStatusMap` keyed by `progressId::toolCallId`, `updateToolCallStatus` (`monitor.js:6588`), `attachToolResultToCall`, `mergeToolResultIntoCallItem`, `finalizeOutstandingToolCallsForProgress`.
- **It is a plain global function declaration.** `tool-sidebar.js`, `vuln-cards.js` and `agent-tabs.js` all wrap it by reassigning `window.addTimelineItem`; with `vuln-cards` and `agent-tabs` still enabled it is currently wrapped twice.

### 1.5 SSE / event-stream handler

- Transport: **`fetch` + `ReadableStream` reader, not `EventSource`** (POST is required). `sendMessage` posts to `/api/eino-agent/stream` (single agent) or `/api/multi-agent/stream` (when `multiAgentAPIEnabled` and mode is an Eino orchestration) at `chat.js:~2431-2449`; body is `ChatRequest` JSON (`message`, `conversationId`, `projectId`, `role`, `attachments`, `aiChannelId`, `hitl`, `reasoning`, `finalization`, `orchestration`).
- Parsing loop: `chat.js:2449-2515`. Splits on `\n`, keeps the trailing partial line, accepts lines starting with `data: `, `JSON.parse`s them, calls `dispatchStreamEvent` -> `handleStreamEvent(eventData, progressElement, progressId, getAssistantId, setAssistantId, getMcpIds, setMcpIds, {conversationId})`. Uses `processSseDataLinesYielding` when available to avoid blocking the main thread.
- Central dispatcher: `handleStreamEvent` at `monitor.js:2945`, one `switch (event.type)` from `monitor.js:3019` to about `4260`. Handled types: `heartbeat`, `conversation`, `message_saved` (`2982`), `iteration`, `stage`, `evidence`, `workflow_*`, `eino_trace_*`, `thinking_stream_*`, `reasoning_chain_stream_*`, `thinking`, `reasoning_chain`, `tool_calls_detected`, `warning`, `finalization_*`, `hitl_*`, `user_interrupt_continue`, `eino_stream_error`, `eino_empty_response_continue`, `eino_run_retry`, `eino_model_retry`, `eino_model_failover`, `eino_usage_summary`, `iteration_limit_reached`, `eino_pending_orphaned`, `tool_call` (`3656`), `tool_result_delta` (`3699`, no-op), `tool_result` (`3703`), `eino_agent_reply_stream_start|delta|end`, `eino_agent_reply`, `progress` (`3862`), `cancelled` (`3880`), `response_start` (`3929`), `response_delta` (`3993`), `response` (`4055`), `error` (`4159`), `done` (`4217`).
- Resume paths: `attachRunningTaskEventStream(conversationId)` (`monitor.js:5716`) subscribes to `GET /api/agent-loop/task-events?conversationId=` (`monitor.js:5749`) after refresh/HITL; it reuses `handleStreamEvent`. Run-level replay uses `GET /api/runs/:messageId/events?after_seq=` with `runSeq` bookkeeping (`setRunLastSeq`, `monitor.js:2946-2949`).
- Active tasks: `loadActiveTasks` (`monitor.js:~7060`) polls `GET /api/agent-loop/tasks` (and `/api/hitl/pending`), rendered by `renderActiveTasks` (`monitor.js:7204`) into `#active-tasks-bar`.

### 1.6 Loading and streaming indicators (current)

- Progress bubble: `.progress-container.is-streaming` (`monitor.js:1603`), `.turn-process-status-dot.is-running`, `.progress-stage` text ("Penetration test in progress..." replaced by stage/done text), elapsed clock (`startProgressElapsedClock`), `startLiveProgressLatestFollow`.
- Per-tool: `.tool-call-running` class on timeline items; status text via `updateToolCallStatus`.
- Per-text-stream: `scheduleStreamPlainTextUpdate(contentEl, buffer)` renders streaming deltas as plain text inside a timeline item (the main-agent "response" stream is shown as a "planning" timeline item until the final `response` arrives, `monitor.js:3929-4050`).
- Scroll/stream state: `VeritySecChatScroll.markProgressStreaming`, `onStreamEnd`, `settleToBottomIfFollowing` (`chat-scroll.js:452, 586-612`); `#chat-return-latest` button.
- Global: send button stop-state, `#active-tasks-bar`, `#agent-plan-progress` (`chat-plan-progress.js`, polls `/api/conversations/:id/plan-tasks`), `#chat-turn-rail`.
- Final assistant text is **not** streamed into the final bubble; it is created/filled when `response` arrives (live deltas only go into the timeline "planning" item).

### 1.7 Conversation/session identity

- `let currentConversationId = null;` at `chat.js:1` (mirrored to `window.currentConversationId`, e.g. `monitor.js:33-35`, `chat.js:6472-6474`). Value is a UUID string (`database/conversation.go:54`, `uuid.New().String()`), or `null`/`''` for a new chat.
- A new conversation is created server-side on first send; the backend emits `conversation` with `data.conversationId` (`handler/eino_single_agent.go:103-106`), which the frontend binds via `setCurrentConversationIdFromStream`.
- URL hash sync: `syncChatConversationHash`, `markChatConversationNavigation`, `chatConversationNavigationSeq`, `loadConversationRequestSeq` (`chat.js:6452-6480`) guard against stale loads.
- Per-message ids: backend `messages.id` (UUID) as `dataset.backendMessageId`; the streaming assistant message id is `assistantMessageId` / `data.messageId` in events. Live DOM ids are `msg-...` and `progress-...`.
- Per-task bookkeeping: `progressTaskState` map (progressId -> conversationId etc.), `window.__csAgentLiveStream` (`chat.js:~2428`).

### 1.8 Persistence (API)

| Purpose | Endpoint (`app/app.go`) |
|---|---|
| Create/list conversation | `POST/GET /api/conversations` (1233-1234) |
| Load conversation + messages | `GET /api/conversations/:id?include_process_details=0|1` (1235; handler `handler/conversation.go:220`) |
| Update title / pin / project / delete / delete turn | `PUT /conversations/:id`, `/pinned`, `/project`, `DELETE`, `POST /delete-turn` (1245-1249) |
| Process details (the persisted tool/agent timeline) | `GET /api/messages/:id/process-details` (1238; handler `conversation.go:326`), `GET /api/process-details/:id` (1244) |
| Run event log with `seq` | `GET /api/runs/:messageId/events` (1241; `handler/run_workspace.go:87`) |
| Run workspace / resume | `GET /runs/:messageId/workspace`, `resume-plan`, `POST /runs/:messageId/resume` (1240-1243) |
| Continue message | `POST /api/messages/:id/continue` (1239) |
| Live stream | `POST /api/eino-agent/stream` (1163), `POST /api/multi-agent/stream` (1190) |
| Non-stream / async runs | `POST /eino-agent`, `/eino-agent/runs`, `/multi-agent`, `/multi-agent/runs` (1157-1162, 1189) |
| Cancel / tasks / reattach | `POST /agent-loop/cancel`, `GET /agent-loop/tasks`, `GET /agent-loop/task-events`, `GET /agent-loop/tasks/completed` (1182-1185) |

DB shapes: `database.Message` (`database/conversation.go:35`: `id, conversationId, role, content, reasoningContent, mcpExecutionIds, processDetails, createdAt, updatedAt`); `database.ProcessDetail` (`conversation.go:1214`: `id, messageId, conversationId, eventType, message, data(JSON string), createdAt`). `AddProcessDetailWithRunSeq` (`conversation.go:1311`) inserts into `process_details` and mirrors into `run_events` (returns `seq`). The agent trace (`SaveAgentTrace`) is stored separately for model-context resume.

## 2. Existing tool execution

### 2.1 Origin and start

- Tool calls originate from the model via Eino ADK. `emitToolCallsFromMessage` in `multiagent/runner.go` (the loop at `runner.go:1064-1110`) turns each visible `schema.ToolCall` into a progress callback `progress("tool_call", "Calling tool: <name>", {...})` (`runner.go:1096`). It first emits `tool_calls_detected` (`runner.go:1056`) with `count`, `einoAgent`, `einoRole`.
- Pending calls are tracked (`eino_pending_tool_calls.go`) so results can be correlated; if a run dies with calls outstanding, synthetic failed `tool_result`s are flushed (`eino_pending_tool_calls.go:112-124`).
- Execution of the actual tool goes through the MCP layer (`internal/mcp/`, `internal/einomcp/`) plus Eino filesystem/execute middleware (`eino_filesystem_tool_monitor.go`, `eino_execute_monitor.go`). Execution statuses live in `mcp/execution_service.go:19-25`: `queued, running, completed, blocked, failed, cancelled, hard_timeout`.
- Guards before execution: HITL interceptor (`handler/hitl.go:932 interceptHITLForEinoTool`), tool guard (`internal/toolguard`, `handler/tool_guard.go`), RBAC middleware (`multiagent/rbac_tool_middleware.go`), scope gates.

### 2.2 Completion reporting

`einoToolResultProgressEmitter.Emit` (`multiagent/eino_tool_result_progress_emitter.go:66-151`) emits `progress("tool_result", "Tool result (<name>)", data)` once per `toolCallId` (de-dup via `sent` map, `:109-113`). `tool_result_delta` is deliberately **not** streamed (frontend no-op at `monitor.js:3699`, backend drops it at `handler/agent.go:1216`).

### 2.3 Errors and refusals

There is no separate "refusal" event type. They are represented as a `tool_result` with fields:

- Ordinary failure: `success:false`, `isError:true`, `result:<text>`.
- Blocked by guard/HITL/policy: `blocked:true`, `status:"blocked"`, `success:false`, `isError:true`, `executionId` (`eino_tool_result_progress_emitter.go:134-140`; decided from `MCPExecutionStatus(execID) == blocked`).
- Long-running: `status:"background_running"`, `modelFacingIsError` (`:93-99`), with `isError` forced false.
- Orphaned/aborted: synthetic `success:false,isError:true,result:<run error>` (`eino_pending_tool_calls.go`).
- Model-output rejection results are suppressed (`:71-73`).
- Frontend classification: `getToolResultDisplayState` (`monitor.js:6043`) -> kinds `blocked | background_running | error | success`; `toolDisplayStatusFromState`; statuses `running, completed, failed, blocked, cancelled, result_missing, background_running`.
- HITL gating is a separate event family (`hitl_interrupt`, `hitl_resumed`, `hitl_rejected`, `hitl_audit_agent_started`, `hitl_audit_agent`).

### 2.4 Attaching results to messages

- Live: results are matched to their call by `toolCallId` (`attachToolResultToCall` / `mergeToolResultIntoCallItem` in `monitor.js`), mutating the call's timeline item in place. If no matching call is found, a standalone `tool_result` timeline item is added (`monitor.js:3745`).
- Persisted: every `tool_call`/`tool_result` is written to `process_details` keyed by the assistant `messageId` (`handler/agent.go:1608`). `mcpExecutionIds` (list of MCP execution UUIDs) is attached to the assistant message and to the `response` event; the UI shows "call" buttons per execution id (`setMcpCallExecutionIds`, `chat.js`).
- Token-saving: the live/summary payload is reduced by `summarizeProcessDetailData` (`handler/conversation.go:519-540`), allow-listing only `toolName, toolCallId, index, total, arguments, argumentsObj, success, isError, executionId, einoAgent, einoRole, einoScope, orchestration, agentFacing, status, modelFacingIsError, resultPreview` and adding `_payloadDeferred:true`. **Full tool result text is therefore not in the SSE `tool_result` event sent to the browser**; it is fetched on demand via `/api/process-details/:id` (`processDetailId`) or `/api/messages/:id/process-details?full=1`.

### 2.5 Are tool events streamed over SSE? Is the data structured?

Yes to both. `tool_call` and `tool_result` are sent as normal SSE events (`handler/agent.go:1608-1625`). They are deferred until the DB write returns so that `processDetailId` and `runSeq` can be added. Exact JSON in section 6.

## 3. Existing agent system

### 3.1 Orchestration modes

Routes: single agent `POST /api/eino-agent/stream` (`handler/eino_single_agent.go:22`) and multi-agent `POST /api/multi-agent/stream` (`handler/multi_agent.go:23`). `RunDeepAgent` (`multiagent/runner.go:62`) selects `orchMode` from `multi_agent.orchestration` or request `orchestration`: `deep`, `plan_execute`, `supervisor` (`runner.go:108-116`, built at `:593-626` via `supervisor.New` / `deep.NewTyped`). Single agent: `RunEinoSingleChatModelAgent` (`multiagent/eino_single_runner.go`), orchestrator name constant `einoSingleAgentName = "veritysec-eino-single"` (`:22`).

### 3.2 Are multiple agents genuinely supported?

Yes, in the multi-agent route:
- Sub-agents are loaded from `multi_agent.sub_agents` in config plus Markdown files in `agents/` (`runner.go:93-104`, `178-309`; files such as `agents/orchestrator.md`, `recon`-style specialists, `orchestrator-plan-execute.md`, `orchestrator-supervisor.md`). Each sub-agent has an `id` (`runner.go:186` errors on empty id) and its own filesystem/middleware stack (`runner.go:247`).
- `deep` mode exposes sub-agents through a `task` tool; `plan_execute` has planner/executor/replanner roles (`eino_orchestration.go:412-426`); `supervisor` requires at least one sub-agent (`runner.go:116`).
- Nesting is forbidden: `noNestedTaskMiddleware` (`multiagent/no_nested_task.go`) rejects a `task` call from inside a sub-agent. `taskContextEnrichMiddleware` (`sub_agent_context.go`) appends the user's original messages to every `task` description.

### 3.3 Concurrency

- Backend never sets `ExecuteSequentially` on `compose.ToolsNodeConfig` (`runner.go:287, 486`, `eino_single_runner.go:163`), so Eino's default (parallel execution of tool calls within one model turn) applies. The progress callback explicitly guards against concurrent callbacks: `handler/agent.go:1097-1099` ("Eino parallelRunToolCall calls back concurrently from multiple goroutines") with `progressMu`. Therefore parallel tool calls are real; parallel `task` (sub-agent) delegation within a single turn is possible in the same way, but **no code path launches sub-agents in separate goroutines on its own, and I did not verify a live concurrent multi-sub-agent run (UNVERIFIED)**.
- Different conversations run concurrently (one task per conversation; `sendMessage` refuses a second send for the same conversation, `chat.js:2276-2281`).

### 3.4 Identity, parent/child results

- Each agent has a string name. For sub-agents it is the configured `id`; for the main agent it is the orchestrator name (`einoSingleAgentName` for single mode, `orchestratorName` in multi). There is no numeric/UUID agent instance id; two invocations of the same sub-agent share the same `einoAgent` string.
- Role tag: `einoRole` is `orchestrator` or `sub` (`runner.go:640-649`; plan_execute always `orchestrator`, `eino_orchestration.go:424`; single mode always `orchestrator`, `eino_single_runner.go:218-221`).
- Parent receives child result as a normal `tool_result` for the `task` tool (that is the Eino deep-agent contract). Additionally the sub-agent's own assistant text is emitted as `eino_agent_reply_stream_start/delta/end` or `eino_agent_reply` events with `einoRole:"sub"` (`eino_sub_agent_reply_emitter.go:48-97`). These reply events are **not persisted** as individual rows (`handler/agent.go:1584-1598` excludes the stream_* ones; the aggregated `eino_agent_reply` is persisted).

### 3.5 Does `einoAgent` exist on every relevant event?

`einoAgent` appears in 11 non-test Go files (`grep '"einoAgent"'`). Coverage, from the code:

| Event | Has `einoAgent`? | Source |
|---|---|---|
| `tool_calls_detected` | yes | `runner.go:1056-1063` |
| `tool_call` | yes | `runner.go:1096-1107` |
| `tool_result` (normal) | yes (value may be empty string if agent name unknown) | `eino_tool_result_progress_emitter.go:86-87` |
| `tool_result` (synthetic orphan flush) | yes (from pending info) | `eino_pending_tool_calls.go:118-119` |
| `iteration` (main) | yes | `eino_run_progress_tracker.go:135-143` |
| `progress` "[Eino] <agent>" heartbeat (on agent switch) | yes | `eino_run_progress_tracker.go:89-94` (not persisted, `handler/agent.go:1582`) |
| `response_start` / `response_delta` | yes (orchestrator name) | `eino_main_response_stream_emitter.go:60-82` |
| `reasoning_chain_stream_*`, `reasoning_chain` | yes | `eino_reasoning_stream_emitter.go:62-107` |
| `eino_agent_reply*` | yes (`einoRole:"sub"`) | `eino_sub_agent_reply_emitter.go` |
| `eino_stream_error` | yes | `eino_stream_error_handler.go:60-65` |
| `thinking_stream_*` / `thinking` | not confirmed in the files grepped (**UNVERIFIED**; key file list in the grep does not include a thinking emitter) |
| `response` (final) | **no** (carries `agentMode`, `mcpExecutionIds`, `messageId`) | `handler/eino_single_agent.go:441-447` |
| `error`, `done`, `cancelled`, `conversation`, `message_saved`, `heartbeat`, `finalization_*`, `hitl_*` (generic), `warning` | **no** | handler-level emits |
| `eino_usage_summary`, `eino_run_retry`, `eino_model_*` | not confirmed (**UNVERIFIED**) | |

The frontend therefore reads `einoAgent` optionally (`monitor.js:605-609`, `addTimelineItem` dataset). Any new agent UI must treat it as optional and fall back to "main agent".

### 3.6 Are agent events in the stream? Persisted?

- In the stream: yes, as fields on the events above plus `iteration` (with `einoScope: "main"|"sub"`) and `progress` agent-switch heartbeats. There are **no dedicated "agent_start/agent_end/agent_spawn" events**. An agent "starting" can only be inferred from the first event carrying a new `einoAgent`.
- Persisted: yes via `process_details` (`data` JSON retains `einoAgent`, `einoRole`, `einoScope`, `orchestration`, preserved by `summarizeProcessDetailData`) and `run_events` (with `seq`). Agent heartbeats `[Eino] ...` and `*_stream_*` deltas are not persisted individually. History restore reads agent info from `data.einoAgent` of persisted rows.

## 4. Existing UI layout (CSS)

Parent chain: `#page-chat .page-content{padding:0; overflow:hidden}` (`style.css:520-523`), `#page-chat .page-header{display:none}` (`516`), `.page{display:none;flex:1;flex-direction:column;overflow:hidden;min-height:0}` (`527-533`), `.chat-page-layout{display:flex;flex:1;overflow:hidden;min-height:0;width:100%;height:100%;position:relative}` (`852-860`; row direction by default), `.conversation-sidebar{width:320px;flex-shrink:0;height:100%;display:flex;flex-direction:column}` (`862-874`; `.collapsed` = 56px, `876`).

`.chat-container` (`style.css:3463-3472`):
```
display:flex; flex-direction:column; flex:1; min-width:0;
background:#f5f7fa; overflow:hidden; height:100%; position:relative;
```
Restoring state (`3476-3484`): `.chat-container.is-conversation-restoring` makes the six children `visibility:hidden`.

`.conversation-header` (`3486-3491`): `background:transparent; padding:8px 24px; flex-shrink:0`. Inner `.conversation-header-content` is `display:flex; gap:8px; justify-content:flex-start` (`3493`).

`.chat-messages` (`3500-3511`): `flex:1; overflow-y:auto; overflow-x:hidden; padding:24px 24px 24px 64px; display:flex; flex-direction:column; min-height:0;` thin scrollbar. (Left padding 64px leaves room for the turn rail.) Mobile (`style.css:7520-7536`): container `height:100%`, messages `padding:16px`, input container `padding:16px; flex-shrink:0`.

`.chat-input-container` has two cascaded definitions:
- Base (`style.css:4540-4551`): `display:flex; flex-direction:row; gap:8px; align-items:flex-end; padding:12px 16px; background:var(--bg-primary); border-top; flex-shrink:0; width:100%`.
- **Effective override** (`style.css:44902-44918`, "Layered chat composer"): `position:relative; isolation:isolate; display:flex; flex-direction:column; align-items:stretch; gap:0; width:100%; padding:0 22px 14px; border-top:0; background:transparent; container-type:inline-size; container-name:chat-composer`. Raised to `z-index:121` when `.is-session-settings-open` (`44920`).

Effective layout: a vertical flex column of fixed-height header, optional task bar, **one flexible `#chat-messages` (`flex:1; min-height:0`)** that scrolls, then `flex-shrink:0` plan-progress and input container pinned at the bottom. `#chat-turn-rail`, `#chat-return-latest` are absolutely positioned overlays (see `chat-scroll.js`). Anything inserted as an extra static child of `.chat-container` changes the vertical split; anything wrapped around the children changes flex semantics. Dark theme overrides: `style.css:35703-35710, 37048-37075, 45484-45540`.

## 5. Audit of the extra modules

Load status verified in `index.html`. "Hooks" = how it attaches to the chat.

### 5.1 `tool-sidebar.js` / `.css` — DISABLED (`index.html:61-62, 7862`)

- Does: right-hand "Tool Activity" panel with one card per tool call (icon, name, args, live timer, result, grouped by agent), stats, resize handle, toggle button in conversation header, `window.toolSidebar` API (`show/hide/toggle/clear/addTool/updateTool/getStats`, `tool-sidebar.js:550-566`). Holds a ~100-entry `TOOL_ICONS` map (`:12-37`) and name formatting (strips `mcp__x__`).
- Hooks: monkey-patches `window.addTimelineItem` (`:190-206`) and reads `options.data` (correct shape: `toolCallId`, `toolName`, `einoAgent`, `argumentsObj`).
- Harmful: appends itself into `.chat-container` (`:122`); when shown it **wraps all existing `.chat-container` children in a new `.chat-container-main` div** (`wrapChatChildren`, `:435-447`) and switches `.chat-container` to `flex-direction:row` (`tool-sidebar.css:6-17`). That re-parenting is what pushed the input to the top and broke the column layout, scroll logic (`chat-scroll.js` holds element references) and `.chat-container.is-conversation-restoring #...` selectors. `hide()` moves children back (`:461-478`). Also a global `MutationObserver` on `document.body` with subtree (`:577-583`) that re-injects the button on every DOM mutation; persists open state in localStorage (`cs-tool-sidebar-open`).
- Reuse: card rendering, status/stat logic, agent grouping and the tool-icon map are good raw material. Do not reuse the wrapping, the `.chat-container` append, or the body-wide observer. A sibling panel as a flex row child of `.chat-page-layout` (next to `.chat-container`), or an overlay, avoids touching `.chat-container` children.

### 5.2 `widget-system.js` / `.css` — DISABLED (`index.html:67-68, 7872`)

- Does: generic dock/registry for widgets (`register/open/close/dispatch`) with three layouts (sidebar 360px, bottom, floating), pin/collapse/expand, drag, resize, per-conversation persistence in localStorage (`cs_widgets_*`), a picker dropdown inserted into `.conversation-header-content`, and an internal SSE event bus (`subscribeWidget`, `dispatchEvent` at `widget-system.js:567-590`). Exposed as `window.widgetSystem` (`:648`).
- Harmful: `createDock` appends the dock to `.chat-container` (`:101-110`); CSS adds `margin-right:360px` to `.chat-messages`, `.chat-input-container`, `.conversation-header`, `#agent-plan-progress` when open and `margin-bottom:268px/260px` for the bottom layout (`widget-system.css:61-65, 84-88, 527-545`), i.e. it shifts chat children by margins instead of a real layout. It depends on someone calling `dispatch` with SSE events (that was `chat-enhancements`).
- Reuse: the registry/lifecycle/state-persistence concept and the drag/resize code are reusable; layout mechanism is not.

### 5.3 `chat-enhancements.js` — DISABLED (`index.html:7875-7876`)

- Does: glue. `hookSSEEvents` replaces `window.handleStreamEvent` with a wrapper that calls the original and then `routeSSEEvent(data)`, which forwards to `soundFx`, `mitreHeatmap.onToolCall/onToolResult`, `portMatrix.parseToolResult`, `attackGraph3D.parseToolResult/parseResponseText`, `widgetSystem.dispatch`. `hookMessageRendering` wraps `window.addMessage` to feed `geoipMap.scanText` and `portMatrix.parseResponseText`. `registerWidgets` registers geoip/port-matrix/3D graph/MITRE as widgets. `connectToolToSidebar` draws connection lines.
- Defects (verified by reading):
  1. Wrong event shape: it reads `data.toolName`, `data.result`, `data.success`, `data.argumentsObj` on the first argument, but the real event is `{type, message, data:{toolName,...}}` (`monitor.js:3656-3703`). Only `data.type` would resolve; all tool parsing would silently get empty strings.
  2. Wrong argument order: `addMessage` is `(role, content, ...)` (`chat.js:3560`); the hook reads `arguments[0]` as content and `arguments[1]` as role, so the assistant branch never matches.
  3. `handleStreamEvent` is called with 8 parameters; the wrapper forwards all via `apply`, so that part works, but the signature it assumes is wrong.
  4. Hard dependency on tool-sidebar/widget-system/connection-lines.
- Reuse: the idea (a single fan-out of normalized events to visual modules) is what the new system needs. The code itself should not be reused; build it on a documented normalized event (section 6).

### 5.4 `agent-tabs.js` / `.css` — ENABLED (`index.html:60, 7864`)

- Does: tab bar (`#agent-tab-bar`) with "All Agents" plus one tab per distinct `einoAgent`, unread badges, pulse, per-agent colour/icon map, filter by `dataset.einoAgent`; activates only in multi-agent mode; resets on `conversationChanged` event. API `window.agentTabs` (`:366`).
- Hooks: `window.addTimelineItem` wrapper (`:242-271`) tags timeline items and parent `.message` with `data-eino-agent`; **inserts the tab bar as a sibling before `#chat-messages`** (`:92`), i.e. a new static child of `.chat-container`; `MutationObserver` on chat DOM (`:422`).
- Useful: agent colour/icon assignment, unread/pulse logic, uses the correct data shape (`options.data.einoAgent`).
- Harmful/duplicative: depends on `einoAgent` being present (it is not on every event); filters whole `.message` elements by first agent seen (a message with several agents is mis-attributed); listens for a `conversationChanged` window event; no script in `web/static/js` other than agent-tabs references that name, so it is never dispatched and `reset()` never runs (grep verified; `vuln-cards` likewise listens for `conversation-switched`, also never dispatched). Tab bar is `display:none` until `.agent-tab-bar--visible`, so it only affects layout in multi-agent mode.
- Reuse: palette/icon/unread logic yes; DOM placement and per-message filtering no.

### 5.5 `tool-icons.js` / `.css` — ENABLED (`index.html:69, 7867`)

- Does: pure SVG animated icon set, tool -> category mapping (`CATEGORIES`, scanning, dir_scan, injection...) and states `idle|running|done|failed`. API `window.toolIcons.getIcon/setState/getToolCategory` (`tool-icons.js:574`).
- Hooks: none. **Nothing in the codebase calls `toolIcons`** (grep of `web/static/js` shows no consumers outside the file). Dead but harmless; no layout effect.
- Reuse: yes, directly, for tool card icons. It is the best-structured of the visual modules.

### 5.6 `vuln-cards.js` / `.css` — ENABLED (`index.html:59, 7863`)

- Does: when `record_vulnerability` tool calls/results pass through, renders a severity card inline and keeps severity counters (`window.vulnCards`).
- Hooks: wraps `window.addTimelineItem` (`:216-239`; reads `options.data` correctly, intercepts `tool_call` args and `tool_result`), wraps `window.loadConversation` (`:253`) to reset counts, listens for `conversation-switched`.
- Useful: parsing of `record_vulnerability` arguments, severity normalisation and card markup. Inserts the card as the next sibling of the timeline item (so inside the progress timeline) or, as fallback, appends to `#chat-messages` (`:201-209`), which would break order in the message list.
- Reuse: the card renderer yes; replace the hook with the new tool-event bus.

### 5.7 `attack-graph-3d.js` / `.css` — ENABLED (`index.html:71, 7874`)

- Does: Three.js force-directed 3D graph of hosts/services/vulns/attack paths, lazy-loading Three.js from a CDN on first `show()`; `parseToolResult`, `parseResponseText`, `show/hide/toggle`, `window.attackGraph3D` (`:781`). Appends its container to `document.body` (`:114`), so no chat layout impact.
- Nothing calls it now (only `chat-enhancements` did). External CDN load at runtime is a CSP/offline concern.
- Reuse: as an optional artifact/panel; independent of chat layout. There is already a separate server-side attack chain and fact graph (`attack-chain-context.js`, `fact-graph.js`, `GET /conversations/:id/...`) that may be a better data source than regex parsing.

### 5.8 `geoip-map.js` / `.css` — ENABLED (`index.html:63, 7868`)

- Does: draggable Leaflet map panel (CDN load of Leaflet and CARTO tiles) plotting target IPs, using the third-party `https://ip-api.com/json/` for geolocation (`geoip-map.js:~19`). `scanText`, `addTarget`, `show/hide`.
- Hooks: appends panel to `.chat-container` and forces `position:relative` on it (`:107-109`); absolutely positioned, so no flow impact.
- Concern: sends discovered target IPs to a third-party service from the browser (privacy/OPSEC for a pentest tool). Nothing calls it now.
- Reuse: only if made opt-in and with a local GeoIP source.

### 5.9 `port-matrix.js` / `.css` — ENABLED (`index.html:64, 7869`)

- Does: host x port grid parsed from tool output/AI text. `parseToolResult`, `parseResponseText`, `addHost/addPort`, collapse state.
- Hooks: **inserts `.pm-panel` as a static sibling immediately before `#chat-messages` in `.chat-container`** (`port-matrix.js:~120-132`); CSS `.pm-panel{position:relative;display:none;max-height:320px}` and `.pm-visible{display:flex}` (`port-matrix.css:3-16`). While hidden (default) it costs nothing; once shown it steals up to 320px of the column.
- Reuse: the parsing logic and the grid are reusable; mount point should be a dedicated side/bottom region, not between header and messages.

### 5.10 `mitre-heatmap.js` / `.css` — ENABLED (`index.html:65, 7870`)

- Does: ATT&CK tactic/technique heatmap with tool-name -> tactic mapping (`onToolCall`, `onToolResult`, `getCoverage`, `highlightTechnique`). Panel and tooltip are appended to `document.body` (`:166, 173`), no chat layout impact. Nothing calls it now. There is also a server-side `GET` MITRE handler (`handler/mitre_attack.go`) that could be the source instead of heuristics.
- Reuse: yes, as a panel.

### 5.11 `connection-lines.js` / `.css` — ENABLED (`index.html:66, 7871`)

- Does: SVG overlay of animated bezier curves between a message and a sidebar card (`connect/updateStatus/remove/clear`). Appends the SVG to `.chat-container`, forces `position:relative` if static (`:29-34`), attaches a ResizeObserver and scroll listener on `#chat-messages`.
- Only meaningful with tool-sidebar; with it disabled nothing calls `connect`. Reuse: low value; skip unless the new design has a persistent side panel.

### 5.12 `replay-mode.js` / `.css` — ENABLED (`index.html:52, 7865`)

- Does: replays a conversation as a timed animation. Fetches `/api/conversations/{id}?include_process_details=1` (`replay-mode.js:312-317`), builds a time-ordered event list of messages and process details, and renders it using the real `window.addMessage` (`:197-215`) plus a play/pause/seek/speed control bar and scanlines. Saves/restores `#chat-messages` HTML (`savedHTML`). Exposes `window.replayMode` (`:484`).
- Note: process-detail timestamps use `pd.timestamp` (`:~165`) but `ProcessDetail` JSON field is `createdAt` (`database/conversation.go:1221`), so detail events fall back to the parent message time (**inconsistency, verified by comparing field names**).
- Reuse: the player/control concept is valuable; the backend now has `run_events` with `seq` for a more accurate replay source.

### 5.13 `glitch-text.js` / `.css` — ENABLED (`index.html:51, 7830`)

- Does: "decrypt" character reveal on streaming text, only in `body.cyber-mode`; FPS monitor auto-disables below 20 FPS; caps 6 active spans. Uses `MutationObserver`s on `#chat-messages` and `#progress-timeline` (`:288-440`) to find `.timeline-stream-plain` nodes and wrap new characters.
- Concern: observer-driven DOM rewriting of text that `scheduleStreamPlainTextUpdate` is also rewriting; cosmetic and cyber-mode only. Note `#progress-timeline` (no id suffix) does not exist (real ids are `progress-<n>-timeline`), so that observer target is always null.
- Reuse: cosmetic only, keep gated behind the theme.

### 5.14 `particles-bg.js` / `.css` — ENABLED (`index.html:50, 7866`)

- Does: canvas particle network behind the chat; inserted as **first child of `.chat-container`** (`particles-bg.js:156-163`), `position:absolute; pointer-events:none; opacity:0` unless `body.cyber-mode` (`particles-bg.css:1-15`). FPS-throttled. `body.cyber-mode .chat-messages, .chat-input-container ... {position:relative; z-index:1}` (`particles-bg.css:21-28`).
- Takes no flow space, but being the first DOM child of `.chat-container` it is an extra node. Cosmetic.

### 5.15 `sound-fx.js` / `.css` — ENABLED (`index.html:70, 7873`)

- Does: WebAudio-generated sound effects keyed by SSE type (`sseMap`, `handleSSEEvent` at `:186`), muted by default, volume slider, throttled. `handleSSEEvent(eventType, data)` expects `data.toolName` etc. (flat) so it needs normalised events.
- UI mount: looks for `.chat-header-actions` / `.chat-header` / `#chat-header` (`:280-281`). **None of these exist in `index.html`** (the only matches for `chat-header` are `robot-wechat-header`), so the control is never mounted and a `MutationObserver` on `document.body` with `subtree:true` runs for the life of the page (`:285-295`) until a match appears, which never happens.
- Nothing calls `handleSSEEvent` now (its only caller was `chat-enhancements`).
- Reuse: audio engine yes; replace mount point and the body-wide observer.

### 5.16 `cyber-theme.js` / `.css` — ENABLED (`index.html:58, 7829`)

- Does: per-conversation "cyber mode" toggle (`body.cyber-mode` class), stored in localStorage (`cyberstrike_cyber_mode_<convId>`), button appended into `.conversation-header-content` (`cyber-theme.js:~100-125`). `cyber-theme.css` (683 lines) restyles `.chat-container`, `.chat-messages`, `.message-bubble`, `.conversation-header`, timeline, etc. only under `body.cyber-mode`, except a global transition list (`cyber-theme.css:56-70`) applied to `.chat-container`, `.chat-messages`, `.message-bubble`, `#chat-input-container`... and `body.cyber-mode .chat-messages{position:relative}`.
- Concern: a `setInterval(..., 500)` polling `currentConversationId` (`:~150-160`) and a `MutationObserver` on `.chat-container` subtree + `style` attribute (`:137-153`) that re-checks on every mutation. Hot-path cost during streaming.
- Reuse: theme tokens (neon colours, glass vars `--vs-glass-*`, `--vs-accent`) are used by the other modules; keep, but replace polling with an event.

### 5.17 `theme.js` — ENABLED (`index.html:7791`)

- Does: light/dark/system theme preference (`veritysec-theme` in localStorage), sets `html[data-theme]`, exposes `setThemePreference/getThemePreference/cycleThemePreference/refreshThemeToggleLabel`. This is core app infrastructure (dark overrides in `style.css` use `html[data-theme="dark"]`), not part of the visual-effects set. Do not disable; new chat CSS must support both `html[data-theme="dark"]` and `body.cyber-mode`.

### 5.18 Summary table

| File | Loaded now | Touches chat layout | Calls into chat | Reusable idea |
|---|---|---|---|---|
| tool-sidebar | no | **yes, re-parents children** | wraps addTimelineItem | cards, stats, icon map |
| widget-system | no | **yes, margins on chat children** | none | registry, drag/resize, persistence |
| chat-enhancements | no | no | wraps handleStreamEvent/addMessage (buggy) | event fan-out idea |
| agent-tabs | yes | adds bar before `#chat-messages` (multi-agent only) | wraps addTimelineItem | palette/unread logic |
| tool-icons | yes | no | none | animated icons |
| vuln-cards | yes | inline cards | wraps addTimelineItem, loadConversation | card renderer |
| attack-graph-3d | yes | no (body) | none | optional graph panel |
| geoip-map | yes | absolute child | none | needs privacy gating |
| port-matrix | yes | **static sibling before messages when shown** | none | parser + grid |
| mitre-heatmap | yes | no (body) | none | heatmap |
| connection-lines | yes | absolute SVG in container | none | low value |
| replay-mode | yes | rewrites `#chat-messages` during replay | uses addMessage | player UI |
| glitch-text | yes | no | MutationObservers | cosmetic |
| particles-bg | yes | first child of container (absolute) | none | cosmetic |
| sound-fx | yes | never mounts | none | audio engine |
| cyber-theme | yes | CSS only | polling + observer | theme tokens |
| theme.js | yes | no | none | core, keep |

## 6. Event stream format (backend source of truth)

### 6.1 Envelope

`StreamEvent` (`handler/agent.go:973-977`):
```go
type StreamEvent struct {
    Type    string      `json:"type"`
    Message string      `json:"message"`
    Data    interface{} `json:"data,omitempty"`
}
```
Wire format: `data: <json>\n\n`, headers `Content-Type: text/event-stream; charset=utf-8`, `Cache-Control: no-cache`, `Connection: keep-alive`, `X-Accel-Buffering: no` (`handler/eino_single_agent.go:23-41`, same in `multi_agent.go:24-52`). No `event:` or `id:` lines; type is inside JSON. Heartbeat frame: `data: {"type":"heartbeat"}` plus an SSE comment line, from `handler/sse_keepalive.go:45-67`. Writes are serialised with `sseWriteMu`; every frame is also published to `taskEventBus` for the conversation (used by `/agent-loop/task-events`).

Common enrichment: `enrichProgressEventData` (`handler/agent.go:1031-1052`) adds `data.conversationId` and `data.messageId` (assistant message id) to every progress event. `tool_call`/`tool_result` additionally get `processDetailId` and, when > 0, `runSeq` (`agent.go:1608-1620`).

Typical order: `conversation` (new chats only) -> `message_saved` -> `progress` ("starting Eino ADK ...") -> repeated [`iteration`, `thinking_*`/`reasoning_chain_*`, `response_start`/`response_delta`, `tool_calls_detected`, `tool_call`..., `tool_result`...] -> optional `finalization_check` -> `response` -> `done`. On failure: `error` then `done`; on cancel: `cancelled` then `done`.

### 6.2 Text message deltas

Main assistant text: `response_start` then `response_delta` many times then `response`.

`response_start` (`eino_main_response_stream_emitter.go:62-72`):
```json
{"type":"response_start","message":"","data":{
  "conversationId":"…","messageId":"…","mcpExecutionIds":["…"],
  "messageGeneratedBy":"eino:<agentName>","einoRole":"orchestrator","einoAgent":"<agentName>",
  "orchestration":"deep|plan_execute|supervisor|eino_single","iteration":3,"streamId":"…"}}
```
`response_delta` (`:42`, `:75-85`): `message` is the delta text; data is `conversationId, mcpExecutionIds, einoRole, einoAgent, orchestration, iteration, streamId, messageId` plus an accumulated-text marker added by `openai.WithSSEAccumulated(data, accumulated)` (consumed on the frontend by `streamBufferFromAccumulated` / `mergeStreamBuffer`, used to resync if deltas are lost).

Final `response` (`handler/eino_single_agent.go:441-447`): `message` = full final text; data from `finalizationResponsePayload`: `mcpExecutionIds, conversationId, messageId, agentMode ("eino_single"), autoCancelledPendingExecutionIds` plus the finalization decision contract fields (read by `isFinalizedResponseData`, `hasFinalizationContract`). The multi-agent handler emits the equivalent with its own `agentMode`.

Reasoning/thinking: `reasoning_chain_stream_start|delta|end` and `reasoning_chain` (`eino_reasoning_stream_emitter.go:62-107`): data includes `streamId, einoAgent, einoRole, conversationId`, `message` is the delta/body. `thinking_stream_*` / `thinking` are handled by the frontend (`monitor.js:3308-3371`) and aggregated server side by `streamId` (`agent.go:1095-1165`).

Sub-agent text: `eino_agent_reply_stream_start` (`{streamId, einoAgent, einoRole:"sub", conversationId, source:"eino"}`), `eino_agent_reply_stream_delta` (`message`=delta, data `{streamId, conversationId}` + accumulated), `eino_agent_reply_stream_end` (`message`=full body), or one-shot `eino_agent_reply` (`eino_sub_agent_reply_emitter.go:48-97`).

### 6.3 Tool call event

`runner.go:1096-1107`, after `enrichProgressEventData` + `summarizeProcessDetailData` (so what the browser receives is):
```json
{"type":"tool_call","message":"Calling tool: <display>","data":{
  "toolName":"<display>","toolCallId":"…","index":1,"total":2,
  "arguments":"<raw json string>","argumentsObj":{…},
  "einoAgent":"<agent>","einoRole":"orchestrator|sub",
  "conversationId":"…","messageId":"…","processDetailId":"…","runSeq":123,
  "_payloadDeferred":true}}
```
Fields stripped by the summariser before SSE: `source`. (`einoScope`, `orchestration` are kept only if present; they are not set on `tool_call`.) Preceded by `tool_calls_detected`: `{count, conversationId, source:"eino", einoAgent, einoRole}`. `toolCallId` may be synthesised (`eino-stream-<seq>-<index>`, `runner.go:1080-1084`). The frontend de-dups by `toolCallId` (`monitor.js:3664-3675`) and the backend also de-dups identical re-emits (`agent.go:1186-1204`).

### 6.4 Tool result event

`eino_tool_result_progress_emitter.go:79-150` produces (pre-summary):
```json
{"toolName":"…","success":true,"isError":false,"result":"<full text>","resultPreview":"<first 200 chars>",
 "agentFacing":true,"conversationId":"…","einoAgent":"…","einoRole":"…","source":"eino",
 "toolCallId":"…","argumentsObj":{…},"arguments":"…",
 "status":"blocked|background_running","blocked":true,"modelFacingIsError":false,"executionId":"<mcp exec id>"}
```
After `summarizeProcessDetailData` the browser receives only the allow-list: `toolName, toolCallId, index, total, arguments, argumentsObj, success, isError, executionId, einoAgent, einoRole, einoScope, orchestration, agentFacing, status, modelFacingIsError, resultPreview`, plus `conversationId, messageId, processDetailId, runSeq, _payloadDeferred:true`. **`result` (full text) and `blocked` are not forwarded**; `message` is `"Tool result (<name>)"`. Block state is derivable from `status:"blocked"`. Full text: `GET /api/process-details/:processDetailId`.

### 6.5 Agent events

No dedicated lifecycle events. Agent information is carried by:
- `progress` with `message:"[Eino] <agentName>"` and data `{conversationId, einoAgent, einoRole, orchestration}` on each agent switch (`eino_run_progress_tracker.go:89-94`; not persisted).
- `iteration`: `{iteration:N, einoScope:"main", einoRole:"orchestrator", einoAgent, orchestration, conversationId, source:"eino"}` (`:135-143`); in resumed segments the handler offsets `iteration` (`eino_single_agent.go:~236-270`).
- `einoAgent`/`einoRole` fields on the tool, reasoning, response and reply events (3.5).
- Other run-state events used by the UI: `eino_usage_summary`, `eino_run_retry`, `eino_model_retry`, `eino_model_failover`, `eino_stream_error`, `eino_empty_response_continue`, `finalization_check`, `finalization_auto_continue`, `finalization_pending_tools_cancelled`, `user_interrupt_continue`, `iteration_limit_reached`, `eino_pending_orphaned`, `hitl_interrupt|resumed|rejected`, `hitl_audit_agent_started|hitl_audit_agent`, `workflow_*`, `stage`, `evidence`, `warning`, `message_saved` (`{conversationId, userMessageId}`, `eino_single_agent.go:117`), `conversation` (`{conversationId}`).

### 6.6 Error events

Terminal error (`eino_single_agent.go:395-412`, `multi_agent.go` equivalent):
```json
{"type":"error","message":"Execution failed: <client message>","data":{
  "conversationId":"…","messageId":"…","error":"Execution failed: …",
  "errorKind":"…","errorSummary":"…","retryExhausted":true,"totalRetries":3,
  "lastError":"…","technicalError":"…","modelOriginalError":"…","errorType":"timeout (timeout case only)"}}
```
(`EinoClientRunErrorFields`, `multiagent/eino_run_error_handler.go:258-283`.) Pre-run errors (bad JSON, missing config) are sent with `data:null` followed by `done`. `error` is suppressed when the cause is user cancellation or interrupt-continue (`eino_single_agent.go:48-53`). Always followed by `done` with `{conversationId}`. Cancellation: `cancelled` with `{conversationId, ...}` then `done`. The assistant message content is overwritten with the error string and an `error` process detail is stored (`:400-402`). Non-terminal stream errors use `eino_stream_error` (`message`=error text, `{conversationId, source, einoAgent, einoRole}`) followed by retry events.

## 7. Implications for the new system (facts only, no design)

- A normalised event bus can be attached at exactly one place without monkey-patching: inside `handleStreamEvent` (`monitor.js:2945`) before the `switch`, or in `dispatchStreamEvent` (`chat.js:~2470`) and `dispatchTaskEvent` (`monitor.js:~5840`) so that both live and re-attached streams are covered. History restore does not pass through these; it goes through `addTimelineItem` (via `renderProcessDetails`) and `loadConversation`.
- Tool info available to the browser live is the reduced allow-list; full results require a fetch by `processDetailId`.
- `einoAgent` is optional; the final `response`, `error`, `done` carry no agent.
- Safe mount points that do not change `.chat-container`'s column flex: a sibling of `.chat-container` inside `.chat-page-layout` (flex row, `style.css:852`), `document.body` overlays, or the existing `.progress-timeline` / `.process-details-content` containers.
- Existing CSS that new code must coexist with: dark theme (`html[data-theme="dark"]`, many rules), cyber mode (`body.cyber-mode`), mobile (`mobile.css`, 3737 lines; `mobile-ui.js` loads last and wraps `switchPage`), and the `chat-scroll.js` pin/follow logic which holds references to `#chat-messages`.
- Tests that encode current chat behaviour (must stay green): `web/static/js/chat-*.test.cjs`, `eino-usage-summary-ui.test.cjs`, `iteration-divider-ui.test.cjs`, `hitl-*.test.cjs`, `monitor-blocked-stats.test.cjs`, `conversation-actions-sync.test.cjs`.
