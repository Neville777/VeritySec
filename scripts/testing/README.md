# Cross-provider delegation: local stub provider and live test

Only one real provider may have credit, so the cross-provider delegation path (data leaving one provider to ANOTHER)
is exercised against a local STUB. The stub is not a model. It verifies plumbing and the security boundary
(approval, egress notice, request digest, projected context, history sanitising, cost attribution, refusal and error
handling). It says nothing about the quality of any real model.

## 1. Run the stub (host)

    STUB_LOG=/tmp/stub-provider.log.jsonl python3 scripts/testing/stub_openai_provider.py --host 0.0.0.0 --port 18081

Stdlib only. Endpoints: `GET /v1/models`, `POST /v1/chat/completions` (non-streaming and SSE streaming ending with
`data: [DONE]`). Quick check: `curl -s localhost:18081/v1/models`.

Reply text: `STUB-PROVIDER analysis: received N chars; first evidence id seen: <id|none>; objective: <120 chars> [stub output, not a real model]`.
Usage is reported (prompt/completion/total tokens, about chars/4).

Modes, chosen by header `X-Stub-Mode` or a model-name suffix (`stub-model-1:refuse`, `stub-model-1@slow3`):

| mode | behaviour |
|---|---|
| normal | stub analysis |
| refuse | empty content, `finish_reason: content_filter` |
| slow / slowN | sleep N s (default `STUB_SLOW_SECONDS`=5), then normal; use to test cancel and late results |
| error402 | HTTP 402 insufficient credits |
| error500 | HTTP 500 |

Log (`STUB_LOG`, JSONL, one request per line): `ts, path, mode, stream, model, headers (authorization redacted),
n_messages, messages (verbatim), tools (names), chars, response_kind`. Inspect what the "second provider" received:

    jq -c '{mode,tools,chars,messages}' /tmp/stub-provider.log.jsonl | tail -n 3

## 2. Channel for config.yaml (the lead adds it; nothing here edits config.yaml)

The app container reaches the host through the docker bridge gateway.

```yaml
ai:
  channels:
    stub-openai:
      name: Stub OpenAI (local test)
      provider: openai_compatible
      base_url: http://172.17.0.1:18081/v1
      api_key: stub-dummy-key
      model: stub-model-1
      default_role: light-chat
      investigation_role: environment-continuity
      # headers: {X-Stub-Mode: refuse}   # alternative to a model suffix
  pricing:
    stub-model-1:
      free: true
      note: local stub, no cost
```

Copy `scripts/testing/roles/delegation-test.yaml` into the container's `roles/` directory. Delegation must be enabled
(`delegation.enabled` default), and leave `delegation.same_provider` as you like: cross-provider always asks a human.

## 3. Live procedure

1. Start the stub; rebuild/restart the app with the channel and role.
2. `pip install playwright && playwright install chromium`
3. `VERITY_URL=http://127.0.0.1:8765 VERITY_USER=... VERITY_PASS=... python3 scripts/testing/live_cross_provider_delegation.py shots/`
   (add `--reject` to reject instead of approving). The script prints: whether the approval card names the other
   provider, the final delegation card state, the number of "Unverified contribution" badges and the assistant tail.
4. Expected: approval card shows egress notice naming provider and `stub-model-1`; after approval the contribution is
   labelled unverified; the stub log shows ONLY the objective, bounded evidence and brief, only the five read-only
   tool schemas, no `delegate_task`, no earlier chat messages. Cost is attributed to `stub-openai` as free.
5. Failure paths: change the model to `stub-model-1:refuse`, `:error402`, `:error500`, `:slow30` (then Stop/cancel the
   delegation) and rerun; check no retry reached another provider (one log line per attempt).
