#!/usr/bin/env python3
"""Drive one VeritySec chat turn through Playwright and monitor it to completion."""

import argparse
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

BASE_URL = os.environ.get("VERITY_BASE_URL", "http://127.0.0.1:8765").rstrip("/")
USERNAME = os.environ.get("VERITY_ADMIN_USER", "admin")
PASSWORD = os.environ.get("VERITY_ADMIN_PASSWORD", "VerityReplay2026!")


def api(path, token=None, body=None, method="GET"):
    req = urllib.request.Request(
        BASE_URL + path,
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            "Content-Type": "application/json",
            **({"Authorization": "Bearer " + token} if token else {}),
        },
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        raw = resp.read().decode()
        return json.loads(raw) if raw else {}


START_JS = """async ({ token, conversationId, prompt, channel }) => {
    const resp = await fetch('/api/eino-agent/stream', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
        body: JSON.stringify({ message: prompt, conversationId: conversationId, aiChannelId: channel }),
    });
    if (!resp.ok) {
        window.__turn.error = 'HTTP ' + resp.status + ' ' + (await resp.text()).slice(0, 500);
        window.__turn.done = true;
        return;
    }
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    const handleLine = (line) => {
        if (!line.startsWith('data:')) return;
        const raw = line.slice(5).trim();
        if (!raw) return;
        let ev;
        try { ev = JSON.parse(raw); } catch (_) { return; }
        window.__turn.events++;
        window.__turn.lastType = ev.type || '';
        if (ev.type === 'response' && typeof ev.message === 'string') {
            window.__turn.final = ev.message;
        }
        if (ev.type === 'error') {
            window.__turn.error = typeof ev.message === 'string' ? ev.message : JSON.stringify(ev.message || '');
        }
        if (ev.type === 'done') window.__turn.done = true;
    };
    while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\\n');
        buffer = lines.pop();
        lines.forEach(handleLine);
    }
    buffer += decoder.decode();
    if (buffer.trim()) buffer.split('\\n').forEach(handleLine);
    if (!window.__turn.final && window.__turn.error) {
        window.__turn.final = 'ERROR: ' + window.__turn.error;
    }
    window.__turn.done = true;
}"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--prompt-file", required=True)
    ap.add_argument("--conversation-id", default="")
    ap.add_argument("--title", default="New investigation")
    ap.add_argument("--channel", default="silkcompute")
    ap.add_argument("--out", default="/tmp/verity_last_response.md")
    ap.add_argument("--start-investigation", action="store_true")
    ap.add_argument("--reason", default="")
    ap.add_argument("--target-summary", default="")
    ap.add_argument("--poll-seconds", type=int, default=10)
    args = ap.parse_args()

    prompt = Path(args.prompt_file).read_text(encoding="utf-8").strip()
    if not prompt:
        print("Prompt file is empty", file=sys.stderr)
        return 1

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"])
        context = browser.new_context()
        page = context.new_page()
        page.set_default_timeout(30000)

        page.goto(BASE_URL + "/app", wait_until="domcontentloaded")
        page.wait_for_selector("#login-username", state="visible", timeout=15000)
        page.fill("#login-username", USERNAME)
        page.fill("#login-password", PASSWORD)
        page.click("#login-form .login-submit")
        page.wait_for_function("() => !!localStorage.getItem('veritysec-auth')", timeout=15000)

        auth = page.evaluate("() => JSON.parse(localStorage.getItem('veritysec-auth'))")
        token = (auth or {}).get("token")
        if not token:
            print("Login failed: no token stored", file=sys.stderr)
            return 1
        print(f"Logged in as {USERNAME} (roles={auth.get('roles')})", flush=True)

        conversation_id = args.conversation_id.strip()
        if not conversation_id:
            conv = api("/api/conversations", token, {"title": args.title}, method="POST")
            conversation_id = conv.get("id", "")
            if not conversation_id:
                print("Create conversation failed", file=sys.stderr)
                return 1
            print(f"Created conversation {conversation_id}", flush=True)
        else:
            print(f"Using conversation {conversation_id}", flush=True)

        if args.start_investigation:
            dec = api(
                f"/api/conversations/{conversation_id}/start-investigation",
                token,
                {"reason": args.reason or "Start investigation", "target_summary": args.target_summary, "channel_id": args.channel},
                method="POST",
            )
            print("start-investigation:", json.dumps(dec)[:300], flush=True)

        prev_msgs = len(api(f"/api/conversations/{conversation_id}", token).get("messages") or [])

        page.evaluate("() => { window.__turn = { done: false, final: '', error: '', lastType: '', events: 0, startedAt: Date.now() }; }")
        page.evaluate("""([token, conversationId, prompt, channel, startJsSrc]) => {
            window.__turn = { done: false, final: '', error: '', lastType: '', events: 0, startedAt: Date.now() };
            (new Function('return (' + startJsSrc + ')'))()({ token, conversationId, prompt, channel });
        }""", [token, conversation_id, prompt, args.channel, START_JS])

        started = time.time()
        last_report = 0.0
        last_process_key = None
        while True:
            state = page.evaluate(
                "() => ({ done: window.__turn.done, events: window.__turn.events, lastType: window.__turn.lastType, "
                "error: window.__turn.error, final: window.__turn.final })"
            )
            now = time.time()
            if now - last_report >= args.poll_seconds:
                elapsed = int(now - started)
                # latest assistant message + its latest process event
                note = ""
                try:
                    msgs = api(f"/api/conversations/{conversation_id}", token).get("messages") or []
                    if len(msgs) > prev_msgs and msgs[-1].get("role") == "assistant":
                        mid = msgs[-1].get("id")
                        pd = api(f"/api/messages/{mid}/process-details?limit=50", token)
                        evs = pd.get("processDetails") or []
                        if evs:
                            last = evs[-1]
                            key = (last.get("id"), last.get("eventType"))
                            if key != last_process_key:
                                last_process_key = key
                                note = f" | {last.get('eventType')}: {(last.get('message') or '').replace(chr(10),' ')[:120]}"
                except Exception as exc:  # monitoring must not kill the run
                    note = f" | monitor: {exc}"
                print(
                    f"[{elapsed:>4}s] events={state['events']} last={state['lastType']} "
                    f"final_len={len(state['final'] or '')}{note}",
                    flush=True,
                )
                last_report = now
            if state["done"]:
                break
            time.sleep(2)

        final = (state.get("final") or "").strip()
        if state.get("error") and not final:
            final = "ERROR: " + state["error"]
        Path(args.out).write_text(final + "\n", encoding="utf-8")
        print(f"Saved {len(final)} chars to {args.out}", flush=True)
        print(f"Conversation: {BASE_URL}/app/chat?conversation={conversation_id}", flush=True)
        if state.get("error"):
            print("Stream error: " + str(state["error"])[:500], flush=True)
        browser.close()
        return 0 if final else 1


if __name__ == "__main__":
    raise SystemExit(main())
