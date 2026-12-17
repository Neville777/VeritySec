#!/usr/bin/env python3
"""Log into VeritySec with Playwright and run a research prompt on Techno Brain."""

import json
import os
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

BASE_URL = os.environ.get("VERITY_BASE_URL", "http://127.0.0.1:8765").rstrip("/")
USERNAME = os.environ.get("VERITY_ADMIN_USER", "admin")
PASSWORD = os.environ.get("VERITY_ADMIN_PASSWORD", "VerityReplay2026!")
CHANNEL = os.environ.get("VERITY_AI_CHANNEL", "silkcompute")
OUT_PATH = Path(os.environ.get("VERITY_RESEARCH_OUT", "/tmp/technobrain_research.md"))

PROMPT = """You are assisting with an authorized security and OSINT assessment of Techno Brain Group, \
an IT services company headquartered in Nairobi, Kenya (https://www.technobraingroup.com).

Task: perform passive open-source research on Techno Brain and produce a structured intelligence profile. \
Prefer public information and passive sources; do not perform intrusive scanning or exploitation.

Cover:
1. Company overview: legal entities, founding, headquarters, countries of operation, leadership, size.
2. Business lines, products and platforms (government, education, healthcare, financial services, \
   and any named flagship products).
3. Digital footprint: primary domains, notable subdomains or public web properties, mobile apps, \
   cloud/SaaS usage, public repos or job postings that reveal tech stack.
4. Security-relevant public observations: publicly known exposed portals/services, certificate/TLS \
   posture, third-party integrations, recent breaches or incidents, compliance posture.
5. Recent news, partnerships, acquisitions, or controversies (last ~2 years).
6. Key public references (URLs) for each significant claim.

Be explicit about what is verified versus inferred, and do not invent facts. Return a well-organized \
markdown report with headings and bullet points."""


def start_research(page, token: str, conversation_id: str) -> None:
    page.evaluate(
        """async ({ token, conversationId, prompt, channel }) => {
            window.__research = {
                done: false,
                final: "",
                error: "",
                lastType: "",
                events: 0,
                progress: [],
                startedAt: Date.now(),
            };
            try {
                const resp = await fetch('/api/eino-agent/stream', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': 'Bearer ' + token,
                    },
                    body: JSON.stringify({
                        message: prompt,
                        conversationId: conversationId,
                        aiChannelId: channel,
                    }),
                });
                if (!resp.ok) {
                    window.__research.error = 'HTTP ' + resp.status + ' ' + (await resp.text()).slice(0, 500);
                    window.__research.done = true;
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
                    window.__research.events++;
                    window.__research.lastType = ev.type || '';
                    if (ev.type === 'response' && typeof ev.message === 'string') {
                        window.__research.final = ev.message;
                    }
                    if (ev.type === 'error') {
                        window.__research.error = typeof ev.message === 'string' ? ev.message : JSON.stringify(ev.message || '');
                    }
                    if (ev.type === 'progress' || ev.type === 'finalization_check') {
                        window.__research.progress.push((ev.type || '') + ': ' + String(ev.message || '').slice(0, 300));
                        if (window.__research.progress.length > 30) window.__research.progress.shift();
                    }
                    if (ev.type === 'done') {
                        window.__research.done = true;
                    }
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
                if (!window.__research.final && window.__research.error) {
                    window.__research.final = 'ERROR: ' + window.__research.error;
                }
                window.__research.done = true;
            } catch (err) {
                window.__research.error = String(err && err.stack ? err.stack : err);
                window.__research.done = true;
            }
        }""",
        {"token": token, "conversationId": conversation_id, "prompt": PROMPT, "channel": CHANNEL},
    )


def main() -> int:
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

        conv = page.evaluate(
            """async ({ token }) => {
                const r = await fetch('/api/conversations', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
                    body: JSON.stringify({ title: 'Techno Brain OSINT research' }),
                });
                return { status: r.status, body: await r.json().catch(() => ({})) };
            }""",
            {"token": token},
        )
        if conv.get("status") != 200 or not conv.get("body", {}).get("id"):
            print(f"Create conversation failed: {json.dumps(conv)[:500]}", file=sys.stderr)
            return 1
        conversation_id = conv["body"]["id"]
        print(f"Created conversation {conversation_id}", flush=True)

        start_research(page, token, conversation_id)

        last_report = 0.0
        while True:
            state = page.evaluate(
                "() => ({ done: window.__research.done, events: window.__research.events, "
                "lastType: window.__research.lastType, error: window.__research.error, "
                "final: window.__research.final, progress: window.__research.progress || [] })"
            )
            now = time.time()
            if now - last_report >= 5:
                print(
                    f"[{int(now - last_report)}s] events={state['events']} last={state['lastType']} "
                    f"final_len={len(state['final'] or '')}",
                    flush=True,
                )
                if state["progress"]:
                    print("  " + str(state["progress"][-1])[:200], flush=True)
                last_report = now
            if state["done"]:
                break
            time.sleep(2)

        final = (state.get("final") or "").strip()
        if state.get("error") and not final:
            final = "ERROR: " + state["error"]
        OUT_PATH.write_text(final + "\n", encoding="utf-8")
        print(f"Saved {len(final)} chars to {OUT_PATH}", flush=True)
        print("Conversation URL: " + f"{BASE_URL}/#conversation/{conversation_id}", flush=True)
        if state.get("error"):
            print("Stream error: " + str(state["error"])[:500], flush=True)
        browser.close()
        return 0 if final else 1


if __name__ == "__main__":
    raise SystemExit(main())
