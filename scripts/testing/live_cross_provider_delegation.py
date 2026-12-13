#!/usr/bin/env python3
"""Live cross-provider delegation check against a running app and the local STUB provider (not a real model).

Env: VERITY_URL (default http://127.0.0.1:8765), VERITY_USER, VERITY_PASS (no defaults for credentials).
Usage: live_cross_provider_delegation.py SHOT_DIR [--reject] [--channel stub-openai] [--role delegation-test]

Hint (--change-evidence, not implemented): to test approval staleness, modify the cited evidence between the card
appearing and clicking approve; the delegation should end expired/approval_stale.
"""
import argparse
import os
import sys
import time

from playwright.sync_api import sync_playwright


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("shots")
    ap.add_argument("--reject", action="store_true")
    ap.add_argument("--channel", default="stub-openai")
    ap.add_argument("--role", default="delegation-test")
    ap.add_argument("--timeout", type=int, default=240)
    a = ap.parse_args()
    url = os.environ.get("VERITY_URL", "http://127.0.0.1:8765")
    user, pw = os.environ.get("VERITY_USER"), os.environ.get("VERITY_PASS")
    if not user or not pw:
        sys.exit("set VERITY_USER and VERITY_PASS")
    os.makedirs(a.shots, exist_ok=True)

    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page(viewport={"width": 1400, "height": 1000})
        try:
            page.goto(url)
            page.locator('input[type="password"]').first.wait_for(timeout=30000)
            page.locator('input[type="text"], input[name="username"], input:not([type])').first.fill(user)
            page.locator('input[type="password"]').first.fill(pw)
            page.keyboard.press("Enter")
            page.wait_for_load_state("networkidle")
            page.screenshot(path=f"{a.shots}/01-loggedin.png")

            # Select the role: the role selector UI varies, so try a visible control by name.
            for sel in ("text=Role", "[data-role-selector]", "#role-selector-btn"):
                try:
                    page.locator(sel).first.click(timeout=2000)
                    page.get_by_text(a.role, exact=True).first.click(timeout=3000)
                    break
                except Exception:
                    continue
            page.screenshot(path=f"{a.shots}/02-role.png")

            prompt = (f"Use the delegate_task tool to delegate a short analysis to the channel `{a.channel}`: "
                      "objective 'summarise what the environment context shows'. Then report the result as an unverified claim.")
            box = page.locator("textarea").last
            box.fill(prompt)
            box.press("Enter")

            approve = page.get_by_text("Approve and send").first
            approve.wait_for(timeout=a.timeout * 1000)
            card = approve.locator("xpath=ancestor::*[contains(@class,'hitl') or contains(@class,'approval') or contains(@class,'delegation')][1]")
            card_text = card.inner_text() if card.count() else page.locator("body").inner_text()
            page.screenshot(path=f"{a.shots}/03-approval-card.png")
            print("--- approval card text ---\n" + card_text + "\n--------------------------")
            mentions = a.channel.lower() in card_text.lower() or "stub" in card_text.lower()
            print("card mentions other provider/channel:", mentions)
            print("egress notice present:", "will be sent to" in card_text)

            (page.get_by_text("Reject").first if a.reject else approve).click()
            page.screenshot(path=f"{a.shots}/04-decided.png")

            # Never close while the run is active: Stop button must be absent for several consecutive polls.
            stop = page.get_by_text("Stop task")
            quiet, deadline = 0, time.time() + a.timeout
            while quiet < 6 and time.time() < deadline:
                quiet = quiet + 1 if stop.count() == 0 else 0
                time.sleep(1)
            if quiet < 6:
                print("WARNING: run still active at timeout; leaving it to finish is the caller's job")
            page.screenshot(path=f"{a.shots}/05-final.png", full_page=True)

            body = page.locator("body").inner_text()
            state = [l for l in body.splitlines() if any(k in l.lower() for k in ("completed", "refused", "denied", "cancelled", "failed", "expired")) and "deleg" in l.lower()]
            print("final delegation card state lines:", state[-3:] or "not found")
            print("Unverified contribution badges:", body.count("Unverified contribution"))
            msgs = page.locator("[class*='assistant'], [class*='message']")
            tail = (msgs.last.inner_text() if msgs.count() else body)[-600:]
            print("assistant tail:\n" + tail)
        finally:
            b.close()


if __name__ == "__main__":
    main()
