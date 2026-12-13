#!/usr/bin/env python3
"""STUB OpenAI-compatible provider for local cross-provider delegation tests.

This is NOT a model. It returns deterministic text that says so, and logs every request it receives so a tester can
see exactly which data crossed to the "second provider". It verifies plumbing and the security boundary (approvals,
egress notice, projected context, cost attribution, refusal/error handling), never answer quality.

Usage:  python3 stub_openai_provider.py [--host 0.0.0.0] [--port 18081]
Env:    STUB_LOG (default /tmp/stub-provider.log.jsonl), STUB_SLOW_SECONDS (default 5)

Modes (header `X-Stub-Mode`, or a model-name suffix such as `stub-model-1:refuse` / `stub-model-1@slow3`):
  normal    deterministic stub analysis (default)
  refuse    finish_reason=content_filter with empty content
  slow[N]   sleep N seconds (default STUB_SLOW_SECONDS) then answer normally
  error402  HTTP 402 insufficient credits
  error500  HTTP 500
Log: one JSON object per line: ts, path, mode, stream, model, headers (authorization redacted), n_messages,
messages (verbatim), tools (names), chars, response_kind.
"""
import argparse
import json
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = os.environ.get("STUB_LOG", "/tmp/stub-provider.log.jsonl")
DEFAULT_SLOW = float(os.environ.get("STUB_SLOW_SECONDS", "5"))
_log_lock = threading.Lock()
MODE_RE = re.compile(r"^(normal|refuse|slow(?:\d+(?:\.\d+)?)?|error402|error500)$")
EVIDENCE_RE = re.compile(r'<item ref="([^"]+)"')
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def split_model(model):
    """Return (base_model, mode_or_None) for suffixes `:mode` or `@mode`."""
    for sep in (":", "@"):
        if sep in model:
            base, _, suffix = model.rpartition(sep)
            if MODE_RE.match(suffix):
                return base, suffix
    return model, None


def content_text(c):
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return "".join(p.get("text", "") for p in c if isinstance(p, dict))
    return ""


def build_text(messages):
    users = [m for m in messages if m.get("role") == "user"]
    last = content_text(users[-1].get("content")) if users else ""
    total = sum(len(content_text(m.get("content"))) for m in messages)
    blob = "\n".join(content_text(m.get("content")) for m in messages)
    ev = EVIDENCE_RE.findall(blob) or UUID_RE.findall(blob)
    m = re.search(r"objective:\s*(.*)", last)
    objective = (m.group(1) if m else last).strip().replace("\n", " ")[:120]
    return ("STUB-PROVIDER analysis: received %d chars; first evidence id seen: %s; objective: %s "
            "[stub output, not a real model]" % (total, ev[0] if ev else "none", objective))


def usage_for(messages, text):
    prompt = max(1, sum(len(content_text(m.get("content"))) for m in messages) // 4)
    comp = max(1, len(text) // 4)
    return {"prompt_tokens": prompt, "completion_tokens": comp, "total_tokens": prompt + comp}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # quiet
        pass

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.rstrip("/") in ("/v1/models", "/models"):
            self._json(200, {"object": "list", "data": [{"id": "stub-model-1", "object": "model", "owned_by": "stub"}]})
        else:
            self._json(404, {"error": {"message": "not found"}})

    def do_POST(self):
        if not self.path.rstrip("/").endswith("/chat/completions"):
            return self._json(404, {"error": {"message": "not found"}})
        n = int(self.headers.get("Content-Length") or 0)
        try:
            req = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return self._json(400, {"error": {"message": "bad json"}})
        model = str(req.get("model", "stub-model-1"))
        base_model, suffix = split_model(model)
        mode = (self.headers.get("X-Stub-Mode") or suffix or "normal").strip().lower()
        messages = req.get("messages") or []
        tools = [(t.get("function") or {}).get("name", "") for t in (req.get("tools") or [])]
        stream = bool(req.get("stream"))
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "path": self.path, "mode": mode, "stream": stream, "model": model,
            "headers": {k: ("<redacted>" if k.lower() in ("authorization", "x-api-key") else v) for k, v in self.headers.items()},
            "n_messages": len(messages), "messages": messages, "tools": tools,
            "chars": sum(len(content_text(m.get("content"))) for m in messages),
        }

        def write_log(kind):
            entry["response_kind"] = kind
            with _log_lock:
                with open(LOG_PATH, "a") as f:
                    f.write(json.dumps(entry) + "\n")

        if mode.startswith("slow"):
            secs = float(mode[4:]) if len(mode) > 4 else DEFAULT_SLOW
            write_log("slow")
            time.sleep(secs)
            mode = "normal"
        elif mode == "error402":
            write_log("error402")
            return self._json(402, {"error": {"message": "Insufficient credits (stub)", "type": "insufficient_quota", "code": "insufficient_credits"}})
        elif mode == "error500":
            write_log("error500")
            return self._json(500, {"error": {"message": "stub internal error", "type": "server_error"}})
        else:
            write_log(mode)

        refuse = mode == "refuse"
        text = "" if refuse else build_text(messages)
        finish = "content_filter" if refuse else "stop"
        usage = usage_for(messages, text)
        cid = "chatcmpl-stub-%d" % int(time.time() * 1000)
        base = {"id": cid, "object": "chat.completion", "created": int(time.time()), "model": base_model}
        if not stream:
            return self._json(200, dict(base, choices=[{"index": 0, "finish_reason": finish,
                                                        "message": {"role": "assistant", "content": text}}], usage=usage))
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

        def chunk(obj):
            data = ("data: " + json.dumps(obj) + "\n\n").encode()
            self.wfile.write(("%x\r\n" % len(data)).encode() + data + b"\r\n")
            self.wfile.flush()

        sbase = dict(base, object="chat.completion.chunk")
        chunk(dict(sbase, choices=[{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}]))
        words = text.split(" ")
        for i in range(0, len(words), 6):
            piece = " ".join(words[i:i + 6]) + (" " if i + 6 < len(words) else "")
            chunk(dict(sbase, choices=[{"index": 0, "delta": {"content": piece}, "finish_reason": None}]))
        chunk(dict(sbase, choices=[{"index": 0, "delta": {}, "finish_reason": finish}]))
        chunk(dict(sbase, choices=[], usage=usage))
        done = b"data: [DONE]\n\n"
        self.wfile.write(("%x\r\n" % len(done)).encode() + done + b"\r\n0\r\n\r\n")
        self.wfile.flush()


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--host", default=os.environ.get("STUB_HOST", "0.0.0.0"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("STUB_PORT", "18081")))
    a = ap.parse_args()
    print("STUB OpenAI-compatible provider on %s:%d, log %s" % (a.host, a.port, LOG_PATH), flush=True)
    ThreadingHTTPServer((a.host, a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
