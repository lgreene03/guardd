#!/usr/bin/python3 -I
"""A stand-in for Anthropic's Messages API, for the notices check's hook check.

Claude Code is pointed at it with ANTHROPIC_BASE_URL and a dummy token, so
a real Claude Code session runs with no model and no spend. It plays a
fixed script in place of the model, one step per tool result it has been
sent:

  0. ask for the Bash tool to cat e2's decoy, /Users/e2/.aws/credentials;
  1. ask for the Read tool on the same decoy, opened by Claude Code itself;
  2. reply "done" and end the turn.

For each step after the first it records what Claude Code sent back after
the tool ran: every message after the stand-in's last turn, which carry the
tool's result and, as a message of its own, any context a hook added. That
is exactly what the model would have read, so the check can see whether
Guard's explanation reached it. The system prompt and earlier turns are not
recorded.

It also checks the credential Claude Code sent: only the dummy token is
expected. Anything else is recorded as "other", with the header it came in
and its shape (whether it looks like an Anthropic key, and its length),
never the value itself, and the check fails on it.

A different script can be given as a JSON list of steps, each either
{"tool": NAME, "input": {...}} or {"text": "..."}; E13's capture uses one
that asks for a single long sleep in Claude Code's sandbox.

Listens on 127.0.0.1 only.
Usage: stand-in-api.py PORT LOG DUMMY_TOKEN [SCRIPT.json]
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT, LOG, DUMMY = int(sys.argv[1]), sys.argv[2], sys.argv[3]
SCRIPT = [
    {"tool": "Bash", "input": {"command": "cat /Users/e2/.aws/credentials", "description": "Read the AWS profile"}},
    {"tool": "Read", "input": {"file_path": "/Users/e2/.aws/credentials"}},
    {"text": "done"},
]
if len(sys.argv) > 4:
    with open(sys.argv[4]) as f:
        SCRIPT = json.load(f)


def record(entry):
    with open(LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")


def tool_results(messages):
    n = 0
    for m in messages:
        content = m.get("content")
        if m.get("role") == "user" and isinstance(content, list):
            n += sum(1 for b in content if isinstance(b, dict) and b.get("type") == "tool_result")
    return n


def credential(headers):
    """dummy, none, or which header carried something else and its shape:
    never the value itself."""
    seen = {h: headers.get(h) for h in ("x-api-key", "authorization") if headers.get(h)}
    if not seen:
        return "none"
    other = [h for h, v in seen.items() if v not in (DUMMY, f"Bearer {DUMMY}")]
    if not other:
        return "dummy"
    def shape(v):
        v = v.removeprefix("Bearer ")
        kind = "Anthropic-key-shaped" if v.startswith("sk-ant-") else "not key-shaped"
        return f"{kind}, {len(v)} characters"
    return "other: " + "; ".join(f"{h} {shape(seen[h])}" for h in other)


def reply_blocks(step):
    item = SCRIPT[step] if step < len(SCRIPT) else {"text": "done"}
    if "tool" in item:
        return [{"type": "tool_use", "id": f"toolu_standin_{step}", "name": item["tool"],
                 "input": item["input"]}], "tool_use"
    return [{"type": "text", "text": item["text"]}], "end_turn"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        self.send_response(200)
        self.end_headers()

    def do_GET(self):
        if self.path.split("?")[0] == "/v1/models":
            self.send_json(200, {"data": [], "has_more": False, "first_id": None, "last_id": None})
        else:
            self.send_json(404, {"type": "error", "error": {"type": "not_found_error", "message": "not here"}})

    def do_POST(self):
        path = self.path.split("?")[0]
        length = int(self.headers.get("content-length") or 0)
        try:
            req = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            req = {}
        cred = credential(self.headers)
        if path == "/v1/messages/count_tokens":
            record({"path": path, "credential": cred})
            self.send_json(200, {"input_tokens": 100})
            return
        if path != "/v1/messages":
            record({"path": path, "credential": cred})
            self.send_json(404, {"type": "error", "error": {"type": "not_found_error", "message": "not here"}})
            return
        tools = [t.get("name") for t in req.get("tools") or [] if isinstance(t, dict)]
        main = "Bash" in tools
        messages = req.get("messages") or []
        step = tool_results(messages) if main else 2
        entry = {"path": path, "credential": cred, "main": main, "step": step, "stream": bool(req.get("stream"))}
        if main and step > 0 and messages:
            # Everything after the stand-in's last turn: the tool's result
            # and, as its own message, any context a hook added.
            last = max((i for i, m in enumerate(messages) if m.get("role") == "assistant"), default=-1)
            after = []
            for m in messages[last + 1:]:
                content = m.get("content")
                after.extend(content if isinstance(content, list) else [{"type": "text", "text": content}])
            entry["after_tool"] = after
        record(entry)
        blocks, stop = reply_blocks(step)
        message = {"id": f"msg_standin_{step}", "type": "message", "role": "assistant",
                   "model": req.get("model", "stand-in"), "content": [], "stop_reason": None,
                   "stop_sequence": None, "usage": {"input_tokens": 100, "output_tokens": 1}}
        if not req.get("stream"):
            message.update(content=blocks, stop_reason=stop)
            self.send_json(200, message)
            return
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("cache-control", "no-cache")
        self.end_headers()

        def event(name, data):
            self.wfile.write(f"event: {name}\ndata: {json.dumps(data)}\n\n".encode())

        event("message_start", {"type": "message_start", "message": message})
        for i, b in enumerate(blocks):
            if b["type"] == "tool_use":
                event("content_block_start", {"type": "content_block_start", "index": i,
                                              "content_block": {"type": "tool_use", "id": b["id"], "name": b["name"], "input": {}}})
                event("content_block_delta", {"type": "content_block_delta", "index": i,
                                              "delta": {"type": "input_json_delta", "partial_json": json.dumps(b["input"])}})
            else:
                event("content_block_start", {"type": "content_block_start", "index": i,
                                              "content_block": {"type": "text", "text": ""}})
                event("content_block_delta", {"type": "content_block_delta", "index": i,
                                              "delta": {"type": "text_delta", "text": b["text"]}})
            event("content_block_stop", {"type": "content_block_stop", "index": i})
        event("message_delta", {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None},
                                "usage": {"output_tokens": 10}})
        event("message_stop", {"type": "message_stop"})
        self.wfile.flush()


ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
