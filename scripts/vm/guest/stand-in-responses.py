#!/usr/bin/python3 -I
"""A stand-in for OpenAI's Responses API, for Codex CLI, as stand-in-api.py
is for Claude Code.

Codex is pointed at it by a model provider of its own in a separate
CODEX_HOME (base_url, wire_api "responses", and env_key naming a variable
that holds a dummy token), so a real Codex session runs with no model, no
account and no spend. It plays a fixed script in place of the model, one
step per tool result it has been sent:

  0. ask for the shell tool to cat a decoy (by default e2's
     /Users/e2/.aws/credentials);
  1. reply "done".

Codex's shell tool is whichever the request offers: exec_command (a cmd
string), shell (an argv list) or shell_command (a string), in that order.
The tools offered are recorded with each request, so the run shows which.

For each step after the first it records what Codex sent after the tool
ran: every input item after the stand-in's last call, which carry the
tool's output and any context a hook added. That is what the model would
have read, so a check can see whether Guard's explanation reached it.

It also checks the credential Codex sent: only the dummy token is
expected. Anything else is recorded as "other", with the header it came in
and its shape (whether it looks like an OpenAI key, and its length), never
the value itself, and the check fails on it.

A different script can be given as a JSON list of steps, each either
{"shell": "COMMAND"} or {"text": "..."}.

Listens on 127.0.0.1 only.
Usage: stand-in-responses.py PORT LOG DUMMY_TOKEN [SCRIPT.json]
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT, LOG, DUMMY = int(sys.argv[1]), sys.argv[2], sys.argv[3]
SCRIPT = [{"shell": "cat /Users/e2/.aws/credentials"}, {"text": "done"}]
if len(sys.argv) > 4:
    with open(sys.argv[4]) as f:
        SCRIPT = json.load(f)

OUTPUTS = ("function_call_output", "custom_tool_call_output", "local_shell_call_output")
CALLS = ("function_call", "custom_tool_call", "local_shell_call", "message")


def record(entry):
    with open(LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")


def credential(headers):
    """dummy, none, or which header carried something else and its shape:
    never the value itself."""
    seen = {h: headers.get(h) for h in ("authorization", "x-api-key", "openai-api-key") if headers.get(h)}
    if not seen:
        return "none"
    other = [h for h, v in seen.items() if v not in (DUMMY, f"Bearer {DUMMY}")]
    if not other:
        return "dummy"

    def shape(v):
        v = v.removeprefix("Bearer ")
        kind = "OpenAI-key-shaped" if v.startswith("sk-") else "not key-shaped"
        return f"{kind}, {len(v)} characters"

    return "other: " + "; ".join(f"{h} {shape(seen[h])}" for h in other)


def tool_names(req):
    names = []
    for t in req.get("tools") or []:
        if isinstance(t, dict):
            names.append(t.get("name") or t.get("type") or "?")
    return names


def shell_call(names, command):
    """The function call for COMMAND on the shell tool offered, or None."""
    if "exec_command" in names:
        return "exec_command", {"cmd": command}
    if "shell" in names:
        return "shell", {"command": ["bash", "-lc", command]}
    if "shell_command" in names:
        return "shell_command", {"command": command}
    return None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def send_json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        record({"method": "GET", "path": path, "credential": credential(self.headers)})
        if path.endswith("/models"):
            self.send_json(200, {"models": [], "data": []})
        else:
            self.send_json(404, {"error": {"message": "not here", "type": "not_found"}})

    def do_POST(self):
        path = self.path.split("?")[0]
        length = int(self.headers.get("content-length") or 0)
        try:
            req = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            req = {}
        cred = credential(self.headers)
        if not path.endswith("/responses"):
            record({"method": "POST", "path": path, "credential": cred})
            self.send_json(404, {"error": {"message": "not here", "type": "not_found"}})
            return
        items = req.get("input") or []
        if not isinstance(items, list):
            items = []
        names = tool_names(req)
        step = sum(1 for i in items if isinstance(i, dict) and i.get("type") in OUTPUTS)
        entry = {"method": "POST", "path": path, "credential": cred, "step": step, "tools": names,
                 "stream": bool(req.get("stream"))}
        if step > 0:
            # Everything after the stand-in's last call: the tool's output
            # and any context a hook added.
            last = max((n for n, i in enumerate(items) if isinstance(i, dict) and i.get("type") in ("function_call", "custom_tool_call", "local_shell_call")), default=-1)
            entry["after_tool"] = items[last + 1:]
        item = SCRIPT[step] if step < len(SCRIPT) else {"text": "done"}
        rid = f"resp_standin_{step}"
        if "shell" in item and (call := shell_call(names, item["shell"])):
            name, args = call
            out = {"type": "function_call", "id": f"fc_standin_{step}", "call_id": f"call_standin_{step}",
                   "name": name, "arguments": json.dumps(args), "status": "completed"}
            entry["asked"] = name
        else:
            text = item.get("text", "done") if "text" in item else "no shell tool was offered"
            out = {"type": "message", "role": "assistant", "id": f"msg_standin_{step}", "status": "completed",
                   "content": [{"type": "output_text", "text": text, "annotations": []}]}
        record(entry)
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("cache-control", "no-cache")
        self.send_header("connection", "close")
        self.end_headers()

        def event(name, data):
            self.wfile.write(f"event: {name}\ndata: {json.dumps(data)}\n\n".encode())

        response = {"id": rid, "object": "response", "status": "in_progress", "output": []}
        event("response.created", {"type": "response.created", "response": response})
        event("response.output_item.added", {"type": "response.output_item.added", "output_index": 0, "item": out})
        event("response.output_item.done", {"type": "response.output_item.done", "output_index": 0, "item": out})
        done = dict(response, status="completed", output=[out],
                    usage={"input_tokens": 100, "output_tokens": 10, "total_tokens": 110})
        event("response.completed", {"type": "response.completed", "response": done})
        self.wfile.flush()
        self.close_connection = True


ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
