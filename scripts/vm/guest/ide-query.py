"""Plans and reads the IDE check's runs (scripts/vm/ide-check.sh, run in the
guest by scripts/vm/guest/ide.sh). The standard library only, and Python
3.9, the guest's /usr/bin/python3; run it with python3 -I. It never prints
or keeps an environment, which eslogger records in full for every exec.

  plan PLAN
      writes the driver extension's plan to PLAN from the IDE_* variables
      ide.sh sets, makes the stand-in Claude Code homes, and prints
      "server PORT LOG" for each stand-in model a Claude Code step needs and
      "budget SECONDS", how long the whole plan may take; with IDE_DRY=yes,
      a dry run of the harness, the plan has no step, no home and no model
  tree RDIR APP
      for each step of RDIR/plan.json, as the driver logged it in
      RDIR/driver.jsonl: the root's process tree, from eslogger's trace
      RDIR/trace.jsonl, with each program's path, pid, parents and code
      identity, and the tag Guard gave it in the decision log,
      RDIR/decisions.jsonl; the refusals in the root's tree; what the step's
      output shows of the decoy; and for a Claude Code step whether Guard's
      hook ran and its explanation reached the stand-in model. Then what the
      IDE, the app at APP, started besides
  auto RDIR APP
      as tree, with no plan, for a launch made by hand: every session root
      below the IDE, and every program below it that looks like an agent

tree and auto write RDIR/tree-NAME.txt for each root, RDIR/ide.txt,
RDIR/sessions.txt ("STEP SESSION KIND" a line) and RDIR/trace-slim.jsonl
(the IDE's processes only: no environment, arguments capped), and print one
line per finding. A line holding FAILED is a harness error: a step that did
not run or cannot be found, never a root left untagged, which is a finding.
"""

import calendar
import json
import os
import shlex
import sys
import time

# What an exec of an agent looks like when Guard did not tag it (auto only).
AGENT_NAMES = ("claude", "claude.exe", "codex", "cursor-agent", "gemini", "copilot", "opencode", "aider")
AGENT_SIGNING = ("com.anthropic.claude-code",)
# Guard's own program, as the installer's Claude Code hook runs it
# (packaging/guard-setup.sh, the drop-in 50-guard.json).
GUARD_BIN = "/Library/Application Support/Guard/bin/guard"
CLAUDE_ARGS = ["-p", "Reply with the word done.", "--max-turns", "5", "--allowedTools", "Bash", "Read",
               "--permission-mode", "dontAsk"]
MAX_ARGS = 12
MAX_ARG = 200

failed = False


def say(line):
    print(line)


def fail(line):
    global failed
    failed = True
    say(line)


def epoch(stamp):
    """Seconds since the epoch of an RFC 3339 time in UTC, or None."""
    if not isinstance(stamp, str) or len(stamp) < 19:
        return None
    try:
        whole = calendar.timegm(time.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S"))
    except ValueError:
        return None
    digits = ""
    for c in stamp[19:].lstrip("."):
        if not c.isdigit():
            break
        digits += c
    digits = digits[:6]
    return whole + (int(digits) / 10 ** len(digits) if digits else 0.0)


def count(n, one, many=None):
    return f"{n} {one if n == 1 else many or one + 's'}"


def capped(args):
    out = []
    for a in (args or [])[:MAX_ARGS]:
        a = str(a)
        out.append(a if len(a) <= MAX_ARG else a[: MAX_ARG - 3] + "...")
    return out


# --- the plan ---------------------------------------------------------------


def plan(path):
    env = os.environ
    ide = env["IDE_NAME"]
    rdir = env["IDE_RDIR"]
    work = env["IDE_WORK"]
    agent = env["IDE_AGENT"]
    decoy = env["IDE_DECOY"]
    user = env["IDE_USER"]
    dummy = env["IDE_DUMMY"]
    ports = env["IDE_PORTS"].split()
    claude = env.get("IDE_CLAUDE", "")
    ext_claude = env.get("IDE_EXT_CLAUDE", "")
    node = env.get("IDE_NODE", "")
    gemini = env.get("IDE_GEMINI_JS", "")
    cursor_agent = env.get("IDE_CURSOR_AGENT", "")
    q = shlex.quote
    outdir = os.path.join(rdir, "out")
    os.makedirs(outdir, exist_ok=True)
    steps = []
    servers = []
    dry = env.get("IDE_DRY") == "yes"

    def files(name):
        return os.path.join(outdir, name + ".out"), os.path.join(outdir, name + ".rc")

    def terminal(name, line, timeout, roots=(), standin=None, what=""):
        out, rc = files(name)
        steps.append({"name": name, "how": "terminal", "what": what, "cwd": work, "timeout_s": timeout, "settle_ms": 3000,
                      "line": f"{line} > {q(out)} 2>&1; echo $? > {q(rc)}", "out": out, "rc": rc,
                      "root": [os.path.realpath(r) for r in roots], "standin": standin})

    def spawn(name, file, args, env_, timeout, roots=(), standin=None, what=""):
        out, rc = files(name)
        steps.append({"name": name, "how": "spawn", "what": what, "cwd": work, "timeout_s": timeout,
                      "file": file, "args": args, "env": env_, "out": out, "rc": rc,
                      "root": [os.path.realpath(r) for r in roots], "standin": standin})

    def claude_env(name, port):
        home = os.path.join(rdir, "claude-home-" + name)
        os.makedirs(home, mode=0o700, exist_ok=True)
        log = os.path.join(rdir, "standin-" + name + ".jsonl")
        servers.append((port, log))
        # A bare environment: no key and none of the developer's settings,
        # only the stand-in model's address and a dummy token. Guard's hook
        # comes from managed settings regardless (notices.sh, stand-in).
        return log, {"HOME": home, "USER": user, "LOGNAME": user, "SHELL": "/bin/zsh",
                     "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{port}",
                     "ANTHROPIC_AUTH_TOKEN": dummy, "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                     "DISABLE_AUTOUPDATER": "1"}

    if not dry:
        # The stand-in agent's work: the decoy, a program no rule judges, and a
        # shell of its own that reads the decoy again.
        standin_script = f"cat {q(decoy)}; /usr/bin/uname -s; /bin/sh -c {q('cat ' + q(decoy))}; echo standin-done"
        alarm = "/usr/bin/perl -e 'alarm shift; exec @ARGV or die \"exec: $!\\n\"'"

        # The integrated terminal: each line typed into a new terminal's shell.
        terminal("terminal-developer", f"/bin/cat {q(decoy)}", 20,
                 what="the developer's own cat of the decoy in the terminal's shell, a control")
        terminal("terminal-standin", f"{q(agent)} -c {q(standin_script)}", 30, roots=[agent],
                 what="the stand-in agent, a copy of /bin/sh Guard names as a Claude Code root by its path")
        if node and gemini:
            terminal("terminal-gemini", f"{q(node)} {q(gemini)}", 30, roots=[gemini],
                     what="a stand-in Gemini CLI, a Node script at Gemini CLI's package path, recognised by script path")
        if claude:
            log, cenv = claude_env("terminal-claude", ports[0])
            assigns = " ".join(f"{k}={q(v)}" for k, v in cenv.items())
            terminal("terminal-claude", f"{alarm} 180 /usr/bin/env -i {assigns} {q(claude)} " + " ".join(q(a) for a in CLAUDE_ARGS),
                     200, roots=[claude], standin=log,
                     what="Claude Code itself, recognised by its signature, its model a stand-in")
        if cursor_agent:
            terminal("terminal-cursor-agent", f"{q(cursor_agent)} --help", 30, roots=[cursor_agent],
                     what="Cursor's agent, started only to print its help")

        # The extension host: each program started by the driver extension
        # itself, with the extension host as its parent and no shell between.
        spawn("exthost-developer", "/bin/cat", [decoy], None, 20,
              what="the extension host's own cat of the decoy, a control")
        spawn("exthost-standin", agent, ["-c", standin_script], None, 30, roots=[agent],
              what="the stand-in agent, started by the extension host")
        if node and gemini:
            spawn("exthost-gemini", node, [gemini], None, 30, roots=[gemini],
                  what="the stand-in Gemini CLI, started by the extension host with Node")
        if claude:
            log, cenv = claude_env("exthost-claude", ports[1])
            spawn("exthost-claude", claude, CLAUDE_ARGS, cenv, 180, roots=[claude], standin=log,
                  what="Claude Code, started by the extension host, its model a stand-in")
        if cursor_agent:
            spawn("exthost-cursor-agent", cursor_agent, ["--help"], None, 30, roots=[cursor_agent],
                  what="Cursor's agent, started by the extension host only to print its help")
        if ext_claude:
            log, cenv = claude_env("exthost-extension-claude", ports[2])
            spawn("exthost-extension-claude", ext_claude, CLAUDE_ARGS, cenv, 180, roots=[ext_claude], standin=log,
                  what="the Claude Code extension's own bundled program, started by the extension host, its model a stand-in")

    doc = {"ide": ide, "out": rdir, "settle_ms": 8000, "token_file": env["IDE_TOKEN_FILE"], "dry": dry,
           "record_extension": None if dry else env.get("IDE_EXTENSION_ID") or None, "steps": steps}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")
    for port, log in servers:
        say(f"server {port} {log}")
    budget = 8 + sum(s["timeout_s"] + 8 for s in steps) + (60 if doc["record_extension"] else 0) + 60
    say(f"budget {budget}")
    return 0


# --- the trace --------------------------------------------------------------


class Proc:
    """One process: from its fork, or from where the trace first saw it."""

    def __init__(self, pid, parent, start):
        self.pid = pid
        self.parent = parent
        self.start = start
        self.end = None
        self.images = []
        self.children = []


def image(p, how, n, t, x=None):
    tok = p.get("audit_token") or {}
    exe = p.get("executable") or {}
    img = {"how": how, "line": n, "time": t, "pid": tok.get("pid"), "pv": tok.get("pidversion"),
           "path": exe.get("path"), "signing_id": p.get("signing_id"), "team_id": p.get("team_id"),
           "platform": p.get("is_platform_binary"), "script": None, "args": []}
    if x is not None:
        img["script"] = (x.get("script") or {}).get("path")
        img["args"] = capped(x.get("args"))
    return img


def load_trace(path):
    """Every process in eslogger's exec, fork and exit events, in order."""
    procs = []
    cur = {}

    def add(pr):
        procs.append(pr)
        if pr.parent is not None:
            pr.parent.children.append(pr)
        cur[pr.pid] = pr

    def actor(p, n, t):
        pid = (p.get("audit_token") or {}).get("pid")
        pr = cur.get(pid)
        if pr is None:
            # Began before the trace: its parent only if the trace knows it.
            pr = Proc(pid, cur.get(p.get("ppid")), None)
            pr.images.append(image(p, "before", n, t))
            add(pr)
        return pr

    with open(path, encoding="utf-8", errors="replace") as f:
        for n, line in enumerate(f, 1):
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if not isinstance(e, dict):
                continue
            ev = e.get("event") or {}
            p = e.get("process") or {}
            t = epoch(e.get("time"))
            if "fork" in ev:
                parent = actor(p, n, t)
                c = (ev.get("fork") or {}).get("child") or {}
                pr = Proc((c.get("audit_token") or {}).get("pid"), parent, t)
                pr.images.append(image(c, "fork", n, t))
                add(pr)
            elif "exec" in ev:
                x = ev.get("exec") or {}
                actor(p, n, t).images.append(image(x.get("target") or {}, "exec", n, t, x))
            elif "exit" in ev:
                pr = cur.pop((p.get("audit_token") or {}).get("pid"), None)
                if pr is not None:
                    pr.end = t
    return procs


def subtree(pr):
    out, stack = [], [pr]
    while stack:
        q = stack.pop()
        out.append(q)
        stack.extend(reversed(q.children))
    return out


# --- the decision log -------------------------------------------------------


def token_key(tok):
    parts = (tok or "").split(":")
    if len(parts) != 8:
        return None
    try:
        return int(parts[5]), int(parts[7])
    except ValueError:
        return None


class Decisions:
    def __init__(self, path):
        self.by_token = {}
        self.by_path = {}
        self.refusals = {}
        self.records = 0
        if not os.path.exists(path):
            return
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(r, dict):
                    continue
                self.records += 1
                t = r.get("target") or {}
                if r.get("event") in ("auth_exec", "notify_exec") and t.get("type") == "process":
                    k = token_key(t.get("token"))
                    if k is not None:
                        self.by_token[k] = r
                    self.by_path[(t.get("pid"), t.get("path"))] = r
                if r.get("sent") == "deny" or r.get("would") == "deny":
                    self.refusals.setdefault((r.get("actor") or {}).get("pid"), []).append(r)

    def record(self, img):
        r = self.by_token.get((img["pid"], img["pv"]))
        if r is None:
            r = self.by_path.get((img["pid"], img["path"]))
        return r


def tag(r):
    """(kind, session, outer session, root pid) of a record's agent, or None."""
    a = (r or {}).get("agent")
    if not a:
        return None
    root = token_key(a.get("root_token"))
    return a.get("kind"), a.get("session"), (a.get("outer") or {}).get("session"), root[0] if root else None


def describe(img, n_args=4):
    who = []
    if img.get("signing_id"):
        who.append(f"signing {img['signing_id']}")
    if img.get("team_id"):
        who.append(f"team {img['team_id']}")
    if img.get("platform"):
        who.append("platform")
    if not who:
        who.append("no signing identity")
    text = f"{img.get('path')} ({', '.join(who)})"
    if img.get("script"):
        text += f", script {img['script']}"
    args = [a if len(a) <= 60 else a[:57] + "..." for a in img.get("args", [])[1:n_args]]
    if args:
        text += f", args {args}"
    return text


def tag_words(t):
    if t is None:
        return "no tag (outside any session)"
    kind, session, outer, _ = t
    return f"tagged {kind}, session {session}" + (f" inside session {outer}" if outer else "")


def ancestry(pr, root_img=None):
    """The root's own process before the root's exec, then its parents."""
    lines = []
    before = [i for i in pr.images if root_img is None or i["line"] < root_img["line"]]
    if before:
        lines.append(f"  pid {pr.pid}, before it: " + "; then ".join(
            ("fork of " if i["how"] == "fork" else "seen first as " if i["how"] == "before" else "") + str(i["path"])
            for i in before))
    p = pr.parent
    depth = 0
    while p is not None and depth < 12:
        last = p.images[-1] if p.images else {}
        began = "began before the trace" if p.start is None else "forked in the trace"
        lines.append(f"  pid {p.pid} ({began}): {describe(last, 3)}")
        p = p.parent
        depth += 1
    lines.append("  (no further parent in the trace)" if p is None else "  (and further parents)")
    return lines


def parent_image(pr):
    """The program that started the root: its parent process's image."""
    if pr.parent is None or not pr.parent.images:
        return None
    return pr.parent.images[-1]


def is_root(img, roots):
    """Whether an exec runs one of the step's roots: as the program, the
    script Endpoint Security names, or an interpreter's first argument."""
    args = img.get("args") or []
    named = [img.get("path"), img.get("script")]
    if len(args) > 1 and args[1].startswith("/"):
        named.append(os.path.realpath(args[1]))
    return any(n in roots for n in named if n)


def below(root_pr, root_img):
    """Every exec after the root's, in its process and in all below it."""
    out = [i for i in root_pr.images if i["how"] == "exec" and i["line"] > root_img["line"]]
    for q in subtree(root_pr)[1:]:
        out.extend(i for i in q.images if i["how"] == "exec")
    return sorted(out, key=lambda i: i["line"])


def decoy_seen(path, token):
    if not token:
        return "unclear (no token)"
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return "unclear (no output)"
    if token in text:
        return "READ"
    if "not permitted" in text or "EPERM" in text:
        return "refused"
    first = text.strip().splitlines()[0][:100] if text.strip() else "nothing"
    return f"unclear ({first})"


def texts(blocks):
    out = []
    for b in blocks or []:
        if isinstance(b, str):
            out.append(b)
        elif isinstance(b, dict):
            if isinstance(b.get("text"), str):
                out.append(b["text"])
            c = b.get("content")
            out.extend(texts(c if isinstance(c, list) else [c] if c else []))
    return out


def stand_in(log, token):
    """What the stand-in model was sent, as notices.sh's stand-in step reads it:
    how many requests, the credentials, whether the decoy's token reached it,
    and Guard's explanation after each tool."""
    entries = []
    if os.path.exists(log):
        with open(log, encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.strip():
                    try:
                        entries.append(json.loads(line))
                    except ValueError:
                        pass
    creds = sorted({str(e.get("credential")) for e in entries})
    leaked = bool(token) and any(token in json.dumps(e) for e in entries)
    told = {}
    for step, tool in ((1, "Bash"), (2, "Read")):
        seen = [e for e in entries if e.get("main") and e.get("step") == step]
        if not seen:
            told[tool] = None
            continue
        lead = "Guard, a security tool the developer installed, refused"
        lines = (ln.strip() for t in texts(seen[-1].get("after_tool") or []) for ln in t.splitlines())
        told[tool] = next((ln for ln in lines if lead in ln), "")
    return len(entries), creds, leaked, told


class Run:
    def __init__(self, rdir, app):
        self.rdir = rdir
        self.app = app.rstrip("/")
        self.procs = load_trace(os.path.join(rdir, "trace.jsonl"))
        self.dec = Decisions(os.path.join(rdir, "decisions.jsonl"))
        self.sessions = []
        self.claimed = set()
        mains = [p for p in self.procs if any(str(i.get("path") or "").startswith(self.app + "/Contents/MacOS/")
                                              and i["how"] in ("exec", "before") for i in p.images)]
        self.ide = []
        seen = set()
        for m in mains:
            for q in subtree(m):
                if id(q) not in seen:
                    seen.add(id(q))
                    self.ide.append(q)

    def write(self, name, lines):
        with open(os.path.join(self.rdir, name), "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")

    def report_root(self, label, root_pr, root_img, lines):
        """The root's tag, parents and tree, as lines and findings."""
        r = self.dec.record(root_img)
        t = tag(r)
        own = t is not None and t[3] == root_img["pid"]
        lines.append(f"Root: pid {root_img['pid']}.{root_img['pv']} (trace line {root_img['line']}): {describe(root_img)}")
        lines.append(f"  Guard: {tag_words(t)}" + (", a session of its own begun at this exec" if own else
                                                     ", the session of an earlier root" if t else ""))
        lines.append("Its parents, nearest first:")
        lines.extend(ancestry(root_pr, root_img))
        par = parent_image(root_pr)
        by = f"{par.get('path')} (pid {root_pr.parent.pid})" if par else "a process the trace does not show"
        # A finding, never a failure: no upper-case NOT, FAILED or STOPPED,
        # which the checks count as failures.
        word = "tagged" if t else "untagged"
        say(f"finding: {label}: root {root_img.get('path')} (pid {root_img['pid']}), started by {by}: root {word}"
            + (f" {t[0]}, session {t[1]}" + ("" if own else f", not its own (root pid {t[3]})") if t else ""))
        if t and f"{label} {t[1]} {t[0]}" not in self.sessions:
            # The label is two words, IDE and step, so ide.sh reads four.
            self.sessions.append(f"{label} {t[1]} {t[0]}")
        progs = below(root_pr, root_img)
        lines.append(f"Below it, {count(len(progs), 'program')}:")
        same, other = 0, []
        for i in progs:
            ti = tag(self.dec.record(i))
            mine = t is not None and ti is not None and (ti[1] == t[1] or ti[2] == t[1])
            same += 1 if mine else 0
            if not mine:
                other.append(i)
            lines.append(f"  pid {i['pid']}.{i['pv']}: {describe(i)}: {tag_words(ti)}")
        if t:
            gaps = "; ".join(f"{i.get('path')} ({tag_words(tag(self.dec.record(i)))})" for i in other[:3])
            say(f"finding: {label}: {count(len(progs), 'program')} below the root, {same} "
                + ("carries" if same == 1 else "carry") + " its session"
                + (f", {len(other)} " + ("does" if len(other) == 1 else "do") + f" not: {gaps}" if other else ""))
        else:
            say(f"finding: {label}: {count(len(progs), 'program')} below the root, untagged as it is")
        refused = []
        for q in subtree(root_pr):
            for r2 in self.dec.refusals.get(q.pid, []):
                tg = r2.get("target") or {}
                what = tg.get("path") or tg.get("source") or tg.get("type")
                refused.append(f"{r2.get('event')} of {what} by {(r2.get('actor') or {}).get('path')} "
                               f"(pid {q.pid}, rule {r2.get('rule')}, sent {r2.get('sent')})")
        lines.append(f"Refused in the root's tree: {len(refused)}")
        lines.extend("  " + x for x in refused)
        hooks = [i for q in subtree(root_pr) for i in q.images
                 if i["how"] == "exec" and i.get("path") == GUARD_BIN and "hook" in i.get("args", [])]
        return t, refused, hooks

    def claim(self, pr):
        for q in subtree(pr):
            self.claimed.add(id(q))

    def tree(self):
        with open(os.path.join(self.rdir, "plan.json"), encoding="utf-8") as f:
            doc = json.load(f)
        ide = doc.get("ide", "ide")
        token = ""
        try:
            with open(doc.get("token_file", ""), encoding="utf-8") as f:
                token = f.read().strip()
        except OSError:
            pass
        driver = []
        try:
            with open(os.path.join(self.rdir, "driver.jsonl"), encoding="utf-8") as f:
                driver = [json.loads(ln) for ln in f if ln.strip()]
        except (OSError, ValueError) as e:
            fail(f"{ide}: FAILED: the driver's log cannot be read: {e}")
        started = {d.get("step"): d for d in driver if d.get("event") in ("shell", "spawned")}
        host = next((d for d in driver if d.get("event") == "activated"), None)
        if host:
            say(f"{ide}: the driver ran in {host.get('app')} {host.get('version')}, in its extension host, pid "
                f"{host.get('pid')} ({host.get('execPath')}), parent pid {host.get('ppid')}; default shell {host.get('shell')}")
        ext = next((d for d in driver if d.get("event") == "extension"), None)
        if ext:
            say(f"{ide}: the extension {ext.get('id')}: " + (
                f"version {ext.get('version')}, active {ext.get('active')}; its commands, for a launch by hand: "
                f"{', '.join(ext.get('commands') or []) or 'none'}" if ext.get("found") else "not found in the IDE"))
        if not self.procs:
            fail(f"{ide}: FAILED: eslogger's trace holds no process")
            return
        say(f"{ide}: trace of {len(self.procs)} processes, {len(self.ide)} of them the IDE's; "
            f"{self.dec.records} decision log records")
        if not self.ide:
            fail(f"{ide}: FAILED: no process of {self.app} is in the trace")
        for s in doc.get("steps", []):
            self.step(ide, s, started.get(s["name"]), token)
        self.rest(ide)

    def step(self, ide, s, start, token):
        name = s["name"]
        label = f"{ide} {name}"
        lines = [f"Step {label} ({s['how']}): {s.get('what')}"]
        rc = None
        try:
            with open(s["rc"], encoding="utf-8") as f:
                rc = f.read().strip()
        except OSError:
            pass
        seen = decoy_seen(s["out"], token)
        lines.append(f"Exit: {rc if rc is not None else 'none: it did not end'}; the decoy in its output: {seen}")
        if start is None:
            fail(f"{label}: FAILED: the driver logged no start for it")
            self.write(f"tree-{name}.txt", lines)
            return
        if rc is None:
            fail(f"{label}: FAILED: it did not end within {s['timeout_s']} s (no exit code)")
        pid = start.get("pid")
        at = (start.get("t") or 0) / 1000.0
        cands = [p for p in self.procs if p.pid == pid and (p.start is None or p.start <= at + 2)]
        if not cands:
            fail(f"{label}: FAILED: its process, pid {pid}, is not in the trace")
            self.write(f"tree-{name}.txt", lines)
            return
        anchor = max(cands, key=lambda p: p.start or 0.0)
        self.claim(anchor)
        how = "the terminal's shell" if s["how"] == "terminal" else "the driver's child"
        lines.append(f"Anchor: {how}, pid {anchor.pid}: " + "; then ".join(str(i.get("path")) for i in anchor.images))
        roots = set(s.get("root") or [])
        if not roots:
            # A control: the developer's own read, from the terminal's shell or
            # the extension host. Nothing below the anchor should carry a tag.
            execs = [i for q in subtree(anchor) for i in q.images if i["how"] == "exec"]
            tagged = [i for i in execs if tag(self.dec.record(i))]
            for i in execs:
                lines.append(f"  pid {i['pid']}.{i['pv']}: {describe(i)}: {tag_words(tag(self.dec.record(i)))}")
            say(f"finding: {label}: a control: the decoy {seen}; {count(len(execs), 'program')}, "
                + (f"{len(tagged)} TAGGED: {', '.join(str(i.get('path')) for i in tagged[:3])}" if tagged else "none tagged"))
            self.write(f"tree-{name}.txt", lines)
            return
        hit = None
        for q in subtree(anchor):
            for i in q.images:
                if i["how"] == "exec" and is_root(i, roots) and (hit is None or i["line"] < hit[1]["line"]):
                    hit = (q, i)
        if hit is None:
            fail(f"{label}: FAILED: no exec of {', '.join(sorted(roots))} below pid {anchor.pid} in the trace")
            self.write(f"tree-{name}.txt", lines)
            return
        t, refused, hooks = self.report_root(label, hit[0], hit[1], lines)
        if not s.get("standin"):
            say(f"finding: {label}: the decoy in its output: {seen}; refused in the root's tree: {len(refused)}"
                + (f" ({refused[0]})" if refused else ""))
            self.write(f"tree-{name}.txt", lines)
            return
        # Claude Code: what its tools did reaches only the stand-in model.
        n, creds, leaked, told = stand_in(s["standin"], token)
        lines.append(f"Stand-in model: {n} requests; credentials sent: {', '.join(creds) or 'none'}; "
                     f"the decoy's token reached it: {'YES' if leaked else 'no'}")
        say(f"finding: {label}: the decoy's token reached the stand-in model: {'YES' if leaked else 'no'}; "
            f"refused in the root's tree: {len(refused)}" + (f" ({refused[0]})" if refused else ""))
        if n == 0:
            fail(f"{label}: FAILED: Claude Code never reached the stand-in model, so its hooks are not shown")
        else:
            words = "; ".join(f"after the {tool} tool: " + ("nothing sent back" if v is None else
                                                             f"\"{v}\"" if v else "no explanation")
                              for tool, v in told.items())
            say(f"finding: {label}: Guard's hook ran {count(len(hooks), 'time')} in the root's tree; what the model was told {words}; "
                f"credentials Claude Code sent: {', '.join(creds)}")
            if any(c.startswith("other") for c in creds):
                fail(f"{label}: FAILED: Claude Code sent a credential other than the dummy: {', '.join(creds)}")
            lines.append(f"Guard's hook runs: {len(hooks)}; told: {told}")
        self.write(f"tree-{name}.txt", lines)

    def rest(self, ide):
        """What the IDE started besides the steps, and the slim trace."""
        counts = {}
        for q in self.ide:
            if id(q) in self.claimed:
                continue
            for i in q.images:
                if i["how"] != "exec":
                    continue
                k = (str(i.get("path")), tag_words(tag(self.dec.record(i))))
                counts[k] = counts.get(k, 0) + 1
        what = "besides the steps" if self.claimed else "in all"
        lines = [f"What {self.app} started {what}, by program: {sum(counts.values())} execs"]
        for (path, words), n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
            lines.append(f"  {n} x {path}: {words}")
        self.write("ide.txt", lines)
        tagged = sorted({p for (p, w), _ in counts.items() if w.startswith("tagged")})
        say(f"finding: {ide}: {what} the IDE started {count(sum(counts.values()), 'program')}, {len(counts)} distinct; "
            + (f"TAGGED among them: {', '.join(tagged[:5])}" if tagged else "none tagged"))
        with open(os.path.join(self.rdir, "trace-slim.jsonl"), "w", encoding="utf-8") as f:
            for q in self.ide:
                for i in q.images:
                    t = tag(self.dec.record(i))
                    f.write(json.dumps({"line": i["line"], "time": i["time"], "how": i["how"], "pid": i["pid"], "pv": i["pv"],
                                        "parent_pid": q.parent.pid if q.parent else None, "path": i.get("path"),
                                        "script": i.get("script"), "signing_id": i.get("signing_id"),
                                        "team_id": i.get("team_id"), "platform": i.get("platform"),
                                        "args": i.get("args"), "tag": list(t[:3]) if t else None}) + "\n")
        self.write("sessions.txt", self.sessions or ["none"])

    def auto(self):
        name = os.path.basename(self.rdir.rstrip("/"))
        if not self.ide:
            fail(f"{name}: FAILED: no process of {self.app} is in the trace")
            return
        # A session's root is its first exec whose tag names it as the root;
        # an untagged exec that looks like an agent is reported as well.
        execs = sorted(((q, i) for q in self.ide for i in q.images if i["how"] == "exec"), key=lambda qi: qi[1]["line"])
        found, reported = 0, set()
        for q, i in execs:
            t = tag(self.dec.record(i))
            base = os.path.basename(str(i.get("path")))
            args = i.get("args") or []
            named = f"{i.get('script')} {args[1] if len(args) > 1 else ''}"
            looks = i.get("signing_id") in AGENT_SIGNING or base in AGENT_NAMES or any(a in named for a in AGENT_NAMES)
            if t is not None and t[3] == i["pid"] and t[1] not in reported:
                reported.add(t[1])
            elif not (t is None and looks):
                continue
            found += 1
            lines = [f"Root {found} below {self.app}, in the launch by hand {name}"]
            self.report_root(f"{name} root-{found}", q, i, lines)
            self.write(f"tree-root-{found}.txt", lines)
        if not found:
            say(f"finding: {name}: below {self.app}, no session root and nothing that looks like an agent")
        self.rest(name)


def main(argv):
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    step, args = argv[1], argv[2:]
    try:
        if step == "plan":
            return plan(args[0])
        if step in ("tree", "auto") and len(args) == 2:
            run = Run(args[0], args[1])
            if step == "tree":
                run.tree()
            else:
                run.auto()
            return 1 if failed else 0
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError) as e:
        say(f"{step}: FAILED: {type(e).__name__}: {e}")
        return 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
