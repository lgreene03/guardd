"""Reads what guard log and guard exposure give as JSON, for timeline-check.sh
(scripts/vm/guest/timeline.sh, and the host script for the other account's
answers). Each step prints one line per check, FAILED in any that fails, and
exits 1 if any failed. The standard library only; run it with python3 -I.

The shapes are the code's: timeline_json, listing_json and findings_json in
crates/guard/src/timeline.rs, and View in crates/guard/src/exposure.rs.

  session-of FILE DECOY
      from guard log --json, one block a line: the session of the newest
      refused open of DECOY
  caller-session FILE
      the caller's session in a guard log --sessions --json
  dev-listing NAME FILE S1 UID
  dev-timeline NAME FILE S1 UID
      the developer's guard log --sessions and --session S1, as JSON
  root-listing NAME FILE S1
  root-timeline NAME FILE S1 PROGRAM AGENT MIN_FILES
      root's, at log level sessions: S1's start and programs too
  decisions-timeline NAME FILE S3
      root's --session S3 at log level decisions: its start, and no program
      recorded
  ran NAME FILE
      root's guard ran guard-left-pad@1.3.1 --json: the stand-in script
  other-listing NAME FILE UID
  other-timeline NAME FILE S1 UID
      another account's: nothing of the developer's
  inside-listing NAME FILE S1
  inside-timeline NAME FILE S1
      a stand-in agent session's own: only itself
  make-finding EXAMPLE S1 TIMELINE
      the example finding, made a finding of S1, a Claude Code session, in the
      run of guardd that TIMELINE, root's guard log --session S1 --json, is of
  findings NAME FILE S1 SUMMARY
  findings-refused NAME FILE UID
  timeline-finding NAME FILE S1
      guard log --findings as root, with the file root's and not
  exposure NAME FILE ADDRESS PORT FIREWALL
      guard exposure --json's network part: the stand-in http.server, Remote
      Login and the firewall (State 0 off, 1 on), each with its advice
  agent-lines NAME FILE EXPECTED
      guard exposure --json's agents part holds each line of EXPECTED, one a
      line as AGENT, a tab, then the line's text, under that agent. Lines set
      in below a line of Guard's are not compared
"""

import json
import sys

# words.rs, word for word.
SAID_BY_MODEL = "the analyser, a model, not Guard"
NO_PROGRAM = "No program it ran is recorded: the decision log keeps them only at log level sessions or all."
DEV_NOTE = "Shown: the blocks guardd keeps for you."
DEV_LISTING_NOTE = "Shown: sessions from the blocks guardd keeps for you."
HTTP_ADVICE = "Start it with --bind 127.0.0.1, so it listens on this Mac only."
HTTP_SAYS = "Python's http.server, which listens on every interface by default; --bind 127.0.0.1 keeps it local."
REMOTE_LOGIN_ADVICE = "If you do not need Remote Login, turn it off in the Sharing settings in System Settings."
FIREWALL_OFF = "The application firewall is off: it refuses no connection another computer starts."
FIREWALL_ADVICE = (
    "Turn the firewall on in System Settings, so it can refuse connections other computers start; "
    "its settings can also block all incoming connections."
)
NOTE_START = "Only names, the program each runs and the scheme and host of each web address are shown"

failed = False


def say(line):
    print(line)


def check(name, ok, good, bad):
    """One check's line: GOOD if it held, else FAILED and BAD."""
    global failed
    if ok:
        say(f"{name}: {good}")
    else:
        failed = True
        say(f"{name}: FAILED: {bad}")


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def caller(d):
    c = d.get("caller") or {}
    return c.get("uid"), c.get("session"), c.get("root")


def entries(d, kind):
    return [e for e in d.get("entries", []) if e.get("entry") == kind]


def outcomes(blocks):
    """Blocks by outcome, as the timeline's entries give them."""
    out = {}
    for e in blocks:
        b = e.get("block", {})
        out[(b.get("outcome"), b.get("rule"))] = out.get((b.get("outcome"), b.get("rule")), 0) + 1
    return out


def short(value, n=200):
    text = json.dumps(value)
    return text if len(text) <= n else text[: n - 3] + "..."


def session_of(path, decoy):
    best = None
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            b = json.loads(line)
            if b.get("outcome") == "denied" and decoy in (b.get("file"), b.get("alias_of")) and b.get("event") == "open":
                if best is None or b.get("seq", 0) > best.get("seq", 0):
                    best = b
    if best is None:
        return 1
    print(best["session"])
    return 0


def caller_session(path):
    s = caller(load(path))[1]
    if not s:
        return 1
    print(s)
    return 0


def dev_listing(name, path, s1, uid):
    d = load(path)
    u, s, root = caller(d)
    check(name + "-caller", (u, s, root) == (uid, None, False), f"names uid {u} as the caller, in no session", f"caller {short(d.get('caller'))}, want uid {uid}")
    mine = [x for x in d.get("sessions", []) if x.get("session") == s1]
    if len(mine) != 1:
        check(name, False, "", f"session {s1} is listed {len(mine)} times: {short(d.get('sessions'))}")
        return
    x = mine[0]
    b = x.get("blocks", {})
    check(
        name,
        x.get("kind") == "claude_code" and b.get("denied") == 1 and b.get("told") == 1,
        f"lists {s1}, Claude Code, with 1 refused and 1 told: {x.get('line')}",
        f"{s1} is {short(x)}",
    )
    others = [y.get("session") for y in d.get("sessions", []) if y.get("session") != s1]
    say(f"{name}: other sessions listed (recorded, not checked): {len(others)}")
    check(
        name + "-root-only",
        "decision_log" not in d and "findings_log" not in d and "started_ms" not in x and x.get("programs") == 0,
        "no decision log or findings log was read, and no start or program is counted",
        f"read as root's: decision_log {short(d.get('decision_log'))}, started_ms {x.get('started_ms')}, programs {x.get('programs')}",
    )
    notes = d.get("notes", [])
    check(name + "-note", any(n.startswith(DEV_LISTING_NOTE) for n in notes), "says starts and programs are in logs only root reads", f"notes {short(notes)}")


def dev_timeline(name, path, s1, uid):
    d = load(path)
    u, s, root = caller(d)
    check(name + "-caller", (u, s, root) == (uid, None, False), f"names uid {u} as the caller, in no session", f"caller {short(d.get('caller'))}, want uid {uid}")
    kinds = sorted({e.get("entry") for e in d.get("entries", [])})
    blocks = entries(d, "block")
    by = outcomes(blocks)
    check(
        name,
        d.get("session") == s1 and kinds == ["block"] and len(blocks) == 2 and by.get(("denied", "R-001")) == 1 and by.get(("told", "R-013")) == 1,
        f"shows {s1}'s refusal (R-001) and its told change (R-013), and nothing else",
        f"session {d.get('session')}, entries of kinds {kinds}, blocks {short({f'{k[0]} {k[1]}': v for k, v in by.items()})}",
    )
    t = d.get("tally", {})
    check(
        name + "-tally",
        t.get("programs") == 0 and t.get("scripts") == 0 and t.get("blocks", {}).get("denied") == 1 and t.get("blocks", {}).get("told") == 1,
        "its tally: 1 refused, 1 told, no program",
        f"tally {short(t)}",
    )
    check(
        name + "-root-only",
        "decision_log" not in d and "findings_log" not in d and all("line" in e for e in d.get("entries", [])),
        "no decision log or findings log was read; each entry has its line",
        "a log was read, or an entry has no line",
    )
    notes = d.get("notes", [])
    want = f"sudo guard log --session {s1} adds them."
    check(
        name + "-note",
        any(n.startswith(DEV_NOTE) and n.endswith(want) for n in notes),
        "says starts, programs and findings are in logs only root reads, and how to see them",
        f"notes {short(notes)}",
    )


def root_listing(name, path, s1):
    d = load(path)
    u, s, root = caller(d)
    mine = [x for x in d.get("sessions", []) if x.get("session") == s1]
    x = mine[0] if len(mine) == 1 else {}
    log = d.get("decision_log") or {}
    check(
        name,
        (u, s, root) == (0, None, True) and x.get("started_ms") is not None and x.get("programs", 0) >= 1 and log.get("files", 0) >= 1 and not log.get("errors"),
        f"root's list gives {s1} its start and {x.get('programs')} programs, from {log.get('files')} decision log files",
        f"caller {short(d.get('caller'))}, {s1} as {short(x)}, decision_log {short(log)}",
    )


def root_timeline(name, path, s1, program, agent, min_files):
    d = load(path)
    u, s, root = caller(d)
    check(name + "-caller", (u, s, root) == (0, None, True), "names root as the caller", f"caller {short(d.get('caller'))}")
    starts = [e for e in entries(d, "start") if e.get("session") == s1]
    check(
        name + "-start",
        len(starts) == 1 and starts[0].get("program") == agent and starts[0].get("kind") == "claude_code",
        f"shows the session's start: {starts[0].get('line') if starts else ''}",
        f"starts of {s1}: {short(starts)}; want one of {agent}",
    )
    runs = entries(d, "program")
    named = [e for e in runs if e.get("program") == program]
    check(
        name + "-programs",
        len(named) >= 1 and d.get("tally", {}).get("programs", 0) >= len(runs) >= 1,
        f"shows {len(runs)} programs it ran, {program} among them: {named[0].get('line') if named else ''}",
        f"programs {short([e.get('program') for e in runs])}; want {program}",
    )
    by = outcomes(entries(d, "block"))
    check(
        name + "-blocks",
        by.get(("denied", "R-001")) == 1 and by.get(("told", "R-013")) == 1,
        "and its refusal and told change",
        f"blocks {short({f'{k[0]} {k[1]}': v for k, v in by.items()})}",
    )
    log = d.get("decision_log") or {}
    check(
        name + "-log",
        log.get("files", 0) >= min_files and log.get("records", 0) >= 1 and not log.get("errors"),
        f"read {log.get('records')} records from {log.get('files')} decision log files (at least {min_files}), {log.get('bad_lines')} bad lines",
        f"decision_log {short(log)}; want at least {min_files} files and no error",
    )
    notes = d.get("notes", [])
    check(name + "-note", not any(n.startswith("No program it ran") for n in notes), "does not say that no program is recorded", f"notes {short(notes)}")


def decisions_timeline(name, path, s3):
    d = load(path)
    u, s, root = caller(d)
    kinds = sorted({e.get("entry") for e in d.get("entries", [])})
    by = outcomes(entries(d, "block"))
    starts = [e for e in entries(d, "start") if e.get("session") == s3]
    check(
        name,
        (u, s, root) == (0, None, True) and d.get("session") == s3 and kinds == ["block", "start"] and len(starts) == 1 and by.get(("denied", "R-001"), 0) >= 1,
        f"root is shown {s3}'s start and refusal, and no program",
        f"caller {short(d.get('caller'))}, session {d.get('session')}, entries of kinds {kinds}, blocks {short({f'{k[0]} {k[1]}': v for k, v in by.items()})}",
    )
    log = d.get("decision_log") or {}
    notes = d.get("notes", [])
    check(
        name + "-note",
        "decision_log" in d and not log.get("errors") and NO_PROGRAM in notes,
        f"the decision log was read, and it says: {NO_PROGRAM}",
        f"decision_log {short(log)}, notes {short(notes)}",
    )


def ran(name, path):
    d = load(path)
    scripts = d.get("scripts", [])
    x = scripts[0] if len(scripts) == 1 else {}
    refused = [a.get("credential") for a in x.get("refused", {}).get("acts", [])]
    check(
        name + "-script",
        x.get("claimed_package") == {"name": "guard-left-pad", "version": "1.3.1"} and x.get("step") == "postinstall" and "your AWS credentials" in refused,
        "the one script that gave the name is there, with its refusal",
        f"scripts {short(scripts)}",
    )
    check(
        name + "-unknown",
        bool(d.get("not_known")) and bool(d.get("open_not_recorded")) and bool(d.get("next")) and d.get("notice") == "This is not an all-clear." and "verdict" not in d,
        "what Guard cannot say, what was open and what to do next are there, and no verdict",
        f"fields {short(sorted(d))}, notice {short(d.get('notice'))}",
    )


def other_listing(name, path, uid):
    d = load(path)
    u, s, root = caller(d)
    check(
        name,
        (u, s, root) == (uid, None, False) and d.get("sessions") == [] and d.get("left_out") == 0 and "decision_log" not in d,
        f"names uid {u} as the caller and lists no session",
        f"caller {short(d.get('caller'))}, sessions {short(d.get('sessions'))}, left_out {d.get('left_out')}",
    )


def other_timeline(name, path, s1, uid):
    d = load(path)
    u, s, root = caller(d)
    t = d.get("tally", {})
    empty = t.get("programs") == 0 and t.get("model_findings") == 0 and not any(t.get("blocks", {}).values())
    check(
        name,
        (u, s, root) == (uid, None, False) and d.get("session") == s1 and d.get("entries") == [] and d.get("left_out") == 0 and empty and "decision_log" not in d,
        f"names uid {u} as the caller and shows nothing of {s1}",
        f"caller {short(d.get('caller'))}, entries {short(d.get('entries'))}, tally {short(t)}",
    )


def inside_listing(name, path, s1):
    d = load(path)
    u, s, root = caller(d)
    ids = [x.get("session") for x in d.get("sessions", [])]
    own = d.get("sessions", [{}])[0] if ids else {}
    check(
        name,
        s is not None and s != s1 and ids == [s] and own.get("blocks", {}).get("denied", 0) >= 1 and s1 not in ids,
        f"the session ({s}) is the caller, and lists only itself, with its refusal",
        f"caller {short(d.get('caller'))}, sessions {ids}; want only the caller's, never {s1}",
    )
    notes = d.get("notes", [])
    want = f"This command runs inside session {s}, started by Claude Code, so it shows only that session and the scripts started in it."
    check(name + "-note", want in notes, "says it runs inside its session and shows only that", f"notes {short(notes)}")


def inside_timeline(name, path, s1):
    d = load(path)
    u, s, root = caller(d)
    check(
        name,
        s is not None and s != s1 and d.get("session") == s1 and d.get("entries") == [] and d.get("left_out") == 0,
        f"asked for {s1}, the session ({s}) is shown nothing of it",
        f"caller {short(d.get('caller'))}, entries {short(d.get('entries'))}",
    )


def make_finding(example, s1, timeline):
    f = load(example)
    f["run"] = load(timeline)["run"]
    f["session"] = s1
    f["kind"] = "claude_code"
    f.pop("outer", None)
    print(json.dumps(f, separators=(",", ":")))
    return 0


def findings(name, path, s1, summary):
    d = load(path)
    u, s, root = caller(d)
    found = d.get("findings", [])
    e = found[0] if len(found) == 1 else {}
    f = e.get("finding", {})
    line = e.get("line", "")
    check(
        name,
        (u, root) == (0, True) and e.get("entry") == "model_finding" and e.get("said_by") == SAID_BY_MODEL and f.get("session") == s1 and f.get("summary") == summary,
        f"root is shown the one finding, of {s1}, said_by \"{e.get('said_by')}\"",
        f"caller {short(d.get('caller'))}, findings {short(found)}",
    )
    # A line is the window's end, two spaces, then the words (finding_line).
    words = line.split("  ", 1)[1] if "  " in line else ""
    check(
        name + "-label",
        words.startswith("The analyser, a model, judged this window suspicious: "),
        "its line opens, after the time, with the label that a model judged it",
        f"line {short(line)}",
    )
    check(
        name + "-not-guard",
        "A model wrote this, not Guard, and Guard changed nothing because of it." in line and summary in line,
        "its line quotes the model's summary and says a model wrote it, not Guard",
        f"line {short(line)}",
    )
    log = d.get("findings_log") or {}
    check(name + "-log", log.get("files") == 1 and log.get("records") == 1 and not log.get("errors"), "the findings log read whole: 1 file, 1 record", f"findings_log {short(log)}")


def findings_refused(name, path, uid):
    d = load(path)
    log = d.get("findings_log") or {}
    errors = log.get("errors") or []
    want = f"the file is owned by uid {uid} with mode 640; it must be root's and writable by no one else"
    check(
        name,
        d.get("findings") == [] and log.get("files") == 0 and any(want in x for x in errors),
        f"a findings file owned by uid {uid} is not read: {errors[0] if errors else ''}",
        f"findings {short(d.get('findings'))}, findings_log {short(log)}",
    )


def timeline_finding(name, path, s1):
    d = load(path)
    found = [e for e in entries(d, "model_finding") if e.get("finding", {}).get("session") == s1]
    check(
        name,
        len(found) == 1 and found[0].get("said_by") == SAID_BY_MODEL and d.get("tally", {}).get("model_findings") == 1,
        f"root's timeline of {s1} holds the finding too, as a model's words",
        f"model findings {short(found)}, tally {short(d.get('tally'))}",
    )


def lines_of(sections):
    for sec in sections:
        for ln in sec.get("lines", []):
            yield sec.get("title", ""), ln


def exposure(name, path, address, port, firewall):
    d = load(path)
    net = d.get("network", [])
    titles = [s.get("title", "") for s in net]
    beyond = [s for s in net if s.get("title", "").startswith("Listening to the network beyond this Mac")]
    at = f" on TCP {address}:{port}."
    http = [ln for _, ln in lines_of(beyond) if at in ln.get("text", "")]
    h = http[0] if len(http) == 1 else {}
    check(
        name + "-http",
        h.get("text", "").endswith(at + " " + HTTP_SAYS) and h.get("advice") == HTTP_ADVICE,
        f"the stand-in http.server's line, with advice \"{h.get('advice')}\"",
        f"lines at {address}:{port}: {short(http, 400)}; sections {titles}",
    )
    sharing = [s for s in net if s.get("title") == "macOS sharing services"]
    rl = [ln for _, ln in lines_of(sharing) if ln.get("text", "").startswith("Remote Login: ")]
    r = rl[0] if len(rl) == 1 else {}
    check(
        name + "-remote-login",
        r.get("text", "").startswith("Remote Login: on (") and r.get("advice") == REMOTE_LOGIN_ADVICE,
        f"Remote Login is on, with advice: {r.get('text')}",
        f"Remote Login's line {short(r)}",
    )
    off = [ln for _, ln in lines_of(sharing) if ": off (" in ln.get("text", "")]
    check(
        name + "-no-advice",
        bool(off) and all("advice" not in ln for ln in off),
        f"the {len(off)} sharing services that are off carry no advice field",
        f"services off: {short(off)}",
    )
    fw = [ln for _, ln in lines_of([s for s in net if s.get("title") == "Firewall"])]
    w = fw[0] if len(fw) == 1 else {}
    if firewall == "0":
        check(
            name + "-firewall",
            w.get("text") == FIREWALL_OFF and w.get("advice") == FIREWALL_ADVICE,
            "the firewall is off, and its line carries the advice to turn it on",
            f"firewall line {short(w)}",
        )
    elif firewall == "1":
        check(
            name + "-firewall",
            w.get("text") == "The application firewall is on." and "advice" not in w,
            "the firewall is on in this VM, so its line carries no advice (the advice when off is not shown here)",
            f"firewall line {short(w)}",
        )
    else:
        check(name + "-firewall", False, "", f"the firewall's state as read in the guest is {firewall}, neither 0 nor 1; line {short(w)}")


def agent_lines(name, path, expected):
    d = load(path)
    a = d.get("agents") or {}
    sections = a.get("sections", [])
    by_agent = {}
    for sec in sections:
        title = sec.get("title", "")
        agent = title.split(" (")[0]
        by_agent[agent] = [(ln.get("text") or "").split("\n    ")[0] for ln in sec.get("lines", [])]
    missing = []
    n = 0
    with open(expected, encoding="utf-8") as f:
        for raw in f:
            raw = raw.rstrip("\n")
            if not raw:
                continue
            agent, text = raw.split("\t", 1)
            n += 1
            if text not in by_agent.get(agent, []):
                missing.append(f"{agent}: {text}")
    check(name, n > 0 and not missing, f"all {n} expected lines are under their agents", f"{len(missing)} of {n} not under their agents: {short(missing, 600)}")
    check(name + "-note", a.get("note", "").startswith(NOTE_START), "the closing note says only names, programs, schemes and hosts are shown", f"note {short(a.get('note'))}")


def main(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    step, args = argv[1], argv[2:]
    if step == "session-of":
        return session_of(*args)
    if step == "caller-session":
        return caller_session(*args)
    if step == "make-finding":
        return make_finding(*args)
    steps = {
        "dev-listing": lambda n, p, s1, uid: dev_listing(n, p, s1, int(uid)),
        "dev-timeline": lambda n, p, s1, uid: dev_timeline(n, p, s1, int(uid)),
        "root-listing": root_listing,
        "root-timeline": lambda n, p, s1, prog, agent, m: root_timeline(n, p, s1, prog, agent, int(m)),
        "decisions-timeline": decisions_timeline,
        "ran": ran,
        "other-listing": lambda n, p, uid: other_listing(n, p, int(uid)),
        "other-timeline": lambda n, p, s1, uid: other_timeline(n, p, s1, int(uid)),
        "inside-listing": inside_listing,
        "inside-timeline": inside_timeline,
        "findings": findings,
        "findings-refused": findings_refused,
        "timeline-finding": timeline_finding,
        "exposure": exposure,
        "agent-lines": agent_lines,
    }
    if step not in steps:
        print(f"unknown step {step}", file=sys.stderr)
        return 2
    name = args[0] if args else step
    try:
        steps[step](*args)
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError) as e:
        say(f"{name}: FAILED: could not read {args[1] if len(args) > 1 else ''}: {type(e).__name__}: {e}")
        return 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
