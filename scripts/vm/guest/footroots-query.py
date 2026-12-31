"""The foothold roots checks' questions to guardd's decision log
(remote-check.sh, content-check.sh, exposed-check.sh; guest/footroots.sh).
Run as root, since the log is root's. Each step reads the records after
line MARK, prints one line per check, and says FAILED on a failure.

  told MARK NAME FILE KIND     an open of FILE in a session of KIND, let
                               through and told under its rule; and the
                               program that started the session
  refused MARK NAME FILE KIND  an open of FILE in a session of KIND, refused
  untouched MARK NAME FILE     every open of FILE in no session and allowed:
                               the developer's own read, which the log
                               records under the file's rule
  agent MARK NAME FILE         an open of FILE refused to a Claude Code
                               session of its own, whose start was let
                               through, inside a remote login's session
  r008 MARK NAME KIND          a refusal under R-008 in a session of KIND,
                               the refusal no setting tells
  rule MARK NAME RULE KIND VERDICT [ACTOR]
                               any record under RULE in a session of KIND,
                               answered VERDICT (deny, or told), by a
                               process at ACTOR if given
  rootby MARK NAME FILE KIND ROOT ACTOR
                               an open of FILE told in a session of KIND
                               whose root ROOT was run by ACTOR
  exec MARK NAME RULE KIND VERDICT
                               an exec in a session of KIND under RULE,
                               answered VERDICT (deny, or allow and told)
  bulk MARK NAME KIND VERDICT  a change under R-014 in a session of KIND,
                               answered VERDICT, with nothing exempt
  none MARK NAME KIND          no record in a session of KIND at all
  logins MARK NAME USER        USER's SSH logins told under R-025
  loopback MARK NAME USER      a login of USER's from 127.0.0.1 or ::1, this
                               Mac itself, told under R-025
  latency MARK NAME FILE PROGRAM KIND PID
                               the decisions on the execs of PROGRAM by the
                               children of process PID and on their opens
                               of FILE: how many, how many in a session of
                               KIND and told, and their latency

Usage: python3 -I footroots-query.py LOG STEP MARK NAME ARGS...
"""

import json
import sys


def say(line: str) -> None:
    print(line, flush=True)


def since(log: str, mark: int) -> list:
    out = []
    with open(log, "rb") as f:
        for n, line in enumerate(f, 1):
            if n > mark and line.strip():
                out.append(json.loads(line))
    return out


def key(token: str) -> tuple:
    f = token.split(":")
    return (int(f[5]), int(f[7]))


def opens(recs: list, path: str) -> list:
    return [r for r in recs if r["event"] == "auth_open" and r["target"].get("path") == path]


def kind(r: dict):
    a = r.get("agent")
    return a and a["kind"]


def root_of(log: str, tag: dict):
    """The exec that started the session `tag` names, if it is in the log:
    only the lines that hold its root's token are read whole."""
    want = key(tag["root_token"])
    needle = tag["root_token"].encode()
    with open(log, "rb") as f:
        for line in f:
            if needle not in line or b'"auth_exec"' not in line:
                continue
            r = json.loads(line)
            if r["event"] == "auth_exec" and r["target"].get("type") == "process" and key(r["target"]["token"]) == want:
                return r
    return None


def main() -> int:
    log, step, mark, name = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
    args = sys.argv[5:]
    recs = since(log, mark)
    # Each session's start may be before the mark, so it is looked for in
    # the whole log.
    every = log
    if step in ("told", "refused"):
        path, want = args
        hits = [r for r in opens(recs, path) if kind(r) == want]
        if step == "told":
            ok = [r for r in hits if r["would"] == "log" and r["sent"] == "allow" and r.get("rule")]
        else:
            ok = [r for r in hits if r["sent"] == "deny" and r.get("rule")]
        if not ok:
            seen = [(kind(r), r["would"], r["sent"], r.get("rule")) for r in opens(recs, path)]
            say(f"{name}: FAILED: no {step} open of {path} in a {want} session; opens of it: {seen}")
            return 1
        r = ok[-1]
        start = root_of(every, r["agent"])
        by = f", its session started by {start['target']['path']}, run by {start['actor']['path']}" if start else ""
        say(f"{name}: {step} under {r['rule']} in {want} session {r['agent']['session']}, by {r['actor']['path']}{by}")
        return 0
    if step == "rootby":
        # An open of FILE told in a session of KIND whose
        # root's exec started ROOT, run by ACTOR: what a handler's helper or
        # listed child runs is a root.
        path, want, root, actor = args
        hits = [r for r in opens(recs, path) if kind(r) == want and r["sent"] == "allow" and r["would"] == "log"]
        for r in reversed(hits):
            start = root_of(every, r["agent"])
            if start and start["target"]["path"] == root and start["actor"]["path"] == actor:
                say(f"{name}: told under {r['rule']} in {want} session {r['agent']['session']}, whose root {root} was run by {actor}")
                return 0
        seen = [(kind(r), r["would"], r["sent"]) for r in opens(recs, path)]
        say(f"{name}: FAILED: no told open of {path} in a {want} session rooted at {root} run by {actor}; opens of it: {seen}")
        return 1
    if step == "rule":
        # Any record under RULE in a session of KIND, answered
        # VERDICT, deny or told, and made by a process whose path is ACTOR
        # if one is given.
        rule, want, verdict = args[:3]
        actor = args[3] if len(args) > 3 else None
        hits = [r for r in recs if r.get("rule") == rule and kind(r) == want and (actor is None or r["actor"]["path"] == actor)]
        if verdict == "deny":
            ok = [r for r in hits if r["sent"] == "deny"]
        else:
            ok = [r for r in hits if r["sent"] == "allow" and r["would"] == "log"]
        if not ok:
            seen = [(r["event"], kind(r), r["would"], r["sent"], r["actor"]["path"]) for r in recs if r.get("rule") == rule]
            say(f"{name}: FAILED: no record under {rule} in a {want} session answered {verdict}: {seen[:6]}")
            return 1
        r = ok[-1]
        say(f"{name}: {r['event']} under {rule} in {want} session {r['agent']['session']} by {r['actor']['path']}: would {r['would']}, sent {r['sent']}")
        return 0
    if step == "untouched":
        (path,) = args
        hits = opens(recs, path)
        judged = [r for r in hits if r.get("agent") is not None or r["sent"] != "allow"]
        if judged:
            say(f"{name}: FAILED: {len(judged)} opens of {path} in a session or refused: {[(kind(r), r['sent'], r.get('rule')) for r in judged]}")
            return 1
        say(f"{name}: {len(hits)} open(s) of {path} recorded, each in no session and allowed")
        return 0
    if step == "agent":
        (path,) = args
        hits = [r for r in opens(recs, path) if kind(r) == "claude_code" and r["sent"] == "deny" and r.get("rule") == "R-001"]
        if not hits:
            say(f"{name}: FAILED: no refusal of {path} to a Claude Code session: {[(kind(r), r['sent']) for r in opens(recs, path)]}")
            return 1
        tag = hits[-1]["agent"]
        start = root_of(every, tag)
        # Started over SSH, its outer session is the login's.
        outer = tag.get("outer") or {}
        if outer.get("kind") != "remote" or start is None or start["sent"] != "allow" or not start["target"]["path"].endswith("/agent-sh"):
            say(f"{name}: FAILED: the agent's session {tag} began at {start and start['target']['path']} answered {start and start['sent']}")
            return 1
        say(
            f"{name}: refused under R-001 in Claude Code session {tag['session']}, a session of its own inside remote login "
            f"{outer['session']}, whose start, {start['target']['path']}, was let through"
        )
        return 0
    if step == "r008":
        (want,) = args
        hits = [r for r in recs if r.get("rule") == "R-008" and kind(r) == want and r["sent"] == "deny"]
        if not hits:
            seen = [(r["event"], kind(r), r["sent"]) for r in recs if r.get("rule") == "R-008"]
            say(f"{name}: FAILED: no refusal under R-008 in a {want} session: {seen}")
            return 1
        r = hits[-1]
        say(f"{name}: refused under R-008 ({r['event']}) in {want} session {r['agent']['session']}, by {r['actor']['path']}")
        return 0
    if step == "exec":
        rule, want, verdict = args
        hits = [r for r in recs if r["event"] == "auth_exec" and r.get("rule") == rule and kind(r) == want]
        if verdict == "deny":
            ok = [r for r in hits if r["sent"] == "deny"]
        else:
            ok = [r for r in hits if r["sent"] == "allow" and r["would"] == "log"]
        if not ok:
            say(f"{name}: FAILED: no exec under {rule} in a {want} session answered {verdict}: {[(r['would'], r['sent']) for r in hits]}")
            return 1
        r = ok[-1]
        say(f"{name}: {r['target']['path']} under {rule} in {want} session {r['agent']['session']}: would {r['would']}, sent {r['sent']}")
        return 0
    if step == "bulk":
        want, verdict = args
        hits = [r for r in recs if r.get("rule") == "R-014" and kind(r) == want]
        ok = [r for r in hits if (r["sent"] == "deny") == (verdict == "deny")]
        if not ok:
            say(f"{name}: FAILED: no change under R-014 in a {want} session answered {verdict}: {[(r['event'], r['would'], r['sent']) for r in hits]}")
            return 1
        r = ok[0]
        say(f"{name}: {r['event']} under R-014 in {want} session {r['agent']['session']}: would {r['would']}, sent {r['sent']}, {len(hits)} record(s)")
        return 0
    if step == "none":
        (want,) = args
        hits = [r for r in recs if kind(r) == want]
        if hits:
            say(f"{name}: FAILED: {len(hits)} records in a {want} session: {[(r['event'], r.get('rule')) for r in hits[:5]]}")
            return 1
        say(f"{name}: no record in a {want} session")
        return 0
    if step == "latency":
        # A count, never a pass or a fail but for finding nothing: the
        # decisions on the children's execs of PROGRAM and their opens of
        # FILE, how many are in a session of KIND and told, and how long
        # each took, from the handler's taking it to the reply.
        path, program, want, parent = args
        child = lambda r: (r.get("parent_token") or "").split(":")[5:6] == [parent]
        execs = [r for r in recs if r["event"] == "auth_exec" and r["target"].get("path") == program and child(r)]
        reads = [r for r in opens(recs, path) if r["actor"]["path"] == program and child(r)]
        if not execs and not reads:
            say(f"{name}: FAILED: no exec of {program} and no open of {path}")
            return 1
        for label, rs in (("execs", execs), ("opens", reads)):
            lat = sorted(r.get("latency_us", 0) for r in rs)
            told = sum(1 for r in rs if kind(r) == want and r["would"] == "log" and r.get("rule") and r["sent"] == "allow")
            sessions = len({r["agent"]["session"] for r in rs if kind(r) == want})

            def at(q: float) -> int:
                return lat[min(len(lat) - 1, int(q * len(lat)))] if lat else 0

            say(
                f"{name}: {label} {len(rs)}, {sessions} in {want} sessions, {told} told; latency in µs: "
                f"median {at(0.5)}, p95 {at(0.95)}, p99 {at(0.99)}, max {lat[-1] if lat else 0}"
            )
        return 0
    if step == "loopback":
        (user,) = args
        hits = [
            r
            for r in recs
            if r["event"] == "notify_openssh_login" and r["target"]["user"] == user and r["target"]["source"] in ("127.0.0.1", "::1")
        ]
        good = [r for r in hits if r["target"]["success"] and r.get("rule") == "R-025" and r["sent"] == "allow"]
        if not good:
            seen = [(r["target"]["source"], r["target"]["result"]) for r in recs if r["event"] == "notify_openssh_login"]
            say(f"{name}: FAILED: no told login of {user} over loopback; logins: {seen}")
            return 1
        r = good[-1]
        say(f"{name}: {user}'s login from {r['target']['source']} told under R-025, naming {r['actor']['path']}")
        return 0
    if step == "logins":
        (user,) = args
        hits = [r for r in recs if r["event"] == "notify_openssh_login" and r["target"]["user"] == user]
        good = [r for r in hits if r["target"]["success"] and r.get("rule") == "R-025" and r["sent"] == "allow"]
        if not good:
            say(f"{name}: FAILED: no told login of {user}: {[(r['target']['result'], r.get('rule')) for r in hits]}")
            return 1
        say(f"{name}: {len(good)} logins of {user} told under R-025, every one allowed")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
