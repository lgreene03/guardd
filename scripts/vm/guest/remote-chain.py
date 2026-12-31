"""The chain of programs from launchd to a remote shell, read from guardd's
decision log at level all (remote-chain.sh). Run as root, since the log is
root's.

  chain OUT PID...   for each PID, the shell an SSH login started there:
                     every image from launchd down to it, each with its
                     event, path, code identity and session, and the
                     programs it ran in turn; then the login records and the
                     process each names. Every record of those images is
                     written to OUT, in order, for the replay test
  sftp OUT           the same for every run of sftp-server in the log,
                     added to OUT

The log is every decisions.jsonl file in /Library/Logs/Guard, the rotated
ones first. Each line printed is one fact; a line that fails says FAILED.

Usage: python3 -I remote-chain.py STEP ARGS...
"""

import glob
import json
import os
import sys

LOGS = "/Library/Logs/Guard"


def say(line: str) -> None:
    print(line, flush=True)


def records() -> list:
    """Every record, each with its line as guardd wrote it under `_line`,
    so that what is kept is the log's own text."""
    files = sorted(glob.glob(os.path.join(LOGS, "decisions.jsonl.*")), key=lambda p: -int(p.rsplit(".", 1)[1]) if p.rsplit(".", 1)[1].isdigit() else 0)
    files.append(os.path.join(LOGS, "decisions.jsonl"))
    out = []
    for path in files:
        if not os.path.isfile(path):
            continue
        with open(path, "rb") as f:
            for line in f:
                line = line.rstrip(b"\n")
                if line.strip():
                    r = json.loads(line)
                    r["_line"] = line
                    out.append(r)
    out.sort(key=lambda r: r["seq"])
    return out


def write(out: str, keep: dict) -> None:
    with open(out, "wb") as f:
        for s in sorted(keep):
            f.write(keep[s]["_line"] + b"\n")


def key(token: str) -> tuple:
    f = token.split(":")
    return (int(f[5]), int(f[7]))


def who(p: dict) -> str:
    code = p.get("code") or {}
    return (
        f"{p['path']} (signing id {p.get('signing_id')}, team {p.get('team_id')}, "
        f"platform {code.get('platform')}, pid {p['pid']}.{key(p['token'])[1]})"
    )


def made(recs: list) -> dict:
    """Each image's making record: the fork that made it, or the exec that
    started it, by its key."""
    out = {}
    for r in recs:
        if r["event"] in ("notify_fork", "auth_exec", "notify_exec") and r["target"].get("type") == "process":
            k = key(r["target"]["token"])
            # The exec's AUTH and NOTIFY name one image; the first is kept.
            out.setdefault(k, r)
    return out


def up(recs: list, by: dict, start: dict) -> list:
    """From the record that made the shell, every making record above it,
    launchd's child first."""
    chain = [start]
    seen = {key(start["target"]["token"])}
    at = start
    while True:
        k = key(at["actor"]["token"])
        if k[0] == 1 or k in seen or k not in by:
            break
        seen.add(k)
        at = by[k]
        chain.append(at)
    chain.reverse()
    return chain


def below(recs: list, root: tuple) -> list:
    """Every record of an image at or below `root`, in order."""
    keys = {root}
    out = []
    for r in recs:
        a = key(r["actor"]["token"])
        t = key(r["target"]["token"]) if r["target"].get("type") == "process" else None
        if a in keys or (t is not None and t in keys):
            if t is not None and r["event"] in ("notify_fork", "auth_exec", "notify_exec"):
                keys.add(t)
            out.append(r)
    return out


def tag(r: dict) -> str:
    a = r.get("agent")
    return "no session" if a is None else f"{a['kind']} session {a['session']}"


def show(recs: list, by: dict, shell_exec: dict, label: str, keep: dict) -> None:
    chain = up(recs, by, shell_exec)
    say(f"{label}: {len(chain)} images from launchd's child to the shell")
    for depth, r in enumerate(chain):
        t = r["target"]
        say(f"{label}: {depth} {r['event']} {who(t)}, by {r['actor']['path']}, {tag(r)}")
    on_path = {c["seq"] for c in chain}
    # Every record of every image below launchd's child, so that what else
    # each image ran, beside the path to the shell, is in the fixture too.
    for r in below(recs, key(chain[0]["target"]["token"])):
        keep[r["seq"]] = r
        if r["event"] == "auth_exec" and r["seq"] not in on_path:
            say(f"{label}: also ran: {who(r['target'])}, by {r['actor']['path']} {r['actor']['pid']}.{key(r['actor']['token'])[1]}, {tag(r)}")
    for r in chain:
        keep[r["seq"]] = r


def chain(out: str, pids: list) -> int:
    recs = records()
    by = made(recs)
    bad = 0
    keep: dict = {}
    for pid in pids:
        execs = [
            r
            for r in recs
            if r["event"] == "auth_exec" and r["target"].get("type") == "process" and r["target"]["pid"] == pid
        ]
        if not execs:
            say(f"shell {pid}: FAILED: no exec of pid {pid} in the log")
            bad += 1
            continue
        show(recs, by, execs[0], f"shell {pid}", keep)
    logins = [r for r in recs if r["event"] in ("notify_openssh_login", "notify_openssh_logout")]
    for r in logins:
        keep[r["seq"]] = r
        t = r["target"]
        say(f"login: {r['event']} {t['user']} from {t['source']} ({t['result']}), names {who(r['actor'])}, rule {r.get('rule')}")
    write(out, keep)
    say(f"kept: {len(keep)} records")
    return 1 if bad else 0


def sftp(out: str) -> int:
    recs = records()
    by = made(recs)
    keep: dict = {}
    with open(out, "rb") as f:
        for line in f:
            line = line.rstrip(b"\n")
            r = json.loads(line)
            r["_line"] = line
            keep[r["seq"]] = r
    runs = [
        r
        for r in recs
        if r["event"] == "auth_exec" and r["target"].get("type") == "process" and r["target"]["path"].endswith("/sftp-server")
    ]
    if not runs:
        say("sftp: FAILED: no run of sftp-server in the log")
        return 1
    for r in runs:
        # Its shell, if one ran it: the image it replaced.
        show(recs, by, r, f"sftp {r['target']['pid']}", keep)
    write(out, keep)
    say(f"kept: {len(keep)} records")
    return 0


def main() -> int:
    step = sys.argv[1]
    if step == "chain":
        return chain(sys.argv[2], [int(p) for p in sys.argv[3:]])
    if step == "sftp":
        return sftp(sys.argv[2])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
