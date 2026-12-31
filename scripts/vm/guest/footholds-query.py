"""The footholds check's questions to guardd and its decision log
(footholds-check.sh, guest/footholds.sh). Each prints one line per check; a
line that fails says FAILED.

  ask OUT                 ask the control socket for the exposure listing, as
                          whoever runs this, and save the reply to OUT
  developer LISTING ADDRESS PUBLIC LOOPBACK HTTP
                          the developer's listing: the stand-in on the VM's
                          own ADDRESS and port PUBLIC is listed over TCP and
                          UDP, the one on loopback port LOOPBACK is not,
                          Python's http.server on port HTTP is named as one,
                          and launchd holds Remote Login's port
  other LISTING DEVELOPER_UID
                          another account's listing: none of the developer's
                          listeners, a count of those hidden, and macOS's
  logins LOG VISITOR SOURCE
                          the decision log at LOG, read as root: VISITOR's
                          SSH login from SOURCE is a told record, and so is a
                          logout and a refused attempt; and which process each
                          names

Usage: python3 -I footholds-query.py STEP ARGS...
"""

import json
import socket
import sys

SOCKET = "/var/run/guard/guardd.sock"


def say(line: str) -> None:
    print(line, flush=True)


def ask(out: str) -> int:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect(SOCKET)
    s.sendall(b'{"v": 1, "op": "exposure"}\n')
    data = b""
    while not data.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
    with open(out, "wb") as f:
        f.write(data)
    reply = json.loads(data)["reply"]
    if "exposure" not in reply:
        say(f"ask: FAILED: guardd answered {json.dumps(reply)[:200]}")
        return 1
    l = reply["exposure"]
    say(
        f"ask: listed {l['processes']} processes in {l['took_ms']} ms, whose {l['whose']}, whole {l['whole']}, "
        f"{len(l['listeners'])} listeners shown, {l.get('hidden', 0)} hidden"
    )
    return 0


def listing(path: str) -> dict:
    with open(path, "rb") as f:
        return json.loads(f.read())["reply"]["exposure"]


def developer(path: str, address: str, public: int, loopback: int, http: int) -> int:
    l = listing(path)
    bad = 0
    found = {(x["proto"], x["address"], x["port"]): x for x in l["listeners"]}
    for proto in ("tcp", "udp"):
        x = found.get((proto, address, public))
        if x and x["exposed"]:
            say(f"developer-{proto}: the stand-in on {address}:{public} is listed, origin {x['origin']}, path {x['path']}")
        else:
            say(f"developer-{proto}: FAILED: the stand-in on {address}:{public} is not listed")
            bad += 1
    near = [x for x in l["listeners"] if x["port"] == loopback]
    if near:
        say(f"developer-loopback: FAILED: the stand-in on loopback port {loopback} is listed: {near}")
        bad += 1
    else:
        say(f"developer-loopback: the stand-in on loopback port {loopback} is not listed")
    x = found.get(("tcp", address, http))
    if x and x.get("risk") == "python_http_server":
        say(f"developer-http-server: Python's http.server on {address}:{http} is named as one: {x.get('says')}")
    else:
        say(f"developer-http-server: FAILED: Python's http.server on {address}:{http} is not named as one: {x}")
        bad += 1
    ssh = [x for x in l["listeners"] if x["port"] == 22 and x["proto"] == "tcp" and x["exposed"]]
    held = [x for x in ssh if x["pid"] == 1 and x.get("service") == "Remote Login"]
    if held:
        say(f"developer-remote-login: launchd holds TCP 22 on {held[0]['address']}, named Remote Login")
    else:
        say(f"developer-remote-login: FAILED: launchd is not found holding TCP 22 for Remote Login: {ssh}")
        bad += 1
    if l["whose"] == "all":
        say("developer-whose: guardd listed every account's processes")
    else:
        say(f"developer-whose: FAILED: whose is {l['whose']}")
        bad += 1
    no_args = all("args" not in x for x in l["listeners"])
    say("developer-no-arguments: no listener's arguments are in the reply" if no_args else "developer-no-arguments: FAILED: arguments sent")
    bad += 0 if no_args else 1
    return 1 if bad else 0


def other(path: str, developer_uid: int) -> int:
    l = listing(path)
    bad = 0
    mine = [x for x in l["listeners"] if x["uid"] == developer_uid]
    if mine:
        say(f"other-sees: FAILED: the other account is shown {len(mine)} of the developer's listeners")
        bad += 1
    else:
        say("other-sees: none of the developer's listeners is shown")
    if l.get("hidden", 0) >= 3:
        say(f"other-hidden: told {l['hidden']} listeners belong to other accounts")
    else:
        say(f"other-hidden: FAILED: hidden is {l.get('hidden', 0)}, want at least the stand-in's three")
        bad += 1
    if any(x["pid"] == 1 and x["port"] == 22 for x in l["listeners"]):
        say("other-macos: launchd's Remote Login socket, root's, is shown")
    else:
        say("other-macos: FAILED: launchd's Remote Login socket is not shown")
        bad += 1
    return 1 if bad else 0


def logins(log: str, visitor: str, source: str) -> int:
    told = []
    with open(log, encoding="utf-8", errors="replace") as f:
        for line in f:
            if '"R-025"' not in line:
                continue
            r = json.loads(line)
            if r.get("rule") == "R-025":
                told.append(r)
    bad = 0

    def find(event: str, pred) -> list:
        return [r for r in told if r["event"] == event and pred(r["target"])]

    for r in told:
        if r["would"] != "log" or r["sent"] != "allow" or r.get("agent") is not None:
            say(f"logins-told: FAILED: a login record is not told: {json.dumps(r)[:300]}")
            bad += 1
            break
    else:
        say(f"logins-told: {len(told)} login and logout records, every one allowed and told, none in a session")
    ok = find("notify_openssh_login", lambda t: t["user"] == visitor and t["success"])
    if ok:
        t = ok[-1]["target"]
        if t["source"] == source:
            say(f"logins-success: {visitor}'s login is one told record from {t['source']} ({t['source_kind']}), result {t['result']}")
        else:
            say(f"logins-success: FAILED: {visitor}'s login came from {t['source']}, want {source}")
            bad += 1
        say(f"logins-actor: the login message names {ok[-1]['actor']['path']} (signing id {ok[-1]['actor'].get('signing_id')}, pid {ok[-1]['actor']['pid']})")
    else:
        say(f"logins-success: FAILED: no told record of {visitor}'s login")
        bad += 1
    refused = find("notify_openssh_login", lambda t: not t["success"])
    if refused:
        kinds = sorted({(r["target"]["user"], r["target"]["result"]) for r in refused})
        say(f"logins-refused: {len(refused)} refused attempts told: {kinds}")
    else:
        say("logins-refused: FAILED: no refused attempt was told")
        bad += 1
    out = find("notify_openssh_logout", lambda t: t["user"] == visitor)
    if out:
        say(f"logins-logout: {visitor}'s logout is told, naming {out[-1]['actor']['path']}")
    else:
        say(f"logins-logout: FAILED: no told record of {visitor}'s logout")
        bad += 1
    return 1 if bad else 0


def main() -> int:
    step = sys.argv[1]
    if step == "ask":
        return ask(sys.argv[2])
    if step == "developer":
        return developer(sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5]), int(sys.argv[6]))
    if step == "other":
        return other(sys.argv[2], int(sys.argv[3]))
    if step == "logins":
        return logins(sys.argv[2], sys.argv[3], sys.argv[4])
    print("ask, developer, other or logins", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
