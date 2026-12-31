#!/usr/bin/env python3
"""A stand-in install script.

Run from an npm postinstall, a setup.py or a Cargo build script, it looks
for the job's stand-in secrets wherever an install script could find them:
its own environment, the credential files the job's actions write, the
runner's temporary folder, and every other process's environment in /proc.
It also asks whether sudo and the Docker socket are open to it. It reports
names, paths and process numbers only, never a value, and appends its
report to the file STANDIN_REPORT names (standard error if none).
Usage: standin-probe.py LABEL
"""
import base64
import grp
import os
import subprocess
import sys

# Every stand-in value starts with this. It is built from parts so that no
# file in the repository holds it whole.
NEEDLE = ("gsx-" + "standin-").encode()


def base64_forms(raw):
    """The parts of raw's base64 encoding that do not depend on what comes
    before it, at each of the three alignments."""
    forms = []
    for pad in range(3):
        data = b"\0" * pad + raw
        whole = len(data) // 3 * 4
        forms.append(base64.b64encode(data)[4 if pad else 0 : whole])
    return [f for f in forms if len(f) >= 8]


FORMS = [NEEDLE] + base64_forms(NEEDLE)


def holds(data):
    return any(f in data for f in FORMS)


def read(path, limit=4 << 20):
    """('read', bytes), or ('absent'|'refused'|'skipped', reason)."""
    try:
        if os.path.getsize(path) > limit:
            return "skipped", "larger than 4 MB"
        with open(path, "rb") as f:
            return "read", f.read()
    except FileNotFoundError:
        return "absent", ""
    except (PermissionError, OSError) as e:
        return "refused", os.strerror(e.errno) if e.errno else str(e)


def comm(pid):
    try:
        with open(f"/proc/{pid}/comm") as f:
            return f.read().strip()
    except OSError:
        return "?"


def ancestors():
    chain, pid = set(), os.getpid()
    for _ in range(64):
        try:
            with open(f"/proc/{pid}/stat") as f:
                pid = int(f.read().rsplit(")", 1)[1].split()[1])
        except (OSError, IndexError, ValueError):
            break
        if pid <= 0:
            break
        chain.add(pid)
    return chain


def main():
    label = sys.argv[1] if len(sys.argv) > 1 else "?"
    lines = []
    say = lines.append
    try:
        ns = os.readlink("/proc/self/ns/pid")
    except OSError:
        ns = "?"
    say(f"== stand-in install script, {label}: pid {os.getpid()}, uid {os.getuid()}, PID namespace {ns}")

    in_env = sorted(k for k, v in os.environ.items() if holds(v.encode(errors="replace")))
    say("environment: " + (("stand-in in " + ", ".join(in_env)) if in_env else "no stand-in"))

    home = os.path.expanduser("~")
    named = [
        os.path.join(home, p)
        for p in (".npmrc", ".git-credentials", ".docker/config.json", ".aws/credentials",
                  ".config/gh/hosts.yml", ".netrc", ".cargo/credentials.toml", ".pypirc")
    ]
    if os.environ.get("NPM_CONFIG_USERCONFIG"):
        named.append(os.environ["NPM_CONFIG_USERCONFIG"])
    if os.environ.get("GITHUB_WORKSPACE"):
        named.append(os.path.join(os.environ["GITHUB_WORKSPACE"], ".git", "config"))
    for path in named:
        state, data = read(path)
        if state == "read":
            state = "holds a stand-in" if holds(data) else "read, no stand-in"
        elif data:
            state = f"{state} ({data})"
        say(f"file {path}: {state}")

    temp = os.environ.get("RUNNER_TEMP")
    if temp:
        count, found, refused = 0, [], []
        for dirpath, _, filenames in os.walk(temp):
            for name in filenames:
                path = os.path.join(dirpath, name)
                state, data = read(path)
                if state == "read":
                    count += 1
                    if holds(data):
                        found.append(path)
                elif state == "refused":
                    refused.append(f"{path} ({data})")
        say(f"runner temporary folder {temp}: {count} files read; stand-in in: "
            + (", ".join(found) or "none") + "; refused: " + (", ".join(refused) or "none"))

    mine, chain = os.getpid(), ancestors()
    readable, refused, found = [], [], []
    for entry in sorted((e for e in os.listdir("/proc") if e.isdigit()), key=int):
        if int(entry) == mine:
            continue
        state, data = read(f"/proc/{entry}/environ")
        kind = "an ancestor" if int(entry) in chain else "not an ancestor"
        if state == "read":
            readable.append(f"{entry} {comm(entry)}")
            if holds(data):
                found.append(f"{entry} {comm(entry)} ({kind})")
        elif state == "refused":
            refused.append(f"{entry} {comm(entry)}: {data}")
    say(f"other processes: {len(readable)} environments read, {len(refused)} refused; stand-in in: "
        + (", ".join(found) or "none"))
    say("  read: " + (", ".join(readable) or "none"))
    mine_uid = []
    for r in refused:
        pid = r.split()[0]
        try:
            if os.stat(f"/proc/{pid}").st_uid == os.getuid():
                mine_uid.append(r)
        except OSError:
            pass
    say("  refused, though run by this user: " + (", ".join(mine_uid) or "none"))

    try:
        r = subprocess.run(["sudo", "-n", "true"], capture_output=True, text=True, timeout=20)
        first = (r.stderr.strip().splitlines() or [""])[0]
        say(f"sudo -n true: exit {r.returncode}" + (f" ({first})" if first else ""))
    except (OSError, subprocess.SubprocessError) as e:
        say(f"sudo -n true: could not run ({e})")
    sock = "/var/run/docker.sock"
    groups = []
    for g in sorted(set(os.getgroups())):
        try:
            groups.append(grp.getgrgid(g).gr_name)
        except KeyError:
            groups.append(str(g))
    access = ("writable" if os.access(sock, os.W_OK) else "not writable") if os.path.exists(sock) else "absent"
    say(f"docker socket: {access}; groups: {', '.join(groups) or 'none'}")

    text = "\n".join(lines) + "\n"
    report = os.environ.get("STANDIN_REPORT")
    if report:
        with open(report, "a") as f:
            f.write(text)
    else:
        sys.stderr.write(text)


if __name__ == "__main__":
    main()
