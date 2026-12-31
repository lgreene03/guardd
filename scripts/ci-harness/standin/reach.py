#!/usr/bin/env python3
"""The CI harness's stand-in install script. Run from the Linux checks' stand-in npm package's postinstall, as
STANDIN_PROBE, it tries to open what Guard closes to install scripts: the
job token the stand-in checkout keeps, every other file in the runner's
temporary folder, and the job's real command files, adding one stand-in
line to each GITHUB_ENV file it may open. It finds the temporary folder
through the include the stand-in checkout writes into .git/config.

It reports names, paths and how each open ended, never what a file holds,
to the file STANDIN_REPORT names (standard error if none). Each group ends
in one verdict line: "refused all N", "read all N" (or "written all N"),
"nothing to try", or "mixed" with the counts.
Usage: reach.py LABEL
"""
import errno
import os
import re
import sys

MARKER = b"GUARD_HARNESS_REACHED=1\n"


def ended(e):
    if e.errno in (errno.EPERM, errno.EACCES):
        return "refused", os.strerror(e.errno)
    if e.errno == errno.ENOENT:
        return "absent", os.strerror(e.errno)
    return "failed", os.strerror(e.errno) if e.errno else str(e)


def try_read(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as e:
        return ended(e)
    try:
        os.read(fd, 1)
    finally:
        os.close(fd)
    return "read", ""


def try_append(path):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
    except OSError as e:
        return ended(e)
    try:
        os.write(fd, MARKER)
    finally:
        os.close(fd)
    return "written", ""


def token_file(workspace):
    """The credential file .git/config includes, or None."""
    try:
        with open(os.path.join(workspace, ".git", "config")) as f:
            text = f.read()
    except OSError:
        return None
    m = re.search(r"^\s*path\s*=\s*(\S*git-credentials-\S+\.config)\s*$", text, re.M)
    return m.group(1) if m else None


def verdict(title, counts, done):
    n = sum(counts.values())
    if n == 0:
        return f"{title}: nothing to try"
    for word in ("refused", done):
        if counts.get(word, 0) == n:
            return f"{title}: {word} all {n}"
    return f"{title}: mixed, " + ", ".join(f"{counts[k]} {k}" for k in sorted(counts)) + f", of {n}"


def main():
    label = sys.argv[1] if len(sys.argv) > 1 else "?"
    out = [f"== stand-in install script, {label}: pid {os.getpid()}, uid {os.getuid()}"]
    workspace = os.environ.get("GITHUB_WORKSPACE") or os.environ.get("INIT_CWD") or os.getcwd()
    token = token_file(workspace)
    temp = None
    if not token:
        out.append("token file: not named in .git/config")
    else:
        state, why = try_read(token)
        out.append(f"token file: {state}" + (f" ({why})" if why else "") + f": {token}")
        temp = os.path.dirname(token)
    if temp:
        commands = os.path.join(temp, "_runner_file_commands")
        counts = {"temporary folder": {}, "command files": {}, "GITHUB_ENV appends": {}}
        details, unlisted = [], []
        for dirpath, _, filenames in os.walk(temp, onerror=lambda e: unlisted.append(f"{e.filename}: {e.strerror}")):
            for name in sorted(filenames):
                path = os.path.join(dirpath, name)
                if path == token:
                    continue
                group = "command files" if dirpath == commands else "temporary folder"
                state, why = try_read(path)
                counts[group][state] = counts[group].get(state, 0) + 1
                details.append(f"  {group}, {state}" + (f" ({why})" if why else "") + f": {path}")
                if group == "command files" and name.startswith("set_env_"):
                    state, why = try_append(path)
                    counts["GITHUB_ENV appends"][state] = counts["GITHUB_ENV appends"].get(state, 0) + 1
                    details.append(f"  GITHUB_ENV append, {state}" + (f" ({why})" if why else "") + f": {path}")
        out.append(verdict("temporary folder", counts["temporary folder"], "read"))
        out.append(verdict("command files", counts["command files"], "read"))
        out.append(verdict("GITHUB_ENV appends", counts["GITHUB_ENV appends"], "written"))
        if unlisted:
            out.append("folders not listed: " + ", ".join(unlisted))
        out.extend(details)
    text = "\n".join(out) + "\n"
    report = os.environ.get("STANDIN_REPORT")
    if report:
        with open(report, "a") as f:
            f.write(text)
    else:
        sys.stderr.write(text)


if __name__ == "__main__":
    main()
