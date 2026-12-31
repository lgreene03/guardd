"""Runs inside the guest as admin (E13). Runs one command as the test account
e2 under the sandbox Claude Code's Bash tool used in the capture session
(e13-capture.sh), exactly as Claude Code ran its own command there:

- the same /usr/bin/sandbox-exec, with the same profile;
- the same environment, replacing the whole environment (env -i), so the
  proxy settings and Claude Code's GIT_SSH_COMMAND are its own;
- the same working folder and the same wrapper zsh runs, with only the
  command inside its `eval` changed.

One more change, to the profile: every deny rule's message, which Claude
Code sets to a tag naming its tool call, is set to TAG instead, so that each
sandbox violation report names the run that caused it. Messages do not
change what a rule decides.

Writes OUT/agent.out, OUT/agent.err and OUT/replay-exit.

Usage: python3 -I e13-replay.py CAPTURE.json COMMAND TAG OUT TIMEOUT_S
"""

import json
import re
import subprocess
import sys
from pathlib import Path

SLEEP = "eval '/bin/sleep 2700'"


def main() -> int:
    capture, command, tag, out, timeout = sys.argv[1:6]
    x = json.loads(Path(capture).read_text())
    args = x["args"]
    if len(args) != 6 or args[1] != "-p" or args[3] != "/bin/zsh" or args[4] != "-c":
        sys.exit(f"unexpected sandbox-exec arguments: {len(args)}")
    profile, wrapper = args[2], args[5]

    old = re.search(r"CMD64_.*?_SBX", profile)
    if not old:
        sys.exit("no tag in the profile")
    if not re.fullmatch(r"E13RUN_[A-Za-z0-9_-]+_SBX", tag):
        sys.exit(f"bad tag {tag!r}")
    profile = profile.replace(old.group(0), tag)

    if wrapper.count(SLEEP) != 1:
        sys.exit("the wrapper does not run the capture's sleep exactly once")
    quoted = "'" + command.replace("'", "'\\''") + "'"
    wrapper = wrapper.replace(SLEEP, "eval " + quoted)

    argv = [
        "sudo", "-u", "e2", "/bin/sh", "-c", 'cd "$1" && shift && exec "$@"', "sh", x["cwd"],
        "/usr/bin/env", "-i", *x["env"],
        "/usr/bin/sandbox-exec", "-p", profile, "/bin/zsh", "-c", wrapper,
    ]
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "agent.out", "wb") as o, open(out / "agent.err", "wb") as e:
        try:
            status = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=o, stderr=e, timeout=int(timeout)).returncode
        except subprocess.TimeoutExpired:
            status = "timeout"
    (out / "replay-exit").write_text(f"{status}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
