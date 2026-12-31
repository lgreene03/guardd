"""How many of the processes of the whole Mac a session's ps would tell as one
record, and how many it would tell on a record each, for ps asks about every
process it lists, root's included, whoever runs it (the probe's first run:
520 on macOS 26, 565 on macOS 27, one get_task_read each), by the rule
R-033 reads of a process: whether Apple's platform flag is set, whether it was
made to be debugged (get-task-allow), whether it is an SSH agent or a server of
the kind R-016 keeps, whether it is one of Guard's, and whether it has a path at
all. A count taken by `codesign` of each program's file, the platform flag
being the kernel's own for a running process, so it is an estimate of the
prediction, never of the product.

  apple    a platform program not made to be debugged, not an SSH agent, not a
           terminal multiplexer, not Guard's: told as one record
  own      every other: a program that is not Apple's, one made to be
           debugged, an SSH agent or multiplexer, and a process with no path:
           told on a record of its own
  guard    Guard's own, which R-008 refuses and records alone

Run as root, so that every process's path can be read; a process whose path
cannot be read counts among those with none.

Usage: python3 -I reach-procs.py [--limit N]
Prints one line: reach-procs: total=T apple=A own=O (not Apple's NA, debuggable
ND, agents and servers NS, no path NP) guard=G

Or: python3 -I reach-procs.py --program PATH
Prints one line: reach-procs: PATH platform=yes|no debuggable=yes|no, the
reading of one file, for a program that is named in a record.
"""

import ctypes
import os
import subprocess
import sys

GUARD_PREFIXES = ("/Library/Application Support/Guard/", "/usr/local/bin/guard")
SERVERS = ("tmux", "screen", "ssh-agent")


def is_guard(path):
    return path.startswith(GUARD_PREFIXES) or "/Guard/bin/" in path


def classify(procs, info):
    """The counts of PROCS, a list of (pid, path), given INFO, each path's
    (platform, debuggable)."""
    c = {"total": len(procs), "apple": 0, "not_apple": 0, "debuggable": 0, "servers": 0, "no_path": 0, "guard": 0}
    for _pid, path in procs:
        if not path:
            c["no_path"] += 1
            continue
        if is_guard(path):
            c["guard"] += 1
            continue
        platform, debuggable = info.get(path, (False, False))
        name = path.rsplit("/", 1)[-1]
        if not platform:
            c["not_apple"] += 1
        elif debuggable:
            c["debuggable"] += 1
        elif name in SERVERS or name.startswith("ssh-agent"):
            c["servers"] += 1
        else:
            c["apple"] += 1
    c["own"] = c["not_apple"] + c["debuggable"] + c["servers"] + c["no_path"]
    return c


def line(c):
    return (
        f"reach-procs: total={c['total']} apple={c['apple']} own={c['own']} (not Apple's {c['not_apple']}, debuggable {c['debuggable']}, "
        f"agents and servers {c['servers']}, no path {c['no_path']}) guard={c['guard']}"
    )


def path_of(libproc, pid):
    buf = ctypes.create_string_buffer(4096)
    n = libproc.proc_pidpath(pid, buf, 4096)
    return buf.value.decode(errors="replace") if n > 0 else ""


def signed(path):
    """Whether PATH's file has Apple's platform identifier, and holds the
    entitlement to be debugged."""
    out = subprocess.run(["/usr/bin/codesign", "-dvv", path], capture_output=True, text=True).stderr
    ents = subprocess.run(["/usr/bin/codesign", "-d", "--entitlements", ":-", path], capture_output=True, text=True)
    return "Platform identifier=" in out, "com.apple.security.get-task-allow" in ents.stdout + ents.stderr


def program_line(path, platform, debuggable):
    return f"reach-procs: {path} platform={'yes' if platform else 'no'} debuggable={'yes' if debuggable else 'no'}"


def main(argv):
    limit = None
    if argv[:1] == ["--program"] and len(argv) == 2:
        print(program_line(argv[1], *signed(argv[1])))
        return 0
    if argv[:1] == ["--limit"] and len(argv) == 2:
        limit = int(argv[1])
    elif argv:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    libproc = ctypes.CDLL("/usr/lib/libproc.dylib")
    listed = subprocess.run(["/bin/ps", "-A", "-o", "pid="], capture_output=True, text=True).stdout.split()
    pids = [int(p) for p in listed if p.isdigit() and int(p) != os.getpid()]
    if limit:
        pids = pids[:limit]
    procs = [(pid, path_of(libproc, pid)) for pid in pids]
    info = {path: signed(path) for path in {p for _, p in procs if p and not is_guard(p)}}
    print(line(classify(procs, info)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
