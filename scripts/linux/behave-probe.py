"""What a file system mark of fanotify raises, and what asking costs, for the
Linux probe behave-probe.sh (no product code, no judgement). Run as root in the
VM. It makes one group, marks one file system with the masks it is given, runs
a command, answers every permission event that comes while the command runs,
and says, as lines "fact: KEY = VALUE", whether the mark was accepted or what
refused it, how many events came and of what kind, how many the command's own
process caused, and how long the command took.

  CLASS  notify   a group of the notification class: events are only told
         content  the class of the permission group of `guardd-linux`: an open
                  waits until this probe allows it, which it does at once
         fid      a notification group that names each event's folder and
                  entry by handle, as the group `guardd-linux` keeps for
                  creates, renames and links does
  MASKS  names joined by commas: open, open_exec, open_perm, open_exec_perm,
         create, moved_to, moved_from, delete, ondir

A permission mark holds up every process that opens a file on the file system
until it is answered. This probe answers each at once, stops itself after 15
seconds whatever it is doing, and never opens a file on the file system it has
marked: a mark is best made on a file system the probe made.

Usage: python3 -I behave-probe.py PATH CLASS MASKS TIMES -- COMMAND [ARG...]
         TIMES is how many times the command is run, each as a child process
       python3 -I behave-probe.py --self-test
"""

import ctypes
import errno
import os
import select
import signal
import struct
import subprocess
import sys
import time

MASKS = {
    "open": 0x20,
    "open_exec": 0x1000,
    "open_perm": 0x10000,
    "open_exec_perm": 0x40000,
    "create": 0x100,
    "moved_to": 0x80,
    "moved_from": 0x40,
    "delete": 0x200,
    "ondir": 0x40000000,
}
OVERFLOW = 0x4000
PERMISSION = MASKS["open_perm"] | MASKS["open_exec_perm"]
FAN_CLASS_NOTIF = 0x0
FAN_CLASS_CONTENT = 0x4
FAN_CLOEXEC = 0x1
FAN_NONBLOCK = 0x2
FAN_REPORT_FID = 0x200
FAN_REPORT_DIR_FID = 0x400
FAN_REPORT_NAME = 0x800
FAN_REPORT_DFID_NAME = FAN_REPORT_DIR_FID | FAN_REPORT_NAME
FAN_MARK_ADD = 0x1
FAN_MARK_FILESYSTEM = 0x100
FAN_ALLOW = 0x1
METADATA_LEN = 24
GIVE_UP_SECONDS = 15
LISTED_PATHS = 5


def fact(key, text):
    print(f"fact: {key} = {text}", flush=True)


def names_of(mask):
    got = [n for n, bit in MASKS.items() if mask & bit]
    return "+".join(got) if got else hex(mask)


def parse(buf):
    """The events in one read: (mask, fd, pid), the fd -1 where none is given."""
    out = []
    at = 0
    while len(buf) >= at + METADATA_LEN:
        length, vers, _, meta_len, mask, fd, pid = struct.unpack_from("=IBBHQii", buf, at)
        if length < METADATA_LEN or at + length > len(buf) or vers != 3:
            break
        out.append((mask, fd, pid))
        at += length
    return out


def allow(fd):
    """The answer that lets the open the event holds go on."""
    return struct.pack("=iI", fd, FAN_ALLOW)


def errname(e):
    return errno.errorcode.get(e, str(e))


def group_flags(cls):
    return {"notify": FAN_CLASS_NOTIF, "content": FAN_CLASS_CONTENT, "fid": FAN_REPORT_FID | FAN_REPORT_DFID_NAME}[cls] | FAN_CLOEXEC | FAN_NONBLOCK


def tally(kinds, mask):
    for name, bit in MASKS.items():
        if mask & bit:
            kinds[name] = kinds.get(name, 0) + 1
    if mask & OVERFLOW:
        kinds["overflow"] = kinds.get("overflow", 0) + 1


def run(path, cls, masks, times, command):
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
    libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
    key = f"mark.{cls}.{path}.{'+'.join(masks)}"
    fd = libc.fanotify_init(group_flags(cls), os.O_RDONLY | os.O_CLOEXEC)
    if fd < 0:
        fact(f"{key}.init", f"refused: {errname(ctypes.get_errno())}")
        return 0
    mask = 0
    for name in masks:
        mask |= MASKS[name]
    if libc.fanotify_mark(fd, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, mask, -100, path.encode()) < 0:
        fact(key, f"refused: {errname(ctypes.get_errno())}")
        os.close(fd)
        return 0
    fact(key, "accepted")
    signal.alarm(GIVE_UP_SECONDS)
    kinds = {}
    seen = []
    counts = [0, 0]
    answered = [0]
    spent = []

    def drain(child):
        while select.select([fd], [], [], 0.02)[0]:
            try:
                buf = os.read(fd, 262144)
            except BlockingIOError:
                return
            for mask_seen, efd, pid in parse(buf):
                tally(kinds, mask_seen)
                counts[0] += 1
                counts[1] += pid == child.pid
                if efd >= 0:
                    if len(seen) < LISTED_PATHS:
                        try:
                            seen.append(os.readlink(f"/proc/self/fd/{efd}"))
                        except OSError:
                            seen.append("?")
                    if mask_seen & PERMISSION:
                        os.write(fd, allow(efd))
                        answered[0] += 1
                    os.close(efd)

    for _ in range(times):
        began = time.monotonic()
        try:
            # The child does not list /proc/self/fd to close descriptors, which
            # a mark on procfs could hold up while this waits to read.
            child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=False)
        except OSError as e:
            fact(f"{key}.command", f"could not be run: {errname(e.errno)}")
            break
        while child.poll() is None:
            drain(child)
        drain(child)
        spent.append((time.monotonic() - began, child.returncode))
    signal.alarm(0)
    os.close(fd)
    ms = [int(s * 1000) for s, _ in spent]
    fact(f"{key}.command", f"{' '.join(command)}: exit {', '.join(str(r) for _, r in spent)}; {', '.join(map(str, ms))} ms")
    fact(f"{key}.events", f"{counts[0]} in all, {counts[1]} caused by the command's own process, by kind: " + (", ".join(f"{k}={v}" for k, v in sorted(kinds.items())) or "none"))
    fact(f"{key}.answered", str(answered[0]))
    if spent and sum(s for s, _ in spent) > 0:
        fact(f"{key}.rate", f"{counts[0] / sum(s for s, _ in spent):.0f} events a second while the command ran")
    if seen:
        fact(f"{key}.first_paths", "; ".join(seen))
    return 0


def self_test():
    def event(mask, pid, fd=-1, length=METADATA_LEN):
        return struct.pack("=IBBHQii", length, 3, 0, METADATA_LEN, mask, fd, pid)

    data = event(0x10000, 7, fd=5) + event(0x100 | 0x40000000, 8) + b"\x01\x02"
    got = parse(data)
    assert got == [(0x10000, 5, 7), (0x40000100, -1, 8)], got
    assert names_of(0x40000100) == "create+ondir" and names_of(0x10000) == "open_perm" and names_of(0x2) == "0x2"
    assert parse(b"") == [] and parse(b"\0" * 30) == []
    other = bytearray(event(0x20, 7))
    other[4] = 2
    assert parse(bytes(other)) == [], "an event of another metadata version is not read"
    assert [e[2] for e in parse(event(0x20, 1) + event(0x20, 2))] == [1, 2], "each event is read in turn"
    assert parse(event(0x20, 1, length=4096)) == [], "a length past the buffer is not read"
    assert allow(9) == struct.pack("=ii", 9, 1), "an open is let go on when the answer is allow"
    kinds = {}
    tally(kinds, MASKS["open_perm"] | MASKS["ondir"])
    tally(kinds, OVERFLOW)
    assert kinds == {"open_perm": 1, "ondir": 1, "overflow": 1}, kinds
    assert PERMISSION == 0x50000 and MASKS["ondir"] == 0x40000000 and MASKS["create"] == 0x100
    assert group_flags("content") & FAN_CLASS_CONTENT and not group_flags("notify") & FAN_CLASS_CONTENT
    assert group_flags("fid") & FAN_REPORT_FID and group_flags("fid") & FAN_REPORT_NAME
    assert errname(errno.EINVAL) == "EINVAL"
    print("behave-probe: its own check of its parts passed")
    return 0


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    args = sys.argv[1:]
    if "--" not in args or len(args) < 6 or args.index("--") != 4:
        raise SystemExit(__doc__)
    path, cls, masks, times = args[:4]
    command = args[5:]
    if cls not in ("notify", "content", "fid"):
        raise SystemExit(f"behave-probe: CLASS is notify, content or fid, not {cls!r}")
    names = masks.split(",")
    if not all(n in MASKS for n in names):
        raise SystemExit(f"behave-probe: MASKS are among {', '.join(MASKS)}")
    if not times.isdigit() or not 1 <= int(times) <= 5:
        raise SystemExit("behave-probe: TIMES is a number from 1 to 5")
    if not command:
        raise SystemExit("behave-probe: no command to run")
    return run(path, cls, names, int(times), command)


if __name__ == "__main__":
    sys.exit(main())
