"""What a filesystem mark of fanotify accepts, and what it reports, for the
Linux probes input-probe.sh and volume-probe.sh (no product code, no judgement).
Run as root in the VM. It makes one group, marks one file system with the
masks it is given, does the operations it is given on files there, and says,
as lines "fact: KEY = VALUE", whether the mark was accepted or what refused
it, and each event that came back: its mask, whether the process that caused
it is the one that did the operation, and which records of file handle it
carried.

  KIND   plain  a group of the notification class that is given a
                descriptor of each file, as `fanotify_init(2)` describes
         fid    the group `guardd-linux` keeps for renames and links
                (`FAN_REPORT_DFID_NAME_TARGET`): events name files by handle
  MASKS  names joined by commas: access, modify, close_write,
         close_nowrite, open, create, moved_to
  OPS    operations joined by commas, each done on the path after the
         mark: read:FILE, write:FILE, open:FILE, create:FILE

Usage: python3 -I marks-probe.py PATH KIND MASKS OPS
       python3 -I marks-probe.py --self-test
"""

import ctypes
import errno
import os
import select
import struct
import sys
import time

MASKS = {
    "access": 0x1,
    "modify": 0x2,
    "close_write": 0x8,
    "close_nowrite": 0x10,
    "open": 0x20,
    "create": 0x100,
    "moved_to": 0x80,
}
FAN_CLOEXEC = 0x1
FAN_NONBLOCK = 0x2
FAN_REPORT_FID = 0x200
FAN_REPORT_DIR_FID = 0x400
FAN_REPORT_NAME = 0x800
FAN_REPORT_TARGET_FID = 0x1000
FAN_REPORT_DFID_NAME_TARGET = FAN_REPORT_DIR_FID | FAN_REPORT_NAME | FAN_REPORT_FID | FAN_REPORT_TARGET_FID
FAN_MARK_ADD = 0x1
FAN_MARK_FILESYSTEM = 0x100
METADATA_LEN = 24
INFO = {1: "fid", 2: "dfid_name", 3: "dfid", 4: "pidfd", 5: "error", 6: "old_dfid_name", 7: "old_dfid", 8: "new_dfid_name", 9: "new_dfid"}


def fact(key, text):
    print(f"fact: {key} = {text}", flush=True)


def names_of(mask):
    got = [n for n, bit in MASKS.items() if mask & bit]
    return "+".join(got) if got else hex(mask)


def parse(buf):
    """The events in one read: (mask, fd, pid, [info record names])."""
    out = []
    at = 0
    while len(buf) >= at + METADATA_LEN:
        length, vers, _, meta_len, mask, fd, pid = struct.unpack_from("=IBBHQii", buf, at)
        if length < METADATA_LEN or at + length > len(buf) or vers != 3:
            break
        infos = []
        r = at + max(meta_len, METADATA_LEN)
        end = at + length
        while end - r >= 4:
            kind, _, rlen = struct.unpack_from("=BBH", buf, r)
            if rlen < 4 or r + rlen > end:
                break
            infos.append(INFO.get(kind, f"type{kind}"))
            r += rlen
        out.append((mask, fd, pid, infos))
        at += length
    return out


def errname(e):
    return errno.errorcode.get(e, str(e))


def run(path, kind, masks, ops):
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
    libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
    flags = FAN_CLOEXEC | FAN_NONBLOCK | (FAN_REPORT_DFID_NAME_TARGET if kind == "fid" else 0)
    key = f"mark.{kind}.{path}"
    fd = libc.fanotify_init(flags, os.O_RDONLY | os.O_CLOEXEC)
    if fd < 0:
        fact(f"{key}.init", f"refused: {errname(ctypes.get_errno())}")
        return 0
    mask = 0
    for name in masks:
        mask |= MASKS[name]
    r = libc.fanotify_mark(fd, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, mask, -100, path.encode())
    if r < 0:
        fact(f"{key}.{'+'.join(masks)}", f"refused: {errname(ctypes.get_errno())}")
        return 0
    fact(f"{key}.{'+'.join(masks)}", "accepted")
    me = os.getpid()
    for op in ops:
        verb, _, target = op.partition(":")
        try:
            if verb == "read":
                with open(target, "rb") as f:
                    f.read(16)
            elif verb == "open":
                os.close(os.open(target, os.O_RDONLY))
            elif verb in ("write", "create"):
                with open(target, "ab") as f:
                    f.write(b"x")
            else:
                fact(f"{key}.{op}", "no such operation")
                continue
        except OSError as e:
            fact(f"{key}.{op}", f"the operation failed: {errname(e.errno)}")
            continue
        time.sleep(0.2)
        seen = []
        while select.select([fd], [], [], 0.3)[0]:
            try:
                buf = os.read(fd, 65536)
            except BlockingIOError:
                break
            for mask_seen, efd, pid, infos in parse(buf):
                where = ""
                if efd >= 0:
                    try:
                        where = os.readlink(f"/proc/self/fd/{efd}")
                    except OSError:
                        where = "?"
                    os.close(efd)
                seen.append(f"{names_of(mask_seen)} by {'this process' if pid == me else 'pid ' + str(pid)}" + (f" on {where}" if where else "") + (f" with {'+'.join(infos)}" if infos else " with no file handle"))
        fact(f"{key}.{op}.events", "; ".join(seen) if seen else "none")
    os.close(fd)
    return 0


def self_test():
    def event(mask, pid, infos, fd=-1):
        body = b"".join(struct.pack("=BBH", kind, 0, 4 + len(payload)) + payload for kind, payload in infos)
        return struct.pack("=IBBHQii", METADATA_LEN + len(body), 3, 0, METADATA_LEN, mask, fd, pid) + body

    data = event(0x2, 7, [(1, b"\0" * 12)]) + event(0x20 | 0x8, 8, [(2, b"\0" * 8), (1, b"\0" * 4)], fd=5) + b"\x01\x02"
    got = parse(data)
    assert got == [(0x2, -1, 7, ["fid"]), (0x28, 5, 8, ["dfid_name", "fid"])], got
    assert names_of(0x28) == "close_write+open" and names_of(0x4000) == "0x4000"
    assert parse(b"") == [] and parse(b"\0" * 30) == []
    other = bytearray(event(0x2, 7, [(1, b"\0" * 12)]))
    other[4] = 2
    assert parse(bytes(other)) == [], "an event of another metadata version is not read"
    assert [e[2] for e in parse(event(0x2, 1, []) + event(0x8, 2, []))] == [1, 2], "each event is read in turn"
    assert errname(errno.EINVAL) == "EINVAL"
    print("marks-probe: its own check of its parts passed")
    return 0


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    if len(sys.argv) != 5:
        raise SystemExit(__doc__)
    path, kind, masks, ops = sys.argv[1:]
    if kind not in ("plain", "fid"):
        raise SystemExit(f"marks-probe: KIND is plain or fid, not {kind!r}")
    names = masks.split(",")
    if not all(n in MASKS for n in names):
        raise SystemExit(f"marks-probe: MASKS are among {', '.join(MASKS)}")
    return run(path, kind, names, [o for o in ops.split(",") if o])


if __name__ == "__main__":
    sys.exit(main())
