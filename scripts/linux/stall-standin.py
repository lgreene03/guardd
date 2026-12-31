#!/usr/bin/env python3
"""A stand-in for a permission daemon that has stopped answering, for
test-stall-breaker.sh. It puts a fanotify permission mark on one file, the
inode alone, and never reads its events, so that every open of that file, and
of nothing else, waits until this process ends.

    stall-standin.py FILE

It prints "marked PID" once the mark is in place, then sleeps until killed.
Run as root in the VM, never on the host.
"""
import ctypes
import os
import signal
import sys

FAN_CLASS_CONTENT = 0x04
FAN_CLOEXEC = 0x01
FAN_MARK_ADD = 0x01
FAN_OPEN_PERM = 0x00010000
AT_FDCWD = -100


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: stall-standin.py FILE", file=sys.stderr)
        return 2
    path = sys.argv[1].encode()
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
    libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
    fd = libc.fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC, os.O_RDONLY)
    if fd < 0:
        print(f"fanotify_init: {os.strerror(ctypes.get_errno())}", file=sys.stderr)
        return 1
    if libc.fanotify_mark(fd, FAN_MARK_ADD, FAN_OPEN_PERM, AT_FDCWD, path) != 0:
        print(f"fanotify_mark: {os.strerror(ctypes.get_errno())}", file=sys.stderr)
        return 1
    print(f"marked {os.getpid()}", flush=True)
    while True:
        signal.pause()


if __name__ == "__main__":
    sys.exit(main())
