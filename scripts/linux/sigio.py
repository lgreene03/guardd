#!/usr/bin/env python3
"""A stand-in for outside-check.sh's recorded residual: a signal routed to a
process through the owner of a file, F_SETOWN with F_SETSIG (fs/fcntl.c),
which the kernel sends past the check that Guard's signal program stands on.
It makes a pipe, names PID its owner, asks for SIGNAL on it, switches
asynchronous notification on and writes a byte, so that the kernel raises
SIGNAL in PID itself. The signal is one the stand-in sigtarget.py catches.

usage: sigio.py PID SIGNAL

It prints "sent" if the byte was written, and the errno of the first call that
failed otherwise, and exits 0 or 1.
"""

import fcntl
import os
import sys

F_SETOWN = 8
F_SETSIG = 10


def main():
    if len(sys.argv) != 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    pid, sig = int(sys.argv[1]), int(sys.argv[2])
    read_end, write_end = os.pipe()
    try:
        fcntl.fcntl(read_end, F_SETOWN, pid)
        fcntl.fcntl(read_end, F_SETSIG, sig)
        flags = fcntl.fcntl(read_end, fcntl.F_GETFL)
        fcntl.fcntl(read_end, fcntl.F_SETFL, flags | os.O_ASYNC)
        os.write(write_end, b"x")
    except OSError as e:
        print("failed: %s" % e.strerror)
        return 1
    print("sent")
    return 0


if __name__ == "__main__":
    sys.exit(main())
