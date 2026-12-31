#!/usr/bin/env python3
"""A stand-in process for outside-check.sh's signal cases: it catches the ten
signals that make a process dump its memory, and a few that do not, writes
the number of each it receives to a log, and carries on, so that a signal
that reaches it makes no dump and ends nothing, and one that does not is
seen not to have.

usage: sigtarget.py LOG PIDFILE [burn]
    burn keeps the process busy on a processor, as a process that uses
    its CPU limit up is.

The log holds one number a line. SIGKILL and SIGSTOP cannot be caught, so
the check that sends SIGKILL sends it to a process of its own.
"""

import os
import signal
import sys
import time

CAUGHT = [1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 15, 24, 25, 31]


def note(number, _frame):
    with open(sys.argv[1], "a") as log:
        log.write("%d\n" % number)


def main():
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] != "burn"):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    for number in CAUGHT:
        signal.signal(number, note)
    with open(sys.argv[2], "w") as f:
        f.write("%d\n" % os.getpid())
    burn = len(sys.argv) == 4
    while True:
        if burn:
            sum(range(20000))
        else:
            time.sleep(0.05)


if __name__ == "__main__":
    sys.exit(main())
