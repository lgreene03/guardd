#!/usr/bin/env python3
"""Hold every connection to the report socket that a session may, for a while.

Usage: python3 report-hold.py SOCKET SECONDS CONNECTIONS

For cli-check.sh, which runs it inside a session. It keeps CONNECTIONS open and
sends nothing on them, opening another for each that the daemon ends or refuses.
It prints "holding" once a connection was refused for want of a place, so its
session has all it may have, and at the end how often it was refused for each
reason. A place given back is taken again within a second.
"""

import json
import select
import socket
import sys
import time


def refusal(data):
    """The reason in a whole refusal line, or None."""
    try:
        return json.loads(data)["reply"]["error"]["error"]
    except (ValueError, KeyError, TypeError):
        return None


def main():
    path, seconds, wanted = sys.argv[1], float(sys.argv[2]), int(sys.argv[3])
    end = time.monotonic() + seconds
    held, reasons, said = [], {}, False
    while time.monotonic() < end:
        while len(held) < wanted:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(max(0.1, end - time.monotonic()))
            try:
                s.connect(path)
            except OSError as e:
                reasons[f"connect: {e}"] = reasons.get(f"connect: {e}", 0) + 1
                s.close()
                break
            held.append(s)
        for s in select.select(held, [], [], 0.05)[0]:
            held.remove(s)
            try:
                why = refusal(s.recv(4096))
            except OSError:
                why = None
            s.close()
            if why:
                reasons[why] = reasons.get(why, 0) + 1
                if not said and why.startswith("too many clients"):
                    said = True
                    print("holding", flush=True)
        time.sleep(0.2)
    for why, n in sorted(reasons.items()):
        print(f"refused {n}: {why}", flush=True)


main()
