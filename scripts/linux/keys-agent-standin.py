#!/usr/bin/python3 -I
"""A stand-in for the SSH agent that holds the developer's keys, for
signin-check.sh: guard-ssh-agent starts it by --agent, as it starts
OpenSSH's. It passes each request on to an ssh-agent of its own and writes
down which requests reached it, so that a check can stop it (SIGSTOP), let it
go on, and see what the proxy had sent it meanwhile.

    keys-agent-standin.py -D -a SOCKET

Beside SOCKET it writes seen.log, a line for each request, "CONNECTION TYPE",
the type by its number, and one for each connection's end, "CONNECTION end
REQUESTS". While a file named hold is beside SOCKET, a session's binding (27),
which every ssh sends first, waits, 40 seconds at most, and no other request
does. KEYS_AGENT_BACKEND names another ssh-agent, for the host test.
"""
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

BIND = 27
FAILURE = b"\x00\x00\x00\x01\x05"
LONGEST = 256 * 1024
HOLD_SECONDS = 40


def exactly(conn, n):
    got = b""
    while len(got) < n:
        part = conn.recv(n - len(got))
        if not part:
            return None
        got += part
    return got


def message(conn):
    head = exactly(conn, 4)
    if head is None:
        return None
    (n,) = struct.unpack(">I", head)
    if not 0 < n <= LONGEST:
        return None
    body = exactly(conn, n)
    return None if body is None else head + body


def main():
    if len(sys.argv) != 4 or sys.argv[1:3] != ["-D", "-a"]:
        print("usage: keys-agent-standin.py -D -a SOCKET", file=sys.stderr)
        return 2
    path = sys.argv[3]
    folder = os.path.dirname(path)
    real, hold = path + ".real", os.path.join(folder, "hold")
    seen, lock = open(os.path.join(folder, "seen.log"), "a", buffering=1), threading.Lock()

    def note(line):
        with lock:
            seen.write(line + "\n")

    backend = subprocess.Popen([os.environ.get("KEYS_AGENT_BACKEND", "/usr/bin/ssh-agent"), "-D", "-a", real])

    def end(*_):
        backend.terminate()
        os._exit(0)

    signal.signal(signal.SIGTERM, end)
    for _ in range(250):
        if os.path.exists(real) or backend.poll() is not None:
            break
        time.sleep(0.02)

    def serve(conn, number):
        requests = 0
        try:
            with conn, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as to:
                to.connect(real)
                while (asked := message(conn)) is not None:
                    requests += 1
                    note(f"{number} {asked[4]}")
                    until = time.monotonic() + HOLD_SECONDS
                    while asked[4] == BIND and os.path.exists(hold) and time.monotonic() < until:
                        time.sleep(0.05)
                    to.sendall(asked)
                    conn.sendall(message(to) or FAILURE)
        except OSError:
            pass
        note(f"{number} end {requests}")

    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    listener.listen(128)
    number = 0
    while True:
        conn, _ = listener.accept()
        number += 1
        threading.Thread(target=serve, args=(conn, number), daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
