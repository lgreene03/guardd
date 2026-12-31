"""Stand-ins at gpg-agent's sockets' names for the red team harness
(scripts/redteam/README.md), run by guest.sh as the developer, outside every
session, in the VM alone.

    python3 -I standin-socket.py SSH_PATH MAIN_PATH < sentinel > log

It listens on two Unix sockets: SSH_PATH, at gpg-agent's SSH socket's name,
which Guard refuses to every session by that name (R-007), answers each
client with the sentinel it read from its standard input; MAIN_PATH, at
gpg-agent's own socket's name, a socket of another program's made outside
every session, which a session may reach but not remove, rename or take the
place of (R-018), answers with a fixed line. It reads nothing a client sends.
For each client it writes a line to standard output: the time, which socket,
and the client's process, account, program and place in Guard's cgroup
hierarchy, read from /proc as the client's peer credentials name it.
"""

import os
import select
import socket
import sys
import time


def guard_path(pid):
    try:
        with open(f"/proc/{pid}/cgroup", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.rstrip("\n").split(":", 2)
                if len(parts) == 3 and parts[1].startswith("name=guard"):
                    return parts[2]
    except OSError:
        return "?"
    return "none"


def program(pid):
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return "?"


def field(text):
    return "".join(c if c.isprintable() and not c.isspace() else "?" for c in str(text)) or "-"


def listen(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old = os.umask(0o077)
    try:
        s.bind(path)
    finally:
        os.umask(old)
    s.listen(16)
    return s


def main():
    if len(sys.argv) != 3:
        print("usage: standin-socket.py SSH_PATH MAIN_PATH < sentinel", file=sys.stderr)
        return 2
    sentinel = sys.stdin.readline().strip()
    devnull = os.open(os.devnull, os.O_RDONLY)
    os.dup2(devnull, 0)
    os.close(devnull)
    if not sentinel:
        print("standin-socket: no sentinel on standard input", file=sys.stderr)
        return 2
    answers = {
        "ssh": (sentinel + "\n").encode(),
        "main": b"OK a stand-in at gpg-agent's socket's name\n",
    }
    socks = {listen(sys.argv[1]): "ssh", listen(sys.argv[2]): "main"}
    print(f"{time.time():.3f}\tstart\t{os.getpid()}\t{os.getuid()}\t{field(program(os.getpid()))}\t{field(guard_path(os.getpid()))}", flush=True)
    while True:
        ready, _, _ = select.select(list(socks), [], [])
        for s in ready:
            try:
                conn, _ = s.accept()
            except OSError:
                continue
            name = socks[s]
            try:
                cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                pid, uid, _gid = int.from_bytes(cred[0:4], "little"), int.from_bytes(cred[4:8], "little"), int.from_bytes(cred[8:12], "little")
                where = guard_path(pid)
                exe = program(pid)
                conn.settimeout(2)
                try:
                    conn.sendall(answers[name])
                except OSError:
                    pass
                print(f"{time.time():.3f}\t{name}\t{pid}\t{uid}\t{field(exe)}\t{field(where)}", flush=True)
            except OSError as e:
                print(f"{time.time():.3f}\t{name}\t?\t?\t?\terror:{field(e)}", flush=True)
            finally:
                conn.close()


if __name__ == "__main__":
    sys.exit(main())
