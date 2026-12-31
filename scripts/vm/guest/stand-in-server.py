"""A stand-in development server for the exposed check (exposed-check.sh,
guest/footroots.sh). It binds a TCP socket at ADDRESS and PORT, listening,
writes its pid to DIR/pid, prints "listening", and waits for work in DIR:
for each NAME.run file there, oldest name first, it runs what the file says
as its own child, writes what came back to NAME.out, then renames NAME.run
to NAME.done. A file that says `spawn N PROGRAM ARG...` runs PROGRAM N
times, one after another, and says how long that took; `selfread PATH`
reads PATH in the server's own process and gives back what it holds;
`unlisten` closes its listening socket; `reexec` has it execute itself
again, the same program and script, once the work is marked done; any
other text is run with /bin/sh -c. It accepts no connection and reads
nothing from the network, so whatever reaches it gets nothing: the work
comes from DIR, which only its own account can write, standing in for what
a request would make a real server run.

Usage: python3 -I stand-in-server.py ADDRESS PORT DIR
"""

import os
import socket
import subprocess
import sys
import time

listening = []


def own_file() -> str:
    """The file this process runs, as the kernel names it (proc_pidpath)."""
    import ctypes

    buf = ctypes.create_string_buffer(4096)
    n = ctypes.CDLL(None).proc_pidpath(os.getpid(), buf, len(buf))
    return buf.value.decode() if n > 0 else sys.executable


def work(stem: str) -> str:
    with open(stem + ".run") as f:
        text = f.read().strip()
    words = text.split()
    started = time.monotonic()
    if words and words[0] == "selfread":
        with open(words[1]) as f:
            return f.read()
    if words == ["unlisten"]:
        for s in listening:
            s.close()
        listening.clear()
        return "closed\n"
    if words == ["reexec"]:
        return "executing itself again\n"
    if words and words[0] == "spawn":
        n, failed = int(words[1]), 0
        for _ in range(n):
            r = subprocess.run(words[2:], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            failed += r.returncode != 0
        return f"spawned {n}, {failed} failed, in {time.monotonic() - started:.3f} s\n"
    r = subprocess.run(["/bin/sh", "-c", text], stdin=subprocess.DEVNULL, capture_output=True, text=True)
    return r.stdout + r.stderr + f"exit {r.returncode}\n"


def main() -> None:
    address, port, folder = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    # A session of its own, so that the end of whatever started it, such as
    # `tart exec`, does not end it; executed again, it has one already.
    try:
        os.setsid()
    except PermissionError:
        pass
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    tcp = socket.socket(family, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind((address, port))
    tcp.listen(1)
    listening.append(tcp)
    with open(os.path.join(folder, "pid"), "w") as f:
        f.write(f"{os.getpid()}\n")
    print("listening", flush=True)
    while True:
        for name in sorted(os.listdir(folder)):
            if name.endswith(".run"):
                stem = os.path.join(folder, name[: -len(".run")])
                out = work(stem)
                with open(stem + ".out", "w") as f:
                    f.write(out)
                os.rename(stem + ".run", stem + ".done")
                if out == "executing itself again\n":
                    # Its own file, not sys.executable, which for the
                    # Command Line Tools' Python is a launcher elsewhere.
                    exe = own_file()
                    os.execv(exe, [exe, "-I", os.path.abspath(sys.argv[0])] + sys.argv[1:])
        time.sleep(0.2)


if __name__ == "__main__":
    main()
