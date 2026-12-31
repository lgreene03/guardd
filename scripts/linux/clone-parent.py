#!/usr/bin/env python3
"""A stand-in for daemon-check.sh's lineage cases.

A process makes a child with CLONE_PARENT, which the kernel gives the
caller's own parent (clone(2)), and the child opens a stand-in credential.
Only the decoys daemon-check.sh makes are ever named.

usage: clone-parent.py root FILE [SECONDS]
           this process makes the child itself, at once; the child waits
           SECONDS, if given, before it opens FILE
       clone-parent.py orphan FILE
           this process's grandchild, once its parent has ended and it has
           been given to its reaper, makes the child
       clone-parent.py linger FILE FLAG RESULT
           this process's grandchild, given to its reaper, waits until FLAG
           exists, then opens FILE itself and writes what happened to RESULT;
           this process returns at once
       clone-parent.py leader FILE
           this process's grandchild, given to its reaper, ends its first
           thread while a second opens FILE
       clone-parent.py connect SOCKET
           this process makes the child itself, at once, and the child
           connects to the Unix stream socket at SOCKET, for outside-check.sh
       clone-parent.py init
           this process, the first of a PID namespace, asks for the child,
           which the kernel refuses
       clone-parent.py flood SECONDS
           this process forks and reaps children, each ending at once, for
           SECONDS, a stream of process events; opens nothing
       clone-parent.py reaped FLAG
           this process's grandchild, given to its reaper, waits until FLAG
           exists, then forks a child that sleeps 5 s and ends, so that child
           is given to the reaper too; this process returns
           at once, and nothing is opened
       clone-parent.py threadexec FILE
           this process's second thread, while its first waits, execs
           clone-parent.py attempt FILE, so the exec ends the first thread
           and the new program has this process's number
       clone-parent.py threadexec-orphan FILE
           the same, done by this process's grandchild once it has been
           given to its reaper; its report comes back through a pipe
       clone-parent.py attempt FILE
           this process opens FILE

It prints each process's parent and its cgroup in Guard's hierarchy, and
whether the open was let through. It exits 0 if it was, 1 if it was refused,
and 2 if something else went wrong.
"""

import ctypes
import os
import select
import struct
import sys
import time

# clone3(2) has one number on every architecture.
SYS_CLONE3 = 435
CLONE_PARENT = 0x00008000
LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.syscall.restype = ctypes.c_long


def clone_parent():
    """clone3 with CLONE_PARENT alone: 0 in the child, its pid in the caller.
    With CLONE_PARENT the exit signal must be 0; the child's is the caller's."""
    args = ctypes.create_string_buffer(struct.pack("8Q", CLONE_PARENT, 0, 0, 0, 0, 0, 0, 0), 64)
    pid = LIBC.syscall(ctypes.c_long(SYS_CLONE3), args, ctypes.c_size_t(64))
    if pid < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return pid


def guard_cgroup():
    """The calling thread's cgroup in Guard's hierarchy, or (none)."""
    try:
        with open("/proc/thread-self/cgroup", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.rstrip("\n").split(":", 2)
                if len(parts) == 3 and any(c.startswith("name=guard-") for c in parts[1].split(",")):
                    return parts[2]
    except OSError:
        pass
    return "(none)"


def attempt(path):
    """Open path and read from it: a line saying what happened."""
    try:
        fd = os.open(path, os.O_RDONLY)
        n = len(os.read(fd, 64))
        os.close(fd)
        return "read %d bytes of %s" % (n, path)
    except OSError as e:
        return "refused: %s: %s" % (path, e)


def attempt_connect(path):
    """Connect to the Unix stream socket at path: a line saying what
    happened, in attempt's words, so outcome reads both."""
    import socket

    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(path)
        return "read 0 bytes of %s: connected" % path
    except OSError as e:
        return "refused: %s: %s" % (path, e)
    finally:
        s.close()


def read_all(fd, seconds):
    """Everything written to the pipe until every writer has closed it."""
    out = b""
    end = time.monotonic() + seconds
    while True:
        ready, _, _ = select.select([fd], [], [], max(0.0, end - time.monotonic()))
        if not ready:
            return out.decode(errors="replace") + "no report within %d s" % seconds
        chunk = os.read(fd, 4096)
        if not chunk:
            return out.decode(errors="replace")
        out += chunk


def made_with_clone_parent(path, wait=0.0, act=attempt):
    """Make the child with CLONE_PARENT, have it wait `wait` seconds and open
    path, or do `act` to it, and give its report, read through a pipe, since
    the child is not this process's."""
    r, w = os.pipe()
    try:
        pid = clone_parent()
    except OSError as e:
        return "no child: %s" % e
    if pid == 0:
        os.close(r)
        time.sleep(wait)
        line = "child %d, parent %d, cgroup %s: %s\n" % (os.getpid(), os.getppid(), guard_cgroup(), act(path))
        os.write(w, line.encode())
        os._exit(0)
    os.close(w)
    report = read_all(r, 10 + int(wait)).strip()
    os.close(r)
    return report


def given_to_reaper():
    """Wait until this process's parent has ended: its new parent."""
    before = os.getppid()
    for _ in range(1000):
        if os.getppid() != before:
            break
        time.sleep(0.01)
    return os.getppid()


def orphaned(work):
    """Run work(w) in a grandchild once its parent has ended, writing to w;
    give what it wrote."""
    r, w = os.pipe()
    a = os.fork()
    if a == 0:
        os.close(r)
        if os.fork() == 0:
            work(w)
            os._exit(0)
        os._exit(0)
    os.close(w)
    os.waitpid(a, 0)
    report = read_all(r, 20).strip()
    os.close(r)
    return report


def outcome(report):
    print(report)
    if "refused:" in report and "Operation not permitted" in report:
        return 1
    if "read " in report and "refused:" not in report:
        return 0
    return 2


def main(argv):
    if len(argv) < 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    mode = argv[1]
    print("caller %d, parent %d, cgroup %s" % (os.getpid(), os.getppid(), guard_cgroup()))
    if mode == "root" and len(argv) in (3, 4):
        wait = float(argv[3]) if len(argv) == 4 else 0.0
        return outcome(made_with_clone_parent(argv[2], wait))
    if mode == "connect" and len(argv) == 3:
        return outcome(made_with_clone_parent(argv[2], 0.0, attempt_connect))
    if mode == "orphan" and len(argv) == 3:

        def work(w):
            parent = given_to_reaper()
            line = "orphan %d, parent now %d, cgroup %s; %s\n" % (os.getpid(), parent, guard_cgroup(), made_with_clone_parent(argv[2]))
            os.write(w, line.encode())

        return outcome(orphaned(work))
    if mode == "linger" and len(argv) == 5:
        path, flag, result = argv[2], argv[3], argv[4]

        def work(w):
            parent = given_to_reaper()
            os.write(w, ("orphan %d, parent now %d, cgroup %s, waiting for %s\n" % (os.getpid(), parent, guard_cgroup(), flag)).encode())
            os.close(w)
            for _ in range(1200):
                if os.path.exists(flag):
                    break
                time.sleep(0.05)
            line = "orphan %d, parent %d, cgroup %s: %s\n" % (os.getpid(), os.getppid(), guard_cgroup(), attempt(path))
            with open(result + ".new", "w", encoding="utf-8") as f:
                f.write(line)
            os.rename(result + ".new", result)

        print(orphaned(work))
        return 0
    if mode == "leader" and len(argv) == 3:
        import threading

        def work(w):
            parent = given_to_reaper()

            def second():
                # Once the first thread has ended.
                time.sleep(0.5)
                line = "orphan %d, parent %d, its first thread ended, cgroup %s: %s\n" % (os.getpid(), parent, guard_cgroup(), attempt(argv[2]))
                os.write(w, line.encode())
                os._exit(0)

            threading.Thread(target=second).start()
            # The first thread alone ends; ctypes lets go of the interpreter's
            # lock first, so the second runs on.
            LIBC.pthread_exit(None)

        return outcome(orphaned(work))
    if mode == "flood" and len(argv) == 3:
        end = time.monotonic() + float(argv[2])
        n = 0
        while time.monotonic() < end:
            pid = os.fork()
            if pid == 0:
                os._exit(0)
            os.waitpid(pid, 0)
            n += 1
        print("forked and reaped %d children" % n)
        return 0
    if mode == "reaped" and len(argv) == 3:
        flag = argv[2]

        def work(w):
            parent = given_to_reaper()
            os.write(w, ("orphan %d, parent now %d, cgroup %s, waiting for %s\n" % (os.getpid(), parent, guard_cgroup(), flag)).encode())
            os.close(w)
            for _ in range(400):
                if os.path.exists(flag):
                    break
                time.sleep(0.05)
            if os.fork() == 0:
                time.sleep(5)
                os._exit(0)

        print(orphaned(work))
        return 0
    if mode == "attempt" and len(argv) == 3:
        return outcome(attempt(argv[2]))
    if mode in ("threadexec", "threadexec-orphan") and len(argv) == 3:
        import threading

        def exec_from_second(out=None):
            def second():
                if out is not None:
                    os.dup2(out, 1)
                os.execv(sys.executable, [sys.executable, os.path.abspath(__file__), "attempt", argv[2]])

            threading.Thread(target=second).start()
            # The exec ends this thread; it waits until then.
            time.sleep(20)
            os._exit(2)

        if mode == "threadexec":
            sys.stdout.flush()
            exec_from_second()

        def work(w):
            given_to_reaper()
            exec_from_second(w)

        return outcome(orphaned(work))
    if mode == "init" and len(argv) == 2:
        if os.getpid() != 1:
            print("not the first process of a PID namespace")
            return 2
        try:
            pid = clone_parent()
        except OSError as e:
            print("refused by the kernel: %s" % e)
            return 0 if e.errno == 22 else 2
        if pid == 0:
            os._exit(0)
        print("made child %d" % pid)
        return 1
    print(__doc__.strip(), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
