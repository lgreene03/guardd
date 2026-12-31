#!/usr/bin/env python3
"""A probe of the process events connector, read
as guardd-linux subscribes to it (PROC_CN_MCAST_LISTEN, every event, as
crates/linux-client/src/connector.rs asks), for the processes below one
pid, sshd's listener. It records each fork, exec, change of user IDs and
exit of them, with the connector's own time, until SIGTERM, then the change
of account of each process that left root and the times from it to its
first fork and to the exec its child makes. It reads and records only; it
traces nothing. Run as root: python3 -I connector-probe.py ROOT_PID OUT.

The layouts are include/uapi/linux/connector.h and cn_proc.h: the netlink
header, a cn_msg (idx, val, seq, ack, len, flags), then a proc_event (what,
cpu, timestamp_ns, then the event's own data).
"""
import os
import signal
import socket
import struct
import sys

NETLINK_CONNECTOR = 11
CN_IDX_PROC = 1
CN_VAL_PROC = 1
PROC_CN_MCAST_LISTEN = 1
FORK, EXEC, UID, EXIT = 0x1, 0x2, 0x4, 0x80000000

root = int(sys.argv[1])
out = open(sys.argv[2], "w")
tree = {root}
events = []
stop = False


def on_term(*_):
    global stop
    stop = True


signal.signal(signal.SIGTERM, on_term)


def exe(pid):
    try:
        return os.readlink("/proc/%d/exe" % pid)
    except OSError:
        return "?"


s = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_CONNECTOR)
s.bind((os.getpid(), CN_IDX_PROC))
body = struct.pack("=I", PROC_CN_MCAST_LISTEN)
cn = struct.pack("=IIIIHH", CN_IDX_PROC, CN_VAL_PROC, 0, 0, len(body), 0) + body
s.send(struct.pack("=IHHII", 16 + len(cn), 3, 0, 0, os.getpid()) + cn)
s.settimeout(0.5)
print("subscribed", flush=True)
while not stop:
    try:
        data = s.recv(65536)
    except socket.timeout:
        continue
    except InterruptedError:
        continue
    at = 0
    while at + 16 <= len(data):
        ln = struct.unpack_from("=I", data, at)[0]
        if ln < 16 or at + ln > len(data):
            break
        msg = data[at + 16 : at + ln]
        at += (ln + 3) & ~3
        if len(msg) < 20 + 16:
            continue
        ev = msg[20:]
        what, _cpu, ts = struct.unpack_from("=IIQ", ev, 0)
        d = ev[16:]
        if what == FORK and len(d) >= 16:
            ppid, ptgid, cpid, ctgid = struct.unpack_from("=IIII", d, 0)
            if ptgid in tree and cpid == ctgid:
                tree.add(ctgid)
                events.append((ts, "fork", ptgid, "child %d" % ctgid))
        elif what == EXEC and len(d) >= 8:
            pid, tgid = struct.unpack_from("=II", d, 0)
            if tgid in tree:
                events.append((ts, "exec", tgid, exe(tgid)))
        elif what == UID and len(d) >= 16:
            pid, tgid, ruid, euid = struct.unpack_from("=IIII", d, 0)
            if tgid in tree:
                events.append((ts, "uid", tgid, "ruid %d euid %d, %s" % (ruid, euid, exe(tgid))))
        elif what == EXIT and len(d) >= 8:
            pid, tgid = struct.unpack_from("=II", d, 0)
            if tgid in tree and pid == tgid:
                events.append((ts, "exit", tgid, ""))
for ts, kind, pid, more in events:
    out.write("%d %s %d %s\n" % (ts, kind, pid, more))
# Each process that left root: its change of account, and its first fork
# and the exec of that child, after it.
out.write("== intervals\n")
for ts, kind, pid, more in events:
    if kind != "uid" or " euid 0," in more:
        continue
    forks = [e for e in events if e[1] == "fork" and e[2] == pid and e[0] >= ts]
    line = "pid %d left root at %d (%s)" % (pid, ts, more)
    if forks:
        child = int(forks[0][3].split()[1])
        line += "; its first fork %.3f ms later, child %d" % ((forks[0][0] - ts) / 1e6, child)
        execs = [e for e in events if e[1] == "exec" and e[2] == child]
        if execs:
            line += "; that child's exec %.3f ms after the change, %s" % ((execs[0][0] - ts) / 1e6, execs[0][3])
    else:
        line += "; no fork of it seen"
    out.write(line + "\n")
out.close()
