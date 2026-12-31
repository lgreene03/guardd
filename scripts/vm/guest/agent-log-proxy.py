#!/usr/bin/env python3
"""A logging proxy in front of an SSH agent, for scripts/vm/agent-probe.sh.

It listens on a Unix socket, relays each connection whole to the agent at
UPSTREAM, and writes one JSON line for each connection, each message and
each close: who connected (LOCAL_PEERPID and the program at that pid, with
its parent), each message's type, and for the extension
session-bind@openssh.com the host key's type and SHA-256 fingerprint, the
session identifier's length and the forwarding flag. For a signature request
it records only whether the data is a sign-in (a userauth request) and its
method. It writes no key, no signature and no data signed. Stand-in keys only.

Usage: agent-log-proxy.py LISTEN UPSTREAM LOG
       agent-log-proxy.py --summary LOG
"""

import base64
import ctypes
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time

SOL_LOCAL = 0
LOCAL_PEERPID = 0x002

NAMES = {
    5: "failure",
    6: "success",
    11: "request_identities",
    12: "identities_answer",
    13: "sign_request",
    14: "sign_response",
    17: "add_identity",
    18: "remove_identity",
    19: "remove_all_identities",
    20: "add_smartcard_key",
    21: "remove_smartcard_key",
    22: "lock",
    23: "unlock",
    25: "add_id_constrained",
    26: "add_smartcard_key_constrained",
    27: "extension",
    28: "extension_failure",
    29: "extension_response",
}

LOCK = threading.Lock()
COUNT = [0]
LIBPROC = ctypes.CDLL("/usr/lib/libproc.dylib")


def log(out, record):
    record["t"] = round(time.time(), 6)
    with LOCK:
        out.write(json.dumps(record, sort_keys=True) + "\n")
        out.flush()


def program(pid):
    buf = ctypes.create_string_buffer(4096)
    n = LIBPROC.proc_pidpath(int(pid), buf, 4096)
    return buf.value.decode(errors="replace") if n > 0 else None


def parent(pid):
    try:
        out = subprocess.run(["/bin/ps", "-o", "ppid=", "-p", str(pid)], capture_output=True, text=True, timeout=5).stdout.strip()
        return int(out) if out else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def take_string(buf, at):
    if at + 4 > len(buf):
        raise ValueError("short")
    (n,) = struct.unpack(">I", buf[at : at + 4])
    if at + 4 + n > len(buf):
        raise ValueError("short")
    return buf[at + 4 : at + 4 + n], at + 4 + n


def fingerprint(blob):
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def key_type(blob):
    try:
        name, _ = take_string(blob, 0)
        return name.decode(errors="replace")
    except ValueError:
        return None


def describe(direction, body):
    kind = body[0] if body else None
    record = {"dir": direction, "type": kind, "name": NAMES.get(kind, "other"), "len": len(body)}
    payload = body[1:]
    try:
        if kind == 27:
            name, at = take_string(payload, 0)
            record["extension"] = name.decode(errors="replace")
            if record["extension"] == "session-bind@openssh.com":
                hostkey, at = take_string(payload, at)
                sid, at = take_string(payload, at)
                _sig, at = take_string(payload, at)
                record["hostkey_type"] = key_type(hostkey)
                record["hostkey_fp"] = fingerprint(hostkey)
                record["sid_len"] = len(sid)
                record["forwarding"] = payload[at] if at < len(payload) else None
        elif kind == 13:
            blob, at = take_string(payload, 0)
            data, at = take_string(payload, at)
            record["key_fp"] = fingerprint(blob)
            try:
                _sid, d = take_string(data, 0)
                if d < len(data) and data[d] == 50:
                    _user, d = take_string(data, d + 1)
                    _service, d = take_string(data, d)
                    method, d = take_string(data, d)
                    record["signs"] = "userauth"
                    record["method"] = method.decode(errors="replace")
                else:
                    record["signs"] = "other"
            except ValueError:
                record["signs"] = "other"
        elif kind == 12:
            (n,) = struct.unpack(">I", payload[:4])
            record["keys"] = n
    except (ValueError, struct.error, IndexError):
        record["parse"] = "short"
    return record


def read_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def pump(src, dst, out, conn, direction):
    try:
        while True:
            head = read_exact(src, 4)
            if head is None:
                break
            (n,) = struct.unpack(">I", head)
            body = read_exact(src, n) if n else b""
            if body is None:
                break
            record = describe(direction, body)
            record["conn"] = conn
            log(out, record)
            dst.sendall(head + body)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def serve(client, upstream, out):
    with LOCK:
        COUNT[0] += 1
        conn = COUNT[0]
    try:
        raw = client.getsockopt(SOL_LOCAL, LOCAL_PEERPID, 4)
        pid = struct.unpack("i", raw)[0]
    except OSError:
        pid = None
    ppid = parent(pid) if pid else None
    log(out, {"event": "open", "conn": conn, "peer_pid": pid, "peer_program": program(pid) if pid else None, "peer_ppid": ppid, "peer_parent_program": program(ppid) if ppid else None})
    agent = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        agent.connect(upstream)
    except OSError as e:
        log(out, {"event": "upstream_failed", "conn": conn, "error": str(e)})
        client.close()
        return
    up = threading.Thread(target=pump, args=(agent, client, out, conn, "agent>client"), daemon=True)
    up.start()
    pump(client, agent, out, conn, "client>agent")
    up.join(timeout=5)
    client.close()
    agent.close()
    log(out, {"event": "close", "conn": conn})


def summarise(path):
    """One line for each connection a log holds, and a count."""
    conns = {}
    order = []
    for line in open(path, encoding="utf-8"):
        r = json.loads(line)
        c = r.get("conn")
        if c is None:
            continue
        if c not in conns:
            conns[c] = {"open": None, "asks": [], "answers": []}
            order.append(c)
        if r.get("event") == "open":
            conns[c]["open"] = r
        elif r.get("dir") == "client>agent":
            ask = r["name"]
            if r.get("extension"):
                ask += " " + r["extension"]
                if "forwarding" in r:
                    ask += " forwarding=%s host=%s" % (r["forwarding"], r.get("hostkey_fp"))
            if r.get("signs"):
                ask += " (%s%s)" % (r["signs"], " " + r["method"] if r.get("method") else "")
            conns[c]["asks"].append(ask)
        elif r.get("dir") == "agent>client":
            answer = r["name"] + ("(%d keys)" % r["keys"] if "keys" in r else "")
            conns[c]["answers"].append(answer)
    for c in order:
        o = conns[c]["open"] or {}
        prog = os.path.basename(o.get("peer_program") or "?")
        par = os.path.basename(o.get("peer_parent_program") or "?")
        print("connection %d from %s (pid %s, parent %s): asks %s; answers %s" % (c, prog, o.get("peer_pid"), par, ", ".join(conns[c]["asks"]) or "nothing", ", ".join(conns[c]["answers"]) or "nothing"))
    print("%d agent connection(s)" % len(order))


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--summary":
        summarise(sys.argv[2])
        return
    if len(sys.argv) != 4:
        sys.exit("usage: agent-log-proxy.py LISTEN UPSTREAM LOG | --summary LOG")
    listen, upstream, path = sys.argv[1:]
    try:
        os.unlink(listen)
    except FileNotFoundError:
        pass
    out = open(path, "a", encoding="utf-8")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(listen)
    os.chmod(listen, 0o600)
    server.listen(16)
    with open(listen + ".pid", "w", encoding="utf-8") as f:
        f.write("%d\n" % os.getpid())
    log(out, {"event": "listening", "listen": listen, "upstream": upstream, "pid": os.getpid()})
    while True:
        client, _ = server.accept()
        threading.Thread(target=serve, args=(client, upstream, out), daemon=True).start()


if __name__ == "__main__":
    main()
