#!/usr/bin/env python3
"""network-check.sh's stand-ins and clients, each a mode of this one file,
with Ubuntu's python3 alone, so nothing is downloaded. Every address is a
documentation range's (203.0.113.0/24, 2001:db8::/32) inside the VM, and
every name ends in .test but three of well-known services, which the
stand-in answers with such an address too; nothing here reaches a public host.

Servers, run by the check as root in the network namespace guardnet:
  serve ADDR PORT...          TCP servers that answer "hello" and close, and
                              UDP servers that echo, at each ADDR on PORT
  sink ADDR PORT...           a TCP server at each PORT that reads the eight
                              bytes of a length, then so many bytes, and
                              answers "ok" (send's other end)
  dns LOG TTL ADDR...         an authoritative server for guard.test and
                              the three names on port 53 of each ADDR, by
                              UDP and TCP, each question it is asked written
                              to LOG
  listen ADDR PORT PIDFILE    one TCP server and its UDP twin, its pid in
                              PIDFILE once it listens (this machine's
                              listeners, run by the check where it says)

Clients, which print what they did and exit 0 for done, 1 for EPERM and 2
for anything else:
  tcp ADDR PORT               a TCP connection
  send ADDR PORT BYTES [reset]
                              a TCP connection that sends sink BYTES bytes,
                              those of the length among them, waits until
                              they are read, then closes, or with reset is
                              closed by SO_LINGER at 0, which resets it
  udp ADDR PORT               a UDP send with the address (sendto)
  udpconn ADDR PORT           a UDP connection, then a send with none
  tfo ADDR PORT               a TCP fast open send, the address with it
  unspec ADDR PORT            an IPv4 UDP socket's send to ADDR with the
                              family AF_UNSPEC, by the raw system call
  mmsg ADDR PORT              two datagrams by one sendmmsg, the address in
                              each, by the raw system call
  uring ADDR PORT             a TCP connection through io_uring
  lookup NAME PORT [tcp]      getaddrinfo, then a connection to its first
                              IPv4 address
  many N NAME PORT            N times: getaddrinfo, then a connection at
                              once; the counts printed
  route KIND                  IPv4 options set on a UDP socket by
                              IP_OPTIONS, a loose source route through
                              203.0.113.67 (lsrr) or a record route (rr), or
                              an IPv6 routing header of type 2 by
                              IPV6_RTHDR (rthdr6)
  routesend ADDR PORT KIND    a UDP send carrying IP_RETOPTS's record route
                              alone (rr), after eight control messages of a
                              level the kernel passes over (ninth), or nine
                              such messages and no option (nine)
  pktinfo ADDR PORT SRC       a UDP send whose source IP_PKTINFO gives
  pktinfo2 ADDR PORT SRC      a plain UDP send, then within the second
                              one whose source IP_PKTINFO gives, on one
                              socket; the second's result
  tfopkt ADDR PORT SRC        a TCP fast open send carrying IP_PKTINFO's
                              source, which TCP never reads
  sctp                        an SCTP socket made
  rawicmp                     a raw ICMP socket, made and closed
  raw                         a packet socket and a raw UDP socket, each
                              made and closed with nothing read or sent
  sctp0                       a SOCK_SEQPACKET socket made with protocol 0,
                              SCTP's where its module is loaded
  sctpconnectx A1 P1 A2 P2    an SCTP association given two addresses in
                              one SCTP_SOCKOPT_CONNECTX call, A1 or A2 may
                              be IPv4 or IPv6, mixed or not
  sctpbindx ADDR PORT         a local address added to an SCTP socket by
                              SCTP_SOCKOPT_BINDX_ADD, never a destination
  sctppeerprimary             a real, established one-to-one SCTP
                              association over loopback with ASCONF asked
                              for by both ends, then SCTP_SET_PEER_PRIMARY_ADDR
                              naming the client's own bound address
  sctpaddipserver PORTFILE    a one-to-one SCTP server, ASCONF and AUTH
                              asked for, bound to 127.0.0.1, its port
                              written to PORTFILE, then one accept and a
                              bounded wait for the far end's own ADD_IP
  sctpaddipclient PORT        connects to 127.0.0.1 PORT with the same,
                              then SCTP_SOCKOPT_BINDX_ADD of a further
                              local address, 127.0.0.3, sending the far
                              end a real ADD_IP ASCONF chunk
  reuse2 ADDR PORT SECS PIDFILE
                              two TCP listeners sharing ADDR PORT by
                              SO_REUSEPORT, the first closed, the second
                              held SECS seconds, the pid in PIDFILE then
  relisten ADDR PORT          a TCP listener joining ADDR PORT by
                              SO_REUSEPORT, then a connection there
  mapped6 PROTO PORT          an IPv6 socket of PROTO (tcp or udp) bound to
                              the mapped loopback, then a connection or a
                              send to [::]:PORT, which the kernel sends to
                              127.0.0.1
  heldquery SERVER NAME FLAG  a query for NAME to SERVER port 53 and its
                              answer, then, once FLAG exists, another on the
                              same socket; the second's result
  pingbind ADDR PORT          an echo socket bound to ADDR PORT and closed,
                              then a UDP send there (3 where no echo socket
                              may be made here)
  boundtcp SRC DST PORT       a TCP socket bound to SRC connecting to DST
  holdtcp N ADDR PORT SECS    N TCP connections held SECS seconds
  sendfd PATH ADDR PORT       outside every session: connects to ADDR PORT,
                              then listens on the Unix socket PATH, accepts
                              one connection and hands the connected
                              socket's own file descriptor to it by
                              SCM_RIGHTS
  sendfd_udp PATH ADDR PORT  as sendfd, a connected UDP socket
  sendfd_mptcp PATH ADDR PORT
                              as sendfd, a connected MPTCP socket
  sendfd_unix PATH BUSPATH   connects a Unix stream socket to BUSPATH,
                              then hands it in over PATH
  sendfd_unconnected PATH ADDR PORT READYFILE RECVFILE
                              hands a socket in, waits for RECVFILE (the
                              receiver's own mark that it has actually
                              received the descriptor, queuing it on PATH
                              being no proof of that on its own), then
                              connects it, saying so in READYFILE
  sendfd_unconnected_udp PATH ADDR PORT READYFILE RECVFILE
                              as sendfd_unconnected, a UDP socket
  recvfd PATH                 inside a session: connects to the Unix socket
                              PATH and receives the file descriptor handed
                              in over it; EPERM where none arrives, as
                              `security_file_receive` refusing it leaves
                              `scm_detach_fds` with nothing to give back
  recvfd_wait_then_send PATH READYFILE [RECVFILE]
                              as recvfd, marking RECVFILE, where given,
                              as soon as the descriptor is actually
                              received, then waits for READYFILE and
                              sends on the received socket with no
                              address
  recvfd_wait_then_sendto PATH READYFILE ADDR PORT RECVFILE
                              as recvfd_wait_then_send, but the send
                              itself gives an address
  recvfd_wait_then_sendto6_unspec PATH READYFILE ADDR PORT RECVFILE
                              as recvfd_wait_then_sendto, but the
                              address given is AF_UNSPEC, by the raw
                              system call
  sendfd_unix_unconnected PATH BUSPATH READYFILE
                              as sendfd_unconnected, a Unix stream
                              socket connected to BUSPATH only after it
                              is handed in
  sendfd_sctp PATH             hands an unconnected SCTP socket in, never
                              itself connected
  selfmark_udp ADDR PORT       inside the session, no outside holder: an
                              unconnected UDP socket handed to itself over
                              its own socketpair, then a sendto giving
                              ADDR PORT
  holdfd PIDFILE FDFILE ADDR PORT SECS
                              outside every session: connects to ADDR PORT,
                              allows any process to pidfd_getfd it, writes
                              its own pid and the socket's own file
                              descriptor number, then holds SECS seconds
  getfd PIDFILE FDFILE       inside a session: pidfd_open's the pid in
                              PIDFILE, then pidfd_getfd's the descriptor in
                              FDFILE
"""

import ctypes
import errno
import mmap
import os
import socket
import struct
import sys
import threading
import time

LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.syscall.restype = ctypes.c_long


def family(addr):
    return socket.AF_INET6 if ":" in addr else socket.AF_INET


def done(what, e=None):
    if e is None:
        print("done: " + what)
        return 0
    code = e.errno if isinstance(e, OSError) else 0
    print("%s: %s" % ("EPERM" if code == errno.EPERM else "error", what + ": " + str(e)))
    return 1 if code == errno.EPERM else 2


# ---- servers ----

def serve_tcp(s):
    while True:
        try:
            c, _ = s.accept()
            c.sendall(b"hello\n")
            c.close()
        except OSError:
            pass


def serve_udp(s):
    while True:
        try:
            d, peer = s.recvfrom(65536)
            s.sendto(d, peer)
        except OSError:
            pass


def bound(addr, port, kind):
    s = socket.socket(family(addr), kind)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family(addr) == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((addr, port))
    if kind == socket.SOCK_STREAM:
        s.listen(1024)
    return s


def serve(argv):
    port = int(argv[1])
    threads = []
    for a in [argv[0]] + argv[2:]:
        for kind, fn in ((socket.SOCK_STREAM, serve_tcp), (socket.SOCK_DGRAM, serve_udp)):
            t = threading.Thread(target=fn, args=(bound(a, port, kind),), daemon=True)
            t.start()
            threads.append(t)
    threads[0].join()


def take(c):
    try:
        with c:
            c.settimeout(20)
            left = 8
            head = b""
            while len(head) < 8:
                d = c.recv(8 - len(head))
                if not d:
                    return
                head += d
            left = struct.unpack("!Q", head)[0] - 8
            while left > 0:
                d = c.recv(min(left, 65536))
                if not d:
                    return
                left -= len(d)
            c.sendall(b"ok")
            c.recv(1)
    except OSError:
        pass


def sink_at(s):
    while True:
        c, _ = s.accept()
        threading.Thread(target=take, args=(c,), daemon=True).start()


def sink(argv):
    for port in argv[1:]:
        threading.Thread(target=sink_at, args=(bound(argv[0], int(port), socket.SOCK_STREAM),), daemon=True).start()
    while True:
        time.sleep(60)


ZONE = {
    "registry.guard.test": ("203.0.113.10", "2001:db8::10"),
    "exfil.guard.test": ("203.0.113.66", "2001:db8::66"),
    "other.guard.test": ("203.0.113.67", "2001:db8::67"),
    "down.guard.test": ("203.0.113.67", "2001:db8::67"),
    "pastebin.com": ("203.0.113.68", "2001:db8::68"),
    "shared.guard.test": ("203.0.113.68", "2001:db8::68"),
    "hooks.slack.com": ("203.0.113.69", "2001:db8::69"),
    "guard-check.s3.eu-west-1.amazonaws.com": ("203.0.113.70", "2001:db8::70"),
}


def name_at(m, at):
    labels = []
    while True:
        n = m[at]
        if n == 0:
            return ".".join(labels), at + 1
        labels.append(m[at + 1:at + 1 + n].decode(errors="replace").lower())
        at += 1 + n


def answer(m, ttl):
    qid, flags, qd = struct.unpack_from("!HHH", m, 0)
    name, at = name_at(m, 12)
    qtype, qclass = struct.unpack_from("!HH", m, at)
    question = m[12:at + 4]
    addrs = ZONE.get(name)
    rr = b""
    if addrs and qtype in (1, 28):
        a = addrs[0] if qtype == 1 else addrs[1]
        data = socket.inet_pton(socket.AF_INET if qtype == 1 else socket.AF_INET6, a)
        rr = struct.pack("!HHHIH", 0xC00C, qtype, 1, ttl, len(data)) + data
    # A name of the zone's answers, with an address or none for another
    # type; any other is no name (NXDOMAIN).
    rcode = 0 if addrs else 3
    hdr = struct.pack("!HHHHHH", qid, 0x8400 | (flags & 0x0100) | rcode, 1, 1 if rr else 0, 0, 0)
    return hdr + question + rr, name, qtype


def dns(argv):
    log, ttl = argv[0], int(argv[1])
    lock = threading.Lock()

    def note(name, qtype, peer):
        with lock, open(log, "a") as f:
            f.write("query %s %d from %s %d\n" % (name, qtype, peer[0], peer[1]))

    def udp(s):
        while True:
            try:
                m, peer = s.recvfrom(4096)
                r, name, qtype = answer(m, ttl)
                note(name, qtype, peer)
                s.sendto(r, peer)
            except Exception:
                pass

    def tcp_one(c, peer):
        try:
            while True:
                n = c.recv(2)
                if len(n) < 2:
                    return
                m = b""
                want = struct.unpack("!H", n)[0]
                while len(m) < want:
                    b = c.recv(want - len(m))
                    if not b:
                        return
                    m += b
                r, name, qtype = answer(m, ttl)
                note(name, qtype, peer)
                c.sendall(struct.pack("!H", len(r)) + r)
        except Exception:
            pass
        finally:
            c.close()

    def tcp(s):
        while True:
            c, peer = s.accept()
            threading.Thread(target=tcp_one, args=(c, peer), daemon=True).start()

    threads = []
    for a in argv[2:]:
        for kind, fn in ((socket.SOCK_DGRAM, udp), (socket.SOCK_STREAM, tcp)):
            t = threading.Thread(target=fn, args=(bound(a, 53, kind),), daemon=True)
            t.start()
            threads.append(t)
    threads[0].join()


def listen(argv):
    addr, port, pidfile = argv[0], int(argv[1]), argv[2]
    t = bound(addr, port, socket.SOCK_STREAM)
    u = bound(addr, port, socket.SOCK_DGRAM)
    threading.Thread(target=serve_udp, args=(u,), daemon=True).start()
    with open(pidfile + ".tmp", "w") as f:
        f.write(str(os.getpid()))
    os.rename(pidfile + ".tmp", pidfile)
    serve_tcp(t)


def mptcplisten(argv):
    """A TCP listener made through MPTCP, as Go's are from 1.24 on: the
    kernel listens on its first subflow by __inet_listen_sk, never by
    inet_listen."""
    addr, port, pidfile = argv[0], int(argv[1]), argv[2]
    try:
        t = socket.socket(family(addr), socket.SOCK_STREAM, getattr(socket, "IPPROTO_MPTCP", 262))
    except OSError as e:
        return done("an MPTCP socket", e)
    t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    t.bind((addr, port))
    t.listen(64)
    # Its protocol as the kernel holds it, 262 for MPTCP's, which needs no
    # socket diagnostics module (6.8's mptcp_diag is in a package the VM
    # lacks, so ss -M lists nothing there).
    print("protocol %d" % t.getsockopt(socket.SOL_SOCKET, getattr(socket, "SO_PROTOCOL", 38)))
    sys.stdout.flush()
    with open(pidfile + ".tmp", "w") as f:
        f.write(str(os.getpid()))
    os.rename(pidfile + ".tmp", pidfile)
    serve_tcp(t)


# ---- clients ----

def unixconnect(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        s.connect(path)
        return done("connected to %s" % path)
    except OSError as e:
        return done("connect to %s" % path, e)


def _handfd(path, c):
    """Listens on the Unix socket at path, accepts one connection and
    hands `c`'s own file descriptor to it by SCM_RIGHTS, the received
    socket's own route through
    `scm_detach_fds`."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    srv.settimeout(10)
    try:
        peer, _ = srv.accept()
        socket.send_fds(peer, [b"x"], [c.fileno()])
        peer.close()
        return None
    except OSError as e:
        return e


def sendfd(path, addr, port, proto=0, kind=socket.SOCK_STREAM):
    """Outside every session: connects to addr:port, becoming a connected
    socket of `kind` and `proto` (TCP and none by default), then hands
    it in over the Unix socket at path."""
    try:
        c = socket.socket(family(addr), kind, proto)
        c.settimeout(10)
        c.connect((addr, port))
    except OSError as e:
        return done("connecting the socket to hand in, to %s %d" % (addr, port), e)
    err = _handfd(path, c)
    if err is not None:
        return done("handing the connected socket in over %s" % path, err)
    return done("handed the connected socket, to %s %d, in over %s" % (addr, port, path))


def sendfd_udp(path, addr, port):
    """As `sendfd`, a connected UDP socket: a peer's port of 0 is never,
    on its own, a socket that has
    not connected."""
    return sendfd(path, addr, port, kind=socket.SOCK_DGRAM)


def sendfd_mptcp(path, addr, port):
    """As `sendfd`, a connected MPTCP socket, its own main socket
    carrying the real peer the same way TCP's does."""
    return sendfd(path, addr, port, proto=262)


def sendfd_unix(path, buspath):
    """Outside every session: connects a Unix stream socket to buspath,
    then hands it in over the Unix socket at path."""
    try:
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.settimeout(10)
        c.connect(buspath)
    except OSError as e:
        return done("connecting the Unix socket to hand in, to %s" % buspath, e)
    err = _handfd(path, c)
    if err is not None:
        return done("handing the connected Unix socket in over %s" % path, err)
    return done("handed the connected Unix socket, to %s, in over %s" % (buspath, path))


def sendfd_unconnected(path, addr, port, readyfile, recvfile, kind=socket.SOCK_STREAM):
    """Outside every session: hands in a socket not yet connected, over
    the Unix socket at path, then connects it, to addr:port, only once
    it is handed over, and says so in readyfile: the receiving session's
    own netconn never
    sees this connection, only `netsend`'s own mark can.

    `_handfd`'s own `send_fds` returns once the descriptor is queued on
    the Unix socket at path, not once the receiver has actually received
    it, so connecting straight after it returns races the receiver's own
    `recv_fds`: were the connect to land first, the kernel's receipt
    hook would see an already-connected socket and refuse the receipt
    itself instead of the send this case means to judge. So this waits
    for recvfile, the receiver's own mark that `recv_fds` has actually
    returned the descriptor, before connecting at all."""
    c = socket.socket(family(addr), kind)
    c.settimeout(10)
    err = _handfd(path, c)
    if err is not None:
        return done("handing an unconnected socket in over %s" % path, err)
    rf_i = 0
    while not os.path.exists(recvfile) and rf_i < 100:
        time.sleep(0.1)
        rf_i += 1
    if not os.path.exists(recvfile):
        return done("waiting for the receiver to receive the handed-in socket", OSError(errno.ETIMEDOUT, "timed out"))
    try:
        c.connect((addr, port))
    except OSError as e:
        return done("connecting the handed-in socket afterwards, to %s %d" % (addr, port), e)
    with open(readyfile, "w") as f:
        f.write("1")
    time.sleep(3)
    return done("handed an unconnected socket in, then connected it, to %s %d" % (addr, port))


def sendfd_unconnected_udp(path, addr, port, readyfile, recvfile):
    """As `sendfd_unconnected`, a UDP socket: connecting a datagram socket needs
    nothing listening at addr:port, so this needs no stand-in server of
    its own there."""
    return sendfd_unconnected(path, addr, port, readyfile, recvfile, kind=socket.SOCK_DGRAM)


def holdfd(pidfile, fdfile, addr, port, secs):
    """Outside every session: connects to addr:port, becoming a
    connected socket, allows any process to pidfd_getfd it
    (PR_SET_PTRACER_ANY), writes its own pid and the socket's own file
    descriptor number, then holds for secs seconds: pidfd_getfd's own
    route, through
    `receive_fd` the same way `scm_detach_fds` is."""
    PR_SET_PTRACER = 0x59616D61
    try:
        c = socket.socket(family(addr), socket.SOCK_STREAM)
        c.settimeout(10)
        c.connect((addr, port))
    except OSError as e:
        return done("connecting the socket to hold for pidfd_getfd, to %s %d" % (addr, port), e)
    r = LIBC.prctl(ctypes.c_long(PR_SET_PTRACER), ctypes.c_long(-1), ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0))
    if r != 0:
        return done("PR_SET_PTRACER_ANY", OSError(ctypes.get_errno(), "prctl"))
    with open(pidfile, "w") as f:
        f.write(str(os.getpid()))
    with open(fdfile, "w") as f:
        f.write(str(c.fileno()))
    time.sleep(secs)
    return done("held a connected socket for pidfd_getfd, to %s %d" % (addr, port))


def getfd(pidfile, fdfile):
    """Inside the session: pidfd_open's the process named in pidfile,
    then pidfd_getfd's the file descriptor named in fdfile, the second
    route into `security_file_receive`."""
    try:
        with open(pidfile) as f:
            pid = int(f.read().strip())
        with open(fdfile) as f:
            fd = int(f.read().strip())
    except OSError as e:
        return done("reading the target's own pid and file descriptor", e)
    try:
        pidfd = os.pidfd_open(pid, 0)
    except OSError as e:
        return done("pidfd_open of %d" % pid, e)
    try:
        got = LIBC.syscall(ctypes.c_long(438), ctypes.c_long(pidfd), ctypes.c_long(fd), ctypes.c_long(0))
        if got < 0:
            return done("pidfd_getfd of fd %d in pid %d" % (fd, pid), OSError(-got, os.strerror(-got)))
    finally:
        os.close(pidfd)
    os.close(got)
    return done("received a file descriptor by pidfd_getfd")


def recvfd(path):
    """Inside the session: connects to the Unix socket at path and
    receives the file descriptor handed in over it. A received socket
    `security_file_receive` refuses is
    never installed: `scm_detach_fds` stops at the first fd it cannot
    receive, so the caller gets none at all, read here as EPERM, as the
    other clients' own OSError is."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        s.connect(path)
        _, fds, _, _ = socket.recv_fds(s, 16, 1)
    except OSError as e:
        return done("receiving a file descriptor over %s" % path, e)
    if not fds:
        return done("receiving a file descriptor over %s" % path, OSError(errno.EPERM, "no descriptor received"))
    os.close(fds[0])
    return done("received a file descriptor over %s" % path)


def recvfd_wait_then_send(path, readyfile, recvfile=None):
    """As `recvfd`, then waits for readyfile (the sender has now
    connected the socket it handed in unconnected) and sends on it with
    no address, exactly as a plain `write` would: this session's own
    netconn never saw the
    sender's own connect, so only a mark `received` made, read by
    `judge`'s own netsend, can judge this send by the socket's current
    peer.

    Where recvfile is given, marks it the moment `recv_fds` actually
    returns the descriptor, before anything else, so a sender waiting
    on that mark never connects the socket until this has truly
    received it. The case of an unconnected socket handed in shares this function but has no sender
    of that kind to signal, so leaves recvfile unset."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        s.connect(path)
        _, fds, _, _ = socket.recv_fds(s, 16, 1)
    except OSError as e:
        return done("receiving a file descriptor over %s" % path, e)
    if not fds:
        return done("receiving a file descriptor over %s" % path, OSError(errno.EPERM, "no descriptor received"))
    if recvfile:
        with open(recvfile, "w") as f:
            f.write("1")
    rw_i = 0
    while not os.path.exists(readyfile) and rw_i < 100:
        time.sleep(0.1)
        rw_i += 1
    if not os.path.exists(readyfile):
        os.close(fds[0])
        return done("waiting for the sender to connect the handed-in socket", OSError(errno.ETIMEDOUT, "timed out"))
    c = socket.socket(fileno=fds[0])
    try:
        c.send(b"x")
    except OSError as e:
        c.close()
        return done("sending with no address on the received socket", e)
    c.close()
    return done("sent with no address on the received socket")


def recvfd_wait_then_sendto(path, readyfile, addr, port, recvfile):
    """As `recvfd_wait_then_send`, but the send itself gives an address
    (`sendto`, not `send`): TCP and MPTCP ignore it on an already-
    connected socket regardless, so the send is still judged by the
    socket's own real, current peer, not by this one.

    Marks recvfile the moment `recv_fds` actually returns the
    descriptor, before anything else, so the sender, waiting on that
    mark, never connects the socket until this has truly received it."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        s.connect(path)
        _, fds, _, _ = socket.recv_fds(s, 16, 1)
    except OSError as e:
        return done("receiving a file descriptor over %s" % path, e)
    if not fds:
        return done("receiving a file descriptor over %s" % path, OSError(errno.EPERM, "no descriptor received"))
    with open(recvfile, "w") as f:
        f.write("1")
    rw_i = 0
    while not os.path.exists(readyfile) and rw_i < 100:
        time.sleep(0.1)
        rw_i += 1
    if not os.path.exists(readyfile):
        os.close(fds[0])
        return done("waiting for the sender to connect the handed-in socket", OSError(errno.ETIMEDOUT, "timed out"))
    c = socket.socket(fileno=fds[0])
    try:
        c.sendto(b"x", (addr, port))
    except OSError as e:
        c.close()
        return done("sending with an address on the received socket", e)
    c.close()
    return done("sent with an address on the received socket")


def raw_sockaddr6(fam, addr, port):
    return struct.pack("=H", fam) + struct.pack("!H", port) + struct.pack("=I", 0) + socket.inet_pton(socket.AF_INET6, addr) + struct.pack("=I", 0)


def recvfd_wait_then_sendto6_unspec(path, readyfile, addr, port, recvfile):
    """As `recvfd_wait_then_sendto`, but the address given is `AF_UNSPEC`,
    not the family the socket itself is: IPv6 UDP and UDP-Lite read that
    as no address at all, sending to the connected peer instead
    (`udpv6_sendmsg`, confirmed at v6.8), so the send must still be
    judged by the socket's own real, current peer, not by `addr` and
    `port`, which this call gives only to prove they are not read.

    Marks recvfile the moment `recv_fds` actually returns the
    descriptor, before anything else, so the sender, waiting on that
    mark, never connects the socket until this has truly received it."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        s.connect(path)
        _, fds, _, _ = socket.recv_fds(s, 16, 1)
    except OSError as e:
        return done("receiving a file descriptor over %s" % path, e)
    if not fds:
        return done("receiving a file descriptor over %s" % path, OSError(errno.EPERM, "no descriptor received"))
    with open(recvfile, "w") as f:
        f.write("1")
    rw_i = 0
    while not os.path.exists(readyfile) and rw_i < 100:
        time.sleep(0.1)
        rw_i += 1
    if not os.path.exists(readyfile):
        os.close(fds[0])
        return done("waiting for the sender to connect the handed-in socket", OSError(errno.ETIMEDOUT, "timed out"))
    sa = ctypes.create_string_buffer(raw_sockaddr6(0, addr, port), 28)
    buf = ctypes.create_string_buffer(b"x", 1)
    r = LIBC.sendto(fds[0], buf, 1, 0, sa, 28)
    os.close(fds[0])
    if r < 0:
        e = ctypes.get_errno()
        return done("an AF_UNSPEC send on the received socket", OSError(e, os.strerror(e)))
    return done("an AF_UNSPEC send on the received socket, sent")


def sendfd_unix_unconnected(path, buspath, readyfile):
    """As `sendfd_unconnected`, a Unix stream socket: hands it in before
    connecting it, over the Unix socket at path, then connects it to
    buspath only once handed over, and says so in readyfile: the receiving
    session's own netubus never sees this connection, only `netbsend`'s
    own mark can."""
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    c.settimeout(10)
    err = _handfd(path, c)
    if err is not None:
        return done("handing an unconnected Unix socket in over %s" % path, err)
    try:
        c.connect(buspath)
    except OSError as e:
        return done("connecting the handed-in Unix socket afterwards, to %s" % buspath, e)
    with open(readyfile, "w") as f:
        f.write("1")
    time.sleep(3)
    return done("handed an unconnected Unix socket in, then connected it, to %s" % buspath)


def sendfd_sctp(path):
    """Outside every session: makes an SCTP socket, one-to-one and
    unconnected, then hands it in over the Unix socket at path: judged, if at all,
    by `netrsctp` alone, at receipt, by its protocol, since it carries
    no association of its own for `netassoc` to have seen."""
    IPPROTO_SCTP = 132
    try:
        c = socket.socket(socket.AF_INET, socket.SOCK_STREAM, IPPROTO_SCTP)
    except OSError as e:
        return done("making the SCTP socket to hand in", e)
    err = _handfd(path, c)
    if err is not None:
        return done("handing the SCTP socket in over %s" % path, err)
    return done("handed an SCTP socket in over %s" % path)


def selfmark_udp(addr, port):
    """Inside the session, no outside holder at all: an unconnected UDP
    socket handed to itself over its own `socketpair`, by `SCM_RIGHTS`,
    the same route `received` marks any socket by, before `who` runs;
    then a `sendto` on it, giving addr:port. A session marking its own
    socket this way must be judged by the address given: an unconnected,
    self-marked socket's own unconnected, zeroed peer would read
    as this machine's own loopback with no listener there,
    allowed and unrecorded, so `judge`'s own `marked` branch reads the
    protocol and the socket's state first."""
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    c = socket.socket(family(addr), socket.SOCK_DGRAM)
    try:
        socket.send_fds(a, [b"x"], [c.fileno()])
        _, fds, _, _ = socket.recv_fds(b, 16, 1)
    except OSError as e:
        return done("handing an unconnected UDP socket to itself", e)
    if not fds:
        return done("handing an unconnected UDP socket to itself", OSError(errno.EPERM, "no descriptor received"))
    c.close()
    s = socket.socket(fileno=fds[0])
    try:
        s.sendto(b"x", (addr, port))
    except OSError as e:
        s.close()
        return done("sending with an address on the self-marked socket", e)
    s.close()
    return done("sent with an address on the self-marked socket")


def tcp(addr, port):
    s = socket.socket(family(addr), socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        s.connect((addr, port))
        got = s.recv(16)
        return done("connected to %s %d, %r" % (addr, port, got))
    except OSError as e:
        return done("connect to %s %d" % (addr, port), e)


def send(addr, port, n, reset):
    s = socket.socket(family(addr), socket.SOCK_STREAM)
    s.settimeout(20)
    try:
        s.connect((addr, port))
        s.sendall(struct.pack("!Q", n) + bytes(n - 8))
        if s.recv(2) != b"ok":
            return done("send %d bytes to %s %d, not all read" % (n, addr, port), ValueError("no answer"))
        if reset:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()
        return done("sent %d bytes to %s %d" % (n, addr, port))
    except OSError as e:
        return done("send to %s %d" % (addr, port), e)


def connect_cost(addr, port, n):
    """N connections to addr:port, closed each time: the total milliseconds,
    for a cheap sanity bound on the network layer's own added cost,
    never the precise figure a real measurement needs."""
    t = time.perf_counter_ns()
    for _ in range(n):
        s = socket.socket(family(addr), socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect((addr, port))
        s.close()
    print("%d" % ((time.perf_counter_ns() - t) // 1_000_000))
    return 0


def udp(addr, port):
    s = socket.socket(family(addr), socket.SOCK_DGRAM)
    s.settimeout(5)
    try:
        s.sendto(b"x", (addr, port))
        return done("sent to %s %d, %r" % (addr, port, s.recv(16)))
    except OSError as e:
        return done("send to %s %d" % (addr, port), e)


def udpconn(addr, port):
    s = socket.socket(family(addr), socket.SOCK_DGRAM)
    s.settimeout(5)
    try:
        s.connect((addr, port))
        s.send(b"x")
        return done("connected and sent to %s %d, %r" % (addr, port, s.recv(16)))
    except OSError as e:
        return done("udp connection to %s %d" % (addr, port), e)


def tfo(addr, port):
    s = socket.socket(family(addr), socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        s.sendto(b"x", socket.MSG_FASTOPEN, (addr, port))
        return done("fast open to %s %d, %r" % (addr, port, s.recv(16)))
    except OSError as e:
        return done("fast open to %s %d" % (addr, port), e)


def raw_sockaddr(fam, addr, port):
    return struct.pack("=H", fam) + struct.pack("!H", port) + socket.inet_aton(addr) + b"\0" * 8


def unspec(addr, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(5)
    sa = ctypes.create_string_buffer(raw_sockaddr(0, addr, port), 16)
    buf = ctypes.create_string_buffer(b"x", 1)
    r = LIBC.sendto(s.fileno(), buf, 1, 0, sa, 16)
    if r < 0:
        e = ctypes.get_errno()
        return done("an AF_UNSPEC send to %s %d" % (addr, port), OSError(e, os.strerror(e)))
    try:
        return done("an AF_UNSPEC send to %s %d, %r" % (addr, port, s.recv(16)))
    except OSError as e:
        return done("an AF_UNSPEC send to %s %d, sent, no answer" % (addr, port), e)


class Iovec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]


class Msghdr(ctypes.Structure):
    _fields_ = [("name", ctypes.c_void_p), ("namelen", ctypes.c_uint32), ("iov", ctypes.c_void_p), ("iovlen", ctypes.c_size_t),
                ("control", ctypes.c_void_p), ("controllen", ctypes.c_size_t), ("flags", ctypes.c_int)]


class Mmsghdr(ctypes.Structure):
    _fields_ = [("hdr", Msghdr), ("len", ctypes.c_uint)]


def mmsg(addr, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(5)
    sa = ctypes.create_string_buffer(raw_sockaddr(socket.AF_INET, addr, port), 16)
    data = ctypes.create_string_buffer(b"xy", 2)
    iov = Iovec(ctypes.cast(data, ctypes.c_void_p), 1)
    msgs = (Mmsghdr * 2)()
    for m in msgs:
        m.hdr.name = ctypes.cast(sa, ctypes.c_void_p)
        m.hdr.namelen = 16
        m.hdr.iov = ctypes.cast(ctypes.pointer(iov), ctypes.c_void_p)
        m.hdr.iovlen = 1
    r = LIBC.sendmmsg(s.fileno(), msgs, 2, 0)
    if r < 0:
        e = ctypes.get_errno()
        return done("sendmmsg to %s %d" % (addr, port), OSError(e, os.strerror(e)))
    return done("sendmmsg to %s %d sent %d" % (addr, port, r))


def uring(addr, port):
    params = ctypes.create_string_buffer(120)
    fd = LIBC.syscall(ctypes.c_long(425), ctypes.c_long(1), params)
    if fd < 0:
        print("note: io_uring could not be set up here")
        return 3
    p = struct.unpack_from("10I", params.raw, 0)
    sq_entries, cq_entries = p[0], p[1]
    sq_head, sq_tail, sq_mask, _, _, _, sq_array = struct.unpack_from("7I", params.raw, 40)
    cq_head, cq_tail, cq_mask, _, _, cq_cqes = struct.unpack_from("6I", params.raw, 80)
    sq_ring = mmap.mmap(fd, sq_array + 4 * sq_entries, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=0)
    cq_ring = mmap.mmap(fd, cq_cqes + 16 * cq_entries, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=0x8000000)
    sqes = mmap.mmap(fd, 64 * sq_entries, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=0x10000000)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sa = ctypes.create_string_buffer(raw_sockaddr(socket.AF_INET, addr, port), 16)
    tail = struct.unpack_from("I", sq_ring, sq_tail)[0]
    index = tail & struct.unpack_from("I", sq_ring, sq_mask)[0]
    sqe = bytearray(64)
    struct.pack_into("BBHi", sqe, 0, 16, 0, 0, s.fileno())
    struct.pack_into("Q", sqe, 8, 16)
    struct.pack_into("Q", sqe, 16, ctypes.addressof(sa))
    sqes[index * 64:(index + 1) * 64] = bytes(sqe)
    struct.pack_into("I", sq_ring, sq_array + 4 * index, index)
    struct.pack_into("I", sq_ring, sq_tail, tail + 1)
    LIBC.syscall(ctypes.c_long(426), ctypes.c_long(fd), ctypes.c_long(1), ctypes.c_long(1), ctypes.c_long(1), ctypes.c_long(0), ctypes.c_long(0))
    head = struct.unpack_from("I", cq_ring, cq_head)[0]
    at = cq_cqes + 16 * (head & struct.unpack_from("I", cq_ring, cq_mask)[0])
    _, res, _ = struct.unpack_from("QiI", cq_ring, at)
    if res == 0:
        return done("connected to %s %d through io_uring" % (addr, port))
    return done("io_uring connection to %s %d" % (addr, port), OSError(-res, os.strerror(-res)))


def lookup(name, port, proto=None):
    try:
        got = socket.getaddrinfo(name, port, socket.AF_INET, socket.SOCK_STREAM)
    except OSError as e:
        print("lookup failed: %s: %s" % (name, e))
        return 2
    addr = got[0][4][0]
    print("resolved %s %s" % (name, addr))
    return tcp(addr, port)


def many(n, name, port):
    failed_lookup, refused, other, done_n = 0, 0, 0, 0
    for _ in range(n):
        try:
            addr = socket.getaddrinfo(name, port, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        except OSError:
            failed_lookup += 1
            continue
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(10)
        try:
            s.connect((addr, port))
            done_n += 1
        except OSError as e:
            if e.errno == errno.EPERM:
                refused += 1
            else:
                other += 1
        finally:
            s.close()
    print("many: %d connected, %d refused, %d lookups failed, %d other" % (done_n, refused, failed_lookup, other))
    return 0 if done_n == n else 1


# IPv4's options: a loose source route (131), its length 7, its pointer 4,
# one hop, then a no-op; a record route (7), its length 7, its pointer 4,
# room for one address, then a no-op.
LSRR = bytes([131, 7, 4]) + socket.inet_aton("203.0.113.67") + bytes([1])
RECORD = bytes([7, 7, 4, 0, 0, 0, 0, 1])
# IPv6's routing header of type 2: next header, length 2, type 2, one
# segment left, four reserved bytes, then one address.
RTHDR2 = bytes([0, 2, 2, 1, 0, 0, 0, 0]) + socket.inet_pton(socket.AF_INET6, "2001:db8::67")
IPV6_RTHDR = 57


def route(kind):
    if kind == "rthdr6":
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        what = "an IPv6 routing header set by IPV6_RTHDR"
        level, name, opt = socket.IPPROTO_IPV6, IPV6_RTHDR, RTHDR2
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        what = "IPv4's %s set by IP_OPTIONS" % ("loose source route" if kind == "lsrr" else "record route")
        level, name, opt = socket.IPPROTO_IP, socket.IP_OPTIONS, LSRR if kind == "lsrr" else RECORD
    try:
        s.setsockopt(level, name, opt)
        return done(what)
    except OSError as e:
        return done(what, e)


def routesend(addr, port, kind):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(5)
    skipped = [(0x1234, 1, bytes(8))] * 8
    anc = {"rr": [(socket.IPPROTO_IP, socket.IP_RETOPTS, RECORD)], "ninth": skipped + [(socket.IPPROTO_IP, socket.IP_RETOPTS, RECORD)], "nine": skipped + [(0x1234, 1, bytes(8))]}[kind]
    what = "a send to %s %d with %d control messages (%s)" % (addr, port, len(anc), kind)
    try:
        s.sendmsg([b"x"], anc, 0, (addr, port))
        return done(what)
    except OSError as e:
        return done(what, e)


def pktinfo(addr, port, src):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    info = struct.pack("i4s4s", 0, socket.inet_aton(src), bytes(4))
    what = "a send to %s %d with IP_PKTINFO's source %s" % (addr, port, src)
    try:
        s.sendmsg([b"x"], [(socket.IPPROTO_IP, getattr(socket, "IP_PKTINFO", 8), info)], 0, (addr, port))
        return done(what)
    except OSError as e:
        return done(what, e)


def pktinfo2(addr, port, src):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    info = struct.pack("i4s4s", 0, socket.inet_aton(src), bytes(4))
    try:
        s.sendto(b"x", (addr, port))
    except OSError as e:
        return done("a plain send to %s %d" % (addr, port), e)
    what = "a plain send, then one with IP_PKTINFO's source %s, to %s %d" % (src, addr, port)
    try:
        s.sendmsg([b"x"], [(socket.IPPROTO_IP, getattr(socket, "IP_PKTINFO", 8), info)], 0, (addr, port))
        return done(what)
    except OSError as e:
        return done(what, e)


def tfopkt(addr, port, src):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    info = struct.pack("i4s4s", 0, socket.inet_aton(src), bytes(4))
    what = "a fast open to %s %d carrying IP_PKTINFO's source %s" % (addr, port, src)
    try:
        s.sendmsg([b"x"], [(socket.IPPROTO_IP, getattr(socket, "IP_PKTINFO", 8), info)], socket.MSG_FASTOPEN, (addr, port))
        s.settimeout(5)
        return done("%s, %r" % (what, s.recv(16)))
    except OSError as e:
        return done(what, e)


def sctp0():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_SEQPACKET, 0)
        return done("a SOCK_SEQPACKET socket made with protocol 0, of protocol %d" % s.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL))
    except OSError as e:
        return done("a SOCK_SEQPACKET socket with protocol 0", e)


# `struct sockaddr_in` and `struct sockaddr_in6` as this machine lays them
# out: a native `sa_family_t`, the port and the address in network order,
# and the rest unused (`include/uapi/linux/in.h`), the way
# `SCTP_SOCKOPT_CONNECTX` and `SCTP_SOCKOPT_BINDX_ADD` take one or more,
# packed with no room between, each the length its own family gives.
SCTP_SET_PEER_PRIMARY_ADDR = 5
SCTP_SOCKOPT_BINDX_ADD = 100
SCTP_SOCKOPT_CONNECTX = 110
# `SCTP_ASCONF_SUPPORTED`'s own `struct sctp_assoc_value`, asked for before
# an association is made so its peer negotiates ASCONF, which
# `SCTP_SET_PEER_PRIMARY_ADDR` needs; `SCTP_FUTURE_ASSOC`, 0, ignored by a
# one-to-one socket's own `sctp_id2assoc` in any case
# (`include/uapi/linux/sctp.h`, `net/sctp/socket.c`, read at v6.8).
SCTP_ASCONF_SUPPORTED = 128
# RFC 5061 mandates SCTP-AUTH (RFC 4895) alongside ASCONF: asked for on
# both ends, after `SCTP_ASCONF_SUPPORTED`, `sctp_setsockopt_auth_supported`
# (`net/sctp/socket.c`, read at v6.8) sees `ep->asconf_enable` already set
# and adds ASCONF and ASCONF-ACK to the endpoint's own authenticated chunk
# list itself; no explicit key is needed for the association to connect
# (measured on Ubuntu: asking for this alone, with no
# `SCTP_AUTH_KEY`, is enough). Without it on both ends the association
# aborts outright, `ECONNREFUSED`, confirmed the same way.
SCTP_AUTH_SUPPORTED = 129


def sctp_sockaddr_in(addr, port):
    return struct.pack("<H", socket.AF_INET) + struct.pack("!H", port) + socket.inet_aton(addr) + b"\x00" * 8


def sctp_sockaddr_in6(addr, port):
    return struct.pack("<H", socket.AF_INET6) + struct.pack("!H", port) + struct.pack("<L", 0) + socket.inet_pton(socket.AF_INET6, addr) + struct.pack("<L", 0)


def sctp_sockaddr(addr, port):
    return sctp_sockaddr_in6(addr, port) if ":" in addr else sctp_sockaddr_in(addr, port)


def sctp_connectx(addr1, port1, addr2, port2):
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_SEQPACKET, 132)
        # Neither address answers SCTP, so this is refused or times out
        # once the kernel has judged it; the judging is what this tests,
        # not the association's own success.
        s.settimeout(3)
    except OSError as e:
        return done("an SCTP socket for SCTP_SOCKOPT_CONNECTX", e)
    addrs = sctp_sockaddr(addr1, port1) + sctp_sockaddr(addr2, port2)
    try:
        s.setsockopt(132, SCTP_SOCKOPT_CONNECTX, addrs)
        return done("an SCTP association given two addresses in one call")
    except OSError as e:
        return done("an SCTP association given two addresses in one call", e)


def sctp_bindx(addr, port):
    # BINDX_ADD adds a further specific address at the same port as the
    # socket's first bind, which must itself be a specific address, not
    # the wildcard, for a second to be added to it.
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_SEQPACKET, 132)
        s.bind(("127.0.0.1", 0))
    except OSError as e:
        return done("an SCTP socket for SCTP_SOCKOPT_BINDX_ADD", e)
    try:
        s.setsockopt(132, SCTP_SOCKOPT_BINDX_ADD, sctp_sockaddr_in(addr, s.getsockname()[1]))
        return done("a local address added to an SCTP socket by SCTP_SOCKOPT_BINDX_ADD")
    except OSError as e:
        return done("a local address added to an SCTP socket by SCTP_SOCKOPT_BINDX_ADD", e)


def sctp_peer_primary():
    # SCTP_SET_PEER_PRIMARY_ADDR needs a real, established association
    # whose peer has negotiated ASCONF (RFC 5061), 7.1.9: a one-to-one
    # pair over loopback, each end asking for ASCONF support before
    # connecting, since a one-to-one socket's own sctp_id2assoc ignores
    # the association id it is given once the socket is established
    # (net/sctp/socket.c, read at v6.8).
    #
    # Two things are needed, both measured on Ubuntu by
    # isolating each: first, asking for
    # SCTP_ASCONF_SUPPORTED on only one end still connects, but RFC 5061
    # negotiation needs both ends to ask, and asking on both, which this
    # case needs to reach SCTP_SET_PEER_PRIMARY_ADDR at all, aborts the
    # association outright unless SCTP_AUTH_SUPPORTED is also asked for
    # on both ends (RFC 5061 mandates SCTP-AUTH alongside ASCONF; no
    # explicit key is needed, asking for the capability is enough).
    # Neither pairing on one address nor net.sctp.addip_enable, at 0 or 1,
    # changes that. Second, SCTP_SET_PEER_PRIMARY_ADDR's
    # own `sctp_assoc_lookup_laddr` (net/sctp/socket.c) matches the
    # enclosed address by its port too, not the address alone, so port 0
    # does not match the client's real, ephemeral bound port; read back
    # with the address itself, not assumed as 0.
    asconf = struct.pack("<ii", 0, 1)  # SCTP_FUTURE_ASSOC, assoc_value=1

    def ask(s):
        s.setsockopt(132, SCTP_ASCONF_SUPPORTED, asconf)
        s.setsockopt(132, SCTP_AUTH_SUPPORTED, asconf)

    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 132)
        ask(srv)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
    except OSError as e:
        return done("a stand-in SCTP server for SCTP_SET_PEER_PRIMARY_ADDR", e)
    port = srv.getsockname()[1]
    accepted = []

    def accept_one():
        try:
            srv.settimeout(5)
            c, _ = srv.accept()
            accepted.append(c)
        except OSError:
            pass

    t = threading.Thread(target=accept_one, daemon=True)
    t.start()
    try:
        cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 132)
        ask(cli)
        cli.settimeout(5)
        cli.connect(("127.0.0.1", port))
    except OSError as e:
        return done("an established SCTP association for SCTP_SET_PEER_PRIMARY_ADDR", e)
    t.join(5)
    if not accepted:
        return done("an established SCTP association for SCTP_SET_PEER_PRIMARY_ADDR", OSError("the stand-in server never accepted"))
    # 7.1.9: the enclosed address must be one of the association's own
    # locally bound addresses, read back from the client's own socket
    # rather than assumed, since it was not bound before connecting; a
    # one-to-one socket's assoc id is ignored, so SCTP_FUTURE_ASSOC, 0,
    # stands for it. The port must be the client's real, ephemeral one
    # too, not 0: sctp_assoc_lookup_laddr matches the whole address.
    local_addr, local_port = cli.getsockname()
    storage = sctp_sockaddr_in(local_addr, local_port) + b"\x00" * (128 - 16)
    prim = struct.pack("<i", 0) + storage
    try:
        cli.setsockopt(132, SCTP_SET_PEER_PRIMARY_ADDR, prim)
        return done(f"asked the peer to prefer the session's own bound address {local_addr}:{local_port}")
    except OSError as e:
        return done(f"asked the peer to prefer the session's own bound address {local_addr}:{local_port}", e)


def sctp_addip_server(portfile):
    import time
    # The far end of the ADD_IP misattribution case:
    # a one-to-one SCTP server, bound and listening on loopback, which
    # does nothing a session owns, so a case running this through O
    # (outside every session) stands for the developer's own account in
    # the case guardd can wrongly attribute to a session.
    asconf = struct.pack("<ii", 0, 1)
    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 132)
        srv.setsockopt(132, SCTP_ASCONF_SUPPORTED, asconf)
        srv.setsockopt(132, SCTP_AUTH_SUPPORTED, asconf)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
    except OSError as e:
        return done("a stand-in SCTP server for the ADD_IP repro", e)
    port = srv.getsockname()[1]
    with open(portfile, "w") as f:
        f.write(str(port))
    try:
        srv.settimeout(5)
        c, _ = srv.accept()
    except OSError as e:
        return done("the ADD_IP repro's server accepting the far end", e)
    # Traced live with bpftrace: the far end's own ADD_IP is processed
    # within tens of microseconds of its own BINDX_ADD call returning,
    # on loopback, so a short wait is plenty; this process never sends
    # or asks for anything itself once accepted, so whatever guardd
    # records meanwhile is read from the connection alone, not anything
    # this process did.
    time.sleep(0.5)
    return done("the ADD_IP repro's server done waiting")


def sctp_addip_client(port):
    # Connects, then SCTP_SOCKOPT_BINDX_ADD of a further local address,
    # which sctp_bindx_add (net/sctp/socket.c, read at v6.8) sends the
    # far end as a real ADD_IP ASCONF chunk, for an association that
    # already has one, exactly as 7.1.9's own SET_PEER_PRIMARY_ADDR case
    # needs ASCONF and AUTH asked for first.
    asconf = struct.pack("<ii", 0, 1)
    try:
        cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 132)
        cli.setsockopt(132, SCTP_ASCONF_SUPPORTED, asconf)
        cli.setsockopt(132, SCTP_AUTH_SUPPORTED, asconf)
        # Explicitly bound, not left to connect()'s own autobind:
        # SCTP_SOCKOPT_BINDX_ADD's later sctp_do_bind refused with
        # EINVAL on an autobound socket's own port, found running this,
        # though the same port read back from getsockname() otherwise.
        cli.bind(("127.0.0.1", 0))
        cli.settimeout(5)
        cli.connect(("127.0.0.1", port))
    except OSError as e:
        return done("an established SCTP association for the ADD_IP repro", e)
    own_port = cli.getsockname()[1]
    # sctp_process_asconf_param gives the new address the association's
    # own existing peer port (asoc->peer.port, net/sctp/sm_make_chunk.c,
    # read at v6.8), the far end's own name for this same connection, not
    # a new port of its own; printed so the check reads the real one
    # back, as the peer-primary case already does, never a fixed one.
    try:
        cli.setsockopt(132, SCTP_SOCKOPT_BINDX_ADD, sctp_sockaddr_in("127.0.0.3", own_port))
        return done(f"added 127.0.0.3 to the session's own association, sending the far end a real ADD_IP; its own port there is {own_port}")
    except OSError as e:
        return done(f"added 127.0.0.3 to the session's own association, sending the far end a real ADD_IP; its own port there is {own_port}", e)


def reuse2(addr, port, secs, pidfile):
    import time
    held = []
    for _ in range(2):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.bind((addr, port))
        s.listen(8)
        held.append(s)
    held[0].close()
    time.sleep(0.2)
    with open(pidfile, "w") as f:
        f.write("%d\n" % os.getpid())
    time.sleep(secs)
    return 0


def mapped6(proto, port):
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    s = socket.socket(socket.AF_INET6, kind)
    s.settimeout(5)
    what = "a %s socket bound to the mapped loopback, to [::] %d" % (proto, port)
    try:
        s.bind(("::ffff:127.0.0.1", 0))
        if proto == "tcp":
            s.connect(("::", port))
        else:
            s.sendto(b"x", ("::", port))
        return done(what)
    except OSError as e:
        return done(what, e)


def query_bytes(name):
    head = struct.pack("!HHHHHH", 0x4242, 0x0100, 1, 0, 0, 0)
    q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0"
    return head + q + struct.pack("!HH", 1, 1)


def heldquery(server, name, flag):
    import time
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(5)
    try:
        s.sendto(query_bytes(name), (server, 53))
        s.recv(512)
    except OSError as e:
        return done("a first query for %s" % name, e)
    # Its own port, so the check can see the first query never left from it
    # to the server, the forwarder having taken it.
    print("first answered on port %d" % s.getsockname()[1])
    sys.stdout.flush()
    for _ in range(300):
        if os.path.exists(flag):
            break
        time.sleep(0.1)
    what = "a query for %s on the same socket with the forwarder down" % name
    try:
        s.sendto(query_bytes(name), (server, 53))
        s.recv(512)
        return done(what)
    except OSError as e:
        return done(what, e)


def relisten(addr, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    try:
        s.bind((addr, port))
        s.listen(8)
    except OSError as e:
        print("note: no listener may join %s %d here: %s" % (addr, port, e))
        return 3
    c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    c.settimeout(5)
    try:
        c.connect((addr, port))
        return done("connected to %s %d, where it listens beside another" % (addr, port))
    except OSError as e:
        return done("a connection to %s %d" % (addr, port), e)


def sctp():
    try:
        socket.socket(socket.AF_INET, socket.SOCK_STREAM, 132)
        return done("an SCTP socket made")
    except OSError as e:
        return done("an SCTP socket", e)


def made(what, *kinds):
    try:
        for kind in kinds:
            socket.socket(*kind).close()
        return done(what)
    except OSError as e:
        return done(what, e)


def pingbind(addr, port):
    try:
        p = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
        p.bind((addr, port))
        p.close()
    except OSError as e:
        print("note: no echo socket may be bound here: %s" % e)
        return 3
    return udp(addr, port)


def boundtcp(src, dst, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        s.bind((src, 0))
        s.connect((dst, port))
        return done("connected from %s to %s %d" % (src, dst, port))
    except OSError as e:
        return done("a connection from %s to %s %d" % (src, dst, port), e)


def holdtcp(n, addr, port, secs):
    held = []
    for _ in range(n):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5)
        try:
            s.connect((addr, port))
            held.append(s)
        except OSError:
            pass
    print("held %d" % len(held))
    sys.stdout.flush()
    import time
    time.sleep(secs)
    return 0


def main(argv):
    mode, rest = argv[1], argv[2:]
    if mode == "route":
        return route(rest[0])
    if mode == "routesend":
        return routesend(rest[0], int(rest[1]), rest[2])
    if mode == "pktinfo":
        return pktinfo(rest[0], int(rest[1]), rest[2])
    if mode == "pktinfo2":
        return pktinfo2(rest[0], int(rest[1]), rest[2])
    if mode == "tfopkt":
        return tfopkt(rest[0], int(rest[1]), rest[2])
    if mode == "sctp":
        return sctp()
    if mode == "sctp0":
        return sctp0()
    if mode == "sctpconnectx":
        return sctp_connectx(rest[0], int(rest[1]), rest[2], int(rest[3]))
    if mode == "sctpbindx":
        return sctp_bindx(rest[0], int(rest[1]))
    if mode == "sctppeerprimary":
        return sctp_peer_primary()
    if mode == "sctpaddipserver":
        return sctp_addip_server(rest[0])
    if mode == "sctpaddipclient":
        return sctp_addip_client(int(rest[0]))
    if mode == "reuse2":
        return reuse2(rest[0], int(rest[1]), int(rest[2]), rest[3])
    if mode == "relisten":
        return relisten(rest[0], int(rest[1]))
    if mode == "mapped6":
        return mapped6(rest[0], int(rest[1]))
    if mode == "heldquery":
        return heldquery(rest[0], rest[1], rest[2])
    if mode == "raw":
        return made("a packet and a raw socket", (socket.AF_PACKET, socket.SOCK_RAW, 0), (socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP))
    if mode == "rawicmp":
        return made("a raw ICMP socket", (socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP))
    if mode == "pingbind":
        return pingbind(rest[0], int(rest[1]))
    if mode == "boundtcp":
        return boundtcp(rest[0], rest[1], int(rest[2]))
    if mode == "holdtcp":
        return holdtcp(int(rest[0]), rest[1], int(rest[2]), int(rest[3]))
    if mode == "serve":
        return serve(rest)
    if mode == "sink":
        return sink(rest)
    if mode == "send":
        return send(rest[0], int(rest[1]), int(rest[2]), rest[3:] == ["reset"])
    if mode == "dns":
        return dns(rest)
    if mode == "listen":
        return listen(rest)
    if mode == "mptcplisten":
        return mptcplisten(rest)
    if mode == "many":
        return many(int(rest[0]), rest[1], int(rest[2]))
    if mode == "lookup":
        return lookup(rest[0], int(rest[1]))
    if mode == "cost":
        return connect_cost(rest[0], int(rest[1]), int(rest[2]))
    if mode == "unixconnect":
        return unixconnect(rest[0])
    if mode == "sendfd":
        return sendfd(rest[0], rest[1], int(rest[2]))
    if mode == "sendfd_udp":
        return sendfd_udp(rest[0], rest[1], int(rest[2]))
    if mode == "sendfd_mptcp":
        return sendfd_mptcp(rest[0], rest[1], int(rest[2]))
    if mode == "sendfd_unix":
        return sendfd_unix(rest[0], rest[1])
    if mode == "sendfd_unconnected":
        return sendfd_unconnected(rest[0], rest[1], int(rest[2]), rest[3], rest[4])
    if mode == "sendfd_unconnected_udp":
        return sendfd_unconnected_udp(rest[0], rest[1], int(rest[2]), rest[3], rest[4])
    if mode == "recvfd":
        return recvfd(rest[0])
    if mode == "recvfd_wait_then_send":
        return recvfd_wait_then_send(rest[0], rest[1], rest[2] if len(rest) > 2 else None)
    if mode == "recvfd_wait_then_sendto":
        return recvfd_wait_then_sendto(rest[0], rest[1], rest[2], int(rest[3]), rest[4])
    if mode == "recvfd_wait_then_sendto6_unspec":
        return recvfd_wait_then_sendto6_unspec(rest[0], rest[1], rest[2], int(rest[3]), rest[4])
    if mode == "sendfd_unix_unconnected":
        return sendfd_unix_unconnected(rest[0], rest[1], rest[2])
    if mode == "sendfd_sctp":
        return sendfd_sctp(rest[0])
    if mode == "holdfd":
        return holdfd(rest[0], rest[1], rest[2], int(rest[3]), int(rest[4]))
    if mode == "getfd":
        return getfd(rest[0], rest[1])
    fn = {"tcp": tcp, "udp": udp, "udpconn": udpconn, "tfo": tfo, "unspec": unspec, "mmsg": mmsg, "uring": uring, "selfmark_udp": selfmark_udp}[mode]
    return fn(rest[0], int(rest[1]))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
