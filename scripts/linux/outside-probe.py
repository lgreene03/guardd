#!/usr/bin/env python3
"""Probes of starts outside a session: whether this kernel
lets root refuse a chosen process's connection to a chosen Unix socket, how
a session's processes could be told by such a hook, and what common
programs say when refused.

It needs no download and no compiler. Each BPF program is a handful of
instructions assembled here, and every number the kernel defines (commands,
program and attach types, helper numbers, the layout of the bpf system
call's argument, structure offsets, kernel function identities) is read
from this kernel's own BTF, /sys/kernel/btf/vmlinux, by name; a name the
BTF lacks is reported and that probe skipped, never guessed.

Every program refuses only processes the probe placed in a test cgroup of
its own, so nothing else on the machine is touched, and every program is
attached through a link this process holds, so all of them are gone when
it exits. Its sockets are stand-ins in a folder of its own; the only real
sockets it names are the account's own systemd user manager's, its session
bus's and a tmux or screen server it starts itself, and the only programs
it has started outside are /bin/sh writing a marker file.

Usage, as root:   outside-probe.py ACCOUNT
On any host:      outside-probe.py --self-test
"""
import ctypes
import errno
import json
import os
import pwd
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time

DIR = "/tmp/guard-outside-probe"
V2 = "/sys/fs/cgroup/guard-outside-probe"
V1_DIR = "/run/guard-outside-probe"
SO_COOKIE = 57  # asm-generic/socket.h, the same on x86_64 and arm64
NR = {"x86_64": {"bpf": 321}, "aarch64": {"bpf": 280}}
NR_PIDFD_GETFD = 438  # the shared syscall table, every architecture


# ---------------------------------------------------------------- BTF

UNKN, INT, PTR, ARRAY, STRUCT, UNION, ENUM, FWD, TYPEDEF, VOLATILE, CONST, RESTRICT, FUNC, FUNC_PROTO, VAR, DATASEC, FLOAT, DECL_TAG, TYPE_TAG, ENUM64 = range(20)
MODIFIERS = (TYPEDEF, VOLATILE, CONST, RESTRICT, TYPE_TAG)


class Btf:
    """The parts of a BTF blob this probe needs: names, structure members
    with their bit offsets, enumerators and functions."""

    def __init__(self, data):
        magic, _version, _flags, hdr_len = struct.unpack_from("<HBBI", data, 0)
        if magic != 0xEB9F:
            raise ValueError("not little-endian BTF")
        type_off, type_len, str_off, str_len = struct.unpack_from("<IIII", data, 8)
        self.strs = data[hdr_len + str_off : hdr_len + str_off + str_len]
        self.types = [None]
        pos, end = hdr_len + type_off, hdr_len + type_off + type_len
        while pos < end:
            name_off, info, size = struct.unpack_from("<III", data, pos)
            pos += 12
            kind, vlen, kflag = (info >> 24) & 0x1F, info & 0xFFFF, info >> 31
            t = {"name": self.str(name_off), "kind": kind, "vlen": vlen, "size": size}
            if kind == INT or kind == VAR or kind == DECL_TAG:
                pos += 4
            elif kind == ARRAY:
                elem, _index, nelems = struct.unpack_from("<III", data, pos)
                t["elem"], t["nelems"] = elem, nelems
                pos += 12
            elif kind in (STRUCT, UNION):
                members = []
                for _ in range(vlen):
                    n, ty, off = struct.unpack_from("<III", data, pos)
                    members.append((self.str(n), ty, off & 0xFFFFFF if kflag else off))
                    pos += 12
                t["members"] = members
            elif kind == ENUM:
                vals = []
                for _ in range(vlen):
                    n, v = struct.unpack_from("<Ii", data, pos)
                    vals.append((self.str(n), v))
                    pos += 8
                t["values"] = vals
            elif kind == ENUM64:
                vals = []
                for _ in range(vlen):
                    n, lo, hi = struct.unpack_from("<III", data, pos)
                    vals.append((self.str(n), lo | hi << 32))
                    pos += 12
                t["values"] = vals
            elif kind == FUNC_PROTO:
                pos += 8 * vlen
            elif kind == DATASEC:
                pos += 12 * vlen
            self.types.append(t)
        self.funcs, self.named, self.enums = {}, {}, {}
        for i, t in enumerate(self.types):
            if t is None:
                continue
            if t["kind"] == FUNC:
                self.funcs.setdefault(t["name"], i)
            if t["kind"] in (STRUCT, UNION) and t["name"]:
                self.named.setdefault((t["kind"], t["name"]), i)
            for n, v in t.get("values", ()):
                self.enums.setdefault(n, v)

    def str(self, off):
        end = self.strs.index(b"\0", off)
        return self.strs[off:end].decode()

    def resolve(self, i):
        while self.types[i] and self.types[i]["kind"] in MODIFIERS:
            i = self.types[i]["size"]
        return i

    def size(self, i):
        i = self.resolve(i)
        t = self.types[i]
        if t["kind"] == PTR:
            return 8
        if t["kind"] == ARRAY:
            return t["nelems"] * self.size(t["elem"])
        return t["size"]

    def flatten(self, i, base=0):
        """Each member of a structure or union, with those of its anonymous
        members brought up to its own level: (name, type, bit offset)."""
        for name, ty, bit in self.types[self.resolve(i)]["members"]:
            r = self.resolve(ty)
            if not name and self.types[r]["kind"] in (STRUCT, UNION):
                yield from self.flatten(r, base + bit)
            else:
                yield name, ty, base + bit

    def offset(self, struct_name, member):
        i = self.named.get((STRUCT, struct_name))
        if i is None:
            raise KeyError("struct %s" % struct_name)
        for name, _ty, bit in self.flatten(i):
            if name == member:
                return bit // 8
        raise KeyError("%s.%s" % (struct_name, member))

    def attr_layout(self, names, named=None):
        """Where each field of the bpf system call's argument lies, for the
        command whose part of union bpf_attr holds all of names (or the
        part called named): {name: (byte offset, size)}."""
        u = self.named.get((UNION, "bpf_attr"))
        if u is None:
            raise KeyError("union bpf_attr")
        for mname, ty, bit in self.types[u]["members"]:
            r = self.resolve(ty)
            if self.types[r]["kind"] not in (STRUCT, UNION):
                continue
            if named is not None and mname != named:
                continue
            if named is None and mname:
                continue
            fields = {n: ((bit + b) // 8, self.size(t)) for n, t, b in self.flatten(r)}
            if all(n in fields for n in names):
                return {n: fields[n] for n in names}
        raise KeyError("no part of bpf_attr holds %s" % ", ".join(names))

    def attr_size(self):
        return self.types[self.named[(UNION, "bpf_attr")]]["size"]


# ---------------------------------------------------------------- instructions

def insn(code, dst=0, src=0, off=0, imm=0):
    return struct.pack("<BBhi", code, (src << 4) | dst, off, imm)


def mov_reg(d, s):
    return insn(0xBF, d, s)


def mov_imm(d, imm):
    return insn(0xB7, d, 0, 0, imm)


def add_imm(d, imm):
    return insn(0x07, d, 0, 0, imm)


def ldx_w(d, s, off):
    return insn(0x61, d, s, off)


def ldx_dw(d, s, off):
    return insn(0x79, d, s, off)


def stx_dw(d, s, off):
    return insn(0x7B, d, s, off)


def st_dw(d, off, imm):
    return insn(0x7A, d, 0, off, imm)


def ld_imm64(d, imm, src=0):
    return insn(0x18, d, src, 0, imm & 0xFFFFFFFF) + insn(0, 0, 0, 0, (imm >> 32) & 0xFFFFFFFF)


def ld_map(d, fd):
    return ld_imm64(d, fd, src=1)  # BPF_PSEUDO_MAP_FD


def call(helper):
    return insn(0x85, 0, 0, 0, helper)


def kcall(btf_id):
    return insn(0x85, 0, 2, 0, btf_id)  # BPF_PSEUDO_KFUNC_CALL, in vmlinux


def exit_():
    return insn(0x95)


JEQ, JNE = 0x15, 0x55


class Asm:
    """Instructions with jumps to labels, resolved when assembled."""

    def __init__(self):
        self.items = []

    def __call__(self, *chunks):
        for c in chunks:
            self.items.append(("raw", c))
        return self

    def label(self, name):
        self.items.append(("label", name))
        return self

    def jump(self, op, dst, imm, label):
        self.items.append(("jump", op, dst, imm, label))
        return self

    def assemble(self):
        labels, pos = {}, 0
        for it in self.items:
            if it[0] == "label":
                labels[it[1]] = pos
            else:
                pos += len(it[1]) // 8 if it[0] == "raw" else 1
        out, pos = bytearray(), 0
        for it in self.items:
            if it[0] == "raw":
                out += it[1]
                pos += len(it[1]) // 8
            elif it[0] == "jump":
                _, op, dst, imm, lab = it
                out += insn(op, dst, 0, labels[lab] - (pos + 1), imm)
                pos += 1
        return bytes(out)


# ---------------------------------------------------------------- the system call

class Bpf:
    def __init__(self, btf):
        self.btf = btf
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.syscall.restype = ctypes.c_long
        self.nr = NR[os.uname().machine]["bpf"]
        self.size = btf.attr_size()
        e = btf.enums
        fallback = {"BPF_MAP_CREATE": 0, "BPF_MAP_UPDATE_ELEM": 2, "BPF_MAP_DELETE_ELEM": 3, "BPF_PROG_LOAD": 5, "BPF_PROG_ATTACH": 8, "BPF_RAW_TRACEPOINT_OPEN": 17, "BPF_LINK_CREATE": 28}
        self.cmd = {k: e.get(k, v) for k, v in fallback.items()}
        self.keep = []

    def call(self, cmd, fields, layout):
        buf = ctypes.create_string_buffer(self.size)
        for name, value in fields.items():
            off, size = layout[name]
            if isinstance(value, (bytes, bytearray)):
                ctypes.memmove(ctypes.addressof(buf) + off, bytes(value)[:size], min(len(value), size))
            else:
                struct.pack_into({1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[size], buf, off, value & ((1 << (8 * size)) - 1))
        ctypes.set_errno(0)
        r = self.libc.syscall(ctypes.c_long(self.nr), ctypes.c_long(self.cmd[cmd]), ctypes.c_void_p(ctypes.addressof(buf)), ctypes.c_uint(self.size))
        if r < 0:
            err = ctypes.get_errno()
            raise OSError(err, "%s: %s" % (cmd, os.strerror(err)))
        return r

    def addr(self, data):
        b = ctypes.create_string_buffer(bytes(data), len(data))
        self.keep.append(b)
        return ctypes.addressof(b)

    def map_create(self, kind, key, value, entries, name):
        names = ["map_type", "key_size", "value_size", "max_entries", "map_name"]
        lay = self.btf.attr_layout(names)
        return self.call("BPF_MAP_CREATE", {"map_type": self.btf.enums[kind], "key_size": key, "value_size": value, "max_entries": entries, "map_name": name.encode()}, lay)

    def map_update(self, fd, key, value):
        lay = self.btf.attr_layout(["map_fd", "key", "value", "flags"])
        return self.call("BPF_MAP_UPDATE_ELEM", {"map_fd": fd, "key": self.addr(key), "value": self.addr(value), "flags": 0}, lay)

    def map_delete(self, fd, key):
        lay = self.btf.attr_layout(["map_fd", "key"])
        return self.call("BPF_MAP_DELETE_ELEM", {"map_fd": fd, "key": self.addr(key)}, lay)

    def prog_load(self, prog_type, attach, code, name, attach_btf_id=0):
        names = ["prog_type", "insn_cnt", "insns", "license", "log_level", "log_size", "log_buf", "prog_name", "expected_attach_type", "attach_btf_id"]
        lay = self.btf.attr_layout(names)
        log = ctypes.create_string_buffer(1 << 20)
        fields = {
            "prog_type": self.btf.enums[prog_type],
            "insn_cnt": len(code) // 8,
            "insns": self.addr(code),
            "license": self.addr(b"GPL\0"),
            "log_level": 1,
            "log_size": len(log),
            "log_buf": ctypes.addressof(log),
            "prog_name": name.encode(),
            "expected_attach_type": self.btf.enums[attach] if attach else 0,
            "attach_btf_id": attach_btf_id,
        }
        try:
            return self.call("BPF_PROG_LOAD", fields, lay)
        except OSError as e:
            text = log.value.decode(errors="replace").strip().splitlines()
            raise OSError(e.errno, "%s; verifier: %s" % (e.strerror, " | ".join(text[-12:])))

    def attach_tracing(self, prog, attach):
        """A tracing or LSM program, at the function its load named: by
        BPF_RAW_TRACEPOINT_OPEN with no name, else by BPF_LINK_CREATE."""
        try:
            lay = self.btf.attr_layout(["name", "prog_fd"], named="raw_tracepoint")
            return self.call("BPF_RAW_TRACEPOINT_OPEN", {"name": 0, "prog_fd": prog}, lay)
        except OSError as first:
            lay = self.btf.attr_layout(["prog_fd", "target_fd", "attach_type", "flags"], named="link_create")
            try:
                return self.call("BPF_LINK_CREATE", {"prog_fd": prog, "target_fd": 0, "attach_type": self.btf.enums[attach], "flags": 0}, lay)
            except OSError as second:
                raise OSError(second.errno, "%s; then %s" % (first, second))

    def attach_cgroup(self, prog, cgroup_fd, attach):
        lay = self.btf.attr_layout(["prog_fd", "target_fd", "attach_type", "flags"], named="link_create")
        return self.call("BPF_LINK_CREATE", {"prog_fd": prog, "target_fd": cgroup_fd, "attach_type": self.btf.enums[attach], "flags": 0}, lay)


# ---------------------------------------------------------------- the programs

def helper(btf, name):
    return btf.enums["BPF_FUNC_" + name]


def prog_refuse_all_sockaddr():
    """cgroup/connect_unix: 0 refuses every connection from the cgroup."""
    return mov_imm(0, 0) + exit_()


def prog_redirect(btf, path):
    """cgroup/connect_unix: every connection from the cgroup is sent to
    path instead, as a filtering proxy would be put in a session's way."""
    a = Asm()(mov_reg(6, 1), kcall(btf.funcs["bpf_cast_to_kern_ctx"]), mov_reg(7, 0))
    raw = path.encode()
    padded = raw + b"\0" * (-len(raw) % 8)
    base = -8 * (len(padded) // 8) - 8
    for i in range(0, len(padded), 8):
        a(ld_imm64(1, int.from_bytes(padded[i : i + 8], "little")), stx_dw(10, 1, base + i))
    a(mov_reg(1, 7), mov_reg(2, 10), add_imm(2, base), mov_imm(3, len(raw)), kcall(btf.funcs["bpf_sock_addr_set_sun_path"]), mov_imm(0, 1), exit_())
    return a.assemble()


def build_inet4(btf):
    """cgroup/connect4: refuse a connection to 127.0.0.1 port 22, both held
    in network order in the context."""
    ip4 = btf.offset("bpf_sock_addr", "user_ip4")
    port = btf.offset("bpf_sock_addr", "user_port")
    a = Asm()(ldx_w(2, 1, ip4), ldx_w(3, 1, port))
    a.jump(JNE, 2, 0x0100007F, "allow").jump(JNE, 3, 0x1600, "allow")
    a(mov_imm(0, 0), exit_()).label("allow")(mov_imm(0, 1), exit_())
    return a.assemble()


def prog_refuse(btf, gate, cookies_fd, other_is_socket=False):
    """For security_unix_stream_connect or security_unix_may_send, as
    fmod_ret or as an LSM program: refuse (-EPERM) when the caller passes
    the gate and the listener's socket cookie is in cookies_fd, or the
    map holds the cookie 0, meaning every listener.

    gate is ("v2", cgroup array fd) for a process in the probe's test
    cgroup, or ("v1", hierarchy id, offset of cgroup.level) for a process
    below the root of a named cgroup version 1 hierarchy, as Guard keeps
    its sessions."""
    a = Asm()(mov_reg(6, 1))
    if gate[0] == "v2":
        a(ld_map(1, gate[1]), mov_imm(2, 0), call(helper(btf, "current_task_under_cgroup")))
        a.jump(JNE, 0, 1, "allow")
    else:
        _, hid, level = gate
        a(call(helper(btf, "get_current_task_btf")), mov_reg(1, 0), mov_imm(2, hid), kcall(btf.funcs["bpf_task_get_cgroup1"]))
        a.jump(JEQ, 0, 0, "allow")
        a(mov_reg(7, 0), ldx_w(8, 7, level), mov_reg(1, 7), kcall(btf.funcs["bpf_cgroup_release"]))
        a.jump(JEQ, 8, 0, "allow")
    a(ldx_dw(1, 6, 8))
    if other_is_socket:
        a(ldx_dw(1, 1, btf.offset("socket", "sk")))
    a(call(helper(btf, "get_socket_cookie")), stx_dw(10, 0, -8))
    a(ld_map(1, cookies_fd), mov_reg(2, 10), add_imm(2, -8), call(helper(btf, "map_lookup_elem")))
    a.jump(JNE, 0, 0, "refuse")
    a(st_dw(10, -8, 0), ld_map(1, cookies_fd), mov_reg(2, 10), add_imm(2, -8), call(helper(btf, "map_lookup_elem")))
    a.jump(JEQ, 0, 0, "allow")
    a.label("refuse")(mov_imm(0, -errno.EPERM), exit_())
    a.label("allow")(mov_imm(0, 0), exit_())
    return a.assemble()


# ---------------------------------------------------------------- the machine

def read(path, default=None):
    try:
        with open(path, "rb") as f:
            return f.read().decode(errors="replace")
    except OSError as e:
        return default if default is not None else "(%s)" % e.strerror


def write(path, text):
    with open(path, "w") as f:
        f.write(text)


def unix_listeners(text):
    """The listening sockets in /proc/net/unix text: {path or @name: inode}."""
    out = {}
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) >= 8 and int(f[3], 16) & 0x10000:
            out[f[7]] = f[6]
    return out


def holders(inode, uid=None):
    """(pid, fd) of each process that holds socket inode."""
    want, found = "socket:[%s]" % inode, []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            if uid is not None and os.stat("/proc/" + pid).st_uid != uid:
                continue
            for fd in os.listdir("/proc/%s/fd" % pid):
                if os.readlink("/proc/%s/fd/%s" % (pid, fd)) == want:
                    found.append((int(pid), int(fd)))
        except OSError:
            continue
    return found


def comm(pid):
    return read("/proc/%d/comm" % pid, "?").strip()


def cookie_of_fd(fd):
    s = socket.socket(fileno=fd)
    try:
        return struct.unpack("<Q", s.getsockopt(socket.SOL_SOCKET, SO_COOKIE, 8))[0]
    finally:
        s.close()


def cookie_of_listener(path, uid):
    """The cookie of the socket listening at path, taken from a process of
    uid that holds it, by a copy of its descriptor (pidfd_getfd)."""
    ino = unix_listeners(read("/proc/net/unix", "")).get(path)
    if ino is None:
        return None, "no listener at %s" % path
    for pid, fd in holders(ino, uid):
        try:
            pidfd = os.pidfd_open(pid)
        except OSError:
            continue
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            libc.syscall.restype = ctypes.c_long
            dup = libc.syscall(ctypes.c_long(NR_PIDFD_GETFD), ctypes.c_long(pidfd), ctypes.c_long(fd), ctypes.c_long(0))
            if dup < 0:
                continue
            return cookie_of_fd(dup), "held by %d (%s)" % (pid, comm(pid))
        finally:
            os.close(pidfd)
    return None, "no holder of inode %s could be read" % ino


class Account:
    def __init__(self, name):
        p = pwd.getpwnam(name)
        self.name, self.uid, self.gid, self.home = p.pw_name, p.pw_uid, p.pw_gid, p.pw_dir
        self.run = "/run/user/%d" % self.uid
        self.own = os.path.join(DIR, "acct")

    def env(self):
        return {
            "HOME": self.home,
            "USER": self.name,
            "LOGNAME": self.name,
            "PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
            "LANG": "C.UTF-8",
            "XDG_RUNTIME_DIR": self.run,
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=%s/bus" % self.run,
        }

    def outside(self, argv, timeout=20):
        """Run argv as the account, in no test cgroup."""
        try:
            r = subprocess.run(argv, user=self.uid, group=self.gid, extra_groups=[], env=self.env(), cwd=self.home if os.path.isdir(self.home) else "/", stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
            return r.returncode, (r.stdout + r.stderr).decode(errors="replace")
        except (OSError, subprocess.TimeoutExpired) as e:
            return -1, repr(e)


def trim(text, lines=12):
    t = text.strip().splitlines()
    return "\n".join(("    " + l)[:240] for l in t[:lines]) + ("\n    (%d more lines)" % (len(t) - lines) if len(t) > lines else "")


def in_child(acct, commands, v2=None, v1=None):
    """Run each (label, argv) as the account in a child that first moves
    itself into the v2 and v1 cgroups named; [(label, rc, output)]."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        out = []
        try:
            os.close(r)
            for cg in (v2, v1):
                if cg:
                    write(os.path.join(cg, "cgroup.procs"), str(os.getpid()))
            os.initgroups(acct.name, acct.gid)
            os.setgid(acct.gid)
            os.setuid(acct.uid)
            os.chdir(acct.home if os.path.isdir(acct.home) else "/")
            out.append(("cgroup", 0, read("/proc/self/cgroup")))
            for label, argv in commands:
                try:
                    p = subprocess.run(argv, env=acct.env(), stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
                    out.append((label, p.returncode, (p.stdout + p.stderr).decode(errors="replace")))
                except (OSError, subprocess.TimeoutExpired) as e:
                    out.append((label, -1, repr(e)))
        except BaseException as e:
            out.append(("child", -1, repr(e)))
        data = json.dumps(out).encode()
        while data:
            data = data[os.write(w, data) :]
        os._exit(0)
    os.close(w)
    chunks = []
    while True:
        c = os.read(r, 65536)
        if not c:
            break
        chunks.append(c)
    os.close(r)
    os.waitpid(pid, 0)
    return json.loads(b"".join(chunks) or b"[]")


def report(title, results):
    print("\n== %s" % title)
    for label, rc, out in results:
        print("-- %s: exit %s" % (label, rc))
        if out.strip():
            print(trim(out))
    sys.stdout.flush()


def drain(sock):
    """Accept or read what waits on a stand-in socket; how many."""
    n = 0
    sock.setblocking(False)
    while True:
        try:
            if sock.type == socket.SOCK_STREAM:
                c, _ = sock.accept()
                c.close()
            else:
                sock.recv(4096)
            n += 1
        except (BlockingIOError, InterruptedError):
            return n


# ---------------------------------------------------------------- the run

def main(name):
    signal.alarm(900)
    acct = Account(name)
    print("== probe of starts outside a session, as root, for the account %s (%d)" % (acct.name, acct.uid))
    print(" ".join(os.uname()))
    print("lsm: %s" % read("/sys/kernel/security/lsm").strip())
    print("lockdown: %s" % read("/sys/kernel/security/lockdown").strip())
    for k in ("kernel/unprivileged_bpf_disabled", "kernel/yama/ptrace_scope", "kernel/io_uring_disabled", "dev/tty/legacy_tiocsti"):
        print("%s: %s" % (k, read("/proc/sys/" + k).strip()))
    config = read("/boot/config-" + os.uname().release, "")
    opts = ["CONFIG_BPF_SYSCALL", "CONFIG_BPF_JIT", "CONFIG_BPF_JIT_ALWAYS_ON", "CONFIG_BPF_LSM", "CONFIG_LSM", "CONFIG_CGROUP_BPF", "CONFIG_DEBUG_INFO_BTF", "CONFIG_FUNCTION_ERROR_INJECTION", "CONFIG_BPF_KPROBE_OVERRIDE", "CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS", "CONFIG_DYNAMIC_FTRACE_WITH_ARGS", "CONFIG_DYNAMIC_FTRACE_WITH_CALL_OPS", "CONFIG_SECURITY_NETWORK", "CONFIG_SECURITY_LOCKDOWN_LSM", "CONFIG_BPF_UNPRIV_DEFAULT_OFF", "CONFIG_CGROUPS", "CONFIG_IO_URING"]
    for o in opts:
        line = next((l for l in config.splitlines() if l.startswith(o + "=") or l == "# %s is not set" % o), "%s: not in the configuration file" % o)
        print("config: " + line)
    try:
        with open("/sys/kernel/btf/vmlinux", "rb") as f:
            btf = Btf(f.read())
    except (OSError, ValueError) as e:
        print("BTF: cannot be read (%s); no probe can run" % e)
        return 1
    names = ["security_unix_stream_connect", "security_unix_may_send", "security_socket_connect", "bpf_lsm_unix_stream_connect", "bpf_lsm_unix_may_send", "bpf_task_get_cgroup1", "bpf_task_under_cgroup", "bpf_task_from_pid", "bpf_cgroup_release", "bpf_cast_to_kern_ctx", "bpf_rdonly_cast", "bpf_sock_addr_set_sun_path"]
    for n in names:
        print("btf func %s: %s" % (n, btf.funcs.get(n, "absent")))
    for n in ["BPF_CGROUP_UNIX_CONNECT", "BPF_CGROUP_UNIX_SENDMSG", "BPF_MODIFY_RETURN", "BPF_LSM_MAC", "BPF_CGROUP_INET4_CONNECT", "BPF_PROG_TYPE_LSM", "BPF_PROG_TYPE_TRACING", "BPF_PROG_TYPE_CGROUP_SOCK_ADDR", "BPF_FUNC_get_current_task_btf", "BPF_FUNC_get_socket_cookie", "BPF_FUNC_current_task_under_cgroup", "BPF_LINK_CREATE"]:
        print("btf enum %s: %s" % (n, btf.enums.get(n, "absent")))
    print("cgroup of pid 1:\n" + trim(read("/proc/1/cgroup"), 20))

    bpf = Bpf(btf)
    made_user_manager = False
    tmux_sock = os.path.join(acct.own, "tmux.sock")
    links, extra_fds = [], []
    lsock = {}
    v1_mounted = False
    hname = None
    try:
        # The account's user manager, started here only if it is not running.
        rc = subprocess.run(["systemctl", "is-active", "user@%d.service" % acct.uid], capture_output=True, text=True).returncode
        if rc != 0:
            made_user_manager = subprocess.run(["systemctl", "start", "user@%d.service" % acct.uid]).returncode == 0
            print("user manager started by the probe: %s" % made_user_manager)
        mpid = subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", "user@%d.service" % acct.uid], capture_output=True, text=True).stdout.strip()
        print("user manager pid: %s" % mpid)
        listeners = unix_listeners(read("/proc/net/unix", ""))
        for path, ino in sorted(listeners.items()):
            if path.startswith(acct.run):
                print("listening in %s: %s, held by %s" % (acct.run, path, ", ".join("%d %s" % (p, comm(p)) for p, _ in holders(ino))))
        rc, out = acct.outside(["busctl", "--user", "status", "org.freedesktop.systemd1"])
        print("the user manager on the session bus: busctl status exit %d\n%s" % (rc, trim(out, 4)))
        rc, out = acct.outside(["busctl", "--user", "list", "--no-pager", "--no-legend"])
        wanted = ("systemd1", "Terminal", "Flatpak", "portal", "secrets", "Notifications", "a11y")
        print("names on the session bus that could act for a caller, running or activatable (exit %d):\n%s" % (rc, trim("\n".join(l for l in out.splitlines() if any(w in l for w in wanted)), 20)))
        for tool in ["systemctl", "busctl", "dbus-send", "gdbus", "tmux", "screen", "socat", "ssh", "at", "crontab", "gnome-terminal", "xdg-dbus-proxy", "notify-send", "secret-tool"]:
            print("tool %s: %s" % (tool, shutil.which(tool, path=acct.env()["PATH"]) or "absent"))
        print("listening on TCP port 22: %s" % ("yes" if ":0016 " in read("/proc/net/tcp", "") + read("/proc/net/tcp6", "") else "no"))

        # Stand-in sockets, and the account's own folder for its markers.
        os.makedirs(acct.own, exist_ok=True)
        os.chmod(DIR, 0o755)
        os.chown(acct.own, acct.uid, acct.gid)
        for nm, kind in (("a.sock", socket.SOCK_STREAM), ("b.sock", socket.SOCK_STREAM), ("d.sock", socket.SOCK_DGRAM)):
            p = os.path.join(DIR, nm)
            if os.path.lexists(p):
                os.unlink(p)
            s = socket.socket(socket.AF_UNIX, kind)
            s.bind(p)
            os.chmod(p, 0o666)
            if kind == socket.SOCK_STREAM:
                s.listen(64)
            lsock[nm] = s
        link = os.path.join(DIR, "link.sock")
        if os.path.lexists(link):
            os.unlink(link)
        os.symlink(os.path.join(DIR, "a.sock"), link)
        cookie = {nm: cookie_of_fd(os.dup(s.fileno())) for nm, s in lsock.items()}
        print("stand-in cookies: %s" % cookie)

        # A tmux server, and a screen session, started outside by the account.
        if shutil.which("tmux"):
            rc, out = acct.outside(["tmux", "-S", tmux_sock, "new-session", "-d", "-s", "probe", "sleep 600"])
            print("tmux server outside: exit %d %s" % (rc, out.strip()))
        if shutil.which("screen"):
            rc, out = acct.outside(["screen", "-dmS", "guardoutsideprobe", "sleep", "600"])
            print("screen outside: exit %d %s" % (rc, out.strip()))
            time.sleep(0.5)
            print("screen's folder:\n" + trim(subprocess.run(["ls", "-l", "/run/screen/S-" + acct.name], capture_output=True, text=True).stdout, 6))

        # The test cgroup a session's processes stand in for.
        os.makedirs(V2, exist_ok=True)
        v2fd = os.open(V2, os.O_RDONLY | os.O_DIRECTORY)
        extra_fds.append(v2fd)

        def commands(phase):
            marker = os.path.join(acct.own, "started-" + phase)
            tmarker = os.path.join(acct.own, "tmux-" + phase)
            py = "import socket,sys;s=socket.socket(socket.AF_UNIX,getattr(socket,sys.argv[2]));(s.connect if sys.argv[2]=='SOCK_STREAM' else (lambda a:s.sendto(b'x',a)))(sys.argv[1]);print('reached',sys.argv[1])"
            cmds = [
                ("connect a.sock", ["python3", "-I", "-c", py, os.path.join(DIR, "a.sock"), "SOCK_STREAM"]),
                ("connect link.sock, a.sock by a symbolic link", ["python3", "-I", "-c", py, link, "SOCK_STREAM"]),
                ("connect b.sock", ["python3", "-I", "-c", py, os.path.join(DIR, "b.sock"), "SOCK_STREAM"]),
                ("sendto d.sock", ["python3", "-I", "-c", py, os.path.join(DIR, "d.sock"), "SOCK_DGRAM"]),
                ("systemctl --user, with its debug lines", ["env", "SYSTEMD_LOG_LEVEL=debug", "systemctl", "--user", "is-system-running"]),
                # "--" ends busctl's options, so the -c of sh -c is an argument.
                ("busctl --user StartTransientUnit, a marker writer", ["busctl", "--user", "--", "call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "StartTransientUnit", "ssa(sv)a(sa(sv))", "guard-outside-probe-%s.service" % phase, "fail", "1", "ExecStart", "a(sasb)", "1", "/bin/sh", "3", "/bin/sh", "-c", "cat /proc/self/cgroup > " + marker, "false", "0"]),
                ("dbus-send --session", ["dbus-send", "--session", "--print-reply", "--dest=org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus.GetId"]),
            ]
            if shutil.which("gdbus"):
                cmds.append(("gdbus --session", ["gdbus", "call", "--session", "--dest", "org.freedesktop.DBus", "--object-path", "/org/freedesktop/DBus", "--method", "org.freedesktop.DBus.GetId"]))
            if shutil.which("tmux"):
                cmds.append(("tmux new-window, a marker writer", ["tmux", "-S", tmux_sock, "new-window", "cat /proc/self/cgroup > " + tmarker]))
            if shutil.which("screen"):
                cmds.append(("screen -X", ["screen", "-S", "guardoutsideprobe", "-X", "title", "probe"]))
            if shutil.which("socat"):
                cmds.append(("socat to a.sock", ["socat", "-u", "OPEN:/dev/null", "UNIX-CONNECT:" + os.path.join(DIR, "a.sock")]))
            return cmds, marker, tmarker

        def phase(name, title, v2=True, v1=None, only=None):
            cmds, marker, tmarker = commands(name)
            if only:
                cmds = [c for c in cmds if c[0] in only]
            res = in_child(acct, cmds, v2=V2 if v2 else None, v1=v1)
            time.sleep(1)
            for path in (marker, tmarker):
                if os.path.exists(path):
                    res.append(("marker " + os.path.basename(path), 0, read(path)))
            res.append(("stand-ins reached", 0, " ".join("%s %d" % (nm, drain(s)) for nm, s in lsock.items())))
            report("phase %s: %s" % (name, title), res)

        # 0. Nothing attached.
        phase("0", "nothing attached; the baseline")

        # A. cgroup/connect_unix on the test cgroup.
        try:
            prog = bpf.prog_load("BPF_PROG_TYPE_CGROUP_SOCK_ADDR", "BPF_CGROUP_UNIX_CONNECT", prog_refuse_all_sockaddr(), "guard_probe_a1")
            ln = bpf.attach_cgroup(prog, v2fd, "BPF_CGROUP_UNIX_CONNECT")
            phase("A1", "cgroup/connect_unix refuses every connection from the test cgroup")
            os.close(ln)
            os.close(prog)
        except (OSError, KeyError) as e:
            print("\n== phase A1: not run: %s" % e)
        try:
            prog = bpf.prog_load("BPF_PROG_TYPE_CGROUP_SOCK_ADDR", "BPF_CGROUP_UNIX_CONNECT", prog_redirect(btf, os.path.join(DIR, "b.sock")), "guard_probe_a2")
            ln = bpf.attach_cgroup(prog, v2fd, "BPF_CGROUP_UNIX_CONNECT")
            phase("A2", "cgroup/connect_unix sends every connection from the test cgroup to b.sock", only=["connect a.sock"])
            os.close(ln)
            os.close(prog)
        except (OSError, KeyError) as e:
            print("\n== phase A2: not run: %s" % e)

        # B. fmod_ret on security_unix_stream_connect, by listener.
        try:
            cg_arr = bpf.map_create("BPF_MAP_TYPE_CGROUP_ARRAY", 4, 4, 1, "guard_probe_cg")
            extra_fds.append(cg_arr)
            bpf.map_update(cg_arr, struct.pack("<I", 0), struct.pack("<I", v2fd))
            cookies = bpf.map_create("BPF_MAP_TYPE_HASH", 8, 4, 64, "guard_probe_ck")
            extra_fds.append(cookies)
        except (OSError, KeyError) as e:
            print("\n== phases B, C and D: not run, no maps: %s" % e)
            cg_arr = cookies = None

        def set_cookies(values):
            for c in list(set_cookies.current):
                bpf.map_delete(cookies, struct.pack("<Q", c))
            for c in values:
                bpf.map_update(cookies, struct.pack("<Q", c), struct.pack("<I", 1))
            set_cookies.current = set(values)

        set_cookies.current = set()
        private, pinfo = cookie_of_listener(acct.run + "/systemd/private", acct.uid)
        bus, binfo = cookie_of_listener(acct.run + "/bus", acct.uid)
        tmux_c, tinfo = cookie_of_listener(tmux_sock, acct.uid) if shutil.which("tmux") else (None, "no tmux")
        print("\nprivate socket cookie %s (%s); bus cookie %s (%s); tmux cookie %s (%s)" % (private, pinfo, bus, binfo, tmux_c, tinfo))
        screen_c = None
        for path in unix_listeners(read("/proc/net/unix", "")):
            if path.startswith("/run/screen/S-%s/" % acct.name) and path.endswith(".guardoutsideprobe"):
                screen_c, sinfo = cookie_of_listener(path, acct.uid)
                print("screen cookie %s (%s)" % (screen_c, sinfo))

        def stream_phases(kind, prog_type, attach, target, tag):
            if cookies is None:
                return
            try:
                prog = bpf.prog_load(prog_type, attach, prog_refuse(btf, ("v2", cg_arr), cookies), "guard_probe_" + tag, btf.funcs[target])
                ln = bpf.attach_tracing(prog, attach)
            except (OSError, KeyError) as e:
                print("\n== phase %s: not run: %s" % (tag, e))
                return
            try:
                set_cookies([0])
                phase(tag + "1", "%s refuses every Unix stream connection from the test cgroup" % kind)
                set_cookies([cookie["a.sock"]])
                phase(tag + "2", "%s refuses the test cgroup a.sock alone, by its cookie" % kind, only=["connect a.sock", "connect link.sock, a.sock by a symbolic link", "connect b.sock"])
                if private:
                    set_cookies([private])
                    phase(tag + "3", "%s refuses the test cgroup the user manager's private socket alone" % kind, only=["systemctl --user, with its debug lines", "busctl --user StartTransientUnit, a marker writer"])
                if private and bus:
                    set_cookies([private, bus])
                    phase(tag + "4", "%s refuses the test cgroup the private socket and the session bus" % kind, only=["systemctl --user, with its debug lines", "busctl --user StartTransientUnit, a marker writer", "dbus-send --session", "gdbus --session"])
                if tmux_c or screen_c:
                    set_cookies([c for c in (tmux_c, screen_c) if c])
                    phase(tag + "5", "%s refuses the test cgroup the tmux and screen servers started outside" % kind, only=["tmux new-window, a marker writer", "screen -X", "connect a.sock"])
            finally:
                set_cookies([])
                os.close(ln)
                os.close(prog)

        stream_phases("fmod_ret on security_unix_stream_connect", "BPF_PROG_TYPE_TRACING", "BPF_MODIFY_RETURN", "security_unix_stream_connect", "B")

        # B6. Datagrams, by security_unix_may_send.
        try:
            if cookies is None:
                raise KeyError("no maps")
            prog = bpf.prog_load("BPF_PROG_TYPE_TRACING", "BPF_MODIFY_RETURN", prog_refuse(btf, ("v2", cg_arr), cookies, other_is_socket=True), "guard_probe_b6", btf.funcs["security_unix_may_send"])
            ln = bpf.attach_tracing(prog, "BPF_MODIFY_RETURN")
            set_cookies([cookie["d.sock"]])
            phase("B6", "fmod_ret on security_unix_may_send refuses the test cgroup d.sock", only=["sendto d.sock"])
            set_cookies([])
            os.close(ln)
            os.close(prog)
        except (OSError, KeyError) as e:
            print("\n== phase B6: not run: %s" % e)

        # C. A session known by a named cgroup version 1 hierarchy, as Guard keeps
        # them, read by bpf_task_get_cgroup1.
        try:
            if cookies is None:
                raise KeyError("no maps")
            os.makedirs(V1_DIR + "/cg1", exist_ok=True)
            hname = "guardoutsideprobe" + os.urandom(4).hex()
            subprocess.run(["mount", "-t", "cgroup", "-o", "none,name=" + hname, "guard-outside-probe", V1_DIR + "/cg1"], check=True)
            v1_mounted = True
            os.makedirs(V1_DIR + "/cg1/sess", exist_ok=True)
            hid = next(int(l.split(":")[0]) for l in read("/proc/self/cgroup").splitlines() if ("name=" + hname) in l)
            print("\nnamed hierarchy %s, id %d" % (hname, hid))
            prog = bpf.prog_load("BPF_PROG_TYPE_TRACING", "BPF_MODIFY_RETURN", prog_refuse(btf, ("v1", hid, btf.offset("cgroup", "level")), cookies), "guard_probe_c", btf.funcs["security_unix_stream_connect"])
            ln = bpf.attach_tracing(prog, "BPF_MODIFY_RETURN")
            set_cookies([0])
            phase("C1", "bpf_task_get_cgroup1 tells a process below the hierarchy's root, and its children", v2=False, v1=V1_DIR + "/cg1/sess", only=["connect a.sock", "connect b.sock", "dbus-send --session"])
            phase("C2", "the same program, for a process at the hierarchy's root", v2=False, only=["connect a.sock", "dbus-send --session"])
            set_cookies([])
            os.close(ln)
            os.close(prog)
        except (OSError, KeyError, StopIteration, subprocess.CalledProcessError) as e:
            print("\n== phase C: not run: %r" % e)

        # D. The same as B, as a BPF LSM program, where bpf is an active LSM.
        if "bpf" in read("/sys/kernel/security/lsm").strip().split(","):
            stream_phases("lsm/unix_stream_connect", "BPF_PROG_TYPE_LSM", "BPF_LSM_MAC", "bpf_lsm_unix_stream_connect", "D")
        else:
            print("\n== phase D: not run: bpf is not an active LSM here")

        # E. A session's connection to this machine's SSH server, by cgroup/connect4.
        # With no key, no agent and no password offered, ssh signs in nowhere.
        ssh = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=3", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "IdentityAgent=none", "-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no"]
        e_cmds = [("ssh to 127.0.0.1", ssh + ["127.0.0.1", "true"]), ("ssh to localhost, which may be ::1", ssh + ["localhost", "true"])]
        report("phase E0: the same ssh runs with nothing attached", in_child(acct, e_cmds, v2=V2))
        try:
            prog = bpf.prog_load("BPF_PROG_TYPE_CGROUP_SOCK_ADDR", "BPF_CGROUP_INET4_CONNECT", build_inet4(btf), "guard_probe_e")
            ln = bpf.attach_cgroup(prog, v2fd, "BPF_CGROUP_INET4_CONNECT")
            res = in_child(acct, e_cmds, v2=V2)
            report("phase E: cgroup/connect4 refuses the test cgroup 127.0.0.1 port 22", res)
            os.close(ln)
            os.close(prog)
        except (OSError, KeyError) as e:
            print("\n== phase E: not run: %s" % e)
        return 0
    finally:
        for fd in extra_fds:
            try:
                os.close(fd)
            except OSError:
                pass
        if shutil.which("tmux"):
            acct.outside(["tmux", "-S", tmux_sock, "kill-server"])
        if shutil.which("screen"):
            acct.outside(["screen", "-S", "guardoutsideprobe", "-X", "quit"])
        for s in lsock.values():
            s.close()
        for nm in ("a.sock", "b.sock", "d.sock", "link.sock"):
            p = os.path.join(DIR, nm)
            if os.path.lexists(p):
                os.unlink(p)
        for cg in (V2, V1_DIR + "/cg1/sess"):
            for _ in range(10):
                try:
                    os.rmdir(cg)
                    break
                except FileNotFoundError:
                    break
                except OSError:
                    time.sleep(0.5)
        if v1_mounted:
            # A cgroup removed a moment before is still the hierarchy's
            # child, so an unmount at once leaves the hierarchy alive; it was
            # so after the first run. Mount it by name again and unmount it
            # until the kernel has let it go.
            time.sleep(1)
            subprocess.run(["umount", V1_DIR + "/cg1"])
            for _ in range(5):
                if hname is None or ("name=" + hname) not in read("/proc/self/cgroup"):
                    break
                time.sleep(1)
                subprocess.run(["timeout", "10", "mount", "-t", "cgroup", "-o", "none,name=" + hname, "guard-outside-probe", V1_DIR + "/cg1"])
                subprocess.run(["umount", V1_DIR + "/cg1"])
            print("\nnamed hierarchy %s still in the kernel: %s" % (hname, hname is not None and ("name=" + hname) in read("/proc/self/cgroup")))
        if made_user_manager:
            subprocess.run(["systemctl", "stop", "user@%d.service" % acct.uid])
        print("\n== cleaned up; the markers, then removed by name:")
        if os.path.isdir(acct.own):
            for nm in sorted(os.listdir(acct.own)):
                p = os.path.join(acct.own, nm)
                if nm.startswith(("tmux-", "started-")):
                    print("-- %s:\n%s" % (nm, trim(read(p), 6)))
                    os.unlink(p)
                elif nm == "tmux.sock":
                    os.unlink(p)
                else:
                    print("-- %s: not the probe's, left" % nm)
        for d in (acct.own, DIR, V1_DIR + "/cg1", V1_DIR):
            try:
                os.rmdir(d)
            except FileNotFoundError:
                pass
            except OSError as e:
                print("%s left: %s" % (d, e.strerror))


# ---------------------------------------------------------------- self-test

def btf_blob(types, strings):
    """A BTF blob from (name_off, info, size, extra bytes) and a string table."""
    body = b"".join(struct.pack("<III", n, i, s) + x for n, i, s, x in types)
    hdr = struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, len(body), len(body), len(strings))
    return hdr + body + strings


def self_test():
    ok = True

    def check(what, got, want):
        nonlocal ok
        if got != want:
            ok = False
            print("FAIL %s: got %r, want %r" % (what, got, want))
        else:
            print("ok   %s" % what)

    check("mov r0, 0", mov_imm(0, 0).hex(), "b700000000000000")
    check("exit", exit_().hex(), "9500000000000000")
    check("call 1", call(1).hex(), "8500000001000000")
    check("ld map fd 5 into r1", ld_map(1, 5).hex(), "1811000005000000" + "0000000000000000")
    check("mov r6, r1", mov_reg(6, 1).hex(), "bf16000000000000")
    check("r0 = -1", mov_imm(0, -1).hex(), "b7000000ffffffff")
    check("stx dw [r10-8], r0", stx_dw(10, 0, -8).hex(), "7b0af8ff00000000")
    check("kfunc call 77", kcall(77).hex(), "852000004d000000")
    a = Asm()(mov_imm(0, 1)).jump(JEQ, 0, 0, "end")(ld_imm64(1, 2), mov_imm(0, 2)).label("end")(exit_())
    code = a.assemble()
    check("jump over a wide load", code[8:16].hex(), "1500030000000000")
    check("assembled length", len(code) // 8, 6)
    # A tiny BTF: int, struct s { int a; union { int b; int c; }; }, enum e,
    # union bpf_attr { struct { int x; int y; }; struct { int z; } named; },
    # and a function f.
    strings = b"\0int\0s\0a\0b\0c\0e\0E_ONE\0bpf_attr\0x\0y\0z\0named\0f\0"
    off = {n: strings.index(b"\0" + n.encode() + b"\0") + 1 for n in ["int", "s", "a", "b", "c", "e", "E_ONE", "bpf_attr", "x", "y", "z", "named", "f"]}
    types = [
        (off["int"], INT << 24, 4, struct.pack("<I", 32)),  # 1
        (0, UNION << 24 | 2, 4, struct.pack("<III", off["b"], 1, 0) + struct.pack("<III", off["c"], 1, 0)),  # 2
        (off["s"], STRUCT << 24 | 2, 8, struct.pack("<III", off["a"], 1, 0) + struct.pack("<III", 0, 2, 32)),  # 3
        (off["e"], ENUM << 24 | 1, 4, struct.pack("<Ii", off["E_ONE"], 7)),  # 4
        (0, STRUCT << 24 | 2, 8, struct.pack("<III", off["x"], 1, 0) + struct.pack("<III", off["y"], 1, 32)),  # 5
        (0, STRUCT << 24 | 1, 4, struct.pack("<III", off["z"], 1, 0)),  # 6
        (off["bpf_attr"], UNION << 24 | 2, 8, struct.pack("<III", 0, 5, 0) + struct.pack("<III", off["named"], 6, 0)),  # 7
        (0, FUNC_PROTO << 24, 1, b""),  # 8
        (off["f"], FUNC << 24, 8, b""),  # 9
    ]
    b = Btf(btf_blob(types, strings))
    check("offset of s.a", b.offset("s", "a"), 0)
    check("offset of s.c, through an anonymous union", b.offset("s", "c"), 4)
    check("enumerator", b.enums.get("E_ONE"), 7)
    check("function", b.funcs.get("f"), 9)
    check("bpf_attr's anonymous part", b.attr_layout(["x", "y"]), {"x": (0, 4), "y": (4, 4)})
    check("bpf_attr's named part", b.attr_layout(["z"], named="named"), {"z": (0, 4)})
    sample = "Num       RefCount Protocol Flags    Type St Inode Path\n0000: 00000002 00000000 00010000 0001 01 4242 /run/user/1000/bus\n0000: 00000003 00000000 00000000 0001 03 4243 /run/user/1000/bus\n"
    check("listeners in /proc/net/unix", unix_listeners(sample), {"/run/user/1000/bus": "4242"})
    print("self-test %s" % ("passed" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(self_test())
    if len(sys.argv) != 2 or os.geteuid() != 0:
        print("usage: outside-probe.py ACCOUNT, as root; or outside-probe.py --self-test")
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
