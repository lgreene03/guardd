//! Guard's BPF programs, each a short list of instructions with a comment
//! for each step, every kernel number taken from [`Kernel`], which is read
//! from the running kernel's BTF.
//!
//! - [`Prog::Stream`]: modify-return on `security_unix_stream_connect`,
//!   called with the listening socket found, after the path was looked up
//!   (`unix_stream_connect` in `net/unix/af_unix.c`).
//! - [`Prog::Datagram`]: modify-return on `security_unix_may_send`.
//! - [`Prog::Tcp`]: modify-return on `security_socket_connect`, for a
//!   sign-in to this machine (R-028).
//! - [`Prog::Listen`]: entry of `security_socket_listen`, recording a
//!   listener of a named program outside every session.
//! - [`Prog::Mark`] and [`Prog::Rewrite`]: the way to Guard's bus proxy,
//!   off unless a proxy is configured.
//! - [`Prog::ProcOpen`]: a session's open of another process's `environ`
//!   or `auxv` (R-029), as a BPF LSM program on `file_open` where the
//!   kernel runs the `bpf` LSM, else modify-return on `security_file_open`.
//! - [`Prog::Exposed`]: entry of `security_socket_listen`, recording each
//!   listen on an Internet socket outside every session, for the exposed
//!   kind, with its switch on alone.
//! - [`Prog::SigDump`] and [`Prog::Attach`]: modify-return on
//!   `security_task_kill` and `security_ptrace_access_check`, a session's
//!   dumping signal to a process outside it and its attach-mode check of
//!   one (R-033), each told or refused by its own switch.
//! - [`Prog::GUnlink`], [`Prog::GRmdir`], [`Prog::GRename`],
//!   [`Prog::GSetattr`] and [`Prog::GGone`]: a session's removal, renaming
//!   and change of mode, owner or size of one of Guard's own files and
//!   folders, and the end of an inode taking its entry away (R-008); and
//!   [`Prog::GSig`], on `security_task_kill`, its signal to a program of
//!   Guard's. Each told or refused by its own switch, off by default.
//! - [`Prog::ModReq`]: modify-return on `security_kernel_module_request`, a
//!   request by a session from outside that the kernel load a module (R-047),
//!   told or refused by its own switch, off by default.
//!
//! The caller is a session's when its cgroup in Guard's own version 1
//! hierarchy is below that hierarchy's root, or when the daemon's window map
//! holds its process with the start it had, matched by start as well as pid so
//! a pid the kernel has since reused is not mistaken for the root still
//! waiting to be moved into its session. The cgroup is what
//! `bpf_task_get_cgroup1` gives or, for the programs on attach and on signals,
//! what [`cgroup_unlocked`] reads.
//!
//! The listener is judged by what the kernel keeps in its socket, never by
//! the path the caller gave: its bound name, which `unix_bind_bsd` stores
//! from the binder's own address and which no later rename, link, bind
//! mount or `/proc/PID/root` path changes, and which a listener started
//! again binds afresh with the same name, so a refusal by name has no
//! window after a restart; and its recorded process, which `unix_listen`
//! records "so connect can copy them" (`init_peercred`), judged by its
//! program's file and its cgroup at the moment of the connection. A cookie
//! found through `sock_diag` names one socket only: a listener started again
//! is a new socket, refused only once the daemon has found it again, which
//! leaves a window.

use super::asm::{Alu, Asm, Cond, Insn, B, DW, H, R0, R1, R10, R2, R3, R4, R5, R6, R7, R8, R9, W};
use super::asm::{alu, alu_imm, atomic_add, call, cmpxchg, exit, kcall, load, map, mov, mov_imm, store, store_imm, wide};
use super::btf::Btf;
use super::kept;
use super::reads;
use super::record::{self, Kind, Verdict};

/// Every program declares this licence, which the kernel counts as
/// compatible with the GPL (`license_is_gpl_compatible` in
/// `include/linux/license.h`), as the helpers these programs use ask.
pub const LICENSE: &str = "Dual MIT/GPL";

/// Linux's own numbers, stable across its architectures, which BTF does
/// not carry: address families (`include/linux/socket.h`), the stream
/// socket type (`include/linux/net.h`) and `EPERM`.
pub const AF_UNIX: i32 = 1;
pub const AF_INET: i32 = 2;
pub const AF_INET6: i32 = 10;
pub const SOCK_STREAM: i32 = 1;
/// SCTP's one-to-many style, also a Unix socket's: `security_unix_stream_connect`
/// is `unix_seqpacket_ops.connect`'s own hook too (`net/unix/af_unix.c`), so a
/// program reading a received or sent Unix socket must accept this type the
/// same way `stream` already does on that hook, never `SOCK_STREAM` alone.
pub const SOCK_SEQPACKET: i32 = 5;
/// A TCP socket listening, `sock_common.skc_state` (`include/net/tcp_states.h`).
pub const TCP_LISTEN: u8 = 10;
/// Closed, as a socket is before its first listen.
#[cfg(test)]
pub const TCP_CLOSE: u8 = 7;
pub const EPERM: i32 = 1;

/// The rules these programs refuse or tell under.
pub const R_SSH_AGENT: u32 = 7;
/// A session's removal or renaming of one of Guard's own files or folders
/// (`policy::guardfs`).
pub const R_GUARD: u32 = 8;
/// What the guard map says of an inode by its device and number
/// (`policy::guardfs`): a file of Guard's, a folder of Guard's own, or a
/// folder above one, which a session may not rename or remove.
pub const GUARD_FILE: u32 = 1;
pub const GUARD_OWN: u32 = 2;
pub const GUARD_ABOVE: u32 = 4;
/// A record of what happened, a history or a log of the system's: an
/// explicit change of its times, and a change of its mode, owner or size, by a
/// session, is told or refused as one of Guard's own files' is
/// (`--trace-programs`), under [`R_TRACE`].
pub const GUARD_TRACE: u32 = 8;
/// The most inodes the guard map holds of Guard's own, and the most records of
/// what happened beside them.
pub const GUARD_MAX: usize = 1_024;
pub const TRACE_MAX: usize = 512;
/// What the guard map is made to hold: both.
pub const GFILES_MAX: usize = GUARD_MAX + TRACE_MAX;
/// A session's change to a record of what happened (`policy::guardfs`).
pub const R_TRACE: u32 = 44;
pub const R_MULTIPLEXER: u32 = 16;
pub const R_USER_MANAGER: u32 = 17;
pub const R_ROOT: u32 = 27;
/// The names map's mark for rootless Docker's and Podman's API sockets,
/// named with the exposed switch on: refused under R-017 to a session
/// whose entry carries `reads::SESSION_ROOT_SOCKETS`, and to a cgroup the
/// sessions map does not hold, and let through untold to every other
/// session. Never in a record.
pub const R_ROOTLESS: u32 = 117;
pub const R_SIGN_IN: u32 = 28;
/// A session's read of another process's environment through `/proc`
/// (`policy::environ`).
pub const R_PROC: u32 = 29;
/// A session's attach to another process, or its dumping signal to one
/// (`policy::reach`).
pub const R_REACH: u32 = 33;
/// A session's connection to a display, audio or accessibility server,
/// named by its bound socket path (`tables::input_reason`): told, or with
/// `--input refused` refused. No program of its own: the names map carries
/// the code and the stream program judges it.
pub const R_INPUT: u32 = 35;
/// A session's open of a device node, judged by its type and numbers
/// (`policy::devices`): told, or refused for a disk device or kernel memory
/// opened for writing.
pub const R_DEVICE: u32 = 102;
/// The paths closed to sessions, whose folders the place programs hold from
/// a session's renaming (`places::closed_folders`).
pub const R_CLOSED: u32 = 26;
/// The network layer's: a session's connection or send by where it goes
/// (`net.rs`), the number set aside for it.
pub const R_NET: u32 = 23;
/// A session's run of a program from an open file, or its set of a file
/// attribute large enough to carry a payload (`policy::evade`).
pub const R_EVADE: u32 = 46;
/// A request by code from outside that the kernel load a module.
pub const R_MODULES: u32 = 47;

/// The helpers' numbers (`enum bpf_func_id`).
#[derive(Clone, Debug)]
pub struct Helpers {
    pub get_current_task_btf: i32,
    pub get_current_pid_tgid: i32,
    pub get_current_uid_gid: i32,
    pub map_lookup_elem: i32,
    pub map_update_elem: i32,
    pub map_delete_elem: i32,
    pub ringbuf_output: i32,
    pub probe_read_kernel: i32,
    pub skc_to_unix_sock: i32,
    pub get_socket_cookie: i32,
    pub ktime_get_ns: i32,
    /// `struct socket *bpf_sock_from_file(struct file *file)`: a received
    /// file's socket, or none for a file that is not one.
    pub sock_from_file: i32,
    /// `long bpf_get_func_arg(void *ctx, u32 n, u64 *value)`: the traced
    /// function's argument number `n` as a plain number, which the verifier
    /// does not type as a pointer and so cannot fold a test of. Zero where
    /// the kernel has none, which only the signal program needs and so
    /// alone cannot be made without.
    pub get_func_arg: i32,
}

/// The kernel functions' BTF identifiers.
#[derive(Clone, Debug)]
pub struct Kfuncs {
    pub task_get_cgroup1: i32,
    pub cgroup_release: i32,
    pub task_from_pid: i32,
    pub task_release: i32,
    pub rdonly_cast: i32,
    pub cast_to_kern_ctx: i32,
    pub sock_addr_set_sun_path: i32,
}

/// Structure members' byte offsets.
#[derive(Clone, Debug)]
pub struct Offsets {
    pub cgroup_level: i16,
    pub cgroup_kn: i16,
    /// `cgroup.self.parent`: the cgroup state of the cgroup above.
    pub cgroup_parent: i16,
    pub css_cgroup: i16,
    pub kn_id: i16,
    pub task_leader: i16,
    pub task_start: i16,
    /// `task_struct.tgid`: its thread group's number.
    pub task_tgid: i16,
    /// `task_struct.signal`, and `signal_struct.live`: the threads of its
    /// group not yet ended, which `do_exit` counts down before it tells the
    /// connector.
    pub task_signal: i16,
    pub signal_live: i16,
    pub task_mm: i16,
    pub mm_exe: i16,
    pub file_inode: i16,
    pub inode_ino: i16,
    pub inode_sb: i16,
    pub sb_dev: i16,
    pub sk_peer_pid: i16,
    pub sk_family: i16,
    /// `pid.tasks[PIDTYPE_TGID].first`.
    pub pid_tgid_first: i16,
    /// `pid.numbers[0].nr`, the number in the first namespace.
    pub pid_nr: i16,
    pub unix_addr: i16,
    pub unix_len: i16,
    /// `unix_address.name[0].sun_path`.
    pub unix_path: i16,
    /// `unix_sock.peer`: the other end of a connected Unix stream socket.
    pub unix_peer: i16,
    pub socket_sk: i16,
    pub socket_type: i16,
    pub sa_family: i16,
    pub sin_port: i16,
    pub sin_addr: i16,
    pub sin6_port: i16,
    pub sin6_addr: i16,
    pub un_path: i16,
    pub kern_uaddr: i16,
    pub kern_uaddrlen: i16,
    /// `msghdr.msg_name` and `msghdr.msg_namelen`.
    pub msg_name: i16,
    pub msg_namelen: i16,
}

/// What the programs need of the running kernel, and of this boot.
#[derive(Clone, Debug)]
pub struct Kernel {
    pub helper: Helpers,
    pub kfunc: Kfuncs,
    pub off: Offsets,
    /// The BTF identifiers of `struct sockaddr_in6` and `struct
    /// sockaddr_un`, for `bpf_rdonly_cast`.
    pub sockaddr_in6: i32,
    pub sockaddr_un: i32,
    /// Guard's hierarchy's identifier, from `/proc/self/cgroup`.
    pub hierarchy: i32,
    /// Nanoseconds in a clock tick, as `/proc/PID/stat` counts a start.
    pub ns_per_tick: i32,
    /// What the programs' own rules give, R-016's by process and R-028's:
    /// refused, or in observe mode let through and recorded as would-be
    /// refusals.
    pub refuse: Verdict,
    /// The session bus's verdict, for Flatpak's bus proxy, which follows
    /// it: told, refused, or in observe mode a would-be refusal.
    pub bus: Verdict,
    /// Whether the program is built to run as a BPF LSM program on its
    /// hook, whose arguments are the hook's, or else as a tracing program on
    /// the security function, whose are the function's.
    pub lsm_form: bool,
    /// Whether this kernel has what the way to the bus proxy alone needs,
    /// read apart from the rest, or every name its BTF lacks; its numbers
    /// are among the others, 0 where they are missing, and are never
    /// assembled then.
    pub proxy: Result<(), Vec<String>>,
    /// What the programs that keep a socket's place need, read apart from
    /// the rest, so that a kernel lacking any of it still runs the others:
    /// the numbers, or every name its BTF lacks.
    pub place: Result<Places, Vec<String>>,
    /// What the program on `security_file_open` needs, read apart too
    /// (R-029).
    pub proc: Result<Procfs, Vec<String>>,
    /// What R-014's programs need beyond the place programs' numbers, read
    /// apart too.
    pub bulk: Result<BulkNums, Vec<String>>,
    /// What the exposed program needs, read apart too.
    pub listen: Result<ListenNums, Vec<String>>,
    /// What the tripwire's hold program needs, read apart too.
    pub signal: Result<SignalNums, Vec<String>>,
    /// What the programs called with one of the kernel's locks held need to
    /// find a task's cgroup with no lock, read apart too.
    pub links: Result<LinkNums, Vec<String>>,
    /// What R-033's two programs do with a session's dumping signal and its
    /// attach to a process outside it: told, refused, or in observe mode a
    /// would-be refusal; a program that is off is not loaded at all.
    pub signals: Verdict,
    pub attach: Verdict,
    /// Whether the exposed or the content switch is on, a kind whose
    /// sessions are refused the sockets as good as root
    /// (`model::Profile::root_sockets_refused`): the stream program then
    /// refuses them to a session whose entry says so
    /// (`reads::SESSION_ROOT_SOCKETS`). Off, the programs are as before.
    pub root_sockets: bool,
    /// Whether they are refused to every session, whatever its entry says
    /// (`--root-sockets all`): the stream program and the two that judge a
    /// socket handed over then refuse a socket named as good as root to any
    /// session, with no read of the flag. Built whether or not
    /// `root_sockets` is, so that the setting cannot be lost to the other.
    pub root_all: bool,
    /// Whether R-022's rename and link programs ask the kept map too, for
    /// what no session may move (`kept.rs`).
    pub kept: bool,
    /// What the programs that keep Guard's own files from a session's
    /// change of mode, owner or size need, read apart too.
    pub guard: Result<GuardNums, Vec<String>>,
    /// What the Guard programs do with a session's rename, removal and
    /// change of an attribute of one of Guard's own files and folders
    /// (`--guard-files`), and with its signal to one of Guard's programs
    /// (`--guard-signals`): told, refused, or in observe mode a would-be
    /// refusal; a program that is off is not loaded at all.
    pub guard_files: Verdict,
    pub guard_signals: Verdict,
    /// What the network layer's programs need, read apart too
    /// (`net.rs`), and what they are built for of this machine's.
    pub net: Result<super::net::NetNums, Vec<String>>,
    /// What counting the bytes a connection sent needs, read apart again.
    pub sent: Result<super::net::SentNums, Vec<String>>,
    /// Whether a connection is noted for that count.
    pub noting: bool,
    pub net_conf: super::net::NetConf,
    /// What the program on `security_bprm_check` needs, read apart too
    /// (R-046), and what it does with a session's run of a program from an
    /// open file: told, refused, or in observe mode a would-be refusal; a
    /// program that is off is not loaded at all.
    pub fd_exec: Result<FdExecNums, Vec<String>>,
    pub exec_by_fd: Verdict,
    /// What the program on `security_inode_setxattr` needs, read apart too
    /// (R-046): it only ever tells, so it reads no verdict.
    pub xattr: Result<XattrNums, Vec<String>>,
    /// What the program on `security_kernel_module_request` needs, read apart
    /// too (R-047), and what it does with a request it judges.
    pub module: Result<ModuleNums, Vec<String>>,
    pub module_loads: Verdict,
    /// What the Guard programs do with a session's change to a record of what
    /// happened (`--trace-programs`): told, refused, or in observe mode a
    /// would-be refusal; with it off the guard map holds no such record.
    pub trace_files: Verdict,
    /// What the device program needs, read apart too (R-102), and what it
    /// does with each class of node: told, refused, or in observe mode a
    /// would-be refusal; none for a class that is off, and a program with
    /// neither is not loaded.
    pub dev: Result<DevNums, Vec<String>>,
    pub device_capture: Option<Verdict>,
    pub device_raw: Option<Verdict>,
    /// The character majors the kernel gave NVMe's nodes at this boot, read
    /// when the program is made (`load::raw_majors_now`): each is a raw one.
    pub dev_raw_majors: Vec<u32>,
}

/// Where `security_bprm_check(bprm)` has the program being run, and where
/// `struct linux_binprm` keeps the name the kernel gives it: the path it was
/// given, or `/dev/fd/N` for `execveat(fd, "", AT_EMPTY_PATH)`.
#[derive(Clone, Debug)]
pub struct FdExecNums {
    pub bprm: i16,
    pub filename: i16,
}

impl FdExecNums {
    /// Each, by name from `btf`; every name it lacks, listed.
    pub fn from_btf(btf: &Btf) -> Result<FdExecNums, Vec<String>> {
        let mut n = Need { btf, missing: Vec::new() };
        n.func("security_bprm_check");
        let bprm = match btf.params("security_bprm_check").and_then(|ps| ps.iter().position(|x| x == "bprm")) {
            Some(i) => 8 * i as i16,
            None => {
                n.missing.push("the parameter bprm of security_bprm_check".into());
                0
            }
        };
        let s = FdExecNums { bprm, filename: n.off(&[("linux_binprm", "filename")], 0) };
        if n.missing.is_empty() { Ok(s) } else { Err(n.missing) }
    }
}

/// Where `security_inode_setxattr(idmap, dentry, name, value, size, flags)`
/// has the attribute's name and its size, for the program that tells a
/// session's set of a `user.` attribute large enough to carry a payload.
#[derive(Clone, Debug)]
pub struct XattrNums {
    pub name: i16,
    pub size: i16,
}

impl XattrNums {
    /// Each parameter by its name from `btf`; every name it lacks, listed.
    pub fn from_btf(btf: &Btf) -> Result<XattrNums, Vec<String>> {
        let mut n = Need { btf, missing: Vec::new() };
        n.func("security_inode_setxattr");
        let mut arg = |name: &str| match btf.params("security_inode_setxattr").and_then(|ps| ps.iter().position(|x| x == name)) {
            Some(i) => 8 * i as i16,
            None => {
                n.missing.push(format!("the parameter {name} of security_inode_setxattr"));
                0
            }
        };
        let s = XattrNums { name: arg("name"), size: arg("size") };
        if n.missing.is_empty() { Ok(s) } else { Err(n.missing) }
    }
}

/// Where `security_kernel_module_request(kmod_name)` has the module's name.
#[derive(Clone, Debug)]
pub struct ModuleNums {
    pub name: i16,
}

impl ModuleNums {
    /// Each, by name from `btf`; every name it lacks, listed.
    pub fn from_btf(btf: &Btf) -> Result<ModuleNums, Vec<String>> {
        let mut n = Need { btf, missing: Vec::new() };
        n.func("security_kernel_module_request");
        let name = match btf.params("security_kernel_module_request").and_then(|ps| ps.iter().position(|x| x == "kmod_name")) {
            Some(i) => 8 * i as i16,
            None => {
                n.missing.push("the parameter kmod_name of security_kernel_module_request".into());
                0
            }
        };
        if n.missing.is_empty() { Ok(ModuleNums { name }) } else { Err(n.missing) }
    }
}

/// Where `security_task_kill(p, info, sig, cred)` has the task signalled
/// and the signal, and `security_ptrace_access_check(child, mode)` the task
/// asked for, as a tracing program's context holds its arguments, for the
/// tripwire's hold programs.
#[derive(Clone, Debug)]
pub struct SignalNums {
    pub kill_task: i16,
    pub kill_sig: i16,
    /// `security_task_kill`'s `cred`, which a signal sent by `kill_pid_usb_asyncio`
    /// carries and `check_kill_permission` leaves NULL (`kernel/signal.c`,
    /// Linux 6.8; a NULL one was seen passed on 7.0.0-44). A program reads it
    /// with `bpf_get_func_arg`, never from the context, whose pointers the
    /// verifier takes as never NULL.
    pub kill_cred: i16,
    pub trace_child: i16,
    pub trace_mode: i16,
}

/// Where `security_inode_setattr(idmap, dentry, attr)` has the name changed
/// and the change asked for, and where `struct iattr` keeps which attributes
/// it changes, for the program that refuses a session's change of mode,
/// owner or size of one of Guard's own files.
#[derive(Clone, Debug)]
pub struct GuardNums {
    pub setattr_dentry: i16,
    pub setattr_attr: i16,
    /// `iattr.ia_valid`, four bytes.
    pub attr_valid: i16,
}

impl GuardNums {
    /// Each, by name from `btf`; every name it lacks, listed.
    pub fn from_btf(btf: &Btf) -> Result<GuardNums, Vec<String>> {
        let mut n = Need { btf, missing: Vec::new() };
        n.func("security_inode_setattr");
        let mut arg = |name: &str| match btf.params("security_inode_setattr").and_then(|ps| ps.iter().position(|x| x == name)) {
            Some(i) => 8 * i as i16,
            None => {
                n.missing.push(format!("the parameter {name} of security_inode_setattr"));
                0
            }
        };
        let (setattr_dentry, setattr_attr) = (arg("dentry"), arg("attr"));
        let g = GuardNums { setattr_dentry, setattr_attr, attr_valid: n.off(&[("iattr", "ia_valid")], 0) };
        if n.missing.is_empty() { Ok(g) } else { Err(n.missing) }
    }
}

/// Where the kernel keeps the cgroup a task is in, one for each hierarchy:
/// `task_struct.cgroups` is its `struct css_set`, whose `cgrp_links` heads a
/// list of `struct cgrp_cset_link`, one for each, which names the css_set and
/// the cgroup; a cgroup's root has its hierarchy's identifier.
#[derive(Clone, Debug)]
pub struct LinkNums {
    pub task_cgroups: i16,
    /// `css_set.cgrp_links`, a `list_head`, whose first member is the next.
    pub cset_links: i16,
    pub link_cgrp: i16,
    pub link_cset: i16,
    /// `cgrp_cset_link.cgrp_link`, the `list_head` in that list.
    pub link_entry: i16,
    pub cgroup_root: i16,
    pub root_hierarchy: i16,
    /// The BTF identifier of `struct cgroup`, for `bpf_rdonly_cast`.
    pub cgroup: i32,
}

impl LinkNums {
    /// Each, by name from `btf`; every name it lacks, listed.
    pub fn from_btf(btf: &Btf) -> Result<LinkNums, Vec<String>> {
        let mut n = Need { btf, missing: Vec::new() };
        let l = LinkNums {
            task_cgroups: n.off(&[("task_struct", "cgroups")], 0),
            cset_links: n.off(&[("css_set", "cgrp_links"), ("list_head", "next")], 0),
            link_cgrp: n.off(&[("cgrp_cset_link", "cgrp")], 0),
            link_cset: n.off(&[("cgrp_cset_link", "cset")], 0),
            link_entry: n.off(&[("cgrp_cset_link", "cgrp_link"), ("list_head", "next")], 0),
            cgroup_root: n.off(&[("cgroup", "root")], 0),
            root_hierarchy: n.off(&[("cgroup_root", "hierarchy_id")], 0),
            cgroup: n.struct_id("cgroup"),
        };
        if n.missing.is_empty() && l.size() > LINK_MAX {
            n.missing.push(format!("cgrp_cset_link's members within {LINK_MAX} bytes"));
        }
        if n.missing.is_empty() { Ok(l) } else { Err(n.missing) }
    }

    /// The bytes of a link that hold the members read.
    fn size(&self) -> i16 {
        self.link_cgrp.max(self.link_cset).max(self.link_entry) + 8
    }
}

impl SignalNums {
    /// Each, by name from `btf`; every name it lacks, listed.
    pub fn from_btf(btf: &Btf) -> Result<SignalNums, Vec<String>> {
        let mut n = Need { btf, missing: Vec::new() };
        n.func("security_task_kill");
        n.func("security_ptrace_access_check");
        let mut at = |function: &str, name: &str| match btf.params(function).and_then(|ps| ps.iter().position(|x| x == name)) {
            Some(i) => 8 * i as i16,
            None => {
                n.missing.push(format!("the parameter {name} of {function}"));
                0
            }
        };
        let s = SignalNums {
            kill_task: at("security_task_kill", "p"),
            kill_sig: at("security_task_kill", "sig"),
            kill_cred: at("security_task_kill", "cred"),
            trace_child: at("security_ptrace_access_check", "child"),
            trace_mode: at("security_ptrace_access_check", "mode"),
        };
        if n.missing.is_empty() { Ok(s) } else { Err(n.missing) }
    }
}

/// Where a `struct sock` keeps what the exposed program reads at a listen:
/// its bound port in the host's order and its bound IPv4 and IPv6
/// addresses, inside `__sk_common`, and its network namespace, whose
/// inode is `net.ns.inum`.
#[derive(Clone, Debug)]
pub struct ListenNums {
    pub skc_num: i16,
    pub skc_rcv_saddr: i16,
    pub skc_v6_rcv_saddr: i16,
    /// `sock_common.skc_net`, a `possible_net_t` whose one member is the
    /// namespace's pointer.
    pub skc_net: i16,
    pub net_inum: i16,
    /// `sock_common.skc_state`, one byte: a socket already listening is not
    /// recorded again.
    pub skc_state: i16,
}

impl ListenNums {
    /// Every number the exposed program needs, by name from `btf`; every
    /// name it lacks, listed.
    pub fn from_btf(btf: &Btf) -> Result<ListenNums, Vec<String>> {
        let mut n = Need { btf, missing: Vec::new() };
        let l = ListenNums {
            skc_num: n.off(&[("sock", "__sk_common"), ("sock_common", "skc_num")], 0),
            skc_rcv_saddr: n.off(&[("sock", "__sk_common"), ("sock_common", "skc_rcv_saddr")], 0),
            skc_v6_rcv_saddr: n.off(&[("sock", "__sk_common"), ("sock_common", "skc_v6_rcv_saddr")], 0),
            skc_net: n.off(&[("sock", "__sk_common"), ("sock_common", "skc_net")], 0),
            net_inum: n.off(&[("net", "ns"), ("ns_common", "inum")], 0),
            skc_state: n.off(&[("sock", "__sk_common"), ("sock_common", "skc_state")], 0),
        };
        if n.missing.is_empty() { Ok(l) } else { Err(n.missing) }
    }
}

/// The numbers R-014's programs use beyond the place programs' own.
#[derive(Clone, Debug)]
pub struct BulkNums {
    /// `security_path_truncate(path)`'s argument, and `path.dentry`.
    pub trunc_path: i16,
    pub path_dentry: i16,
    /// `security_inode_rename(..., flags)`'s flags, which a tracing program
    /// reads for an exchange.
    pub rename_flags: i16,
    /// `inode.i_generation`, which a file system gives each inode it makes,
    /// so that an inode given an earlier one's number is told apart.
    pub inode_gen: i16,
    /// `super_block.s_type` and `file_system_type.name`.
    pub sb_type: i16,
    pub fs_name: i16,
    /// ext4's birth time, where its types are in the kernel's BTF; where
    /// not, no birth is read and every file counts, as macOS counts a file
    /// whose birth is not reported.
    pub birth: Result<Birth, Vec<String>>,
}

/// Where ext4 keeps an inode's birth: `ext4_inode_info.i_crtime`, a
/// `timespec64`, around the inode the kernel hands out, its `vfs_inode`
/// (`fs/ext4/ext4.h`); and the structure's BTF identifier, for
/// `bpf_rdonly_cast`.
#[derive(Clone, Debug)]
pub struct Birth {
    pub vfs_inode: i16,
    pub crtime_sec: i16,
    pub crtime_nsec: i16,
    pub info: i32,
}

/// The numbers the program on `security_file_open` uses (R-029): where the
/// opened file's name and procfs's own inode lie, and the process it is
/// of.
#[derive(Clone, Debug)]
pub struct Procfs {
    /// `security_file_open(file)`'s argument.
    pub open_file: i16,
    /// `file.f_path.dentry`.
    pub file_dentry: i16,
    /// `dentry.d_name.len` and `dentry.d_name.name`.
    pub dentry_name_len: i16,
    pub dentry_name: i16,
    /// `super_block.s_magic`.
    pub sb_magic: i16,
    /// `proc_inode.vfs_inode`, the inode inside procfs's own, and
    /// `proc_inode.pid`, the process its entry is of (`fs/proc/internal.h`).
    pub proc_vfs_inode: i16,
    pub proc_pid: i16,
    /// `task_struct.thread_pid`.
    pub task_thread_pid: i16,
    /// The BTF identifier of `struct proc_inode`, for `bpf_rdonly_cast`.
    pub proc_inode: i32,
}

/// The numbers the program on `security_file_open` that judges a device node
/// uses (R-102), read apart from R-029's so that a kernel lacking either
/// still runs the other: where the opened file lies in the context, its
/// mode flags, and its inode's mode and device number.
#[derive(Clone, Debug)]
pub struct DevNums {
    /// `security_file_open(file)`'s argument.
    pub open_file: i16,
    /// `file.f_mode`, four bytes, whose bit 1 is `FMODE_WRITE`.
    pub file_mode: i16,
    /// `inode.i_mode`, two bytes, and `inode.i_rdev`, four, the kernel's own
    /// form of a node's major and minor.
    pub inode_mode: i16,
    pub inode_rdev: i16,
}

impl DevNums {
    /// Every number the device program needs, by name from `btf`; every name
    /// it lacks, listed.
    pub fn from_btf(btf: &Btf) -> Result<DevNums, Vec<String>> {
        let mut n = Need { btf, missing: Vec::new() };
        n.func("security_file_open");
        let open_file = match btf.params("security_file_open").and_then(|ps| ps.iter().position(|x| x == "file")) {
            Some(i) => 8 * i as i16,
            None => {
                n.missing.push("the parameter file of security_file_open".into());
                0
            }
        };
        let d = DevNums {
            open_file,
            file_mode: n.off(&[("file", "f_mode")], 0),
            inode_mode: n.off(&[("inode", "i_mode")], 0),
            inode_rdev: n.off(&[("inode", "i_rdev")], 0),
        };
        if n.missing.is_empty() { Ok(d) } else { Err(n.missing) }
    }
}

/// procfs's magic number (`PROC_SUPER_MAGIC`, `include/uapi/linux/magic.h`).
pub const PROC_SUPER_MAGIC: i32 = 0x9fa0;

/// The numbers the place programs use: members' offsets, and where each
/// attach point's arguments lie in its context, eight bytes apiece, as its
/// prototype in BTF orders them.
#[derive(Clone, Debug)]
pub struct Places {
    pub dentry_inode: i16,
    pub dentry_parent: i16,
    /// `dentry.d_name.len` and `dentry.d_name.name`.
    pub dentry_name_len: i16,
    pub dentry_name: i16,
    pub inode_mode: i16,
    pub mknod_dentry: i16,
    pub mknod_mode: i16,
    /// `vfs_mknod`'s return value, after its last argument.
    pub mknod_ret: i16,
    pub unlink_dentry: i16,
    pub rename_old: i16,
    pub rename_new: i16,
    pub free_inode: i16,
    /// Each folder's argument: `vfs_mknod`'s, `security_inode_unlink`'s
    /// and `security_inode_rename`'s two.
    pub mknod_dir: i16,
    pub unlink_dir: i16,
    pub rename_old_dir: i16,
    pub rename_new_dir: i16,
    /// `security_inode_mknod(dir, dentry, mode, dev)`,
    /// `security_inode_symlink(dir, dentry, old_name)` and
    /// `security_inode_link(old_dentry, dir, new_dentry)`.
    pub imknod_dir: i16,
    pub imknod_dentry: i16,
    pub imknod_mode: i16,
    pub symlink_dir: i16,
    pub symlink_dentry: i16,
    pub link_old: i16,
    pub link_dir: i16,
    pub link_new: i16,
    /// `security_inode_rmdir(dir, dentry)`'s folder removed.
    pub rmdir_dentry: i16,
}

/// The place programs' attach points, by name.
pub const PLACE_TARGETS: [(&str, &str); 8] = [
    ("made", "vfs_mknod"),
    ("gone", "security_inode_free"),
    ("unlink", "security_inode_unlink"),
    ("rename", "security_inode_rename"),
    ("mknod", "security_inode_mknod"),
    ("symlink", "security_inode_symlink"),
    ("hardlink", "security_inode_link"),
    ("rmdir", "security_inode_rmdir"),
];

/// The kinds of file a mode names, a socket's and a folder's, in Linux's
/// own numbers, which BTF does not carry (`include/uapi/linux/stat.h`).
pub const S_IFMT: i32 = 0o170000;
pub const S_IFSOCK: i32 = 0o140000;
pub const S_IFDIR: i32 = 0o040000;

/// How many folders above a socket file made outside every session are
/// kept from a session's renaming, at most.
pub const FOLDERS_UP: usize = 16;

/// The rule a place's refusal is first written under, which the daemon
/// names afresh by what the place is (`places.rs`).
pub const R_OTHER_APP: u32 = 18;

/// How many records each session may have written for each rule in a
/// second; the rest are counted, never written, so that a session looping
/// on a refused call cannot fill the ring buffer or the daemon.
pub const RECORDS_PER_SECOND: u32 = 32;
/// And every record with no session's cgroup, of processes judged by their
/// stamps or a window with none, at most this many a second in all, on top
/// of each one's own budget, so a session's many such processes cannot
/// fill the ring buffer the whole machine shares.
pub const SHARED_RECORDS_PER_SECOND: u32 = 128;

/// The counts map's entries, each per CPU: records held back by the
/// budget, and records the ring buffer had no room for.
pub const HELD: u32 = 0;
pub const RING_FULL: u32 = 1;
/// Files or folders the place maps had no room for.
pub const KEPT_FULL: u32 = 2;
/// Stamps the pending map had no room for.
pub const PENDING_FULL: u32 = 4;
/// A received socket's own mark, `unixrecvd`, full: counted here, the
/// always-made counts map, rather than the network layer's own state
/// map, since the mark itself is made whatever the network switch and
/// the daemon must read this whatever it is too.
pub const UNIXRECVD_FULL: u32 = 5;
/// Callers, and targets, whose cgroup [`cgroup_unlocked`] did not find.
pub const CALLER_UNFOUND: u32 = 6;
pub const TARGET_UNFOUND: u32 = 7;

/// The pending map's value: the process's start after boot, in clock ticks,
/// as `/proc` gives it, and when its last fork or exec was sent to the
/// connector, on the clock the connector's events carry; and how many
/// processes it holds, each until its last thread's exit. No hold after a loss
/// is kept here, since one would never reach the opens, which lineage judges
/// throughout.
pub const PENDING_SIZE: usize = 16;
pub const PENDING_MAX: usize = 65_536;
/// The lineage map's one value: the time on that clock before which every
/// fork and exec the connector was sent has been applied by the daemon's
/// lineage, its sessions' processes moved and its window map written; and
/// when the daemon said so, which it does at each read of the connector.
pub const LINEAGE_SIZE: usize = 16;
/// How long a word from the daemon stands: a lineage map not written for
/// longer is a daemon gone, and judges by its stamp no process but one in a
/// session other than a login's own ([`unapplied`]). The daemon writes
/// it at every read of the connector, every 50 ms when idle, and says it
/// again while a read's moves are left for a later step or `/proc` is read
/// again; the overseer ends a daemon whose worker does nothing for 30 s, so
/// the word stands as long.
pub const LIVE_NS: u64 = 30_000_000_000;
/// The lineage map's value for no judgement by stamps at all: every stamp
/// is before it.
pub const APPLIED_ALL: u64 = u64::MAX;

/// Each attach target and the programs' kinds, by name.
pub const TARGETS: [(&str, &str); 5] = [
    ("stream", "security_unix_stream_connect"),
    ("datagram", "security_unix_may_send"),
    ("tcp", "security_socket_connect"),
    ("send", "security_socket_sendmsg"),
    ("listen", "security_socket_listen"),
];

/// What [`Kernel::from_btf`] looks up, and every name it could not find.
struct Need<'a> {
    btf: &'a Btf,
    missing: Vec<String>,
}

impl Need<'_> {
    fn helper(&mut self, name: &str) -> i32 {
        let v = self.btf.enum_value(&format!("BPF_FUNC_{name}")).and_then(|v| i32::try_from(v).ok());
        v.unwrap_or_else(|| {
            self.missing.push(format!("the helper bpf_{name}"));
            0
        })
    }

    fn func(&mut self, name: &str) -> i32 {
        self.btf.func(name).and_then(|v| i32::try_from(v).ok()).unwrap_or_else(|| {
            self.missing.push(format!("the kernel function {name}"));
            0
        })
    }

    fn struct_id(&mut self, name: &str) -> i32 {
        self.btf.struct_id(name).and_then(|v| i32::try_from(v).ok()).unwrap_or_else(|| {
            self.missing.push(format!("struct {name}"));
            0
        })
    }

    fn raw(&mut self, s: &str, m: &str) -> u32 {
        self.btf.offset(s, m).unwrap_or_else(|| {
            self.missing.push(format!("{s}.{m}"));
            0
        })
    }

    /// The sum of members' offsets, each in the structure named before it.
    fn off(&mut self, path: &[(&str, &str)], extra: u32) -> i16 {
        let sum = path.iter().map(|(s, m)| self.raw(s, m)).sum::<u32>() + extra;
        i16::try_from(sum).unwrap_or_else(|_| {
            self.missing.push(format!("{path:?} within a 16-bit offset"));
            0
        })
    }
}

impl Kernel {
    /// Every number, by name from `btf`; every name it lacks, listed.
    pub fn from_btf(btf: &Btf, hierarchy: i32, ns_per_tick: i32) -> Result<Kernel, Vec<String>> {
        let mut n = Need { btf, missing: Vec::new() };
        let helper = Helpers {
            get_current_task_btf: n.helper("get_current_task_btf"),
            get_current_pid_tgid: n.helper("get_current_pid_tgid"),
            get_current_uid_gid: n.helper("get_current_uid_gid"),
            map_lookup_elem: n.helper("map_lookup_elem"),
            map_update_elem: n.helper("map_update_elem"),
            map_delete_elem: n.helper("map_delete_elem"),
            ringbuf_output: n.helper("ringbuf_output"),
            probe_read_kernel: n.helper("probe_read_kernel"),
            skc_to_unix_sock: n.helper("skc_to_unix_sock"),
            get_socket_cookie: n.helper("get_socket_cookie"),
            ktime_get_ns: n.helper("ktime_get_ns"),
            sock_from_file: n.helper("sock_from_file"),
            get_func_arg: btf.enum_value("BPF_FUNC_get_func_arg").and_then(|v| i32::try_from(v).ok()).unwrap_or(0),
        };
        // What only the way to the bus proxy needs, tallied apart.
        let mut px = Need { btf, missing: Vec::new() };
        let kfunc = Kfuncs {
            task_get_cgroup1: n.func("bpf_task_get_cgroup1"),
            cgroup_release: n.func("bpf_cgroup_release"),
            task_from_pid: n.func("bpf_task_from_pid"),
            task_release: n.func("bpf_task_release"),
            rdonly_cast: n.func("bpf_rdonly_cast"),
            cast_to_kern_ctx: px.func("bpf_cast_to_kern_ctx"),
            sock_addr_set_sun_path: px.func("bpf_sock_addr_set_sun_path"),
        };
        for (_, target) in TARGETS {
            n.func(target);
        }
        // `pid.tasks` is an array indexed by `enum pid_type`.
        let tgid = btf.enum_value("PIDTYPE_TGID").and_then(|v| u32::try_from(v).ok());
        let head = btf.element_size("pid", "tasks");
        let tasks_at = match (tgid, head) {
            (Some(t), Some(h)) => t * h,
            _ => {
                n.missing.push("PIDTYPE_TGID and the size of pid.tasks' elements".into());
                0
            }
        };
        // The bound name's length must be a value, as it is from 6.7 on,
        // never a pointer to one.
        if btf.member_is_pointer("bpf_sock_addr_kern", "uaddrlen") != Some(false) {
            px.missing.push("bpf_sock_addr_kern.uaddrlen as a value".into());
        }
        let off = Offsets {
            cgroup_level: n.off(&[("cgroup", "level")], 0),
            cgroup_kn: n.off(&[("cgroup", "kn")], 0),
            cgroup_parent: n.off(&[("cgroup", "self"), ("cgroup_subsys_state", "parent")], 0),
            css_cgroup: n.off(&[("cgroup_subsys_state", "cgroup")], 0),
            kn_id: n.off(&[("kernfs_node", "id")], 0),
            task_leader: n.off(&[("task_struct", "group_leader")], 0),
            task_start: n.off(&[("task_struct", "start_boottime")], 0),
            task_tgid: n.off(&[("task_struct", "tgid")], 0),
            task_signal: n.off(&[("task_struct", "signal")], 0),
            signal_live: n.off(&[("signal_struct", "live")], 0),
            task_mm: n.off(&[("task_struct", "mm")], 0),
            mm_exe: n.off(&[("mm_struct", "exe_file")], 0),
            file_inode: n.off(&[("file", "f_inode")], 0),
            inode_ino: n.off(&[("inode", "i_ino")], 0),
            inode_sb: n.off(&[("inode", "i_sb")], 0),
            sb_dev: n.off(&[("super_block", "s_dev")], 0),
            sk_peer_pid: n.off(&[("sock", "sk_peer_pid")], 0),
            sk_family: n.off(&[("sock", "__sk_common"), ("sock_common", "skc_family")], 0),
            pid_tgid_first: n.off(&[("pid", "tasks"), ("hlist_head", "first")], tasks_at),
            pid_nr: n.off(&[("pid", "numbers"), ("upid", "nr")], 0),
            unix_addr: n.off(&[("unix_sock", "addr")], 0),
            unix_len: n.off(&[("unix_address", "len")], 0),
            unix_path: n.off(&[("unix_address", "name"), ("sockaddr_un", "sun_path")], 0),
            unix_peer: n.off(&[("unix_sock", "peer")], 0),
            socket_sk: n.off(&[("socket", "sk")], 0),
            socket_type: n.off(&[("socket", "type")], 0),
            sa_family: n.off(&[("sockaddr", "sa_family")], 0),
            sin_port: n.off(&[("sockaddr_in", "sin_port")], 0),
            sin_addr: n.off(&[("sockaddr_in", "sin_addr")], 0),
            sin6_port: n.off(&[("sockaddr_in6", "sin6_port")], 0),
            sin6_addr: n.off(&[("sockaddr_in6", "sin6_addr")], 0),
            un_path: px.off(&[("sockaddr_un", "sun_path")], 0),
            kern_uaddr: px.off(&[("bpf_sock_addr_kern", "uaddr")], 0),
            kern_uaddrlen: px.off(&[("bpf_sock_addr_kern", "uaddrlen")], 0),
            msg_name: n.off(&[("msghdr", "msg_name")], 0),
            msg_namelen: n.off(&[("msghdr", "msg_namelen")], 0),
        };
        let sockaddr_in6 = n.struct_id("sockaddr_in6");
        let sockaddr_un = px.struct_id("sockaddr_un");
        let proxy = if px.missing.is_empty() { Ok(()) } else { Err(px.missing) };
        if n.missing.is_empty() {
            Ok(Kernel {
                helper,
                kfunc,
                off,
                sockaddr_in6,
                sockaddr_un,
                hierarchy,
                ns_per_tick,
                refuse: Verdict::Refused,
                bus: Verdict::Told,
                lsm_form: false,
                proxy,
                place: Places::from_btf(btf),
                proc: Procfs::from_btf(btf),
                bulk: BulkNums::from_btf(btf),
                listen: ListenNums::from_btf(btf),
                root_sockets: false,
                root_all: false,
                kept: true,
                guard: GuardNums::from_btf(btf),
                guard_files: Verdict::Told,
                guard_signals: Verdict::Told,
                net: super::net::NetNums::from_btf(btf),
                sent: super::net::SentNums::from_btf(btf),
                noting: true,
                net_conf: super::net::NetConf::default(),
                signal: SignalNums::from_btf(btf),
                links: LinkNums::from_btf(btf),
                signals: Verdict::Told,
                attach: Verdict::Told,
                fd_exec: FdExecNums::from_btf(btf),
                exec_by_fd: Verdict::Told,
                xattr: XattrNums::from_btf(btf),
                module: ModuleNums::from_btf(btf),
                module_loads: Verdict::Told,
                trace_files: Verdict::Told,
                dev: DevNums::from_btf(btf),
                device_capture: None,
                device_raw: None,
                dev_raw_majors: Vec::new(),
            })
        } else {
            Err(n.missing)
        }
    }
}

impl Kernel {
    /// Whether the programs that read a socket's name are built to refuse the
    /// sockets as good as root, and the container engines', to some
    /// session: those whose entry says so (`root_sockets`) or every one
    /// (`root_all`).
    pub const fn root_branch(&self) -> bool {
        self.root_sockets || self.root_all
    }
}

impl Procfs {
    /// Every number the program on `security_file_open` needs, by name from
    /// `btf`; every name it lacks, listed.
    pub fn from_btf(btf: &Btf) -> Result<Procfs, Vec<String>> {
        let mut n = Need { btf, missing: Vec::new() };
        n.func("security_file_open");
        let open_file = match btf.params("security_file_open").and_then(|ps| ps.iter().position(|x| x == "file")) {
            Some(i) => 8 * i as i16,
            None => {
                n.missing.push("the parameter file of security_file_open".into());
                0
            }
        };
        let p = Procfs {
            open_file,
            file_dentry: n.off(&[("file", "f_path"), ("path", "dentry")], 0),
            dentry_name_len: n.off(&[("dentry", "d_name"), ("qstr", "len")], 0),
            dentry_name: n.off(&[("dentry", "d_name"), ("qstr", "name")], 0),
            sb_magic: n.off(&[("super_block", "s_magic")], 0),
            proc_vfs_inode: n.off(&[("proc_inode", "vfs_inode")], 0),
            proc_pid: n.off(&[("proc_inode", "pid")], 0),
            task_thread_pid: n.off(&[("task_struct", "thread_pid")], 0),
            proc_inode: n.struct_id("proc_inode"),
        };
        if n.missing.is_empty() { Ok(p) } else { Err(n.missing) }
    }
}

impl BulkNums {
    /// Every number R-014's programs need beyond the place programs', by
    /// name from `btf`, and ext4's birth apart, where its types are there;
    /// every name it lacks, listed.
    pub fn from_btf(btf: &Btf) -> Result<BulkNums, Vec<String>> {
        let mut n = Need { btf, missing: Vec::new() };
        n.func("security_path_truncate");
        let trunc_path = match btf.params("security_path_truncate").and_then(|ps| ps.iter().position(|x| x == "path")) {
            Some(i) => 8 * i as i16,
            None => {
                n.missing.push("the parameter path of security_path_truncate".into());
                0
            }
        };
        let rename_flags = match btf.params("security_inode_rename").and_then(|ps| ps.iter().position(|x| x == "flags")) {
            Some(i) => 8 * i as i16,
            None => {
                n.missing.push("the parameter flags of security_inode_rename".into());
                0
            }
        };
        let b = BulkNums {
            trunc_path,
            path_dentry: n.off(&[("path", "dentry")], 0),
            rename_flags,
            inode_gen: n.off(&[("inode", "i_generation")], 0),
            sb_type: n.off(&[("super_block", "s_type")], 0),
            fs_name: n.off(&[("file_system_type", "name")], 0),
            birth: Birth::from_btf(btf),
        };
        if n.missing.is_empty() { Ok(b) } else { Err(n.missing) }
    }
}

impl Birth {
    /// ext4's birth, where its types are in the kernel's BTF, as where ext4
    /// is built into the kernel; every name it lacks, listed.
    pub fn from_btf(btf: &Btf) -> Result<Birth, Vec<String>> {
        let mut n = Need { btf, missing: Vec::new() };
        let b = Birth {
            vfs_inode: n.off(&[("ext4_inode_info", "vfs_inode")], 0),
            crtime_sec: n.off(&[("ext4_inode_info", "i_crtime"), ("timespec64", "tv_sec")], 0),
            crtime_nsec: n.off(&[("ext4_inode_info", "i_crtime"), ("timespec64", "tv_nsec")], 0),
            info: n.struct_id("ext4_inode_info"),
        };
        if n.missing.is_empty() { Ok(b) } else { Err(n.missing) }
    }
}

impl Places {
    /// Every number the place programs need, by name from `btf`, each
    /// argument found by its parameter's name; every name it lacks, listed.
    pub fn from_btf(btf: &Btf) -> Result<Places, Vec<String>> {
        let mut n = Need { btf, missing: Vec::new() };
        let mut arg = |f: &str, p: &str| -> i16 {
            let at = btf.params(f).and_then(|ps| ps.iter().position(|x| x == p));
            at.map_or_else(
                || {
                    n.missing.push(format!("the parameter {p} of {f}"));
                    0
                },
                |i| 8 * i as i16,
            )
        };
        let mknod_dentry = arg("vfs_mknod", "dentry");
        let mknod_mode = arg("vfs_mknod", "mode");
        let unlink_dentry = arg("security_inode_unlink", "dentry");
        let rename_old = arg("security_inode_rename", "old_dentry");
        let rename_new = arg("security_inode_rename", "new_dentry");
        let free_inode = arg("security_inode_free", "inode");
        let mknod_dir = arg("vfs_mknod", "dir");
        let unlink_dir = arg("security_inode_unlink", "dir");
        let rename_old_dir = arg("security_inode_rename", "old_dir");
        let rename_new_dir = arg("security_inode_rename", "new_dir");
        let imknod_dir = arg("security_inode_mknod", "dir");
        let imknod_dentry = arg("security_inode_mknod", "dentry");
        let imknod_mode = arg("security_inode_mknod", "mode");
        let symlink_dir = arg("security_inode_symlink", "dir");
        let symlink_dentry = arg("security_inode_symlink", "dentry");
        let link_old = arg("security_inode_link", "old_dentry");
        let link_dir = arg("security_inode_link", "dir");
        let link_new = arg("security_inode_link", "new_dentry");
        let rmdir_dentry = arg("security_inode_rmdir", "dentry");
        let mknod_ret = btf.params("vfs_mknod").map_or(0, |ps| 8 * ps.len() as i16);
        for (_, target) in PLACE_TARGETS {
            n.func(target);
        }
        let p = Places {
            dentry_inode: n.off(&[("dentry", "d_inode")], 0),
            dentry_parent: n.off(&[("dentry", "d_parent")], 0),
            dentry_name_len: n.off(&[("dentry", "d_name"), ("qstr", "len")], 0),
            dentry_name: n.off(&[("dentry", "d_name"), ("qstr", "name")], 0),
            inode_mode: n.off(&[("inode", "i_mode")], 0),
            mknod_dentry,
            mknod_mode,
            mknod_ret,
            unlink_dentry,
            rename_old,
            rename_new,
            free_inode,
            mknod_dir,
            unlink_dir,
            rename_old_dir,
            rename_new_dir,
            imknod_dir,
            imknod_dentry,
            imknod_mode,
            symlink_dir,
            symlink_dentry,
            link_old,
            link_dir,
            link_new,
            rmdir_dentry,
        };
        if n.missing.is_empty() { Ok(p) } else { Err(n.missing) }
    }
}

/// The record's place on each program's stack, and the keys after it.
pub(super) const REC: i16 = -(record::SIZE as i16);
pub(super) const K8: i16 = REC - 8;
pub(super) const PKEY: i16 = REC - 24;
pub(super) const K4: i16 = REC - 32;
pub(super) const LID1: i16 = REC - 40;
pub(super) const LID2: i16 = REC - 48;
pub(super) const VAL: i16 = REC - 56;
/// The budget's key, a session's cgroup and a rule, and a new entry.
pub(super) const BKEY: i16 = REC - 72;
pub(super) const BVAL: i16 = REC - 88;
/// A vacated place's key: its folder's device, the name's length, the
/// folder's inode, and the name's first 48 bytes.
pub(super) const VKEY: i16 = REC - 152;
const VNAME: usize = 48;
/// The flags of the session a window holds a process in, put there by
/// [`who`] for such a process (`reads.rs`, [`super::reads::WINDOW_SIZE`]).
pub(super) const WFLAGS: i16 = REC - 160;
/// The time, for [`who_pending`], below R-022's own places.
pub(super) const PNOW: i16 = REC - 240;
/// `guard_setattr`'s: whether the change names times alone, and what the guard
/// map held of the inode.
const TONLY: i16 = REC - 256;
const TBITS: i16 = REC - 264;
/// [`cgroup_unlocked`]'s, where a vacated place's key is in the programs that
/// keep places: a link as read, and the level, the identifier and the parent's
/// identifier of the cgroup found.
const LINK: i16 = VKEY;
const LINK_MAX: i16 = 40;
const CLEVEL: i16 = LINK + LINK_MAX;
const CID: i16 = CLEVEL + 8;
const CUP: i16 = CID + 8;
const _: () = assert!(CUP + 8 <= BVAL);
/// And how many links it has read in this walk, and how many walks it has made,
/// where R-022's names key is in its own programs.
const WALKED: i16 = NKEY;
const TRIED: i16 = NKEY + 8;

/// The place of a record's field on the stack.
pub(super) fn rec(field: usize) -> i16 {
    REC + field as i16
}

/// `R2 = R10 + off`, a key's or a value's place on the stack, for a call.
pub(super) fn at(a: &mut Asm, reg: u8, off: i16) {
    a.op(mov(reg, R10)).op(alu_imm(Alu::Add, reg, i32::from(off)));
}

/// The record and every key on the stack start as zeroes, so what the ring
/// buffer and the maps are given holds nothing else.
pub(super) fn zero(a: &mut Asm) {
    for off in (VKEY..0).step_by(8) {
        a.op(store_imm(DW, R10, off, 0));
    }
}

pub(super) fn code(rule: u32, v: Verdict) -> i32 {
    record::code(rule, v) as i32
}

/// Whether the calling process is a session's: its cgroup in Guard's
/// hierarchy below the root, with its depth and identifier put in the
/// record; or, held by a window before its move, in the daemon's window
/// map with the start it has, whose session is taken over the cgroup's
/// whenever it is the deeper, as a script's root inside an agent's session
/// before its move: its depth, its cgroup's identifier, 0 where none is
/// made yet, and its flags at
/// [`WFLAGS`]. Falls through for a session's caller, and jumps to
/// `outside` for any other. Uses R0 to R5 and R7 to R9.
pub(super) fn who(a: &mut Asm, k: &Kernel, f: &Fds, outside: &'static str) {
    who_in(a, k, f, outside, false, "");
}

/// [`who`], and a process whose last fork or exec the daemon's lineage has
/// not applied yet judged a script's session inside another, at depth 2 by
/// a window with no cgroup, whatever else says: its stamp in the pending map,
/// of the process now at its number by its start, at or after the time the
/// lineage map says lineage is applied to. Once the daemon has not said so
/// within [`LIVE_NS`], or has withdrawn its word, only a process already in a
/// session is judged so: what an agent starts while the daemon is gone may be
/// a script, and nothing places it. One in no session is as likely the
/// developer's, and one in a remote login's own is the developer's too, so
/// both are let through. The place and reads programs judge so; the
/// connections' programs judge by what is applied alone, so a developer's new
/// process is never refused the bus or a server for it.
fn who_pending(a: &mut Asm, k: &Kernel, f: &Fds, outside: &'static str) {
    who_in(a, k, f, outside, true, "");
}

/// Whether the calling process is one the daemon's lineage has not yet
/// applied: its stamp in the pending map, of the process now at its number by
/// its start in clock ticks, not before the applied time; or no stamp while
/// the pending map overflowed after that time. To `yes` or `no`, `p` naming
/// the labels. `old` is emitted for a daemon that is gone, its word withdrawn
/// or older than [`LIVE_NS`], a word said after the program read the time
/// being fresh: it falls through to be judged so all the same, leaving R7 and
/// 0 at [`K8`], or jumps away. Uses R0 to R5, R7 and R8, and the stack's
/// [`PNOW`], [`K4`], which it leaves holding the caller's number, and [`K8`].
fn unapplied(a: &mut Asm, k: &Kernel, f: &Fds, p: &str, yes: &str, no: &str, old: impl FnOnce(&mut Asm)) {
    let (yes, no) = (yes.to_owned(), no.to_owned());
    let (live, gone, nostamp) = (format!("{p}_live"), format!("{p}_gone"), format!("{p}_nostamp"));
    a.op(call(k.helper.ktime_get_ns))
        .op(store(DW, R10, PNOW, R0)) // now
        .op(call(k.helper.get_current_pid_tgid))
        .op(alu_imm(Alu::Rsh, R0, 32))
        .op(store(W, R10, K4, R0)) // the caller's process
        .op(store_imm(DW, R10, K8, 0))
        .ops(&map(R1, f.lineage));
    at(a, R2, K8);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, no.clone())
        .op(mov(R7, R0)) // R7 = how far lineage is applied, and when said
        .op(load(DW, R1, R7, 8)) // when the daemon said so
        .jump_imm(Cond::Eq, R1, 0, gone.clone()) // its word withdrawn
        .op(load(DW, R2, R10, PNOW))
        .jump_reg(Cond::Gt, R1, R2, live.clone()) // said after the program read the time: fresh
        .op(alu(Alu::Sub, R2, R1))
        .ops(&wide(R3, LIVE_NS, 0))
        .jump_reg(Cond::Gt, R2, R3, gone.clone())
        .goto(live.clone())
        .label(gone);
    old(a);
    a.label(live).ops(&map(R1, f.pending));
    at(a, R2, K4);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, nostamp.clone())
        .op(mov(R8, R0)) // R8 = its stamp's entry
        .op(call(k.helper.get_current_task_btf))
        .op(load(DW, R1, R0, k.off.task_leader))
        .jump_imm(Cond::Eq, R1, 0, no.clone())
        .op(load(DW, R1, R1, k.off.task_start)) // its start after boot, in nanoseconds
        .op(alu_imm(Alu::Div, R1, k.ns_per_tick)) // in clock ticks, as /proc gives it
        .op(load(DW, R2, R8, 0)) // the stamped process's
        .jump_reg(Cond::Ne, R1, R2, nostamp.clone()) // another process given the number since
        .op(load(DW, R1, R7, 0)) // the time lineage is applied to
        .op(load(DW, R2, R8, 8)) // its stamp
        .jump_reg(Cond::Gt, R1, R2, no.clone()) // applied
        .goto(yes.clone())
        // No stamp: judged strict only while the map overflowed past what
        // lineage has applied.
        .label(nostamp)
        .ops(&map(R1, f.overflow));
    at(a, R2, K8);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, no.clone())
        .op(load(DW, R1, R0, 0)) // when the map last had no room
        .jump_imm(Cond::Eq, R1, 0, no.clone())
        .op(load(DW, R2, R7, 0))
        .jump_reg(Cond::Gt, R2, R1, no.clone()) // applied past it
        .goto(yes.clone());
}

/// How many links of a css_set [`cgroup_unlocked`] reads at most, one for each
/// hierarchy mounted, and how many times it reads them in all.
pub const LINKS: usize = 32;
pub const TRIES: usize = 4;

/// The task in R7's cgroup in Guard's hierarchy, found with no lock: its level
/// in R8 and its identifier in R9, and for a `target` its parent's identifier
/// at [`CUP`], each 0 for none. For the programs called with the target's
/// `alloc_lock` or with `tasklist_lock` held, which must not wait for
/// `css_set_lock` as `bpf_task_get_cgroup1` does (`task_get_cgroup1`,
/// `kernel/cgroup/cgroup-v1.c`).
///
/// The locks those programs still take are a hash map's, of its bucket and its
/// free list (`kernel/bpf/hashtab.c`, `kernel/bpf/bpf_lru_list.c`,
/// `kernel/bpf/percpu_freelist.c`), and the ring buffer's
/// (`kernel/bpf/ringbuf.c`). Each is a raw spinlock or, on 7.0 for all but the
/// lists of `bpf_lru_list.c`, a resilient one, inside which the kernel takes
/// neither of those two. `bpf_task_release` may free a task, which it leaves to
/// `call_rcu`, as `free_pid` does inside `tasklist_lock`.
///
/// Uses R0 to R5, [`K4`], [`K8`] and [`LINK`] on; `l` begins its labels.
///
/// What it rests on, in `kernel/cgroup/cgroup.c` of Linux 6.8 and 7.0. A
/// program that may not sleep runs in an RCU section. A task holds a use of the
/// css_set it points at, and `put_css_set_locked` takes one with no use left
/// out of the table, so it is never used again, and frees it after a grace
/// period: a css_set the task points at both before and after the walk was in
/// use throughout. Its links, though, are freed at once: with it, by
/// `put_css_set_locked`, which the second read of `task->cgroups` shows, the
/// task having been moved first; and by `cgroup_destroy_root` when another
/// hierarchy is removed, with the task still pointing at the css_set. Each
/// link is therefore copied by `bpf_probe_read_kernel`, which no address makes
/// fault or wait, and is used only if it names this css_set: one freed and
/// used again for another does not, unless the processor reorders reads and the
/// hierarchy is removed in that instant, which needs root. One used again for this same css_set does,
/// at another place in the list, so that the walk may pass over Guard's link,
/// and a processor that reorders reads may see a link just added by
/// `link_css_set`, when a hierarchy is mounted, with members still 0. Every
/// css_set is linked to every hierarchy mounted (`cgroup_setup_root`,
/// `find_css_set`), so a list that ends with no link of Guard's was changed
/// under the walk. On any of these the walk starts again. A cgroup outlives
/// its links by a grace period (`css_release_work_fn`, `cgroup_free_root`), so
/// the one a link names is there to read.
///
/// A walk that finds none in [`TRIES`], as of a list with Guard's link past the
/// first [`LINKS`], gives no cgroup, and is counted. The caller is then judged
/// by the window map, as a task in no cgroup is, and passes if that holds no
/// entry for it; a target is then in no session, so that a session's act on it
/// is refused or told.
///
/// The walk and its restart each jump backward, counted at [`WALKED`] and
/// [`TRIED`] by numbers the verifier knows at every turn, so that it follows
/// each to its end: a run reads at most [`TRIES`] times [`LINKS`] links.
fn cgroup_unlocked(a: &mut Asm, k: &Kernel, n: &LinkNums, f: &Fds, l: &str, target: bool) {
    let w = |name: &str| format!("{l}_{name}");
    let none = |a: &mut Asm| {
        for to in [CLEVEL, CID, CUP] {
            a.op(store_imm(DW, R10, to, 0));
        }
    };
    a.op(store_imm(DW, R10, TRIED, 0)).label(w("try"));
    none(a);
    a.op(store_imm(DW, R10, WALKED, 0)).op(load(DW, R8, R7, n.task_cgroups)); // R8 = its css_set
    at(a, R1, LINK + n.link_entry);
    a.op(mov_imm(R2, 8))
        .op(mov(R3, R8))
        .op(alu_imm(Alu::Add, R3, i32::from(n.cset_links)))
        .op(call(k.helper.probe_read_kernel)) // the first link
        .jump_imm(Cond::Ne, R0, 0, w("again"))
        .label(w("link"))
        .op(load(DW, R9, R10, LINK + n.link_entry)) // R9 = the next link's place in the list
        .op(mov(R1, R8))
        .op(alu_imm(Alu::Add, R1, i32::from(n.cset_links)))
        .jump_reg(Cond::Eq, R9, R1, w("again")) // the list's head again: its end, and no link of Guard's
        .op(load(DW, R1, R10, WALKED))
        .jump_imm(Cond::Eq, R1, LINKS as i32, w("again")) // longer than is read
        .op(alu_imm(Alu::Add, R1, 1))
        .op(store(DW, R10, WALKED, R1));
    at(a, R1, LINK);
    a.op(mov_imm(R2, i32::from(n.size())))
        .op(mov(R3, R9))
        .op(alu_imm(Alu::Add, R3, -i32::from(n.link_entry)))
        .op(call(k.helper.probe_read_kernel)) // the link, or none at an address not the kernel's
        .jump_imm(Cond::Ne, R0, 0, w("again"))
        .op(load(DW, R1, R10, LINK + n.link_cset))
        .jump_reg(Cond::Ne, R1, R8, w("again")) // another css_set's: freed and used again
        .op(load(DW, R1, R10, LINK + n.link_cgrp))
        .jump_imm(Cond::Eq, R1, 0, w("again"))
        .op(mov_imm(R2, n.cgroup))
        .op(kcall(k.kfunc.rdonly_cast)) // R0 = its cgroup
        .op(load(DW, R1, R0, n.cgroup_root))
        .jump_imm(Cond::Eq, R1, 0, w("again"))
        .op(load(W, R1, R1, n.root_hierarchy))
        .jump_imm(Cond::Ne, R1, k.hierarchy, w("link"))
        .op(load(W, R1, R0, k.off.cgroup_level))
        .op(store(DW, R10, CLEVEL, R1))
        .op(load(DW, R1, R0, k.off.cgroup_kn)) // its kernfs node
        .jump_imm(Cond::Eq, R1, 0, w("walked"))
        .op(load(DW, R1, R1, k.off.kn_id))
        .op(store(DW, R10, CID, R1));
    if target {
        a.op(load(DW, R1, R0, k.off.cgroup_parent)) // the cgroup above it
            .jump_imm(Cond::Eq, R1, 0, w("walked"))
            .op(load(DW, R1, R1, k.off.css_cgroup))
            .jump_imm(Cond::Eq, R1, 0, w("walked"))
            .op(load(DW, R1, R1, k.off.cgroup_kn))
            .jump_imm(Cond::Eq, R1, 0, w("walked"))
            .op(load(DW, R1, R1, k.off.kn_id))
            .op(store(DW, R10, CUP, R1));
    }
    // An atomic operation that gives the old value, and that succeeds, is a
    // full barrier, so the read below is not made before those above.
    a.label(w("walked"))
        .op(store_imm(DW, R10, K8, 0))
        .op(mov_imm(R0, 0))
        .op(mov_imm(R1, 0))
        .op(cmpxchg(R10, K8, R1))
        .op(load(DW, R1, R7, n.task_cgroups))
        .jump_reg(Cond::Eq, R1, R8, w("settled"))
        .label(w("again"))
        .op(load(DW, R1, R10, TRIED))
        .op(alu_imm(Alu::Add, R1, 1))
        .op(store(DW, R10, TRIED, R1))
        .jump_imm(Cond::Ne, R1, TRIES as i32, w("try"));
    none(a);
    bump(a, k, f, if target { TARGET_UNFOUND } else { CALLER_UNFOUND }, w("settled"));
    a.label(w("settled")).op(load(DW, R8, R10, CLEVEL)).op(load(DW, R9, R10, CID));
}

/// [`who`] for a program called with one of the kernel's locks held: the
/// caller's cgroup by [`cgroup_unlocked`], and the rest the same.
fn who_unlocked(a: &mut Asm, k: &Kernel, n: &LinkNums, f: &Fds, outside: &'static str) {
    a.op(call(k.helper.get_current_task_btf)).op(mov(R7, R0)); // R7 = the calling task
    cgroup_unlocked(a, k, n, f, "wc", false);
    a.jump_imm(Cond::Sgt, R8, 2, "who_cgroup"); // deeper than a session is: none
    who_judged(a, k, f, outside, false, "");
}

fn who_in(a: &mut Asm, k: &Kernel, f: &Fds, outside: &str, pending: bool, l: &str) {
    let w = |name: &str| format!("{l}{name}");
    a.op(call(k.helper.get_current_task_btf)) // R0 = the calling task
        .op(mov(R1, R0))
        .op(mov_imm(R2, k.hierarchy))
        .op(kcall(k.kfunc.task_get_cgroup1)) // R0 = its cgroup in Guard's hierarchy, held, or none
        .op(mov_imm(R8, 0)) // R8 = its depth, 0 at the root or for none
        .op(mov_imm(R9, 0)) // R9 = its identifier
        .jump_imm(Cond::Eq, R0, 0, w("who_window"))
        .op(mov(R7, R0))
        .op(load(W, R8, R7, k.off.cgroup_level))
        .op(load(DW, R1, R7, k.off.cgroup_kn)) // its kernfs node
        .jump_imm(Cond::Eq, R1, 0, w("who_release"))
        .op(load(DW, R9, R1, k.off.kn_id))
        .label(w("who_release"))
        .op(mov(R1, R7))
        .op(kcall(k.kfunc.cgroup_release)) // the cgroup let go
        .jump_imm(Cond::Sgt, R8, 2, w("who_cgroup")); // deeper than a session is: none
    who_judged(a, k, f, outside, pending, l);
}

/// The rest of [`who_in`], with the depth of the caller's cgroup in Guard's
/// hierarchy in R8 and its identifier in R9, 0 for none.
fn who_judged(a: &mut Asm, k: &Kernel, f: &Fds, outside: &str, pending: bool, l: &str) {
    let w = |name: &str| format!("{l}{name}");
    let judged = if pending { w("who_judged") } else { w("who_session") };
    // The daemon's window map, by the process's number, two deep too, where
    // an agent's cgroup inside a remote login is.
    a.label(w("who_window"))
        .op(call(k.helper.get_current_pid_tgid))
        .op(alu_imm(Alu::Rsh, R0, 32)) // R0 = the process, its thread group
        .op(store(W, R10, K4, R0))
        .ops(&map(R1, f.window));
    at(a, R2, K4);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, w("who_cgroup"))
        .op(mov(R7, R0)) // R7 = the window's entry
        .op(call(k.helper.get_current_task_btf))
        .op(load(DW, R1, R0, k.off.task_leader)) // its thread group's leader
        .jump_imm(Cond::Eq, R1, 0, w("who_cgroup"))
        .op(load(DW, R1, R1, k.off.task_start)) // its start after boot, in nanoseconds
        .op(alu_imm(Alu::Div, R1, k.ns_per_tick)) // in clock ticks, as /proc gives it
        .op(load(DW, R2, R7, 0)) // its start as recorded, in clock ticks
        .jump_reg(Cond::Ne, R1, R2, w("who_cgroup")) // another process given the number since
        .op(load(W, R2, R7, 16)) // its session's depth
        .jump_reg(Cond::Sgt, R2, R8, w("who_take")) // deeper than its cgroup's
        .jump_reg(Cond::Ne, R2, R8, w("who_cgroup")) // shallower
        .jump_imm(Cond::Ne, R8, 2, w("who_cgroup")) // as deep, one deep: the cgroup's
        // As deep, two deep: a script's session other than its cgroup's,
        // as a script's root still in an agent's cgroup inside a remote
        // login is, held apart as one in an agent's one deep is; an
        // agent's window, or its cgroup's own session, the cgroup's.
        .op(load(W, R1, R7, 20))
        .op(alu_imm(Alu::And, R1, super::reads::SESSION_READS as i32))
        .jump_imm(Cond::Eq, R1, 0, w("who_cgroup"))
        .op(load(DW, R1, R7, 8))
        .jump_reg(Cond::Eq, R1, R9, w("who_cgroup"))
        .label(w("who_take"))
        .op(store(W, R10, rec(record::LEVEL), R2))
        .op(load(DW, R2, R7, 8)) // its session's cgroup, 0 where none is made yet
        .op(store(DW, R10, rec(record::CGID), R2))
        .op(load(W, R2, R7, 20)) // its session's flags
        .op(store(W, R10, WFLAGS, R2))
        .op(store_imm(W, R10, rec(record::WINDOW), 1))
        .goto(judged)
        // Its cgroup's session, if any.
        .label(w("who_cgroup"))
        .jump_imm(Cond::Eq, R8, 0, if pending { w("who_pending") } else { outside.to_owned() })
        .op(store(W, R10, rec(record::LEVEL), R8))
        .op(store(DW, R10, rec(record::CGID), R9));
    if pending {
        // Two deep: a script's session, or one the sessions map does not
        // hold, is judged the strict way already; an agent's inside a remote
        // login is asked for its stamps as one deep is.
        a.label(w("who_judged"))
            .op(load(W, R1, R10, rec(record::LEVEL)))
            .jump_imm(Cond::Slt, R1, 2, w("who_pending"))
            .op(load(W, R1, R10, rec(record::WINDOW)))
            .jump_imm(Cond::Eq, R1, 0, w("who_by_map"))
            .op(load(W, R1, R10, WFLAGS))
            .op(alu_imm(Alu::And, R1, super::reads::SESSION_READS as i32))
            .jump_imm(Cond::Ne, R1, 0, w("who_session"))
            .goto(w("who_pending"))
            .label(w("who_by_map"))
            .op(load(DW, R1, R10, rec(record::CGID)))
            .op(store(DW, R10, K8, R1))
            .ops(&map(R1, f.sessions));
        at(a, R2, K8);
        a.op(call(k.helper.map_lookup_elem))
            .jump_imm(Cond::Eq, R0, 0, w("who_session"))
            .op(load(W, R1, R0, 0))
            .op(alu_imm(Alu::And, R1, super::reads::SESSION_READS as i32))
            .jump_imm(Cond::Ne, R1, 0, w("who_session"))
            .label(w("who_pending"));
        unapplied(a, k, f, &w("wp"), &w("who_unapplied"), &w("who_stamped"), |a| {
            a.op(load(W, R1, R10, rec(record::LEVEL)))
                .jump_imm(Cond::Eq, R1, 0, w("who_stamped")) // in no session
                .op(load(W, R1, R10, rec(record::WINDOW)))
                .jump_imm(Cond::Eq, R1, 0, w("who_gone_map"))
                .op(load(W, R1, R10, WFLAGS))
                .goto(w("who_login"))
                .label(w("who_gone_map"))
                .op(load(DW, R1, R10, rec(record::CGID)))
                .op(store(DW, R10, K8, R1))
                .ops(&map(R1, f.sessions));
            at(a, R2, K8);
            a.op(call(k.helper.map_lookup_elem))
                .op(store_imm(DW, R10, K8, 0))
                .jump_imm(Cond::Eq, R0, 0, w("who_stamped")) // a session not known, judged the strict way already
                .op(load(W, R1, R0, 0))
                .label(w("who_login"))
                .op(alu_imm(Alu::And, R1, super::reads::SESSION_LOGIN as i32))
                .jump_imm(Cond::Ne, R1, 0, w("who_stamped"))
                .label(w("who_gone"));
        });
        a.label(w("who_unapplied"))
            // Not applied yet: a script's session inside another.
            .op(store_imm(W, R10, rec(record::LEVEL), 2))
            .op(store_imm(DW, R10, rec(record::CGID), 0))
            .op(store_imm(W, R10, rec(record::WINDOW), 1))
            .op(store_imm(W, R10, WFLAGS, super::reads::SESSION_READS as i32))
            .goto(w("who_session"))
            // As lineage has it: outside every session where nothing said one.
            .label(w("who_stamped"))
            .op(load(W, R1, R10, rec(record::LEVEL)))
            .jump_imm(Cond::Eq, R1, 0, outside.to_owned());
    }
    a.label(w("who_session"));
}

/// The listener's bound name, read from its socket into the record, and
/// its rule and verdict from the names map: to `found` with the code in the
/// record, or to `not_found`. R1 holds the listener's `struct sock`.
fn by_name(a: &mut Asm, k: &Kernel, f: &Fds, found: &'static str, not_found: &'static str) {
    a.op(call(k.helper.skc_to_unix_sock)) // R0 = it as a Unix socket, or none
        .jump_imm(Cond::Eq, R0, 0, not_found)
        .op(load(DW, R1, R0, k.off.unix_addr)) // R1 = the address it was bound with
        .jump_imm(Cond::Eq, R1, 0, not_found)
        .op(load(W, R2, R1, k.off.unix_len)) // its length, the family's two bytes in it
        .op(alu_imm(Alu::Add, R2, -2)) // R2 = its path's bytes, the NUL among them
        .jump_imm(Cond::Sle, R2, 0, not_found)
        .jump_imm(Cond::Sgt, R2, 108, not_found)
        .op(mov(R3, R1))
        .op(alu_imm(Alu::Add, R3, i32::from(k.off.unix_path))); // R3 = the path
    at(a, R1, rec(record::NAME));
    a.op(call(k.helper.probe_read_kernel)) // the name, into the record
        .ops(&map(R1, f.names));
    at(a, R2, rec(record::NAME));
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, not_found)
        .op(load(W, R1, R0, 0)) // its rule and verdict
        .op(store(W, R10, rec(record::CODE), R1))
        .goto(found);
}

/// One more in the counts map's entry `index`, this CPU's, then to `done`.
/// One record budget, the bucket keyed at [`BKEY`]: at most `limit` records
/// in its second, R8 holding now; to `held` past it, else to `next`, `p`
/// naming the labels. Uses R0 to R5.
fn budget_or(a: &mut Asm, k: &Kernel, f: &Fds, limit: i32, p: &str, next: &str, held: &str) {
    let (fresh, reset) = (format!("{p}_fresh"), format!("{p}_reset"));
    a.ops(&map(R1, f.budget));
    at(a, R2, BKEY);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, fresh.clone())
        .op(load(DW, R1, R0, 0)) // when its second began
        .op(mov(R2, R8))
        .op(alu(Alu::Sub, R2, R1))
        .jump_imm(Cond::Gt, R2, 999_999_999, reset.clone())
        .op(load(DW, R1, R0, 8)) // how many written in it
        .jump_imm(Cond::Gt, R1, limit - 1, held.to_owned())
        .op(alu_imm(Alu::Add, R1, 1))
        .op(store(DW, R0, 8, R1))
        .goto(next.to_owned())
        .label(reset)
        .op(store(DW, R0, 0, R8))
        .op(store_imm(DW, R0, 8, 1))
        .goto(next.to_owned())
        .label(fresh)
        .op(store(DW, R10, BVAL, R8))
        .op(store_imm(DW, R10, BVAL + 8, 1))
        .ops(&map(R1, f.budget));
    at(a, R2, BKEY);
    at(a, R3, BVAL);
    a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem)).goto(next.to_owned());
}

pub(super) fn bump(a: &mut Asm, k: &Kernel, f: &Fds, index: u32, done: impl Into<super::asm::Label>) {
    a.op(store_imm(W, R10, K4, index as i32)).ops(&map(R1, f.counts));
    at(a, R2, K4);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, done)
        .op(load(DW, R1, R0, 0))
        .op(alu_imm(Alu::Add, R1, 1))
        .op(store(DW, R0, 0, R1));
}

/// The record to the ring buffer, within the session's budget for its
/// rule, then the verdict: `EPERM` for a refusal, 0 for a told case; and
/// the `allow` and `refuse` exits. A record past the budget, or one the
/// ring buffer has no room for, is counted instead; the verdict is the
/// same.
pub(super) fn tell(a: &mut Asm, k: &Kernel, f: &Fds, kind: Kind) {
    a.label("tell")
        .op(call(k.helper.get_current_pid_tgid))
        .op(store(DW, R10, rec(record::PID_TGID), R0)) // the caller's process and thread
        .op(store_imm(W, R10, rec(record::KIND), kind as i32))
        // Its thread group's start, so that the daemon names only that process.
        .op(call(k.helper.get_current_task_btf))
        .op(load(DW, R1, R0, k.off.task_leader))
        .jump_imm(Cond::Eq, R1, 0, "tell_budget")
        .op(load(DW, R1, R1, k.off.task_start))
        .op(store(DW, R10, rec(record::START), R1))
        .label("tell_budget")
        // The budget: by the session's cgroup and the rule; or for a process
        // judged by a window or its stamp, with no cgroup, by the process
        // itself, its top bit set so it is no cgroup's, and then by every such
        // record's together.
        .op(load(W, R1, R10, rec(record::CODE)))
        .op(alu_imm(Alu::Rsh, R1, 8))
        .op(store(DW, R10, BKEY + 8, R1));
    if matches!(kind, Kind::BulkUnlink | Kind::BulkRename | Kind::BulkTrunc | Kind::BulkLink) {
        // R-014's change that trips the limit, told once, by a budget of its
        // own, which the session's asks and refusals cannot spend.
        a.op(load(W, R1, R10, rec(record::END)))
            .op(alu_imm(Alu::And, R1, record::END_TRIPPED as i32))
            .jump_imm(Cond::Eq, R1, 0, "tell_key")
            .op(load(DW, R1, R10, BKEY + 8))
            .op(alu_imm(Alu::Or, R1, 0x100))
            .op(store(DW, R10, BKEY + 8, R1))
            .label("tell_key");
    }
    a.op(call(k.helper.ktime_get_ns))
        .op(mov(R8, R0)) // R8 = now
        .op(load(DW, R1, R10, rec(record::CGID)))
        .jump_imm(Cond::Eq, R1, 0, "tell_own")
        .op(store(DW, R10, BKEY, R1));
    budget_or(a, k, f, RECORDS_PER_SECOND as i32, "tb", "tell_out", "tell_count");
    a.label("tell_own");
    own_key(a);
    budget_or(a, k, f, RECORDS_PER_SECOND as i32, "tp", "tell_shared", "tell_count");
    a.label("tell_shared").ops(&wide(R1, 1 << 63, 0)).op(store(DW, R10, BKEY, R1));
    budget_or(a, k, f, SHARED_RECORDS_PER_SECOND as i32, "ts", "tell_out", "tell_count_own");
    a.label("tell_out").ops(&map(R1, f.events));
    at(a, R2, REC);
    a.op(mov_imm(R3, record::SIZE as i32))
        .op(mov_imm(R4, 0))
        .op(call(k.helper.ringbuf_output)) // the record, for the daemon to tell
        .jump_imm(Cond::Eq, R0, 0, "verdict");
    bump(a, k, f, RING_FULL, "verdict");
    // A refusal past the budget is counted, exactly, for its session and rule,
    // in the held map the daemon reads, so a session that spends its budget on
    // one refusal cannot then refuse itself other things uncounted; one past
    // the shared budget, for its process. A told case is not a refusal, and is
    // not counted.
    a.goto("verdict").label("tell_count_own");
    own_key(a);
    a.label("tell_count")
        .op(load(W, R1, R10, rec(record::CODE)))
        .op(alu_imm(Alu::And, R1, 0xff))
        .jump_imm(Cond::Eq, R1, Verdict::Told as i32, "tell_held");
    // The place refused, beside the budget's key, folded from the words of
    // its record that tell it apart, by the daemon's key, so a place refused
    // again is one key and different places many, and never from a word the
    // session names freely.
    a.ops(&wide(R1, PLACE_FOLD_BASIS ^ f.place_key, 0)).ops(&wide(R3, PLACE_FOLD_PRIME, 0));
    let fold_word = |a: &mut Asm, size: u8, off: usize| {
        a.op(load(size, R2, R10, rec(off))).op(alu(Alu::Xor, R1, R2)).op(alu(Alu::Mul, R1, R3));
    };
    for off in place_base_words(kind) {
        fold_word(a, DW, *off);
    }
    match place_words(kind) {
        PlaceWords::Name => (0..record::NAME_LEN).step_by(8).for_each(|o| fold_word(a, DW, record::NAME + o)),
        PlaceWords::Port => fold_word(a, W, record::NAME),
        PlaceWords::Process => {}
        PlaceWords::Refused => {
            a.op(load(W, R4, R10, rec(record::END))).op(alu_imm(Alu::And, R4, record::END_OVER as i32)).jump_imm(Cond::Eq, R4, 0, "place_source");
            (0..record::PLACE_NAME_LEN).step_by(8).for_each(|o| fold_word(a, DW, record::DESTINATION + o));
            a.goto("place_named").label("place_source");
            (0..record::PLACE_NAME_LEN).step_by(8).for_each(|o| fold_word(a, DW, record::SOURCE + o));
            a.label("place_named");
        }
    }
    a.op(store(DW, R10, VAL, R1)).ops(&map(R1, f.held));
    at(a, R2, BKEY);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "tell_count_new")
        .op(mov_imm(R1, 1))
        .op(atomic_add(R0, 0, R1))
        .goto("tell_held")
        .label("tell_count_new")
        .op(store_imm(DW, R10, BVAL, 1))
        .ops(&map(R1, f.held));
    at(a, R2, BKEY);
    at(a, R3, BVAL);
    a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem));
    a.label("tell_held");
    bump(a, k, f, HELD, "verdict");
    a.label("verdict")
        .op(load(W, R1, R10, rec(record::CODE)))
        .op(alu_imm(Alu::And, R1, 0xff))
        .jump_imm(Cond::Eq, R1, Verdict::Refused as i32, "refuse")
        .label("allow")
        .op(mov_imm(R0, 0))
        .op(exit())
        .label("refuse")
        .op(mov_imm(R0, -EPERM))
        .op(exit());
}

/// One more record of kind `Net`, told, to the ring buffer, within the
/// same per-second budget [`tell`] keeps, for a caller that walks more
/// than one destination in a single call and tells each on its own (an
/// SCTP association given more than one address). `tell`'s own PID, thread
/// group and start do not change within one call, so the caller sets them
/// once, before the first of these; so does `record::CODE`, since every
/// address a call tells is told the same way. Never `tell`'s place-folding,
/// which a told record never reaches either. `p` names the labels, unique for
/// each destination walked. Uses R0 to R5 and R8, never R6, R7 or R9, which a
/// caller's own walk may hold state in across these calls.
pub(super) fn tell_again(a: &mut Asm, k: &Kernel, f: &Fds, p: &str) {
    let (own, shared, out, held) = (format!("{p}_own"), format!("{p}_shared"), format!("{p}_out"), format!("{p}_held"));
    let done = format!("{p}_done");
    a.op(load(W, R1, R10, rec(record::CODE))).op(alu_imm(Alu::Rsh, R1, 8)).op(store(DW, R10, BKEY + 8, R1));
    a.op(call(k.helper.ktime_get_ns)).op(mov(R8, R0));
    a.op(load(DW, R1, R10, rec(record::CGID)))
        .jump_imm(Cond::Eq, R1, 0, own.clone())
        .op(store(DW, R10, BKEY, R1));
    budget_or(a, k, f, RECORDS_PER_SECOND as i32, &format!("{p}b"), &out, &held);
    a.label(own);
    own_key(a);
    budget_or(a, k, f, RECORDS_PER_SECOND as i32, &format!("{p}p"), &shared, &held);
    a.label(shared).ops(&wide(R1, 1 << 63, 0)).op(store(DW, R10, BKEY, R1));
    budget_or(a, k, f, SHARED_RECORDS_PER_SECOND as i32, &format!("{p}s"), &out, &held);
    a.label(out).ops(&map(R1, f.events));
    at(a, R2, REC);
    a.op(mov_imm(R3, record::SIZE as i32)).op(mov_imm(R4, 0)).op(call(k.helper.ringbuf_output)).jump_imm(Cond::Eq, R0, 0, done.clone());
    bump(a, k, f, RING_FULL, done.clone());
    a.goto(done.clone());
    a.label(held);
    bump(a, k, f, HELD, done.clone());
    a.label(done);
}

/// The record's words every place refused is told apart by, past the
/// budget: its kind and code, its level and peer (a place's device, a
/// listener's process, the process read), and its cookie (a place's inode,
/// a listener's cookie, a process's start).
pub const PLACE_WORDS: [usize; 3] = [record::KIND, record::LEVEL, record::COOKIE];

/// [`PLACE_WORDS`], for a record of `kind`: every kind but R-023's own,
/// whose cookie word holds the caller's own socket (`net.rs`, "the
/// socket's cookie in the cookie's"), never the destination's, so folding
/// it would make a retry on a new socket to the same refused destination
/// a different place each time, which [`place_words`]'s own fold of
/// R-023's whole destination (`PlaceWords::Name`, the name's bytes: the
/// address, port, class, family, type and protocol) already tells apart
/// without it.
pub fn place_base_words(kind: Kind) -> &'static [usize] {
    match kind {
        Kind::Net => &PLACE_WORDS[..2],
        _ => &PLACE_WORDS,
    }
}

/// What else of a record tells its place apart, by its kind, never a word
/// the session names freely.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaceWords {
    /// A listener's own bound name, every word of it, which the listener
    /// gave, not the caller.
    Name,
    /// A connection's family and port, its name's first four bytes: never
    /// the address, which the caller picks among this machine's, so every
    /// address of `127.0.0.0/8` is the one sign-in.
    Port,
    /// Nothing more: the process read, by its number and start, whatever
    /// thread's entry or which entry was asked for.
    Process,
    /// The name of the end the record's device and inode are of, the one
    /// refused: the destination's where `END_OVER` is set, else the source's,
    /// never the other end, which the session names.
    Refused,
}

/// The place a record names, folded by `key` as the programs fold one
/// refused past the budget, from the record's bytes as the ring gives them:
/// so the daemon charges a recorded refusal and one past the budget of the
/// same place under one key. None for a record too short or of no kind.
pub fn place_fold(raw: &[u8], key: u64) -> Option<u64> {
    let word = |off: usize| raw.get(off..off + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap_or_default()));
    let half = |off: usize| raw.get(off..off + 4).map(|b| u64::from(u32::from_le_bytes(b.try_into().unwrap_or_default())));
    let kind = Kind::from_u32(u32::try_from(half(record::KIND)?).ok()?)?;
    let mut h = PLACE_FOLD_BASIS ^ key;
    let mut fold = |w: u64| h = (h ^ w).wrapping_mul(PLACE_FOLD_PRIME);
    for off in place_base_words(kind) {
        fold(word(*off)?);
    }
    let named = |from: usize, len: usize| (0..len).step_by(8).map(|o| word(from + o)).collect::<Option<Vec<u64>>>();
    match place_words(kind) {
        PlaceWords::Name => named(record::NAME, record::NAME_LEN)?.into_iter().for_each(&mut fold),
        PlaceWords::Port => fold(half(record::NAME)?),
        PlaceWords::Process => {}
        PlaceWords::Refused => {
            let end = if half(record::END)? & u64::from(record::END_OVER) == 0 { record::SOURCE } else { record::DESTINATION };
            named(end, record::PLACE_NAME_LEN)?.into_iter().for_each(&mut fold);
        }
    }
    Some(h)
}

/// [`PlaceWords`] for a record of `kind`.
pub fn place_words(kind: Kind) -> PlaceWords {
    match kind {
        Kind::Stream | Kind::Datagram | Kind::Net | Kind::ReceivedUnix => PlaceWords::Name,
        Kind::Tcp => PlaceWords::Port,
        // Every module refused in a session is one place: one honest `ss` asks
        // for several.
        Kind::Proc | Kind::Reach | Kind::Guard | Kind::Evade | Kind::Device | Kind::Module => PlaceWords::Process,
        Kind::Unlink | Kind::Rename | Kind::Make | Kind::ReadsMove | Kind::ReadsLink | Kind::BulkUnlink | Kind::BulkRename | Kind::BulkTrunc | Kind::BulkAsk | Kind::BulkLink => PlaceWords::Refused,
    }
}
/// The fold's start and multiplier, FNV-1a's 64-bit ones over words.
pub const PLACE_FOLD_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
pub const PLACE_FOLD_PRIME: u64 = 0x0000_0100_0000_01b3;

/// The budget's key for the calling process itself, its top bit set so it
/// is no cgroup's, into [`BKEY`]. Uses R1 and R2.
fn own_key(a: &mut Asm) {
    a.op(load(DW, R1, R10, rec(record::PID_TGID)))
        .op(alu_imm(Alu::Rsh, R1, 32))
        .ops(&wide(R2, 1 << 63, 0))
        .op(alu(Alu::Or, R1, R2))
        .op(store(DW, R10, BKEY, R1));
}

/// The device and inode of the program the task in R1 runs, into the
/// programs map's key, and its kind from that map: to `found` with R0 the
/// value, or to `not_found`.
fn program_of(a: &mut Asm, k: &Kernel, f: &Fds, not_found: &'static str) {
    a.op(load(DW, R1, R1, k.off.task_mm)) // its memory
        .jump_imm(Cond::Eq, R1, 0, not_found)
        .op(load(DW, R1, R1, k.off.mm_exe)) // the file it runs
        .jump_imm(Cond::Eq, R1, 0, not_found)
        .op(load(DW, R1, R1, k.off.file_inode))
        .jump_imm(Cond::Eq, R1, 0, not_found)
        .op(load(DW, R2, R1, k.off.inode_ino)) // its inode
        .op(store(DW, R10, PKEY + 8, R2))
        .op(load(DW, R2, R1, k.off.inode_sb))
        .jump_imm(Cond::Eq, R2, 0, not_found)
        .op(load(W, R2, R2, k.off.sb_dev)) // and its file system's device
        .op(store(W, R10, PKEY, R2))
        .ops(&map(R1, f.programs));
    at(a, R2, PKEY);
    a.op(call(k.helper.map_lookup_elem)).jump_imm(Cond::Eq, R0, 0, not_found);
}

/// Whether the cgroup two deep at [`LID2`], a listener's or a target's, is
/// a session's held inside the caller's, whose cgroup is the record's: by
/// its entry in the sessions map, which names the session it is held
/// inside. For a script's cgroup made beside an agent's below a remote
/// login, that is the agent's, so the agent reaches its own script's as at
/// the console, where the script's cgroup is below its own; for every other,
/// the one around it, never a caller's two deep. To `yes` or `no`. Uses R0 to
/// R5 and [`K8`].
pub(super) fn held_inside(a: &mut Asm, k: &Kernel, f: &Fds, yes: &'static str, no: &'static str) {
    a.op(load(DW, R1, R10, LID2))
        .jump_imm(Cond::Eq, R1, 0, no)
        .op(store(DW, R10, K8, R1))
        .ops(&map(R1, f.sessions));
    at(a, R2, K8);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, no)
        .op(load(DW, R1, R0, 8)) // the session it is held inside
        .op(load(DW, R2, R10, rec(record::CGID)))
        .jump_reg(Cond::Eq, R1, R2, yes)
        .goto(no);
}

/// Whether the caller's session refuses the sockets as good as root, by
/// its window's flags or its cgroup's entry, a cgroup the sessions map does
/// not hold the strict way: if so, the record's code made `refused` and on
/// to `tell`; if not, on to `not`. Its labels begin with `name`. Uses R0
/// to R2 and [`K8`].
pub(super) fn root_flagged(a: &mut Asm, k: &Kernel, f: &Fds, name: &str, not: &'static str, refused: i32) {
    let l = |s: &str| format!("{name}_{s}");
    a.op(load(W, R1, R10, rec(record::WINDOW)))
        .jump_imm(Cond::Eq, R1, 0, l("by_map"))
        .op(load(W, R1, R10, WFLAGS))
        .goto(l("flags"))
        .label(l("by_map"))
        .op(load(DW, R1, R10, rec(record::CGID)))
        .op(store(DW, R10, K8, R1))
        .ops(&map(R1, f.sessions));
    at(a, R2, K8);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, l("refused"))
        .op(load(W, R1, R0, 0))
        .label(l("flags"))
        .op(alu_imm(Alu::And, R1, super::reads::SESSION_ROOT_SOCKETS as i32))
        .jump_imm(Cond::Eq, R1, 0, not)
        .label(l("refused"))
        .op(store_imm(W, R10, rec(record::CODE), refused))
        .goto("tell");
}

/// What a socket named as good as root is judged by: [`root_flagged`], or,
/// where every session is refused them (`--root-sockets all`), the refusal
/// itself, made of the record's code with no read of the session's flag. The
/// caller outside every session never reaches it, `who` having let it
/// through.
pub(super) fn root_judged(a: &mut Asm, k: &Kernel, f: &Fds, name: &str, not: &'static str, refused: i32) {
    if k.root_all {
        a.op(store_imm(W, R10, rec(record::CODE), refused)).goto("tell");
    } else {
        root_flagged(a, k, f, name, not, refused);
    }
}

/// On `security_unix_stream_connect(sock, other, newsk)`.
fn stream(a: &mut Asm, k: &Kernel, f: &Fds) {
    a.op(mov(R6, R1)); // R6 = the arguments
    zero(a);
    who(a, k, f, "allow");
    // 1. The listener's own bound name.
    a.op(load(DW, R1, R6, 8)); // R1 = other, the listening socket the path led to
    by_name(a, k, f, if k.root_branch() { "named" } else { "tell" }, "by_cookie");
    if k.root_branch() {
        // With the exposed or the content switch on, a socket as good as
        // root, told to every other session, is refused to one whose entry
        // says so, an exposed listener's child's or a content handler's
        // child's, by its window's flags or its cgroup's, and to a cgroup
        // the sessions map does not hold, the strict way.
        a.label("named")
            .op(load(W, R1, R10, rec(record::CODE)))
            .jump_imm(Cond::Eq, R1, code(R_ROOTLESS, Verdict::Told), "rootless")
            .jump_imm(Cond::Ne, R1, code(R_ROOT, Verdict::Told), "tell");
        root_judged(a, k, f, "root", "tell", code(R_ROOT, k.refuse));
        // Rootless Docker's and Podman's API sockets: refused under R-017
        // where the sockets as good as root are, and let through untold to
        // every other session.
        a.label("rootless");
        root_judged(a, k, f, "rootless", "allow", code(R_USER_MANAGER, k.refuse));
    }
    // 2. A named program's listener outside every session, recorded at its
    // listen, as an ssh master's that forked after it is.
    a.label("by_cookie").op(load(DW, R1, R6, 8)).op(call(k.helper.get_socket_cookie)); // its cookie
    a.op(store(DW, R10, rec(record::COOKIE), R0)).op(store(DW, R10, K8, R0)).ops(&map(R1, f.listeners));
    at(a, R2, K8);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "by_process")
        .op(load(W, R1, R0, 0)) // the program that listened
        .op(store(W, R10, rec(record::PROGRAM), R1))
        .goto("judged_program");
    // 3. The listener's recorded process, by the kernel's own record of it,
    // while it runs, if its program is a named one.
    a.label("by_process")
        .op(load(DW, R1, R6, 8))
        .op(load(DW, R7, R1, k.off.sk_peer_pid)) // R7 = the process recorded at its listen
        .jump_imm(Cond::Eq, R7, 0, "allow")
        .op(load(DW, R1, R7, k.off.pid_tgid_first)) // its first task, none once it has ended
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(load(W, R1, R7, k.off.pid_nr)) // its number, still its own while it runs
        .op(store(W, R10, rec(record::PEER), R1))
        .op(kcall(k.kfunc.task_from_pid)) // R0 = its task, held
        .jump_imm(Cond::Eq, R0, 0, "allow")
        .op(mov(R7, R0))
        .op(mov(R1, R7));
    program_of(a, k, f, "let_task_go");
    a.op(load(W, R1, R0, 0))
        .op(store(W, R10, rec(record::PROGRAM), R1))
        // Its cgroup in Guard's hierarchy, as identifiers at depths 1 and 2.
        .op(mov(R1, R7))
        .op(mov_imm(R2, k.hierarchy))
        .op(kcall(k.kfunc.task_get_cgroup1))
        .jump_imm(Cond::Eq, R0, 0, "listener_known")
        .op(mov(R8, R0))
        .op(load(W, R9, R8, k.off.cgroup_level))
        .op(load(DW, R1, R8, k.off.cgroup_kn))
        .jump_imm(Cond::Eq, R1, 0, "let_cgroup_go")
        .op(load(DW, R1, R1, k.off.kn_id)) // R1 = its identifier
        .jump_imm(Cond::Eq, R9, 1, "at_one")
        .jump_imm(Cond::Ne, R9, 2, "let_cgroup_go")
        .op(store(DW, R10, LID2, R1))
        .op(load(DW, R1, R8, k.off.cgroup_parent)) // the cgroup above it
        .jump_imm(Cond::Eq, R1, 0, "let_cgroup_go")
        .op(load(DW, R1, R1, k.off.css_cgroup))
        .jump_imm(Cond::Eq, R1, 0, "let_cgroup_go")
        .op(load(DW, R1, R1, k.off.cgroup_kn))
        .jump_imm(Cond::Eq, R1, 0, "let_cgroup_go")
        .op(load(DW, R1, R1, k.off.kn_id)) // R1 = its identifier
        .label("at_one")
        .op(store(DW, R10, LID1, R1))
        .label("let_cgroup_go")
        .op(mov(R1, R8))
        .op(kcall(k.kfunc.cgroup_release))
        .label("listener_known")
        .op(mov(R1, R7))
        .op(kcall(k.kfunc.task_release))
        // The caller's session holds the listener if the listener's cgroup
        // at the caller's depth is the caller's own.
        .op(load(DW, R2, R10, rec(record::CGID)))
        // A window's process whose session's cgroup is not made yet has no
        // cgroup to compare; one whose is is compared as a moved one is,
        // since `who` gives it that cgroup.
        .jump_imm(Cond::Eq, R2, 0, "refuse_server")
        .op(load(W, R1, R10, rec(record::LEVEL)))
        .op(load(DW, R3, R10, LID1))
        .jump_imm(Cond::Ne, R1, 2, "compare")
        .op(load(DW, R3, R10, LID2))
        .label("compare")
        .jump_reg(Cond::Eq, R3, R2, "allow")
        .jump_imm(Cond::Ne, R1, 2, "refuse_server");
    held_inside(a, k, f, "allow", "refuse_server");
    a.label("refuse_server")
        // By the program's kind: Flatpak's bus proxy follows the session
        // bus's verdict; every Unix socket an SSH login listens on is refused
        // under R-007, its bound name saying only which words tell it; any
        // other is refused as a multiplexer's.
        .label("judged_program")
        .op(load(W, R1, R10, rec(record::PROGRAM)))
        .jump_imm(Cond::Eq, R1, record::Program::BusProxy as i32, "bus_proxy")
        .jump_imm(Cond::Eq, R1, record::Program::Sshd as i32, "forwarded")
        .op(store_imm(W, R10, rec(record::CODE), code(R_MULTIPLEXER, k.refuse)))
        .goto("tell")
        .label("bus_proxy")
        .op(store_imm(W, R10, rec(record::CODE), code(R_USER_MANAGER, k.bus)))
        .goto("tell")
        // A socket an SSH login listens on (R-007), the names map asked
        // first: its forwarded agent, or any other the login forwards here,
        // which may be an agent forwarded to a path of its choosing, or the
        // far side's gpg-agent or Docker, refused. The daemon words it by the
        // bound name in the record.
        .label("forwarded")
        .op(store_imm(W, R10, rec(record::CODE), code(R_SSH_AGENT, k.refuse)))
        .goto("tell")
        .label("let_task_go")
        .op(mov(R1, R7))
        .op(kcall(k.kfunc.task_release))
        .goto("allow");
    tell(a, k, f, Kind::Stream);
}

/// On `security_unix_may_send(sock, other)`: the receiver by its bound
/// name alone.
fn datagram(a: &mut Asm, k: &Kernel, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R1, R6, 8)) // R1 = other, the receiving struct socket
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(load(DW, R1, R1, k.off.socket_sk)) // its sock
        .jump_imm(Cond::Eq, R1, 0, "allow");
    // The name first: only a named receiver costs the session's check, so
    // the journal's every message does not take the cgroups' lock.
    by_name(a, k, f, "named", "allow");
    a.label("named");
    who(a, k, f, "allow");
    a.goto("tell");
    tell(a, k, f, Kind::Datagram);
}

/// On `security_socket_connect(sock, address, addrlen)`: a session's
/// stream connection to a port this machine's SSH server listens on, at one
/// of this machine's addresses (R-028).
fn tcp(a: &mut Asm, k: &Kernel, f: &Fds, send: bool) {
    let name = |off: usize| rec(record::NAME + off);
    a.op(mov(R6, R1));
    zero(a);
    if send {
        // On `security_socket_sendmsg(sock, msg, size)`: a send that carries
        // an address, as a fast-open send connects with one; the address is
        // the kernel's own copy, read through a read-only view.
        a.op(load(DW, R2, R6, 0)) // the socket
            .jump_imm(Cond::Eq, R2, 0, "allow")
            .op(load(H, R3, R2, k.off.socket_type))
            .jump_imm(Cond::Ne, R3, SOCK_STREAM, "allow") // streams alone
            .op(load(DW, R1, R6, 8)) // the message
            .jump_imm(Cond::Eq, R1, 0, "allow")
            .op(load(W, R4, R1, k.off.msg_namelen))
            .op(store(W, R10, K4, R4))
            .op(load(DW, R1, R1, k.off.msg_name)) // the address it carries, if any
            .jump_imm(Cond::Eq, R1, 0, "allow")
            .op(mov_imm(R2, k.sockaddr_in6))
            .op(kcall(k.kfunc.rdonly_cast))
            .op(mov(R1, R0))
            .op(load(W, R4, R10, K4)); // R4 = the address's length
    } else {
        a.op(load(DW, R1, R6, 8)) // R1 = the address asked for
            .jump_imm(Cond::Eq, R1, 0, "allow")
            .op(load(DW, R2, R6, 0)) // the socket
            .jump_imm(Cond::Eq, R2, 0, "allow")
            .op(load(H, R3, R2, k.off.socket_type))
            .jump_imm(Cond::Ne, R3, SOCK_STREAM, "allow") // streams alone
            .op(load(W, R4, R6, 16)); // R4 = the address's length
    }
    a.op(load(H, R3, R1, k.off.sa_family))
        .jump_imm(Cond::Eq, R3, AF_INET, "v4")
        .jump_imm(Cond::Eq, R3, AF_INET6, "v6")
        .goto("allow")
        // IPv4: the port, then whether the address is this machine's.
        .label("v4")
        .jump_imm(Cond::Slt, R4, 16, "allow")
        .op(load(H, R2, R1, k.off.sin_port)) // the port, in network order
        .op(store(H, R10, name(2), R2))
        .op(store(W, R10, K4, R2))
        .op(load(W, R7, R1, k.off.sin_addr)) // R7 = the address
        .op(store_imm(H, R10, name(0), AF_INET))
        .op(store_imm(W, R10, name(12), -65536)) // ::ffff:0:0/96, as IPv6 maps IPv4
        .op(store(W, R10, name(16), R7))
        .ops(&map(R1, f.ports));
    at(a, R2, K4);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "allow") // not a port this machine's SSH server listens on
        .op(mov(R1, R7))
        .op(alu_imm(Alu::And, R1, 0xff))
        .jump_imm(Cond::Eq, R1, 127, "local") // 127.0.0.0/8
        .jump_imm(Cond::Eq, R7, 0, "local") // 0.0.0.0, which reaches this machine
        .goto("by_address")
        // IPv6, through a read-only view of the whole sockaddr_in6.
        .label("v6")
        .jump_imm(Cond::Slt, R4, 24, "allow")
        .op(mov_imm(R2, k.sockaddr_in6))
        .op(kcall(k.kfunc.rdonly_cast))
        .op(mov(R7, R0))
        .op(load(H, R2, R7, k.off.sin6_port))
        .op(store(H, R10, name(2), R2))
        .op(store(W, R10, K4, R2));
    // The address into the record four bytes at a time: its place there is
    // aligned to four, and the verifier wants a stack access aligned to its
    // size.
    for w in 0..4 {
        a.op(load(W, R1, R7, k.off.sin6_addr + 4 * w)).op(store(W, R10, name(4 + 4 * w as usize), R1));
    }
    a.op(store_imm(H, R10, name(0), AF_INET6)).ops(&map(R1, f.ports));
    at(a, R2, K4);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "allow")
        .op(load(DW, R1, R7, k.off.sin6_addr)) // the address's first eight bytes
        .op(load(DW, R2, R7, k.off.sin6_addr + 8)) // and its last
        .jump_imm(Cond::Ne, R1, 0, "by_address")
        .jump_imm(Cond::Eq, R2, 0, "local") // ::
        .ops(&wide(R3, 0x0100_0000_0000_0000, 0))
        .jump_reg(Cond::Eq, R2, R3, "local") // ::1
        .op(mov(R3, R2))
        .op(alu_imm(Alu::Lsh, R3, 32))
        .op(alu_imm(Alu::Rsh, R3, 32))
        .ops(&wide(R4, 0xffff_0000, 0))
        .jump_reg(Cond::Ne, R3, R4, "by_address") // not an IPv4 address mapped
        .op(mov(R3, R2))
        .op(alu_imm(Alu::Rsh, R3, 32)) // the IPv4 address it maps
        .jump_imm(Cond::Eq, R3, 0, "local")
        .op(alu_imm(Alu::And, R3, 0xff))
        .jump_imm(Cond::Eq, R3, 127, "local")
        // Any other address of this machine's, which the daemon keeps.
        .label("by_address")
        .ops(&map(R1, f.addrs));
    at(a, R2, name(4));
    a.op(call(k.helper.map_lookup_elem)).jump_imm(Cond::Eq, R0, 0, "allow").label("local");
    who(a, k, f, "allow");
    a.op(store_imm(W, R10, rec(record::CODE), code(R_SIGN_IN, k.refuse))).goto("tell");
    tell(a, k, f, Kind::Tcp);
}

/// On the entry of `security_socket_listen(sock, backlog)`: a Unix
/// listener a named program makes outside every session is recorded by
/// its cookie, so it is known after that process ends.
fn listen(a: &mut Asm, k: &Kernel, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R1, R6, 0)) // the socket
        .jump_imm(Cond::Eq, R1, 0, "done")
        .op(load(DW, R1, R1, k.off.socket_sk))
        .jump_imm(Cond::Eq, R1, 0, "done")
        .op(load(H, R2, R1, k.off.sk_family))
        .jump_imm(Cond::Ne, R2, AF_UNIX, "done");
    who(a, k, f, "outside");
    a.goto("done") // a session's own listener is not recorded
        .label("outside")
        .op(call(k.helper.get_current_task_btf))
        .op(mov(R1, R0));
    program_of(a, k, f, "done");
    a.op(load(W, R1, R0, 0)) // its program's kind
        .op(store(W, R10, VAL, R1))
        .op(load(DW, R1, R6, 0))
        .op(load(DW, R1, R1, k.off.socket_sk))
        .jump_imm(Cond::Eq, R1, 0, "done")
        .op(call(k.helper.get_socket_cookie))
        .op(store(DW, R10, K8, R0))
        .ops(&map(R1, f.listeners));
    at(a, R2, K8);
    at(a, R3, VAL);
    a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem)).label("done").op(mov_imm(R0, 0)).op(exit());
}

/// On the entry of `security_socket_listen(sock, backlog)`: a listen on an
/// IPv4 or IPv6 socket by a process outside every session, recorded to the
/// exposed kind's ring buffer with the socket's bound address and port, its
/// network namespace and cookie, the process, its start and its program's
/// file, and the time on the connector's clock (`listens.rs`). A listen the
/// ring has no room for is counted in `listlost`, which the daemon reads
/// to list at once. It answers 0 whatever it finds.
fn exposed(a: &mut Asm, k: &Kernel, l: &ListenNums, f: &Fds) {
    use super::listens as rec_l;
    let fld = |field: usize| REC + field as i16;
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R1, R6, 0)) // the socket
        .jump_imm(Cond::Eq, R1, 0, "done")
        .op(load(DW, R1, R1, k.off.socket_sk))
        .jump_imm(Cond::Eq, R1, 0, "done")
        .op(load(H, R2, R1, k.off.sk_family))
        .jump_imm(Cond::Eq, R2, AF_INET, "inet")
        .jump_imm(Cond::Ne, R2, AF_INET6, "done")
        .label("inet")
        // A stream socket's first listen alone: one on a socket already
        // listening changes its backlog, and one on a datagram socket fails,
        // so neither is recorded, and `listen` on one socket in a loop fills
        // nothing.
        .op(load(DW, R1, R6, 0))
        .jump_imm(Cond::Eq, R1, 0, "done")
        .op(load(H, R2, R1, k.off.socket_type))
        .jump_imm(Cond::Ne, R2, SOCK_STREAM, "done")
        .op(load(DW, R1, R1, k.off.socket_sk))
        .jump_imm(Cond::Eq, R1, 0, "done")
        .op(load(B, R2, R1, l.skc_state))
        .jump_imm(Cond::Eq, R2, i32::from(TCP_LISTEN), "done");
    who(a, k, f, "outside");
    a.goto("done") // a session's own listener: its children are its session's
        .label("outside")
        .op(load(DW, R1, R6, 0))
        .op(load(DW, R7, R1, k.off.socket_sk)) // R7 = the sock
        .jump_imm(Cond::Eq, R7, 0, "done")
        .op(load(H, R2, R7, k.off.sk_family))
        .op(store(W, R10, fld(rec_l::FAMILY), R2))
        .op(load(H, R3, R7, l.skc_num)) // its bound port, the host's order
        .op(store(W, R10, fld(rec_l::PORT), R3))
        .jump_imm(Cond::Eq, R2, AF_INET6, "v6")
        .op(load(W, R3, R7, l.skc_rcv_saddr)) // its bound IPv4 address, as the network orders it
        .op(store(W, R10, fld(rec_l::ADDR), R3))
        .goto("bound")
        .label("v6")
        .op(load(DW, R3, R7, l.skc_v6_rcv_saddr))
        .op(store(DW, R10, fld(rec_l::ADDR), R3))
        .op(load(DW, R3, R7, l.skc_v6_rcv_saddr + 8))
        .op(store(DW, R10, fld(rec_l::ADDR + 8), R3))
        .label("bound")
        .op(load(DW, R3, R7, l.skc_net)) // its network namespace
        .jump_imm(Cond::Eq, R3, 0, "cookie")
        .op(load(W, R3, R3, l.net_inum))
        .op(store(W, R10, fld(rec_l::NET), R3))
        .label("cookie")
        .op(mov(R1, R7))
        .op(call(k.helper.get_socket_cookie))
        .op(store(DW, R10, fld(rec_l::COOKIE), R0))
        .op(call(k.helper.get_current_pid_tgid))
        .op(store(DW, R10, fld(rec_l::PID_TGID), R0)) // the caller's process and thread
        .op(call(k.helper.get_current_task_btf))
        .op(mov(R7, R0)) // R7 = the calling task
        .op(load(DW, R1, R7, k.off.task_leader))
        .jump_imm(Cond::Eq, R1, 0, "program")
        .op(load(DW, R1, R1, k.off.task_start)) // its thread group's start, so that only that process is marked
        .op(store(DW, R10, fld(rec_l::START), R1))
        .label("program")
        .op(load(DW, R1, R7, k.off.task_mm)) // its memory
        .jump_imm(Cond::Eq, R1, 0, "time")
        .op(load(DW, R1, R1, k.off.mm_exe)) // the file it runs
        .jump_imm(Cond::Eq, R1, 0, "time")
        .op(load(DW, R1, R1, k.off.file_inode))
        .jump_imm(Cond::Eq, R1, 0, "time")
        .op(load(DW, R2, R1, k.off.inode_ino)) // its inode
        .op(store(DW, R10, fld(rec_l::INO), R2))
        .op(load(DW, R2, R1, k.off.inode_sb))
        .jump_imm(Cond::Eq, R2, 0, "time")
        .op(load(W, R2, R2, k.off.sb_dev)) // and its file system's device
        .op(store(W, R10, fld(rec_l::DEV), R2))
        .label("time")
        .op(call(k.helper.ktime_get_ns)) // on the clock the connector's events carry
        .op(store(DW, R10, fld(rec_l::AT), R0))
        .ops(&map(R1, f.listens));
    at(a, R2, REC);
    a.op(mov_imm(R3, rec_l::SIZE as i32))
        .op(mov_imm(R4, 0))
        .op(call(k.helper.ringbuf_output))
        .jump_imm(Cond::Eq, R0, 0, "done")
        // No room: counted, for the daemon to list at once.
        .op(store_imm(W, R10, K4, 0))
        .ops(&map(R1, f.listlost));
    at(a, R2, K4);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "done")
        .op(load(DW, R1, R0, 0))
        .op(alu_imm(Alu::Add, R1, 1))
        .op(store(DW, R0, 0, R1))
        .label("done")
        .op(mov_imm(R0, 0))
        .op(exit());
}

/// On the entry of `security_socket_connect`: a session's Unix connection
/// is marked with its account, for the rewrite.
fn mark(a: &mut Asm, k: &Kernel, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R1, R6, 8)) // the address asked for
        .jump_imm(Cond::Eq, R1, 0, "done")
        .op(load(H, R2, R1, k.off.sa_family))
        .jump_imm(Cond::Ne, R2, AF_UNIX, "done");
    who(a, k, f, "done");
    a.op(call(k.helper.get_current_uid_gid))
        .op(store(W, R10, VAL, R0)) // its account, the low 32 bits
        .op(load(DW, R1, R6, 0))
        .jump_imm(Cond::Eq, R1, 0, "done")
        .op(load(DW, R1, R1, k.off.socket_sk))
        .jump_imm(Cond::Eq, R1, 0, "done")
        .op(call(k.helper.get_socket_cookie))
        .op(store(DW, R10, K8, R0))
        .ops(&map(R1, f.marks));
    at(a, R2, K8);
    at(a, R3, VAL);
    a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem)).label("done").op(mov_imm(R0, 0)).op(exit());
}

/// On `cgroup/connect_unix` at the unified hierarchy's root: a marked
/// connection to the account's bus at its usual path sent to its proxy.
fn rewrite(a: &mut Asm, k: &Kernel, f: &Fds) {
    const PATH: i16 = -112;
    const N: i16 = -120;
    const RK8: i16 = -128;
    const RK4: i16 = -136;
    a.op(mov(R6, R1)) // R6 = the context
        .op(call(k.helper.get_socket_cookie)) // this socket's cookie
        .op(store(DW, R10, RK8, R0))
        .ops(&map(R1, f.marks));
    at(a, R2, RK8);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "pass") // not a session's connection
        .op(load(W, R7, R0, 0)) // R7 = its account
        .ops(&map(R1, f.marks));
    at(a, R2, RK8);
    a.op(call(k.helper.map_delete_elem)) // the mark is used once
        .op(store(W, R10, RK4, R7))
        .ops(&map(R1, f.proxies));
    at(a, R2, RK4);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "pass") // no proxy for this account
        .op(mov(R8, R0)) // R8 = the account's bus and its proxy
        .op(mov(R1, R6))
        .op(kcall(k.kfunc.cast_to_kern_ctx))
        .op(mov(R9, R0)) // R9 = the kernel's own context
        .op(load(W, R1, R9, k.off.kern_uaddrlen))
        .op(alu_imm(Alu::Add, R1, -2))
        .op(store(DW, R10, N, R1)) // the path's length as given
        .op(load(DW, R1, R9, k.off.kern_uaddr))
        .jump_imm(Cond::Eq, R1, 0, "pass")
        .op(mov_imm(R2, k.sockaddr_un))
        .op(kcall(k.kfunc.rdonly_cast)); // R0 = the address, read only
    // Its 108 path bytes, to the stack.
    for c in 0..13i16 {
        a.op(load(DW, R1, R0, k.off.un_path + 8 * c)).op(store(DW, R10, PATH + 8 * c, R1));
    }
    a.op(load(W, R1, R0, k.off.un_path + 104)).op(store(W, R10, PATH + 104, R1)).op(store_imm(W, R10, PATH + 108, 0));
    // Each eight bytes, masked to the usual path's length, against it.
    for c in 0..14i16 {
        a.op(load(DW, R1, R10, PATH + 8 * c))
            .op(load(DW, R2, R8, PROXY_MASK as i16 + 8 * c))
            .op(alu(Alu::And, R1, R2))
            .op(load(DW, R2, R8, PROXY_USUAL as i16 + 8 * c))
            .jump_reg(Cond::Ne, R1, R2, "pass");
    }
    // The name given must end where the usual one does.
    a.op(load(W, R2, R8, PROXY_LEN as i16)) // R2 = the usual path's length
        .op(load(DW, R1, R10, N))
        .jump_reg(Cond::Slt, R1, R2, "pass")
        .jump_reg(Cond::Eq, R1, R2, "rewrite") // exactly the name
        .jump_imm(Cond::Gt, R2, 107, "pass")
        .op(mov(R3, R10))
        .op(alu_imm(Alu::Add, R3, i32::from(PATH)))
        .op(alu(Alu::Add, R3, R2))
        .op(load(B, R3, R3, 0)) // the byte after it
        .jump_imm(Cond::Ne, R3, 0, "pass")
        .label("rewrite")
        .op(mov(R1, R9))
        .op(mov(R2, R8))
        .op(alu_imm(Alu::Add, R2, PROXY_PATH as i32))
        .op(mov_imm(R3, 108))
        .op(kcall(k.kfunc.sock_addr_set_sun_path)) // to the proxy instead
        .label("pass")
        .op(mov_imm(R0, 1))
        .op(exit());
}

/// The maps' descriptors, as the programs load them.
#[derive(Clone, Copy, Debug)]
pub struct Fds {
    pub names: i32,
    pub programs: i32,
    pub listeners: i32,
    pub window: i32,
    pub ports: i32,
    pub addrs: i32,
    pub events: i32,
    pub marks: i32,
    pub proxies: i32,
    pub files: i32,
    pub folders: i32,
    pub budget: i32,
    pub counts: i32,
    pub vacant: i32,
    /// The shared pieces R-022's programs and the next layers read
    /// (`reads.rs`).
    pub sessions: i32,
    pub homes: i32,
    pub readnames: i32,
    /// Each process's last fork or exec, stamped as the kernel sent it to
    /// the connector, and how far the daemon's lineage is applied.
    pub pending: i32,
    pub lineage: i32,
    /// When the pending map last had no room for a stamp.
    pub overflow: i32,
    /// R-014's: each outermost session's count, shared with the daemon;
    /// the projects, the folders sessions moved, the build folders the
    /// daemon has judged, and the generated folders' names (`bulk.rs`).
    pub counters: i32,
    pub projects: i32,
    pub moved: i32,
    pub builds: i32,
    pub genames: i32,
    /// The exposed program's ring buffer of its own, and its count of the
    /// listens it had no room for, made only with the exposed switch on.
    pub listens: i32,
    pub listlost: i32,
    /// The network layer's (`net.rs`), made only with its switch on: the
    /// profiles, each socket's last verdict, the destinations told, the
    /// addresses admitted for a list and the lists' ranges, the refusals
    /// counted, this machine's listeners, and the way to Guard's forwarder,
    /// its marks and what each query asked.
    pub netprof: i32,
    pub netcache: i32,
    /// A socket received at least once, by its cookie, a plain hash since an
    /// LRU's own eviction would be a quieter bypass than a refusal to mark.
    /// Marked before `who` runs, so its own fixed 65,536 entries are spent by
    /// every received socket machine-wide, the developer's own ordinary
    /// fd-passing tools among them, not only a session's; not flood-tested
    /// live, the failure countable (`LOST_RECVMARKS`) rather than silent.
    /// Pinned across an upgrade, but one pinned as another type of map is not
    /// carried over, and the marks it holds drop with it.
    pub netrecvd: i32,
    /// A Unix stream socket received at least once, by its cookie, the
    /// same way and for the same reason, and the same two residuals.
    pub unixrecvd: i32,
    pub nettold: i32,
    pub admitted: i32,
    pub netranges: i32,
    pub netcount: i32,
    pub netlisten: i32,
    /// Each port's strictest holder on any address.
    pub netports: i32,
    pub dnsmarks: i32,
    pub dnsorig: i32,
    /// What the layer's programs could not keep, counted, the first of it
    /// read by the judges (`net::LOST_LISTENERS`).
    pub netstate: i32,
    /// Each TCP connection a session made, by its socket's cookie, and the
    /// ring buffer of what each sent (`sent.rs`).
    pub netflows: i32,
    pub netsent: i32,
    /// Each session's refusals past its record budget, by its cgroup, or
    /// its process's, and the rule, counted exactly for the tripwire.
    pub held: i32,
    /// Each process the tripwire holds paused, by its thread group, with its
    /// start in clock ticks after boot, the daemon's alone to write.
    pub paused: i32,
    /// Guard's own files, folders and the folders above them, by device and
    /// inode, each with what it is (`GUARD_FILE`, `GUARD_OWN`,
    /// `GUARD_ABOVE`), the daemon's alone to write.
    pub gfiles: i32,
    /// What no session may move, for the rename and link programs of R-022.
    pub kept: i32,
    /// Not a map's: the secret the daemon makes at each start, which keys
    /// the place fold past the record budget, so no fold can be worked out
    /// from outside.
    pub place_key: u64,
}

/// The programs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prog {
    Stream,
    Datagram,
    Tcp,
    /// Modify-return on `security_socket_sendmsg`: a send that carries an
    /// address on a stream socket, judged as a connection under R-028.
    Send,
    Listen,
    Mark,
    Rewrite,
    /// The exit of `vfs_mknod`: a socket file made outside every session,
    /// and each folder above it, kept.
    Made,
    /// The entry of `security_inode_free`: a kept file's or folder's entry
    /// taken away with its inode.
    Gone,
    /// Modify-return on `security_inode_unlink` and on
    /// `security_inode_rename`: a session's removal or renaming of what is
    /// kept refused.
    Unlink,
    Rename,
    /// Modify-return on `security_inode_mknod`, `security_inode_symlink`
    /// and `security_inode_link`: a session's socket, symbolic link or hard
    /// link made at a place a socket made outside every session left,
    /// refused.
    Mknod,
    Symlink,
    Hardlink,
    /// Modify-return on `security_inode_rmdir`: a session's removal of a
    /// kept folder, one above a socket file made outside every session,
    /// refused.
    Rmdir,
    /// Modify-return on `security_inode_rename` and on
    /// `security_inode_link`: a script's session refused a rename, an
    /// exchange or a hard link of a file R-022 names, or of a folder that
    /// holds them, at either end, by the names the kernel keeps.
    ReadsMove,
    ReadsLink,
    /// The exits of `proc_fork_connector` and `proc_exec_connector`: a new
    /// process's fork, and a process's exec, stamped in the pending map once
    /// the kernel has sent it to the process events connector, before the
    /// process runs.
    Forked,
    Execd,
    /// The exit of `proc_exit_connector`: a process's stamp taken away
    /// when its last thread ends.
    Exited,
    /// Modify-return on `security_file_open`: a session refused its open of
    /// the `environ` or `auxv` of a process outside it (R-029).
    ProcOpen,
    /// Modify-return on `security_inode_unlink`, `security_inode_rename`
    /// and `security_path_truncate`: a session's removal, rename and
    /// truncation by path of the developer's files outside its project
    /// counted, and refused past R-014's limit and while its count cools
    /// down.
    BulkRm,
    BulkMv,
    BulkTrunc,
    /// Modify-return on `security_inode_link`: a session's hard link of the
    /// developer's file outside its project counted as a change, since a
    /// change through the new name, in the project or outside every home,
    /// is counted by nothing.
    BulkLn,
    /// The entry of `security_socket_listen`: a listen on an IPv4 or IPv6
    /// socket by a process outside every session, recorded to the exposed
    /// kind's ring buffer.
    Exposed,
    /// The network layer's (`net.rs`): its judges on
    /// `security_socket_connect` and `security_socket_sendmsg`; the exits of
    /// `inet_bind`, `inet6_bind` and `inet_csk_listen_start` and the entry of
    /// `security_sk_free`, which keep the listeners table; and the way to
    /// Guard's forwarder at the unified hierarchy's root.
    NetConnect,
    NetSend,
    NetBind4,
    NetBind6,
    NetListen,
    /// Modify-return on `security_socket_listen`, beside [`Prog::Listen`]
    /// and [`Prog::Exposed`] on the same hook: a session's own listen
    /// beyond loopback, judged by the profile's own verdict.
    NetOwnListen,
    /// The entry of `inet_csk_listen_stop(sk)`: a TCP listener's entry made
    /// stale while the sock still has its port.
    NetStop,
    NetFree,
    /// The entries of `security_sk_free` and `tcp_disconnect`: what a TCP
    /// connection a session made has sent, given to the daemon at its end.
    NetClosed,
    NetCut,
    /// On `security_socket_setsockopt` and `security_socket_post_create`: a
    /// session's source route and SCTP socket.
    NetOpt,
    NetSock,
    /// On `security_sctp_bind_connect`: an SCTP association's address,
    /// judged as another destination.
    NetAssoc,
    /// Modify-return on `security_file_receive(file)`, always on, beside
    /// [`Prog::Stream`]'s own hook on a direct connect, never the network
    /// switch's: a Unix stream or one-to-many socket received over a
    /// Unix socket or taken with `pidfd_getfd`, already connected to
    /// anything the names map itself names, read the same way
    /// [`Prog::Stream`]'s own `by_name` reads one for a direct connect,
    /// with that entry's own rule and verdict. Moved out of
    /// [`Prog::NetUBus`] so that the systemd user manager's own private
    /// socket under R-017, a forwarded agent's under R-007 and the names
    /// map's other entries are caught whether or not `--network` is
    /// given, which `Prog::NetUBus`'s own hook alone, loaded only with
    /// the switch on, left unmet by default. Marks the socket, by its
    /// cookie, for [`Prog::SendNamed`]'s own later re-check.
    RecvNamed,
    /// Modify-return on `security_socket_sendmsg(sock, msg, size)`,
    /// always on, beside [`Prog::NetSend`]'s own hook, never the network
    /// switch's: a Unix stream or one-to-many socket [`Prog::RecvNamed`]
    /// has ever marked, by its cookie, connected to anything the names
    /// map names only after it was handed over, the same deferred
    /// re-check `Prog::NetUBusSend` already gives the system bus and
    /// Varlink names.
    SendNamed,
    /// The entry of `security_sk_free(sk)`: [`Prog::RecvNamed`]'s own
    /// mark taken away by the socket's cookie, so the always-made map it
    /// sits in does not fill for good where `Prog::NetFree`, the network
    /// switch's own, never runs.
    RecvFree,
    /// Modify-return on `security_unix_stream_connect`, beside
    /// [`Prog::Stream`] on the same hook: a script's or a content
    /// session's connection to the system bus or systemd-resolved's
    /// Varlink socket, refused.
    NetBus,
    /// On `security_file_receive(file)`: a file descriptor received over a
    /// Unix socket or taken with `pidfd_getfd(2)`, both of which call this
    /// hook first through `receive_fd`: a connected TCP or UDP socket's
    /// peer judged as a connection the receiving session makes.
    NetRecv,
    /// On `security_file_receive(file)`, beside `NetRecv` and
    /// [`Prog::RecvNamed`] on the same hook: a Unix stream or one-to-many
    /// socket received over a Unix socket or taken with `pidfd_getfd`,
    /// already connected to the system bus or systemd-resolved's Varlink
    /// socket, refused to a script's or a content session's own. The names
    /// map's own entries are [`Prog::RecvNamed`]'s job, never this one's,
    /// loaded only with the network switch on.
    NetUBus,
    /// On `security_socket_sendmsg(sock, msg, size)`, beside `NetSend`
    /// and [`Prog::SendNamed`] on the same hook: a Unix stream or
    /// one-to-many socket `NetUBus` has ever marked, by its cookie,
    /// connected to the system bus or systemd-resolved's Varlink socket
    /// only after it was handed over, which `NetUBus`, checking only at
    /// receipt, cannot itself catch.
    NetUBusSend,
    /// On `security_file_receive(file)`, beside `NetRecv` and `NetUBus`
    /// on the same hook: an SCTP socket, one-to-one or one-to-many,
    /// refused at receipt the same way its own making already is.
    NetRecvSctp,
    DnsConnect4,
    DnsConnect6,
    DnsSend4,
    DnsSend6,
    DnsRecv4,
    DnsRecv6,
    DnsPeer4,
    DnsPeer6,
    /// Modify-return on `security_task_kill`: a `SIGCONT` to a process the
    /// probing tripwire holds paused refused, whoever sends it, so that no
    /// process outside the session undoes a pause.
    HoldCont,
    /// Modify-return on `security_ptrace_access_check`: a trace of a
    /// process the probing tripwire holds paused refused, whoever asks.
    HoldTrace,
    /// Modify-return on `security_task_kill`: a session's signal that makes
    /// a process outside it dump its memory, told or refused (R-033).
    SigDump,
    /// Modify-return on `security_ptrace_access_check`: a session's
    /// attach-mode check of a process outside it, told or refused (R-033).
    Attach,
    /// Modify-return on `security_inode_unlink`, `security_inode_rmdir` and
    /// `security_inode_rename`: a session's removal of one of Guard's own
    /// files or folders, or its renaming of one, over one or exchanged with
    /// one, told or refused (R-008), each by the inode's device and number
    /// in the guard map.
    GUnlink,
    GRmdir,
    GRename,
    /// Modify-return on `security_inode_setattr`: a session's change of
    /// mode, owner or size of one of Guard's own files or folders, a change
    /// of times alone let through before anything else is asked.
    GSetattr,
    /// The entry of `security_inode_free`: an inode's entry in the guard map
    /// taken away with it.
    GGone,
    /// Modify-return on `security_task_kill`: a session's signal, any but
    /// 0, to a process running one of Guard's own programs, told or
    /// refused.
    GSig,
    /// Modify-return on `security_bprm_check`: a session's run of a program
    /// from an open file, by `/dev/fd/N` or `/proc/self/fd/N`, told or
    /// refused (R-046).
    FdExec,
    /// Modify-return on `security_inode_setxattr`: a session's set of a
    /// `user.` attribute of 256 bytes or more, told, never refused (R-046).
    XAttr,
    /// Modify-return on `security_file_open`, beside [`Prog::ProcOpen`] on the
    /// same hook: a session's open of a device node, judged by its type and
    /// numbers (R-102): an input, video, sound or framebuffer device, or a
    /// node that injects input, told or refused; a block device or kernel
    /// memory told, and refused for a write.
    DevOpen,
    /// Modify-return on `security_kernel_module_request`: a request by a
    /// session from outside that the kernel load a module, told or refused
    /// (R-047).
    ModReq,
}

/// The entry of the proxies map: the account's bus at its usual path, a
/// mask for each eight bytes of it, and the proxy's path, each 112 bytes,
/// after the usual path's length.
pub const PROXY_LEN: usize = 0;
pub const PROXY_MASK: usize = 8;
pub const PROXY_USUAL: usize = 8 + 112;
pub const PROXY_PATH: usize = 8 + 2 * 112;
pub const PROXY_SIZE: usize = 8 + 3 * 112;

/// A program's instructions.
pub fn build(p: Prog, k: &Kernel, f: &Fds) -> Result<Vec<Insn>, String> {
    let mut a = Asm::new();
    match p {
        Prog::Stream => stream(&mut a, k, f),
        Prog::Datagram => datagram(&mut a, k, f),
        // Always on, never the network switch's: the names map's own
        // part of a received socket's check, beside `Prog::Stream`'s own
        // `by_name`.
        Prog::RecvNamed => super::net::received_bus(&mut a, k, f, false),
        Prog::SendNamed => super::net::bus_send(&mut a, k, f, false),
        Prog::RecvFree => super::net::recv_freed(&mut a, k, f),
        Prog::Tcp => tcp(&mut a, k, f, false),
        Prog::Send => tcp(&mut a, k, f, true),
        Prog::Listen => listen(&mut a, k, f),
        Prog::Mark => mark(&mut a, k, f),
        Prog::Rewrite => {
            k.proxy.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
            rewrite(&mut a, k, f);
        }
        Prog::Made | Prog::Gone | Prog::Unlink | Prog::Rename | Prog::Mknod | Prog::Symlink | Prog::Hardlink | Prog::Rmdir => {
            let pl = k.place.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
            match p {
                Prog::Made => made(&mut a, k, pl, f),
                Prog::Gone => gone(&mut a, k, pl, f),
                Prog::Unlink => unlink(&mut a, k, pl, f),
                Prog::Rename => rename(&mut a, k, pl, f),
                Prog::Rmdir => rmdir(&mut a, k, pl, f),
                Prog::Mknod => vacant_make(&mut a, k, pl, f, pl.imknod_dir, pl.imknod_dentry, Some(pl.imknod_mode), None),
                Prog::Symlink => vacant_make(&mut a, k, pl, f, pl.symlink_dir, pl.symlink_dentry, None, None),
                _ => vacant_make(&mut a, k, pl, f, pl.link_dir, pl.link_new, None, Some(pl.link_old)),
            }
        }
        Prog::ReadsMove | Prog::ReadsLink => {
            let pl = k.place.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
            reads(&mut a, k, pl, f, p == Prog::ReadsLink);
        }
        Prog::Forked | Prog::Execd => stamp(&mut a, k, f, p == Prog::Forked),
        Prog::Exited => exited(&mut a, k, f),
        Prog::ProcOpen => {
            let pr = k.proc.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
            proc_open(&mut a, k, pr, f);
        }
        Prog::DevOpen => {
            let d = k.dev.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
            dev_open(&mut a, k, d, f);
        }
        Prog::BulkRm | Prog::BulkMv | Prog::BulkTrunc | Prog::BulkLn => {
            let pl = k.place.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
            let b = k.bulk.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
            bulk(&mut a, k, pl, b, f, p);
        }
        Prog::Exposed => {
            let l = k.listen.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
            exposed(&mut a, k, l, f);
        }
        Prog::NetConnect
        | Prog::NetSend
        | Prog::NetBind4
        | Prog::NetBind6
        | Prog::NetListen
        | Prog::NetOwnListen
        | Prog::NetBus
        | Prog::NetRecv
        | Prog::NetUBus
        | Prog::NetUBusSend
        | Prog::NetRecvSctp
        | Prog::NetStop
        | Prog::NetFree
        | Prog::NetOpt
        | Prog::NetSock
        | Prog::NetAssoc
        | Prog::DnsConnect4
        | Prog::DnsConnect6
        | Prog::DnsSend4
        | Prog::DnsSend6
        | Prog::DnsRecv4
        | Prog::DnsRecv6
        | Prog::DnsPeer4
        | Prog::DnsPeer6 => {
            let n = k.net.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
            super::net::build(p, &mut a, k, n, f);
        }
        Prog::NetClosed | Prog::NetCut => {
            let n = k.net.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
            k.sent.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
            super::net::build(p, &mut a, k, n, f);
        }
        Prog::HoldCont | Prog::HoldTrace => {
            let sn = k.signal.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
            if k.ns_per_tick <= 0 {
                return Err("no clock tick is known, by which a process's start is told".into());
            }
            if p == Prog::HoldCont {
                hold_cont(&mut a, k, sn, f);
            } else {
                hold_trace(&mut a, k, sn, f);
            }
        }
        Prog::GUnlink | Prog::GRmdir | Prog::GRename | Prog::GGone => {
            let pl = k.place.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
            match p {
                Prog::GUnlink => guard_unlink(&mut a, k, pl, f),
                Prog::GRmdir => guard_rmdir(&mut a, k, pl, f),
                Prog::GRename => guard_rename(&mut a, k, pl, f),
                _ => guard_gone(&mut a, k, pl, f),
            }
        }
        Prog::GSetattr => {
            let pl = k.place.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
            let g = k.guard.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
            guard_setattr(&mut a, k, pl, g, f);
        }
        Prog::GSig => {
            let sn = k.signal.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
            if k.helper.get_func_arg == 0 {
                return Err("this kernel's BTF lacks the helper bpf_get_func_arg".into());
            }
            guard_signal(&mut a, k, f, sn, links(k)?);
        }
        Prog::FdExec => {
            let e = k.fd_exec.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
            fd_exec(&mut a, k, e, f);
        }
        Prog::XAttr => {
            let x = k.xattr.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
            xattr(&mut a, k, x, f);
        }
        Prog::ModReq => {
            let m = k.module.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
            module_request(&mut a, k, m, f);
        }
        Prog::SigDump | Prog::Attach => {
            let sn = k.signal.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
            if p == Prog::SigDump {
                if k.helper.get_func_arg == 0 {
                    return Err("this kernel's BTF lacks the helper bpf_get_func_arg".into());
                }
                sig_dump(&mut a, k, f, sn, links(k)?);
            } else {
                attach(&mut a, k, f, sn, links(k)?);
            }
        }
    }
    a.assemble()
}

/// What a program called with one of the kernel's locks held finds a cgroup
/// by, or why it is not built.
fn links(k: &Kernel) -> Result<&LinkNums, String> {
    k.links.as_ref().map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))
}

/// `SIGCONT`, Linux's own number on every architecture Guard runs on.
pub const SIGCONT: i32 = 18;

/// The tripwire's hold: a `SIGCONT` to a process whose thread group the
/// paused map holds, with the start it holds it by, in clock ticks after
/// boot as `/proc` gives it, refused; every other signal, and every other
/// process, let be. The daemon takes a process out of the map before its
/// own `SIGCONT`, and puts it in after its own `SIGSTOP`.
fn hold_cont(a: &mut Asm, k: &Kernel, sn: &SignalNums, f: &Fds) {
    a.op(mov(R6, R1))
        .op(load(DW, R1, R6, sn.kill_sig))
        // An int's slot: its low 32 bits alone.
        .op(alu_imm(Alu::Lsh, R1, 32))
        .op(alu_imm(Alu::Rsh, R1, 32))
        .jump_imm(Cond::Ne, R1, SIGCONT, "allow");
    held_task(a, k, f, sn.kill_task);
}

/// `PTRACE_MODE_ATTACH`, the mode of `security_ptrace_access_check` that
/// attaches a tracer, as against a read of `/proc` (`include/linux/ptrace.h`).
pub const PTRACE_MODE_ATTACH: i32 = 0x02;

/// The tripwire's hold against a tracer: an attach to a process the paused map
/// holds refused, whoever asks, so that no tracer attached while it is paused
/// restarts it without a `SIGCONT`; a read of it through `/proc`, Guard's own
/// and the developer's, let be.
fn hold_trace(a: &mut Asm, k: &Kernel, sn: &SignalNums, f: &Fds) {
    a.op(mov(R6, R1))
        .op(load(DW, R1, R6, sn.trace_mode))
        .op(alu_imm(Alu::And, R1, PTRACE_MODE_ATTACH))
        .jump_imm(Cond::Eq, R1, 0, "allow");
    held_task(a, k, f, sn.trace_child);
}

/// Refused, `-EPERM`, when the task at the context's offset `task` is a
/// process the paused map holds by its thread group and start; else let
/// be. R6 holds the context.
fn held_task(a: &mut Asm, k: &Kernel, f: &Fds, task: i16) {
    a.op(load(DW, R7, R6, task))
        .jump_imm(Cond::Eq, R7, 0, "allow")
        .op(load(W, R1, R7, k.off.task_tgid))
        .op(store(W, R10, K4, R1))
        .op(load(DW, R7, R7, k.off.task_leader))
        .jump_imm(Cond::Eq, R7, 0, "allow")
        .op(load(DW, R8, R7, k.off.task_start))
        .op(alu_imm(Alu::Div, R8, k.ns_per_tick))
        .ops(&map(R1, f.paused));
    at(a, R2, K4);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "allow")
        .op(load(DW, R1, R0, 0))
        .jump_reg(Cond::Ne, R1, R8, "allow")
        .op(mov_imm(R0, -EPERM))
        .op(exit())
        .label("allow")
        .op(mov_imm(R0, 0))
        .op(exit());
}

/// The bits of [`policy::reach::DUMP_SIGNALS`], each at its signal's number:
/// none is above 31.
const fn dump_mask() -> u32 {
    let (mut mask, mut i) = (0u32, 0);
    while i < policy::reach::DUMP_SIGNALS.len() {
        mask |= 1 << policy::reach::DUMP_SIGNALS[i];
        i += 1;
    }
    mask
}

const DUMP_MASK: u32 = dump_mask();

/// The numbers `libc` gives each signal on a Linux target, which the ten
/// are held to when this builds for one: x86_64's and aarch64's agree.
#[cfg(target_os = "linux")]
const _: () = {
    let kernel = [libc::SIGQUIT, libc::SIGILL, libc::SIGTRAP, libc::SIGABRT, libc::SIGBUS, libc::SIGFPE, libc::SIGSEGV, libc::SIGXCPU, libc::SIGXFSZ, libc::SIGSYS];
    let mut i = 0;
    while i < kernel.len() {
        assert!(kernel[i] as u32 == policy::reach::DUMP_SIGNALS[i]);
        i += 1;
    }
};

/// On `security_task_kill(p, info, sig, cred)`: a session's signal that
/// makes a process dump its memory, sent to a process outside it, told or
/// refused (R-033, `policy::reach`). The signal is tested first, against
/// the ten dumping signals' mask, with no call at all, so every other
/// signal on the machine, `SIGTERM` and `SIGKILL` among them, is let through
/// after a few instructions and never asks for a cgroup. Then [`reach`]. A
/// signal to a process group is sent with `tasklist_lock` held for reading
/// (`kill_pgrp_info` and `kill_something_info`, `kernel/signal.c`).
fn sig_dump(a: &mut Asm, k: &Kernel, f: &Fds, sn: &SignalNums, n: &LinkNums) {
    a.op(mov(R6, R1))
        .op(load(DW, R1, R6, sn.kill_sig))
        // An int's slot: its low 32 bits alone.
        .op(alu_imm(Alu::Lsh, R1, 32))
        .op(alu_imm(Alu::Rsh, R1, 32))
        .jump_imm(Cond::Gt, R1, 31, "allow") // every dumping signal is below 32, and the shift below is bounded
        .op(mov_imm(R2, 1))
        .op(alu(Alu::Lsh, R2, R1))
        .op(alu_imm(Alu::And, R2, DUMP_MASK as i32))
        .jump_imm(Cond::Eq, R2, 0, "allow")
        // A signal sent with credentials is `kill_pid_usb_asyncio`'s, made at
        // a URB's completion, where `current` is whatever task was
        // interrupted and the sender is named by the credentials alone;
        // `check_kill_permission` passes none (`kernel/signal.c`, Linux
        // 6.8). Let through, as no session's call is judged by it.
        //
        // The credentials are read as a number by `bpf_get_func_arg`, never
        // loaded from the context: on Linux 7.0.0-44 the verifier types a
        // pointer argument of the hook as a trusted pointer that is never
        // NULL (`R1=trusted_ptr_cred()`), takes the test of it being non-NULL
        // as always true, and removes every instruction after it, so that a
        // program branching on it was loaded as twelve instructions of 371
        // and let every signal through. Which release introduced that rule
        // is not known, and on 6.8 a load from the context probably worked.
        .op(store_imm(DW, R10, PNOW, 0))
        .op(mov(R1, R6))
        .op(mov_imm(R2, i32::from(sn.kill_cred / 8)));
    at(a, R3, PNOW);
    a.op(call(k.helper.get_func_arg))
        .op(load(DW, R1, R10, PNOW))
        .jump_imm(Cond::Ne, R1, 0, "allow");
    reach(a, k, f, n, sn.kill_task, policy::reach::Route::DumpSignal, Some(sn.kill_sig));
}

/// On `security_ptrace_access_check(child, mode)`: a session's attach-mode
/// check of a process outside it, which `ptrace`'s attach and seize, a
/// read or write of `/proc/PID/mem`, `process_vm_readv`, `process_vm_writev`
/// and `pidfd_getfd` all pass, told or refused (R-033). A mode without
/// `PTRACE_MODE_ATTACH` is let through before anything is asked, so a read
/// of `/proc` by any process costs a few instructions. Then [`reach`]. The
/// target's `alloc_lock` is held (`ptrace_attach` and `ptrace_may_access`,
/// `kernel/ptrace.c`).
fn attach(a: &mut Asm, k: &Kernel, f: &Fds, sn: &SignalNums, n: &LinkNums) {
    a.op(mov(R6, R1))
        .op(load(DW, R1, R6, sn.trace_mode))
        .op(alu_imm(Alu::And, R1, PTRACE_MODE_ATTACH))
        .jump_imm(Cond::Eq, R1, 0, "allow");
    reach(a, k, f, n, sn.trace_child, policy::reach::Route::Attach, None);
}

/// The target of a check of another process's memory or control, the task
/// the context holds at `task`, judged against the caller's session as
/// `policy::reach::decide` judges: a caller outside every session, and a
/// target in the caller's own session or one inside it, pass; any other
/// target is refused or told, by the program's setting. R6 holds the
/// context. A process of the caller's own passes before the caller's session
/// is asked. The target is reached by its number, its group leader's start
/// held to the argument's, so that a number given to another process since
/// lets the call through, and its cgroup compared with the caller's at the
/// caller's depth, as [`proc_open`] compares one, each found with no lock.
/// `signal` is where the signal lies, for the record.
fn reach(a: &mut Asm, k: &Kernel, f: &Fds, n: &LinkNums, task: i16, route: policy::reach::Route, signal: Option<i16>) {
    let verdict = if route == policy::reach::Route::Attach { k.attach } else { k.signals };
    zero(a);
    a.op(load(DW, R7, R6, task))
        .jump_imm(Cond::Eq, R7, 0, "allow")
        .op(load(W, R8, R7, k.off.task_tgid)) // R8 = the target's process
        .op(store(W, R10, rec(record::PEER), R8))
        .op(store_imm(W, R10, rec(record::END), route as i32));
    if let Some(at) = signal {
        a.op(load(DW, R1, R6, at)).op(store(W, R10, rec(record::NAME), R1));
    }
    a.op(call(k.helper.get_current_pid_tgid))
        .op(alu_imm(Alu::Rsh, R0, 32))
        .jump_reg(Cond::Eq, R0, R8, "allow"); // the caller's own process
    who_unlocked(a, k, n, f, "allow");
    // The target again, `who` having used the registers.
    a.op(load(DW, R7, R6, task))
        .jump_imm(Cond::Eq, R7, 0, "allow")
        .op(load(DW, R9, R7, k.off.task_leader))
        .jump_imm(Cond::Eq, R9, 0, "allow")
        .op(load(DW, R9, R9, k.off.task_start)) // R9 = its process's start, as the argument has it
        .op(load(W, R1, R7, k.off.task_tgid))
        .op(kcall(k.kfunc.task_from_pid)) // R0 = its leader's task, held
        .jump_imm(Cond::Eq, R0, 0, "allow") // gone
        .op(mov(R7, R0))
        .op(load(DW, R1, R7, k.off.task_leader))
        .jump_imm(Cond::Eq, R1, 0, "rc_let_go")
        .op(load(DW, R1, R1, k.off.task_start))
        .jump_reg(Cond::Ne, R1, R9, "rc_let_go") // its number another process's since
        .op(store(DW, R10, rec(record::COOKIE), R1)); // its start, so the daemon names only that process
    // Its cgroup in Guard's hierarchy, as identifiers at depths 1 and 2.
    cgroup_unlocked(a, k, n, f, "rc", true);
    a.jump_imm(Cond::Eq, R8, 1, "rc_at_one")
        .jump_imm(Cond::Ne, R8, 2, "rc_known")
        .op(store(DW, R10, LID2, R9))
        .op(load(DW, R9, R10, CUP)) // the cgroup above it
        .label("rc_at_one")
        .op(store(DW, R10, LID1, R9))
        .label("rc_known")
        .op(mov(R1, R7))
        .op(kcall(k.kfunc.task_release))
        // The caller's session holds the process if the process's cgroup at
        // the caller's depth is the caller's own; a window's process whose
        // session's cgroup is not made yet has none to compare, and is
        // refused the safe way round.
        .op(load(DW, R2, R10, rec(record::CGID)))
        .jump_imm(Cond::Eq, R2, 0, "rc_refuse")
        .op(load(W, R1, R10, rec(record::LEVEL)))
        .op(load(DW, R3, R10, LID1))
        .jump_imm(Cond::Ne, R1, 2, "rc_compare")
        .op(load(DW, R3, R10, LID2))
        .label("rc_compare")
        .jump_reg(Cond::Eq, R3, R2, "allow")
        .jump_imm(Cond::Ne, R1, 2, "rc_refuse");
    held_inside(a, k, f, "allow", "rc_refuse");
    a.label("rc_refuse")
        .op(store_imm(W, R10, rec(record::CODE), code(R_REACH, verdict)))
        .goto("tell")
        .label("rc_let_go")
        .op(mov(R1, R7))
        .op(kcall(k.kfunc.task_release))
        .goto("allow");
    tell(a, k, f, Kind::Reach);
}

/// R-022's rule, by its number.
pub const R_READS: u32 = 22;

/// R-022's programs' own places on the stack, below the others: the names
/// table's key (`reads.rs`, 40 bytes), a homes map key, whether a folder
/// moves, and a sessions map key.
const NKEY: i16 = REC - 200;
const HKEY: i16 = REC - 216;
const ISDIR: i16 = REC - 224;
const SKEY: i16 = REC - 232;

/// The bytes of a name's first word a prefix keeps.
const PREFIX_MASK: u64 = (1u64 << (8 * reads::PREFIX_LEN)) - 1;

/// The name's capitals folded at NKEY, eight bytes at a time, with no
/// branch: in each byte whose seven low bits lie from `A` to `Z` and whose
/// high bit is clear, the bit 0x20 set. Uses R1 to R4.
fn fold(a: &mut Asm) {
    fold_at(a, NKEY + 8, 4);
}

/// [`fold`] for the `words` eight-byte words at `base` on the stack.
fn fold_at(a: &mut Asm, base: i16, words: i16) {
    for w in 0..words {
        let off = base + 8 * w;
        a.op(load(DW, R1, R10, off)) // R1 = eight bytes of the name
            .op(mov(R2, R1))
            .ops(&wide(R4, 0x7f7f_7f7f_7f7f_7f7f, 0))
            .op(alu(Alu::And, R2, R4)) // R2 = each byte's low seven bits
            .op(mov(R3, R2))
            .ops(&wide(R4, 0x3f3f_3f3f_3f3f_3f3f, 0))
            .op(alu(Alu::Add, R3, R4)) // the high bit set where they are `A` or past it
            .ops(&wide(R4, 0x2525_2525_2525_2525, 0))
            .op(alu(Alu::Add, R2, R4)) // the high bit set where they are past `Z`
            .op(alu_imm(Alu::Xor, R2, -1))
            .op(alu(Alu::And, R3, R2))
            .op(mov(R2, R1))
            .op(alu_imm(Alu::Xor, R2, -1)) // and where the byte's own high bit is clear
            .op(alu(Alu::And, R3, R2))
            .ops(&wide(R4, 0x8080_8080_8080_8080, 0))
            .op(alu(Alu::And, R3, R4))
            .op(alu_imm(Alu::Rsh, R3, 2)) // 0x20 for each capital
            .op(alu(Alu::Or, R1, R3))
            .op(store(DW, R10, off, R1));
    }
}

/// The names table's key at NKEY for the name of the dentry in R7, after
/// the step whose state is in R8: its first [`reads::NAME_MAX`] bytes,
/// folded, the rest 0, and its whole length. Uses R1 to R4. Labels: `l`'s.
fn name_key(a: &mut Asm, k: &Kernel, p: &Places, l: &str) {
    for w in 0..4i16 {
        a.op(store_imm(DW, R10, NKEY + 8 + 8 * w, 0));
    }
    a.op(store(W, R10, NKEY, R8))
        .op(load(W, R2, R7, p.dentry_name_len)) // its whole length
        .op(store(W, R10, NKEY + 4, R2))
        .jump_imm(Cond::Eq, R2, 0, format!("{l}_named"))
        .jump_imm(Cond::Gt, R2, reads::NAME_MAX as i32, format!("{l}_cut"))
        .label(format!("{l}_read"))
        .op(load(DW, R3, R7, p.dentry_name)) // its bytes
        .jump_imm(Cond::Eq, R3, 0, format!("{l}_named"));
    at(a, R1, NKEY + 8);
    a.op(call(k.helper.probe_read_kernel)).goto(format!("{l}_fold")).label(format!("{l}_cut")).op(mov_imm(R2, reads::NAME_MAX as i32)).goto(format!("{l}_read")).label(format!("{l}_fold"));
    fold(a);
    a.label(format!("{l}_named"));
}

/// The names table's step for the key at NKEY: R0 its value, or 0.
fn step(a: &mut Asm, k: &Kernel, f: &Fds) {
    a.ops(&map(R1, f.readnames));
    at(a, R2, NKEY);
    a.op(call(k.helper.map_lookup_elem));
}

/// Whether the folder whose dentry is in `dir` is a home, by its inode's
/// device and number in the homes map: to `yes`, or to `no`. Uses R0 to
/// R3, `dir` read first.
fn home_of(a: &mut Asm, k: &Kernel, p: &Places, f: &Fds, dir: u8, yes: String, no: String) {
    a.op(load(DW, R1, dir, p.dentry_inode))
        .jump_imm(Cond::Eq, R1, 0, no.clone())
        .op(load(DW, R2, R1, k.off.inode_ino))
        .op(store(DW, R10, HKEY + 8, R2))
        .op(load(DW, R2, R1, k.off.inode_sb))
        .jump_imm(Cond::Eq, R2, 0, no.clone())
        .op(load(W, R2, R2, k.off.sb_dev))
        .op(store(W, R10, HKEY, R2))
        .ops(&map(R1, f.homes));
    at(a, R2, HKEY);
    a.op(call(k.helper.map_lookup_elem)).jump_imm(Cond::Eq, R0, 0, no).goto(yes);
}

/// The step's flags in R9, for the name of the dentry in R7, tested as
/// `reads::judge` tests them: to `END_file` or `END_folder` on a match.
/// Labels: `l`'s.
fn check(a: &mut Asm, k: &Kernel, p: &Places, f: &Fds, l: &str, end: &str) {
    let (file, folder) = (format!("{end}_file"), format!("{end}_folder"));
    let (any, done) = (format!("{l}_any"), format!("{l}_done"));
    let flag = |a: &mut Asm, bits: u32| {
        a.op(mov(R1, R9)).op(alu_imm(Alu::And, R1, bits as i32));
    };
    flag(a, reads::FILE_ANY);
    a.jump_imm(Cond::Ne, R1, 0, file.clone());
    flag(a, reads::FILE_NOT_HOME | reads::FILE_HOME | reads::DIR_HOME);
    a.jump_imm(Cond::Eq, R1, 0, any.clone()).op(load(DW, R1, R7, p.dentry_parent)).jump_imm(Cond::Eq, R1, 0, any.clone());
    home_of(a, k, p, f, R1, format!("{l}_home"), format!("{l}_elsewhere"));
    a.label(format!("{l}_elsewhere"));
    flag(a, reads::FILE_NOT_HOME);
    a.jump_imm(Cond::Ne, R1, 0, file.clone()).goto(any.clone()).label(format!("{l}_home"));
    flag(a, reads::FILE_HOME);
    a.jump_imm(Cond::Ne, R1, 0, file);
    flag(a, reads::DIR_HOME);
    a.jump_imm(Cond::Eq, R1, 0, any.clone()).op(load(DW, R1, R10, ISDIR)).jump_imm(Cond::Ne, R1, 0, folder.clone()).label(any);
    flag(a, reads::DIR_ANY);
    a.jump_imm(Cond::Eq, R1, 0, done.clone()).op(load(DW, R1, R10, ISDIR)).jump_imm(Cond::Ne, R1, 0, folder).label(done);
}

/// One end of a rename or a link, its dentry the argument at `arg`, walked
/// as `reads::judge` walks it: a name beginning so; from its own name up,
/// while a path of the rule's goes on, each step's flags tested; then up to
/// [`reads::WITHIN_LEVELS`] folders, the first whose own folder is a home
/// looked up as one every entry below which is the rule's. To `END_file`
/// or `END_folder` on a match, else on. Uses R0 to R4 and R7 to R9.
fn end_check(a: &mut Asm, k: &Kernel, p: &Places, f: &Fds, end: &str, arg: i16) {
    let (done, climbed) = (format!("{end}_done"), format!("{end}_climbed"));
    a.op(load(DW, R7, R6, arg)).jump_imm(Cond::Eq, R7, 0, done.clone()).op(mov_imm(R8, 0));
    name_key(a, k, p, &format!("{end}0"));
    // Its own name's step, kept before the prefix's look changes the key.
    step(a, k, f);
    a.op(mov_imm(R8, 0))
        .op(mov_imm(R9, 0))
        .jump_imm(Cond::Eq, R0, 0, format!("{end}_prefix"))
        .op(load(W, R8, R0, 0)) // R8 = the next step's state
        .op(load(W, R9, R0, 4)) // R9 = the flags
        .label(format!("{end}_prefix"))
        // A name beginning so: its first bytes in the prefixes' state.
        .op(load(W, R1, R10, NKEY + 4))
        .jump_imm(Cond::Slt, R1, reads::PREFIX_LEN as i32, format!("{end}_own"))
        .op(store_imm(W, R10, NKEY, reads::PREFIX_STATE as i32))
        .op(store_imm(W, R10, NKEY + 4, reads::PREFIX_LEN as i32))
        .op(load(DW, R1, R10, NKEY + 8))
        .ops(&wide(R2, PREFIX_MASK, 0))
        .op(alu(Alu::And, R1, R2))
        .op(store(DW, R10, NKEY + 8, R1));
    for w in 1..4i16 {
        a.op(store_imm(DW, R10, NKEY + 8 + 8 * w, 0));
    }
    step(a, k, f);
    a.jump_imm(Cond::Eq, R0, 0, format!("{end}_own"))
        .op(load(W, R1, R0, 4))
        .op(alu_imm(Alu::And, R1, reads::FILE_ANY as i32))
        .jump_imm(Cond::Ne, R1, 0, format!("{end}_file"))
        .label(format!("{end}_own"));
    check(a, k, p, f, &format!("{end}c0"), end);
    a.jump_imm(Cond::Eq, R8, 0, climbed.clone());
    for j in 1..reads::LEVELS {
        a.op(load(DW, R1, R7, p.dentry_parent)) // the folder above
            .jump_imm(Cond::Eq, R1, 0, climbed.clone())
            .jump_reg(Cond::Eq, R1, R7, climbed.clone()) // its file system's root, its own parent
            .op(mov(R7, R1));
        name_key(a, k, p, &format!("{end}{j}"));
        step(a, k, f);
        a.jump_imm(Cond::Eq, R0, 0, climbed.clone()).op(load(W, R8, R0, 0)).op(load(W, R9, R0, 4));
        check(a, k, p, f, &format!("{end}c{j}"), end);
        a.jump_imm(Cond::Eq, R8, 0, climbed.clone());
    }
    // Within a home's folder every entry below which is the rule's, as
    // `~/.zsh_sessions`: the first folder up whose own folder is a home.
    a.label(climbed).op(load(DW, R7, R6, arg));
    for i in 1..=reads::WITHIN_LEVELS {
        a.op(load(DW, R1, R7, p.dentry_parent))
            .jump_imm(Cond::Eq, R1, 0, done.clone())
            .jump_reg(Cond::Eq, R1, R7, done.clone())
            .op(mov(R7, R1)) // R7 = the folder i up
            .op(load(DW, R1, R7, p.dentry_parent))
            .jump_imm(Cond::Eq, R1, 0, done.clone())
            .jump_reg(Cond::Eq, R1, R7, done.clone()); // the root, in no folder
        home_of(a, k, p, f, R1, format!("{end}_within"), format!("{end}_w{i}"));
        a.label(format!("{end}_w{i}"));
    }
    a.goto(done.clone()).label(format!("{end}_within")).op(mov_imm(R8, 0));
    name_key(a, k, p, &format!("{end}w"));
    step(a, k, f);
    a.jump_imm(Cond::Eq, R0, 0, done.clone())
        .op(load(W, R1, R0, 4))
        .op(alu_imm(Alu::And, R1, reads::WITHIN_HOME as i32))
        .jump_imm(Cond::Ne, R1, 0, format!("{end}_file"))
        .label(done);
}

/// On `security_inode_rename(old_dir, old_dentry, new_dir, new_dentry,
/// flags)`, called with both folders locked, or `security_inode_link(
/// old_dentry, dir, new_dentry)`, with the new name's folder locked
/// (`vfs_rename`, `vfs_link`): a script's session refused the rename, the
/// exchange or the hard link when either end is a file R-022 names, or,
/// when a folder moves, a folder that holds them, by the names the kernel
/// keeps for each entry and the folders above it, whatever path the caller
/// gave. The names come from the names table, the homes from the homes
/// map, the daemon's alone.
/// A session is a script's by the sessions map at either depth, the strict
/// way with no entry, and a window's process by its window's session;
/// agents' sessions, inside a remote login too, and the developer's own
/// are untouched. The name tests come first, so R-022 asks for the session
/// only on a match; what it lets through is asked of [`held`], where that test
/// is in.
fn reads(a: &mut Asm, k: &Kernel, p: &Places, f: &Fds, link: bool) {
    let (src, dst) = if link { (p.link_old, p.link_new) } else { (p.rename_old, p.rename_new) };
    a.op(mov(R6, R1));
    for off in (SKEY..0).step_by(8) {
        a.op(store_imm(DW, R10, off, 0));
    }
    if !link {
        // Whether a folder moves: either end a folder, as an exchange's may be.
        for (n, arg) in [("od", p.rename_old), ("nd", p.rename_new)] {
            a.op(load(DW, R1, R6, arg))
                .jump_imm(Cond::Eq, R1, 0, format!("{n}_no"))
                .op(load(DW, R1, R1, p.dentry_inode))
                .jump_imm(Cond::Eq, R1, 0, format!("{n}_no"))
                .op(load(H, R1, R1, p.inode_mode))
                .op(alu_imm(Alu::And, R1, S_IFMT))
                .jump_imm(Cond::Ne, R1, S_IFDIR, format!("{n}_no"))
                .op(store_imm(DW, R10, ISDIR, 1))
                .label(format!("{n}_no"));
        }
    }
    end_check(a, k, p, f, "o", src);
    end_check(a, k, p, f, "n", dst);
    // What R-022 does not name, or refuses a script alone, is asked again of
    // what no session may move, where that test is in.
    let other = if k.kept { "held" } else { "allow" };
    a.goto(other);
    // Which end matched, and whether as a folder.
    for (end, over) in [("o", 0), ("n", record::END_OVER)] {
        a.label(format!("{end}_file"))
            .op(store_imm(W, R10, rec(record::END), over as i32))
            .goto("found")
            .label(format!("{end}_folder"))
            .op(store_imm(W, R10, rec(record::END), (over | record::END_FOLDER) as i32))
            .goto("found");
    }
    a.label("found");
    who_pending(a, k, f, "allow");
    // R-022's sessions: a window's process by its session's flags, a
    // process not applied yet among them; else by the sessions map at
    // either depth, the strict way where it holds none. Two deep is no
    // script's by itself: an agent's inside a remote login is two deep too.
    a.op(load(W, R1, R10, rec(record::WINDOW)))
        .jump_imm(Cond::Eq, R1, 1, "by_window")
        .op(load(DW, R1, R10, rec(record::CGID)))
        .op(store(DW, R10, SKEY, R1))
        .ops(&map(R1, f.sessions));
    at(a, R2, SKEY);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "applies")
        .op(load(W, R1, R0, 0))
        .op(alu_imm(Alu::And, R1, reads::SESSION_READS as i32))
        .jump_imm(Cond::Ne, R1, 0, "applies")
        .goto(other)
        .label("by_window")
        .op(load(W, R1, R10, WFLAGS))
        .op(alu_imm(Alu::And, R1, reads::SESSION_READS as i32))
        .jump_imm(Cond::Eq, R1, 0, other)
        .label("applies")
        .op(store_imm(W, R10, rec(record::CODE), code(R_READS, k.refuse)))
        // The end refused, by a device and inode, and each end's name: the
        // source's file where the source is the rule's; where the
        // destination is, the folder its name is in, so the session's own
        // file tried at the rule's name in folder after folder is a place for
        // each folder, never one.
        .op(load(W, R1, R10, rec(record::END)))
        .op(alu_imm(Alu::And, R1, record::END_OVER as i32))
        .jump_imm(Cond::Ne, R1, 0, "by_folder")
        .op(load(DW, R7, R6, src))
        .jump_imm(Cond::Eq, R7, 0, "identified")
        .op(load(DW, R8, R7, p.dentry_inode))
        .jump_imm(Cond::Eq, R8, 0, "identified")
        .goto("keyed")
        .label("by_folder")
        .op(load(DW, R7, R6, dst))
        .jump_imm(Cond::Eq, R7, 0, "identified")
        .op(load(DW, R7, R7, p.dentry_parent))
        .jump_imm(Cond::Eq, R7, 0, "identified")
        .op(load(DW, R8, R7, p.dentry_inode))
        .jump_imm(Cond::Eq, R8, 0, "identified")
        .label("keyed");
    file_key(a, k, R8, "identified");
    place_of(a);
    a.label("identified").op(load(DW, R7, R6, src)).jump_imm(Cond::Eq, R7, 0, "s_named");
    name_of(a, k, p, R7, record::SOURCE, ["s_read", "s_cut", "s_named"]);
    a.op(load(DW, R7, R6, dst)).jump_imm(Cond::Eq, R7, 0, "d_named");
    name_of(a, k, p, R7, record::DESTINATION, ["d_read", "d_cut", "d_named"]);
    a.goto("tell");
    if k.kept {
        held(a, k, p, f, link);
    }
    tell(a, k, f, if link { Kind::ReadsLink } else { Kind::ReadsMove });
}

/// The second test's own places on the stack, over the first's: the kept
/// map's key (`kept.rs`), its last 40 bytes the names table's key; how many
/// folders up the kept one is, and its flags; and the flags of the end
/// found, and its rule.
const KKEY: i16 = NKEY - 8;
const KUP: i16 = HKEY;
const KDIR: i16 = HKEY + 4;
const KFLAGS: i16 = PNOW;
const KCODE: i16 = PNOW + 4;

/// The kept map's key at KKEY for the inode in R1 with the name there, and
/// its entry in R0, or 0: to `none` for an inode with no file system.
fn kept_entry(a: &mut Asm, k: &Kernel, f: &Fds, none: String) {
    a.op(load(DW, R2, R1, k.off.inode_ino))
        .op(store(DW, R10, KKEY, R2))
        .op(load(DW, R2, R1, k.off.inode_sb))
        .jump_imm(Cond::Eq, R2, 0, none)
        .op(load(W, R2, R2, k.off.sb_dev))
        .op(store(W, R10, NKEY, R2))
        .ops(&map(R1, f.kept));
    at(a, R2, KKEY);
    a.op(call(k.helper.map_lookup_elem));
}

/// One end of a rename or a link, its dentry the argument at `arg`, asked of
/// the kept map: itself where a folder moves; then the nearest folder above
/// it that is kept, up to [`kept::LEVELS`]; and where not everything in that
/// one is protected, its own name there, or a database's ending in a home.
/// To `END_found` with KKEY's inode and device the kept folder's, KUP how far
/// up it is, and KFLAGS and KCODE the entry's; or to `END_missed`. Uses R0 to
/// R4, R7 and R8.
fn held_end(a: &mut Asm, k: &Kernel, p: &Places, f: &Fds, end: &str, arg: i16, link: bool) {
    let l = |name: &str| format!("{end}_{name}");
    let missed = l("missed");
    a.op(load(DW, R7, R6, arg)).jump_imm(Cond::Eq, R7, 0, missed.clone()).op(store_imm(W, R10, KUP, 0));
    for w in 0..5i16 {
        a.op(store_imm(DW, R10, NKEY + 8 * w, 0)); // no name: the folder itself
    }
    if !link {
        a.op(load(DW, R1, R10, ISDIR))
            .jump_imm(Cond::Eq, R1, 0, l("up"))
            .op(load(DW, R1, R7, p.dentry_inode))
            .jump_imm(Cond::Eq, R1, 0, l("up")); // nothing there yet
        kept_entry(a, k, f, l("up"));
        a.jump_imm(Cond::Ne, R0, 0, l("entry")).label(l("up"));
    }
    for i in 1..=kept::LEVELS {
        a.op(load(DW, R1, R7, p.dentry_parent))
            .jump_imm(Cond::Eq, R1, 0, missed.clone())
            .jump_reg(Cond::Eq, R1, R7, missed.clone()) // its file system's root, its own parent
            .op(mov(R7, R1)) // R7 = the folder i up
            .op(load(DW, R1, R7, p.dentry_inode))
            .jump_imm(Cond::Eq, R1, 0, missed.clone())
            .op(store_imm(W, R10, KUP, i as i32));
        kept_entry(a, k, f, missed.clone());
        a.jump_imm(Cond::Ne, R0, 0, l("in"));
    }
    a.goto(missed.clone())
        .label(l("in"))
        .op(load(W, R1, R0, 0))
        .op(store(W, R10, KDIR, R1))
        .op(alu_imm(Alu::And, R1, kept::ALL as i32))
        .jump_imm(Cond::Ne, R1, 0, l("entry"))
        // Its own name, in that folder.
        .op(load(DW, R7, R6, arg))
        .jump_imm(Cond::Eq, R7, 0, missed.clone())
        .op(load(W, R8, R10, NKEY)); // the folder's device, which the key keeps
    name_key(a, k, p, &l("k"));
    a.ops(&map(R1, f.kept));
    at(a, R2, KKEY);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, l("unnamed"))
        .op(load(W, R1, R0, 0)) // R1 = the name's flags
        .op(load(W, R2, R10, KUP))
        .jump_imm(Cond::Eq, R2, 1, l("beside"))
        .op(alu_imm(Alu::And, R1, kept::DEEP as i32))
        .jump_imm(Cond::Ne, R1, 0, l("entry"))
        .goto(l("unnamed"))
        .label(l("beside"))
        .op(mov(R2, R1))
        .op(alu_imm(Alu::And, R2, kept::NAME as i32))
        .jump_imm(Cond::Ne, R2, 0, l("entry"))
        .op(alu_imm(Alu::And, R1, kept::NAME_FOLDER as i32))
        .jump_imm(Cond::Eq, R1, 0, l("unnamed"))
        .op(load(DW, R1, R10, ISDIR))
        .jump_imm(Cond::Ne, R1, 0, l("entry"))
        // A database, by the name's last five bytes, folded.
        .label(l("unnamed"))
        .op(load(W, R1, R10, KDIR))
        .op(alu_imm(Alu::And, R1, kept::HOME as i32))
        .jump_imm(Cond::Eq, R1, 0, missed.clone())
        .op(load(W, R3, R10, NKEY + 4)) // its whole length
        .jump_imm(Cond::Slt, R3, ENDING_LEN, missed.clone())
        .op(alu_imm(Alu::Add, R3, -ENDING_LEN))
        .op(load(DW, R1, R7, p.dentry_name))
        .jump_imm(Cond::Eq, R1, 0, missed.clone())
        .op(alu(Alu::Add, R3, R1))
        .op(store_imm(DW, R10, NKEY + 8, 0));
    at(a, R1, NKEY + 8);
    a.op(mov_imm(R2, ENDING_LEN)).op(call(k.helper.probe_read_kernel));
    fold_at(a, NKEY + 8, 1);
    a.ops(&wide(R2, ending(policy::held::DATABASE_ENDINGS[0]), 0))
        .jump_reg(Cond::Eq, R1, R2, l("database"))
        .op(alu_imm(Alu::Rsh, R1, 8)) // its last four
        .ops(&wide(R2, ending(policy::held::DATABASE_ENDINGS[1]), 0))
        .jump_reg(Cond::Ne, R1, R2, missed)
        .label(l("database"))
        .op(store_imm(W, R10, KFLAGS, 0))
        .op(store_imm(W, R10, KCODE, (kept::code(policy::held::DATABASE)) as i32))
        .goto(l("found"))
        .label(l("entry"))
        .op(load(W, R1, R0, 0))
        .op(store(W, R10, KFLAGS, R1))
        .op(load(W, R1, R0, 4))
        .op(store(W, R10, KCODE, R1))
        .label(l("found"));
}

/// The longer of a database's endings, in bytes.
const ENDING_LEN: i32 = 5;

/// A database's ending as the number its bytes make.
const fn ending(s: &str) -> u64 {
    let (b, mut i, mut n) = (s.as_bytes(), s.len(), 0u64);
    while i > 0 {
        i -= 1;
        n = n << 8 | b[i] as u64;
    }
    n
}

/// The rename or link the first test let through, asked of what no session
/// may move (`kept.rs`), an agent's session or a script's: refused under the
/// rule of the source end where it is kept, else of the destination. The
/// caller is asked for first, so that work outside every session looks
/// nothing up here. One exception, since the kernel cannot tell which program
/// is a credential's own: a file renamed onto one that some program of a
/// session's may renew, from a place that is not another's, is let through
/// in a session that is not a script's, by a process the daemon has applied;
/// such a file renamed away, linked or exchanged is refused.
fn held(a: &mut Asm, k: &Kernel, p: &Places, f: &Fds, link: bool) {
    let (src, dst) = if link { (p.link_old, p.link_new) } else { (p.rename_old, p.rename_new) };
    // The end found, into the record.
    let end = |a: &mut Asm, over: u32| {
        a.op(load(W, R1, R10, NKEY))
            .op(store(W, R10, rec(record::DEV), R1))
            .op(load(DW, R1, R10, KKEY))
            .op(store(DW, R10, rec(record::INO), R1))
            .op(load(W, R1, R10, KUP))
            .op(alu_imm(Alu::Lsh, R1, record::END_UP_SHIFT as i32))
            .op(alu_imm(Alu::Or, R1, over as i32));
        if !link {
            // Whether a folder moves, 1 or 0, as its bit.
            a.op(load(DW, R2, R10, ISDIR)).op(alu_imm(Alu::Lsh, R2, record::END_FOLDER.trailing_zeros() as i32)).op(alu(Alu::Or, R1, R2));
        }
        a.op(store(W, R10, rec(record::END), R1))
            .op(load(W, R1, R10, KCODE))
            .op(alu_imm(Alu::Or, R1, k.refuse as i32))
            .op(store(W, R10, rec(record::CODE), R1));
    };
    a.label("held")
        // What the first test's asking of the session left.
        .op(store_imm(W, R10, rec(record::WINDOW), 0))
        .op(store_imm(W, R10, rec(record::LEVEL), 0))
        .op(store_imm(DW, R10, rec(record::CGID), 0));
    who_in(a, k, f, "allow", false, "h");
    if link {
        held_end(a, k, p, f, "ho", src, link);
        end(a, 0);
        a.goto("identified").label("ho_missed");
        held_end(a, k, p, f, "hn", dst, link);
        end(a, record::END_OVER);
        a.goto("identified").label("hn_missed").goto("allow");
        return;
    }
    a.op(mov_imm(R9, 0)); // R9 = the source's flags, where it may be renewed
    held_end(a, k, p, f, "ho", src, link);
    end(a, 0);
    a.op(load(W, R9, R10, KFLAGS))
        .op(mov(R1, R9))
        .op(alu_imm(Alu::And, R1, kept::RENEWED as i32))
        .jump_imm(Cond::Eq, R1, 0, "identified")
        .op(load(DW, R1, R10, ISDIR))
        .jump_imm(Cond::Ne, R1, 0, "identified")
        .label("ho_missed");
    held_end(a, k, p, f, "hn", dst, link);
    a.jump_imm(Cond::Eq, R9, 0, "held_over")
        // Within one credential's places, both of them renewed.
        .op(load(W, R2, R10, KFLAGS))
        .op(alu(Alu::Xor, R2, R9))
        .op(alu_imm(Alu::And, R2, (kept::RENEWED | !((1 << kept::CREDENTIAL_SHIFT) - 1)) as i32))
        .jump_imm(Cond::Eq, R2, 0, "held_renewed")
        .goto("identified")
        .label("held_over");
    end(a, record::END_OVER);
    a.op(load(W, R2, R10, KFLAGS))
        .op(alu_imm(Alu::And, R2, kept::RENEWED as i32))
        .jump_imm(Cond::Eq, R2, 0, "identified")
        .op(load(DW, R1, R10, ISDIR))
        .jump_imm(Cond::Ne, R1, 0, "identified");
    // An LSM hook is called for each way of an exchange, so its other call
    // has the file renewed as its source; the security function is called
    // once, and one whose flags cannot be read is taken for an exchange.
    if !k.lsm_form {
        match &k.bulk {
            Ok(b) => a.op(load(DW, R1, R6, b.rename_flags)).op(alu_imm(Alu::And, R1, RENAME_EXCHANGE)).jump_imm(Cond::Ne, R1, 0, "identified"),
            Err(_) => a.goto("identified"),
        };
    }
    // A renewal: refused to a script's session, by its window's flags or its
    // entry in the sessions map, the strict way where that holds none.
    a.label("held_renewed")
        .op(load(W, R1, R10, WFLAGS))
        .op(load(W, R2, R10, rec(record::WINDOW)))
        .jump_imm(Cond::Ne, R2, 0, "held_kind")
        .op(load(DW, R1, R10, rec(record::CGID)))
        .op(store(DW, R10, SKEY, R1))
        .ops(&map(R1, f.sessions));
    at(a, R2, SKEY);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "identified")
        .op(load(W, R1, R0, 0))
        .label("held_kind")
        .op(mov(R9, R1)) // R9 = its session's flags
        .op(alu_imm(Alu::And, R1, reads::SESSION_READS as i32))
        .jump_imm(Cond::Ne, R1, 0, "identified");
    // One the daemon has not applied yet may be a script's, with the daemon
    // gone too, but in a remote login's own session, which is the developer's.
    unapplied(a, k, f, "hp", "held_unapplied", "allow", |a| {
        a.op(alu_imm(Alu::And, R9, reads::SESSION_LOGIN as i32)).jump_imm(Cond::Ne, R9, 0, "allow");
    });
    a.label("held_unapplied")
        .op(store_imm(W, R10, rec(record::LEVEL), 2))
        .op(store_imm(DW, R10, rec(record::CGID), 0))
        .op(store_imm(W, R10, rec(record::WINDOW), 1))
        .goto("identified")
        // Nothing kept at the destination: the source's end, if it is.
        .label("hn_missed")
        .jump_imm(Cond::Eq, R9, 0, "allow")
        .goto("identified");
}

/// On the exit of `proc_fork_connector(task)` or `proc_exec_connector(task)`:
/// the task, a new process's or one that has just made its exec, stamped
/// in the pending map by its number, with its start and the time, the
/// kernel having queued the event for the connector's listeners before
/// (`send_msg` in `drivers/connector/cn_proc.c`), and the task not yet run:
/// the child is woken only once `copy_process` has returned
/// (`kernel_clone` in `kernel/fork.c`), and the exec returns to the
/// process's own code only after `exec_binprm` (`fs/exec.c`), Linux 6.8
/// and 7.0. A thread's fork, whose task is not its group's leader, is no
/// new process and stamps nothing.
fn stamp(a: &mut Asm, k: &Kernel, f: &Fds, fork: bool) {
    a.op(mov(R6, R1))
        .op(load(DW, R9, R6, 0)) // R9 = the task the connector was told of
        .jump_imm(Cond::Eq, R9, 0, "done")
        .op(load(DW, R1, R9, k.off.task_leader))
        .jump_reg(Cond::Ne, R1, R9, "done"); // a thread's
    if fork {
        // A fork is stamped only where its parent, the caller, is itself
        // not yet applied or held by a window: a fork of a process lineage
        // has applied is that process's, as its cgroup says. So too with the
        // daemon gone, since a session's are still judged by it.
        unapplied(a, k, f, "sp", "put", "parent_window", |_| ());
        a.label("parent_window").ops(&map(R1, f.window));
        at(a, R2, K4);
        a.op(call(k.helper.map_lookup_elem))
            .jump_imm(Cond::Eq, R0, 0, "done")
            .op(mov(R7, R0))
            .op(call(k.helper.get_current_task_btf))
            .op(load(DW, R1, R0, k.off.task_leader))
            .jump_imm(Cond::Eq, R1, 0, "done")
            .op(load(DW, R1, R1, k.off.task_start))
            .op(alu_imm(Alu::Div, R1, k.ns_per_tick))
            .op(load(DW, R2, R7, 0)) // its start as the window recorded it
            .jump_reg(Cond::Ne, R1, R2, "done");
    }
    a.label("put")
        .op(load(W, R1, R9, k.off.task_tgid))
        .op(store(W, R10, K4, R1))
        .op(load(DW, R1, R9, k.off.task_start))
        .op(alu_imm(Alu::Div, R1, k.ns_per_tick)) // in clock ticks, as /proc gives it
        .op(store(DW, R10, BVAL, R1))
        .op(call(k.helper.ktime_get_ns))
        .op(store(DW, R10, BVAL + 8, R0)) // now
        .ops(&map(R1, f.pending));
    at(a, R2, K4);
    at(a, R3, BVAL);
    a.op(mov_imm(R4, 0))
        .op(call(k.helper.map_update_elem))
        .jump_imm(Cond::Eq, R0, 0, "done")
        // No room: the time, and the count.
        .op(store_imm(DW, R10, K8, 0))
        .ops(&map(R1, f.overflow));
    at(a, R2, K8);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "count")
        .op(mov(R7, R0))
        .op(call(k.helper.ktime_get_ns))
        .op(mov(R8, R0)); // now
    // The latest of the times that found no room, by a compare and exchange,
    // tried three times: each miss is another program's later write.
    for _ in 0..3 {
        a.op(load(DW, R0, R7, 0))
            .jump_reg(Cond::Gt, R0, R8, "count") // a later time there already
            .op(mov(R1, R0))
            .op(cmpxchg(R7, 0, R8))
            .jump_reg(Cond::Eq, R0, R1, "count");
    }
    a.label("count");
    bump(a, k, f, PENDING_FULL, "done");
    a.label("done").op(mov_imm(R0, 0)).op(exit());
}

/// On the exit of `proc_exit_connector(task)`: a process's stamp taken away
/// when its last thread ends, whichever thread that is, so the pending map
/// holds the processes running. `do_exit` counts its group's `signal->live`
/// down before it tells the connector, so a thread that ends with others
/// alive, the first among them, as an exit from the main thread or an exec
/// from another thread ends it, takes nothing.
fn exited(a: &mut Asm, k: &Kernel, f: &Fds) {
    a.op(mov(R6, R1))
        .op(load(DW, R9, R6, 0))
        .jump_imm(Cond::Eq, R9, 0, "done")
        .op(load(DW, R1, R9, k.off.task_signal))
        .jump_imm(Cond::Eq, R1, 0, "done")
        .op(load(W, R1, R1, k.off.signal_live))
        .jump_imm(Cond::Ne, R1, 0, "done") // others of its group still run
        .op(load(W, R1, R9, k.off.task_tgid))
        .op(store(W, R10, K4, R1))
        .ops(&map(R1, f.pending));
    at(a, R2, K4);
    a.op(call(k.helper.map_delete_elem)).label("done").op(mov_imm(R0, 0)).op(exit());
}

/// R9 = the `struct pid` of procfs's own inode around the opened file's
/// (`PROC_I` in `fs/proc/internal.h`), read only, from the file in R6's
/// context; to `allow` for none. Uses R0 to R5, R7 and R8.
fn proc_pid_of(a: &mut Asm, k: &Kernel, p: &Procfs) {
    a.op(load(DW, R7, R6, p.open_file))
        .op(load(DW, R8, R7, k.off.file_inode))
        .jump_imm(Cond::Eq, R8, 0, "allow")
        .op(mov(R1, R8))
        .op(alu_imm(Alu::Sub, R1, i32::from(p.proc_vfs_inode)))
        .op(mov_imm(R2, p.proc_inode))
        .op(kcall(k.kfunc.rdonly_cast)) // R0 = procfs's own inode
        .op(load(DW, R9, R0, p.proc_pid)) // R9 = the struct pid of its process
        .jump_imm(Cond::Eq, R9, 0, "allow");
}

/// On `security_file_open(file)`, which `do_dentry_open` calls before the
/// file's own open, so before `environ_open`'s or `auxv_open`'s check, in
/// 6.8 and 7.0 (`fs/open.c`): a session's open of the `environ` or the
/// `auxv` of a process outside it refused (R-029, `policy::environ`), in
/// `/proc/PID/` and `/proc/PID/task/TID/` alike. Every other open on the
/// machine pays the cheap tests alone: procfs's magic, then the entry's
/// own name, which no process can
/// rename. Then the entry's own number, by procfs's record of it: the
/// caller's own process or thread passes there, before any lookup of the
/// cgroups. Then the caller's session, by [`who`], and judged by what lineage
/// has applied alone, as the connections' programs judge, so that the
/// developer's fresh `ps e` is never refused; then the process read: the
/// `struct pid` procfs keeps for the entry, its task found by its number and
/// kept only while that task's own `struct pid` is the same, so that a
/// number given to another since lets the open through, to fail on its own;
/// the caller's own process passes, as `__ptrace_may_access` lets a thread
/// group into itself; and its cgroup in Guard's hierarchy must be the
/// caller's at the caller's depth, so a session's own processes and those of
/// a session inside it pass, as R-016's program compares a listener's.
fn proc_open(a: &mut Asm, k: &Kernel, p: &Procfs, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R7, R6, p.open_file)) // R7 = the file
        .jump_imm(Cond::Eq, R7, 0, "allow")
        .op(load(DW, R8, R7, k.off.file_inode)) // R8 = its inode
        .jump_imm(Cond::Eq, R8, 0, "allow")
        .op(load(DW, R1, R8, k.off.inode_sb))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(load(DW, R1, R1, p.sb_magic))
        .jump_imm(Cond::Ne, R1, PROC_SUPER_MAGIC, "allow") // not procfs's
        // The entry's own name: `environ`, seven bytes, or `auxv`, four.
        .op(load(DW, R1, R7, p.file_dentry))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(load(W, R2, R1, p.dentry_name_len))
        .op(load(DW, R3, R1, p.dentry_name)) // its bytes
        .jump_imm(Cond::Eq, R3, 0, "allow")
        .jump_imm(Cond::Eq, R2, 7, "po_seven")
        .jump_imm(Cond::Ne, R2, 4, "allow")
        .op(mov_imm(R2, 4));
    at(a, R1, K8);
    a.op(call(k.helper.probe_read_kernel))
        .op(load(W, R1, R10, K8))
        .jump_imm(Cond::Ne, R1, i32::from_le_bytes(*b"auxv"), "allow")
        .op(store_imm(W, R10, rec(record::END), policy::environ::Entry::Auxv as i32))
        .goto("po_named")
        .label("po_seven")
        .op(mov_imm(R2, 7));
    at(a, R1, K8);
    a.op(call(k.helper.probe_read_kernel))
        .op(load(DW, R1, R10, K8))
        .ops(&wide(R2, u64::from_le_bytes(*b"environ\0"), 0))
        .jump_reg(Cond::Ne, R1, R2, "allow")
        .op(store_imm(W, R10, rec(record::END), policy::environ::Entry::Environ as i32))
        .label("po_named");
    // The entry's own process or thread, by procfs's own record of it, its
    // number kept for the record; the caller's own process or thread let
    // through before the session is asked, so that reading its own entries
    // costs no lookup of the cgroups. A stale `struct pid` given the caller's
    // number lets the open through to fail on its own (`ESRCH`).
    proc_pid_of(a, k, p);
    a.op(load(W, R8, R9, k.off.pid_nr)) // R8 = the entry's number in the first namespace
        .op(store(W, R10, rec(record::NAME), R8))
        .op(call(k.helper.get_current_pid_tgid))
        .op(mov(R1, R0))
        .op(alu_imm(Alu::Rsh, R1, 32))
        .jump_reg(Cond::Eq, R1, R8, "allow") // the caller's own process
        .op(alu_imm(Alu::Lsh, R0, 32))
        .op(alu_imm(Alu::Rsh, R0, 32))
        .jump_reg(Cond::Eq, R0, R8, "allow"); // the caller's own thread
    who(a, k, f, "allow");
    // The process read, again, `who` having used the registers.
    proc_pid_of(a, k, p);
    a.op(load(W, R1, R9, k.off.pid_nr)) // its number in the first namespace
        .op(kcall(k.kfunc.task_from_pid)) // R0 = its task, held
        .jump_imm(Cond::Eq, R0, 0, "allow") // gone: the open fails on its own
        .op(mov(R7, R0))
        .op(load(DW, R1, R7, p.task_thread_pid))
        .jump_reg(Cond::Ne, R1, R9, "po_let_go") // its number another task's since
        .op(load(W, R8, R7, k.off.task_tgid)) // R8 = its process
        .op(store(W, R10, rec(record::PEER), R8))
        .op(load(DW, R1, R7, k.off.task_leader))
        .jump_imm(Cond::Eq, R1, 0, "po_started")
        .op(load(DW, R1, R1, k.off.task_start)) // its start, so the daemon names only that process
        .op(store(DW, R10, rec(record::COOKIE), R1))
        .label("po_started")
        .op(call(k.helper.get_current_pid_tgid))
        .op(alu_imm(Alu::Rsh, R0, 32))
        .jump_reg(Cond::Eq, R0, R8, "po_let_go") // the caller's own process
        // Its cgroup in Guard's hierarchy, as identifiers at depths 1 and 2.
        .op(mov(R1, R7))
        .op(mov_imm(R2, k.hierarchy))
        .op(kcall(k.kfunc.task_get_cgroup1))
        .jump_imm(Cond::Eq, R0, 0, "po_known")
        .op(mov(R8, R0))
        .op(load(W, R9, R8, k.off.cgroup_level))
        .op(load(DW, R1, R8, k.off.cgroup_kn))
        .jump_imm(Cond::Eq, R1, 0, "po_cgroup_go")
        .op(load(DW, R1, R1, k.off.kn_id)) // R1 = its identifier
        .jump_imm(Cond::Eq, R9, 1, "po_at_one")
        .jump_imm(Cond::Ne, R9, 2, "po_cgroup_go")
        .op(store(DW, R10, LID2, R1))
        .op(load(DW, R1, R8, k.off.cgroup_parent)) // the cgroup above it
        .jump_imm(Cond::Eq, R1, 0, "po_cgroup_go")
        .op(load(DW, R1, R1, k.off.css_cgroup))
        .jump_imm(Cond::Eq, R1, 0, "po_cgroup_go")
        .op(load(DW, R1, R1, k.off.cgroup_kn))
        .jump_imm(Cond::Eq, R1, 0, "po_cgroup_go")
        .op(load(DW, R1, R1, k.off.kn_id))
        .label("po_at_one")
        .op(store(DW, R10, LID1, R1))
        .label("po_cgroup_go")
        .op(mov(R1, R8))
        .op(kcall(k.kfunc.cgroup_release))
        .label("po_known")
        .op(mov(R1, R7))
        .op(kcall(k.kfunc.task_release))
        // The caller's session holds the process if the process's cgroup at
        // the caller's depth is the caller's own; a window's process whose
        // session's cgroup is not made yet has none to compare, and is
        // refused the safe way round.
        .op(load(DW, R2, R10, rec(record::CGID)))
        .jump_imm(Cond::Eq, R2, 0, "po_refuse")
        .op(load(W, R1, R10, rec(record::LEVEL)))
        .op(load(DW, R3, R10, LID1))
        .jump_imm(Cond::Ne, R1, 2, "po_compare")
        .op(load(DW, R3, R10, LID2))
        .label("po_compare")
        .jump_reg(Cond::Eq, R3, R2, "allow")
        .jump_imm(Cond::Ne, R1, 2, "po_refuse");
    held_inside(a, k, f, "allow", "po_refuse");
    a.label("po_refuse")
        .op(store_imm(W, R10, rec(record::CODE), code(R_PROC, k.refuse)))
        .goto("tell")
        .label("po_let_go")
        .op(mov(R1, R7))
        .op(kcall(k.kfunc.task_release))
        .goto("allow");
    tell(a, k, f, Kind::Proc);
}

/// On `security_file_open(file)`: a session's open of a device node judged by
/// its type and its numbers, never its name (R-102, `policy::devices`), so a
/// node made elsewhere with `mknod` is judged as `/dev`'s own. Every open on
/// the machine runs it: the stack's record and keys are zeroed first, as every
/// program of Guard's begins (about forty stores, unmeasured), then the type
/// test, which a regular file, a folder, a link or a socket does not pass, as
/// it is no device. The type test is not before the zeroing: moving it is
/// possible, but the program so changed is not yet loaded or measured on a
/// kernel, so it is left. Then the kernel's own number (`inode.i_rdev`,
/// `MKDEV`'s form: the major above twenty bits of minor): an input,
/// framebuffer, video or sound major, or the miscellaneous major's `uinput`
/// and `uhid`, is a capture node; a block node, any, the memory major's `mem`,
/// `kmem` and `port`, SCSI generic's major and the majors NVMe's nodes were
/// given at this boot, is a raw one. Then the caller's session, by [`who`], as
/// the other programs on this hook ask. Then the verdict the class's setting
/// gives: a raw node's open for writing (`file.f_mode`'s write bit) by the
/// setting, a read of one told; a class that is off lets the open through. A
/// node whose type or numbers cannot be read is let through before anything is
/// asked.
fn dev_open(a: &mut Asm, k: &Kernel, d: &DevNums, f: &Fds) {
    use policy::devices::{CAPTURE_MAJORS, FMODE_WRITE, MEM_MAJOR, MEM_MINORS, MINOR_BITS, MISC_MAJOR, S_IFBLK, S_IFCHR, S_IFMT, SG_MAJOR, UHID_MINOR, UINPUT_MINOR};
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R7, R6, d.open_file)) // R7 = the file
        .jump_imm(Cond::Eq, R7, 0, "allow")
        .op(load(DW, R8, R7, k.off.file_inode)) // R8 = its inode
        .jump_imm(Cond::Eq, R8, 0, "allow")
        // The type, first of everything: a device node is a character or a
        // block one.
        .op(load(H, R1, R8, d.inode_mode))
        .op(alu_imm(Alu::And, R1, S_IFMT as i32))
        .jump_imm(Cond::Eq, R1, S_IFBLK as i32, "dv_block")
        .jump_imm(Cond::Ne, R1, S_IFCHR as i32, "allow")
        .op(load(W, R2, R8, d.inode_rdev))
        .op(store(W, R10, rec(record::PEER), R2)) // its number, for the record
        .op(mov(R3, R2))
        .op(alu_imm(Alu::Rsh, R3, MINOR_BITS as i32)) // R3 = the major
        .op(alu_imm(Alu::And, R2, (1 << MINOR_BITS) - 1)); // R2 = the minor
    for major in CAPTURE_MAJORS {
        a.jump_imm(Cond::Eq, R3, major as i32, "dv_capture");
    }
    // SCSI generic's, and the majors NVMe's nodes were given at this boot: raw.
    a.jump_imm(Cond::Eq, R3, SG_MAJOR as i32, "dv_raw");
    for major in &k.dev_raw_majors {
        a.jump_imm(Cond::Eq, R3, *major as i32, "dv_raw");
    }
    a.jump_imm(Cond::Eq, R3, MISC_MAJOR as i32, "dv_misc").jump_imm(Cond::Ne, R3, MEM_MAJOR as i32, "allow");
    for minor in MEM_MINORS {
        a.jump_imm(Cond::Eq, R2, minor as i32, "dv_raw");
    }
    a.goto("allow")
        .label("dv_misc")
        .jump_imm(Cond::Eq, R2, UINPUT_MINOR as i32, "dv_capture")
        .jump_imm(Cond::Eq, R2, UHID_MINOR as i32, "dv_capture")
        .goto("allow")
        // A block node, whatever its numbers.
        .label("dv_block")
        .op(load(W, R2, R8, d.inode_rdev))
        .op(store(W, R10, rec(record::PEER), R2))
        .label("dv_raw")
        .op(store_imm(W, R10, rec(record::END), record::DEVICE_RAW as i32))
        .label("dv_capture");
    who(a, k, f, "allow");
    // The file again, `who` having used the registers.
    a.op(load(DW, R7, R6, d.open_file))
        .jump_imm(Cond::Eq, R7, 0, "allow")
        .op(load(W, R1, R10, rec(record::END)))
        .op(alu_imm(Alu::And, R1, record::DEVICE_RAW as i32))
        .jump_imm(Cond::Ne, R1, 0, "dv_is_raw");
    match k.device_capture {
        None => {
            a.goto("allow");
        }
        Some(v) => {
            a.op(store_imm(W, R10, rec(record::CODE), code(R_DEVICE, v))).goto("tell");
        }
    }
    a.label("dv_is_raw");
    match k.device_raw {
        None => {
            a.goto("allow");
        }
        Some(v) => {
            a.op(load(W, R1, R7, d.file_mode))
                .op(alu_imm(Alu::And, R1, FMODE_WRITE as i32))
                .jump_imm(Cond::Eq, R1, 0, "dv_read")
                .op(store_imm(W, R10, rec(record::END), (record::DEVICE_RAW | record::DEVICE_WRITE) as i32))
                .op(store_imm(W, R10, rec(record::CODE), code(R_DEVICE, v)))
                .goto("tell")
                .label("dv_read")
                .op(store_imm(W, R10, rec(record::CODE), code(R_DEVICE, Verdict::Told)))
                .goto("tell");
        }
    }
    tell(a, k, f, Kind::Device);
}

/// R-014's programs' own places on the stack, which use none of R-022's:
/// a generated folder's name's key; the outermost session's identifier,
/// start, slot and flags; the projects map's key; a moved map's value; the
/// generation of the inode last identified; and an end's walk, its flags
/// and a build folder met that the daemon has not judged.
const GKEY: i16 = NKEY;
const EOUT: i16 = VKEY;
const ESTART: i16 = VKEY + 8;
const ESLOT: i16 = VKEY + 16;
const EFLAGS: i16 = VKEY + 24;
const PJKEY: i16 = VKEY + 32;
/// The outermost session's making, on the monotonic clock.
const EMADE: i16 = VKEY + 56;
/// A moved mark's value, 24 bytes, below the record's keys.
const MVAL: i16 = VAL;
const GEN: i16 = PNOW - 8;
const STATE: i16 = -512;
const ST_DEV: i16 = STATE + 8;
const ST_GEN: i16 = STATE + 12;
const ST_INO: i16 = STATE + 16;
const ST_PINO: i16 = STATE + 24;
const ST_PGEN: i16 = STATE + 32;
const ST_EXT4: i16 = STATE + 36;
/// An end's walk's flags: in the counted area, by a folder a session moved,
/// and below a build folder the daemon has not judged.
const IN_AREA: i32 = 1;
const MOVED: i32 = 2;
const UNJUDGED: i32 = 4;
/// How many folders up from a changed file the walk goes, at most; past
/// them the change is taken as in the area, the safe way round.
pub const WALK: usize = 32;
/// The counts map's entry for folders the moved map had no room for.
pub const MOVED_FULL: u32 = 3;
/// `RENAME_EXCHANGE`, among a rename's flags (`include/uapi/linux/fs.h`).
const RENAME_EXCHANGE: i32 = 2;

/// Where an end's dentry is: an argument, or a `struct path` argument's.
#[derive(Clone, Copy)]
enum End {
    Arg(i16),
    Path(i16, i16),
}

/// The end's dentry into `reg`: to `none` where there is none.
fn end_dentry(a: &mut Asm, end: End, reg: u8, none: &str) {
    match end {
        End::Arg(at) => a.op(load(DW, reg, R6, at)),
        End::Path(at, dentry) => a.op(load(DW, reg, R6, at)).jump_imm(Cond::Eq, reg, 0, none.to_owned()).op(load(DW, reg, reg, dentry)),
    };
    a.jump_imm(Cond::Eq, reg, 0, none.to_owned());
}

/// The device and number of the inode in `inode`, as the homes, moved and
/// builds maps key them, at HKEY, and its generation at GEN: to `none` for
/// one with no file system. Uses R2.
fn ident(a: &mut Asm, k: &Kernel, b: &BulkNums, inode: u8, none: &str) {
    a.op(load(DW, R2, inode, k.off.inode_ino))
        .op(store(DW, R10, HKEY + 8, R2))
        .op(load(DW, R2, inode, k.off.inode_sb))
        .jump_imm(Cond::Eq, R2, 0, none.to_owned())
        .op(load(W, R2, R2, k.off.sb_dev))
        .op(store(W, R10, HKEY, R2))
        .op(load(W, R2, inode, b.inode_gen))
        .op(store(W, R10, GEN, R2));
}

/// R0 = the value of `key` in the map `fd`, or 0. Uses R1 to R5.
fn look(a: &mut Asm, k: &Kernel, fd: i32, key: i16) {
    a.ops(&map(R1, fd));
    at(a, R2, key);
    a.op(call(k.helper.map_lookup_elem));
}

/// Whether the inode identified at HKEY and GEN is a folder a session moved,
/// of that generation, whose mark reaches inside this session's project:
/// one the session moved itself, its outermost session at EOUT, or one
/// moved after the session was made, at EMADE (`bulk::mark_applies`): to
/// `found` or `not`.
fn moved_against(a: &mut Asm, k: &Kernel, f: &Fds, found: &str, not: &str) {
    use crate::outside::bulk::{MOVED_AT, MOVED_BY, MOVED_GEN};
    look(a, k, f.moved, HKEY);
    a.jump_imm(Cond::Eq, R0, 0, not.to_owned())
        .op(load(W, R1, R0, MOVED_GEN as i16))
        .op(load(W, R2, R10, GEN))
        .jump_reg(Cond::Ne, R1, R2, not.to_owned())
        .op(load(DW, R1, R0, MOVED_BY as i16))
        .op(load(DW, R2, R10, EOUT))
        .jump_reg(Cond::Eq, R1, R2, found.to_owned())
        .op(load(DW, R1, R0, MOVED_AT as i16))
        .op(load(DW, R2, R10, EMADE))
        .jump_reg(Cond::Gt, R1, R2, found.to_owned())
        .goto(not.to_owned());
}

/// Whether the inode identified at HKEY and GEN is a folder a session
/// moved, of that generation: to `found` or `not`.
fn moved_at(a: &mut Asm, k: &Kernel, f: &Fds, found: &str, not: &str) {
    look(a, k, f.moved, HKEY);
    a.jump_imm(Cond::Eq, R0, 0, not.to_owned())
        .op(load(W, R1, R0, 8))
        .op(load(W, R2, R10, GEN))
        .jump_reg(Cond::Ne, R1, R2, not.to_owned())
        .goto(found.to_owned());
}

/// `flags` added to the end's walk's.
fn state_add(a: &mut Asm, flags: i32) {
    a.op(load(DW, R1, R10, STATE)).op(alu_imm(Alu::Or, R1, flags)).op(store(DW, R10, STATE, R1));
}

/// An end's first walk, before anything asks the session: from the changed
/// entry's own folder up, the first that decides, at most [`WALK`] folders: a
/// home, below which the entry at the top is in the area unless its name
/// begins with a dot; a folder a session moved, which is, wherever it now is
/// and whatever it is now named, the mark tested before the name; a folder
/// whose name is a dependency or cache folder's, ASCII capitals folded, which
/// is not; a build folder the daemon judged to have a project marker beside
/// it, which is not, and one it has not judged, noted for the daemon to judge.
/// The file system's root with no home met is no area. Leaves the walk's flags
/// at STATE. Uses R0 to R5, R7 and R8.
fn bulk_walk(a: &mut Asm, k: &Kernel, p: &Places, b: &BulkNums, f: &Fds, e: &str, end: End) {
    let l = |n: &str| format!("{e}_{n}");
    for off in (STATE..STATE + 48).step_by(8) {
        a.op(store_imm(DW, R10, off, 0));
    }
    end_dentry(a, end, R7, &l("done"));
    a.op(load(DW, R8, R7, p.dentry_inode)).jump_imm(Cond::Eq, R8, 0, l("done"));
    ident(a, k, b, R8, &l("done"));
    moved_at(a, k, f, &l("mvd"), &l("up"));
    a.label(l("mvd"));
    state_add(a, IN_AREA | MOVED);
    a.goto(l("done")).label(l("up"));
    for lv in 0..WALK {
        let m = |n: &str| format!("{e}_{n}{lv}");
        a.op(load(DW, R8, R7, p.dentry_parent)) // R8 = the folder above
            .jump_imm(Cond::Eq, R8, 0, l("done"))
            .jump_reg(Cond::Eq, R8, R7, l("done")) // the file system's root, its own parent: no home
            .op(load(DW, R1, R8, p.dentry_inode))
            .jump_imm(Cond::Eq, R1, 0, l("done"));
        ident(a, k, b, R1, &l("done"));
        look(a, k, f.homes, HKEY);
        a.jump_imm(Cond::Ne, R0, 0, l("home"));
        // A folder a session moved, whatever its name now.
        moved_at(a, k, f, &l("mvd"), &m("nm"));
        a.label(m("nm"))
            // Its name, at most sixteen bytes, which every dependency,
            // cache and build folder's fits.
            .op(load(W, R2, R8, p.dentry_name_len))
            .jump_imm(Cond::Eq, R2, 0, m("n"))
            .jump_imm(Cond::Gt, R2, crate::outside::bulk::GEN_NAME as i32, m("n"))
            .op(store_imm(DW, R10, GKEY + 8, 0))
            .op(store_imm(DW, R10, GKEY + 16, 0))
            .op(store(W, R10, GKEY, R2))
            .op(load(DW, R3, R8, p.dentry_name))
            .jump_imm(Cond::Eq, R3, 0, m("n"));
        at(a, R1, GKEY + 8);
        a.op(call(k.helper.probe_read_kernel)).op(load(DW, R1, R10, GKEY + 8)).op(load(W, R2, R10, GKEY));
        // A build folder's name, exactly.
        for (i, (word, len)) in crate::outside::bulk::build_names().into_iter().enumerate() {
            a.jump_imm(Cond::Ne, R2, len as i32, format!("{e}_b{lv}_{i}")).ops(&wide(R3, word, 0)).jump_reg(Cond::Eq, R1, R3, m("build")).label(format!("{e}_b{lv}_{i}"));
        }
        a.goto(m("gen")).label(m("build"));
        look(a, k, f.builds, HKEY);
        a.jump_imm(Cond::Eq, R0, 0, m("unj"))
            .op(load(W, R1, R0, 4))
            .op(load(W, R2, R10, GEN))
            .jump_reg(Cond::Ne, R1, R2, m("unj")) // judged for an inode given its number since
            .op(load(W, R1, R0, 0))
            .jump_imm(Cond::Eq, R1, crate::outside::bulk::MARKER as i32, l("done")) // beside a marker: not counted
            .goto(m("gen"))
            // Not judged: the first such folder noted, with its parent's
            // inode and generation, by which the daemon opens it.
            .label(m("unj"))
            .op(load(DW, R1, R10, STATE))
            .op(alu_imm(Alu::And, R1, UNJUDGED))
            .jump_imm(Cond::Ne, R1, 0, m("gen"))
            .op(load(W, R1, R10, HKEY))
            .op(store(W, R10, ST_DEV, R1))
            .op(load(W, R1, R10, GEN))
            .op(store(W, R10, ST_GEN, R1))
            .op(load(DW, R1, R10, HKEY + 8))
            .op(store(DW, R10, ST_INO, R1))
            .op(load(DW, R1, R8, p.dentry_parent))
            .jump_imm(Cond::Eq, R1, 0, m("uf"))
            .op(load(DW, R1, R1, p.dentry_inode))
            .jump_imm(Cond::Eq, R1, 0, m("uf"))
            .op(load(DW, R2, R1, k.off.inode_ino))
            .op(store(DW, R10, ST_PINO, R2))
            .op(load(W, R2, R1, b.inode_gen))
            .op(store(W, R10, ST_PGEN, R2))
            .label(m("uf"));
        state_add(a, UNJUDGED);
        // A dependency or cache folder's name, ASCII capitals folded.
        a.label(m("gen"));
        fold_at(a, GKEY + 8, 2);
        look(a, k, f.genames, GKEY);
        a.jump_imm(Cond::Ne, R0, 0, l("done"));
        a.label(m("n")).op(mov(R7, R8));
    }
    // Past them: in the area, the safe way round.
    state_add(a, IN_AREA);
    a.goto(l("done"))
        // R7 is the entry at the top of a home: in the area unless hidden.
        .label(l("home"))
        .op(load(DW, R3, R7, p.dentry_name))
        .jump_imm(Cond::Eq, R3, 0, l("done"))
        .op(store_imm(DW, R10, K8, 0));
    at(a, R1, K8);
    a.op(mov_imm(R2, 1)).op(call(k.helper.probe_read_kernel)).op(load(B, R1, R10, K8)).jump_imm(Cond::Eq, R1, i32::from(b'.'), l("done"));
    state_add(a, IN_AREA);
    a.label(l("done"));
}

/// The change at an end counted in the outermost session's slot, as
/// `bulk::count` counts one, step for step: to `{e}_next` under the limit,
/// `{e}_tripped` at the change that passes it, `{e}_cooling` while it
/// cools down, `{e}_busy` where it could not be counted. A bucket of this
/// second is added to at once, and only an older second's turned over by
/// compare and exchange. Uses R0 to R5 and R7 to R9.
fn bulk_count(a: &mut Asm, k: &Kernel, f: &Fds, e: &str) {
    use crate::outside::bulk::{BUCKET0, BUCKETS, OWNER, SHARED_OWNER, TRIES, UNTIL};
    let l = |n: &str| format!("{e}_{n}");
    a.op(load(DW, R1, R10, ESLOT)).op(store(W, R10, K4, R1));
    look(a, k, f.counters, K4);
    a.jump_imm(Cond::Eq, R0, 0, l("next"))
        .op(mov(R7, R0)) // R7 = the slot
        .op(load(DW, R1, R7, 8 * OWNER as i16))
        .op(load(DW, R2, R10, EOUT))
        .jump_reg(Cond::Eq, R1, R2, l("owned"))
        .ops(&wide(R2, SHARED_OWNER, 0))
        .jump_reg(Cond::Ne, R1, R2, l("next")) // given to another session since
        .label(l("owned"))
        .op(call(k.helper.ktime_get_ns))
        .op(mov(R8, R0)) // R8 = now
        .op(load(DW, R1, R7, 8 * UNTIL as i16))
        .jump_reg(Cond::Gt, R1, R8, l("cooling"))
        .op(mov(R9, R8))
        .op(alu_imm(Alu::Div, R9, 1_000_000_000)) // R9 = this second
        .op(mov(R1, R9))
        .op(alu_imm(Alu::Mod, R1, BUCKETS as i32))
        .jump_imm(Cond::Gt, R1, BUCKETS as i32 - 1, l("cooling")) // a bound the verifier can see
        .op(alu_imm(Alu::Mul, R1, 8))
        .op(mov(R2, R7))
        .op(alu(Alu::Add, R2, R1)); // R2 + BUCKET0 * 8 = this second's bucket
    for _ in 0..TRIES {
        a.op(load(DW, R0, R2, 8 * BUCKET0 as i16))
            .op(mov(R3, R0))
            .op(alu_imm(Alu::Rsh, R3, 32))
            .jump_reg(Cond::Eq, R3, R9, l("add")) // this second's: one more, at once
            .op(mov(R4, R9))
            .op(alu_imm(Alu::Lsh, R4, 32))
            .op(alu_imm(Alu::Or, R4, 1)) // an older second's: this second's first
            .op(mov(R5, R0))
            .op(cmpxchg(R2, 8 * BUCKET0 as i16, R4))
            .jump_reg(Cond::Eq, R0, R5, l("added"));
    }
    a.goto(l("busy"))
        .label(l("add"))
        .op(mov_imm(R1, 1))
        .op(atomic_add(R2, 8 * BUCKET0 as i16, R1))
        .label(l("added"))
        .op(mov_imm(R3, 0));
    for i in 0..BUCKETS {
        a.op(load(DW, R1, R7, 8 * (BUCKET0 + i) as i16))
            .op(mov(R4, R1))
            .op(alu_imm(Alu::Rsh, R4, 32))
            .jump_reg(Cond::Gt, R4, R9, format!("{e}_s{i}"))
            .op(mov(R5, R9))
            .op(alu(Alu::Sub, R5, R4))
            .jump_imm(Cond::Gt, R5, BUCKETS as i32 - 1, format!("{e}_s{i}")) // older than the window
            .op(alu_imm(Alu::Lsh, R1, 32))
            .op(alu_imm(Alu::Rsh, R1, 32))
            .op(alu(Alu::Add, R3, R1))
            .label(format!("{e}_s{i}"));
    }
    a.jump_imm(Cond::Gt, R3, policy::bulk::LIMIT as i32, l("over"))
        .goto(l("next"))
        // Past the limit: the cool-down set, once.
        .label(l("over"))
        .op(load(DW, R0, R7, 8 * UNTIL as i16))
        .jump_reg(Cond::Gt, R0, R8, l("cooling"))
        .op(mov(R5, R0))
        .op(mov(R4, R8))
        .ops(&wide(R1, crate::outside::bulk::cool_ns(), 0))
        .op(alu(Alu::Add, R4, R1))
        .op(cmpxchg(R7, 8 * UNTIL as i16, R4))
        .jump_reg(Cond::Eq, R0, R5, l("tripped"))
        .goto(l("cooling"));
}

/// The build folder not judged asked of the daemon, by its device, inode
/// and generation, its parent's inode and generation, and whether its file
/// system is ext4, within the session's budget for R-014, one past it
/// counted as held; then to `then`, where the change is counted as if no
/// marker were beside the folder.
fn bulk_ask(a: &mut Asm, k: &Kernel, f: &Fds, e: &str, then: &str) {
    let l = |n: &str| format!("{e}_{n}");
    a.op(store_imm(W, R10, rec(record::KIND), Kind::BulkAsk as i32))
        .op(store_imm(W, R10, rec(record::CODE), code(crate::outside::bulk::R_BULK, Verdict::Told)))
        .op(load(W, R1, R10, ST_DEV))
        .op(store(W, R10, rec(record::DEV), R1))
        .op(load(DW, R1, R10, ST_INO))
        .op(store(DW, R10, rec(record::INO), R1))
        .op(load(W, R1, R10, ST_GEN))
        .op(store(W, R10, rec(record::END), R1))
        .op(load(DW, R1, R10, ST_PINO))
        .op(store(DW, R10, rec(record::NAME), R1))
        .op(load(W, R1, R10, ST_PGEN))
        .op(store(W, R10, rec(record::NAME + 8), R1))
        .op(load(W, R1, R10, ST_EXT4))
        .op(store(W, R10, rec(record::NAME + 12), R1))
        .op(call(k.helper.get_current_pid_tgid))
        .op(store(DW, R10, rec(record::PID_TGID), R0))
        .op(call(k.helper.get_current_task_btf))
        .op(load(DW, R1, R0, k.off.task_leader))
        .jump_imm(Cond::Eq, R1, 0, l("akey"))
        .op(load(DW, R1, R1, k.off.task_start))
        .op(store(DW, R10, rec(record::START), R1))
        .label(l("akey"))
        .op(store_imm(DW, R10, BKEY + 8, crate::outside::bulk::R_BULK as i32))
        .op(load(DW, R1, R10, rec(record::CGID)))
        .op(store(DW, R10, BKEY, R1))
        .op(call(k.helper.ktime_get_ns))
        .op(mov(R8, R0));
    budget_or(a, k, f, RECORDS_PER_SECOND as i32, &l("ab"), &l("aout"), &l("aheld"));
    a.label(l("aheld"));
    bump(a, k, f, HELD, l("aclr"));
    a.goto(l("aclr")).label(l("aout")).ops(&map(R1, f.events));
    at(a, R2, REC);
    a.op(mov_imm(R3, record::SIZE as i32)).op(mov_imm(R4, 0)).op(call(k.helper.ringbuf_output)).jump_imm(Cond::Eq, R0, 0, l("aclr"));
    bump(a, k, f, RING_FULL, l("aclr"));
    a.label(l("aclr"));
    for field in [record::KIND, record::CODE, record::END] {
        a.op(store_imm(W, R10, rec(field), 0));
    }
    a.op(store_imm(DW, R10, rec(record::INO), 0)).op(store_imm(W, R10, rec(record::DEV), 0)).op(store_imm(DW, R10, rec(record::NAME), 0)).op(store_imm(DW, R10, rec(record::NAME + 8), 0)).goto(then.to_owned());
}

/// An end judged once its walk put it in the area: the caller's session,
/// by its cgroup, and its outermost session's entry, counted only where
/// its project is known, and a session the sessions map does not hold
/// counted in the shared slot, every change and every file; the file from
/// before the session, by ext4's birth where it is read; the project, by
/// identity, the nearest deciding folder first, unless every change counts; a
/// folder renamed away marked as moved, and as a tracing program, which runs
/// once for an exchange, the folder at the destination end of one too; then,
/// below a build folder not judged, asked of the daemon; and counted, refused
/// past the limit. `over` is the record's end, a rename's destination's.
#[allow(clippy::too_many_arguments)]
fn bulk_judge(a: &mut Asm, k: &Kernel, p: &Places, b: &BulkNums, f: &Fds, e: &str, end: End, over: u32, prog: Prog) {
    use crate::outside::bulk::{SESSION_COUNTED, SESSION_EVERY};
    let l = |n: &str| format!("{e}_{n}");
    a.op(load(DW, R1, R10, STATE)).op(alu_imm(Alu::And, R1, IN_AREA)).jump_imm(Cond::Eq, R1, 0, l("next"));
    who_in(a, k, f, &l("next"), false, &l(""));
    // The outermost session's entry: the session's own, or its outer's.
    a.op(load(DW, R1, R10, rec(record::CGID)))
        .jump_imm(Cond::Eq, R1, 0, l("next")) // a window's process, its session's cgroup not made yet
        .op(store(DW, R10, SKEY, R1))
        .op(store(DW, R10, EOUT, R1));
    look(a, k, f.sessions, SKEY);
    a.jump_imm(Cond::Eq, R0, 0, l("shared")).op(load(DW, R1, R0, 8)).jump_imm(Cond::Eq, R1, 0, l("entry")).op(store(DW, R10, SKEY, R1)).op(store(DW, R10, EOUT, R1));
    look(a, k, f.sessions, SKEY);
    a.jump_imm(Cond::Eq, R0, 0, l("shared"))
        .label(l("entry"))
        .op(load(W, R1, R0, 0))
        .op(store(DW, R10, EFLAGS, R1))
        .op(alu_imm(Alu::And, R1, SESSION_COUNTED as i32))
        .jump_imm(Cond::Eq, R1, 0, l("next")) // its project not known: not counted
        .op(load(W, R1, R0, crate::outside::bulk::ENTRY_SLOT as i16))
        .op(store(DW, R10, ESLOT, R1))
        .op(load(DW, R1, R0, crate::outside::bulk::ENTRY_START as i16))
        .op(store(DW, R10, ESTART, R1))
        .op(load(DW, R1, R0, crate::outside::bulk::ENTRY_MADE as i16))
        .op(store(DW, R10, EMADE, R1))
        .goto(l("held"))
        // No entry: the shared slot, every change, every file.
        .label(l("shared"))
        .ops(&wide(R1, crate::outside::bulk::SHARED_OWNER, 0))
        .op(store(DW, R10, EOUT, R1))
        .op(store_imm(DW, R10, ESLOT, crate::outside::bulk::SHARED_SLOT as i32))
        .op(store_imm(DW, R10, EFLAGS, (SESSION_COUNTED | SESSION_EVERY) as i32))
        .ops(&wide(R1, crate::outside::bulk::EVERY_FILE, 0))
        .op(store(DW, R10, ESTART, R1))
        .op(store_imm(DW, R10, EMADE, 0))
        .label(l("held"));
    end_dentry(a, end, R7, &l("next"));
    a.op(load(DW, R8, R7, p.dentry_inode))
        .jump_imm(Cond::Eq, R8, 0, l("next"))
        // Its file system: ext4's, whose birth is read and whose handles the
        // daemon can open, by its type's name.
        .op(load(DW, R1, R8, k.off.inode_sb))
        .jump_imm(Cond::Eq, R1, 0, l("born"))
        .op(load(DW, R1, R1, b.sb_type))
        .jump_imm(Cond::Eq, R1, 0, l("born"))
        .op(load(DW, R3, R1, b.fs_name))
        .jump_imm(Cond::Eq, R3, 0, l("born"))
        .op(store_imm(DW, R10, K8, 0));
    at(a, R1, K8);
    a.op(mov_imm(R2, 5))
        .op(call(k.helper.probe_read_kernel))
        .op(load(DW, R1, R10, K8))
        .ops(&wide(R2, u64::from_le_bytes(*b"ext4\0\0\0\0"), 0))
        .jump_reg(Cond::Ne, R1, R2, l("born"))
        .op(store_imm(W, R10, ST_EXT4, 1));
    if let Ok(birth) = &b.birth {
        // Born at or after the session's start: its own.
        a.op(mov(R1, R8))
            .op(alu_imm(Alu::Sub, R1, i32::from(birth.vfs_inode)))
            .op(mov_imm(R2, birth.info))
            .op(kcall(k.kfunc.rdonly_cast)) // R0 = ext4's inode info around it
            .jump_imm(Cond::Eq, R0, 0, l("born"))
            .op(load(DW, R1, R0, birth.crtime_sec))
            .op(alu_imm(Alu::Mul, R1, 1_000_000_000))
            .op(load(DW, R2, R0, birth.crtime_nsec))
            .op(alu(Alu::Add, R1, R2))
            .op(load(DW, R2, R10, ESTART))
            .jump_reg(Cond::Slt, R1, R2, l("born"))
            .goto(l("next"));
    }
    a.label(l("born"))
        // The project, by identity, from the entry's own folder up, the
        // nearest deciding folder first; unless every change counts.
        .op(load(DW, R1, R10, EFLAGS))
        .op(alu_imm(Alu::And, R1, SESSION_EVERY as i32))
        .jump_imm(Cond::Ne, R1, 0, l("counted"))
        .op(load(DW, R1, R10, EOUT))
        .op(store(DW, R10, PJKEY, R1));
    ident(a, k, b, R8, &l("counted"));
    moved_against(a, k, f, &l("counted"), &l("p"));
    a.label(l("p"));
    for lv in 0..WALK {
        a.op(load(DW, R8, R7, p.dentry_parent))
            .jump_imm(Cond::Eq, R8, 0, l("counted"))
            .jump_reg(Cond::Eq, R8, R7, l("counted"))
            .op(load(DW, R1, R8, p.dentry_inode))
            .jump_imm(Cond::Eq, R1, 0, l("counted"));
        ident(a, k, b, R1, &l("counted"));
        look(a, k, f.homes, HKEY);
        a.jump_imm(Cond::Ne, R0, 0, l("counted")).op(load(W, R1, R10, HKEY)).op(store(W, R10, PJKEY + 8, R1)).op(load(DW, R1, R10, HKEY + 8)).op(store(DW, R10, PJKEY + 16, R1));
        look(a, k, f.projects, PJKEY);
        a.jump_imm(Cond::Ne, R0, 0, l("next")); // the project's: not counted
        moved_against(a, k, f, &l("counted"), &format!("{e}_q{lv}"));
        a.label(format!("{e}_q{lv}")).op(mov(R7, R8));
    }
    a.label(l("counted"));
    // A folder renamed away: marked as moved, so that its files from before
    // the session keep counting wherever it goes; where the moved map has no
    // room, the rename is refused. As a tracing program, which runs once for
    // an exchange with its ends as given, the folder at the destination end of
    // an exchange too, as the BPF LSM's second call judges it a source.
    let marks = prog == Prog::BulkMv && (over == 0 || !k.lsm_form);
    if marks {
        if over != 0 {
            a.op(load(DW, R1, R6, b.rename_flags)).op(alu_imm(Alu::And, R1, RENAME_EXCHANGE)).jump_imm(Cond::Eq, R1, 0, l("unjq"));
        }
        end_dentry(a, end, R7, &l("next"));
        a.op(load(DW, R8, R7, p.dentry_inode))
            .jump_imm(Cond::Eq, R8, 0, l("next"))
            .op(load(H, R1, R8, p.inode_mode))
            .op(alu_imm(Alu::And, R1, S_IFMT))
            .jump_imm(Cond::Ne, R1, S_IFDIR, l("unjq"));
        ident(a, k, b, R8, &l("unjq"));
        // Who moved it, its generation, and when.
        a.op(load(DW, R1, R10, EOUT))
            .op(store(DW, R10, MVAL + crate::outside::bulk::MOVED_BY as i16, R1))
            .op(load(W, R1, R10, GEN))
            .op(store(W, R10, MVAL + crate::outside::bulk::MOVED_GEN as i16, R1))
            .op(store_imm(W, R10, MVAL + 12, 0))
            .op(call(k.helper.ktime_get_ns))
            .op(store(DW, R10, MVAL + crate::outside::bulk::MOVED_AT as i16, R0))
            .ops(&map(R1, f.moved));
        at(a, R2, HKEY);
        at(a, R3, MVAL);
        a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem)).jump_imm(Cond::Eq, R0, 0, l("unjq"));
        bump(a, k, f, MOVED_FULL, l("full"));
        a.goto(l("full"));
    }
    // Below a build folder not judged: asked, and counted as if no marker
    // were beside it, the cool-down tested as for any change.
    a.label(l("unjq")).op(load(DW, R1, R10, STATE)).op(alu_imm(Alu::And, R1, UNJUDGED)).jump_imm(Cond::Eq, R1, 0, l("cnt"));
    bulk_ask(a, k, f, e, &l("cnt"));
    a.label(l("cnt"));
    bulk_count(a, k, f, e);
    // Refused: the record names the file, its end, and each end's name. The
    // moved map's full record only where a folder is marked, so that no
    // instruction is left that no path reaches, which the verifier refuses.
    a.label(l("tripped")).op(store_imm(W, R10, rec(record::END), (over | record::END_TRIPPED) as i32)).goto(l("refuse"));
    a.label(l("busy")).op(store_imm(W, R10, rec(record::END), (over | record::END_BUSY) as i32)).goto(l("refuse"));
    if marks {
        a.label(l("full")).op(store_imm(W, R10, rec(record::END), (over | record::END_FULL) as i32)).goto(l("refuse"));
    }
    a.label(l("cooling"))
        .op(store_imm(W, R10, rec(record::END), over as i32))
        .label(l("refuse"));
    end_dentry(a, end, R7, &l("named"));
    a.op(load(DW, R8, R7, p.dentry_inode))
        .jump_imm(Cond::Eq, R8, 0, l("named"))
        .op(load(H, R1, R8, p.inode_mode))
        .op(alu_imm(Alu::And, R1, S_IFMT))
        .jump_imm(Cond::Ne, R1, S_IFDIR, l("key"))
        .op(load(W, R1, R10, rec(record::END)))
        .op(alu_imm(Alu::Or, R1, record::END_FOLDER as i32))
        .op(store(W, R10, rec(record::END), R1))
        .label(l("key"));
    file_key(a, k, R8, l("named"));
    place_of(a);
    a.label(l("named"));
    for off in (rec(record::NAME)..rec(record::NAME + record::NAME_LEN)).step_by(8) {
        a.op(store_imm(DW, R10, off, 0));
    }
    let names: Vec<(i16, usize)> = match prog {
        Prog::BulkMv => vec![(p.rename_old, record::SOURCE), (p.rename_new, record::DESTINATION)],
        Prog::BulkLn => vec![(p.link_old, record::SOURCE), (p.link_new, record::DESTINATION)],
        _ => vec![],
    };
    if names.is_empty() {
        end_dentry(a, end, R7, &l("n0_named"));
        name_of(a, k, p, R7, record::SOURCE, [l("n0_read"), l("n0_cut"), l("n0_named")]);
    }
    for (i, (arg, to)) in names.into_iter().enumerate() {
        let n = |s: &str| format!("{e}_n{i}_{s}");
        a.op(load(DW, R7, R6, arg)).jump_imm(Cond::Eq, R7, 0, n("named"));
        name_of(a, k, p, R7, to, [n("read"), n("cut"), n("named")]);
    }
    a.op(store_imm(W, R10, rec(record::CODE), code(crate::outside::bulk::R_BULK, k.refuse))).goto("tell").label(l("next"));
}

/// R-014's programs: on
/// `security_inode_unlink(dir, dentry)`, `security_inode_rename(old_dir,
/// old_dentry, new_dir, new_dentry, flags)`, each end, the destination only
/// where it names a file, `security_path_truncate(path)`, and
/// `security_inode_link(old_dentry, dir, new_dentry)`, the file linked, each
/// called before the change is made. Each end is walked first, by the names
/// and identities the kernel keeps, whoever calls; only a change in the
/// counted area asks who the caller is, by what lineage has applied alone, as
/// the connections' programs judge, so that the developer's freshly started
/// `rm` is never counted; then judged and counted ([`bulk_judge`]).
fn bulk(a: &mut Asm, k: &Kernel, p: &Places, b: &BulkNums, f: &Fds, prog: Prog) {
    a.op(mov(R6, R1));
    for off in (STATE..0).step_by(8) {
        a.op(store_imm(DW, R10, off, 0));
    }
    let (ends, kind) = match prog {
        Prog::BulkMv => (vec![("bs", End::Arg(p.rename_old), 0), ("bd", End::Arg(p.rename_new), record::END_OVER)], Kind::BulkRename),
        Prog::BulkTrunc => (vec![("bs", End::Path(b.trunc_path, b.path_dentry), 0)], Kind::BulkTrunc),
        Prog::BulkLn => (vec![("bs", End::Arg(p.link_old), 0)], Kind::BulkLink),
        _ => (vec![("bs", End::Arg(p.unlink_dentry), 0)], Kind::BulkUnlink),
    };
    for (e, end, over) in ends {
        bulk_walk(a, k, p, b, f, e, end);
        bulk_judge(a, k, p, b, f, e, end, over, prog);
    }
    a.goto("allow");
    tell(a, k, f, kind);
}

/// The device and number of the inode in `inode`, as the key of the files
/// and folders maps: to `none` for one with no file system.
fn file_key(a: &mut Asm, k: &Kernel, inode: u8, none: impl Into<super::asm::Label>) {
    a.op(load(DW, R2, inode, k.off.inode_ino)) // its number
        .op(store(DW, R10, PKEY + 8, R2))
        .op(load(DW, R2, inode, k.off.inode_sb))
        .jump_imm(Cond::Eq, R2, 0, none)
        .op(load(W, R2, R2, k.off.sb_dev)) // its file system's device
        .op(store(W, R10, PKEY, R2));
}

/// The key in the record: the file's device and inode.
fn place_of(a: &mut Asm) {
    a.op(load(W, R1, R10, PKEY))
        .op(store(W, R10, rec(record::DEV), R1))
        .op(load(DW, R1, R10, PKEY + 8))
        .op(store(DW, R10, rec(record::INO), R1));
}

/// The name of the dentry in `dentry` (R6 to R9), its first 55 bytes at
/// most, into the record at `to`, so that a NUL ends it. Labels: `l`'s
/// `read`, `cut` and `next`.
fn name_of<S: Into<super::asm::Label>>(a: &mut Asm, k: &Kernel, p: &Places, dentry: u8, to: usize, l: [S; 3]) {
    name_at(a, k, p, dentry, rec(to), (record::PLACE_NAME_LEN - 1) as i32, l);
}

/// The name of the dentry in `dentry`, its first `most` bytes at most, onto
/// the stack at `off`.
fn name_at<S: Into<super::asm::Label>>(a: &mut Asm, k: &Kernel, p: &Places, dentry: u8, off: i16, most: i32, l: [S; 3]) {
    let [read, cut, next] = l.map(Into::into);
    a.op(load(W, R2, dentry, p.dentry_name_len)) // its length
        .jump_imm(Cond::Eq, R2, 0, next.clone())
        .jump_imm(Cond::Gt, R2, most, cut.clone())
        .label(read.clone())
        .op(load(DW, R3, dentry, p.dentry_name)) // its bytes
        .jump_imm(Cond::Eq, R3, 0, next.clone());
    at(a, R1, off);
    a.op(call(k.helper.probe_read_kernel)).goto(next.clone()).label(cut).op(mov_imm(R2, most)).goto(read).label(next);
}

/// The vacated places map's key for the name in `dentry` (R6 to R9) in the
/// folder whose inode is in `dir` (R6 to R9), onto the stack at VKEY: to
/// `none` for a folder with no file system. Labels: `l`, as [`name_at`]'s.
fn vacancy_key(a: &mut Asm, k: &Kernel, p: &Places, dir: u8, dentry: u8, l: [&'static str; 3], none: &'static str) {
    file_key(a, k, dir, none);
    a.op(load(W, R1, R10, PKEY))
        .op(store(W, R10, VKEY, R1))
        .op(load(DW, R1, R10, PKEY + 8))
        .op(store(DW, R10, VKEY + 8, R1))
        .op(load(W, R1, dentry, p.dentry_name_len)) // the name's whole length, to tell long names apart
        .op(store(W, R10, VKEY + 4, R1));
    // The name's place cleared first: a program that makes two keys in one
    // run, as the rename program does for each end, would otherwise keep the
    // tail of a longer name in the second.
    for off in (VKEY + 16..VKEY + 16 + VNAME as i16).step_by(8) {
        a.op(store_imm(DW, R10, off, 0));
    }
    name_at(a, k, p, dentry, VKEY + 16, VNAME as i32, l);
}

/// A vacated place: the key at VKEY put in the vacated places map, for the
/// folder inode in `dir`, then to `done`.
fn vacate(a: &mut Asm, k: &Kernel, f: &Fds, dir: u8, done: &'static str) {
    a.op(store(DW, R10, VAL, dir)).ops(&map(R1, f.vacant));
    at(a, R2, VKEY);
    at(a, R3, VAL);
    a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem)).goto(done);
}

/// Whether the key at VKEY is a vacated place in the folder inode `dir`
/// still, not a folder freed since and its number given to another: to
/// `found`, or to `next`.
fn is_vacant(a: &mut Asm, k: &Kernel, f: &Fds, dir: u8, found: &'static str, next: &'static str) {
    a.ops(&map(R1, f.vacant));
    at(a, R2, VKEY);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, next)
        .op(load(DW, R1, R0, 0)) // the folder it was left in
        .jump_reg(Cond::Ne, R1, dir, next)
        .goto(found);
}

/// On `security_inode_mknod`, `security_inode_symlink` or
/// `security_inode_link`, which run with the folder locked: a session's
/// socket, symbolic link or hard link made at a place a socket made outside
/// every session left, refused, so that the developer's programs, looking
/// there again, never reach a session's listener; a mode that is not a
/// socket's let through. A socket's bind makes its file through
/// `vfs_mknod` too, which calls the first.
#[allow(clippy::too_many_arguments)]
fn vacant_make(a: &mut Asm, k: &Kernel, p: &Places, f: &Fds, dir_at: i16, dentry_at: i16, mode_at: Option<i16>, other_at: Option<i16>) {
    a.op(mov(R6, R1));
    zero(a);
    if let Some(m) = mode_at {
        a.op(load(DW, R1, R6, m)).op(alu_imm(Alu::And, R1, S_IFMT)).jump_imm(Cond::Ne, R1, S_IFSOCK, "allow"); // a socket file alone
    }
    a.op(load(DW, R8, R6, dir_at)) // R8 = the folder's inode
        .jump_imm(Cond::Eq, R8, 0, "allow")
        .op(load(DW, R7, R6, dentry_at)) // R7 = the name made
        .jump_imm(Cond::Eq, R7, 0, "allow");
    vacancy_key(a, k, p, R8, R7, ["v_read", "v_cut", "v_named"], "allow");
    is_vacant(a, k, f, R8, "vacant", "allow");
    a.label("vacant");
    who_pending(a, k, f, "allow");
    a.op(load(W, R1, R10, VKEY))
        .op(store(W, R10, rec(record::DEV), R1))
        .op(load(DW, R1, R10, VKEY + 8))
        .op(store(DW, R10, rec(record::INO), R1))
        .op(store_imm(W, R10, rec(record::END), record::END_VACANT as i32))
        .op(load(DW, R7, R6, dentry_at));
    name_of(a, k, p, R7, record::SOURCE, ["read", "cut", "named"]);
    if let Some(o) = other_at {
        a.op(load(DW, R7, R6, o));
        name_of(a, k, p, R7, record::DESTINATION, ["o_read", "o_cut", "o_named"]);
    }
    a.op(store_imm(W, R10, rec(record::CODE), code(R_OTHER_APP, k.refuse))).goto("tell");
    tell(a, k, f, Kind::Make);
}

/// On the exit of `vfs_mknod`: a socket file made outside every session
/// is kept, by its device and inode, for that inode; then each folder
/// above it, up to its file system's root or [`FOLDERS_UP`] of them. The
/// maker holds the folder it is made in locked from before the name is
/// looked up to after this program has run (`filename_create` and
/// `done_path_create` in `fs/namei.c`, `start_dirop` and `end_dirop` from
/// 6.19), and every removal or renaming of the name takes that lock, so
/// none can come before it is kept.
fn made(a: &mut Asm, k: &Kernel, p: &Places, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R1, R6, p.mknod_ret)) // what it returned, an int
        .op(alu_imm(Alu::Lsh, R1, 32))
        .op(alu_imm(Alu::Rsh, R1, 32))
        .jump_imm(Cond::Ne, R1, 0, "done") // nothing was made
        .op(load(DW, R1, R6, p.mknod_mode)) // its mode, a 16-bit value
        .op(alu_imm(Alu::And, R1, S_IFMT))
        .jump_imm(Cond::Ne, R1, S_IFSOCK, "done"); // not a socket file
    who(a, k, f, "outside");
    a.goto("done") // a session's own is not kept
        .label("outside")
        .op(load(DW, R7, R6, p.mknod_dentry)) // R7 = its name
        .jump_imm(Cond::Eq, R7, 0, "done")
        .op(load(DW, R8, R7, p.dentry_inode)) // R8 = its inode, made
        .jump_imm(Cond::Eq, R8, 0, "done");
    file_key(a, k, R8, "done");
    // The inode itself as the value, so that its end can tell it from an
    // inode given the same number since.
    a.op(store(DW, R10, VAL, R8)).ops(&map(R1, f.files));
    at(a, R2, PKEY);
    at(a, R3, VAL);
    a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem));
    // A map with no room is counted, for the daemon to say so loudly.
    a.jump_imm(Cond::Eq, R0, 0, KEPT[0]);
    bump(a, k, f, KEPT_FULL, KEPT[0]);
    // A place left vacant before, taken again from outside every session:
    // no longer vacant.
    a.label(KEPT[0]).op(load(DW, R8, R6, p.mknod_dir));
    vacancy_key(a, k, p, R8, R7, ["c_read", "c_cut", "c_named"], "cleared");
    a.ops(&map(R1, f.vacant));
    at(a, R2, VKEY);
    a.op(call(k.helper.map_delete_elem)).label("cleared").op(load(DW, R7, R6, p.mknod_dentry)).op(load(DW, R7, R7, p.dentry_parent)); // the folder it is in
    for &kept in &KEPT[1..] {
        a.jump_imm(Cond::Eq, R7, 0, "done")
            .op(load(DW, R1, R7, p.dentry_parent))
            .jump_reg(Cond::Eq, R1, R7, "done") // its file system's root, its own parent, which no one renames
            .op(load(DW, R8, R7, p.dentry_inode))
            .jump_imm(Cond::Eq, R8, 0, "done");
        file_key(a, k, R8, "done");
        a.op(store(DW, R10, VAL, R8)).ops(&map(R1, f.folders));
        at(a, R2, PKEY);
        at(a, R3, VAL);
        a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem)).jump_imm(Cond::Eq, R0, 0, kept);
        bump(a, k, f, KEPT_FULL, kept);
        a.label(kept).op(load(DW, R7, R7, p.dentry_parent)); // the folder above
    }
    a.label("done").op(mov_imm(R0, 0)).op(exit());
}

/// The made program's places after each update: the file's, then each of
/// [`FOLDERS_UP`] folders'.
const KEPT: [&str; FOLDERS_UP + 1] =
    ["kept0", "kept1", "kept2", "kept3", "kept4", "kept5", "kept6", "kept7", "kept8", "kept9", "kept10", "kept11", "kept12", "kept13", "kept14", "kept15", "kept16"];

/// The entry in the map `fd` of the inode in R7, its key in PKEY, taken
/// away if it was kept for that inode or by the start, for no inode in
/// particular: then to `done`. Labels: `del`.
fn forget(a: &mut Asm, k: &Kernel, fd: i32, del: &'static str) {
    a.ops(&map(R1, fd));
    at(a, R2, PKEY);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "done")
        .op(load(DW, R1, R0, 0)) // the inode it was kept for
        .jump_imm(Cond::Eq, R1, 0, del)
        .jump_reg(Cond::Ne, R1, R7, "done") // another inode, given the number since
        .label(del)
        .ops(&map(R1, fd));
    at(a, R2, PKEY);
    a.op(call(k.helper.map_delete_elem)).goto("done");
}

/// On the entry of `security_inode_free`, which every inode's end passes
/// (`__destroy_inode` in `fs/inode.c`): its entry taken away. A bound
/// socket holds its name and so its inode, and each folder above, until
/// it closes.
fn gone(a: &mut Asm, k: &Kernel, p: &Places, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R7, R6, p.free_inode)) // R7 = the inode
        .jump_imm(Cond::Eq, R7, 0, "done")
        .op(load(H, R9, R7, p.inode_mode))
        .op(alu_imm(Alu::And, R9, S_IFMT));
    file_key(a, k, R7, "done");
    a.jump_imm(Cond::Eq, R9, S_IFSOCK, "sock").jump_imm(Cond::Ne, R9, S_IFDIR, "done");
    forget(a, k, f.folders, "forget_folder");
    a.label("sock");
    forget(a, k, f.files, "forget_file");
    a.label("done").op(mov_imm(R0, 0)).op(exit());
}

/// On `security_inode_unlink(dir, dentry)`, called with the folder locked
/// (`vfs_unlink`): a session's removal of a kept socket file, by whatever
/// name, refused.
fn unlink(a: &mut Asm, k: &Kernel, p: &Places, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R7, R6, p.unlink_dentry)) // the name removed
        .jump_imm(Cond::Eq, R7, 0, "allow")
        .op(load(DW, R8, R7, p.dentry_inode)) // its inode
        .jump_imm(Cond::Eq, R8, 0, "allow")
        .op(load(H, R2, R8, p.inode_mode))
        .op(alu_imm(Alu::And, R2, S_IFMT))
        .jump_imm(Cond::Ne, R2, S_IFSOCK, "allow"); // a socket file alone
    file_key(a, k, R8, "allow");
    a.ops(&map(R1, f.files));
    at(a, R2, PKEY);
    a.op(call(k.helper.map_lookup_elem)).jump_imm(Cond::Eq, R0, 0, "allow"); // not made outside every session
    who_pending(a, k, f, "vacate");
    place_of(a);
    a.op(load(DW, R7, R6, p.unlink_dentry));
    name_of(a, k, p, R7, record::SOURCE, ["read", "cut", "named"]);
    a.op(store_imm(W, R10, rec(record::CODE), code(R_OTHER_APP, k.refuse))).goto("tell");
    // Removed from outside every session, as its own listener does as it
    // ends: the place stays kept, vacant, by its folder and name.
    a.label("vacate").op(load(DW, R8, R6, p.unlink_dir)).op(load(DW, R7, R6, p.unlink_dentry));
    vacancy_key(a, k, p, R8, R7, ["v_read", "v_cut", "v_named"], "allow");
    vacate(a, k, f, R8, "allow");
    tell(a, k, f, Kind::Unlink);
}

/// On `security_inode_rmdir(dir, dentry)`, called with both the folder
/// above and the folder removed locked (`vfs_rmdir`): a session's removal of
/// a kept folder, one above a socket file made outside every session,
/// refused. A listener that ends removes its socket and leaves its folder
/// empty and its place vacant, kept by the folder's inode; a folder of the
/// session's own made at the same path would be another inode, where no place
/// is vacant. The developer's removal is let through, and the folder's entry
/// goes with its inode (`gone`).
fn rmdir(a: &mut Asm, k: &Kernel, p: &Places, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R7, R6, p.rmdir_dentry)); // the folder removed
    end(a, k, p, f, 0, ["r_sock", "r_found"], "allow");
    a.label("found");
    who_pending(a, k, f, "allow");
    a.op(load(DW, R7, R6, p.rmdir_dentry));
    name_of(a, k, p, R7, record::SOURCE, ["read", "cut", "named"]);
    a.op(store_imm(W, R10, rec(record::CODE), code(R_OTHER_APP, k.refuse))).goto("tell");
    tell(a, k, f, Kind::Unlink);
}

/// Whether the name in `dentry` (R7) is a kept socket file, or a folder
/// above one: to `found`, with its device, inode and end in the record, or
/// to `next`. Labels: `l`'s socket file's and found's.
fn end(a: &mut Asm, k: &Kernel, p: &Places, f: &Fds, over: u32, l: [&'static str; 2], next: &'static str) {
    let [sock, found] = l;
    a.jump_imm(Cond::Eq, R7, 0, next)
        .op(load(DW, R8, R7, p.dentry_inode)) // its inode, none for a name of nothing yet
        .jump_imm(Cond::Eq, R8, 0, next)
        .op(load(H, R9, R8, p.inode_mode))
        .op(alu_imm(Alu::And, R9, S_IFMT));
    file_key(a, k, R8, next);
    a.jump_imm(Cond::Eq, R9, S_IFSOCK, sock).jump_imm(Cond::Ne, R9, S_IFDIR, next).ops(&map(R1, f.folders));
    at(a, R2, PKEY);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, next)
        .op(store_imm(W, R10, rec(record::END), (over | record::END_FOLDER) as i32))
        .goto(found)
        .label(sock)
        .ops(&map(R1, f.files));
    at(a, R2, PKEY);
    a.op(call(k.helper.map_lookup_elem)).jump_imm(Cond::Eq, R0, 0, next).op(store_imm(W, R10, rec(record::END), over as i32)).label(found);
    place_of(a);
    a.goto("found");
}

/// On `security_inode_rename(old_dir, old_dentry, new_dir, new_dentry,
/// flags)`, called with both folders locked (`vfs_rename`): a session's
/// renaming of a kept socket file or of a folder above one, or renaming
/// over either or exchanging it, refused. A link cannot be made over a
/// name (`filename_create` asks for a name of nothing), so a renaming is
/// the only way to replace one.
fn rename(a: &mut Asm, k: &Kernel, p: &Places, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R7, R6, p.rename_old)); // the name renamed away
    end(a, k, p, f, 0, ["old_sock", "old_found"], "new");
    a.label("new").op(load(DW, R7, R6, p.rename_new)); // the name renamed over, or exchanged
    end(a, k, p, f, record::END_OVER, ["new_sock", "new_found"], "new_vacant");
    // Renaming into a place a socket made outside every session left.
    a.label("new_vacant").op(load(DW, R8, R6, p.rename_new_dir)).op(load(DW, R7, R6, p.rename_new));
    vacancy_key(a, k, p, R8, R7, ["n_read", "n_cut", "n_named"], "old_vacant");
    is_vacant(a, k, f, R8, "into_vacant", "old_vacant");
    a.label("into_vacant").op(store_imm(W, R10, rec(record::END), (record::END_OVER | record::END_VACANT) as i32)).goto("vacant_found");
    // And out of one: an exchange moves the old end's entry to the new end's
    // name and the new end's to the old end's, and no instruction here reads
    // the flags, which the BPF LSM hook does not have, so the old end is
    // tested too. A session's own entry renamed away from a vacant place is
    // refused with it, which takes nothing from a place's own listener,
    // outside every session.
    a.label("old_vacant").op(load(DW, R8, R6, p.rename_old_dir)).op(load(DW, R7, R6, p.rename_old));
    vacancy_key(a, k, p, R8, R7, ["ov_read", "ov_cut", "ov_named"], "allow");
    is_vacant(a, k, f, R8, "from_vacant", "allow");
    a.label("from_vacant")
        .op(store_imm(W, R10, rec(record::END), record::END_VACANT as i32))
        .label("vacant_found")
        .op(load(W, R1, R10, VKEY))
        .op(store(W, R10, rec(record::DEV), R1))
        .op(load(DW, R1, R10, VKEY + 8))
        .op(store(DW, R10, rec(record::INO), R1))
        .label("found");
    who_pending(a, k, f, "outside");
    a.op(load(DW, R7, R6, p.rename_old));
    name_of(a, k, p, R7, record::SOURCE, ["old_read", "old_cut", "old_named"]);
    a.op(load(DW, R7, R6, p.rename_new));
    name_of(a, k, p, R7, record::DESTINATION, ["new_read", "new_cut", "new_named"]);
    a.op(store_imm(W, R10, rec(record::CODE), code(R_OTHER_APP, k.refuse))).goto("tell");
    // From outside every session: a kept socket file renamed away, not a
    // folder, not over, leaves its place vacant.
    a.label("outside")
        .op(load(W, R1, R10, rec(record::END)))
        .jump_imm(Cond::Ne, R1, 0, "allow")
        .op(load(DW, R8, R6, p.rename_old_dir))
        .op(load(DW, R7, R6, p.rename_old));
    vacancy_key(a, k, p, R8, R7, ["v_read", "v_cut", "v_named"], "allow");
    vacate(a, k, f, R8, "allow");
    tell(a, k, f, Kind::Rename);
}

/// What the guard map holds of the inode in `inode`, into R9: to `none` for
/// one with no file system or no entry. Uses R1 and R2, and leaves the key at
/// [`PKEY`].
fn guard_bits(a: &mut Asm, k: &Kernel, f: &Fds, inode: u8, none: &'static str) {
    file_key(a, k, inode, none);
    a.ops(&map(R1, f.gfiles));
    at(a, R2, PKEY);
    a.op(call(k.helper.map_lookup_elem)).jump_imm(Cond::Eq, R0, 0, none).op(load(W, R9, R0, 0));
}

/// On `security_inode_unlink(dir, dentry)`, called with the folder locked: a
/// session's removal of a file of Guard's, by whatever name, told or refused
/// (R-008). The cheap facts come first, the file's inode and its place in the
/// map; the caller's session is asked last, so that no other removal asks the
/// cgroups' lock. The developer, and every process outside a session, is let
/// through, untold.
fn guard_unlink(a: &mut Asm, k: &Kernel, p: &Places, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R7, R6, p.unlink_dentry))
        .jump_imm(Cond::Eq, R7, 0, "allow")
        .op(load(DW, R8, R7, p.dentry_inode))
        .jump_imm(Cond::Eq, R8, 0, "allow");
    guard_bits(a, k, f, R8, "allow");
    a.op(alu_imm(Alu::And, R9, GUARD_FILE as i32)).jump_imm(Cond::Eq, R9, 0, "allow");
    who(a, k, f, "allow");
    place_of(a);
    a.op(load(DW, R7, R6, p.unlink_dentry));
    name_of(a, k, p, R7, record::SOURCE, ["read", "cut", "named"]);
    a.op(store_imm(W, R10, rec(record::CODE), code(R_GUARD, k.guard_files))).goto("tell");
    tell(a, k, f, Kind::Unlink);
}

/// On `security_inode_rmdir(dir, dentry)`: a session's removal of a folder of
/// Guard's own, or of one above a place of Guard's, told or refused.
fn guard_rmdir(a: &mut Asm, k: &Kernel, p: &Places, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R7, R6, p.rmdir_dentry))
        .jump_imm(Cond::Eq, R7, 0, "allow")
        .op(load(DW, R8, R7, p.dentry_inode))
        .jump_imm(Cond::Eq, R8, 0, "allow");
    guard_bits(a, k, f, R8, "allow");
    a.op(alu_imm(Alu::And, R9, (GUARD_OWN | GUARD_ABOVE) as i32)).jump_imm(Cond::Eq, R9, 0, "allow");
    who(a, k, f, "allow");
    place_of(a);
    a.op(store_imm(W, R10, rec(record::END), record::END_FOLDER as i32)).op(load(DW, R7, R6, p.rmdir_dentry));
    name_of(a, k, p, R7, record::SOURCE, ["read", "cut", "named"]);
    a.op(store_imm(W, R10, rec(record::CODE), code(R_GUARD, k.guard_files))).goto("tell");
    tell(a, k, f, Kind::Unlink);
}

/// Whether the name in `dentry` (R7) is an inode of Guard's, a file, a folder
/// of its own or a folder above one: to `found`, with its device, inode and
/// end in the record, or to `next`. `label` names the end's own labels.
fn guard_end(a: &mut Asm, k: &Kernel, p: &Places, f: &Fds, over: u32, label: &'static str, next: &'static str) {
    a.jump_imm(Cond::Eq, R7, 0, next).op(load(DW, R8, R7, p.dentry_inode)).jump_imm(Cond::Eq, R8, 0, next);
    guard_bits(a, k, f, R8, next);
    // A record of what happened is no place of Guard's: a rename is not judged
    // here by its bit.
    a.op(alu_imm(Alu::And, R9, !GUARD_TRACE as i32))
        .jump_imm(Cond::Eq, R9, 0, next)
        .op(load(H, R2, R8, p.inode_mode))
        .op(alu_imm(Alu::And, R2, S_IFMT))
        .op(store_imm(W, R10, rec(record::END), over as i32))
        .jump_imm(Cond::Ne, R2, S_IFDIR, label)
        .op(store_imm(W, R10, rec(record::END), (over | record::END_FOLDER) as i32))
        .label(label);
    place_of(a);
    a.goto("found");
}

/// On `security_inode_rename(old_dir, old_dentry, new_dir, new_dentry,
/// flags)`: a session's renaming of one of Guard's own files or folders, or of
/// a folder above one, or renaming over one, or exchanging one, told or
/// refused. An exchange calls the hook once each way, so each end is tested as
/// the old name and as the new.
fn guard_rename(a: &mut Asm, k: &Kernel, p: &Places, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R7, R6, p.rename_old));
    guard_end(a, k, p, f, 0, "og_dir", "new");
    a.label("new").op(load(DW, R7, R6, p.rename_new));
    guard_end(a, k, p, f, record::END_OVER, "ng_dir", "allow");
    a.label("found");
    who(a, k, f, "allow");
    a.op(load(DW, R7, R6, p.rename_old));
    name_of(a, k, p, R7, record::SOURCE, ["old_read", "old_cut", "old_named"]);
    a.op(load(DW, R7, R6, p.rename_new));
    name_of(a, k, p, R7, record::DESTINATION, ["new_read", "new_cut", "new_named"]);
    a.op(store_imm(W, R10, rec(record::CODE), code(R_GUARD, k.guard_files))).goto("tell");
    tell(a, k, f, Kind::Rename);
}

/// On `security_inode_setattr(idmap, dentry, attr)`, called with the inode
/// locked (`notify_change`): a session's change of mode, owner or size of a
/// file of Guard's or a folder of its own, told or refused; and of a record of
/// what happened, a history or a log, its mode, owner or size, and the times
/// it names, under `--trace-programs`. A change of times alone, which every
/// build and every archive tool makes, is let through first, by one test of
/// `ia_valid`, before any map is asked, unless it names a time, `touch -d`'s,
/// when it is asked of a record's inode alone: a plain `touch`, which names
/// none, passes. A bit no table here knows is a change that is judged
/// (`policy::guardfs::Change::of_attr`).
fn guard_setattr(a: &mut Asm, k: &Kernel, p: &Places, g: &GuardNums, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    a.op(store_imm(DW, R10, TONLY, 0))
        .op(load(DW, R7, R6, g.setattr_attr))
        .jump_imm(Cond::Eq, R7, 0, "allow")
        .op(load(W, R1, R7, g.attr_valid))
        .op(mov(R2, R1))
        .op(alu_imm(Alu::And, R2, !policy::guardfs::ATTR_HARMLESS as i32))
        .jump_imm(Cond::Ne, R2, 0, "gs_judged")
        .op(alu_imm(Alu::And, R1, policy::guardfs::ATTR_TIMES_EXPLICIT as i32))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(store_imm(DW, R10, TONLY, 1))
        .label("gs_judged")
        .op(load(DW, R8, R6, g.setattr_dentry))
        .jump_imm(Cond::Eq, R8, 0, "allow")
        .op(load(DW, R8, R8, p.dentry_inode))
        .jump_imm(Cond::Eq, R8, 0, "allow");
    guard_bits(a, k, f, R8, "allow");
    a.op(store(DW, R10, TBITS, R9))
        .op(load(DW, R1, R10, TONLY))
        .jump_imm(Cond::Ne, R1, 0, "gs_times_only")
        .op(alu_imm(Alu::And, R9, (GUARD_FILE | GUARD_OWN | GUARD_TRACE) as i32))
        .jump_imm(Cond::Eq, R9, 0, "allow")
        .goto("gs_known")
        .label("gs_times_only")
        .op(alu_imm(Alu::And, R9, GUARD_TRACE as i32))
        .jump_imm(Cond::Eq, R9, 0, "allow")
        .label("gs_known");
    who(a, k, f, "allow");
    place_of(a);
    a.op(store_imm(W, R10, rec(record::END), record::GUARD_ATTR as i32))
        .op(load(DW, R7, R6, g.setattr_attr))
        .op(load(W, R1, R7, g.attr_valid))
        .op(store(W, R10, rec(record::NAME), R1))
        .op(load(DW, R1, R10, TBITS))
        .op(alu_imm(Alu::And, R1, (GUARD_FILE | GUARD_OWN) as i32))
        .jump_imm(Cond::Ne, R1, 0, "gs_guard")
        .op(store_imm(W, R10, rec(record::CODE), code(R_TRACE, k.trace_files)))
        .goto("tell")
        .label("gs_guard")
        .op(store_imm(W, R10, rec(record::CODE), code(R_GUARD, k.guard_files)))
        .goto("tell");
    tell(a, k, f, Kind::Guard);
}

/// On the entry of `security_inode_free`, which every inode's end passes: its
/// entry in the guard map taken away, so that the number an inode gives up is
/// not Guard's when another is given it. The daemon holds each inode of
/// Guard's open by a descriptor of its own, which raises no permission event,
/// so none of them ends while Guard runs; the next survey puts back what is
/// still there.
fn guard_gone(a: &mut Asm, k: &Kernel, p: &Places, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R7, R6, p.free_inode)).jump_imm(Cond::Eq, R7, 0, "done");
    file_key(a, k, R7, "done");
    a.ops(&map(R1, f.gfiles));
    at(a, R2, PKEY);
    a.op(call(k.helper.map_delete_elem)).label("done").op(mov_imm(R0, 0)).op(exit());
}

/// On `security_task_kill(p, info, sig, cred)`: a session's signal, any but
/// 0, to a process that runs a program of Guard's, told or refused. Signal 0
/// asks whether a process is there and is let through at once, and so is a
/// signal sent with credentials, which `kill_pid_usb_asyncio` makes where no
/// session is the caller; the credentials are read as a number by
/// `bpf_get_func_arg` and never loaded from the context, whose pointers the
/// verifier takes as never NULL. A process's signal to its own thread group,
/// as `abort` and `raise` send one, is let through. Then the target's
/// program's file, by its memory's `exe_file`, and its place in the guard
/// map; the caller's session last, found with no lock, as `tasklist_lock` may
/// be held.
fn guard_signal(a: &mut Asm, k: &Kernel, f: &Fds, sn: &SignalNums, n: &LinkNums) {
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R1, R6, sn.kill_sig))
        // An int's slot: its low 32 bits alone.
        .op(alu_imm(Alu::Lsh, R1, 32))
        .op(alu_imm(Alu::Rsh, R1, 32))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(store_imm(DW, R10, PNOW, 0))
        .op(mov(R1, R6))
        .op(mov_imm(R2, i32::from(sn.kill_cred / 8)));
    at(a, R3, PNOW);
    a.op(call(k.helper.get_func_arg)).op(load(DW, R1, R10, PNOW)).jump_imm(Cond::Ne, R1, 0, "allow");
    // A process's signal to itself, `abort` and `raise` among them, ends it
    // and nothing of Guard's.
    a.op(load(DW, R7, R6, sn.kill_task))
        .jump_imm(Cond::Eq, R7, 0, "allow")
        .op(load(W, R8, R7, k.off.task_tgid))
        .op(call(k.helper.get_current_pid_tgid))
        .op(alu_imm(Alu::Rsh, R0, 32))
        .jump_reg(Cond::Eq, R0, R8, "allow")
        .op(load(DW, R1, R7, k.off.task_mm))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(load(DW, R1, R1, k.off.mm_exe))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(load(DW, R8, R1, k.off.file_inode))
        .jump_imm(Cond::Eq, R8, 0, "allow");
    guard_bits(a, k, f, R8, "allow");
    a.op(alu_imm(Alu::And, R9, GUARD_FILE as i32)).jump_imm(Cond::Eq, R9, 0, "allow");
    who_unlocked(a, k, n, f, "allow");
    place_of(a);
    a.op(store_imm(W, R10, rec(record::END), record::GUARD_SIGNAL as i32))
        .op(load(DW, R1, R6, sn.kill_sig))
        .op(alu_imm(Alu::Lsh, R1, 32))
        .op(alu_imm(Alu::Rsh, R1, 32))
        .op(store(W, R10, rec(record::NAME), R1))
        .op(load(DW, R7, R6, sn.kill_task))
        .op(load(W, R1, R7, k.off.task_tgid))
        .op(store(W, R10, rec(record::NAME) + 4, R1))
        .op(store_imm(W, R10, rec(record::CODE), code(R_GUARD, k.guard_signals)))
        .goto("tell");
    tell(a, k, f, Kind::Guard);
}

/// The bytes `bytes` has from `from`, at most eight, as the little-endian
/// word a program compares a load of eight bytes with.
const fn word_of(bytes: &[u8], from: usize) -> u64 {
    let (mut v, mut i) = (0u64, 0);
    while i < 8 && from + i < bytes.len() {
        v |= (bytes[from + i] as u64) << (8 * i);
        i += 1;
    }
    v
}

/// What `fd_exec` compares the name's first sixteen bytes with: the first
/// prefix's eight bytes whole, and the second's first eight and the six after
/// them, which a mask cuts the second word to.
const FD_DEV: u64 = word_of(policy::evade::EXEC_FD_PREFIXES[0], 0);
const FD_PROC_HEAD: u64 = word_of(policy::evade::EXEC_FD_PREFIXES[1], 0);
const FD_PROC_TAIL: u64 = word_of(policy::evade::EXEC_FD_PREFIXES[1], 8);
const FD_PROC_TAIL_MASK: u64 = (1u64 << (8 * (policy::evade::EXEC_FD_PREFIXES[1].len() - 8))) - 1;
const _: () = assert!(policy::evade::EXEC_FD_PREFIXES[0].len() == 8 && policy::evade::EXEC_FD_PREFIXES[1].len() > 8 && policy::evade::EXEC_FD_PREFIXES[1].len() < 16);

/// On `security_bprm_check(bprm)`, called for each program a run reaches, a
/// script's interpreter among them: a session's run of a program from an open
/// file, told or refused (R-046). The name the kernel gives the program is
/// `/dev/fd/N` for `execveat(fd, "", AT_EMPTY_PATH)`, which `fexecve` makes,
/// and the path the caller wrote for `execve("/proc/self/fd/N")`. The cheap
/// test comes first, the name's sixteen bytes read into the record and
/// compared with the two prefixes, so no other run asks the cgroups, whose
/// lock every ask takes; the session is asked only on a hit. A name that
/// cannot be read is no hit: a refusal on doubt would refuse an ordinary run.
fn fd_exec(a: &mut Asm, k: &Kernel, e: &FdExecNums, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R7, R6, e.bprm))
        .jump_imm(Cond::Eq, R7, 0, "allow")
        .op(load(DW, R3, R7, e.filename))
        .jump_imm(Cond::Eq, R3, 0, "allow");
    at(a, R1, rec(record::NAME));
    a.op(mov_imm(R2, 16))
        .op(call(k.helper.probe_read_kernel))
        .jump_imm(Cond::Ne, R0, 0, "allow")
        .op(load(DW, R1, R10, rec(record::NAME)))
        .ops(&wide(R2, FD_DEV, 0))
        .jump_reg(Cond::Eq, R1, R2, "xf_hit")
        .ops(&wide(R2, FD_PROC_HEAD, 0))
        .jump_reg(Cond::Ne, R1, R2, "allow")
        .op(load(DW, R1, R10, rec(record::NAME) + 8))
        .ops(&wide(R2, FD_PROC_TAIL_MASK, 0))
        .op(alu(Alu::And, R1, R2))
        .ops(&wide(R2, FD_PROC_TAIL, 0))
        .jump_reg(Cond::Ne, R1, R2, "allow")
        .label("xf_hit");
    who(a, k, f, "allow");
    a.op(store_imm(W, R10, rec(record::END), policy::evade::Act::ExecByFd as i32))
        .op(store_imm(W, R10, rec(record::CODE), code(R_EVADE, k.exec_by_fd)))
        .goto("tell");
    tell(a, k, f, Kind::Evade);
}

/// What `xattr` compares the attribute name's first eight bytes with, cut to
/// the prefix's own bytes by a mask.
const XATTR_USER: u64 = word_of(policy::evade::XATTR_PREFIX, 0);
const XATTR_USER_MASK: u64 = (1u64 << (8 * policy::evade::XATTR_PREFIX.len())) - 1;
const _: () = assert!(policy::evade::XATTR_PREFIX.len() < 8 && policy::evade::XATTR_MIN_SIZE > 0 && policy::evade::XATTR_MIN_SIZE < i32::MAX as u64);

/// On `security_inode_setxattr(idmap, dentry, name, value, size, flags)`,
/// called with the inode locked: a session's set of an attribute whose name
/// begins `user.` and whose value is 256 bytes or more, told and let through,
/// never refused (R-046): the hook also carries `setcap` and every package
/// install's attributes. The size comes first, a plain number in the context's
/// slot, so `cp -a`, `rsync -X` and a desktop's small attributes cost one
/// comparison; then the name's first bytes, read into the record; the session
/// last. The path is not cheaply in the hook, so the record names the
/// attribute and its size and no file.
fn xattr(a: &mut Asm, k: &Kernel, x: &XattrNums, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R1, R6, x.size))
        .jump_imm(Cond::Gt, R1, (policy::evade::XATTR_MIN_SIZE - 1) as i32, "xa_big")
        .goto("allow")
        .label("xa_big")
        .op(store(DW, R10, rec(record::COOKIE), R1))
        .op(load(DW, R3, R6, x.name))
        .jump_imm(Cond::Eq, R3, 0, "allow");
    at(a, R1, rec(record::NAME));
    a.op(mov_imm(R2, 16))
        .op(call(k.helper.probe_read_kernel))
        .jump_imm(Cond::Ne, R0, 0, "allow")
        .op(load(DW, R1, R10, rec(record::NAME)))
        .ops(&wide(R2, XATTR_USER_MASK, 0))
        .op(alu(Alu::And, R1, R2))
        .ops(&wide(R2, XATTR_USER, 0))
        .jump_reg(Cond::Ne, R1, R2, "allow");
    who(a, k, f, "allow");
    a.op(store_imm(W, R10, rec(record::END), policy::evade::Act::SetXattr as i32))
        .op(store_imm(W, R10, rec(record::CODE), code(R_EVADE, Verdict::Told)))
        .goto("tell");
    tell(a, k, f, Kind::Evade);
}

/// On `security_kernel_module_request(kmod_name)`, which the kernel calls in
/// the asking program's own process before it runs its module loader, and
/// whose error that program sees as the feature not being there: a request by
/// a session whose entry, or the window holding its process, carries
/// `reads::SESSION_MODULES`, told or refused (R-047). A session with no entry,
/// or with one of another layout, is judged. The name only names the module in
/// the record, so one that cannot be read is judged all the same.
fn module_request(a: &mut Asm, k: &Kernel, m: &ModuleNums, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    who(a, k, f, "allow");
    a.op(load(W, R1, R10, rec(record::WINDOW)))
        .jump_imm(Cond::Eq, R1, 0, "mr_by_map")
        .op(load(W, R1, R10, WFLAGS))
        .goto("mr_flags")
        .label("mr_by_map")
        .op(load(DW, R1, R10, rec(record::CGID)))
        .op(store(DW, R10, K8, R1))
        .ops(&map(R1, f.sessions));
    at(a, R2, K8);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "mr_judged")
        .op(load(W, R1, R0, reads::ENTRY_VERSION as i16))
        .jump_imm(Cond::Ne, R1, reads::LAYOUT as i32, "mr_judged")
        .op(load(W, R1, R0, 0))
        .label("mr_flags")
        .op(alu_imm(Alu::And, R1, reads::SESSION_MODULES as i32))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .label("mr_judged")
        .op(load(DW, R3, R6, m.name));
    at(a, R1, rec(record::NAME));
    a.op(mov_imm(R2, record::MODULE_TEXT as i32))
        .op(call(k.helper.probe_read_kernel))
        .op(store_imm(W, R10, rec(record::CODE), code(R_MODULES, k.module_loads)))
        .goto("tell");
    tell(a, k, f, Kind::Module);
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::outside::vm::{self, Call, Machine};
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::rc::Rc;

    /// `security_task_kill(p, info, sig, cred)`, the function the one program
    /// that reads an argument with `bpf_get_func_arg` is on, has four arguments.
    pub const TASK_KILL_ARGS: u64 = 4;

    /// `bpf_get_func_arg(ctx, n, &value)` as the kernel answers it for a
    /// function of `args` arguments: argument `n` out of the context into the
    /// slot, and 0; for an `n` past them, -EINVAL and the slot zeroed, so that
    /// a program that reads it sees no credentials.
    pub fn get_func_arg_model(args: u64) -> Call<'static> {
        Box::new(move |m, a| {
            if a[1] >= args {
                m.write(a[2], &0u64.to_le_bytes());
                return (-22i64) as u64;
            }
            let data = m.read(a[0] + 8 * a[1], 8);
            m.write(a[2], &data);
            0
        })
    }

    /// A kernel of the test's own: its numbers are made up, which the
    /// programs take only from here.
    pub fn kernel() -> Kernel {
        Kernel {
            helper: Helpers {
                get_current_task_btf: 158,
                get_current_pid_tgid: 14,
                get_current_uid_gid: 15,
                map_lookup_elem: 1,
                map_update_elem: 2,
                map_delete_elem: 3,
                ringbuf_output: 130,
                probe_read_kernel: 113,
                skc_to_unix_sock: 178,
                get_socket_cookie: 46,
                ktime_get_ns: 5,
                sock_from_file: 162,
                get_func_arg: 183,
            },
            kfunc: Kfuncs {
                task_get_cgroup1: 1001,
                cgroup_release: 1002,
                task_from_pid: 1003,
                task_release: 1004,
                rdonly_cast: 1005,
                cast_to_kern_ctx: 1006,
                sock_addr_set_sun_path: 1007,
            },
            off: Offsets {
                cgroup_level: 8,
                cgroup_kn: 16,
                cgroup_parent: 24,
                css_cgroup: 0,
                kn_id: 8,
                task_leader: 40,
                task_start: 48,
                task_tgid: 72,
                task_signal: 80,
                signal_live: 4,
                task_mm: 56,
                mm_exe: 16,
                file_inode: 32,
                inode_ino: 64,
                inode_sb: 40,
                sb_dev: 16,
                sk_peer_pid: 200,
                sk_family: 16,
                pid_tgid_first: 24,
                pid_nr: 64,
                unix_addr: 760,
                unix_len: 4,
                unix_path: 10,
                unix_peer: 784,
                socket_sk: 24,
                socket_type: 4,
                sa_family: 0,
                sin_port: 2,
                sin_addr: 4,
                sin6_port: 2,
                sin6_addr: 8,
                un_path: 2,
                kern_uaddr: 8,
                kern_uaddrlen: 32,
                msg_name: 0,
                msg_namelen: 8,
            },
            sockaddr_in6: 2001,
            sockaddr_un: 2002,
            hierarchy: 61,
            ns_per_tick: 10_000_000,
            refuse: Verdict::Refused,
            bus: Verdict::Told,
            lsm_form: false,
            proxy: Ok(()),
            // As 6.8 lays out each prototype: `vfs_mknod(idmap, dir, dentry,
            // mode, dev)`, `security_inode_unlink(dir, dentry)`,
            // `security_inode_rename(old_dir, old_dentry, new_dir,
            // new_dentry, flags)`, `security_inode_free(inode)`.
            place: Ok(Places {
                dentry_inode: 48,
                dentry_parent: 24,
                dentry_name_len: 36,
                dentry_name: 40,
                inode_mode: 0,
                mknod_dentry: 16,
                mknod_mode: 24,
                mknod_ret: 40,
                unlink_dentry: 8,
                rename_old: 8,
                rename_new: 24,
                free_inode: 0,
                mknod_dir: 8,
                unlink_dir: 0,
                rename_old_dir: 0,
                rename_new_dir: 16,
                imknod_dir: 0,
                imknod_dentry: 8,
                imknod_mode: 16,
                symlink_dir: 0,
                symlink_dentry: 8,
                link_old: 0,
                link_dir: 8,
                link_new: 16,
                rmdir_dentry: 8,
            }),
            proc: Ok(Procfs {
                open_file: 0,
                file_dentry: 16,
                dentry_name_len: 36,
                dentry_name: 40,
                sb_magic: 24,
                proc_vfs_inode: 64,
                proc_pid: 0,
                task_thread_pid: 96,
                proc_inode: 2003,
            }),
            // An inode's generation where `World::inode` writes nothing,
            // and ext4's inode info with its inode 256 bytes in
            // (`World::ext4`).
            bulk: Ok(BulkNums {
                trunc_path: 0,
                path_dentry: 8,
                rename_flags: 32,
                inode_gen: 100,
                sb_type: 0,
                fs_name: 8,
                birth: Ok(Birth { vfs_inode: 256, crtime_sec: 64, crtime_nsec: 72, info: 2004 }),
            }),
            // Where a modelled `struct sock` keeps its bound port, addresses
            // and network namespace, beside `sk_family` at 16.
            listen: Ok(ListenNums { skc_num: 14, skc_rcv_saddr: 4, skc_v6_rcv_saddr: 72, skc_net: 48, net_inum: 16, skc_state: 18 }),
            root_sockets: false,
            root_all: false,
            kept: true,
            // The same `struct sock` as the listen's, its protocol and type
            // beside; each exit's return after its arguments, as 6.8 lays out
            // `inet_bind(sock, uaddr, addr_len)` and `inet_csk_listen_start(sk)`.
            net: Ok(crate::outside::net::NetNums {
                skc_net: 48,
                net_inum: 16,
                skc_num: 14,
                skc_rcv_saddr: 4,
                skc_v6_rcv_saddr: 72,
                skc_daddr: 0,
                skc_dport: 12,
                skc_v6_daddr: 56,
                skc_state: 18,
                sk_protocol: 96,
                sk_type: 98,
                sk_cookie: 104,
                task_exec_id: 112,
                msg_control: 16,
                msg_controllen: 24,
                bind4_ret: 24,
                bind6_ret: 24,
                listen_ret: 8,
            }),
            sent: Ok(crate::outside::net::SentNums { skc_to_tcp_sock: 137, bytes_sent: 640, bytes_retrans: 648 }),
            noting: true,
            net_conf: crate::outside::net::NetConf { netns: 4_026_531_840, fwd_base: 890, fwd_count: 4 },
            // `security_task_kill(p, info, sig, cred)`, and
            // `security_ptrace_access_check(child, mode)`.
            signal: Ok(SignalNums { kill_task: 0, kill_sig: 16, kill_cred: 24, trace_child: 0, trace_mode: 8 }),
            links: Ok(LinkNums { task_cgroups: 104, cset_links: 16, link_cgrp: 0, link_cset: 8, link_entry: 32, cgroup_root: 32, root_hierarchy: 24, cgroup: 2005 }),
            signals: Verdict::Refused,
            attach: Verdict::Refused,
            // `security_inode_setattr(idmap, dentry, attr)`, and `iattr`'s
            // `ia_valid` its first member.
            guard: Ok(GuardNums { setattr_dentry: 8, setattr_attr: 16, attr_valid: 0 }),
            guard_files: Verdict::Refused,
            guard_signals: Verdict::Refused,
            // `security_bprm_check(bprm)`, and `linux_binprm`'s `filename`.
            fd_exec: Ok(FdExecNums { bprm: 0, filename: 88 }),
            exec_by_fd: Verdict::Refused,
            module: Ok(ModuleNums { name: 0 }),
            module_loads: Verdict::Refused,
            // `security_inode_setxattr(idmap, dentry, name, value, size, flags)`.
            xattr: Ok(XattrNums { name: 16, size: 32 }),
            trace_files: Verdict::Refused,
            // `security_file_open(file)`, `file.f_mode` and the inode's mode
            // and device number at the offsets the synthetic BTF gives.
            dev: Ok(DevNums { open_file: 0, file_mode: 24, inode_mode: 0, inode_rdev: 88 }),
            device_capture: Some(Verdict::Told),
            device_raw: Some(Verdict::Refused),
            dev_raw_majors: Vec::new(),
        }
    }

    pub fn fds() -> Fds {
        Fds {
            names: 3,
            programs: 4,
            listeners: 5,
            window: 6,
            ports: 7,
            addrs: 8,
            events: 9,
            marks: 10,
            proxies: 11,
            files: 12,
            folders: 13,
            budget: 14,
            counts: 15,
            vacant: 16,
            sessions: 17,
            homes: 18,
            readnames: 19,
            pending: 20,
            lineage: 21,
            overflow: 22,
            counters: 23,
            projects: 24,
            moved: 25,
            builds: 26,
            genames: 27,
            listens: 28,
            listlost: 29,
            netprof: 30,
            netcache: 31,
            netrecvd: 43,
            unixrecvd: 44,
            nettold: 32,
            admitted: 33,
            netranges: 34,
            netcount: 35,
            netlisten: 36,
            dnsmarks: 37,
            dnsorig: 38,
            netstate: 39,
            netports: 40,
            netflows: 46,
            netsent: 47,
            held: 41,
            paused: 42,
            gfiles: 45,
            kept: 48,
            place_key: PLACE_KEY,
        }
    }

    /// The test's place key, as a daemon makes one at its start.
    pub const PLACE_KEY: u64 = 0x5eed_c0de_0123_4567;

    /// A modelled kernel: the calling task, cgroups, listeners and maps.
    pub struct World {
        pub m: Machine,
        current: u64,
        pid_tgid: u64,
        pub uid: u64,
        /// Each task's cgroup in Guard's hierarchy.
        cgroups: HashMap<u64, u64>,
        /// Tasks by their number.
        tasks: HashMap<u32, u64>,
        cookies: HashMap<u64, u64>,
        /// Each fake `struct file` made by [`World::file_of`], by the
        /// socket it stands for.
        files: HashMap<u64, u64>,
        kctx: HashMap<u64, u64>,
        held: Rc<RefCell<i64>>,
        /// The head of each css_set's list of links, by which a walk of one
        /// is counted as an ask.
        link_heads: std::collections::HashSet<u64>,
        /// The css_set of a task in no session, at the root of Guard's
        /// hierarchy, and the cgroup of another hierarchy's that every css_set
        /// has a link to.
        outside_cset: u64,
        elsewhere: u64,
        /// The root of Guard's hierarchy, as each of its cgroups names it.
        guard_root: u64,
        /// How many times a program asked for a task's cgroup, by the kernel's
        /// function or by walking its css_set.
        pub cgroup_asks: Rc<RefCell<u32>>,
        /// How many times a program read kernel memory by `bpf_probe_read_kernel`.
        pub probe_reads: Rc<RefCell<u32>>,
        pub rewritten: Rc<RefCell<Option<Vec<u8>>>>,
        /// Whether the programs are built for observe mode.
        pub observe: bool,
        /// The clock, in nanoseconds.
        pub now_ns: u64,
        /// The session bus's verdict, as the programs are built for it.
        pub bus: Verdict,
        /// Whether the ring buffer has no room.
        pub ring_full: bool,
        /// Each ext4 superblock made, by its device (`World::ext4`).
        sbs: HashMap<u32, u64>,
        /// Whether the programs are built as BPF LSM programs.
        pub lsm: bool,
        /// Whether the programs are built with the exposed or the content
        /// switch on, refusing the sockets as good as root.
        pub root_sockets: bool,
        /// Whether they are refused to every session, whatever its entry
        /// says.
        pub root_all: bool,
        /// Whether R-022's two ask the kept map too, as they do unless the
        /// kernel would not take them so.
        pub kept: bool,
        /// What R-033's two programs are set to, each its own: refused, told
        /// or off, which the tests set apart to hold which setting each reads.
        pub signals: policy::footholds::Setting,
        pub attach: policy::footholds::Setting,
        /// The same for R-008's two programs for Guard's own files and
        /// programs.
        pub guard_files: policy::footholds::Setting,
        pub guard_signals: policy::footholds::Setting,
        /// R-046's program for a run from an open file.
        pub exec_by_fd: policy::footholds::Setting,
        /// R-047's program.
        pub module_loads: policy::footholds::Setting,
        /// `--trace-programs`: what the Guard programs stamp a change to a
        /// record of what happened with.
        pub trace_programs: policy::footholds::Setting,
        /// R-102's two settings, the defaults: capture told, raw refused.
        pub device_capture: policy::footholds::Setting,
        pub device_raw: policy::footholds::Setting,
        /// The character majors NVMe's nodes have, none by default.
        pub dev_raw_majors: Vec<u32>,
        /// How many instructions the last run took.
        pub steps: usize,
    }

    impl World {
        pub fn new() -> World {
            let mut m = Machine::new();
            let f = fds();
            m.map(f.names, 112, 4);
            m.map(f.programs, 16, 4);
            m.map(f.listeners, 8, 4);
            m.map(f.window, 4, crate::outside::reads::WINDOW_SIZE);
            m.map(f.ports, 4, 4);
            m.map(f.addrs, 16, 4);
            m.map(f.events, 0, 0);
            m.map(f.marks, 8, 4);
            m.map(f.proxies, 4, PROXY_SIZE);
            m.map(f.files, 16, 8);
            m.map(f.folders, 16, 8);
            m.map(f.budget, 16, 16);
            m.map(f.counts, 4, 8);
            m.map(f.vacant, 64, 8);
            m.map(f.sessions, crate::outside::reads::SESSION_KEY, crate::outside::reads::SESSION_SIZE);
            m.map(f.homes, crate::outside::reads::HOME_KEY, crate::outside::reads::HOME_SIZE);
            m.map(f.readnames, crate::outside::reads::KEY_SIZE, crate::outside::reads::VALUE_SIZE);
            m.map(f.pending, 4, PENDING_SIZE);
            m.map(f.lineage, 4, LINEAGE_SIZE);
            m.map(f.overflow, 4, 8);
            m.insert(f.overflow, &0u32.to_le_bytes(), &0u64.to_le_bytes());
            m.map(f.counters, 4, crate::outside::bulk::SLOT_SIZE);
            m.map(f.projects, crate::outside::bulk::PROJECT_KEY, 4);
            m.map(f.moved, 16, crate::outside::bulk::MOVED_VALUE);
            m.map(f.builds, 16, crate::outside::bulk::BUILDS_VALUE);
            m.map(f.genames, crate::outside::bulk::GEN_KEY, 4);
            m.map(f.listens, 0, 0);
            m.map(f.listlost, 4, 8);
            m.insert(f.listlost, &0u32.to_le_bytes(), &0u64.to_le_bytes());
            {
                use crate::outside::net::{ADMITTED_SIZE, CACHE_SIZE, LISTEN_KEY, LISTEN_VALUE, LPM_KEY, MARK_SIZE, ORIG_SIZE, PROF_SIZE, TOLD_KEY};
                m.map(f.netprof, 4, PROF_SIZE);
                m.map(f.netcache, 8, CACHE_SIZE);
                m.map(f.netrecvd, 8, 1);
                m.map(f.unixrecvd, 8, 1);
                m.map(f.nettold, TOLD_KEY, 8);
                m.map(f.admitted, 16, ADMITTED_SIZE);
                m.map(f.netranges, LPM_KEY, 4);
                m.maps.get_mut(&f.netranges).unwrap().lpm = true;
                m.map(f.netcount, 8, 8);
                m.map(f.netlisten, LISTEN_KEY, LISTEN_VALUE);
                m.map(f.netports, crate::outside::net::PORT_KEY, 8);
                m.map(f.dnsmarks, 8, MARK_SIZE);
                m.map(f.dnsorig, 8, ORIG_SIZE);
                m.map(f.netflows, 8, crate::outside::sent::NOTE);
                m.map(f.netsent, 0, 0);
                m.map(f.netstate, 4, 8);
                for i in 0..crate::outside::net::STATE_ENTRIES as u32 {
                    m.insert(f.netstate, &i.to_le_bytes(), &0u64.to_le_bytes());
                }
            }
            m.map(f.held, 24, 8);
            m.map(f.paused, 4, 8);
            m.map(f.gfiles, 16, 4);
            m.map(f.kept, crate::outside::kept::KEY_SIZE, crate::outside::kept::VALUE_SIZE);
            // An array's one entry is always there: zero, as the kernel makes
            // it, until the daemon writes it.
            m.insert(f.lineage, &0u32.to_le_bytes(), &[0u8; LINEAGE_SIZE]);
            // Every entry the real map declares (`load::MAPS`'s own entry
            // for "counts"), not a second, hardcoded count that can drift
            // the next time an index is added.
            let counts_max = crate::outside::load::MAPS.iter().find(|m| m.name == "counts").map_or(0, |m| m.max);
            for i in 0..counts_max {
                m.insert(f.counts, &i.to_le_bytes(), &0u64.to_le_bytes());
            }
            let mut w = World {
                m,
                current: 0,
                pid_tgid: (4242 << 32) | 4243,
                uid: 1000,
                cgroups: HashMap::new(),
                tasks: HashMap::new(),
                cookies: HashMap::new(),
                files: HashMap::new(),
                kctx: HashMap::new(),
                held: Rc::new(RefCell::new(0)),
                link_heads: std::collections::HashSet::new(),
                outside_cset: 0,
                elsewhere: 0,
                guard_root: 0,
                cgroup_asks: Rc::new(RefCell::new(0)),
                probe_reads: Rc::new(RefCell::new(0)),
                rewritten: Rc::new(RefCell::new(None)),
                observe: false,
                now_ns: 1_000_000_000_000,
                bus: Verdict::Told,
                ring_full: false,
                sbs: HashMap::new(),
                lsm: false,
                root_sockets: false,
                root_all: false,
                kept: true,
                signals: policy::footholds::Setting::Refused,
                attach: policy::footholds::Setting::Refused,
                guard_files: policy::footholds::Setting::Refused,
                guard_signals: policy::footholds::Setting::Refused,
                exec_by_fd: policy::footholds::Setting::Refused,
                module_loads: policy::footholds::Setting::Refused,
                trace_programs: policy::footholds::Setting::Refused,
                device_capture: policy::footholds::Setting::Told,
                device_raw: policy::footholds::Setting::Refused,
                dev_raw_majors: Vec::new(),
                steps: 0,
            };
            w.guard_root = w.hierarchy(61);
            let other = w.hierarchy(1);
            w.elsewhere = w.cgroup_of(other, 1, 0x7001, None);
            let top = w.cgroup(0, 1, None);
            w.outside_cset = w.cset(&[w.elsewhere, top]);
            w.current = w.task(4242, 500, None);
            w
        }

        /// The root of the hierarchy identified `id`.
        pub fn hierarchy(&mut self, id: u32) -> u64 {
            let root = self.m.alloc(32);
            self.m.put_u32(root + kernel().links.unwrap().root_hierarchy as u64, id);
            root
        }

        /// A css_set linked to each of `cgroups`, in that order, as
        /// `link_css_set` adds each at the tail.
        pub fn cset(&mut self, cgroups: &[u64]) -> u64 {
            let n = kernel().links.unwrap();
            let cset = self.m.alloc(64);
            let entries: Vec<u64> = cgroups
                .iter()
                .map(|cg| {
                    let link = self.m.alloc(48);
                    self.m.put_u64(link + n.link_cgrp as u64, *cg);
                    self.m.put_u64(link + n.link_cset as u64, cset);
                    link + n.link_entry as u64
                })
                .collect();
            let head = cset + n.cset_links as u64;
            self.m.list(head, &entries);
            self.link_heads.insert(head);
            cset
        }

        /// `task` pointed at `cset`.
        pub fn in_cset(&mut self, task: u64, cset: u64) {
            self.m.put_u64(task + kernel().links.unwrap().task_cgroups as u64, cset);
        }

        /// A cgroup of Guard's hierarchy at `level` with the identifier `id`,
        /// below `parent`.
        pub fn cgroup(&mut self, level: u32, id: u64, parent: Option<u64>) -> u64 {
            self.cgroup_of(self.guard_root, level, id, parent)
        }

        /// The same in the hierarchy whose root is `root`.
        pub fn cgroup_of(&mut self, root: u64, level: u32, id: u64, parent: Option<u64>) -> u64 {
            let k = kernel().off;
            let cg = self.m.alloc(64);
            self.m.put_u64(cg + kernel().links.unwrap().cgroup_root as u64, root);
            let kn = self.m.alloc(16);
            self.m.put_u32(cg + k.cgroup_level as u64, level);
            self.m.put_u64(cg + k.cgroup_kn as u64, kn);
            self.m.put_u64(kn + k.kn_id as u64, id);
            // Its own state is its first member here, and names it.
            self.m.put_u64(cg + k.css_cgroup as u64, cg);
            if let Some(p) = parent {
                self.m.put_u64(cg + k.cgroup_parent as u64, p);
            }
            cg
        }

        /// A task whose thread group started `start` ticks after boot,
        /// running the program at `exe` (device, inode).
        pub fn task(&mut self, nr: u32, start: u64, exe: Option<(u32, u64)>) -> u64 {
            let k = kernel().off;
            let t = self.m.alloc(128);
            self.m.put_u64(t + k.task_leader as u64, t);
            self.m.put_u64(t + k.task_start as u64, start * 10_000_000 + 4_000_000);
            self.m.put_u32(t + k.task_tgid as u64, nr);
            // Its thread group's live count: this one thread.
            let signal = self.m.alloc(16);
            self.m.put_u32(signal + k.signal_live as u64, 1);
            self.m.put_u64(t + k.task_signal as u64, signal);
            if let Some((dev, ino)) = exe {
                let (mm, file, inode, sb) = (self.m.alloc(32), self.m.alloc(64), self.m.alloc(128), self.m.alloc(32));
                self.m.put_u64(t + k.task_mm as u64, mm);
                self.m.put_u64(mm + k.mm_exe as u64, file);
                self.m.put_u64(file + k.file_inode as u64, inode);
                self.m.put_u64(inode + k.inode_ino as u64, ino);
                self.m.put_u64(inode + k.inode_sb as u64, sb);
                self.m.put_u32(sb + k.sb_dev as u64, dev);
            }
            self.tasks.insert(nr, t);
            self.in_cset(t, self.outside_cset);
            t
        }

        /// The calling task's cgroup.
        pub fn caller_in(&mut self, cg: u64) {
            self.in_cgroup(self.current, cg);
        }

        /// The calling task.
        pub fn current_task(&self) -> u64 {
            self.current
        }

        /// The calling task in no cgroup of Guard's, outside every session.
        pub fn caller_out(&mut self) {
            self.cgroups.remove(&self.current);
            self.in_cset(self.current, self.outside_cset);
        }

        pub fn in_cgroup(&mut self, task: u64, cg: u64) {
            self.cgroups.insert(task, cg);
            let cset = self.cset(&[self.elsewhere, cg]);
            self.in_cset(task, cset);
        }

        /// A Unix socket bound to `name`, listening, recorded as `peer`'s
        /// (its process's number, and whether that process still runs).
        pub fn unix_sock(&mut self, name: &[u8], peer: Option<(u32, bool)>, cookie: u64) -> u64 {
            let k = kernel().off;
            let sk = self.m.alloc(1024);
            self.m.put_u16(sk + k.sk_family as u64, AF_UNIX as u16);
            if !name.is_empty() {
                let addr = self.m.alloc(8 + name.len() + 3);
                self.m.put_u32(addr + k.unix_len as u64, (2 + name.len() + 1) as u32);
                self.m.write(addr + k.unix_path as u64, name);
                self.m.put_u64(sk + k.unix_addr as u64, addr);
            }
            if let Some((nr, alive)) = peer {
                let pid = self.m.alloc(128);
                self.m.put_u32(pid + k.pid_nr as u64, nr);
                if alive {
                    self.m.put_u64(pid + k.pid_tgid_first as u64, 0xffff_8000_0000_1000);
                }
                self.m.put_u64(sk + k.sk_peer_pid as u64, pid);
            }
            self.cookies.insert(sk, cookie);
            sk
        }

        /// `sk`'s own `unix_sock.peer`, the other end of a connected Unix
        /// stream socket, `peer_sk`.
        pub fn unix_peer_of(&mut self, sk: u64, peer_sk: u64) {
            let k = kernel().off;
            self.m.put_u64(sk + k.unix_peer as u64, peer_sk);
        }

        /// The cookie of the socket, or context, at `at`.
        pub fn cookie(&mut self, at: u64, cookie: u64) {
            self.cookies.insert(at, cookie);
        }

        /// A struct socket holding `sk`, of `kind`.
        pub fn socket(&mut self, sk: u64, kind: u16) -> u64 {
            let k = kernel().off;
            let s = self.m.alloc(64);
            self.m.put_u64(s + k.socket_sk as u64, sk);
            self.m.put_u16(s + k.socket_type as u64, kind);
            s
        }

        /// Program arguments, as a tracing program's context holds them.
        pub fn args(&mut self, a: &[u64]) -> u64 {
            let ctx = self.m.alloc(8 * a.len() + 8);
            for (i, v) in a.iter().enumerate() {
                self.m.put_u64(ctx + 8 * i as u64, *v);
            }
            ctx
        }

        pub fn named(&mut self, name: &[u8], rule: u32, verdict: Verdict) {
            let mut key = [0u8; 112];
            key[..name.len()].copy_from_slice(name);
            self.m.insert(fds().names, &key, &record::code(rule, verdict).to_le_bytes());
        }

        pub fn program(&mut self, dev: u32, ino: u64, p: record::Program) {
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&dev.to_le_bytes());
            key[8..].copy_from_slice(&ino.to_le_bytes());
            self.m.insert(fds().programs, &key, &(p as u32).to_le_bytes());
        }

        /// A process a window holds, with its start, at depth 1 in a session
        /// whose cgroup is not made yet.
        pub fn window(&mut self, tgid: u32, start: u64) {
            self.window_in(tgid, start, 0, 1, 0);
        }

        /// A process a window holds, with its start, in the session whose
        /// cgroup is identified `session`, at `depth`, with `flags`.
        pub fn window_in(&mut self, tgid: u32, start: u64, session: u64, depth: u32, flags: u32) {
            let mut v = [0u8; crate::outside::reads::WINDOW_SIZE];
            v[..8].copy_from_slice(&start.to_le_bytes());
            v[8..16].copy_from_slice(&session.to_le_bytes());
            v[16..20].copy_from_slice(&depth.to_le_bytes());
            v[20..].copy_from_slice(&flags.to_le_bytes());
            self.m.insert(fds().window, &tgid.to_le_bytes(), &v);
        }

        pub fn port(&mut self, p: u16) {
            let mut key = [0u8; 4];
            key[..2].copy_from_slice(&p.to_be_bytes());
            self.m.insert(fds().ports, &key, &1u32.to_le_bytes());
        }

        pub fn local(&mut self, a: IpAddr) {
            let key = match a {
                IpAddr::V4(v) => v.to_ipv6_mapped().octets(),
                IpAddr::V6(v) => v.octets(),
            };
            self.m.insert(fds().addrs, &key, &1u32.to_le_bytes());
        }

        /// Run `p` with `ctx` in R1: its return value, as signed.
        pub fn run(&mut self, p: Prog, ctx: u64) -> i64 {
            let mut k = kernel();
            if self.observe {
                k.refuse = Verdict::WouldRefuse;
            }
            k.bus = self.bus;
            // As the daemon makes them from the two settings, each program
            // its own; a program that is off is not run.
            crate::outside::load::reach_plan(self.signals, self.attach, self.observe).apply(&mut k);
            k.guard_files = crate::outside::load::reach_verdict(self.guard_files, self.observe).unwrap_or(Verdict::Told);
            k.guard_signals = crate::outside::load::reach_verdict(self.guard_signals, self.observe).unwrap_or(Verdict::Told);
            crate::outside::load::evade_plan(self.exec_by_fd, policy::footholds::Setting::Told, self.observe).apply(&mut k);
            k.module_loads = crate::outside::load::reach_verdict(self.module_loads, self.observe).unwrap_or(Verdict::Told);
            crate::outside::load::trace_plan(self.trace_programs, self.observe).apply(&mut k);
            crate::outside::load::device_plan(self.device_capture, self.device_raw, self.observe).apply(&mut k);
            k.dev_raw_majors.clone_from(&self.dev_raw_majors);
            k.lsm_form = self.lsm;
            k.root_sockets = self.root_sockets;
            k.root_all = self.root_all;
            k.kept = self.kept;
            let code = build(p, &k, &fds()).expect("assembled");
            let (current, pid_tgid, uid, now_ns, ring_full) = (self.current, self.pid_tgid, self.uid, self.now_ns, self.ring_full);
            let (cgroups, tasks, cookies, kctx, files) = (self.cgroups.clone(), self.tasks.clone(), self.cookies.clone(), self.kctx.clone(), self.files.clone());
            let held = Rc::clone(&self.held);
            let rewritten = Rc::clone(&self.rewritten);
            let mut helpers: HashMap<i32, Call<'_>> = HashMap::new();
            helpers.insert(k.helper.get_current_task_btf, Box::new(move |_, _| current));
            helpers.insert(k.helper.get_current_pid_tgid, Box::new(move |_, _| pid_tgid));
            helpers.insert(k.helper.get_current_uid_gid, Box::new(move |_, _| (1000 << 32) | uid));
            helpers.insert(k.helper.ktime_get_ns, Box::new(move |_, _| now_ns));
            helpers.insert(k.helper.map_lookup_elem, Box::new(|m, a| m.map_helper("lookup", a[0], a[1], 0)));
            helpers.insert(k.helper.map_update_elem, Box::new(|m, a| m.map_helper("update", a[0], a[1], a[2])));
            helpers.insert(k.helper.map_delete_elem, Box::new(|m, a| m.map_helper("delete", a[0], a[1], 0)));
            helpers.insert(
                k.helper.ringbuf_output,
                Box::new(move |m, a| {
                    if ring_full {
                        return (-28i64) as u64;
                    }
                    let fd = Machine::map_of(a[0]).expect("the events map");
                    let data = m.read(a[1], a[2] as usize);
                    m.maps.get_mut(&fd).unwrap().out.push(data);
                    0
                }),
            );
            let reads = Rc::clone(&self.probe_reads);
            let (heads, walks) = (self.link_heads.clone(), Rc::clone(&self.cgroup_asks));
            helpers.insert(
                k.helper.probe_read_kernel,
                Box::new(move |m, a| {
                    *reads.borrow_mut() += 1;
                    if heads.contains(&a[2]) {
                        *walks.borrow_mut() += 1;
                    }
                    assert!(a[1] <= 112, "a read of {} bytes", a[1]);
                    // As the kernel's: an address no region holds faults,
                    // the destination zeroed.
                    let data = m.program_read(a[2], a[1] as usize);
                    m.write(a[0], &data);
                    if m.mapped(a[2]) { 0 } else { (-14i64) as u64 }
                }),
            );
            let fam = k.off.sk_family;
            helpers.insert(
                k.helper.skc_to_unix_sock,
                Box::new(move |m, a| {
                    let f = m.read(a[0] + fam as u64, 2);
                    if a[0] != 0 && u16::from_le_bytes([f[0], f[1]]) == AF_UNIX as u16 { a[0] } else { 0 }
                }),
            );
            if let Ok(s) = k.sent {
                let proto = k.net.as_ref().map_or(0, |n| n.sk_protocol);
                helpers.insert(
                    s.skc_to_tcp_sock,
                    Box::new(move |m, a| {
                        let p = m.read(a[0] + proto as u64, 2);
                        if a[0] != 0 && p == [6, 0] { a[0] } else { 0 }
                    }),
                );
            }
            helpers.insert(k.helper.get_socket_cookie, Box::new(move |_, a| *cookies.get(&a[0]).expect("a socket with a cookie")));
            helpers.insert(k.helper.sock_from_file, Box::new(move |_, a| files.get(&a[0]).copied().unwrap_or(0)));
            helpers.insert(k.helper.get_func_arg, get_func_arg_model(TASK_KILL_ARGS));
            let mut kfuncs: HashMap<i32, Call<'_>> = HashMap::new();
            let h1 = Rc::clone(&held);
            let asks = Rc::clone(&self.cgroup_asks);
            kfuncs.insert(
                k.kfunc.task_get_cgroup1,
                Box::new(move |_, a| {
                    *asks.borrow_mut() += 1;
                    assert_eq!(a[1], 61, "Guard's hierarchy");
                    match cgroups.get(&a[0]) {
                        Some(c) => {
                            *h1.borrow_mut() += 1;
                            *c
                        }
                        None => 0,
                    }
                }),
            );
            let h2 = Rc::clone(&held);
            kfuncs.insert(
                k.kfunc.cgroup_release,
                Box::new(move |_, _| {
                    *h2.borrow_mut() -= 1;
                    0
                }),
            );
            let h3 = Rc::clone(&held);
            kfuncs.insert(
                k.kfunc.task_from_pid,
                Box::new(move |_, a| match tasks.get(&(a[0] as u32)) {
                    Some(t) => {
                        *h3.borrow_mut() += 1;
                        *t
                    }
                    None => 0,
                }),
            );
            let h4 = Rc::clone(&held);
            kfuncs.insert(
                k.kfunc.task_release,
                Box::new(move |_, _| {
                    *h4.borrow_mut() -= 1;
                    0
                }),
            );
            kfuncs.insert(k.kfunc.rdonly_cast, Box::new(|_, a| a[0]));
            kfuncs.insert(k.kfunc.cast_to_kern_ctx, Box::new(move |_, a| *kctx.get(&a[0]).expect("a context")));
            let (uaddr, ulen) = (k.off.kern_uaddr as u64, k.off.kern_uaddrlen as u64);
            kfuncs.insert(
                k.kfunc.sock_addr_set_sun_path,
                Box::new(move |m, a| {
                    let path = m.read(a[1], a[2] as usize);
                    let sa = u64::from_le_bytes(m.read(a[0] + uaddr, 8).try_into().unwrap());
                    m.write(sa + 2, &path);
                    m.put_u32(a[0] + ulen, 2 + a[2] as u32);
                    *rewritten.borrow_mut() = Some(path);
                    0
                }),
            );
            let ran = vm::run(&code, &mut self.m, ctx, &mut helpers, &mut kfuncs).expect("the program runs");
            assert_eq!(*self.held.borrow(), 0, "every task and cgroup held was let go");
            self.steps = ran.steps;
            ran.r0 as i64
        }

        pub fn records(&mut self) -> Vec<record::Event> {
            self.raw_records().iter().map(|b| record::parse(b).expect("a record")).collect()
        }

        /// The records as the ring gives them, bytes.
        pub fn raw_records(&mut self) -> Vec<Vec<u8>> {
            std::mem::take(&mut self.m.maps.get_mut(&fds().events).unwrap().out)
        }

        /// The exposed program's records, from its ring buffer of its own.
        pub fn listens(&mut self) -> Vec<crate::outside::listens::Listen> {
            let out = std::mem::take(&mut self.m.maps.get_mut(&fds().listens).unwrap().out);
            out.iter().map(|b| crate::outside::listens::parse(b).expect("a listen's record")).collect()
        }

        /// What sessions' connections sent, from its ring buffer of its own.
        pub fn amounts(&mut self) -> Vec<crate::outside::sent::Sent> {
            let out = std::mem::take(&mut self.m.maps.get_mut(&fds().netsent).unwrap().out);
            out.iter().map(|b| crate::outside::sent::parse(b).expect("what a connection sent")).collect()
        }

        /// The listens the exposed program had no room for, this CPU's.
        pub fn listens_lost(&mut self) -> u64 {
            let v = self.m.lookup(fds().listlost, &0u32.to_le_bytes()).expect("its one entry");
            u64::from_le_bytes(v[..8].try_into().unwrap())
        }

        /// A struct socket holding an Internet socket of `family`, bound to
        /// `local`, in the network namespace whose inode is `net`, with its
        /// cookie.
        pub fn inet_sock(&mut self, family: i32, local: std::net::SocketAddr, net: u32, cookie: u64) -> u64 {
            let (k, l) = (kernel().off, kernel().listen.unwrap());
            let sk = self.m.alloc(1024);
            self.m.put_u16(sk + k.sk_family as u64, family as u16);
            self.m.put_u16(sk + l.skc_num as u64, local.port());
            match local.ip() {
                IpAddr::V4(v4) => self.m.write(sk + l.skc_rcv_saddr as u64, &v4.octets()),
                IpAddr::V6(v6) => self.m.write(sk + l.skc_v6_rcv_saddr as u64, &v6.octets()),
            }
            let ns = self.m.alloc(256);
            self.m.put_u32(ns + l.net_inum as u64, net);
            self.m.put_u64(sk + l.skc_net as u64, ns);
            self.cookies.insert(sk, cookie);
            self.socket(sk, 1)
        }

        /// The struct socket `sock`, made by [`World::inet_sock`], given the
        /// type `kind` and its sock the state `state`.
        pub fn sock_is(&mut self, sock: u64, kind: u16, state: u8) {
            let (k, l) = (kernel().off, kernel().listen.unwrap());
            let sk = u64::from_le_bytes(self.m.read(sock + k.socket_sk as u64, 8).try_into().unwrap());
            self.m.put_u16(sock + k.socket_type as u64, kind);
            self.m.write(sk + l.skc_state as u64, &[state]);
        }

        /// A fake `struct file` standing for `sock`, as `bpf_sock_from_file`
        /// would resolve one received over a Unix socket or taken with
        /// `pidfd_getfd`: a bare address, never read by the interpreter
        /// itself, only looked up by its own table.
        pub fn file_of(&mut self, sock: u64) -> u64 {
            let file = self.m.alloc(8);
            self.files.insert(file, sock);
            file
        }

        /// A stream connection from the caller to `listener`.
        pub fn connect(&mut self, listener: u64) -> i64 {
            let ctx = self.args(&[0x1, listener, 0x2]);
            self.run(Prog::Stream, ctx)
        }

        /// An inode numbered `ino` on the device `dev`, of `mode`.
        pub fn inode(&mut self, dev: u32, ino: u64, mode: u16) -> u64 {
            let k = kernel().off;
            let p = kernel().place.unwrap();
            let (inode, sb) = (self.m.alloc(128), self.m.alloc(32));
            self.m.put_u64(inode + k.inode_ino as u64, ino);
            self.m.put_u64(inode + k.inode_sb as u64, sb);
            self.m.put_u32(sb + k.sb_dev as u64, dev);
            self.m.put_u16(inode + p.inode_mode as u64, mode);
            inode
        }

        /// A name, `name`, for `inode` or for none yet, in the folder whose
        /// name is `parent`, or the root of its file system, its own parent.
        pub fn dentry(&mut self, name: &[u8], inode: Option<u64>, parent: Option<u64>) -> u64 {
            let p = kernel().place.unwrap();
            let d = self.m.alloc(192);
            let text = self.m.alloc(name.len() + 1);
            self.m.write(text, name);
            self.m.put_u32(d + p.dentry_name_len as u64, name.len() as u32);
            self.m.put_u64(d + p.dentry_name as u64, text);
            self.m.put_u64(d + p.dentry_inode as u64, inode.unwrap_or(0));
            self.m.put_u64(d + p.dentry_parent as u64, parent.unwrap_or(d));
            d
        }

        /// The key of a kept file or folder.
        pub fn place_key(dev: u32, ino: u64) -> [u8; 16] {
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&dev.to_le_bytes());
            key[8..].copy_from_slice(&ino.to_le_bytes());
            key
        }

        /// A file or folder kept as the start keeps one, for no inode in
        /// particular, or as the made program does, for `inode`.
        pub fn keep(&mut self, map: i32, dev: u32, ino: u64, inode: u64) {
            self.m.insert(map, &World::place_key(dev, ino), &inode.to_le_bytes());
        }

        pub fn kept(&mut self, map: i32, dev: u32, ino: u64) -> Option<u64> {
            self.m.lookup(map, &World::place_key(dev, ino)).map(|v| u64::from_le_bytes(v.try_into().unwrap()))
        }

        /// A home folder, by its device and inode, in the homes map.
        pub fn home(&mut self, dev: u32, ino: u64) {
            self.m.insert(fds().homes, &World::place_key(dev, ino), &1u32.to_le_bytes());
        }

        /// R-022's names table, from the policy, as the daemon writes it.
        pub fn read_names(&mut self) {
            for (k, v) in crate::outside::reads::table(&policy::reads::NAMES_ON_LINUX).expect("a table") {
                self.m.insert(fds().readnames, &k, &v);
            }
        }

        /// The pending map's entry for the process `tgid`: its start, in
        /// clock ticks as [`World::task`] takes it and `/proc` gives it, and
        /// its stamp.
        pub fn pending(&mut self, tgid: u32, start: u64, stamp: u64) {
            let mut v = [0u8; PENDING_SIZE];
            v[..8].copy_from_slice(&start.to_le_bytes());
            v[8..].copy_from_slice(&stamp.to_le_bytes());
            self.m.insert(fds().pending, &tgid.to_le_bytes(), &v);
        }

        /// Another thread of `leader`'s group, its live count one more.
        pub fn thread_of(&mut self, leader: u64) -> u64 {
            let k = kernel().off;
            let t = self.m.alloc(128);
            for (off, n) in [(k.task_leader, 8), (k.task_start, 8), (k.task_tgid, 4), (k.task_signal, 8)] {
                let v = self.m.read(leader + off as u64, n);
                self.m.write(t + off as u64, &v);
            }
            self.m.put_u64(t + k.task_leader as u64, leader);
            self.in_cset(t, self.outside_cset);
            let signal = u64::from_le_bytes(self.m.read(leader + k.task_signal as u64, 8).try_into().unwrap());
            let live = u32::from_le_bytes(self.m.read(signal + k.signal_live as u64, 4).try_into().unwrap());
            self.m.put_u32(signal + k.signal_live as u64, live + 1);
            t
        }

        /// The thread `task` ends: its group's live count one less, as
        /// `do_exit` makes it, then `proc_exit_connector(task)`'s exit.
        pub fn thread_ends(&mut self, task: u64) {
            let k = kernel().off;
            let signal = u64::from_le_bytes(self.m.read(task + k.task_signal as u64, 8).try_into().unwrap());
            let live = u32::from_le_bytes(self.m.read(signal + k.signal_live as u64, 4).try_into().unwrap());
            self.m.put_u32(signal + k.signal_live as u64, live - 1);
            let ctx = self.args(&[task]);
            assert_eq!(self.run(Prog::Exited, ctx), 0);
        }

        /// The lineage map: lineage applied before `applied`, said at
        /// `said`.
        pub fn lineage(&mut self, applied: u64, said: u64) {
            let v = crate::outside::keep::lineage_value(applied, said);
            self.m.insert(fds().lineage, &0u32.to_le_bytes(), &v);
        }

        /// The sessions map's entry for the cgroup `id`, with `flags`.
        pub fn session(&mut self, id: u64, flags: u32) {
            let mut v = [0u8; crate::outside::reads::SESSION_SIZE];
            v[..4].copy_from_slice(&flags.to_le_bytes());
            self.m.insert(fds().sessions, &id.to_le_bytes(), &v);
        }

        /// The sessions map's entry for the cgroup `id`, with `flags`, held
        /// inside the session whose cgroup is identified `outer`.
        pub fn session_in(&mut self, id: u64, flags: u32, outer: u64) {
            let mut v = [0u8; crate::outside::reads::SESSION_SIZE];
            v[..4].copy_from_slice(&flags.to_le_bytes());
            v[8..16].copy_from_slice(&outer.to_le_bytes());
            self.m.insert(fds().sessions, &id.to_le_bytes(), &v);
        }

        /// An inode on an ext4 file system on the device `dev`: ext4's
        /// inode info around it, with its birth `born_ns`, as wall-clock
        /// time, and its generation; its superblock's type named `ext4`.
        pub fn ext4(&mut self, dev: u32, ino: u64, mode: u16, born_ns: u64, generation: u32) -> u64 {
            let k = kernel();
            let (off, p, b) = (k.off, k.place.unwrap(), k.bulk.unwrap());
            let birth = b.birth.unwrap();
            let info = self.m.alloc(512);
            let inode = info + birth.vfs_inode as u64;
            self.m.put_u64(info + birth.crtime_sec as u64, born_ns / 1_000_000_000);
            self.m.put_u64(info + birth.crtime_nsec as u64, born_ns % 1_000_000_000);
            let sb = match self.sbs.get(&dev) {
                Some(sb) => *sb,
                None => {
                    let (sb, fstype, name) = (self.m.alloc(64), self.m.alloc(32), self.m.alloc(8));
                    self.m.write(name, b"ext4\0");
                    self.m.put_u64(fstype + b.fs_name as u64, name);
                    self.m.put_u64(sb + b.sb_type as u64, fstype);
                    self.m.put_u32(sb + off.sb_dev as u64, dev);
                    self.sbs.insert(dev, sb);
                    sb
                }
            };
            self.m.put_u64(inode + off.inode_ino as u64, ino);
            self.m.put_u64(inode + off.inode_sb as u64, sb);
            self.m.put_u16(inode + p.inode_mode as u64, mode);
            self.m.put_u32(inode + b.inode_gen as u64, generation);
            inode
        }

        /// The sessions map's entry for an outermost session's cgroup `id`,
        /// given the slot `slot`, claimed for it, and counted from `start`,
        /// with every change counting where `every`; or not counted.
        pub fn outermost(&mut self, id: u64, slot: u32, counted: Option<(u64, bool)>) {
            let base = crate::outside::reads::session_entry("/claude_code.4242.500", None);
            self.m.insert(fds().sessions, &id.to_le_bytes(), &crate::outside::bulk::with_count(base, slot, counted));
            let mut v = vec![0u8; crate::outside::bulk::SLOT_SIZE];
            v[..8].copy_from_slice(&id.to_le_bytes());
            self.m.insert(fds().counters, &slot.to_le_bytes(), &v);
        }

        /// The slot `slot`'s words.
        pub fn slot(&mut self, slot: u32) -> Vec<u64> {
            let v = self.m.lookup(fds().counters, &slot.to_le_bytes()).expect("a slot");
            v.as_chunks::<8>().0.iter().map(|c| u64::from_le_bytes(*c)).collect()
        }

        /// The changes the slot `slot` holds, in all its buckets.
        pub fn counted(&mut self, slot: u32) -> u64 {
            let w = self.slot(slot);
            w[crate::outside::bulk::BUCKET0..].iter().map(|b| b & 0xffff_ffff).sum()
        }

        /// The project folder `dev` and `ino` of the outermost session `id`.
        pub fn project(&mut self, id: u64, dev: u32, ino: u64) {
            self.m.insert(fds().projects, &crate::outside::bulk::project_key(id, dev, ino), &1u32.to_le_bytes());
        }

        /// The generated folders' names, as the daemon writes them.
        pub fn generated(&mut self) {
            for k in crate::outside::bulk::generated() {
                self.m.insert(fds().genames, &k, &1u32.to_le_bytes());
            }
        }

        /// A build folder `dev` and `ino` the daemon judged.
        pub fn build(&mut self, dev: u32, ino: u64, judged: u32, generation: u32) {
            let mut v = [0u8; crate::outside::bulk::BUILDS_VALUE];
            v[..4].copy_from_slice(&judged.to_le_bytes());
            v[4..].copy_from_slice(&generation.to_le_bytes());
            self.m.insert(fds().builds, &World::place_key(dev, ino), &v);
        }

        /// The outermost session `id`'s making, in its entry, on the
        /// monotonic clock.
        pub fn made(&mut self, id: u64, made_ns: u64) {
            let e = self.m.lookup(fds().sessions, &id.to_le_bytes()).expect("an entry");
            let mut e: [u8; crate::outside::reads::SESSION_SIZE] = e.try_into().unwrap();
            e = crate::outside::bulk::with_made(e, made_ns);
            self.m.insert(fds().sessions, &id.to_le_bytes(), &e);
        }

        /// A moved mark of the folder `dev` and `ino`, of `generation`, made
        /// by the outermost session `by` at `at`.
        pub fn mark(&mut self, dev: u32, ino: u64, generation: u32, by: u64, at: u64) {
            let mut v = [0u8; crate::outside::bulk::MOVED_VALUE];
            v[crate::outside::bulk::MOVED_BY..crate::outside::bulk::MOVED_BY + 8].copy_from_slice(&by.to_le_bytes());
            v[crate::outside::bulk::MOVED_GEN..crate::outside::bulk::MOVED_GEN + 4].copy_from_slice(&generation.to_le_bytes());
            v[crate::outside::bulk::MOVED_AT..crate::outside::bulk::MOVED_AT + 8].copy_from_slice(&at.to_le_bytes());
            self.m.insert(fds().moved, &World::place_key(dev, ino), &v);
        }

        /// When the moved map's entry for the folder `dev` and `ino` was made.
        pub fn marked_at(&mut self, dev: u32, ino: u64) -> Option<u64> {
            let v = self.m.lookup(fds().moved, &World::place_key(dev, ino))?;
            Some(u64::from_le_bytes(v[crate::outside::bulk::MOVED_AT..crate::outside::bulk::MOVED_AT + 8].try_into().unwrap()))
        }

        /// The moved map's entry for the folder `dev` and `ino`.
        pub fn moved(&mut self, dev: u32, ino: u64) -> Option<(u64, u32)> {
            let v = self.m.lookup(fds().moved, &World::place_key(dev, ino))?;
            Some((u64::from_le_bytes(v[..8].try_into().unwrap()), u32::from_le_bytes(v[8..12].try_into().unwrap())))
        }

        /// `security_inode_unlink(dir, dentry)`.
        pub fn rm(&mut self, dentry: u64) -> i64 {
            let ctx = self.args(&[0x1, dentry]);
            self.run(Prog::BulkRm, ctx)
        }

        /// `security_inode_rename(old_dir, old, new_dir, new, 0)`.
        pub fn mv(&mut self, old: u64, new: u64) -> i64 {
            let ctx = self.args(&[0x1, old, 0x2, new, 0]);
            self.run(Prog::BulkMv, ctx)
        }

        /// `security_inode_rename(old_dir, old, new_dir, new,
        /// RENAME_EXCHANGE)`, as a tracing program sees it.
        pub fn exchange(&mut self, old: u64, new: u64) -> i64 {
            let ctx = self.args(&[0x1, old, 0x2, new, 2]);
            self.run(Prog::BulkMv, ctx)
        }

        /// `security_inode_link(old, dir, new)`.
        pub fn ln(&mut self, old: u64, new: u64) -> i64 {
            let ctx = self.args(&[old, 0x2, new]);
            self.run(Prog::BulkLn, ctx)
        }

        /// `security_path_truncate(path)`.
        pub fn trunc(&mut self, dentry: u64) -> i64 {
            let path = self.m.alloc(16);
            self.m.put_u64(path + kernel().bulk.unwrap().path_dentry as u64, dentry);
            let ctx = self.args(&[path]);
            self.run(Prog::BulkTrunc, ctx)
        }
    }

    /// Modes: a socket file's, a folder's and a plain file's.
    const SOCK: u16 = 0o140755;
    const DIR: u16 = 0o040700;
    const PLAIN: u16 = 0o100644;
    const RUN: u32 = 0x0000_0019;

    /// A tree on one file system: `/run/user/1000` its root, `gnupg` in it
    /// and the socket file `S.gpg-agent.ssh` in that, with its inodes.
    struct Tree {
        root: u64,
        gnupg: u64,
        gnupg_inode: u64,
        sock: u64,
        sock_inode: u64,
    }

    fn tree(w: &mut World) -> Tree {
        let root_inode = w.inode(RUN, 1, DIR);
        let root = w.dentry(b"/", Some(root_inode), None);
        let gnupg_inode = w.inode(RUN, 20, DIR);
        let gnupg = w.dentry(b"gnupg", Some(gnupg_inode), Some(root));
        let sock_inode = w.inode(RUN, 30, SOCK);
        let sock = w.dentry(b"S.gpg-agent.ssh", Some(sock_inode), Some(gnupg));
        Tree { root, gnupg, gnupg_inode, sock, sock_inode }
    }

    /// `vfs_mknod` returning `ret` for `dentry`, made with `mode`.
    fn made(w: &mut World, dentry: u64, mode: u64, ret: u64) -> i64 {
        let ctx = w.args(&[0x11, 0x12, dentry, mode, 0, ret]);
        w.run(Prog::Made, ctx)
    }

    /// The made program keeps a socket file made outside every session, by
    /// its device and inode, for that inode, and each folder above it up to
    /// its file system's root, which no one renames; a session's own, a
    /// failed making and a file of another kind are not kept.
    #[test]
    fn a_socket_file_made_outside_every_session_is_kept_with_the_folders_above_it() {
        let mut w = World::new();
        let t = tree(&mut w);
        let f = fds();
        // A mode and a return value whose high bits are not the argument's.
        assert_eq!(made(&mut w, t.sock, 0xdead_0000 | u64::from(SOCK), 0xffff_ffff_0000_0000), 0);
        assert_eq!(w.kept(f.files, RUN, 30), Some(t.sock_inode));
        assert_eq!(w.kept(f.folders, RUN, 20), Some(t.gnupg_inode));
        assert_eq!(w.kept(f.folders, RUN, 1), None, "the root, which is a mount's and its own parent");
        assert!(w.records().is_empty(), "a making is not told");
        let _ = t.root;

        let mut deep = World::new();
        let mut parent = None;
        for i in 0..(FOLDERS_UP as u64 + 4) {
            let inode = deep.inode(RUN, 100 + i, DIR);
            parent = Some(deep.dentry(b"d", Some(inode), parent));
        }
        let inode = deep.inode(RUN, 99, SOCK);
        let sock = deep.dentry(b"s", Some(inode), parent);
        assert_eq!(made(&mut deep, sock, u64::from(SOCK), 0), 0);
        let kept = (0..(FOLDERS_UP as u64 + 4)).filter(|i| deep.kept(f.folders, RUN, 100 + i).is_some()).count();
        assert_eq!(kept, FOLDERS_UP, "at most {FOLDERS_UP} folders up");

        for (mode, ret, why) in [(u64::from(SOCK), (-17i64) as u64, "not made"), (u64::from(PLAIN), 0, "a plain file"), (u64::from(DIR), 0, "a folder")] {
            let mut w = World::new();
            let t = tree(&mut w);
            assert_eq!(made(&mut w, t.sock, mode, ret), 0);
            assert_eq!((w.kept(f.files, RUN, 30), w.kept(f.folders, RUN, 20)), (None, None), "{why}");
        }
        let mut w = session_world();
        let t = tree(&mut w);
        assert_eq!(made(&mut w, t.sock, u64::from(SOCK), 0), 0);
        assert_eq!((w.kept(f.files, RUN, 30), w.kept(f.folders, RUN, 20)), (None, None), "a session's own");
    }

    /// A socket file its own listener removes as it ends, from outside
    /// every session, leaves its place vacant, kept by its folder and name:
    /// a session may not make a socket, a symbolic link or a hard link
    /// there, nor rename one into it, until a process outside every session
    /// binds there again. Another name, another folder given the same number,
    /// and a plain file are let through.
    #[test]
    fn a_place_its_own_listener_left_is_kept_from_a_session() {
        let f = fds();
        let mut w = World::new();
        let t = tree(&mut w);
        w.keep(f.files, RUN, 30, t.sock_inode);
        // The developer's agent removes its socket as it ends.
        let ctx = w.args(&[t.gnupg_inode, t.sock]);
        assert_eq!(w.run(Prog::Unlink, ctx), 0, "outside every session");
        assert!(w.m.maps[&f.vacant].entries.len() == 1, "the place left vacant");
        // A session's attempts to take it.
        let cg = w.cgroup(1, 0x51, None);
        w.caller_in(cg);
        let fresh = w.dentry(b"S.gpg-agent.ssh", None, Some(t.gnupg));
        let make = |w: &mut World, prog: Prog, args: &[u64]| {
            let ctx = w.args(args);
            w.run(prog, ctx)
        };
        assert_eq!(make(&mut w, Prog::Mknod, &[t.gnupg_inode, fresh, u64::from(SOCK), 0]), -i64::from(EPERM), "a socket bound there");
        let r = w.records();
        assert_eq!((r[0].kind, r[0].target.clone()), (Kind::Make, record::Target::Place { dev: RUN, ino: 20, over: false, folder: false, vacant: true, up: 0, source: b"S.gpg-agent.ssh".to_vec(), destination: Vec::new() }));
        assert_eq!(make(&mut w, Prog::Mknod, &[t.gnupg_inode, fresh, u64::from(PLAIN), 0]), 0, "a plain file, which no one connects to");
        assert_eq!(make(&mut w, Prog::Symlink, &[t.gnupg_inode, fresh, 0x99]), -i64::from(EPERM), "a symbolic link there");
        let mine_inode = w.inode(RUN, 77, SOCK);
        let mine = w.dentry(b"mine.sock", Some(mine_inode), Some(t.root));
        assert_eq!(make(&mut w, Prog::Hardlink, &[mine, t.gnupg_inode, fresh]), -i64::from(EPERM), "a hard link to its own socket there");
        let ctx = w.args(&[0x11, mine, t.gnupg_inode, fresh, 0]);
        assert_eq!(w.run(Prog::Rename, ctx), -1, "its own socket renamed into it");
        let r = w.records();
        assert_eq!(r.len(), 3);
        assert!(matches!(&r[2].target, record::Target::Place { vacant: true, over: true, .. }), "{:?}", r[2].target);
        let other = w.dentry(b"other.sock", None, Some(t.gnupg));
        assert_eq!(make(&mut w, Prog::Mknod, &[t.gnupg_inode, other, u64::from(SOCK), 0]), 0, "another name");
        let reused = w.inode(RUN, 20, DIR);
        assert_eq!(make(&mut w, Prog::Mknod, &[reused, fresh, u64::from(SOCK), 0]), 0, "a folder given the number since");
        // The developer's agent binds there again: no longer vacant.
        let mut out = World::new();
        let t = tree(&mut out);
        out.keep(f.files, RUN, 30, t.sock_inode);
        let ctx = out.args(&[t.gnupg_inode, t.sock]);
        assert_eq!(out.run(Prog::Unlink, ctx), 0);
        let again_inode = out.inode(RUN, 31, SOCK);
        let again = out.dentry(b"S.gpg-agent.ssh", Some(again_inode), Some(t.gnupg));
        let ctx = out.args(&[0x11, t.gnupg_inode, again, u64::from(SOCK), 0, 0]);
        assert_eq!(out.run(Prog::Made, ctx), 0);
        assert!(out.m.maps[&f.vacant].entries.is_empty(), "taken again from outside");
        // A session's own removal leaves nothing vacant: it is refused.
        let mut s = session_world();
        let t = tree(&mut s);
        s.keep(f.files, RUN, 30, t.sock_inode);
        let ctx = s.args(&[t.gnupg_inode, t.sock]);
        assert_eq!(s.run(Prog::Unlink, ctx), -i64::from(EPERM));
        assert!(s.m.maps[&f.vacant].entries.is_empty());
    }

    /// A socket file the made program cannot keep, its map full, is
    /// counted, so that the daemon says so loudly; so is a folder.
    #[test]
    fn a_full_place_map_is_counted() {
        let mut w = World::new();
        let t = tree(&mut w);
        let f = fds();
        w.keep(f.files, RUN, 999, 0);
        w.keep(f.folders, RUN, 998, 0);
        w.m.maps.get_mut(&f.files).unwrap().max = Some(1);
        w.m.maps.get_mut(&f.folders).unwrap().max = Some(1);
        assert_eq!(made(&mut w, t.sock, u64::from(SOCK), 0), 0);
        assert_eq!((w.kept(f.files, RUN, 30), w.kept(f.folders, RUN, 20)), (None, None));
        assert_eq!(count(&mut w, KEPT_FULL), 2, "the file and its folder");
    }

    /// The free program takes a kept entry away with the inode it was kept
    /// for, and one the start kept for no inode in particular, but never one
    /// kept since for another inode given the same number.
    #[test]
    fn a_kept_entry_ends_with_its_inode() {
        let f = fds();
        let gone = |w: &mut World, inode: u64| {
            let ctx = w.args(&[inode]);
            assert_eq!(w.run(Prog::Gone, ctx), 0);
        };
        let mut w = World::new();
        let sock = w.inode(RUN, 30, SOCK);
        let dir = w.inode(RUN, 20, DIR);
        w.keep(f.files, RUN, 30, sock);
        w.keep(f.folders, RUN, 20, 0);
        gone(&mut w, sock);
        gone(&mut w, dir);
        assert_eq!((w.kept(f.files, RUN, 30), w.kept(f.folders, RUN, 20)), (None, None));

        let mut w = World::new();
        let old = w.inode(RUN, 30, SOCK);
        let new = w.inode(RUN, 30, SOCK);
        w.keep(f.files, RUN, 30, new);
        gone(&mut w, old);
        assert_eq!(w.kept(f.files, RUN, 30), Some(new), "kept for the inode given the number since");
        let plain = w.inode(RUN, 40, PLAIN);
        w.keep(f.files, RUN, 40, 0);
        gone(&mut w, plain);
        assert_eq!(w.kept(f.files, RUN, 40), Some(0), "a plain file's end is not a socket file's");
        assert!(w.records().is_empty());
    }

    /// A folder held above a path closed to sessions, as the daemon puts it in
    /// the folders map for no inode in particular (`keep::ClosedHolds`), the
    /// runner's folder in its account's home: a session's renaming of it,
    /// renaming over it, exchange and removal refused, its folder's own end
    /// named; the runner's, outside every session, let through; a folder
    /// beside it not held, let through.
    #[test]
    fn a_folder_held_above_a_closed_path_is_kept_from_a_sessions_renaming() {
        let f = fds();
        let home = 0x0080_0003;
        let world = |w: &mut World| {
            let root_inode = w.inode(home, 2, DIR);
            let root = w.dentry(b"/", Some(root_inode), None);
            let runner = w.inode(home, 300, DIR);
            let runner = w.dentry(b"actions-runner", Some(runner), Some(root));
            let mine = w.inode(home, 301, DIR);
            let mine = w.dentry(b"mine", Some(mine), Some(root));
            let free = w.dentry(b"actions-runner.old", None, Some(root));
            w.keep(f.folders, home, 300, 0);
            (root, runner, mine, free)
        };
        let mut w = session_world();
        let (_, runner, mine, free) = world(&mut w);
        assert_eq!(rename(&mut w, runner, free), -i64::from(EPERM), "renamed away");
        let r = w.records();
        assert_eq!((r[0].kind, r[0].rule, r[0].verdict), (Kind::Rename, R_OTHER_APP, Verdict::Refused), "named R-026 by the daemon, by the folder held");
        assert_eq!(r[0].target, record::Target::Place { dev: home, ino: 300, over: false, folder: true, vacant: false, up: 0, source: b"actions-runner".to_vec(), destination: b"actions-runner.old".to_vec() });
        assert_eq!(rename(&mut w, mine, runner), -i64::from(EPERM), "renamed over, or exchanged");
        let ctx = w.args(&[0x11, runner]);
        assert_eq!(w.run(Prog::Rmdir, ctx), -i64::from(EPERM), "removed");
        assert_eq!(rename(&mut w, mine, free), 0, "a folder not held");
        let mut outside = World::new();
        let (_, runner, _, free) = world(&mut outside);
        assert_eq!(rename(&mut outside, runner, free), 0, "the runner's own, outside every session");
        assert!(outside.records().is_empty());
    }

    fn unlink(w: &mut World, dentry: u64) -> i64 {
        let ctx = w.args(&[0x11, dentry]);
        w.run(Prog::Unlink, ctx)
    }

    fn rename(w: &mut World, old: u64, new: u64) -> i64 {
        let ctx = w.args(&[0x11, old, 0x12, new, 0]);
        w.run(Prog::Rename, ctx)
    }

    /// A session's removal of a socket file kept is refused and told, with
    /// the file's device, inode and name, whatever name it is removed by; a
    /// process outside every session removes it, and a session removes a
    /// socket file not kept.
    #[test]
    fn a_session_is_refused_the_removal_of_a_socket_file_made_outside_it() {
        let f = fds();
        let mut w = session_world();
        let t = tree(&mut w);
        w.keep(f.files, RUN, 30, t.sock_inode);
        assert_eq!(unlink(&mut w, t.sock), -i64::from(EPERM));
        let r = w.records();
        assert_eq!(r.len(), 1);
        let e = &r[0];
        assert_eq!((e.kind, e.rule, e.verdict, e.pid, e.level, e.cgid), (Kind::Unlink, R_OTHER_APP, Verdict::Refused, 4242, 1, 0x51));
        assert_eq!(e.target, record::Target::Place { dev: RUN, ino: 30, over: false, folder: false, vacant: false, up: 0, source: b"S.gpg-agent.ssh".to_vec(), destination: Vec::new() });
        // Another name for the same file, a hard link's.
        let other = w.dentry(b"link", Some(t.sock_inode), Some(t.root));
        assert_eq!(unlink(&mut w, other), -i64::from(EPERM));
        // A name of 200 bytes, cut to the record's half.
        let long = w.dentry(&[b'n'; 200], Some(t.sock_inode), Some(t.root));
        assert_eq!(unlink(&mut w, long), -i64::from(EPERM));
        let r = w.records();
        let record::Target::Place { source, .. } = &r[1].target else { panic!("a place") };
        assert_eq!(source.len(), record::PLACE_NAME_LEN - 1);
        // A socket file not kept, and a plain file whose number is kept.
        let mine = w.inode(RUN, 31, SOCK);
        let mine = w.dentry(b"mine", Some(mine), Some(t.gnupg));
        assert_eq!(unlink(&mut w, mine), 0);
        let plain = w.inode(RUN, 30, PLAIN);
        let plain = w.dentry(b"plain", Some(plain), Some(t.gnupg));
        assert_eq!(unlink(&mut w, plain), 0, "only a socket file's number is looked for");
        assert!(w.records().is_empty());

        let mut outside = World::new();
        let t = tree(&mut outside);
        outside.keep(f.files, RUN, 30, t.sock_inode);
        assert_eq!(unlink(&mut outside, t.sock), 0, "outside every session");
        assert!(outside.records().is_empty());

        let mut observed = session_world();
        observed.observe = true;
        let t = tree(&mut observed);
        observed.keep(f.files, RUN, 30, 0);
        assert_eq!(unlink(&mut observed, t.sock), 0, "observe mode lets it through");
        assert_eq!(observed.records()[0].verdict, Verdict::WouldRefuse);
    }

    /// As LSM programs, `listen` and `mark` sit in a hook's modify-return
    /// chain, where an answer other than 0 refuses the call, so every way out
    /// of each is `r0 = 0` then `exit`, and no jump lands on an exit past that
    /// move.
    #[test]
    fn listen_and_mark_answer_nothing_but_zero() {
        let (k, f) = (kernel(), fds());
        for prog in [Prog::Listen, Prog::Mark, Prog::Exposed] {
            let insns = build(prog, &k, &f).unwrap();
            let is_exit = |i: &Insn| i.code == 0x95;
            let zero_r0 = |i: &Insn| i.code == 0xb7 && i.dst == R0 && i.imm == 0;
            let exits: Vec<usize> = (0..insns.len()).filter(|&n| is_exit(&insns[n])).collect();
            assert!(!exits.is_empty(), "{prog:?}");
            for &n in &exits {
                assert!(n > 0 && zero_r0(&insns[n - 1]), "{prog:?}: the exit at {n} after {:?}", insns.get(n.wrapping_sub(1)));
            }
            for (n, i) in insns.iter().enumerate() {
                let class = i.code & 0x07;
                if (class == 0x05 || class == 0x06) && i.code != 0x85 && i.code != 0x95 {
                    let to = n as i64 + 1 + i64::from(i.off);
                    assert!(!exits.contains(&(to as usize)), "{prog:?}: a jump at {n} lands on an exit");
                }
            }
        }
    }

    /// A session that puts a plain file at a place a socket made outside every
    /// session left, then exchanges it with a socket of its own, would put its
    /// socket there; the rename program tests both ends for a vacant place, so
    /// that exchange is refused in either form: as a tracing program on the
    /// function's one call, flags and all, and as an LSM program at each of
    /// the hook's two calls. A session's plain rename of its own file away
    /// from a vacant place is refused too, and the developer's let through.
    #[test]
    fn a_session_cannot_exchange_its_socket_into_a_vacant_place_in_either_form() {
        let f = fds();
        // The developer's agent removes its socket as it ends, leaving its
        // place vacant; a plain file is put there, and a socket elsewhere.
        let vacated = || {
            let mut w = World::new();
            let t = tree(&mut w);
            w.keep(f.files, RUN, 30, t.sock_inode);
            let ctx = w.args(&[t.gnupg_inode, t.sock]);
            assert_eq!(w.run(Prog::Unlink, ctx), 0);
            assert_eq!(w.m.maps[&f.vacant].entries.len(), 1, "its place left vacant");
            let (root_inode, mine_inode, plain_inode) = (w.inode(RUN, 1, DIR), w.inode(RUN, 77, SOCK), w.inode(RUN, 88, PLAIN));
            let placed = w.dentry(b"S.gpg-agent.ssh", Some(plain_inode), Some(t.gnupg));
            let mine = w.dentry(b"mine.sock", Some(mine_inode), Some(t.root));
            (w, t, root_inode, placed, mine)
        };
        let (mut w, t, root_inode, placed, mine) = vacated();
        let (mut out, _, _, _, _) = vacated();
        let cg = w.cgroup(1, 0x51, None);
        w.caller_in(cg);
        const EXCHANGE: u64 = 2;
        let ctx = w.args(&[t.gnupg_inode, placed, root_inode, mine, EXCHANGE]);
        assert_eq!(w.run(Prog::Rename, ctx), -i64::from(EPERM), "as a tracing program: the exchange, the vacant place its source");
        for (od, o, nd, n) in [(root_inode, mine, t.gnupg_inode, placed), (t.gnupg_inode, placed, root_inode, mine)] {
            let ctx = w.args(&[od, o, nd, n]);
            assert_eq!(w.run(Prog::Rename, ctx), -i64::from(EPERM), "as an LSM program: each of the hook's two calls");
        }
        // The session's socket named longer than the vacant place: the old
        // end's key is made after the new end's in the one run, so nothing
        // of the longer name may stay in it (as seen on Linux 6.8).
        let longer = w.inode(RUN, 79, SOCK);
        let longer = w.dentry(b"a-socket-of-the-sessions-own.sock", Some(longer), Some(t.root));
        let ctx = w.args(&[t.gnupg_inode, placed, root_inode, longer, EXCHANGE]);
        assert_eq!(w.run(Prog::Rename, ctx), -i64::from(EPERM), "as a tracing program: the exchange, its socket's name the longer");
        let r = w.records();
        assert!(r.iter().all(|e| matches!(e.target, record::Target::Place { vacant: true, .. })), "told as a vacant place's: {r:?}");
        let free = w.dentry(b"elsewhere", None, Some(t.root));
        let ctx = w.args(&[t.gnupg_inode, placed, root_inode, free, 0]);
        assert_eq!(w.run(Prog::Rename, ctx), -i64::from(EPERM), "its own file renamed away from the vacant place");
        // Outside every session the same exchange is let through, the
        // second world's numbers being the first's.
        let ctx = out.args(&[t.gnupg_inode, placed, root_inode, mine, EXCHANGE]);
        assert_eq!(out.run(Prog::Rename, ctx), 0, "the developer's own");
    }

    /// A session may not remove a kept folder, one above a socket file made
    /// outside every session, as the folder a listener's ending emptied, so
    /// that no folder of its own can stand at that path; the developer may,
    /// and any other folder may be removed.
    #[test]
    fn a_session_is_refused_the_removal_of_a_kept_folder() {
        let f = fds();
        let mut w = session_world();
        let t = tree(&mut w);
        w.keep(f.folders, RUN, 20, t.gnupg_inode);
        let rmdir = |w: &mut World, dentry: u64| {
            let ctx = w.args(&[0x11, dentry]);
            w.run(Prog::Rmdir, ctx)
        };
        assert_eq!(rmdir(&mut w, t.gnupg), -i64::from(EPERM), "the emptied folder above a vacated place");
        let r = w.records();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].kind, Kind::Unlink, "told as a removal");
        assert_eq!(r[0].target, record::Target::Place { dev: RUN, ino: 20, over: false, folder: true, vacant: false, up: 0, source: b"gnupg".to_vec(), destination: Vec::new() });
        let other_inode = w.inode(RUN, 21, DIR);
        let other = w.dentry(b"other", Some(other_inode), Some(t.root));
        assert_eq!(rmdir(&mut w, other), 0, "a folder not kept");
        let mut out = World::new();
        let t = tree(&mut out);
        out.keep(f.folders, RUN, 20, t.gnupg_inode);
        assert_eq!(rmdir(&mut out, t.gnupg), 0, "outside every session");
        assert!(out.records().is_empty());
    }

    /// A session's renaming of a kept socket file or of a folder above one,
    /// or over either, is refused and told with the end it was and both
    /// names; renaming to a name of nothing yet looks at the source alone.
    #[test]
    fn a_session_is_refused_renaming_a_kept_file_or_folder_or_renaming_over_one() {
        let f = fds();
        let mut w = session_world();
        let t = tree(&mut w);
        w.keep(f.files, RUN, 30, t.sock_inode);
        w.keep(f.folders, RUN, 20, t.gnupg_inode);
        let free = w.dentry(b"free", None, Some(t.root));
        let place = |r: &record::Event| match &r.target {
            record::Target::Place { over, folder, source, destination, .. } => (*over, *folder, source.clone(), destination.clone()),
            other => panic!("{other:?}"),
        };
        assert_eq!(rename(&mut w, t.sock, free), -i64::from(EPERM));
        assert_eq!(place(&w.records()[0]), (false, false, b"S.gpg-agent.ssh".to_vec(), b"free".to_vec()), "the file renamed away");
        assert_eq!(rename(&mut w, t.gnupg, free), -i64::from(EPERM));
        assert_eq!(place(&w.records()[0]), (false, true, b"gnupg".to_vec(), b"free".to_vec()), "the folder above it renamed away");
        let fake = w.inode(RUN, 50, SOCK);
        let fake = w.dentry(b"fake", Some(fake), Some(t.root));
        assert_eq!(rename(&mut w, fake, t.sock), -i64::from(EPERM));
        let r = w.records();
        assert_eq!(place(&r[0]), (true, false, b"fake".to_vec(), b"S.gpg-agent.ssh".to_vec()), "the file renamed over");
        assert_eq!(r[0].target, record::Target::Place { dev: RUN, ino: 30, over: true, folder: false, vacant: false, up: 0, source: b"fake".to_vec(), destination: b"S.gpg-agent.ssh".to_vec() });
        assert_eq!(r[0].kind, Kind::Rename);
        let empty = w.inode(RUN, 60, DIR);
        let empty = w.dentry(b"empty", Some(empty), Some(t.root));
        assert_eq!(rename(&mut w, empty, t.gnupg), -i64::from(EPERM), "an exchange with the folder above it");
        assert!(place(&w.records()[0]).0, "the destination's end");
        assert_eq!(rename(&mut w, fake, free), 0, "neither end kept");
        assert_eq!(rename(&mut w, empty, free), 0);
        assert!(w.records().is_empty());

        let mut outside = World::new();
        let t = tree(&mut outside);
        outside.keep(f.files, RUN, 30, t.sock_inode);
        let free = outside.dentry(b"free", None, Some(t.root));
        assert_eq!(rename(&mut outside, t.sock, free), 0, "outside every session");
        assert!(outside.records().is_empty());
    }

    const PRIVATE: &[u8] = b"/run/user/1000/systemd/private";
    const BUS: &[u8] = b"/run/user/1000/bus";
    const TMUX: (u32, u64) = (0x0080_0002, 1_234_567);

    fn session_world() -> World {
        let mut w = World::new();
        let cg = w.cgroup(1, 0x51, None);
        w.caller_in(cg);
        w.named(PRIVATE, R_USER_MANAGER, Verdict::Refused);
        w.named(BUS, R_USER_MANAGER, Verdict::Told);
        w.program(TMUX.0, TMUX.1, record::Program::Tmux);
        w
    }

    #[test]
    fn outside_a_session_nothing_is_refused_or_told() {
        let mut w = World::new();
        w.named(PRIVATE, R_USER_MANAGER, Verdict::Refused);
        let root = w.cgroup(0, 1, None);
        w.caller_in(root);
        let sk = w.unix_sock(PRIVATE, Some((900, true)), 77);
        assert_eq!(w.connect(sk), 0);
        assert!(w.records().is_empty());
    }

    #[test]
    fn a_session_is_refused_the_user_managers_private_socket_by_its_bound_name() {
        let mut w = session_world();
        let sk = w.unix_sock(PRIVATE, Some((900, true)), 77);
        assert_eq!(w.connect(sk), -i64::from(EPERM));
        let r = w.records();
        assert_eq!(r.len(), 1);
        let e = &r[0];
        assert_eq!((e.kind, e.rule, e.verdict, e.pid, e.tid, e.level, e.cgid, e.window), (Kind::Stream, 17, Verdict::Refused, 4242, 4243, 1, 0x51, false));
        assert_eq!(e.start, 500 * 10_000_000 + 4_000_000, "the caller's start, so that the daemon names only that process");
        assert_eq!(e.target, record::Target::Unix(PRIVATE.to_vec()));
    }

    /// In observe mode the programs refuse nothing: what they would refuse
    /// is let through and recorded so, by name and by the hard-coded rules
    /// alike.
    #[test]
    fn in_observe_mode_nothing_is_refused_and_each_would_be_refusal_is_recorded() {
        let mut w = session_world();
        w.observe = true;
        w.named(b"/run/user/1000/gnupg/S.gpg-agent.ssh", R_SSH_AGENT, Verdict::WouldRefuse);
        let sk = w.unix_sock(b"/run/user/1000/gnupg/S.gpg-agent.ssh", None, 70);
        assert_eq!(w.connect(sk), 0);
        let server = w.task(900, 10, Some(TMUX));
        let outside = w.cgroup(0, 1, None);
        w.in_cgroup(server, outside);
        let tmux = w.unix_sock(b"/tmp/tmux-1000/default", Some((900, true)), 81);
        assert_eq!(w.connect(tmux), 0);
        w.port(22);
        assert_eq!(tcp(&mut w, Ipv4Addr::LOCALHOST.into(), 22, 1), 0);
        let r = w.records();
        assert_eq!(r.iter().map(|e| (e.rule, e.verdict)).collect::<Vec<_>>(), [(7, Verdict::WouldRefuse), (16, Verdict::WouldRefuse), (28, Verdict::WouldRefuse)]);
    }

    #[test]
    fn the_session_bus_is_told_and_let_through() {
        let mut w = session_world();
        let sk = w.unix_sock(BUS, Some((900, true)), 78);
        assert_eq!(w.connect(sk), 0);
        let r = w.records();
        assert_eq!((r.len(), r[0].rule, r[0].verdict), (1, 17, Verdict::Told));
    }

    /// The names the tables make of listening display, audio and
    /// accessibility sockets, put in the names map as the daemon puts them,
    /// run through the stream program: a session's connection told under
    /// R-035 by default and refused with the setting, nothing outside every
    /// session, and nothing for a name the patterns do not take.
    #[test]
    fn a_sessions_connection_to_a_display_audio_or_accessibility_socket_is_told_or_refused_by_setting() {
        use crate::outside::tables::{self, Settings};
        const STAND_INS: [&[u8]; 7] =
            [b"/tmp/.X11-unix/X0", b"\0/tmp/.X11-unix/X0", b"/run/user/1000/wayland-0", b"/run/user/1000/pipewire-0", b"/run/user/1000/pulse/native", b"/run/user/1000/at-spi/bus_0", b"/run/user/1000/at-spi/bus"];
        let put = |w: &mut World, path: &[u8], s: &Settings| {
            let found = tables::listener_names(&[path.to_vec()], |_| None, &[], s);
            let (map, _) = tables::names(&[], &found, s);
            for (k, (code, _)) in &map {
                w.m.insert(fds().names, k, &code.to_le_bytes());
            }
            map.len()
        };
        for (setting, ret, verdict) in [(Some(Verdict::Told), 0, Verdict::Told), (Some(Verdict::Refused), -i64::from(EPERM), Verdict::Refused)] {
            for path in STAND_INS {
                let s = Settings { input: setting, ..Settings::default() };
                let mut w = World::new();
                let cg = w.cgroup(1, 0x51, None);
                w.caller_in(cg);
                assert_eq!(put(&mut w, path, &s), 1, "{}", String::from_utf8_lossy(path));
                let sk = w.unix_sock(path, Some((900, true)), 91);
                assert_eq!(w.connect(sk), ret, "{}", String::from_utf8_lossy(path));
                let r = w.records();
                assert_eq!((r.len(), r[0].kind, r[0].rule, r[0].verdict), (1, Kind::Stream, R_INPUT, verdict), "{}", String::from_utf8_lossy(path));
                assert_eq!(r[0].target, record::Target::Unix(path.to_vec()));
                // The same name outside every session is nobody's to judge.
                let mut outside = World::new();
                let root = outside.cgroup(0, 1, None);
                outside.caller_in(root);
                put(&mut outside, path, &s);
                let sk = outside.unix_sock(path, Some((900, true)), 92);
                assert_eq!(outside.connect(sk), 0);
                assert!(outside.records().is_empty(), "outside every session: {}", String::from_utf8_lossy(path));
            }
        }
        // A lookalike is no name, so no record; off names none.
        let mut w = World::new();
        let cg = w.cgroup(1, 0x51, None);
        w.caller_in(cg);
        assert_eq!(put(&mut w, b"/tmp/.X11-unix/X0x", &Settings::default()), 0);
        assert_eq!(put(&mut w, STAND_INS[0], &Settings { input: None, ..Settings::default() }), 0);
        for path in [&b"/tmp/.X11-unix/X0x"[..], STAND_INS[0]] {
            let sk = w.unix_sock(path, Some((900, true)), 93);
            assert_eq!(w.connect(sk), 0);
        }
        assert!(w.records().is_empty());
    }

    #[test]
    fn a_name_not_in_the_tables_is_let_through_untouched() {
        let mut w = session_world();
        let sk = w.unix_sock(b"/tmp/build.sock", Some((900, true)), 79);
        assert_eq!(w.connect(sk), 0);
        assert!(w.records().is_empty());
        let unbound = w.unix_sock(b"", None, 80);
        assert_eq!(w.connect(unbound), 0);
        assert!(w.records().is_empty());
    }

    /// R-016 by the listener's recorded process: a tmux server outside the
    /// session is refused, one the session started is its own, and one of
    /// a session inside it is its own too.
    #[test]
    fn a_multiplexers_server_the_session_did_not_start_is_refused() {
        let mut w = session_world();
        let server = w.task(900, 10, Some(TMUX));
        let outside = w.cgroup(0, 1, None);
        w.in_cgroup(server, outside);
        let sk = w.unix_sock(b"/tmp/tmux-1000/default", Some((900, true)), 81);
        assert_eq!(w.connect(sk), -1);
        let r = w.records();
        assert_eq!((r[0].rule, r[0].program, r[0].peer, r[0].cookie), (16, Some(record::Program::Tmux), 900, 81));

        let mut w = session_world();
        let own = w.task(901, 10, Some(TMUX));
        let mine = w.cgroup(1, 0x51, None);
        w.in_cgroup(own, mine);
        let sk = w.unix_sock(b"/tmp/tmux-1000/default", Some((901, true)), 82);
        assert_eq!(w.connect(sk), 0, "the session's own server");
        assert!(w.records().is_empty());

        let mut w = session_world();
        let inner_server = w.task(902, 10, Some(TMUX));
        let parent = w.cgroup(1, 0x51, None);
        let inner = w.cgroup(2, 0x99, Some(parent));
        w.in_cgroup(inner_server, inner);
        let sk = w.unix_sock(b"/tmp/x/tmux", Some((902, true)), 83);
        assert_eq!(w.connect(sk), 0, "a server of a session inside the caller's");
    }

    /// A script's session inside an agent's is refused the agent's tmux
    /// server, which that script did not start.
    #[test]
    fn a_session_inside_another_is_refused_the_outer_sessions_server() {
        let mut w = World::new();
        let agent = w.cgroup(1, 0x51, None);
        let script = w.cgroup(2, 0x52, Some(agent));
        w.caller_in(script);
        w.program(TMUX.0, TMUX.1, record::Program::Tmux);
        let server = w.task(900, 10, Some(TMUX));
        w.in_cgroup(server, agent);
        let sk = w.unix_sock(b"/tmp/tmux-1000/default", Some((900, true)), 81);
        assert_eq!(w.connect(sk), -1);
        assert_eq!(w.records()[0].level, 2);
        // And another session's server at the same depth.
        let other = w.cgroup(2, 0x53, Some(agent));
        w.in_cgroup(server, other);
        assert_eq!(w.connect(sk), -1);
    }

    /// An agent's session inside a remote login, two deep, reaches a server a
    /// script it started runs, in the cgroup beside it below the login whose
    /// sessions map entry names the agent's as the session it is held inside,
    /// as at the console it reaches one below its own; a script the login
    /// started, one the map does not hold, and the agent's own server from its
    /// script, stay refused.
    #[test]
    fn an_agent_inside_a_login_reaches_its_own_scripts_server() {
        let world = || {
            let mut w = World::new();
            let login = w.cgroup(1, 0x50, None);
            w.program(TMUX.0, TMUX.1, record::Program::Tmux);
            let agent = w.cgroup(2, 0x61, Some(login));
            w.session_in(0x61, 0, 0x50);
            let mine = w.cgroup(2, 0x62, Some(login));
            w.session_in(0x62, READS, 0x61);
            let theirs = w.cgroup(2, 0x63, Some(login));
            w.session_in(0x63, READS, 0x50);
            let unheld = w.cgroup(2, 0x64, Some(login));
            (w, agent, [(mine, 900), (theirs, 901), (unheld, 902)])
        };
        let (mut w, agent, servers) = world();
        w.caller_in(agent);
        let mut got = Vec::new();
        for (i, (cg, nr)) in servers.into_iter().enumerate() {
            let t = w.task(nr, 10, Some(TMUX));
            w.in_cgroup(t, cg);
            let sk = w.unix_sock(format!("/tmp/tmux-1003/s{i}").as_bytes(), Some((nr, true)), 81 + i as u64);
            got.push(w.connect(sk));
        }
        assert_eq!(got, [0, -1, -1], "its own script's, the login's script's, an unheld one's");
        let (mut w, agent, [(mine, _), ..]) = world();
        w.caller_in(mine);
        let t = w.task(903, 10, Some(TMUX));
        w.in_cgroup(t, agent);
        let sk = w.unix_sock(b"/tmp/tmux-1003/agent", Some((903, true)), 85);
        assert_eq!(w.connect(sk), -1, "the script, the agent's server");
    }

    /// A listener whose recorded process has ended, or whose program is
    /// not one the tables name, is not judged by its process.
    #[test]
    fn a_listener_judged_by_its_process_needs_that_process_running_a_named_program() {
        let mut w = session_world();
        let sk = w.unix_sock(b"/tmp/tmux-1000/default", Some((900, false)), 81);
        w.task(900, 10, Some(TMUX));
        assert_eq!(w.connect(sk), 0, "ended: its number may be another's now");
        let mut w = session_world();
        w.task(903, 10, Some((0x0080_0002, 99)));
        let sk = w.unix_sock(b"/tmp/other.sock", Some((903, true)), 84);
        assert_eq!(w.connect(sk), 0, "not a named program");
        let mut w = session_world();
        w.task(904, 10, None);
        let sk = w.unix_sock(b"/tmp/kernel.sock", Some((904, true)), 85);
        assert_eq!(w.connect(sk), 0, "no program at all");
        assert!(w.records().is_empty());
    }

    /// An `ssh` master that forked after it listened, as ControlPersist
    /// does, has its listener recorded at its listen, outside every
    /// session, and is refused by that record once the process that
    /// listened has ended.
    #[test]
    fn a_listener_recorded_at_its_listen_is_refused_after_its_process_ends() {
        let mut w = session_world();
        let sk = w.unix_sock(b"/home/dev/.ssh/cm-host", Some((905, false)), 86);
        w.m.insert(fds().listeners, &86u64.to_le_bytes(), &(record::Program::Ssh as u32).to_le_bytes());
        assert_eq!(w.connect(sk), -1);
        let r = w.records();
        assert_eq!((r[0].rule, r[0].program), (16, Some(record::Program::Ssh)));
    }

    /// An editor's server, Neovim's as it makes one at its start, is
    /// refused as a multiplexer's is (R-016); Flatpak's bus proxy, by its
    /// process or its record at listen, follows the session bus's verdict
    /// under R-017: told while the bus is told, refused when it is refused.
    #[test]
    fn an_editors_server_is_refused_and_a_flatpak_bus_proxy_follows_the_bus() {
        let nvim = (0x0080_0002, 4_000_001);
        let proxy = (0x0080_0002, 4_000_002);
        let world = |bus: Verdict| {
            let mut w = session_world();
            w.bus = bus;
            w.program(nvim.0, nvim.1, record::Program::Nvim);
            w.program(proxy.0, proxy.1, record::Program::BusProxy);
            let outside = w.cgroup(0, 1, None);
            for (nr, exe) in [(910, nvim), (911, proxy)] {
                let t = w.task(nr, 10, Some(exe));
                w.in_cgroup(t, outside);
            }
            w
        };
        let mut w = world(Verdict::Told);
        let editor = w.unix_sock(b"/run/user/1000/nvim.4242.0", Some((910, true)), 90);
        assert_eq!(w.connect(editor), -1);
        assert_eq!(w.records()[0].rule, 16);
        let bus_proxy = w.unix_sock(b"/run/user/1000/.dbus-proxy/session-bus-proxy-ABC123", Some((911, true)), 91);
        assert_eq!(w.connect(bus_proxy), 0, "told, as the bus is");
        let r = w.records();
        assert_eq!((r[0].rule, r[0].verdict, r[0].program), (17, Verdict::Told, Some(record::Program::BusProxy)));
        let mut w = world(Verdict::Refused);
        let bus_proxy = w.unix_sock(b"/run/user/1000/.dbus-proxy/session-bus-proxy-ABC123", Some((911, true)), 91);
        assert_eq!(w.connect(bus_proxy), -1, "refused, as the bus is");
        assert_eq!((w.records()[0].rule, w.m.lookup(fds().names, &[0u8; 112]).is_none()), (17, true));
        // By its record at listen, its process ended.
        let mut w = world(Verdict::Refused);
        let gone = w.unix_sock(b"/run/user/1000/.dbus-proxy/a11y-bus-proxy-XYZ", Some((912, false)), 92);
        w.m.insert(fds().listeners, &92u64.to_le_bytes(), &(record::Program::BusProxy as u32).to_le_bytes());
        assert_eq!(w.connect(gone), -1);
        assert_eq!(w.records()[0].rule, 17);
    }

    /// sshd's file, as the programs map holds it.
    const SSHD: (u32, u64) = (0x0080_0002, 4_000_003);
    /// The socket a login that forwards its agent listens on, as OpenSSH
    /// 9.6p1's sshd names it: `/tmp/ssh-` and ten characters, then
    /// `agent.` and the process's number (`session.c`).
    const FORWARDED: &[u8] = b"/tmp/ssh-AbCdEf1234/agent.4242";

    /// A world with a session's caller and sshd's login process, 920,
    /// outside every session.
    fn login_world() -> World {
        let mut w = session_world();
        w.program(SSHD.0, SSHD.1, record::Program::Sshd);
        let outside = w.cgroup(0, 1, None);
        let login = w.task(920, 10, Some(SSHD));
        w.in_cgroup(login, outside);
        w
    }

    /// An SSH agent forwarded into this machine by a login (R-007): its
    /// socket, by sshd's name for it and its listener's recorded process,
    /// sshd's, is refused to a session, while that process runs and, by its
    /// record at listen, after it ends; any other socket a login forwards
    /// here, which may be an agent forwarded to a path of the login's
    /// choosing, is refused too; outside every session nothing is
    /// judged; and a login a session's own, as a remote session's would be,
    /// is that session's.
    #[test]
    fn an_agent_forwarded_in_by_a_login_is_refused_by_its_listeners_process_and_name() {
        let mut w = login_world();
        let agent = w.unix_sock(FORWARDED, Some((920, true)), 93);
        assert_eq!(w.connect(agent), -i64::from(EPERM));
        let r = w.records();
        assert_eq!((r[0].rule, r[0].verdict, r[0].program, r[0].peer), (R_SSH_AGENT, Verdict::Refused, Some(record::Program::Sshd), 920));
        assert_eq!(r[0].target, record::Target::Unix(FORWARDED.to_vec()));
        // By its record at listen, the login's process ended.
        let mut w = login_world();
        let ended = w.unix_sock(b"/tmp/ssh-zYxWvU9876/agent.77", Some((921, false)), 94);
        w.m.insert(fds().listeners, &94u64.to_le_bytes(), &(record::Program::Sshd as u32).to_le_bytes());
        assert_eq!(w.connect(ended), -i64::from(EPERM));
        assert_eq!(w.records()[0].rule, R_SSH_AGENT);
        // Every other socket a login listens on, a forward to a path of the
        // login's choosing, an agent or the far side's gpg-agent or Docker:
        // refused under R-007 too.
        let mut w = login_world();
        for name in [&b"/home/dev/forwarded.sock"[..], b"/tmp/ssh-AbCdEf1234/other.4242", b"/tmp/ssh-AbCd/agent.4242", b"/tmp/ssx-AbCdEf1234/agent.4242", b"/var/ssh-AbCdEf1234/agent.4242"] {
            let s = w.unix_sock(name, Some((920, true)), 95);
            assert_eq!(w.connect(s), -i64::from(EPERM), "{}", String::from_utf8_lossy(name));
            let r = w.records();
            assert_eq!((r.len(), r[0].rule, r[0].verdict, r[0].program), (1, R_SSH_AGENT, Verdict::Refused, Some(record::Program::Sshd)), "{}", String::from_utf8_lossy(name));
        }
        // The names map is asked first: gpg-agent's SSH socket forwarded to
        // its usual name keeps its own rule and reason.
        w.named(b"/run/user/1000/gnupg/S.gpg-agent.ssh", R_SSH_AGENT, Verdict::Refused);
        let gpg = w.unix_sock(b"/run/user/1000/gnupg/S.gpg-agent.ssh", Some((920, true)), 97);
        assert_eq!(w.connect(gpg), -i64::from(EPERM));
        assert_eq!(w.records()[0].program, None, "by its name, before its process");
        // Outside every session, as the developer's own login reaches it.
        let mut w = login_world();
        let root = w.cgroup(0, 1, None);
        w.caller_in(root);
        let agent = w.unix_sock(FORWARDED, Some((920, true)), 93);
        assert_eq!(w.connect(agent), 0);
        assert!(w.records().is_empty());
        // In observe mode, a would-be refusal.
        let mut w = login_world();
        w.observe = true;
        let agent = w.unix_sock(FORWARDED, Some((920, true)), 93);
        assert_eq!(w.connect(agent), 0);
        assert_eq!(w.records()[0].verdict, Verdict::WouldRefuse);
        // A login in the caller's own session, as a remote session's would
        // be: its own.
        let mut w = session_world();
        w.program(SSHD.0, SSHD.1, record::Program::Sshd);
        let mine = w.cgroup(1, 0x51, None);
        let login = w.task(922, 10, Some(SSHD));
        w.in_cgroup(login, mine);
        let agent = w.unix_sock(FORWARDED, Some((922, true)), 96);
        assert_eq!(w.connect(agent), 0, "the session's own login");
        assert!(w.records().is_empty());
    }

    /// A process held by a window, not yet in its cgroup, is judged in its
    /// session by the window map, with the start it was recorded with; a
    /// process given its number since is not.
    #[test]
    fn a_process_in_the_window_map_is_a_sessions() {
        let mut w = World::new();
        w.named(PRIVATE, R_USER_MANAGER, Verdict::Refused);
        w.window(4242, 500);
        let sk = w.unix_sock(PRIVATE, Some((900, true)), 77);
        assert_eq!(w.connect(sk), -1);
        let r = w.records();
        assert_eq!((r[0].window, r[0].level, r[0].cgid), (true, 1, 0));
        let mut w = World::new();
        w.named(PRIVATE, R_USER_MANAGER, Verdict::Refused);
        w.window(4242, 499);
        let sk = w.unix_sock(PRIVATE, Some((900, true)), 77);
        assert_eq!(w.connect(sk), 0, "another process with the number");
        // A window's process is refused an outside tmux server too, though
        // its session's cgroup is not made yet, so it has none to compare.
        let mut w = World::new();
        w.window(4242, 500);
        w.program(TMUX.0, TMUX.1, record::Program::Tmux);
        w.task(900, 10, Some(TMUX));
        let sk = w.unix_sock(b"/tmp/tmux-1000/default", Some((900, true)), 81);
        assert_eq!(w.connect(sk), -1);
        // A window entry names its session's cgroup where it is made, so a
        // window's process is compared as a moved one is: it reaches a server
        // its own session started, and is refused one another session started.
        let mut w = World::new();
        w.window_in(4242, 500, 0x61, 1, 0);
        w.program(TMUX.0, TMUX.1, record::Program::Tmux);
        let own = w.cgroup(1, 0x61, None);
        let t = w.task(900, 10, Some(TMUX));
        w.in_cgroup(t, own);
        let sk = w.unix_sock(b"/tmp/tmux-1000/default", Some((900, true)), 81);
        assert_eq!(w.connect(sk), 0, "its own session's server");
        let other = w.cgroup(1, 0x62, None);
        let t = w.task(901, 10, Some(TMUX));
        w.in_cgroup(t, other);
        let sk = w.unix_sock(b"/tmp/tmux-1000/other", Some((901, true)), 82);
        assert_eq!(w.connect(sk), -1, "another session's server");
    }

    /// A process a window holds in a session deeper than its cgroup's, as a
    /// script's root inside an agent's session before its move, is judged in
    /// the window's session, with its cgroup's identifier; a window's session
    /// no deeper than the cgroup's, or one whose start is another process's,
    /// leaves the cgroup's; a window's session whose cgroup is made is named
    /// by it; and at the deepest, two deep, a script's window of another
    /// session is taken, since an agent inside a remote login is two deep
    /// too.
    #[test]
    fn a_windows_deeper_session_is_taken_over_the_cgroups() {
        let judged = |w: &mut World| {
            let sk = w.unix_sock(PRIVATE, Some((900, true)), 77);
            assert_eq!(w.connect(sk), -1);
            let r = w.records();
            (r[0].level, r[0].cgid, r[0].window)
        };
        let mut w = session_world();
        w.window_in(4242, 500, 0x77, 2, 1);
        assert_eq!(judged(&mut w), (2, 0x77, true), "the script's session inside the agent's, by the window");
        let mut w = session_world();
        w.window_in(4242, 500, 0x77, 1, 1);
        assert_eq!(judged(&mut w), (1, 0x51, false), "no deeper: the cgroup's");
        let mut w = session_world();
        w.window_in(4242, 499, 0x77, 2, 1);
        assert_eq!(judged(&mut w), (1, 0x51, false), "another process given the number");
        let mut w = World::new();
        w.named(PRIVATE, R_USER_MANAGER, Verdict::Refused);
        w.window_in(4242, 500, 0x99, 1, 0);
        assert_eq!(judged(&mut w), (1, 0x99, true), "outside every cgroup: the window's session, named");
        // Two deep, as an agent's cgroup inside a remote login is: a
        // script's window of another session is taken, as it is over a
        // cgroup one deep at the console; an agent's window, or the
        // cgroup's own session's, leaves the cgroup's.
        let two_deep = |session: u64, flags: u32| {
            let mut w = World::new();
            w.named(PRIVATE, R_USER_MANAGER, Verdict::Refused);
            let outer = w.cgroup(1, 0x51, None);
            let cg = w.cgroup(2, 0x61, Some(outer));
            w.caller_in(cg);
            w.window_in(4242, 500, session, 2, flags);
            judged(&mut w)
        };
        assert_eq!(two_deep(0x77, READS), (2, 0x77, true), "two deep: a script's window beside the cgroup's");
        assert_eq!(two_deep(0, READS), (2, 0, true), "two deep: a script's window whose cgroup is not made yet");
        assert_eq!(two_deep(0x77, 0), (2, 0x61, false), "two deep: an agent's window, the cgroup's");
        assert_eq!(two_deep(0x61, READS), (2, 0x61, false), "two deep: the cgroup's own session");
    }

    #[test]
    fn a_datagram_to_a_refused_name_is_refused() {
        let mut w = session_world();
        w.named(b"/tmp/guard-check/d.sock", R_USER_MANAGER, Verdict::Refused);
        let sk = w.unix_sock(b"/tmp/guard-check/d.sock", None, 90);
        let other = w.socket(sk, 2);
        let ctx = w.args(&[0x1, other]);
        assert_eq!(w.run(Prog::Datagram, ctx), -1);
        assert_eq!(w.records()[0].kind, Kind::Datagram);
        let asks = *w.cgroup_asks.borrow();
        let sk = w.unix_sock(b"/run/systemd/journal/socket", None, 91);
        let other = w.socket(sk, 2);
        let ctx = w.args(&[0x1, other]);
        assert_eq!(w.run(Prog::Datagram, ctx), 0);
        assert!(w.records().is_empty());
        // A receiver no table names costs no ask of the cgroups, whose lock
        // every journald message would otherwise take.
        assert_eq!(*w.cgroup_asks.borrow(), asks);
    }

    /// The sockaddr an inet connect is given, its family, port and address.
    fn inet(w: &mut World, addr: IpAddr, port: u16) -> u64 {
        let sa = w.m.alloc(128);
        match addr {
            IpAddr::V4(v) => {
                w.m.put_u16(sa, AF_INET as u16);
                w.m.write(sa + 2, &port.to_be_bytes());
                w.m.write(sa + 4, &v.octets());
            }
            IpAddr::V6(v) => {
                w.m.put_u16(sa, AF_INET6 as u16);
                w.m.write(sa + 2, &port.to_be_bytes());
                w.m.write(sa + 8, &v.octets());
            }
        }
        sa
    }

    fn tcp(w: &mut World, addr: IpAddr, port: u16, kind: u16) -> i64 {
        let sa = inet(w, addr, port);
        let sock = w.socket(0, kind);
        let len = if addr.is_ipv4() { 16 } else { 28 };
        let ctx = w.args(&[sock, sa, len]);
        w.run(Prog::Tcp, ctx)
    }

    #[test]
    fn a_session_is_refused_a_sign_in_to_this_machine_at_any_of_its_addresses() {
        let mut w = session_world();
        w.port(22);
        w.port(2222);
        w.local("10.0.2.15".parse().unwrap());
        w.local("fe80::1".parse().unwrap());
        let refused: [IpAddr; 9] = [
            Ipv4Addr::LOCALHOST.into(),
            Ipv4Addr::new(127, 1, 2, 3).into(),
            Ipv4Addr::UNSPECIFIED.into(),
            "10.0.2.15".parse().unwrap(),
            Ipv6Addr::LOCALHOST.into(),
            Ipv6Addr::UNSPECIFIED.into(),
            "::ffff:127.0.0.1".parse().unwrap(),
            "::ffff:10.0.2.15".parse().unwrap(),
            "fe80::1".parse().unwrap(),
        ];
        for a in refused {
            assert_eq!(tcp(&mut w, a, 22, 1), -1, "{a}");
            let r = w.records();
            assert_eq!((r.len(), r[0].kind, r[0].rule), (1, Kind::Tcp, 28), "{a}");
            let want = match a {
                IpAddr::V6(v) => v.to_ipv4_mapped().map_or(a, IpAddr::V4),
                v4 => v4,
            };
            assert_eq!(r[0].target, record::Target::Tcp(want, 22), "{a}");
        }
        assert_eq!(tcp(&mut w, Ipv4Addr::LOCALHOST.into(), 2222, 1), -1, "a port sshd's configuration names");
        w.records();
        for (a, port) in [("93.184.216.34", 22), ("10.0.2.16", 22), ("127.0.0.1", 80), ("2001:db8::1", 22), ("::ffff:93.184.216.34", 22)] {
            assert_eq!(tcp(&mut w, a.parse().unwrap(), port, 1), 0, "{a} port {port}");
        }
        assert_eq!(tcp(&mut w, Ipv4Addr::LOCALHOST.into(), 22, 2), 0, "a datagram socket");
        assert!(w.records().is_empty());
        // Outside a session, this machine's SSH server is the developer's.
        let mut w = World::new();
        w.port(22);
        assert_eq!(tcp(&mut w, Ipv4Addr::LOCALHOST.into(), 22, 1), 0);
        assert!(w.records().is_empty());
    }

    /// A send that carries an address on a stream socket, as a fast-open
    /// send does, connecting without `security_socket_connect`
    /// (`tcp_sendmsg_fastopen` calls `__inet_stream_connect` itself).
    fn send(w: &mut World, to: Option<(IpAddr, u16)>, kind: u16) -> i64 {
        let p = kernel().off;
        let sock = w.socket(0, kind);
        let msg = w.m.alloc(64);
        if let Some((addr, port)) = to {
            let sa = inet(w, addr, port);
            w.m.put_u64(msg + p.msg_name as u64, sa);
            w.m.put_u32(msg + p.msg_namelen as u64, if addr.is_ipv4() { 16 } else { 28 });
        }
        let ctx = w.args(&[sock, msg, 100]);
        w.run(Prog::Send, ctx)
    }

    /// R-028 judges a send with an address as it judges a connection: a
    /// session's send to this machine's SSH server refused at any of its
    /// addresses; a send with no address, to another port or address, on a
    /// datagram socket, or from outside every session, let through.
    #[test]
    fn a_sessions_send_with_an_address_is_judged_as_a_connection() {
        let mut w = session_world();
        w.port(22);
        w.local("10.0.2.15".parse().unwrap());
        for a in ["127.0.0.1", "0.0.0.0", "10.0.2.15", "::1", "::ffff:127.0.0.1"] {
            let a: IpAddr = a.parse().unwrap();
            assert_eq!(send(&mut w, Some((a, 22)), 1), -1, "{a}");
            let r = w.records();
            assert_eq!((r.len(), r[0].kind, r[0].rule), (1, Kind::Tcp, 28), "{a}");
        }
        assert_eq!(send(&mut w, None, 1), 0, "no address: a connected stream's own");
        assert_eq!(send(&mut w, Some(("127.0.0.1".parse().unwrap(), 80)), 1), 0, "another port");
        assert_eq!(send(&mut w, Some(("93.184.216.34".parse().unwrap(), 22)), 1), 0, "another machine");
        assert_eq!(send(&mut w, Some(("127.0.0.1".parse().unwrap(), 22)), 2), 0, "a datagram socket");
        assert!(w.records().is_empty());
        let mut w = World::new();
        w.port(22);
        assert_eq!(send(&mut w, Some(("127.0.0.1".parse().unwrap(), 22)), 1), 0, "outside every session");
    }

    #[test]
    fn a_unix_connect_is_not_judged_as_tcp() {
        let mut w = session_world();
        w.port(22);
        let sa = w.m.alloc(128);
        w.m.put_u16(sa, AF_UNIX as u16);
        let sock = w.socket(0, 1);
        let ctx = w.args(&[sock, sa, 110]);
        assert_eq!(w.run(Prog::Tcp, ctx), 0);
    }

    /// The listen program records a named program's listener outside
    /// every session, by its cookie, and nothing else.
    #[test]
    fn a_named_programs_listen_outside_every_session_is_recorded() {
        let listen = |w: &mut World, family: u16, cookie: u64| {
            let sk = w.unix_sock(b"/home/dev/.ssh/cm", None, cookie);
            w.m.put_u16(sk + kernel().off.sk_family as u64, family);
            let sock = w.socket(sk, 1);
            let ctx = w.args(&[sock, 128]);
            assert_eq!(w.run(Prog::Listen, ctx), 0);
            w.m.lookup(fds().listeners, &cookie.to_le_bytes())
        };
        let ssh = (0x0080_0002, 55);
        let mut w = World::new();
        w.program(ssh.0, ssh.1, record::Program::Ssh);
        w.current = w.task(4242, 500, Some(ssh));
        assert_eq!(listen(&mut w, AF_UNIX as u16, 100), Some((record::Program::Ssh as u32).to_le_bytes().to_vec()));
        assert_eq!(listen(&mut w, AF_INET as u16, 101), None, "not a Unix socket");
        let cg = w.cgroup(1, 0x51, None);
        w.caller_in(cg);
        assert_eq!(listen(&mut w, AF_UNIX as u16, 102), None, "a session's own listener");
        let mut w = World::new();
        w.current = w.task(4242, 500, Some((1, 2)));
        assert_eq!(listen(&mut w, AF_UNIX as u16, 103), None, "not a named program");
    }

    /// Probe P14 on the host: the exposed program records each listen on
    /// an IPv4 or IPv6 socket by a process outside every session, from
    /// what the kernel
    /// keeps in the socket at the listen, its bound address and port, its
    /// network namespace and cookie, with the process, its start, its
    /// program's file and the time on the connector's clock, to a ring
    /// buffer of its own. Loopback is recorded too, for the daemon to pass
    /// over. A Unix socket, a session's listen and one by a process a
    /// window holds are not; one the ring has no room for is counted. It
    /// answers 0 whatever it finds.
    #[test]
    fn a_listen_outside_every_session_is_recorded_with_what_the_socket_holds() {
        let mut w = World::new();
        w.current = w.task(4242, 500, Some((0x0080_0002, 77)));
        let listen = |w: &mut World, family: i32, local: &str, cookie: u64| {
            let sock = w.inet_sock(family, local.parse().unwrap(), 4026531840, cookie);
            let ctx = w.args(&[sock, 128]);
            assert_eq!(w.run(Prog::Exposed, ctx), 0);
            w.listens()
        };
        let got = listen(&mut w, AF_INET, "192.168.64.5:8000", 300);
        assert_eq!(got.len(), 1);
        let l = &got[0];
        assert_eq!((l.pid, l.tid, l.start_ns, l.at, l.cookie, l.net), (4242, 4243, 500 * 10_000_000 + 4_000_000, w.now_ns, 300, 4026531840));
        assert_eq!((l.local, l.file), ("192.168.64.5:8000".parse().unwrap(), Some((0x0080_0002, 77))));
        assert!(l.exposed());
        let v6 = listen(&mut w, AF_INET6, "[::]:9229", 301);
        assert_eq!((v6[0].local, v6[0].exposed()), ("[::]:9229".parse().unwrap(), true));
        let lo = listen(&mut w, AF_INET, "127.0.0.1:3000", 302);
        assert_eq!((lo.len(), lo[0].exposed()), (1, false), "loopback recorded, for the daemon to pass over");
        // A Unix socket is the listen program's, not this one's.
        let sk = w.unix_sock(b"/tmp/s", None, 303);
        let sock = w.socket(sk, 1);
        let ctx = w.args(&[sock, 128]);
        assert_eq!(w.run(Prog::Exposed, ctx), 0);
        assert!(w.listens().is_empty(), "not an Internet socket");
        // A session's listener, and a window's process, are in a session.
        let cg = w.cgroup(1, 0x51, None);
        w.caller_in(cg);
        assert!(listen(&mut w, AF_INET, "0.0.0.0:8001", 304).is_empty(), "a session's own listener");
        let mut w = World::new();
        w.current = w.task(4242, 500, Some((1, 2)));
        w.window(4242, 500);
        assert!(listen(&mut w, AF_INET, "0.0.0.0:8002", 305).is_empty(), "held by a window before its move");
        // No room in the ring: counted, never a refusal.
        let mut w = World::new();
        w.ring_full = true;
        assert!(listen(&mut w, AF_INET, "0.0.0.0:8003", 306).is_empty());
        assert_eq!(w.listens_lost(), 1);
    }

    /// Only a stream socket's first listen is recorded. A listen on a socket
    /// already listening changes its backlog alone, and one on a datagram
    /// socket fails, so neither is recorded, and a process cannot fill the
    /// ring by calling `listen` on one socket in a loop.
    #[test]
    fn only_a_stream_sockets_first_listen_is_recorded() {
        let mut w = World::new();
        w.current = w.task(4242, 500, Some((0x0080_0002, 77)));
        let mut listen = |kind: u16, state: u8, cookie: u64| {
            let sock = w.inet_sock(AF_INET, "192.168.64.5:8000".parse().unwrap(), 4026531840, cookie);
            w.sock_is(sock, kind, state);
            let ctx = w.args(&[sock, 128]);
            assert_eq!(w.run(Prog::Exposed, ctx), 0);
            w.listens().len()
        };
        assert_eq!(listen(SOCK_STREAM as u16, TCP_CLOSE, 400), 1, "a stream socket's first listen");
        assert_eq!(listen(SOCK_STREAM as u16, TCP_LISTEN, 401), 0, "a socket already listening");
        assert_eq!(listen(2, TCP_CLOSE, 402), 0, "a datagram socket");
        assert_eq!(listen(5, TCP_CLOSE, 403), 0, "a sequenced packet socket");
        let mut w = World::new();
        w.ring_full = true;
        let sock = w.inet_sock(AF_INET, "0.0.0.0:8003".parse().unwrap(), 4026531840, 404);
        w.sock_is(sock, SOCK_STREAM as u16, TCP_LISTEN);
        for _ in 0..100 {
            let ctx = w.args(&[sock, 128]);
            assert_eq!(w.run(Prog::Exposed, ctx), 0);
        }
        assert_eq!(w.listens_lost(), 0, "a loop of listens on one socket fills nothing");
    }

    /// The sessions map's entry as the daemon writes it, R-014's counting
    /// among it: a session R-014 counts, an agent's with its project, is
    /// told a socket as good as root as every other session is, and an
    /// exposed session or a script's R-014 has not settled yet is refused it,
    /// since each flag of the entry is a bit of its own: were one shared, the
    /// developer's own script's session would be refused the socket, its
    /// counting read as the exposed flag.
    #[test]
    fn a_sessions_counting_and_its_sockets_as_good_as_root_are_flags_apart() {
        use crate::outside::bulk::{SESSION_COUNTED, SESSION_EVERY, with_count};
        use crate::outside::reads::{SESSION_LOGIN, SESSION_MODULES, SESSION_READS, SESSION_ROOT_SOCKETS, session_entry};
        let all = [SESSION_READS, SESSION_ROOT_SOCKETS, SESSION_COUNTED, SESSION_EVERY, SESSION_LOGIN, SESSION_MODULES];
        for (i, a) in all.iter().enumerate() {
            assert_eq!(a.count_ones(), 1, "flag {a:#x}");
            for b in &all[i + 1..] {
                assert_eq!(a & b, 0, "flags {a:#x} and {b:#x} share a bit");
            }
        }
        const DOCKER: &[u8] = b"/run/docker.sock";
        let connect = |entry: [u8; crate::outside::reads::SESSION_SIZE]| {
            let mut w = World::new();
            w.root_sockets = true;
            w.named(DOCKER, R_ROOT, Verdict::Told);
            let c = w.cgroup(1, 0x51, None);
            w.caller_in(c);
            w.m.insert(fds().sessions, &0x51u64.to_le_bytes(), &entry);
            let sk = w.unix_sock(DOCKER, None, 700);
            let r = w.connect(sk);
            (r, w.records().first().map(|e| (e.rule, e.verdict)))
        };
        let refused = (-i64::from(EPERM), Some((R_ROOT, Verdict::Refused)));
        let told = (0, Some((R_ROOT, Verdict::Told)));
        let script = session_entry("/install_script.501.2", None);
        assert_eq!(script[..4], (SESSION_READS | SESSION_ROOT_SOCKETS | SESSION_MODULES).to_le_bytes(), "a script's entry says so by the flag, not by its counting");
        assert_eq!(connect(with_count(script, 3, Some((1_000, false)))), refused, "a script's counted in its project");
        let agent = session_entry("/claude_code.501.2", None);
        assert_eq!(connect(with_count(agent, 4, Some((1_000, false)))), told, "an agent's counted in its project");
        assert_eq!(connect(with_count(agent, 4, Some((1_000, true)))), told, "an agent's counted wherever its changes fall");
        let exposed = session_entry("/exposed.501.2", None);
        assert_eq!(exposed[..4], (SESSION_ROOT_SOCKETS | SESSION_MODULES).to_le_bytes(), "an exposed session's entry: R-014 not counting it before it settles");
        assert_eq!(connect(exposed), refused, "an exposed session's, as made");
        assert_eq!(connect(with_count(exposed, 5, None)), refused, "an exposed session's, R-014 not settled");
        assert_eq!(connect(with_count(exposed, 5, Some((1_000, true)))), refused, "an exposed session's, counted wherever its changes fall");
    }

    /// With the stream program built to refuse
    /// them, a connection to a socket as good as root is
    /// refused under R-027 to a session whose entry says so, an exposed
    /// listener's child's or a script's, by its cgroup or its window, and to a
    /// cgroup the sessions map does not hold; every other session is told, as
    /// before, and with the program built as before every session is told.
    #[test]
    fn a_socket_as_good_as_root_is_refused_to_an_exposed_session_alone() {
        const DOCKER: &[u8] = b"/run/docker.sock";
        let world = |exposed: bool, cg: u64, flags: Option<u32>| {
            let mut w = World::new();
            w.root_sockets = exposed;
            w.named(DOCKER, R_ROOT, Verdict::Told);
            let c = w.cgroup(1, cg, None);
            w.caller_in(c);
            if let Some(f) = flags {
                w.session(cg, f);
            }
            w
        };
        let connect = |w: &mut World| {
            let sk = w.unix_sock(DOCKER, None, 700);
            let r = w.connect(sk);
            (r, w.records().first().map(|e| (e.rule, e.verdict)))
        };
        let refused = (-i64::from(EPERM), Some((R_ROOT, Verdict::Refused)));
        let told = (0, Some((R_ROOT, Verdict::Told)));
        let root = crate::outside::reads::SESSION_ROOT_SOCKETS;
        assert_eq!(connect(&mut world(true, 0x51, Some(root))), refused, "an exposed session's");
        assert_eq!(connect(&mut world(true, 0x52, Some(0))), told, "an agent's");
        assert_eq!(connect(&mut world(true, 0x53, Some(crate::outside::reads::SESSION_READS))), told, "an entry with R-022's flag alone");
        assert_eq!(connect(&mut world(true, 0x55, Some(crate::outside::reads::SESSION_READS | root))), refused, "a script's");
        assert_eq!(connect(&mut world(true, 0x54, None)), refused, "a cgroup the map does not hold: the strict way");
        // A script's session inside an exposed session, or a content
        // handler's child's, two deep, by the entry the daemon writes for it:
        // refused as that session is, so a session cannot reach the sockets by
        // starting a script's of its own; inside an agent's, refused too, a
        // script's own profile refusing them, while the agent's own session
        // stays told.
        let entry = |path: &str| u32::from_le_bytes(crate::outside::reads::session_entry(path, Some(0x51))[..4].try_into().unwrap());
        for (path, want) in [
            ("/exposed.501.2/install_script.502.2", refused),
            ("/exposed.501.2/build_script.502.2", refused),
            ("/content.501.2/install_script.502.2", refused),
            ("/claude_code.501.2/install_script.502.2", refused),
            ("/claude_code.501.2/build_script.502.2", refused),
            ("/remote.501.2/install_script.502.2", refused),
            ("/claude_code.501.2/junk", refused),
        ] {
            let mut w = World::new();
            w.root_sockets = true;
            w.named(DOCKER, R_ROOT, Verdict::Told);
            let c = w.cgroup(2, 0x61, Some(0x51));
            w.caller_in(c);
            w.session(0x61, entry(path));
            w.session(0x51, entry(&path[..path.rfind('/').unwrap()]));
            assert_eq!(connect(&mut w), want, "{path}");
        }
        assert_eq!(connect(&mut world(false, 0x51, Some(root))), told, "the switch off: told, as before");
        assert_eq!(connect(&mut world(false, 0x54, None)), told);
        // A process a window holds, by its window's flags.
        let mut w = World::new();
        w.root_sockets = true;
        w.named(DOCKER, R_ROOT, Verdict::Told);
        w.window_in(4242, 500, 0, 1, root);
        assert_eq!(connect(&mut w), refused, "a window's exposed session");
        // Observe mode: recorded as one it would have refused, let through.
        let mut w = world(true, 0x51, Some(root));
        w.observe = true;
        assert_eq!(connect(&mut w), (0, Some((R_ROOT, Verdict::WouldRefuse))));
        // Rootless Docker's and Podman's API sockets, named with the switch
        // on, refused under R-017 where the root sockets are, to an exposed
        // session's and to a cgroup the map does not hold, and let through
        // untold to every other session.
        const ROOTLESS: &[u8] = b"/run/user/1000/docker.sock";
        let rootless = |cg: u64, flags: Option<u32>| {
            let mut w = World::new();
            w.root_sockets = true;
            w.named(ROOTLESS, R_ROOTLESS, Verdict::Told);
            let c = w.cgroup(1, cg, None);
            w.caller_in(c);
            if let Some(f) = flags {
                w.session(cg, f);
            }
            let sk = w.unix_sock(ROOTLESS, None, 702);
            let r = w.connect(sk);
            (r, w.records().first().map(|e| (e.rule, e.verdict)))
        };
        assert_eq!(rootless(0x51, Some(root)), (-i64::from(EPERM), Some((R_USER_MANAGER, Verdict::Refused))), "an exposed session's");
        assert_eq!(rootless(0x54, None), (-i64::from(EPERM), Some((R_USER_MANAGER, Verdict::Refused))), "a cgroup the map does not hold");
        assert_eq!(rootless(0x52, Some(0)), (0, None), "an agent's: untouched");
        assert_eq!(rootless(0x53, Some(crate::outside::reads::SESSION_READS)), (0, None), "a script's");
        // Any other socket the names map tells, the session bus's, stays told.
        let mut w = world(true, 0x51, Some(root));
        w.named(BUS, R_USER_MANAGER, Verdict::Told);
        let sk = w.unix_sock(BUS, None, 701);
        assert_eq!(w.connect(sk), 0);
        assert_eq!(w.records().first().map(|e| (e.rule, e.verdict)), Some((R_USER_MANAGER, Verdict::Told)));
    }

    /// `--root-sockets`, by the entries the daemon writes for each kind of
    /// session, through the three programs that read a socket's name: with
    /// `told` and no switch the branch is not built and every session is
    /// told; with `scripts` an install or build script's session is refused
    /// and every other told; with `all` every session is refused, an agent's,
    /// the probe's and a login's among them, whatever its entry says, and the
    /// rootless engines' sockets too; observe mode lets a refusal through and
    /// records it; the caller outside every session is never refused or told,
    /// in any setting.
    #[test]
    fn root_sockets_scripts_refuses_a_script_and_all_refuses_every_session_and_told_refuses_none() {
        use crate::outside::reads::session_entry;
        const DOCKER: &[u8] = b"/run/docker.sock";
        const ROOTLESS: &[u8] = b"/run/user/1000/docker.sock";
        let entries = [
            ("a script's", session_entry("/install_script.501.2", None), true),
            ("an agent's", session_entry("/claude_code.501.2", None), false),
            ("the probe's", session_entry("/self_test.501.2", None), false),
            ("a login's", session_entry("/remote.501.2", None), false),
        ];
        // How a program is driven: a direct connection, a socket received
        // already connected, and one connected after it was handed over.
        let drive = |w: &mut World, how: u8, name: &[u8], cookie: u64| -> i64 {
            match how {
                0 => {
                    let sk = w.unix_sock(name, None, cookie);
                    w.connect(sk)
                }
                1 => {
                    let l = w.unix_sock(name, None, cookie);
                    let end = w.unix_sock(b"", None, cookie + 1);
                    w.unix_peer_of(end, l);
                    let sock = w.socket(end, SOCK_STREAM as u16);
                    let file = w.file_of(sock);
                    let ctx = w.args(&[file]);
                    w.run(Prog::RecvNamed, ctx)
                }
                _ => {
                    let end = w.unix_sock(b"", None, cookie);
                    let sock = w.socket(end, SOCK_STREAM as u16);
                    let file = w.file_of(sock);
                    let ctx = w.args(&[file]);
                    assert_eq!(w.run(Prog::RecvNamed, ctx), 0, "unconnected: nothing to judge yet");
                    let l = w.unix_sock(name, None, cookie + 1);
                    w.unix_peer_of(end, l);
                    let ctx = w.args(&[sock]);
                    w.run(Prog::SendNamed, ctx)
                }
            }
        };
        let eperm = -i64::from(EPERM);
        // (root_sockets, root_all) as the daemon builds them for told with no
        // switch, scripts and all.
        // And `all` alone, as a program built from the one flag would be.
        for (setting, root_sockets, root_all) in [("told", false, false), ("scripts", true, false), ("all", true, true), ("all", false, true)] {
            let branch = root_sockets || root_all;
            for how in 0..3u8 {
                for (who, entry, script) in &entries {
                    let refused = match setting {
                        "told" => false,
                        "scripts" => *script,
                        _ => true,
                    };
                    let mut w = World::new();
                    (w.root_sockets, w.root_all) = (root_sockets, root_all);
                    w.named(DOCKER, R_ROOT, Verdict::Told);
                    let c = w.cgroup(1, 0x51, None);
                    w.caller_in(c);
                    w.m.insert(fds().sessions, &0x51u64.to_le_bytes(), entry);
                    let r = drive(&mut w, how, DOCKER, 10_000);
                    let rec = w.records().first().map(|e| (e.rule, e.verdict));
                    let want = if refused { (eperm, Some((R_ROOT, Verdict::Refused))) } else { (0, Some((R_ROOT, Verdict::Told))) };
                    assert_eq!((r, rec), want, "{setting}, {who}, program {how}");
                    // Observe mode: the same sessions, recorded as a
                    // refusal that was let through.
                    let mut w = World::new();
                    (w.root_sockets, w.root_all, w.observe) = (root_sockets, root_all, true);
                    w.named(DOCKER, R_ROOT, Verdict::Told);
                    let c = w.cgroup(1, 0x51, None);
                    w.caller_in(c);
                    w.m.insert(fds().sessions, &0x51u64.to_le_bytes(), entry);
                    let r = drive(&mut w, how, DOCKER, 10_000);
                    let rec = w.records().first().map(|e| (e.rule, e.verdict));
                    let want = if refused { (0, Some((R_ROOT, Verdict::WouldRefuse))) } else { (0, Some((R_ROOT, Verdict::Told))) };
                    assert_eq!((r, rec), want, "{setting}, {who}, program {how}, observe");
                    // The rootless engines' sockets, named only with a branch
                    // built: refused under R-017 where the others are, and
                    // let through untold to the rest.
                    if branch {
                        let mut w = World::new();
                        (w.root_sockets, w.root_all) = (root_sockets, root_all);
                        w.named(ROOTLESS, R_ROOTLESS, Verdict::Told);
                        let c = w.cgroup(1, 0x51, None);
                        w.caller_in(c);
                        w.m.insert(fds().sessions, &0x51u64.to_le_bytes(), entry);
                        let r = drive(&mut w, how, ROOTLESS, 10_000);
                        let rec = w.records().first().map(|e| (e.rule, e.verdict));
                        let want = if refused { (eperm, Some((R_USER_MANAGER, Verdict::Refused))) } else { (0, None) };
                        assert_eq!((r, rec), want, "{setting}, {who}, program {how}, rootless");
                    }
                }
                // A cgroup the sessions map does not hold, the strict way,
                // where the branch is built; and the caller outside every
                // session, never.
                let mut w = World::new();
                (w.root_sockets, w.root_all) = (root_sockets, root_all);
                w.named(DOCKER, R_ROOT, Verdict::Told);
                let c = w.cgroup(1, 0x52, None);
                w.caller_in(c);
                let r = drive(&mut w, how, DOCKER, 10_000);
                assert_eq!(r, if branch { eperm } else { 0 }, "{setting}, a cgroup the map does not hold, program {how}");
                let mut w = World::new();
                (w.root_sockets, w.root_all) = (root_sockets, root_all);
                w.named(DOCKER, R_ROOT, Verdict::Told);
                w.named(ROOTLESS, R_ROOTLESS, Verdict::Told);
                w.caller_out();
                assert_eq!((drive(&mut w, how, DOCKER, 10_000), drive(&mut w, how, ROOTLESS, 10_100)), (0, 0), "{setting}: outside every session, program {how}");
                assert!(w.records().is_empty(), "{setting}: nothing told or recorded for it, program {how}");
            }
        }
        // A process a window holds, by its window's flags, as the daemon
        // writes them: an agent's under `scripts` told and under `all`
        // refused; a script's and one lineage has not placed refused in both.
        for (setting, root_all, agent, script, unplaced) in [("scripts", false, 0, -1, -1), ("all", true, -1, -1, -1)] {
            for (who, tag, want) in [
                ("an agent's", Some(model::AgentKind::ClaudeCode), agent),
                ("a script's", Some(model::AgentKind::InstallScript), script),
                ("an unplaced one", None, unplaced),
            ] {
                let mut w = World::new();
                (w.root_sockets, w.root_all) = (true, root_all);
                w.named(DOCKER, R_ROOT, Verdict::Told);
                let t = tag.map(|kind| model::AgentTag {
                    kind,
                    session: "x.1.2".into(),
                    root_token: model::ProcessToken { key: model::ProcessKey { pid: 1, generation: 0 }, users: model::Users::default() },
                    outer: None,
                });
                let entry = crate::outside::reads::window_entry(500, None, t.as_ref());
                let flags = u32::from_le_bytes(entry[20..24].try_into().unwrap()) & crate::outside::reads::WINDOW_FLAG_BITS;
                w.window_in(4242, 500, 0, 1, flags);
                let sk = w.unix_sock(DOCKER, None, 20_000);
                assert_eq!(w.connect(sk), want * i64::from(EPERM), "{setting}, a window of {who}");
            }
        }
        // The setting changes no name's own rule: a socket the names map
        // tells under another rule, the session bus's, stays told to every
        // session in each setting.
        for (root_sockets, root_all) in [(false, false), (true, false), (true, true)] {
            let mut w = World::new();
            (w.root_sockets, w.root_all) = (root_sockets, root_all);
            w.named(BUS, R_USER_MANAGER, Verdict::Told);
            let c = w.cgroup(1, 0x51, None);
            w.caller_in(c);
            w.m.insert(fds().sessions, &0x51u64.to_le_bytes(), &entries[1].1);
            let sk = w.unix_sock(BUS, None, 30_000);
            assert_eq!(w.connect(sk), 0, "root_sockets {root_sockets}, root_all {root_all}");
            assert_eq!(w.records().first().map(|e| (e.rule, e.verdict)), Some((R_USER_MANAGER, Verdict::Told)));
        }
    }

    /// The exposed program's numbers are read apart from the rest, so a
    /// kernel lacking one of them still runs every other program, and the
    /// exposed kind's listeners are marked by the listing alone there.
    #[test]
    fn the_exposed_programs_numbers_are_read_apart() {
        let k = Kernel::from_btf(&Btf::parse(&kernel_blob("")).unwrap(), 61, 10_000_000).unwrap();
        let l = k.listen.clone().expect("every name the exposed program needs there");
        assert_eq!((l.skc_num, l.skc_rcv_saddr, l.skc_v6_rcv_saddr, l.skc_net, l.net_inum, l.skc_state), (14, 4, 72, 48, 8 + 16, 18));
        assert!(!k.root_sockets && !k.root_all, "built with the switch off unless the daemon says");
        for (omit, said) in [(".skc_num", "sock_common.skc_num"), ("sock_common.skc_state", "sock_common.skc_state"), ("sock_common.skc_net", "sock_common.skc_net"), ("ns_common.inum", "ns_common.inum"), ("net.ns", "net.ns")] {
            let btf = Btf::parse(&kernel_blob(omit)).unwrap();
            let k = Kernel::from_btf(&btf, 61, 10_000_000).expect("the other programs' numbers");
            let missing = k.listen.as_ref().expect_err("no exposed program");
            assert!(missing.iter().any(|m| m.contains(said)), "{omit}: {missing:?}");
            assert!(build(Prog::Exposed, &k, &fds()).is_err() && build(Prog::Listen, &k, &fds()).is_ok() && build(Prog::Stream, &k, &fds()).is_ok());
        }
    }

    /// The proxy's way: a session's Unix connection is marked with its
    /// account as it starts; the rewrite sends a marked connection to the
    /// account's bus at its usual path to the proxy, takes the mark away,
    /// and leaves every other connection as it was.
    #[test]
    fn a_sessions_connection_to_its_bus_is_sent_to_the_proxy() {
        let mut w = session_world();
        let mark = |w: &mut World, cookie: u64| {
            let sa = w.m.alloc(128);
            w.m.put_u16(sa, AF_UNIX as u16);
            let sk = w.unix_sock(b"", None, cookie);
            let sock = w.socket(sk, 1);
            let ctx = w.args(&[sock, sa, 110]);
            assert_eq!(w.run(Prog::Mark, ctx), 0);
            sk
        };
        mark(&mut w, 200);
        assert_eq!(w.m.lookup(fds().marks, &200u64.to_le_bytes()), Some(1000u32.to_le_bytes().to_vec()));
        let mut outside = World::new();
        mark(&mut outside, 201);
        assert_eq!(outside.m.lookup(fds().marks, &201u64.to_le_bytes()), None, "outside every session, no mark");

        let mut entry = vec![0u8; PROXY_SIZE];
        entry[PROXY_LEN..PROXY_LEN + 4].copy_from_slice(&(BUS.len() as u32).to_le_bytes());
        for (i, chunk) in entry[PROXY_MASK..PROXY_MASK + 112].chunks_mut(8).enumerate() {
            let valid = BUS.len().saturating_sub(8 * i).min(8);
            let m: u64 = if valid == 8 { u64::MAX } else { (1u64 << (8 * valid)) - 1 };
            chunk.copy_from_slice(&m.to_le_bytes());
        }
        entry[PROXY_USUAL..PROXY_USUAL + BUS.len()].copy_from_slice(BUS);
        let proxy = b"/run/guard-bus/1000/bus";
        entry[PROXY_PATH..PROXY_PATH + proxy.len()].copy_from_slice(proxy);
        w.m.insert(fds().proxies, &1000u32.to_le_bytes(), &entry);

        let connect = |w: &mut World, cookie: u64, path: &[u8], len: u32| {
            *w.rewritten.borrow_mut() = None;
            let sa = w.m.alloc(128);
            w.m.put_u16(sa, AF_UNIX as u16);
            w.m.write(sa + 2, path);
            let kctx = w.m.alloc(64);
            w.m.put_u64(kctx + kernel().off.kern_uaddr as u64, sa);
            w.m.put_u32(kctx + kernel().off.kern_uaddrlen as u64, len);
            let ctx = w.m.alloc(64);
            w.kctx.insert(ctx, kctx);
            w.cookies.insert(ctx, cookie);
            assert_eq!(w.run(Prog::Rewrite, ctx), 1, "never refused here");
            w.rewritten.borrow().clone()
        };
        let mut padded = proxy.to_vec();
        padded.resize(108, 0);
        let mut tail = BUS.to_vec();
        tail.resize(108, 0);
        for (path, len) in [(BUS.to_vec(), 2 + BUS.len()), (BUS.to_vec(), 3 + BUS.len()), (tail, 110)] {
            mark(&mut w, 300);
            assert_eq!(connect(&mut w, 300, &path, len as u32).as_deref(), Some(&padded[..]), "{len}");
            assert_eq!(w.m.lookup(fds().marks, &300u64.to_le_bytes()), None, "the mark taken away");
        }
        for (path, why) in [(&b"/run/user/1000/bus2"[..], "a longer name"), (b"/run/user/1000/./bus", "another spelling"), (b"/run/user/1000/bu", "a shorter name")] {
            mark(&mut w, 301);
            assert_eq!(connect(&mut w, 301, path, 2 + path.len() as u32), None, "{why}");
        }
        assert_eq!(connect(&mut w, 302, BUS, 2 + BUS.len() as u32), None, "no mark: not a session's");
        let mut junk = BUS.to_vec();
        junk.push(b'x');
        mark(&mut w, 303);
        assert_eq!(connect(&mut w, 303, &junk, 2 + BUS.len() as u32), Some(padded.clone()), "the given length ends the name");
        w.uid = 1001;
        mark(&mut w, 304);
        assert_eq!(connect(&mut w, 304, BUS, 2 + BUS.len() as u32), None, "an account with no proxy");
        assert!(w.records().is_empty());
    }

    fn count(w: &mut World, i: u32) -> u64 {
        u64::from_le_bytes(w.m.lookup(fds().counts, &i.to_le_bytes()).unwrap().try_into().unwrap())
    }

    /// A session looping on a refused call is refused every time, but at
    /// most a second's budget of its records are written for each rule,
    /// the rest counted; a second later it has a budget again; another
    /// session, and another rule, each have their own; and a record the
    /// ring buffer cannot take is counted too.
    #[test]
    fn a_looping_sessions_records_are_held_to_a_budget_and_the_rest_counted() {
        let mut w = session_world();
        let sk = w.unix_sock(PRIVATE, Some((900, true)), 77);
        for _ in 0..(RECORDS_PER_SECOND + 8) {
            assert_eq!(w.connect(sk), -i64::from(EPERM), "refused every time");
        }
        assert_eq!(w.records().len(), RECORDS_PER_SECOND as usize);
        assert_eq!(count(&mut w, HELD), 8);
        // The same session, another rule: a budget of its own.
        w.named(b"/tmp/s.sock", R_SSH_AGENT, Verdict::Refused);
        let other = w.unix_sock(b"/tmp/s.sock", None, 78);
        assert_eq!(w.connect(other), -i64::from(EPERM));
        assert_eq!(w.records().len(), 1, "another rule's budget");
        // Another session: its own budget.
        let cg = w.cgroup(1, 0x52, None);
        w.caller_in(cg);
        assert_eq!(w.connect(sk), -i64::from(EPERM));
        assert_eq!(w.records().len(), 1, "another session's budget");
        // A second on, the first session has its budget again.
        let cg = w.cgroup(1, 0x51, None);
        w.caller_in(cg);
        w.now_ns += 1_100_000_000;
        assert_eq!(w.connect(sk), -i64::from(EPERM));
        assert_eq!(w.records().len(), 1, "a new second");
        assert_eq!(count(&mut w, HELD), 8);
        // A full ring buffer: refused still, the record counted as lost.
        w.ring_full = true;
        assert_eq!(w.connect(sk), -i64::from(EPERM));
        assert_eq!(count(&mut w, RING_FULL), 1);
    }

    /// A `SIGCONT` to a process the paused map holds, by its thread group and
    /// start, is refused, whoever sends it; any other signal to it, a
    /// `SIGCONT` to a process the map does not hold, or to one given the pid
    /// since, by its start, is let be. The low 32 bits of the signal's slot
    /// alone are read.
    #[test]
    fn a_sigcont_to_a_paused_process_is_refused_and_nothing_else() {
        let mut w = World::new();
        let held = w.task(5000, 777, None);
        let other = w.task(5001, 778, None);
        w.m.insert(fds().paused, &5000u32.to_le_bytes(), &777u64.to_le_bytes());
        let kill = |w: &mut World, t: u64, sig: u64| {
            let ctx = w.args(&[t, 0, sig, 0]);
            w.run(Prog::HoldCont, ctx)
        };
        assert_eq!(kill(&mut w, held, SIGCONT as u64), -i64::from(EPERM), "a continue refused");
        assert_eq!(kill(&mut w, held, (0xdead_0000_u64 << 32) | SIGCONT as u64), -i64::from(EPERM), "whatever the slot's high bits");
        for sig in [9u64, 15, 19, 0] {
            assert_eq!(kill(&mut w, held, sig), 0, "signal {sig} let be");
        }
        assert_eq!(kill(&mut w, other, SIGCONT as u64), 0, "a process not held");
        // The pid given to another process: its start is not the one held.
        let reused = w.task(5000, 900, None);
        assert_eq!(kill(&mut w, reused, SIGCONT as u64), 0, "another process at the pid");
        // Taken out of the map, as the daemon does before its own continue.
        w.m.remove(fds().paused, &5000u32.to_le_bytes());
        assert_eq!(kill(&mut w, held, SIGCONT as u64), 0);
        assert!(w.records().is_empty(), "nothing recorded");
    }

    /// A trace of a process the paused map holds, by its thread group and
    /// start, is refused, whoever asks; of any other process, or another given
    /// the pid since, let be.
    #[test]
    fn a_trace_of_a_paused_process_is_refused_and_of_no_other() {
        let mut w = World::new();
        let held = w.task(5000, 777, None);
        let other = w.task(5001, 778, None);
        w.m.insert(fds().paused, &5000u32.to_le_bytes(), &777u64.to_le_bytes());
        let trace = |w: &mut World, t: u64, mode: u64| {
            let ctx = w.args(&[t, mode]);
            w.run(Prog::HoldTrace, ctx)
        };
        // An attach, with real or file system credentials.
        assert_eq!(trace(&mut w, held, 0x12), -i64::from(EPERM));
        assert_eq!(trace(&mut w, held, 0x0a), -i64::from(EPERM));
        // A read of it through `/proc` is let be, Guard's own seed's and the
        // developer's.
        assert_eq!(trace(&mut w, held, 0x09), 0, "a read");
        assert_eq!(trace(&mut w, held, 0x11), 0);
        assert_eq!(trace(&mut w, other, 0x12), 0);
        let reused = w.task(5000, 900, None);
        assert_eq!(trace(&mut w, reused, 0x12), 0, "another process at the pid");
        assert!(w.records().is_empty());
    }

    /// The held map's keys for a budget key, a cgroup or a process, and a
    /// rule: how many places, and their counts together.
    fn held_of(w: &mut World, id: u64, rule: u32) -> Option<(usize, u64)> {
        let prefix = [id.to_le_bytes(), u64::from(rule).to_le_bytes()].concat();
        let rows: Vec<u64> = w.m.entries(fds().held).into_iter().filter(|(k, _)| k.len() == 24 && k[..16] == prefix[..]).map(|(_, v)| u64::from_le_bytes(v.try_into().unwrap())).collect();
        (!rows.is_empty()).then(|| (rows.len(), rows.iter().sum()))
    }

    /// Every refusal past a session's budget is counted for its session and
    /// rule, exactly, for the tripwire, so spending the budget on one refusal
    /// hides nothing; a told case is not counted; nor is a refusal within the
    /// budget, which has its record.
    #[test]
    fn refusals_past_the_budget_are_counted_for_their_session_and_rule() {
        let mut w = session_world();
        let sk = w.unix_sock(PRIVATE, Some((900, true)), 77);
        for _ in 0..RECORDS_PER_SECOND {
            assert_eq!(w.connect(sk), -i64::from(EPERM));
        }
        assert_eq!(held_of(&mut w, 0x51, R_USER_MANAGER), None, "every one recorded");
        // The budget spent, one place refused again past it: one key.
        for _ in 0..25 {
            assert_eq!(w.connect(sk), -i64::from(EPERM));
        }
        assert_eq!(held_of(&mut w, 0x51, R_USER_MANAGER), Some((1, 25)), "one place, every refusal counted");
        // A search of other sockets under the same rule, each its own name:
        // a key each.
        for i in 0..40u64 {
            let name = format!("/tmp/searched-{i}.sock");
            w.named(name.as_bytes(), R_USER_MANAGER, Verdict::Refused);
            let other = w.unix_sock(name.as_bytes(), Some((900, true)), 100 + i);
            assert_eq!(w.connect(other), -i64::from(EPERM));
        }
        // Another socket bound to the first one's name is the same place.
        let same = w.unix_sock(PRIVATE, Some((900, true)), 999);
        assert_eq!(w.connect(same), -i64::from(EPERM));
        assert_eq!(held_of(&mut w, 0x51, R_USER_MANAGER), Some((41, 66)), "each place its own");
        assert_eq!(count(&mut w, HELD), 66);
        // A second on, recorded again, and the counts kept for the daemon.
        w.now_ns += 1_100_000_000;
        assert_eq!(w.connect(sk), -i64::from(EPERM));
        assert_eq!(held_of(&mut w, 0x51, R_USER_MANAGER), Some((41, 66)));
        // Another session's are its own.
        let cg = w.cgroup(1, 0x52, None);
        w.caller_in(cg);
        for _ in 0..(RECORDS_PER_SECOND + 3) {
            w.connect(sk);
        }
        assert_eq!(held_of(&mut w, 0x52, R_USER_MANAGER), Some((1, 3)));
        // A told case past its budget is not a refusal.
        let told = w.unix_sock(b"/tmp/told.sock", None, 79);
        w.named(b"/tmp/told.sock", R_SSH_AGENT, Verdict::Told);
        for _ in 0..(RECORDS_PER_SECOND + 5) {
            assert_eq!(w.connect(told), 0);
        }
        assert_eq!(held_of(&mut w, 0x52, R_SSH_AGENT), None);
    }

    /// R-022's programs' file system, of the test's own: each folder by its
    /// path, every folder directly in /home and /root a home in the homes
    /// map, as Linux's rules name homes.
    struct Fs22 {
        dev: u32,
        folders: HashMap<String, u64>,
        next: u64,
    }

    impl Fs22 {
        fn new() -> Fs22 {
            Fs22 { dev: 0x0080_0001, folders: HashMap::new(), next: 1 }
        }

        /// A name at `path`, made afresh, of `mode`, or a name of nothing
        /// yet; its folders made along the way once each.
        fn at(&mut self, w: &mut World, path: &str, mode: Option<u16>) -> u64 {
            let mut parent = match self.folders.get("/") {
                Some(d) => *d,
                None => {
                    let i = w.inode(self.dev, 1, DIR);
                    let d = w.dentry(b"/", Some(i), None);
                    self.folders.insert("/".into(), d);
                    d
                }
            };
            let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
            let mut so_far = String::new();
            for (n, part) in parts.iter().enumerate() {
                so_far.push('/');
                so_far.push_str(part);
                if n + 1 == parts.len() {
                    let inode = mode.map(|m| {
                        self.next += 1;
                        w.inode(self.dev, self.next, m)
                    });
                    return w.dentry(part.as_bytes(), inode, Some(parent));
                }
                parent = match self.folders.get(&so_far) {
                    Some(d) => *d,
                    None => {
                        self.next += 1;
                        let i = w.inode(self.dev, self.next, DIR);
                        let d = w.dentry(part.as_bytes(), Some(i), Some(parent));
                        self.folders.insert(so_far.clone(), d);
                        if matches!(parts[..=n], ["home", _]) || parts[..=n] == ["root"] {
                            w.home(self.dev, self.next);
                        }
                        d
                    }
                };
            }
            parent
        }
    }

    const READS: u32 = crate::outside::reads::SESSION_READS;
    const REFUSED: i64 = -(EPERM as i64);

    /// A world for R-022's programs: the names table, and the caller in a
    /// script's session's cgroup, which the sessions map holds.
    fn reads_world() -> World {
        let mut w = World::new();
        w.read_names();
        let cg = w.cgroup(1, 0x51, None);
        w.caller_in(cg);
        w.session(0x51, READS);
        w
    }

    fn rename22(w: &mut World, old: u64, new: u64) -> i64 {
        let ctx = w.args(&[0x11, old, 0x12, new, 0]);
        w.run(Prog::ReadsMove, ctx)
    }

    fn link22(w: &mut World, old: u64, new: u64) -> i64 {
        let ctx = w.args(&[old, 0x13, new]);
        w.run(Prog::ReadsLink, ctx)
    }

    /// The places the held map counts for a budget key and a rule.
    fn held_places(w: &mut World, id: u64, rule: u32) -> Vec<u64> {
        let prefix = [id.to_le_bytes(), u64::from(rule).to_le_bytes()].concat();
        w.m.entries(fds().held).into_iter().filter(|(k, _)| k.len() == 24 && k[..16] == prefix[..]).map(|(k, _)| u64::from_le_bytes(k[16..].try_into().unwrap())).collect()
    }

    /// The daemon folds a recorded refusal's place from its record's bytes
    /// exactly as the programs fold the same place refused past the budget, by
    /// the same key, so the two are one place: a listener, a file refused at
    /// its source end, and a file put at one of the rule's names, its
    /// destination end.
    #[test]
    fn the_daemons_fold_of_a_record_is_the_programs_fold_of_its_place() {
        let fold = |raw: &[u8]| place_fold(raw, PLACE_KEY).expect("a record's place");
        // A listener.
        let mut w = session_world();
        let sk = w.unix_sock(PRIVATE, Some((900, true)), 77);
        for _ in 0..=RECORDS_PER_SECOND {
            w.connect(sk);
        }
        let raw = w.raw_records();
        assert_eq!(held_places(&mut w, 0x51, R_USER_MANAGER), vec![fold(&raw[0])], "a listener");
        // A file R-022 names, at its source end and at its destination's.
        let mut w = reads_world();
        let mut fs = Fs22::new();
        let env = fs.at(&mut w, "/home/dev/work/app/.env", Some(PLAIN));
        let out = fs.at(&mut w, "/tmp/p", None);
        for _ in 0..=RECORDS_PER_SECOND {
            link22(&mut w, env, out);
        }
        let raw = w.raw_records();
        assert_eq!(held_places(&mut w, 0x51, R_READS), vec![fold(&raw[0])], "the source's end");
        let mut w = reads_world();
        let plain = fs.at(&mut w, "/tmp/f", Some(PLAIN));
        let named = fs.at(&mut w, "/home/dev/work/other/.envrc", None);
        for _ in 0..=RECORDS_PER_SECOND {
            link22(&mut w, plain, named);
        }
        let raw = w.raw_records();
        assert!(matches!(record::parse(&raw[0]).unwrap().target, record::Target::Place { over: true, .. }), "the destination's end");
        assert_eq!(held_places(&mut w, 0x51, R_READS), vec![fold(&raw[0])], "the destination's end");
        // Another key, another fold: none can be worked out without it.
        assert_ne!(place_fold(&raw[0], PLACE_KEY ^ 1), Some(fold(&raw[0])));
        // A sign-in's address is not its place: its family and port are.
        let mut tcp = raw[0].clone();
        tcp[record::KIND..record::KIND + 4].copy_from_slice(&(Kind::Tcp as u32).to_le_bytes());
        let mut other = tcp.clone();
        other[record::NAME + 4..record::NAME + 20].fill(0x7f);
        assert_eq!(fold(&tcp), fold(&other), "another address, one place");
        other[record::NAME + 2] ^= 1;
        assert_ne!(fold(&tcp), fold(&other), "another port, another place");
    }

    /// A link or move of the session's own file onto one of the rule's names
    /// is keyed by the folder the name is in, so the same file tried at the
    /// name in five folders is five places, recorded and past the budget
    /// alike; and the same folder again is one.
    #[test]
    fn a_file_put_at_the_rules_name_is_keyed_by_the_folder_it_is_put_in() {
        let fold = |raw: &[u8]| place_fold(raw, PLACE_KEY).expect("a record's place");
        let mut w = reads_world();
        let mut fs = Fs22::new();
        let mine = fs.at(&mut w, "/tmp/mine", Some(PLAIN));
        let mut recorded = Vec::new();
        for i in 0..2 {
            let at = fs.at(&mut w, &format!("/home/dev/work/p{i}/.envrc"), None);
            assert_eq!(link22(&mut w, mine, at), REFUSED);
            let raw = w.raw_records();
            assert!(matches!(record::parse(&raw[0]).unwrap().target, record::Target::Place { over: true, .. }), "the destination's end");
            recorded.push(fold(&raw[0]));
        }
        assert_ne!(recorded[0], recorded[1], "recorded: two folders, two places");
        // A rename onto the name, and one over a file already at it, keyed by
        // their folders as a link is.
        for exists in [false, true] {
            let mut folds = Vec::new();
            for i in 0..2 {
                let mode = exists.then_some(PLAIN);
                let at = fs.at(&mut w, &format!("/home/dev/work/r{i}{exists}/.envrc"), mode);
                let moved = fs.at(&mut w, &format!("/tmp/mine-{i}-{exists}"), Some(PLAIN));
                assert_eq!(rename22(&mut w, moved, at), REFUSED);
                let raw = w.raw_records();
                assert!(matches!(record::parse(&raw[0]).unwrap().target, record::Target::Place { over: true, .. }), "the destination's end");
                folds.push(fold(&raw[0]));
            }
            assert_ne!(folds[0], folds[1], "renamed onto the name, over a file {exists}: two folders, two places");
        }
        // The rest of the second's budget spent, the six above among it.
        let spend = fs.at(&mut w, "/home/dev/work/p0/.envrc", None);
        for _ in 6..RECORDS_PER_SECOND {
            link22(&mut w, mine, spend);
        }
        assert_eq!(w.raw_records().len(), RECORDS_PER_SECOND as usize - 6);
        for i in 0..5 {
            let at = fs.at(&mut w, &format!("/home/dev/work/q{i}/.envrc"), None);
            assert_eq!(link22(&mut w, mine, at), REFUSED);
        }
        let again = fs.at(&mut w, "/home/dev/work/q0/.envrc", None);
        assert_eq!(link22(&mut w, mine, again), REFUSED);
        assert_eq!(held_of(&mut w, 0x51, R_READS).map(|(places, _)| places), Some(5), "past the budget: five folders, five places, the same folder again one");
    }

    /// Past the budget a place is keyed by what was refused, never by an end
    /// the session names, so a session cannot make many protected files one
    /// place by the names it links or moves them to; and one protected file is
    /// one place, whatever it is linked or moved to.
    #[test]
    fn past_the_budget_a_link_or_move_is_keyed_by_the_protected_end_alone() {
        let mut w = reads_world();
        let mut fs = Fs22::new();
        let env = fs.at(&mut w, "/home/dev/work/app/.env", Some(PLAIN));
        let spend = fs.at(&mut w, "/tmp/spend", None);
        for _ in 0..RECORDS_PER_SECOND {
            assert_eq!(link22(&mut w, env, spend), REFUSED);
        }
        assert_eq!(w.records().len(), RECORDS_PER_SECOND as usize, "the budget spent");
        for i in 0..40 {
            let to = fs.at(&mut w, &format!("/tmp/chosen-{i}"), None);
            assert_eq!(link22(&mut w, env, to), REFUSED);
        }
        assert_eq!(held_of(&mut w, 0x51, R_READS), Some((1, 40)), "one file linked to forty names: one place");
        for i in 0..10 {
            let to = fs.at(&mut w, &format!("/tmp/moved-{i}"), None);
            assert_eq!(rename22(&mut w, env, to), REFUSED);
        }
        assert_eq!(held_of(&mut w, 0x51, R_READS), Some((2, 50)), "and moved to ten: one place more, the move's");
        for i in 0..5 {
            let other = fs.at(&mut w, &format!("/home/dev/work/p{i}/.env"), Some(PLAIN));
            assert_eq!(link22(&mut w, other, spend), REFUSED);
        }
        assert_eq!(held_of(&mut w, 0x51, R_READS), Some((7, 55)), "five other files: five places");
        assert!(w.records().is_empty(), "none of them recorded");
    }

    /// A script's session is refused the rename, the exchange and the hard
    /// link of a file R-022 names, at either end, by the names the kernel
    /// keeps, whatever the daemon has learnt; told under R-022 with each
    /// end's name and the source's file.
    #[test]
    fn a_scripts_rename_or_link_of_a_file_the_rule_names_is_refused_at_either_end() {
        let mut w = reads_world();
        let mut fs = Fs22::new();
        let env = fs.at(&mut w, "/home/dev/work/app/.env", Some(PLAIN));
        let free = fs.at(&mut w, "/home/dev/work/app/sub/x", None);
        assert_eq!(rename22(&mut w, env, free), REFUSED, "mv .env sub/x");
        let r = w.records();
        assert_eq!(r.len(), 1);
        let e = &r[0];
        assert_eq!((e.kind, e.rule, e.verdict, e.level, e.cgid), (Kind::ReadsMove, R_READS, Verdict::Refused, 1, 0x51));
        let record::Target::Place { dev, ino, over, folder, source, destination, .. } = &e.target else { panic!("{:?}", e.target) };
        assert_eq!((*dev, *over, *folder, source.as_slice(), destination.as_slice()), (fs.dev, false, false, &b".env"[..], &b"x"[..]));
        assert!(*ino > 1, "the source's inode");
        // Its own file put at the name: the new end.
        let mine = fs.at(&mut w, "/home/dev/work/app/sub/mine", Some(PLAIN));
        let at_env = fs.at(&mut w, "/home/dev/work/app/.env", None);
        assert_eq!(rename22(&mut w, mine, at_env), REFUSED, "mv sub/mine .env");
        assert!(matches!(w.records()[0].target, record::Target::Place { over: true, .. }), "the destination's end");
        // An exchange with renameat2: both ends there.
        let over = fs.at(&mut w, "/home/dev/work/app/.env", Some(PLAIN));
        assert_eq!(rename22(&mut w, mine, over), REFUSED, "an exchange");
        assert_eq!(w.records().len(), 1);
        // A link, whatever the daemon knows of the file.
        let pgpass = fs.at(&mut w, "/home/dev/.pgpass", Some(PLAIN));
        let out = fs.at(&mut w, "/tmp/p", None);
        assert_eq!(link22(&mut w, pgpass, out), REFUSED, "ln ~/.pgpass /tmp/p");
        assert_eq!(w.records()[0].kind, Kind::ReadsLink);
        let old = fs.at(&mut w, "/home/dev/work/app/.env.old", Some(PLAIN));
        assert_eq!(link22(&mut w, old, out), REFUSED, "a project's .env.old no session opened");
        let plain = fs.at(&mut w, "/tmp/f", Some(PLAIN));
        let named = fs.at(&mut w, "/home/dev/work/other/.envrc", None);
        assert_eq!(link22(&mut w, plain, named), REFUSED, "a link at one of the rule's names");
        // Names folded as the open path folds them on Linux.
        let loud = fs.at(&mut w, "/home/dev/work/app/.ENV.Production", Some(PLAIN));
        assert_eq!(rename22(&mut w, loud, free), REFUSED);
        let _ = w.records();
        // What is not the rule's: let through, told nothing.
        let pkg = fs.at(&mut w, "/home/dev/work/app/package.json", Some(PLAIN));
        assert_eq!(rename22(&mut w, pkg, free), 0);
        assert_eq!(link22(&mut w, plain, out), 0);
        let home_npmrc = fs.at(&mut w, "/home/dev/.npmrc", Some(PLAIN));
        assert_eq!(rename22(&mut w, home_npmrc, free), 0, "the home's own .npmrc, R-003's");
        let project_npmrc = fs.at(&mut w, "/home/dev/work/app/.npmrc", Some(PLAIN));
        assert_eq!(rename22(&mut w, project_npmrc, free), REFUSED, "a project's .npmrc");
        let not_home = fs.at(&mut w, "/home/dev/work/.pgpass", Some(PLAIN));
        assert_eq!(rename22(&mut w, not_home, free), 0, "a .pgpass in no home");
        assert_eq!(w.records().len(), 1, "the project's .npmrc alone told");
    }

    /// As an LSM program on the `inode_rename` hook, a rename program is given
    /// the hook's four arguments, no flags, and an exchange calls the hook
    /// once each way (`security_inode_rename`): neither program reads past the
    /// fourth, and each call is refused alone where either end is the rule's
    /// or kept, so the exchange is refused at its first call, as the
    /// function's one call refuses it.
    #[test]
    fn as_an_lsm_program_an_exchange_is_refused_at_either_call() {
        let mut w = reads_world();
        let mut fs = Fs22::new();
        let env = fs.at(&mut w, "/home/dev/work/app/.env", Some(PLAIN));
        let mine = fs.at(&mut w, "/home/dev/work/app/sub/mine", Some(PLAIN));
        for (old, new) in [(mine, env), (env, mine)] {
            let ctx = w.args(&[0x11, old, 0x12, new]);
            assert_eq!(w.run(Prog::ReadsMove, ctx), REFUSED, "four arguments, either way");
        }
        assert_eq!(w.records().len(), 2);
        let f = fds();
        let mut w = session_world();
        let t = tree(&mut w);
        w.keep(f.files, RUN, 30, t.sock_inode);
        let fake = w.inode(RUN, 50, SOCK);
        let fake = w.dentry(b"fake", Some(fake), Some(t.root));
        for (old, new) in [(fake, t.sock), (t.sock, fake)] {
            let ctx = w.args(&[0x11, old, 0x12, new]);
            assert_eq!(w.run(Prog::Rename, ctx), -i64::from(EPERM), "a kept socket file exchanged, either way");
        }
        assert_eq!(w.records().len(), 2);
        // The context's fifth slot is the flags on the function but the
        // earlier programs' answer on the hook, so neither rename program
        // reads it there: every read of the context, which each keeps in R6,
        // is of one of the four arguments. On the function R-022's alone
        // reads it, to let no exchange of a renewed login through.
        let f = fds();
        for (prog, lsm_form) in [(Prog::Rename, true), (Prog::Rename, false), (Prog::ReadsMove, true), (Prog::ReadsMove, false)] {
            let k = Kernel { lsm_form, ..kernel() };
            let insns = build(prog, &k, &f).unwrap();
            let read = |i: &&Insn| i.code & 0x07 == 0x01 && i.src == R6;
            let offs: std::collections::BTreeSet<i16> = insns.iter().filter(read).map(|i| i.off).collect();
            let flags = !lsm_form && prog == Prog::ReadsMove;
            assert!(offs.iter().all(|o| [0, 8, 16, 24].contains(o) || (flags && *o == 32)), "{prog:?} reads the context at {offs:?}, LSM form {lsm_form}");
            // Loads, moves and arithmetic write their destination; stores
            // and jumps only read it.
            let writes_r6 = |i: &Insn| i.dst == R6 && matches!(i.code & 0x07, 0x00 | 0x01 | 0x04 | 0x07);
            assert!(writes_r6(&insns[0]) && insns.iter().filter(|i| writes_r6(i)).count() == 1, "{prog:?} keeps the context in R6 from its first instruction");
        }
    }

    /// What stays open for a process with no stamp, as where the stamps do
    /// not run or the kernel skipped one: it is judged by the maps as they
    /// are, so a script's root lineage has put in its session but the worker
    /// has not yet moved or put in the window map is judged by its parent's
    /// cgroup, an agent's or none, and its rename is let through; once its
    /// window entry is there, refused. The worker moves a root before it answers the first
    /// open the root makes after its exec (`drain` in `daemon.rs`), so this is
    /// the window of a root that runs before it is moved.
    #[test]
    fn a_root_not_yet_moved_or_in_the_window_is_judged_by_its_parents_cgroup() {
        let mut w = World::new();
        w.read_names();
        let agent = w.cgroup(1, 0x51, None);
        w.caller_in(agent);
        w.session(0x51, 0);
        let mut fs = Fs22::new();
        let env = fs.at(&mut w, "/home/dev/work/app/.env", Some(PLAIN));
        let free = fs.at(&mut w, "/home/dev/work/app/sub/x", None);
        let pg = fs.at(&mut w, "/home/dev/.pgpass", Some(PLAIN));
        let out = fs.at(&mut w, "/tmp/p", None);
        assert_eq!(rename22(&mut w, env, free), 0, "in the agent's cgroup, no window entry: the agent's rename, let through");
        assert_eq!(link22(&mut w, pg, out), 0);
        w.window_in(4242, 500, 0, 2, READS);
        assert_eq!(rename22(&mut w, env, free), REFUSED, "its window entry written: the script's");
        assert_eq!(link22(&mut w, pg, out), REFUSED);
        let mut top = World::new();
        top.read_names();
        let env = fs.at(&mut top, "/home/dev/work/app/.env", Some(PLAIN));
        let free = fs.at(&mut top, "/home/dev/work/app/sub/x", None);
        assert_eq!(rename22(&mut top, env, free), 0, "a top-level root in no cgroup and no window: let through");
        top.window_in(4242, 500, 0, 1, READS);
        assert_eq!(rename22(&mut top, env, free), REFUSED, "and refused once in the window");
    }

    /// A process whose last fork or exec the daemon's lineage has not applied
    /// yet, its stamp at or after the time the lineage map says lineage is
    /// applied to, is judged by the reads programs as a script's session
    /// inside another, whatever its cgroup and window say; so a script's root
    /// not yet moved, in an agent's cgroup or in none, is refused its rename
    /// and link from its exec. Once applied, it is judged by those; and so for
    /// a stamp of another process given the number, for `APPLIED_ALL`, and, in
    /// no session, for a daemon that has said nothing for longer than
    /// `LIVE_NS`.
    #[test]
    fn a_process_lineage_has_not_applied_is_judged_a_scripts_by_the_reads_programs() {
        for agent in [true, false] {
            let mut w = World::new();
            let now = w.now_ns;
            w.read_names();
            if agent {
                let cg = w.cgroup(1, 0x51, None);
                w.caller_in(cg);
                w.session(0x51, 0);
            }
            let mut fs = Fs22::new();
            let env = fs.at(&mut w, "/home/dev/work/app/.env", Some(PLAIN));
            let free = fs.at(&mut w, "/home/dev/work/app/sub/x", None);
            let pg = fs.at(&mut w, "/home/dev/.pgpass", Some(PLAIN));
            let out = fs.at(&mut w, "/tmp/p", None);
            w.lineage(now - 5_000, now - 1_000);
            assert_eq!(rename22(&mut w, env, free), 0, "agent {agent}: no stamp, as before");
            w.pending(4242, 500, now - 4_000);
            assert_eq!(rename22(&mut w, env, free), REFUSED, "agent {agent}: its exec not applied yet");
            assert_eq!(link22(&mut w, pg, out), REFUSED, "agent {agent}");
            let r = w.records();
            assert_eq!((r[0].rule, r[0].level, r[0].window), (R_READS, 2, true), "agent {agent}");
            w.lineage(now - 3_000, now - 1_000);
            assert_eq!(rename22(&mut w, env, free), 0, "agent {agent}: applied since");
            w.lineage(now - 5_000, now - LIVE_NS - 1);
            assert_eq!(rename22(&mut w, env, free), if agent { REFUSED } else { 0 }, "agent {agent}: a daemon gone");
            w.lineage(APPLIED_ALL, now);
            assert_eq!(rename22(&mut w, env, free), 0, "agent {agent}: no judgement by stamps");
            w.lineage(now - 5_000, now - 1_000);
            w.pending(4242, 499, now - 4_000);
            assert_eq!(rename22(&mut w, env, free), 0, "agent {agent}: another process given the number");
        }
    }

    /// A process in an agent's cgroup two deep, inside a remote login, is
    /// asked for its pending stamp as one in an agent's one deep is, so a
    /// script's root it starts is refused its renames from its exec, as at the
    /// console; in a script's two deep, or one the sessions map does not hold,
    /// it is judged the strict way already.
    #[test]
    fn a_process_in_an_agents_cgroup_two_deep_not_yet_applied_is_judged_a_scripts() {
        let run = |flags: Option<u32>, stamped: bool| {
            let mut w = World::new();
            let now = w.now_ns;
            w.read_names();
            let login = w.cgroup(1, 0x50, None);
            let cg = w.cgroup(2, 0x61, Some(login));
            w.caller_in(cg);
            if let Some(flags) = flags {
                w.session_in(0x61, flags, 0x50);
            }
            let mut fs = Fs22::new();
            let env = fs.at(&mut w, "/home/dev/work/app/.env", Some(PLAIN));
            let free = fs.at(&mut w, "/home/dev/work/app/sub/x", None);
            w.lineage(now - 5_000, now - 1_000);
            if stamped {
                w.pending(4242, 500, now - 4_000);
            }
            let r = rename22(&mut w, env, free);
            (r, w.records().first().map(|e| (e.level, e.cgid, e.window)))
        };
        assert_eq!(run(Some(0), false), (0, None), "an agent's inside a login, applied");
        assert_eq!(run(Some(0), true), (REFUSED, Some((2, 0, true))), "its exec not applied yet: a script's, as one deep");
        assert_eq!(run(Some(READS), true), (REFUSED, Some((2, 0x61, false))), "a script's two deep: its own");
        assert_eq!(run(None, true), (REFUSED, Some((2, 0x61, false))), "one the map does not hold: the strict way, its own");
    }

    /// And by the place programs, as a session's: a process not applied yet
    /// is refused the removal of a socket file made outside every session.
    /// The connections' programs read no stamps.
    #[test]
    fn a_process_lineage_has_not_applied_is_a_sessions_to_the_place_programs() {
        let f = fds();
        let unapplied = |stamped: bool| {
            let mut w = World::new();
            let now = w.now_ns;
            let t = tree(&mut w);
            w.keep(f.files, RUN, 30, t.sock_inode);
            w.lineage(now - 5_000, now - 1_000);
            if stamped {
                w.pending(4242, 500, now - 4_000);
            }
            (w, t)
        };
        let (mut w, t) = unapplied(false);
        assert_eq!(unlink(&mut w, t.sock), 0, "outside every session, applied");
        let (mut w, t) = unapplied(true);
        assert_eq!(unlink(&mut w, t.sock), -i64::from(EPERM), "not applied yet");
        assert_eq!(w.records()[0].level, 2);
        w.named(PRIVATE, R_USER_MANAGER, Verdict::Refused);
        let sk = w.unix_sock(PRIVATE, Some((900, true)), 77);
        assert_eq!(w.connect(sk), 0, "the stream program reads no stamp");
        assert!(w.records().is_empty());
    }

    /// The stamps: a process's exec, at `proc_exec_connector`'s exit, and a
    /// new process's fork, at `proc_fork_connector`'s, each put in the
    /// pending map by its number, with its start and the time, once the
    /// kernel has sent it to the connector and before the process runs; a
    /// thread's, whose task is not its group's leader, not.
    #[test]
    fn each_exec_is_stamped_and_a_fork_only_of_a_process_not_yet_applied() {
        let k = kernel().off;
        let stamped = |w: &mut World, tgid: u32| w.m.lookup(fds().pending, &tgid.to_le_bytes()).map(|v| (u64::from_le_bytes(v[..8].try_into().unwrap()), u64::from_le_bytes(v[8..].try_into().unwrap())));
        let world = || {
            let mut w = World::new();
            let now = w.now_ns;
            w.lineage(now - 5_000, now - 1_000);
            w
        };
        // An exec, always: its start in clock ticks, as /proc gives it.
        let mut w = world();
        let child = w.task(5000, 700, None);
        let ctx = w.args(&[child]);
        assert_eq!(w.run(Prog::Execd, ctx), 0);
        assert_eq!(stamped(&mut w, 5000), Some((700, w.now_ns)));
        // A fork of the caller lineage has applied, as the developer's tmux
        // client's of its server, is not stamped; one of a caller not yet
        // applied, or held by a window, is.
        let child = w.task(5001, 700, None);
        let ctx = w.args(&[child]);
        assert_eq!(w.run(Prog::Forked, ctx), 0);
        assert_eq!(stamped(&mut w, 5001), None, "a fork of an applied process is that process's");
        let now = w.now_ns;
        w.pending(4242, 500, now - 4_000);
        let child = w.task(5002, 700, None);
        let ctx = w.args(&[child]);
        assert_eq!(w.run(Prog::Forked, ctx), 0);
        assert_eq!(stamped(&mut w, 5002), Some((700, now)), "a fork of a process not yet applied");
        let mut w = world();
        w.window_in(4242, 500, 0, 1, crate::outside::reads::SESSION_READS);
        let child = w.task(5003, 700, None);
        let ctx = w.args(&[child]);
        assert_eq!(w.run(Prog::Forked, ctx), 0);
        assert!(stamped(&mut w, 5003).is_some(), "a fork of a process a window holds");
        // A thread is no new process, by fork or by exec.
        for prog in [Prog::Forked, Prog::Execd] {
            let thread = w.task(5004, 700, None);
            w.m.put_u64(thread + k.task_leader as u64, child);
            let ctx = w.args(&[thread]);
            assert_eq!(w.run(prog, ctx), 0);
            assert!(stamped(&mut w, 5004).is_none(), "{prog:?}: a thread");
        }
        assert!(w.records().is_empty());
    }

    /// A process's stamp goes only when its last thread ends, whichever that
    /// is, as `signal->live` says. Its first thread ending while another runs
    /// on, as an exit from the main thread does, keeps it, so the other
    /// thread's call is still judged by it; and an exec from another thread,
    /// whose `de_thread` ends the first thread before the exec is told, finds
    /// the stamp there and is stamped anew.
    #[test]
    fn a_stamp_goes_only_when_the_processs_last_thread_ends() {
        let k = kernel().off;
        let stamp_of = |w: &mut World| w.m.lookup(fds().pending, &4242u32.to_le_bytes()).map(|v| u64::from_le_bytes(v[8..].try_into().unwrap()));
        let mut w = World::new();
        let now = w.now_ns;
        w.read_names();
        let mut fs = Fs22::new();
        let env = fs.at(&mut w, "/home/dev/work/app/.env", Some(PLAIN));
        let free = fs.at(&mut w, "/home/dev/work/app/sub/x", None);
        let stamp = now - 4_000;
        w.lineage(now - 5_000, now - 1_000);
        w.pending(4242, 500, stamp);
        let leader = w.current;
        let thread = w.thread_of(leader);
        assert_eq!(rename22(&mut w, env, free), REFUSED, "before");
        // The first thread ends, the other runs on and calls.
        w.thread_ends(leader);
        assert_eq!(stamp_of(&mut w), Some(stamp), "the first thread's end keeps the stamp");
        w.current = thread;
        assert_eq!(rename22(&mut w, env, free), REFUSED, "the other thread's call, judged by it");
        // An exec from that thread, made the leader with the first's start:
        // stamped anew, and judged by the new stamp.
        w.m.put_u64(thread + k.task_leader as u64, thread);
        let ctx = w.args(&[thread]);
        assert_eq!(w.run(Prog::Execd, ctx), 0);
        assert_eq!(stamp_of(&mut w), Some(now), "the exec's stamp");
        assert_eq!(rename22(&mut w, env, free), REFUSED, "its exec not applied yet");
        // The last thread's end takes it away.
        w.thread_ends(thread);
        assert_eq!(stamp_of(&mut w), None, "the process ended");
    }

    /// A stamp the full map cannot take marks the time and is counted, and
    /// until lineage is applied past it every process with no stamp is judged
    /// a script's by the reads and place programs; a word the daemon said
    /// after the program read the time is fresh.
    #[test]
    fn a_full_pending_map_judges_every_unstamped_process_strict_until_applied_past_it() {
        let f = fds();
        let mut w = World::new();
        let now = w.now_ns;
        w.read_names();
        let mut fs = Fs22::new();
        let env = fs.at(&mut w, "/home/dev/work/app/.env", Some(PLAIN));
        let free = fs.at(&mut w, "/home/dev/work/app/sub/x", None);
        w.lineage(now - 5_000, now - 1_000);
        w.pending(9999, 1, now - 100_000_000_000);
        w.m.maps.get_mut(&f.pending).unwrap().max = Some(1);
        let child = w.task(5000, 700, None);
        let ctx = w.args(&[child]);
        assert_eq!(w.run(Prog::Execd, ctx), 0);
        assert!(w.m.lookup(f.pending, &5000u32.to_le_bytes()).is_none(), "no room");
        assert_eq!(w.m.lookup(f.overflow, &0u32.to_le_bytes()).map(|v| u64::from_le_bytes(v.try_into().unwrap())), Some(now));
        assert_eq!(count(&mut w, PENDING_FULL), 1);
        assert_eq!(rename22(&mut w, env, free), REFUSED, "no stamp, the map overflowed after lineage's applied time");
        w.lineage(now + 10, now);
        assert_eq!(rename22(&mut w, env, free), 0, "applied past the overflow");
        // A stamp not applied, the word said a moment after the program read
        // the time.
        let mut w = World::new();
        let now = w.now_ns;
        w.read_names();
        let mut fs = Fs22::new();
        let env = fs.at(&mut w, "/home/dev/work/app/.env", Some(PLAIN));
        let free = fs.at(&mut w, "/home/dev/work/app/sub/x", None);
        w.pending(4242, 500, now - 4_000);
        w.lineage(now - 5_000, now + 1);
        assert_eq!(rename22(&mut w, env, free), REFUSED, "said after now: fresh, not a daemon gone");
    }

    /// The daemon gone, its word withdrawn as the start and every end of the
    /// daemon write it, whenever the boot was, or older than `LIVE_NS`: what a
    /// session started since lineage was last applied is still refused a
    /// script's renames and links, by its cgroup or its window, one deep or
    /// two, since it may be a script nothing has placed. What it ran before
    /// is judged as before, and so is every process, on a word given up.
    #[test]
    fn a_daemon_gone_leaves_what_a_session_starts_judged_a_scripts() {
        for held in ["cgroup", "window", "inside a login", "not in the map"] {
            for gone in ["withdrawn", "withdrawn soon after the boot", "old"] {
                let mut w = World::new();
                if gone.ends_with("boot") {
                    w.now_ns = LIVE_NS - 1;
                }
                let now = w.now_ns;
                w.read_names();
                let login = w.cgroup(1, 0x50, None);
                w.session(0x50, crate::outside::reads::SESSION_LOGIN);
                let one = w.cgroup(1, 0x51, None);
                let two = w.cgroup(2, 0x61, Some(login));
                match held {
                    "cgroup" => {
                        w.caller_in(one);
                        w.session(0x51, 0);
                    }
                    "window" => w.window_in(4242, 500, 0, 1, 0),
                    "inside a login" => {
                        w.caller_in(two);
                        w.session_in(0x61, 0, 0x50);
                    }
                    _ => w.caller_in(one),
                }
                let mut fs = Fs22::new();
                let env = fs.at(&mut w, "/home/dev/work/app/.env", Some(PLAIN));
                let free = fs.at(&mut w, "/home/dev/work/app/sub/x", None);
                let word = |w: &mut World, applied: u64| match gone {
                    "old" => w.lineage(applied, now - LIVE_NS - 1),
                    _ => {
                        let v = crate::outside::keep::withdrawn(Some(&crate::outside::keep::lineage_value(applied, now - 1_000)));
                        w.m.insert(fds().lineage, &0u32.to_le_bytes(), &v);
                    }
                };
                let known = if held == "not in the map" { REFUSED } else { 0 };
                word(&mut w, now - 5_000);
                assert_eq!(rename22(&mut w, env, free), known, "{held}, {gone}: no stamp");
                w.pending(4242, 500, now - 4_000);
                assert_eq!(rename22(&mut w, env, free), REFUSED, "{held}, {gone}: started since");
                word(&mut w, now - 3_000);
                assert_eq!(rename22(&mut w, env, free), known, "{held}, {gone}: applied before the end");
                w.m.insert(fds().overflow, &0u32.to_le_bytes(), &(now - 2_000).to_le_bytes());
                w.pending(4242, 499, now - 4_000);
                assert_eq!(rename22(&mut w, env, free), REFUSED, "{held}, {gone}: no stamp, the map overflowed since");
                word(&mut w, crate::outside::keep::WITHDRAWN.0);
                assert_eq!(rename22(&mut w, env, free), known, "{held}, {gone}: given up");
            }
        }
    }

    /// And never the developer: with the daemon gone no process outside every
    /// session is judged by its stamp, nor one in a remote login's own
    /// session, by its cgroup or its window, by R-022's programs; and none
    /// outside every session by the place programs. A word withdrawn is not
    /// taken for a fresh one in the first seconds after the boot.
    #[test]
    fn a_daemon_gone_judges_none_of_the_developers_processes_by_its_stamp() {
        let f = fds();
        for held in ["nothing", "a login's cgroup", "a login's window"] {
            for (old, boot) in [(false, false), (false, true), (true, false)] {
                let mut w = World::new();
                if boot {
                    w.now_ns = LIVE_NS - 1;
                }
                let now = w.now_ns;
                w.read_names();
                match held {
                    "a login's cgroup" => {
                        let cg = w.cgroup(1, 0x50, None);
                        w.caller_in(cg);
                        w.session(0x50, crate::outside::reads::SESSION_LOGIN);
                    }
                    "a login's window" => w.window_in(4242, 500, 0, 1, crate::outside::reads::SESSION_LOGIN),
                    _ => {}
                }
                let mut fs = Fs22::new();
                let env = fs.at(&mut w, "/home/dev/work/app/.env", Some(PLAIN));
                let free = fs.at(&mut w, "/home/dev/work/app/sub/x", None);
                let pg = fs.at(&mut w, "/home/dev/.pgpass", Some(PLAIN));
                let out = fs.at(&mut w, "/tmp/p", None);
                w.pending(4242, 500, now - 4_000);
                w.m.insert(f.overflow, &0u32.to_le_bytes(), &(now - 2_000).to_le_bytes());
                w.lineage(now - 5_000, now - 1_000);
                assert_eq!(rename22(&mut w, env, free), REFUSED, "{held}: the word standing");
                w.records();
                if old {
                    w.lineage(now - 5_000, now - LIVE_NS - 1);
                } else {
                    let v = crate::outside::keep::withdrawn(Some(&crate::outside::keep::lineage_value(now - 5_000, now - 1_000)));
                    w.m.insert(f.lineage, &0u32.to_le_bytes(), &v);
                }
                assert_eq!((rename22(&mut w, env, free), link22(&mut w, pg, out)), (0, 0), "{held}, old {old}");
                if held == "nothing" {
                    let t = tree(&mut w);
                    w.keep(f.files, RUN, 30, t.sock_inode);
                    assert_eq!(unlink(&mut w, t.sock), 0, "old {old}: and the place programs too");
                }
                assert!(w.records().is_empty(), "{held}, old {old}: nor told");
            }
        }
    }

    /// With the daemon gone a fork of what a session started since is stamped
    /// as while it runs, so a script that forks without an exec is judged by
    /// it too; one of a process lineage had applied is not.
    #[test]
    fn a_daemon_gone_still_stamps_the_forks_of_what_is_not_applied() {
        for (parent, stamped) in [(4_000, true), (6_000, false)] {
            let mut w = World::new();
            let now = w.now_ns;
            w.lineage(now - 5_000, 0);
            w.pending(4242, 500, now - parent);
            let child = w.task(5002, 700, None);
            let ctx = w.args(&[child]);
            assert_eq!(w.run(Prog::Forked, ctx), 0);
            assert_eq!(w.m.lookup(fds().pending, &5002u32.to_le_bytes()).is_some(), stamped);
        }
    }

    /// The overflow time is the latest of every program's that found no room,
    /// by a compare and exchange, so one that read an earlier time and wrote
    /// last leaves the later one; and the interpreter runs the exchange as the
    /// kernel does.
    #[test]
    fn the_overflow_time_is_the_latest_of_those_that_found_no_room() {
        let f = fds();
        let mut w = World::new();
        let now = w.now_ns;
        w.lineage(now - 5_000, now - 1_000);
        w.pending(9999, 1, now - 100_000_000_000);
        w.m.maps.get_mut(&f.pending).unwrap().max = Some(1);
        let overflow = |w: &mut World| w.m.lookup(f.overflow, &0u32.to_le_bytes()).map(|v| u64::from_le_bytes(v.try_into().unwrap()));
        // Another processor's later time, written first.
        w.m.insert(f.overflow, &0u32.to_le_bytes(), &(now + 50).to_le_bytes());
        let child = w.task(5000, 700, None);
        let ctx = w.args(&[child]);
        assert_eq!(w.run(Prog::Execd, ctx), 0);
        assert_eq!(overflow(&mut w), Some(now + 50), "the later time kept");
        assert_eq!(count(&mut w, PENDING_FULL), 1);
        // An earlier one is raised to this one's.
        w.m.insert(f.overflow, &0u32.to_le_bytes(), &(now - 50).to_le_bytes());
        let child = w.task(5001, 700, None);
        let ctx = w.args(&[child]);
        assert_eq!(w.run(Prog::Execd, ctx), 0);
        assert_eq!(overflow(&mut w), Some(now));
        let mut m = crate::outside::vm::Machine::new();
        let cell = m.alloc(8);
        m.put_u64(cell, 7);
        let mut a = Asm::new();
        a.op(mov_imm(R0, 7)).ops(&wide(R7, cell, 0)).op(mov_imm(R8, 9)).op(cmpxchg(R7, 0, R8)).op(exit());
        let prog = a.assemble().unwrap();
        let ran = crate::outside::vm::run(&prog, &mut m, 0, &mut HashMap::new(), &mut HashMap::new()).map(|r| r.r0);
        assert_eq!((ran, u64::from_le_bytes(m.read(cell, 8).try_into().unwrap())), (Ok(7), 9), "exchanged where it matched, the old value given");
        m.put_u64(cell, 8);
        let ran = crate::outside::vm::run(&prog, &mut m, 0, &mut HashMap::new(), &mut HashMap::new()).map(|r| r.r0);
        assert_eq!((ran, u64::from_le_bytes(m.read(cell, 8).try_into().unwrap())), (Ok(8), 8), "left where it did not");
    }

    /// The records with no cgroup share a budget as well, four processes'
    /// worth, so a session's many processes judged by their stamps get no more
    /// into the ring between them.
    #[test]
    fn the_records_with_no_cgroup_share_a_budget_as_well() {
        let mut w = World::new();
        let now = w.now_ns;
        w.read_names();
        let mut fs = Fs22::new();
        let env = fs.at(&mut w, "/home/dev/work/app/.env", Some(PLAIN));
        let free = fs.at(&mut w, "/home/dev/work/app/sub/x", None);
        w.lineage(now - 5_000, now - 1_000);
        let mut told = 0;
        for i in 0..10u32 {
            let tgid = 4300 + i;
            w.pid_tgid = (u64::from(tgid) << 32) | u64::from(tgid);
            w.pending(tgid, 500, now - 4_000);
            for _ in 0..40 {
                assert_eq!(rename22(&mut w, env, free), REFUSED, "every call refused, whatever is told");
            }
            told += w.records().len();
        }
        assert_eq!(told, SHARED_RECORDS_PER_SECOND as usize);
    }

    /// A process judged by its stamp has a record budget of its own, not one
    /// shared by every such process.
    #[test]
    fn each_process_judged_by_its_stamp_has_its_own_budget() {
        let mut w = World::new();
        let now = w.now_ns;
        w.read_names();
        let mut fs = Fs22::new();
        let env = fs.at(&mut w, "/home/dev/work/app/.env", Some(PLAIN));
        let free = fs.at(&mut w, "/home/dev/work/app/sub/x", None);
        w.lineage(now - 5_000, now - 1_000);
        w.pending(4242, 500, now - 4_000);
        for _ in 0..40 {
            assert_eq!(rename22(&mut w, env, free), REFUSED);
        }
        assert_eq!(w.records().len(), RECORDS_PER_SECOND as usize, "the first process's budget spent");
        w.pid_tgid = (4300 << 32) | 4301;
        w.pending(4300, 500, now - 4_000);
        assert_eq!(rename22(&mut w, env, free), REFUSED);
        assert_eq!(w.records().len(), 1, "another's budget is its own");
    }

    /// The folder-qualified names fall to no two renames. The file renamed out
    /// of `.cursor` or `.gemini` is refused by its name and its folder's, and
    /// the folder's own renaming by its name; and so is a home's folder that
    /// holds such files at a fixed place, and each folder between a home and
    /// one.
    #[test]
    fn a_scripts_rename_of_a_folder_that_holds_them_is_refused() {
        let mut w = reads_world();
        let mut fs = Fs22::new();
        let free = fs.at(&mut w, "/home/dev/work/app/c2", None);
        for (file, folder) in [("/home/dev/work/app/.cursor/mcp.json", "/home/dev/work/app/.cursor"), ("/home/dev/work/app/.gemini/settings.json", "/home/dev/work/app/.gemini")] {
            let f = fs.at(&mut w, file, Some(PLAIN));
            assert_eq!(rename22(&mut w, f, free), REFUSED, "{file} renamed out");
            let d = fs.at(&mut w, folder, Some(DIR));
            assert_eq!(rename22(&mut w, d, free), REFUSED, "{folder} renamed");
            let r = w.records();
            assert!(matches!(r[0].target, record::Target::Place { folder: false, .. }), "{file}: a file's match");
            assert!(matches!(r[1].target, record::Target::Place { folder: true, .. }), "{folder}: a folder's match");
        }
        for folder in ["/home/dev/.local", "/home/dev/.local/share", "/home/dev/.local/share/fish", "/home/dev/.config", "/home/dev/.config/Claude", "/home/dev/.codex", "/root/.zsh_sessions", "/home/dev/.zsh_sessions"] {
            let d = fs.at(&mut w, folder, Some(DIR));
            assert_eq!(rename22(&mut w, d, free), REFUSED, "{folder}");
        }
        // Its own folder put at such a name.
        let mine = fs.at(&mut w, "/home/dev/work/app/mine", Some(DIR));
        let at_cursor = fs.at(&mut w, "/home/dev/work/other/.cursor", None);
        assert_eq!(rename22(&mut w, mine, at_cursor), REFUSED, "a folder of its own renamed to .cursor");
        let file = fs.at(&mut w, "/home/dev/work/app/plain", Some(PLAIN));
        assert_eq!(rename22(&mut w, file, at_cursor), 0, "a file named as such a folder carries nothing");
        for path in ["/home/dev/work/.local", "/home/dev/work/app/src", "/home/dev/.cursorx", "/home/dev/work/.config"] {
            let d = fs.at(&mut w, path, Some(DIR));
            assert_eq!(rename22(&mut w, d, free), 0, "{path}");
        }
        // An entry within ~/.zsh_sessions, to eight folders up.
        let deep = fs.at(&mut w, "/home/dev/.zsh_sessions/a/b/c/d/e/f/g/h", Some(PLAIN));
        assert_eq!(rename22(&mut w, deep, free), REFUSED);
        let deeper = fs.at(&mut w, "/home/dev/.zsh_sessions/a/b/c/d/e/f/g/h/i", Some(PLAIN));
        assert_eq!(rename22(&mut w, deeper, free), 0, "past the walk, the limit stated");
    }

    /// Agents and the developer untouched; a script's session by its kind
    /// in the sessions map at either depth, the strict way with no entry,
    /// and a window's process by the window's session.
    #[test]
    fn only_a_scripts_session_is_refused() {
        let run = |w: &mut World| {
            let mut fs = Fs22::new();
            let env = fs.at(w, "/home/dev/work/app/.env", Some(PLAIN));
            let free = fs.at(w, "/home/dev/work/app/x", None);
            let r = rename22(w, env, free);
            (r, w.records().len())
        };
        let mut w = World::new();
        w.read_names();
        assert_eq!(run(&mut w), (0, 0), "outside every session");
        let mut w = World::new();
        w.read_names();
        let root = w.cgroup(0, 1, None);
        w.caller_in(root);
        assert_eq!(run(&mut w), (0, 0), "at the hierarchy's root");
        let mut w = World::new();
        w.read_names();
        let cg = w.cgroup(1, 0x52, None);
        w.caller_in(cg);
        w.session(0x52, 0);
        for (kept, more) in [(false, 1), (true, 2)] {
            w.kept = kept;
            let asks = *w.cgroup_asks.borrow();
            assert_eq!(run(&mut w), (0, 0), "an agent's session");
            assert_eq!(*w.cgroup_asks.borrow(), asks + more, "its session asked once, on the match, and once by the second test");
        }
        let mut w = World::new();
        w.read_names();
        let cg = w.cgroup(1, 0x53, None);
        w.caller_in(cg);
        assert_eq!(run(&mut w), (REFUSED, 1), "a session the map does not hold: the strict way");
        // Two deep, by its entry's kind and never by its depth: an agent's
        // session inside a remote login, whose entry is an agent's, is
        // untouched as at the console; a script's inside another is refused;
        // one the map does not hold, the strict way.
        let mut w = World::new();
        w.read_names();
        let outer = w.cgroup(1, 0x52, None);
        let inner = w.cgroup(2, 0x61, Some(outer));
        w.caller_in(inner);
        w.session(0x61, 0);
        assert_eq!(run(&mut w), (0, 0), "depth 2, an agent's inside a login");
        let mut w = World::new();
        w.read_names();
        let outer = w.cgroup(1, 0x52, None);
        let inner = w.cgroup(2, 0x61, Some(outer));
        w.caller_in(inner);
        w.session(0x61, READS);
        assert_eq!(run(&mut w), (REFUSED, 1), "depth 2, a script's inside another's");
        let mut w = World::new();
        w.read_names();
        let outer = w.cgroup(1, 0x52, None);
        let inner = w.cgroup(2, 0x61, Some(outer));
        w.caller_in(inner);
        assert_eq!(run(&mut w), (REFUSED, 1), "depth 2, a session the map does not hold: the strict way");
        // A window's process: a script's root inside an agent's session
        // before its move, judged by the window's deeper session; an
        // agent's root before its move untouched.
        let mut w = World::new();
        w.read_names();
        let cg = w.cgroup(1, 0x52, None);
        w.caller_in(cg);
        w.session(0x52, 0);
        w.window_in(4242, 500, 0x77, 2, READS);
        assert_eq!(run(&mut w), (REFUSED, 1), "the nested script's root, by its window");
        let mut w = World::new();
        w.read_names();
        w.window_in(4242, 500, 0, 1, 0);
        assert_eq!(run(&mut w), (0, 0), "an agent's root before its move");
        let mut w = World::new();
        w.read_names();
        w.window_in(4242, 500, 0, 1, READS);
        assert_eq!(run(&mut w), (REFUSED, 1), "a script's root before its move");
        // Observe mode: let through, told as a would-be refusal.
        let mut w = reads_world();
        w.observe = true;
        let mut fs = Fs22::new();
        let env = fs.at(&mut w, "/home/dev/work/app/.env", Some(PLAIN));
        let free = fs.at(&mut w, "/home/dev/work/app/x", None);
        assert_eq!(rename22(&mut w, env, free), 0);
        assert_eq!(w.records()[0].verdict, Verdict::WouldRefuse);
    }

    /// Each rename and link on the machine runs these programs, so a name
    /// no table holds costs R-022 no ask of the cgroups, whose lock every
    /// call would otherwise take; the second test, where it is in, asks once
    /// and first, in place of up to two folders' looks at each step up.
    #[test]
    fn a_name_not_the_rules_costs_no_ask_of_the_cgroups() {
        for (kept, each) in [(false, 0), (true, 1)] {
            let mut w = reads_world();
            w.kept = kept;
            let mut fs = Fs22::new();
            let a = fs.at(&mut w, "/home/dev/work/app/target/debug/x.tmp", Some(PLAIN));
            let b = fs.at(&mut w, "/home/dev/work/app/target/debug/x", Some(PLAIN));
            assert_eq!(rename22(&mut w, a, b), 0);
            assert_eq!(*w.cgroup_asks.borrow(), each);
            assert_eq!(link22(&mut w, a, b), 0);
            assert_eq!(*w.cgroup_asks.borrow(), 2 * each);
        }
    }

    /// The programs, run in the interpreter, refuse exactly what the table
    /// walked as `reads::judge` walks it matches, which a test in `reads.rs`
    /// holds alike with the policy: for each path of its corpus, a file
    /// renamed away from it, a folder renamed away from it, and a file
    /// renamed to it.
    #[test]
    fn the_programs_refuse_what_the_table_and_the_policy_name() {
        let table = crate::outside::reads::table(&policy::reads::NAMES_ON_LINUX).unwrap();
        let mut n = 0;
        for path in crate::outside::reads::tests::corpus() {
            let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
            let chain: Vec<&[u8]> = parts.iter().rev().map(|p| p.as_bytes()).collect();
            let home = |j: usize| {
                let above = &parts[..parts.len() - 1 - j];
                matches!(above, ["home", _]) || above == ["root"]
            };
            for (dir, to) in [(false, false), (true, false), (false, true)] {
                let want = crate::outside::reads::judge(&table, &chain, &home, dir).is_some();
                let mut w = reads_world();
                let mut fs = Fs22::new();
                let other = fs.at(&mut w, "/tmp/guard-other/free", if to { Some(PLAIN) } else { None });
                let end = fs.at(&mut w, &path, if to { None } else { Some(if dir { DIR } else { PLAIN }) });
                let got = if to { rename22(&mut w, other, end) } else { rename22(&mut w, end, other) };
                assert_eq!(got == REFUSED, want, "{path}: a folder {dir}, renamed to it {to}");
                n += 1;
            }
        }
        assert!(n > 6_000, "{n} runs");
    }

    /// The fold of a name's capitals, eight bytes at a time, gives what
    /// Rust's ASCII folding gives for every byte.
    #[test]
    fn a_names_capitals_are_folded_as_the_table_folds_them() {
        for word in 0..32u64 {
            let bytes: [u8; 8] = std::array::from_fn(|i| (word * 8 + i as u64) as u8);
            let mut a = Asm::new();
            a.ops(&wide(R1, u64::from_le_bytes(bytes), 0)).op(store(DW, R10, NKEY + 8, R1));
            fold(&mut a);
            a.op(load(DW, R0, R10, NKEY + 8)).op(exit());
            let code = a.assemble().unwrap();
            let ran = vm::run(&code, &mut Machine::new(), 0, &mut HashMap::new(), &mut HashMap::new()).expect("runs");
            assert_eq!(ran.r0.to_le_bytes(), bytes.map(|b| b.to_ascii_lowercase()), "{bytes:?}");
        }
    }

    /// procfs's magic, and ext4's, which no entry of the rule's is on.
    const PROC: u32 = PROC_SUPER_MAGIC as u32;
    const EXT4: u32 = 0xef53;

    /// A process's entry in procfs named `name`, opened: a file whose inode
    /// lies inside procfs's own, of the process whose `struct pid` is `pid`,
    /// on a file system of `magic`.
    fn proc_file(w: &mut World, name: &[u8], pid: u64, magic: u32) -> u64 {
        let k = kernel().off;
        let pr = kernel().proc.unwrap();
        let own = w.m.alloc(256);
        w.m.put_u64(own + pr.proc_pid as u64, pid);
        let inode = own + pr.proc_vfs_inode as u64;
        let sb = w.m.alloc(32);
        w.m.put_u64(inode + k.inode_sb as u64, sb);
        w.m.put_u64(sb + pr.sb_magic as u64, u64::from(magic));
        let d = w.dentry(name, Some(inode), None);
        let file = w.m.alloc(64);
        w.m.put_u64(file + k.file_inode as u64, inode);
        w.m.put_u64(file + pr.file_dentry as u64, d);
        file
    }

    /// The `struct pid` numbered `nr` in the first namespace, `task`'s own.
    fn pid_of(w: &mut World, task: u64, nr: u32) -> u64 {
        let pid = w.m.alloc(128);
        w.m.put_u32(pid + kernel().off.pid_nr as u64, nr);
        w.m.put_u64(task + kernel().proc.unwrap().task_thread_pid as u64, pid);
        pid
    }

    /// `security_file_open(file)`.
    fn open(w: &mut World, file: u64) -> i64 {
        let ctx = w.args(&[file]);
        w.run(Prog::ProcOpen, ctx)
    }

    /// A process outside every session, 900, started 10 ticks after boot:
    /// its task and its `struct pid`.
    fn outsider(w: &mut World) -> (u64, u64) {
        let t = w.task(900, 10, None);
        let root = w.cgroup(0, 1, None);
        w.in_cgroup(t, root);
        let pid = pid_of(w, t, 900);
        (t, pid)
    }

    /// R-029: a session is refused the `environ` and the `auxv` of a process
    /// outside it, by `/proc/PID/` and `/proc/PID/task/TID/` alike, each told
    /// with the process read, by its number and start, and the entry; and a
    /// process of another session's.
    #[test]
    fn a_session_is_refused_another_processs_environment_and_auxiliary_vector() {
        use policy::environ::Entry;
        for (name, entry) in [(&b"environ"[..], Entry::Environ), (b"auxv", Entry::Auxv)] {
            let mut w = session_world();
            let (_, pid) = outsider(&mut w);
            let file = proc_file(&mut w, name, pid, PROC);
            assert_eq!(open(&mut w, file), -i64::from(EPERM), "{entry:?}");
            let r = w.records();
            assert_eq!(r.len(), 1, "{entry:?}");
            let e = &r[0];
            assert_eq!((e.kind, e.rule, e.verdict, e.pid, e.tid, e.level, e.cgid, e.window), (Kind::Proc, R_PROC, Verdict::Refused, 4242, 4243, 1, 0x51, false));
            assert_eq!(e.target, record::Target::Proc { pid: 900, tid: 900, start: 10 * 10_000_000 + 4_000_000, entry });
        }
        // A thread's own entry, as /proc/900/task/901/environ: the process
        // read named by its thread group.
        let mut w = session_world();
        let (leader, _) = outsider(&mut w);
        let thread = w.thread_of(leader);
        w.tasks.insert(901, thread);
        let root = w.cgroup(0, 1, None);
        w.in_cgroup(thread, root);
        let pid = pid_of(&mut w, thread, 901);
        let file = proc_file(&mut w, b"environ", pid, PROC);
        assert_eq!(open(&mut w, file), -i64::from(EPERM), "a thread's entry");
        assert!(matches!(w.records()[0].target, record::Target::Proc { pid: 900, tid: 901, .. }), "the process and its thread");
        // A process of another session's.
        let mut w = session_world();
        let t = w.task(902, 10, None);
        let other = w.cgroup(1, 0x53, None);
        w.in_cgroup(t, other);
        let pid = pid_of(&mut w, t, 902);
        let file = proc_file(&mut w, b"auxv", pid, PROC);
        assert_eq!(open(&mut w, file), -i64::from(EPERM), "another session's");
    }

    /// Every other open is let through untouched, with no ask of the
    /// cgroups: a file of the same name on another file system, any other
    /// entry of procfs, a longer or shorter name, another spelling; and an
    /// open the hook gives no file, no inode or no file system for.
    #[test]
    fn what_is_not_another_processs_environ_or_auxv_is_untouched_and_costs_no_ask() {
        let mut w = session_world();
        let (_, pid) = outsider(&mut w);
        for (name, magic) in [
            (&b"environ"[..], EXT4),
            (b"auxv", EXT4),
            (b"cmdline", PROC),
            (b"maps", PROC),
            (b"mem", PROC),
            (b"environX", PROC),
            (b"enviro", PROC),
            (b"auxv\0", PROC),
            (b"Environ", PROC),
            (b"auxw", PROC),
            (b"status", PROC),
            (b"", PROC),
        ] {
            let file = proc_file(&mut w, name, pid, magic);
            assert_eq!(open(&mut w, file), 0, "{name:?} on {magic:#x}");
        }
        let ctx = w.args(&[0]);
        assert_eq!(w.run(Prog::ProcOpen, ctx), 0, "no file");
        let bare = w.m.alloc(64);
        assert_eq!(open(&mut w, bare), 0, "a file with no inode");
        let file = proc_file(&mut w, b"environ", pid, PROC);
        let inode = u64::from_le_bytes(w.m.read(file + kernel().off.file_inode as u64, 8).try_into().unwrap());
        w.m.put_u64(inode + kernel().off.inode_sb as u64, 0);
        assert_eq!(open(&mut w, file), 0, "an inode with no file system");
        assert!(w.records().is_empty());
        assert_eq!(*w.cgroup_asks.borrow(), 0, "only procfs's environ and auxv cost the session's check");
    }

    /// A device node opened: a `struct file` opened with `fmode`, whose inode
    /// is of `mode` and, for a node, of kernel number `rdev`, which names
    /// `name` in its folder; made by no path the program reads.
    fn dev_file(w: &mut World, name: &[u8], mode: u16, rdev: u32, fmode: u32) -> u64 {
        let k = kernel();
        let d = k.dev.clone().unwrap();
        let inode = w.inode(7, 4242, mode);
        w.m.put_u32(inode + d.inode_rdev as u64, rdev);
        let dentry = w.dentry(name, Some(inode), None);
        let file = w.m.alloc(64);
        w.m.put_u64(file + k.off.file_inode as u64, inode);
        w.m.put_u64(file + k.proc.unwrap().file_dentry as u64, dentry);
        w.m.put_u32(file + d.file_mode as u64, fmode);
        file
    }

    /// `security_file_open(file)`, for the device program.
    fn dev_call(w: &mut World, file: u64) -> i64 {
        let ctx = w.args(&[file]);
        w.run(Prog::DevOpen, ctx)
    }

    const CHR: u16 = 0o020_660;
    const BLK: u16 = 0o060_660;
    const READ: u32 = 1;
    const WRITE: u32 = 2;

    fn mk(major: u32, minor: u32) -> u32 {
        policy::devices::mkdev(major, minor).expect("fits")
    }

    /// R-102 by the interpreter, with the defaults: each capture node, told
    /// for a read and for a write alike; each raw node refused for a write
    /// and told for a read, every record naming the node by its kernel number
    /// and whether it is a raw one and was written.
    #[test]
    fn a_session_is_told_its_open_of_a_capture_node_and_refused_its_write_of_a_raw_one() {
        let capture = [(13, 64), (13, 0), (13, 63), (29, 0), (81, 0), (116, 1), (10, 223), (10, 239)];
        for (major, minor) in capture {
            for fmode in [READ, WRITE, READ | WRITE] {
                let mut w = session_world();
                let file = dev_file(&mut w, b"anything", CHR, mk(major, minor), fmode);
                assert_eq!(dev_call(&mut w, file), 0, "{major}:{minor} mode {fmode}: told, let through");
                let r = w.records();
                assert_eq!(r.len(), 1, "{major}:{minor} mode {fmode}");
                let e = &r[0];
                assert_eq!((e.kind, e.rule, e.verdict, e.pid, e.tid, e.level, e.cgid, e.window), (Kind::Device, R_DEVICE, Verdict::Told, 4242, 4243, 1, 0x51, false), "{major}:{minor}");
                assert_eq!(e.target, record::Target::Device { rdev: mk(major, minor), raw: false, write: false }, "{major}:{minor}");
            }
        }
        let raw = [(CHR, 1, 1), (CHR, 1, 2), (CHR, 1, 4), (CHR, 21, 0), (CHR, 21, 255), (BLK, 8, 0), (BLK, 259, 1), (BLK, 7, 3), (BLK, 11, 0), (BLK, 0, 0), (BLK, 13, 64)];
        for (mode, major, minor) in raw {
            let mut w = session_world();
            let file = dev_file(&mut w, b"sda", mode, mk(major, minor), WRITE);
            assert_eq!(dev_call(&mut w, file), -i64::from(EPERM), "{mode:o} {major}:{minor}: a write is refused");
            let r = w.records();
            assert_eq!((r.len(), r[0].kind, r[0].rule, r[0].verdict), (1, Kind::Device, R_DEVICE, Verdict::Refused), "{major}:{minor}");
            assert_eq!(r[0].target, record::Target::Device { rdev: mk(major, minor), raw: true, write: true });
            let mut w = session_world();
            let file = dev_file(&mut w, b"sda", mode, mk(major, minor), READ | WRITE);
            assert_eq!(dev_call(&mut w, file), -i64::from(EPERM), "{mode:o} {major}:{minor}: an open for both is a write");
            let mut w = session_world();
            let file = dev_file(&mut w, b"sda", mode, mk(major, minor), READ);
            assert_eq!(dev_call(&mut w, file), 0, "{mode:o} {major}:{minor}: a read is told");
            let r = w.records();
            assert_eq!((r.len(), r[0].verdict), (1, Verdict::Told));
            assert_eq!(r[0].target, record::Target::Device { rdev: mk(major, minor), raw: true, write: false });
        }
    }

    /// NVMe's controller and generic namespace nodes have the majors the kernel
    /// gave them at this boot, which the program is made with: a character
    /// node at one is raw, refused for a write and told for a read; with none
    /// given the same nodes are not judged, and a node beside one is not.
    #[test]
    fn a_character_node_at_a_major_given_for_nvme_is_raw_and_one_beside_it_is_not() {
        for (major, minor) in [(239, 0), (239, 17), (240, 0), (240, 0xf_ffff)] {
            let mut w = session_world();
            w.dev_raw_majors = vec![239, 240];
            let file = dev_file(&mut w, b"nvme0", CHR, mk(major, minor), WRITE);
            assert_eq!(dev_call(&mut w, file), -i64::from(EPERM), "{major}:{minor}: a write is refused");
            let r = w.records();
            assert_eq!((r.len(), r[0].verdict, r[0].target.clone()), (1, Verdict::Refused, record::Target::Device { rdev: mk(major, minor), raw: true, write: true }));
            let mut w = session_world();
            w.dev_raw_majors = vec![239, 240];
            let file = dev_file(&mut w, b"nvme0", CHR, mk(major, minor), READ);
            assert_eq!(dev_call(&mut w, file), 0, "{major}:{minor}: a read is told");
            assert_eq!(w.records().iter().map(|e| e.verdict).collect::<Vec<_>>(), [Verdict::Told]);
            let mut w = session_world();
            let file = dev_file(&mut w, b"nvme0", CHR, mk(major, minor), WRITE);
            assert_eq!(dev_call(&mut w, file), 0, "{major}:{minor}: no major given, no judgement");
            assert!(w.records().is_empty());
        }
        for (mode, major) in [(CHR, 238), (CHR, 241), (0o100_644u16, 239), (0o040_755, 240)] {
            let mut w = session_world();
            w.dev_raw_majors = vec![239, 240];
            let file = dev_file(&mut w, b"x", mode, mk(major, 0), WRITE);
            assert_eq!(dev_call(&mut w, file), 0, "{mode:o} {major}");
            assert!(w.records().is_empty());
        }
        // A player of the table's own: a session's open of a node at a
        // capture major is told, not raw, whatever majors are given.
        let mut w = session_world();
        w.dev_raw_majors = vec![13];
        let file = dev_file(&mut w, b"event0", CHR, mk(13, 64), WRITE);
        assert_eq!(dev_call(&mut w, file), 0, "the capture class is asked first");
        assert_eq!(w.records().iter().map(|e| (e.verdict, e.target.clone())).collect::<Vec<_>>(), [(Verdict::Told, record::Target::Device { rdev: mk(13, 64), raw: false, write: false })]);
    }

    /// The program is the table: over every major below 260 and 4095, the
    /// minors that matter and the three kinds of node, the program's answer to
    /// a write is the one `policy::devices::class_of_with` gives, with and
    /// without majors given for NVMe.
    #[test]
    fn the_program_answers_as_the_device_table_does_over_every_major() {
        use policy::devices::{Class, class_of_with};
        let given = [239u32, 240];
        let mut disagreements = Vec::new();
        for with in [false, true] {
            let raws: &[u32] = if with { &given } else { &[] };
            for major in (0..260u32).chain([4095]) {
                for minor in [0u32, 1, 2, 4, 223, 239, 0xf_ffff] {
                    for mode in [CHR, BLK, 0o100_644u16] {
                        let mut w = session_world();
                        w.dev_raw_majors = raws.to_vec();
                        let rdev = mk(major, minor);
                        let file = dev_file(&mut w, b"n", mode, rdev, WRITE);
                        let got = dev_call(&mut w, file);
                        let want = match class_of_with(u32::from(mode), rdev, raws) {
                            Some(Class::Raw) => -i64::from(EPERM),
                            _ => 0,
                        };
                        if got != want {
                            disagreements.push((with, mode, major, minor, got, want));
                        }
                    }
                }
            }
        }
        assert!(disagreements.is_empty(), "{:?}", &disagreements[..disagreements.len().min(8)]);
    }

    /// Everything else is let through untouched, with no ask of the cgroups:
    /// a regular file, a folder, a link, a socket or a pipe with a device's
    /// numbers and a device's name, every other character node, the miscellaneous
    /// minors beside `uinput` and `uhid`, the memory major's other nodes, an
    /// open the hook gives no file or no inode for.
    #[test]
    fn what_is_no_device_of_the_rule_is_untouched_and_costs_no_ask() {
        let mut w = session_world();
        for (name, mode, rdev) in [
            (&b"mem"[..], 0o100_644u16, mk(1, 1)),
            (b"sda", 0o100_644, mk(8, 0)),
            (b"video0", 0o040_755, mk(81, 0)),
            (b"event0", 0o120_777, mk(13, 64)),
            (b"uinput", 0o140_777, mk(10, 223)),
            (b"port", 0o010_644, mk(1, 4)),
            (b"zero", 0, mk(13, 64)),
            (b"null", CHR, mk(1, 3)),
            (b"zero", CHR, mk(1, 5)),
            (b"random", CHR, mk(1, 8)),
            (b"tty", CHR, mk(5, 0)),
            (b"ptmx", CHR, mk(5, 2)),
            (b"pts", CHR, mk(136, 0)),
            (b"card0", CHR, mk(226, 0)),
            (b"fuse", CHR, mk(10, 229)),
            (b"kvm", CHR, mk(10, 232)),
            (b"tun", CHR, mk(10, 200)),
            (b"nothing", CHR, 0),
        ] {
            for fmode in [READ, WRITE] {
                let file = dev_file(&mut w, name, mode, rdev, fmode);
                assert_eq!(dev_call(&mut w, file), 0, "{name:?} {mode:o} {rdev:#x} {fmode}");
            }
        }
        let ctx = w.args(&[0]);
        assert_eq!(w.run(Prog::DevOpen, ctx), 0, "no file");
        let bare = w.m.alloc(64);
        assert_eq!(dev_call(&mut w, bare), 0, "a file with no inode");
        assert!(w.records().is_empty());
        assert_eq!(*w.cgroup_asks.borrow(), 0, "only a node of the rule's costs the session's check");
    }

    /// A process outside every session is never judged: every class, mode
    /// and write flag, leaving no record.
    #[test]
    fn outside_every_session_no_device_is_judged_or_recorded() {
        let mut w = session_world();
        w.caller_out();
        w.dev_raw_majors = vec![239];
        for (mode, major, minor) in [(CHR, 13, 64), (CHR, 81, 0), (CHR, 116, 1), (CHR, 29, 0), (CHR, 10, 223), (CHR, 10, 239), (CHR, 1, 1), (CHR, 1, 2), (CHR, 1, 4), (CHR, 21, 0), (CHR, 239, 0), (BLK, 8, 0), (BLK, 259, 1)] {
            for fmode in [READ, WRITE, READ | WRITE] {
                let file = dev_file(&mut w, b"x", mode, mk(major, minor), fmode);
                assert_eq!(dev_call(&mut w, file), 0, "{mode:o} {major}:{minor} {fmode}");
            }
        }
        assert!(w.records().is_empty());
    }

    /// Each class's three settings, in either mode: told lets through and
    /// tells, refused refuses (in observe mode lets through and tells what it
    /// would refuse), off judges none; a raw node's read is told under
    /// refused as under told; the other class's setting does not matter.
    #[test]
    fn each_device_setting_has_its_three_values_in_both_modes() {
        use policy::footholds::Setting::{self, Off, Refused, Told};
        let nodes = [("capture", CHR, 13u32, 64u32, false), ("raw memory", CHR, 1, 1, true), ("raw block", BLK, 8, 0, true)];
        for observe in [false, true] {
            for (capture, raw) in [(Off, Off), (Told, Told), (Refused, Refused), (Off, Refused), (Refused, Off), (Told, Refused), (Refused, Told)] {
                for (name, mode, major, minor, is_raw) in nodes {
                    for write in [false, true] {
                        let mut w = session_world();
                        (w.device_capture, w.device_raw, w.observe) = (capture, raw, observe);
                        let file = dev_file(&mut w, b"n", mode, mk(major, minor), if write { WRITE } else { READ });
                        let got = dev_call(&mut w, file);
                        let setting: Setting = if is_raw { raw } else { capture };
                        let (answer, verdict) = match (setting, is_raw && !write) {
                            (Off, _) => (0, None),
                            (Told, _) | (Refused, true) => (0, Some(Verdict::Told)),
                            (Refused, false) if observe => (0, Some(Verdict::WouldRefuse)),
                            (Refused, false) => (-i64::from(EPERM), Some(Verdict::Refused)),
                        };
                        let said = format!("{name} write {write} capture {capture:?} raw {raw:?} observe {observe}");
                        assert_eq!(got, answer, "{said}");
                        let r = w.records();
                        assert_eq!(r.iter().map(|e| e.verdict).collect::<Vec<_>>(), verdict.into_iter().collect::<Vec<_>>(), "{said}");
                    }
                }
            }
        }
    }

    /// A session's own processes are its own, by its own number or its
    /// cgroup, and so are those of a session inside it; a script's session
    /// inside an agent's is refused the agent's own processes and another
    /// script's.
    #[test]
    fn a_sessions_own_processes_and_those_of_a_session_inside_it_are_its_own() {
        let mut w = session_world();
        let me = w.tasks[&4242];
        let pid = pid_of(&mut w, me, 4242);
        let file = proc_file(&mut w, b"environ", pid, PROC);
        assert_eq!(open(&mut w, file), 0, "its own process");
        let child = w.task(905, 10, None);
        let mine = w.cgroup(1, 0x51, None);
        w.in_cgroup(child, mine);
        let pid = pid_of(&mut w, child, 905);
        let file = proc_file(&mut w, b"environ", pid, PROC);
        assert_eq!(open(&mut w, file), 0, "its child");
        let script = w.task(906, 10, None);
        let parent = w.cgroup(1, 0x51, None);
        let inner = w.cgroup(2, 0x99, Some(parent));
        w.in_cgroup(script, inner);
        let pid = pid_of(&mut w, script, 906);
        let file = proc_file(&mut w, b"auxv", pid, PROC);
        assert_eq!(open(&mut w, file), 0, "a script's inside it");
        assert!(w.records().is_empty());

        let mut w = World::new();
        let agent = w.cgroup(1, 0x51, None);
        let script = w.cgroup(2, 0x52, Some(agent));
        w.caller_in(script);
        let a = w.task(907, 10, None);
        w.in_cgroup(a, agent);
        let pid = pid_of(&mut w, a, 907);
        let file = proc_file(&mut w, b"environ", pid, PROC);
        assert_eq!(open(&mut w, file), -i64::from(EPERM), "the agent's, outside the script's session");
        let o = w.task(908, 10, None);
        let other = w.cgroup(2, 0x53, Some(agent));
        w.in_cgroup(o, other);
        let pid = pid_of(&mut w, o, 908);
        let file = proc_file(&mut w, b"environ", pid, PROC);
        assert_eq!(open(&mut w, file), -i64::from(EPERM), "another script's");
        let own = w.task(909, 10, None);
        let same = w.cgroup(2, 0x52, Some(agent));
        w.in_cgroup(own, same);
        let pid = pid_of(&mut w, own, 909);
        let file = proc_file(&mut w, b"environ", pid, PROC);
        assert_eq!(open(&mut w, file), 0, "the script's own");
        assert_eq!(w.records().iter().map(|e| e.level).collect::<Vec<_>>(), [2, 2]);
    }

    /// An agent's session inside a remote login, two deep, reads the
    /// environment of a script it started, beside it below the login, held
    /// inside the agent's by the sessions map, as at the console; a script the
    /// login started and one the map does not hold stay refused, and so does
    /// the agent's from its script.
    #[test]
    fn an_agent_inside_a_login_reads_its_own_scripts_environment() {
        let world = || {
            let mut w = World::new();
            let login = w.cgroup(1, 0x50, None);
            let agent = w.cgroup(2, 0x61, Some(login));
            w.session_in(0x61, 0, 0x50);
            let mine = w.cgroup(2, 0x62, Some(login));
            w.session_in(0x62, READS, 0x61);
            let theirs = w.cgroup(2, 0x63, Some(login));
            w.session_in(0x63, READS, 0x50);
            let unheld = w.cgroup(2, 0x64, Some(login));
            (w, agent, [mine, theirs, unheld])
        };
        let (mut w, agent, targets) = world();
        w.caller_in(agent);
        let mut got = Vec::new();
        for (i, cg) in targets.into_iter().enumerate() {
            let nr = 910 + i as u32;
            let t = w.task(nr, 10, None);
            w.in_cgroup(t, cg);
            let pid = pid_of(&mut w, t, nr);
            let file = proc_file(&mut w, b"environ", pid, PROC);
            got.push(open(&mut w, file));
        }
        assert_eq!(got, [0, REFUSED, REFUSED], "its own script's, the login's script's, an unheld one's");
        let (mut w, agent, [mine, ..]) = world();
        w.caller_in(mine);
        let t = w.task(913, 10, None);
        w.in_cgroup(t, agent);
        let pid = pid_of(&mut w, t, 913);
        let file = proc_file(&mut w, b"environ", pid, PROC);
        assert_eq!(open(&mut w, file), REFUSED, "the script, the agent's");
    }

    /// The program's judgement is the policy's: over every pair of caller
    /// and target places, outside, in one session, in another, in a script's
    /// inside each, it refuses exactly what `policy::environ::decide` does.
    #[test]
    fn the_program_refuses_what_the_policy_refuses() {
        use model::{AgentKind, AgentTag, Outer, ProcessToken};
        // Each place: (depth, cgroup, its outer's cgroup), and its tag.
        let places: [(u32, u64, u64); 5] = [(0, 1, 0), (1, 0x51, 0), (1, 0x53, 0), (2, 0x52, 0x51), (2, 0x54, 0x53)];
        let tag = |&(depth, id, outer): &(u32, u64, u64)| -> Option<AgentTag> {
            let t = |id: u64| AgentTag { kind: AgentKind::ClaudeCode, session: format!("{id}.1"), root_token: ProcessToken::for_test(id as u32, 1), outer: None };
            match depth {
                0 => None,
                1 => Some(t(id)),
                _ => Some(AgentTag { kind: AgentKind::InstallScript, outer: Some(Outer { kind: AgentKind::ClaudeCode, session: format!("{outer}.1"), outside: None }), ..t(id) }),
            }
        };
        let mut w = World::new();
        let mut n = 0;
        for c in &places {
            for t in &places {
                for entry in policy::environ::ENTRIES {
                    let cg = |w: &mut World, &(depth, id, outer): &(u32, u64, u64)| {
                        let up = (depth == 2).then(|| w.cgroup(1, outer, None));
                        w.cgroup(depth, id, up)
                    };
                    let mine = cg(&mut w, c);
                    w.caller_in(mine);
                    let nr = 1000 + n;
                    n += 1;
                    let task = w.task(nr, 10, None);
                    let theirs = cg(&mut w, t);
                    w.in_cgroup(task, theirs);
                    let pid = pid_of(&mut w, task, nr);
                    let file = proc_file(&mut w, entry.name().as_bytes(), pid, PROC);
                    let want = policy::environ::decide(tag(c).as_ref(), tag(t).as_ref(), Some(entry));
                    let got = open(&mut w, file);
                    assert_eq!(got == -i64::from(EPERM), want.would == model::Verdict::Deny, "caller {c:?}, target {t:?}, {entry:?}");
                }
            }
        }
        assert!(w.records().iter().all(|e| e.rule == R_PROC));
    }

    /// A read of the caller's own entries, its process's or its own
    /// thread's, is let through before the session is asked, so it costs no
    /// lookup of the cgroups.
    #[test]
    fn a_read_of_its_own_entries_asks_no_cgroup() {
        let mut w = session_world();
        let me = w.tasks[&4242];
        let pid = pid_of(&mut w, me, 4242);
        let file = proc_file(&mut w, b"auxv", pid, PROC);
        assert_eq!(open(&mut w, file), 0, "its own process's");
        let thread = w.thread_of(me);
        w.tasks.insert(4243, thread);
        let pid = pid_of(&mut w, thread, 4243);
        let file = proc_file(&mut w, b"environ", pid, PROC);
        assert_eq!(open(&mut w, file), 0, "its own thread's");
        assert_eq!(*w.cgroup_asks.borrow(), 0, "no ask of the cgroups for its own");
        assert!(w.records().is_empty());
        // Another process's still asks, and is judged.
        let (_, pid) = outsider(&mut w);
        let file = proc_file(&mut w, b"environ", pid, PROC);
        assert_eq!(open(&mut w, file), -i64::from(EPERM));
        assert!(*w.cgroup_asks.borrow() > 0);
    }

    /// Outside every session nothing is refused or told, the developer's
    /// read of a session's process among it.
    #[test]
    fn outside_every_session_another_processs_environment_is_read() {
        let mut w = World::new();
        let root = w.cgroup(0, 1, None);
        w.caller_in(root);
        let (_, pid) = outsider(&mut w);
        let file = proc_file(&mut w, b"environ", pid, PROC);
        assert_eq!(open(&mut w, file), 0);
        let t = w.task(910, 10, None);
        let s = w.cgroup(1, 0x51, None);
        w.in_cgroup(t, s);
        let pid = pid_of(&mut w, t, 910);
        let file = proc_file(&mut w, b"auxv", pid, PROC);
        assert_eq!(open(&mut w, file), 0, "a session's process, read by the developer");
        assert!(w.records().is_empty());
    }

    /// An entry whose process is gone, or whose number another task holds
    /// since, is let through: the open then fails on its own (`proc_mem_open`
    /// gives `ESRCH`); and one with no process at all.
    #[test]
    fn a_target_gone_or_its_number_given_to_another_is_let_through() {
        let mut w = session_world();
        let gone = w.m.alloc(128);
        w.m.put_u32(gone + kernel().off.pid_nr as u64, 950);
        let file = proc_file(&mut w, b"environ", gone, PROC);
        assert_eq!(open(&mut w, file), 0, "no task at its number");
        outsider(&mut w);
        let stale = w.m.alloc(128);
        w.m.put_u32(stale + kernel().off.pid_nr as u64, 900);
        let file = proc_file(&mut w, b"environ", stale, PROC);
        assert_eq!(open(&mut w, file), 0, "its number another task's, whose own struct pid is another");
        let file = proc_file(&mut w, b"environ", 0, PROC);
        assert_eq!(open(&mut w, file), 0, "no struct pid");
        assert!(w.records().is_empty());
    }

    /// In observe mode the read is let through and recorded as a would-be
    /// refusal.
    #[test]
    fn in_observe_mode_a_read_is_let_through_and_recorded_as_a_would_be_refusal() {
        let mut w = session_world();
        w.observe = true;
        let (_, pid) = outsider(&mut w);
        let file = proc_file(&mut w, b"environ", pid, PROC);
        assert_eq!(open(&mut w, file), 0);
        let r = w.records();
        assert_eq!((r.len(), r[0].rule, r[0].verdict), (1, R_PROC, Verdict::WouldRefuse));
    }

    /// A process a window holds before its move, whose session's cgroup is
    /// not made yet, has no cgroup to compare: refused another process's
    /// entry, the safe way round, but never its own; one whose session's
    /// cgroup is made is compared as a moved process is.
    #[test]
    fn a_window_held_process_is_refused_another_processs_entry_but_not_its_own() {
        let mut w = World::new();
        let root = w.cgroup(0, 1, None);
        w.caller_in(root);
        w.window(4242, 500);
        let (_, pid) = outsider(&mut w);
        let file = proc_file(&mut w, b"environ", pid, PROC);
        assert_eq!(open(&mut w, file), -i64::from(EPERM));
        assert!(w.records()[0].window);
        let me = w.tasks[&4242];
        let pid = pid_of(&mut w, me, 4242);
        let file = proc_file(&mut w, b"environ", pid, PROC);
        assert_eq!(open(&mut w, file), 0, "its own");
        let mut w = World::new();
        let root = w.cgroup(0, 1, None);
        w.caller_in(root);
        w.window_in(4242, 500, 0x51, 1, 0);
        let t = w.task(911, 10, None);
        let s = w.cgroup(1, 0x51, None);
        w.in_cgroup(t, s);
        let pid = pid_of(&mut w, t, 911);
        let file = proc_file(&mut w, b"environ", pid, PROC);
        assert_eq!(open(&mut w, file), 0, "a process of the window's own session");
        let (_, pid) = outsider(&mut w);
        let file = proc_file(&mut w, b"environ", pid, PROC);
        assert_eq!(open(&mut w, file), -i64::from(EPERM), "one outside it");
    }

    /// Judged by what lineage has applied alone, as the connections'
    /// programs judge, never by a stamp: a process of the developer's
    /// freshly made, its exec not applied yet, still reads another's
    /// environment, as `ps e` does.
    #[test]
    fn a_process_lineage_has_not_applied_is_judged_as_lineage_has_it() {
        let mut w = World::new();
        let now = w.now_ns;
        let root = w.cgroup(0, 1, None);
        w.caller_in(root);
        w.lineage(now - 5_000, now - 1_000);
        w.pending(4242, 500, now - 4_000);
        let (_, pid) = outsider(&mut w);
        let file = proc_file(&mut w, b"environ", pid, PROC);
        assert_eq!(open(&mut w, file), 0);
        assert!(w.records().is_empty());
    }

    // ---- R-033's programs ----

    /// `security_task_kill(p, info, sig, cred)`, as `sigdump` is run on it.
    fn signal(w: &mut World, target: u64, sig: u64) -> i64 {
        let ctx = w.args(&[target, 0, sig, 0]);
        w.run(Prog::SigDump, ctx)
    }

    /// `security_ptrace_access_check(child, mode)`, as `attach` is run on it.
    fn attach_to(w: &mut World, target: u64, mode: u64) -> i64 {
        let ctx = w.args(&[target, mode]);
        w.run(Prog::Attach, ctx)
    }

    /// The start of the process `outsider` makes, 900, as a record holds it.
    const OUTSIDER_START: u64 = 10 * 10_000_000 + 4_000_000;

    /// Each place a caller or a target may be in, as the policy's tests have
    /// them: outside every session, in one, in another, and in a script's
    /// inside each, by its depth, its cgroup's identifier and its outer
    /// session's.
    const PLACES: [(u32, u64, u64); 5] = [(0, 1, 0), (1, 0x51, 0), (1, 0x53, 0), (2, 0x52, 0x51), (2, 0x54, 0x53)];

    /// The policy's tag for a place of [`PLACES`].
    fn place_tag(&(depth, id, outer): &(u32, u64, u64)) -> Option<model::AgentTag> {
        use model::{AgentKind, AgentTag, Outer, ProcessToken};
        let t = |id: u64| AgentTag { kind: AgentKind::ClaudeCode, session: format!("{id}.1"), root_token: ProcessToken::for_test(id as u32, 1), outer: None };
        match depth {
            0 => None,
            1 => Some(t(id)),
            _ => Some(AgentTag { kind: AgentKind::InstallScript, outer: Some(Outer { kind: AgentKind::ClaudeCode, session: format!("{outer}.1"), outside: None }), ..t(id) }),
        }
    }

    /// The cgroup of a place of [`PLACES`], made in `w`.
    fn place_cgroup(w: &mut World, &(depth, id, outer): &(u32, u64, u64)) -> u64 {
        let up = (depth == 2).then(|| w.cgroup(1, outer, None));
        w.cgroup(depth, id, up)
    }

    /// R-033: each of the ten dumping signals, sent from a session to a
    /// process outside it, is refused, told with the process, its start, the
    /// route and the signal, and so is one sent to a thread of that process.
    #[test]
    fn a_dumping_signal_to_a_process_outside_the_session_is_refused_and_told() {
        use policy::reach::{DUMP_SIGNALS, Route};
        for sig in DUMP_SIGNALS {
            let mut w = session_world();
            let (t, _) = outsider(&mut w);
            assert_eq!(signal(&mut w, t, u64::from(sig)), -i64::from(EPERM), "{sig}");
            let r = w.records();
            assert_eq!(r.len(), 1, "{sig}");
            let e = &r[0];
            assert_eq!((e.kind, e.rule, e.verdict, e.pid, e.tid, e.level, e.cgid, e.window), (Kind::Reach, R_REACH, Verdict::Refused, 4242, 4243, 1, 0x51, false), "{sig}");
            assert_eq!(e.target, record::Target::Reach { pid: 900, start: OUTSIDER_START, route: Route::DumpSignal, signal: sig }, "{sig}");
        }
        // A thread of the process, as `tgkill` names one: the process reached.
        let mut w = session_world();
        let (leader, _) = outsider(&mut w);
        let thread = w.thread_of(leader);
        let root = w.cgroup(0, 1, None);
        w.in_cgroup(thread, root);
        assert_eq!(signal(&mut w, thread, 11), -i64::from(EPERM));
        assert!(matches!(w.records()[0].target, record::Target::Reach { pid: 900, signal: 11, .. }));
    }

    /// Every other signal is let through, from 0 to 64 and beyond, whatever
    /// the slot's high bits hold, with no ask of the cgroups, whose lock each
    /// ask takes: `SIGTERM` and `SIGKILL` among them, and signal 0.
    #[test]
    fn no_other_signal_is_refused_or_told_and_none_asks_the_cgroups() {
        use policy::reach::DUMP_SIGNALS;
        let mut w = session_world();
        let (t, _) = outsider(&mut w);
        let others: Vec<u64> = (0..=64u64).filter(|s| !DUMP_SIGNALS.contains(&(*s as u32))).chain([65, 255, 1 << 31, 0xffff_ffff]).collect();
        for sig in &others {
            for slot in [*sig, (0xdead_beef_u64 << 32) | sig, 0xffff_ffff_0000_0000_u64 | sig] {
                assert_eq!(signal(&mut w, t, slot), 0, "{sig} in the slot {slot:#x}");
            }
        }
        for sig in [0u64, 9, 15] {
            assert!(others.contains(&sig), "{sig} is among them");
        }
        assert!(w.records().is_empty(), "nothing told");
        assert_eq!(*w.cgroup_asks.borrow(), 0, "no ask of the cgroups");
        // The signal is the slot's low 32 bits: a dumping signal with the
        // high bits set is still one.
        assert_eq!(signal(&mut w, t, (0xdead_beef_u64 << 32) | 11), -i64::from(EPERM));
        assert!(*w.cgroup_asks.borrow() > 0);
    }

    /// The program's judgement is the policy's: over every signal from 0 to
    /// 64 and every pair of caller and target places, it refuses exactly what
    /// `policy::reach::decide_signal` does.
    #[test]
    fn the_signal_program_refuses_what_the_policy_refuses_over_every_signal_and_pair_of_places() {
        let mut runs = 0;
        for c in &PLACES {
            let mut w = World::new();
            let mine = place_cgroup(&mut w, c);
            w.caller_in(mine);
            for (i, t) in PLACES.iter().enumerate() {
                let nr = 1000 + i as u32;
                let task = w.task(nr, 10, None);
                let theirs = place_cgroup(&mut w, t);
                w.in_cgroup(task, theirs);
                for sig in 0..=64u32 {
                    let want = policy::reach::decide_signal(place_tag(c).as_ref(), place_tag(t).as_ref(), sig);
                    let got = signal(&mut w, task, u64::from(sig));
                    assert_eq!(got == -i64::from(EPERM), want.would == model::Verdict::Deny, "caller {c:?}, target {t:?}, signal {sig}");
                    assert!(got == 0 || got == -i64::from(EPERM));
                    runs += 1;
                }
            }
            assert!(w.records().iter().all(|e| e.rule == R_REACH && e.kind == Kind::Reach));
        }
        assert_eq!(runs, PLACES.len() * PLACES.len() * 65);
    }

    /// The setting: refused refuses, told lets the same signal through and
    /// tells it, observe mode refuses nothing and says it would have; the
    /// record is the same in each.
    #[test]
    fn the_signal_setting_makes_a_refusal_a_told_case_or_a_would_be_one() {
        use policy::footholds::Setting;
        for (setting, observe, result, verdict) in [
            (Setting::Refused, false, -i64::from(EPERM), Verdict::Refused),
            (Setting::Told, false, 0, Verdict::Told),
            (Setting::Refused, true, 0, Verdict::WouldRefuse),
            (Setting::Told, true, 0, Verdict::Told),
        ] {
            let mut w = session_world();
            // The other program set the other way, so that a program reading
            // the other's setting is seen.
            (w.signals, w.attach, w.observe) = (setting, if setting == Setting::Refused { Setting::Told } else { Setting::Refused }, observe);
            let (t, _) = outsider(&mut w);
            assert_eq!(signal(&mut w, t, 6), result, "{setting:?} {observe}");
            let r = w.records();
            assert_eq!((r.len(), r[0].rule, r[0].verdict), (1, R_REACH, verdict), "{setting:?} {observe}");
            assert_eq!(r[0].target, record::Target::Reach { pid: 900, start: OUTSIDER_START, route: policy::reach::Route::DumpSignal, signal: 6 });
            // No other signal is told, whatever the setting.
            assert_eq!(signal(&mut w, t, 15), 0);
            assert!(w.records().is_empty(), "{setting:?} {observe}");
        }
    }

    /// A signal to the caller's own process passes with no ask of the
    /// cgroups, and so does one to a process of its own session or of one
    /// inside it; a script's session inside an agent's is refused the
    /// agent's and another script's.
    #[test]
    fn a_dumping_signal_to_the_sessions_own_processes_and_those_inside_it_is_allowed() {
        let mut w = session_world();
        let me = w.tasks[&4242];
        assert_eq!(signal(&mut w, me, 6), 0, "its own process");
        let thread = w.thread_of(me);
        assert_eq!(signal(&mut w, thread, 11), 0, "its own thread group");
        assert_eq!(*w.cgroup_asks.borrow(), 0, "its own asks nothing");
        let child = w.task(905, 10, None);
        let mine = w.cgroup(1, 0x51, None);
        w.in_cgroup(child, mine);
        assert_eq!(signal(&mut w, child, 6), 0, "its child");
        let script = w.task(906, 10, None);
        let inner = w.cgroup(2, 0x99, Some(mine));
        w.in_cgroup(script, inner);
        assert_eq!(signal(&mut w, script, 6), 0, "a script's inside it");
        assert!(w.records().is_empty());

        let mut w = World::new();
        let agent = w.cgroup(1, 0x51, None);
        let script = w.cgroup(2, 0x52, Some(agent));
        w.caller_in(script);
        let a = w.task(907, 10, None);
        w.in_cgroup(a, agent);
        assert_eq!(signal(&mut w, a, 6), -i64::from(EPERM), "the agent's, outside the script's session");
        let o = w.task(908, 10, None);
        let other = w.cgroup(2, 0x53, Some(agent));
        w.in_cgroup(o, other);
        assert_eq!(signal(&mut w, o, 6), -i64::from(EPERM), "another script's");
        let own = w.task(909, 10, None);
        let same = w.cgroup(2, 0x52, Some(agent));
        w.in_cgroup(own, same);
        assert_eq!(signal(&mut w, own, 6), 0, "the script's own");
        assert_eq!(w.records().iter().map(|e| e.level).collect::<Vec<_>>(), [2, 2]);
    }

    /// Outside every session nothing is refused or told: the developer's
    /// dumping signal to a session's process or another's among them.
    #[test]
    fn outside_every_session_a_dumping_signal_is_never_refused() {
        use policy::reach::DUMP_SIGNALS;
        let mut w = World::new();
        let root = w.cgroup(0, 1, None);
        w.caller_in(root);
        let (t, _) = outsider(&mut w);
        let s = w.task(910, 10, None);
        let cg = w.cgroup(1, 0x51, None);
        w.in_cgroup(s, cg);
        for sig in DUMP_SIGNALS {
            assert_eq!(signal(&mut w, t, u64::from(sig)), 0, "{sig}");
            assert_eq!(signal(&mut w, s, u64::from(sig)), 0, "a session's, {sig}");
        }
        assert!(w.records().is_empty());
    }

    /// A target whose process has gone, or whose number another process has
    /// since, is let through: the signal then fails or lands on a process of
    /// no session's, as the kernel decides.
    #[test]
    fn a_target_gone_or_its_number_given_to_another_is_let_through_untold() {
        let mut w = session_world();
        let (t, _) = outsider(&mut w);
        // Its number no task holds.
        w.tasks.remove(&900);
        assert_eq!(signal(&mut w, t, 6), 0, "gone");
        // Its number another process's, started later.
        let reused = w.task(900, 99, None);
        let root = w.cgroup(0, 1, None);
        w.in_cgroup(reused, root);
        assert_eq!(signal(&mut w, t, 6), 0, "another process at the number");
        assert_eq!(signal(&mut w, reused, 6), -i64::from(EPERM), "and that one itself is judged");
        let ctx = w.args(&[0, 0, 6, 0]);
        assert_eq!(w.run(Prog::SigDump, ctx), 0, "no task");
        assert_eq!(w.records().len(), 1);
    }

    /// A caller the daemon's window holds before its move is judged in its
    /// session; a signal to a process outside it is refused, and the record
    /// says it was by the window.
    #[test]
    fn a_window_held_caller_is_judged_in_its_session() {
        let mut w = World::new();
        let root = w.cgroup(0, 1, None);
        w.caller_in(root);
        w.window(4242, 500);
        let (t, _) = outsider(&mut w);
        assert_eq!(signal(&mut w, t, 6), -i64::from(EPERM));
        assert!(w.records()[0].window);
        let me = w.tasks[&4242];
        assert_eq!(signal(&mut w, me, 6), 0, "its own process");
    }

    /// An attach-mode check of a process outside the session is refused and
    /// told whatever else the mode holds, `PTRACE_MODE_ATTACH` being bit 2
    /// (`include/linux/ptrace.h`), with the process, its start and the route,
    /// and so is one of a thread of that process.
    #[test]
    fn an_attach_mode_check_of_a_process_outside_the_session_is_refused_and_told() {
        for mode in (0..32u64).filter(|m| m & 2 != 0) {
            let mut w = session_world();
            let (t, _) = outsider(&mut w);
            assert_eq!(attach_to(&mut w, t, mode), -i64::from(EPERM), "mode {mode}");
            let r = w.records();
            assert_eq!(r.len(), 1, "mode {mode}");
            let e = &r[0];
            assert_eq!((e.kind, e.rule, e.verdict, e.pid, e.tid, e.level, e.cgid, e.window), (Kind::Reach, R_REACH, Verdict::Refused, 4242, 4243, 1, 0x51, false), "mode {mode}");
            assert_eq!(e.target, record::Target::Reach { pid: 900, start: OUTSIDER_START, route: policy::reach::Route::Attach, signal: 0 }, "mode {mode}");
        }
        let mut w = session_world();
        let (leader, _) = outsider(&mut w);
        let thread = w.thread_of(leader);
        let root = w.cgroup(0, 1, None);
        w.in_cgroup(thread, root);
        assert_eq!(attach_to(&mut w, thread, 0x12), -i64::from(EPERM), "a thread's");
        assert!(matches!(w.records()[0].target, record::Target::Reach { pid: 900, signal: 0, .. }));
    }

    /// A mode without the attach bit, every one from 0 to 31 and with the
    /// slot's high bits set, is let through untold and makes no ask of the
    /// cgroups, so a read of `/proc` by any process never takes their lock.
    #[test]
    fn a_mode_without_the_attach_bit_is_let_through_and_asks_no_cgroup() {
        let mut w = session_world();
        let (t, _) = outsider(&mut w);
        for mode in (0..32u64).filter(|m| m & 2 == 0) {
            for slot in [mode, (0xdead_beef_u64 << 32) | mode, 0xffff_ffff_0000_0000_u64 | mode] {
                assert_eq!(attach_to(&mut w, t, slot), 0, "mode {mode} in the slot {slot:#x}");
            }
        }
        assert!(w.records().is_empty(), "nothing told");
        assert_eq!(*w.cgroup_asks.borrow(), 0, "no ask of the cgroups");
        // The mode is the slot's low bits: the bit set there with the high
        // bits too is an attach.
        assert_eq!(attach_to(&mut w, t, (0xdead_beef_u64 << 32) | 2), -i64::from(EPERM));
        assert!(*w.cgroup_asks.borrow() > 0);
    }

    /// The attach program's judgement is the policy's: over every mode from 0
    /// to 31 and every pair of caller and target places, it refuses exactly
    /// where the mode holds the attach bit and `policy::reach::decide` refuses
    /// the route.
    #[test]
    fn the_attach_program_refuses_what_the_policy_refuses_over_every_mode_and_pair_of_places() {
        let mut runs = 0;
        for c in &PLACES {
            let mut w = World::new();
            let mine = place_cgroup(&mut w, c);
            w.caller_in(mine);
            for (i, t) in PLACES.iter().enumerate() {
                let nr = 1000 + i as u32;
                let task = w.task(nr, 10, None);
                let theirs = place_cgroup(&mut w, t);
                w.in_cgroup(task, theirs);
                for mode in 0..32u32 {
                    let decided = policy::reach::decide(place_tag(c).as_ref(), place_tag(t).as_ref(), policy::reach::Route::Attach).would == model::Verdict::Deny;
                    let got = attach_to(&mut w, task, u64::from(mode));
                    assert_eq!(got == -i64::from(EPERM), decided && mode & 2 != 0, "caller {c:?}, target {t:?}, mode {mode}");
                    runs += 1;
                }
            }
            assert!(w.records().iter().all(|e| e.rule == R_REACH && e.kind == Kind::Reach));
        }
        assert_eq!(runs, PLACES.len() * PLACES.len() * 32);
    }

    /// The setting, as for signals: refused refuses, told lets through and
    /// tells, observe mode refuses nothing.
    #[test]
    fn the_attach_setting_makes_a_refusal_a_told_case_or_a_would_be_one() {
        use policy::footholds::Setting;
        for (setting, observe, result, verdict) in [
            (Setting::Refused, false, -i64::from(EPERM), Verdict::Refused),
            (Setting::Told, false, 0, Verdict::Told),
            (Setting::Refused, true, 0, Verdict::WouldRefuse),
            (Setting::Told, true, 0, Verdict::Told),
        ] {
            let mut w = session_world();
            (w.attach, w.signals, w.observe) = (setting, if setting == Setting::Refused { Setting::Told } else { Setting::Refused }, observe);
            let (t, _) = outsider(&mut w);
            assert_eq!(attach_to(&mut w, t, 0x12), result, "{setting:?} {observe}");
            let r = w.records();
            assert_eq!((r.len(), r[0].rule, r[0].verdict), (1, R_REACH, verdict), "{setting:?} {observe}");
            assert_eq!(attach_to(&mut w, t, 0x09), 0, "a read");
            assert!(w.records().is_empty(), "{setting:?} {observe}");
        }
    }

    /// The caller's own thread group passes before the session is asked, and
    /// so do the session's own processes and those of a session inside it;
    /// a script's session is refused the agent's and another script's.
    #[test]
    fn an_attach_to_the_sessions_own_processes_and_those_inside_it_is_allowed() {
        let mut w = session_world();
        let me = w.tasks[&4242];
        assert_eq!(attach_to(&mut w, me, 0x12), 0, "its own process");
        let thread = w.thread_of(me);
        assert_eq!(attach_to(&mut w, thread, 0x12), 0, "its own thread group");
        assert_eq!(*w.cgroup_asks.borrow(), 0, "its own asks nothing");
        let child = w.task(905, 10, None);
        let mine = w.cgroup(1, 0x51, None);
        w.in_cgroup(child, mine);
        assert_eq!(attach_to(&mut w, child, 0x12), 0, "its child, as `strace cmd` and `gdb cmd` trace");
        let script = w.task(906, 10, None);
        let inner = w.cgroup(2, 0x99, Some(mine));
        w.in_cgroup(script, inner);
        assert_eq!(attach_to(&mut w, script, 0x12), 0, "a script's inside it");
        assert!(w.records().is_empty());

        let mut w = World::new();
        let agent = w.cgroup(1, 0x51, None);
        let script = w.cgroup(2, 0x52, Some(agent));
        w.caller_in(script);
        let a = w.task(907, 10, None);
        w.in_cgroup(a, agent);
        assert_eq!(attach_to(&mut w, a, 0x12), -i64::from(EPERM), "the agent's, outside the script's session");
        let o = w.task(908, 10, None);
        let other = w.cgroup(2, 0x53, Some(agent));
        w.in_cgroup(o, other);
        assert_eq!(attach_to(&mut w, o, 0x12), -i64::from(EPERM), "another script's");
    }

    /// Each program reads its own setting, the two set apart: the signal
    /// program told with the attach program refused, and the reverse, in
    /// enforce and in observe mode, a program the other way round from its
    /// neighbour giving the other's result. With both the same a program
    /// that read the other's verdict would not be seen.
    #[test]
    fn each_program_reads_its_own_setting() {
        use policy::footholds::Setting::{Refused, Told};
        for observe in [false, true] {
            for (signals, attach) in [(Told, Refused), (Refused, Told)] {
                let mut w = session_world();
                (w.signals, w.attach, w.observe) = (signals, attach, observe);
                let (t, _) = outsider(&mut w);
                let want = |s: policy::footholds::Setting| match (s, observe) {
                    (Refused, false) => (-i64::from(EPERM), Verdict::Refused),
                    (Refused, true) => (0, Verdict::WouldRefuse),
                    _ => (0, Verdict::Told),
                };
                assert_eq!(signal(&mut w, t, 6), want(signals).0, "signals {signals:?}, attach {attach:?}, observe {observe}");
                let r = w.records();
                assert_eq!((r.len(), r[0].verdict, r[0].target.clone()), (1, want(signals).1, record::Target::Reach { pid: 900, start: OUTSIDER_START, route: policy::reach::Route::DumpSignal, signal: 6 }));
                assert_eq!(attach_to(&mut w, t, 0x12), want(attach).0, "signals {signals:?}, attach {attach:?}, observe {observe}");
                let r = w.records();
                assert_eq!((r.len(), r[0].verdict, r[0].target.clone()), (1, want(attach).1, record::Target::Reach { pid: 900, start: OUTSIDER_START, route: policy::reach::Route::Attach, signal: 0 }));
            }
        }
    }

    // ---- The attach family, one test for each technique row it carries ----

    /// The bits of the mode `security_ptrace_access_check(child, mode)` is
    /// asked (`include/linux/ptrace.h`): read, attach, no audit, the
    /// caller's file system credentials, the caller's real credentials.
    const MODE_READ: u64 = 1;
    const MODE_ATTACH: u64 = 2;
    const MODE_FSCREDS: u64 = 8;
    const MODE_REALCREDS: u64 = 16;

    /// The mode each route passes. `ptrace`'s attach and seize reach it from
    /// `ptrace_attach`, `process_vm_readv` and `process_vm_writev` from
    /// `mm_access`, `pidfd_getfd` from `__pidfd_fget`, and an open of
    /// `/proc/PID/mem` from `mem_open`, which `proc_mem_open` adds the file
    /// system credentials to.
    const MODE_PTRACE: u64 = MODE_ATTACH | MODE_REALCREDS;
    const MODE_PROCESS_VM: u64 = MODE_ATTACH | MODE_REALCREDS;
    const MODE_PIDFD_GETFD: u64 = MODE_ATTACH | MODE_REALCREDS;
    const MODE_MEM_OPEN: u64 = MODE_ATTACH | MODE_FSCREDS;
    /// A read of `/proc/PID/environ`, which R-029's program judges and the
    /// attach program leaves alone.
    const MODE_ENVIRON: u64 = MODE_READ | MODE_FSCREDS;

    /// What the attach program decides for a check of `mode`, from the
    /// session, as one route's row of the coverage map has it: refused and
    /// told for a process outside the session, with the process, its start
    /// and the route; and let through, untold, for the caller's own session's
    /// process, one inside it, a caller outside every session (in none, or in
    /// the root), and a number another process has been given since.
    fn the_attach_family_judges(mode: u64, route: &str) {
        let mut w = session_world();
        let (t, _) = outsider(&mut w);
        assert_eq!(attach_to(&mut w, t, mode), -i64::from(EPERM), "{route}: a process outside the session");
        let r = w.records();
        assert_eq!(r.len(), 1, "{route}");
        let e = &r[0];
        assert_eq!((e.kind, e.rule, e.verdict, e.pid, e.level, e.cgid), (Kind::Reach, R_REACH, Verdict::Refused, 4242, 1, 0x51), "{route}");
        assert_eq!(e.target, record::Target::Reach { pid: 900, start: OUTSIDER_START, route: policy::reach::Route::Attach, signal: 0 }, "{route}");

        let mut w = session_world();
        let mine = w.cgroup(1, 0x51, None);
        let child = w.task(905, 10, None);
        w.in_cgroup(child, mine);
        assert_eq!(attach_to(&mut w, child, mode), 0, "{route}: a process of the session's own");
        let script = w.task(906, 10, None);
        let inner = w.cgroup(2, 0x99, Some(mine));
        w.in_cgroup(script, inner);
        assert_eq!(attach_to(&mut w, script, mode), 0, "{route}: a process of a script's session inside it");
        assert!(w.records().is_empty(), "{route}: nothing told");

        let mut w = session_world();
        let (t, _) = outsider(&mut w);
        w.caller_out();
        assert_eq!(attach_to(&mut w, t, mode), 0, "{route}: a caller in no session");
        let root = w.cgroup(0, 1, None);
        w.caller_in(root);
        assert_eq!(attach_to(&mut w, t, mode), 0, "{route}: a caller at the hierarchy's root");
        assert!(w.records().is_empty(), "{route}: nothing told");

        let mut w = session_world();
        let (t, _) = outsider(&mut w);
        w.tasks.remove(&900);
        assert_eq!(attach_to(&mut w, t, mode), 0, "{route}: its process gone");
        let reused = w.task(900, 99, None);
        let root = w.cgroup(0, 1, None);
        w.in_cgroup(reused, root);
        assert_eq!(attach_to(&mut w, t, mode), 0, "{route}: its number another process's since");
        assert!(w.records().is_empty(), "{route}: nothing told");
    }

    /// T1055.008: `PTRACE_ATTACH` and `PTRACE_SEIZE` reach the hook from
    /// `ptrace_attach` with the attach and real-credentials modes. A session's
    /// is refused on a process outside it and told.
    #[test]
    fn t1055_008_ptrace_attach_by_a_session_to_a_process_outside_it_is_refused() {
        assert_eq!(MODE_PTRACE, 0x12);
        the_attach_family_judges(MODE_PTRACE, "ptrace");
        // The same by a thread of the target, as `ptrace` names one.
        let mut w = session_world();
        let (leader, _) = outsider(&mut w);
        let thread = w.thread_of(leader);
        let root = w.cgroup(0, 1, None);
        w.in_cgroup(thread, root);
        assert_eq!(attach_to(&mut w, thread, MODE_PTRACE), -i64::from(EPERM), "a thread of it");
        assert!(matches!(w.records()[0].target, record::Target::Reach { pid: 900, route: policy::reach::Route::Attach, .. }));
    }

    /// T1055.009: a write of another process's memory by `process_vm_writev`
    /// (`mm_access`, the attach and real-credentials modes) and an open of
    /// `/proc/PID/mem` (`mem_open`, the attach and file system credentials
    /// modes) are each refused to a session on a process outside it, and told.
    #[test]
    fn t1055_009_a_mem_open_and_a_process_vm_writev_by_a_session_are_refused() {
        assert_eq!((MODE_MEM_OPEN, MODE_PROCESS_VM), (0x0a, 0x12));
        the_attach_family_judges(MODE_MEM_OPEN, "the open of /proc/PID/mem");
        the_attach_family_judges(MODE_PROCESS_VM, "process_vm_writev");
        // `process_vm_readv` asks for the same mode, so a read is refused too.
        the_attach_family_judges(MODE_PROCESS_VM, "process_vm_readv");
    }

    /// T1055.014: a write into another process's memory, which is how a
    /// loader's own `vdso` is reached, takes the attach route and no other:
    /// the hook is the same, a mode without the attach bit, as a read of
    /// `environ` asks, is let through here and is R-029's, and `pidfd_getfd`,
    /// the third way to a process's descriptors, takes the attach route too.
    #[test]
    fn t1055_014_the_route_a_vdso_write_takes_is_the_attach_route_and_no_other() {
        the_attach_family_judges(MODE_PIDFD_GETFD, "pidfd_getfd");
        let mut w = session_world();
        let (t, _) = outsider(&mut w);
        assert_eq!(attach_to(&mut w, t, MODE_ENVIRON), 0, "a read of environ is not the attach route's");
        for mode in (0..32u64).filter(|m| m & MODE_ATTACH == 0) {
            assert_eq!(attach_to(&mut w, t, mode), 0, "mode {mode:#x} has no attach bit");
        }
        assert!(w.records().is_empty(), "no read-mode check is told");
        assert_eq!(*w.cgroup_asks.borrow(), 0, "and none asks the cgroups");
        // R-029's program is the one that judges the read.
        let mut w = session_world();
        let (_, pid) = outsider(&mut w);
        let file = proc_file(&mut w, b"environ", pid, PROC);
        assert_eq!(open(&mut w, file), -i64::from(EPERM));
        assert_eq!(w.records()[0].rule, R_PROC);
    }

    /// T1055: injection into a process outside the session is refused with
    /// `--attach refused`, told and let through with `--attach told`, and a
    /// would-be refusal in observe mode; with `--attach off` the program is
    /// not loaded at all, so nothing is judged, and its group is the one
    /// the status names; a caller outside every session is let through in
    /// each.
    #[test]
    fn t1055_process_injection_into_a_process_outside_the_session_is_refused_with_attach_refused_and_told_with_told() {
        use policy::footholds::Setting;
        for (route, mode) in [("ptrace", MODE_PTRACE), ("mem", MODE_MEM_OPEN), ("process_vm_writev", MODE_PROCESS_VM), ("pidfd_getfd", MODE_PIDFD_GETFD)] {
            for (setting, observe, result, verdict) in [
                (Setting::Refused, false, -i64::from(EPERM), Verdict::Refused),
                (Setting::Told, false, 0, Verdict::Told),
                (Setting::Refused, true, 0, Verdict::WouldRefuse),
            ] {
                let mut w = session_world();
                (w.attach, w.observe) = (setting, observe);
                let (t, _) = outsider(&mut w);
                assert_eq!(attach_to(&mut w, t, mode), result, "{route} {setting:?} {observe}");
                let r = w.records();
                assert_eq!((r.len(), r[0].rule, r[0].verdict), (1, R_REACH, verdict), "{route} {setting:?} {observe}");
                w.caller_out();
                assert_eq!(attach_to(&mut w, t, mode), 0, "{route} {setting:?} {observe}: a caller in no session");
                assert!(w.records().is_empty(), "{route} {setting:?} {observe}");
            }
        }
        // Off: the plan loads no attach program, and no other of R-033's.
        let off = crate::outside::load::reach_plan(Setting::Off, Setting::Off, false);
        assert_eq!((off.signals, off.attach), (None, None));
        let none = crate::outside::load::wanted_switched(false, false, off.switched(false));
        assert!(none.iter().all(|p| p.prog != Prog::Attach && p.prog != Prog::SigDump), "off loads neither");
        for (setting, observe) in [(Setting::Told, false), (Setting::Refused, false), (Setting::Refused, true)] {
            let plan = crate::outside::load::reach_plan(Setting::Off, setting, observe);
            let loaded = crate::outside::load::wanted_switched(false, false, plan.switched(false));
            assert_eq!(loaded.iter().filter(|p| p.prog == Prog::Attach).count(), 1, "{setting:?} {observe}");
            assert!(loaded.iter().all(|p| p.prog != Prog::SigDump), "the signal program is its own setting's");
        }
    }

    // ---- a task's cgroup found with no lock ----

    /// The programs called with one of the kernel's locks held: those on
    /// `security_ptrace_access_check`, called with the target's `alloc_lock`,
    /// and on `security_task_kill`, called for a group with `tasklist_lock`.
    fn under_a_lock() -> Vec<crate::outside::load::ProgSpec> {
        let hooks = ["security_ptrace_access_check", "security_task_kill"];
        crate::outside::load::every_program().into_iter().filter(|p| p.target.is_some_and(|t| hooks.contains(&t))).collect()
    }

    /// No program called with one of the kernel's locks held asks for a cgroup
    /// by the kernel functions that take or may take `css_set_lock`, in either
    /// form; each calls the functions and helpers named here and no other, so
    /// that one added later has its locks looked at first.
    #[test]
    fn no_program_called_under_a_lock_asks_for_a_cgroup_by_the_kernels_function() {
        use std::collections::BTreeSet;
        let mut k = kernel();
        let specs = under_a_lock();
        assert_eq!(specs.iter().map(|p| p.name).collect::<BTreeSet<_>>(), BTreeSet::from(["attach", "gsig", "holdcont", "holdtrace", "sigdump"]));
        let h = k.helper.clone();
        let maps = BTreeSet::from([h.map_lookup_elem, h.map_update_elem]);
        for lsm in [true, false] {
            k.lsm_form = lsm;
            for p in &specs {
                let code = build(p.prog, &k, &fds()).expect("assembled");
                let called = |src: u8| code.iter().filter(|i| i.code == 0x85 && i.src == src).map(|i| i.imm).collect::<BTreeSet<i32>>();
                let (funcs, helpers) = (called(2), called(0));
                assert!(!funcs.contains(&k.kfunc.task_get_cgroup1) && !funcs.contains(&k.kfunc.cgroup_release), "{}", p.name);
                let judged = maps.iter().copied().chain([h.get_current_task_btf, h.get_current_pid_tgid, h.probe_read_kernel, h.ktime_get_ns, h.ringbuf_output]);
                let (want_funcs, want_helpers): (BTreeSet<i32>, BTreeSet<i32>) = match p.prog {
                    Prog::HoldCont | Prog::HoldTrace => (BTreeSet::new(), BTreeSet::from([h.map_lookup_elem])),
                    Prog::Attach => (BTreeSet::from([k.kfunc.rdonly_cast, k.kfunc.task_from_pid, k.kfunc.task_release]), judged.collect()),
                    Prog::SigDump => (BTreeSet::from([k.kfunc.rdonly_cast, k.kfunc.task_from_pid, k.kfunc.task_release]), judged.chain([h.get_func_arg]).collect()),
                    _ => (BTreeSet::from([k.kfunc.rdonly_cast]), judged.chain([h.get_func_arg]).collect()),
                };
                assert_eq!((funcs, helpers), (want_funcs, want_helpers), "{}", p.name);
            }
        }
    }

    /// The programs that do ask by it, and so take `css_set_lock`, are on these
    /// functions of the kernel's and no other, so that a program on another has
    /// the locks held there looked at first.
    ///
    /// Three are called with a socket's spinlock held, on Linux 6.8 and 7.0. A
    /// Unix socket's state lock (`net/unix/af_unix.c`) is held around
    /// `security_unix_stream_connect` by `unix_stream_connect`, both sockets',
    /// and around `security_unix_may_send` by `unix_dgram_connect`, both, and
    /// `unix_dgram_sendmsg`, the receiver's; and an SCTP socket's
    /// (`bh_lock_sock`, `sctp_rcv`) around `security_sctp_bind_connect` for an
    /// address a peer adds (`sctp_process_asconf_param`). So `stream`, `netbus`,
    /// `datagram` and `netassoc` take `css_set_lock` inside one of these. The
    /// other order is never taken: `css_set_lock` is held in `kernel/cgroup`
    /// alone, with interrupts off, so that the network's code never runs there
    /// by an interrupt, and what is called inside it moves tasks between
    /// css_sets, counts them, wakes waiters, takes a task's signal lock and its
    /// run queue's, and marks a cgroup's files changed (`kernfs_notify`), none of which takes a socket's lock.
    ///
    /// The rest are called with none of the kernel's spinlocks held, but with
    /// at most a lock that sleeps, a folder's or a socket's own.
    #[test]
    fn the_programs_that_ask_by_the_kernels_function_are_on_hooks_whose_locks_are_known() {
        use std::collections::BTreeSet;
        let k = kernel();
        let asks = |p: &crate::outside::load::ProgSpec| build(p.prog, &k, &fds()).is_ok_and(|code| code.iter().any(|i| i.code == 0x85 && i.src == 2 && i.imm == k.kfunc.task_get_cgroup1));
        let every = crate::outside::load::every_program();
        let asking: Vec<_> = every.iter().filter(|p| asks(p)).collect();
        let inside: BTreeSet<&str> = asking.iter().filter(|p| ["security_unix_stream_connect", "security_unix_may_send", "security_sctp_bind_connect"].contains(&p.target.unwrap_or(""))).map(|p| p.name).collect();
        assert_eq!(inside, BTreeSet::from(["datagram", "netassoc", "netbus", "stream"]));
        let hooks: BTreeSet<&str> = asking.iter().map(|p| p.target.unwrap_or(p.name)).collect();
        let known = [
            "inet6_bind", "inet_bind", "inet_csk_listen_start", "security_bprm_check", "security_file_open", "security_file_receive", "security_inode_link", "security_inode_mknod",
            "security_inode_rename", "security_inode_rmdir", "security_inode_setattr", "security_inode_setxattr", "security_inode_symlink", "security_inode_unlink", "security_kernel_module_request", "security_path_truncate",
            "security_sctp_bind_connect", "security_socket_connect", "security_socket_listen", "security_socket_post_create", "security_socket_sendmsg", "security_socket_setsockopt",
            "security_unix_may_send", "security_unix_stream_connect", "vfs_mknod",
        ];
        assert_eq!(hooks, BTreeSet::from(known));
    }

    /// The css_set is read again only after every read of the walk is done:
    /// between the last of them and it lies an atomic operation that gives the
    /// old value and succeeds, comparing a 0 just stored with 0, which the
    /// kernel makes a full barrier (`Documentation/atomic_t.txt`).
    #[test]
    fn a_full_barrier_lies_between_a_walks_last_read_and_the_css_set_read_again() {
        let k = kernel();
        let cgroups = k.links.clone().unwrap().task_cgroups;
        for (p, walks) in [(Prog::Attach, 2), (Prog::SigDump, 2), (Prog::GSig, 1)] {
            let code = build(p, &k, &fds()).expect("assembled");
            let reads: Vec<usize> = (0..code.len()).filter(|i| code[*i] == load(DW, R8, R7, cgroups) || code[*i] == load(DW, R1, R7, cgroups)).collect();
            assert_eq!(reads.len(), 2 * walks, "{p:?}: each walk's first read and its last");
            for again in reads.chunks(2).map(|r| r[1]) {
                assert_eq!(code[again - 4..again], [store_imm(DW, R10, K8, 0), mov_imm(R0, 0), mov_imm(R1, 0), cmpxchg(R10, K8, R1)], "{p:?}");
            }
        }
    }

    /// A world whose caller is in Guard's cgroup `cg` and a program of
    /// Guard's outside every session, 901: what each program that finds a
    /// cgroup with no lock returns for the caller's act on it.
    fn judge_each(w: &mut World) -> [i64; 3] {
        let target = w.tasks.get(&901).copied().unwrap_or_else(|| {
            gkeep(w, GDEV, 70, GUARD_FILE);
            let t = w.task(901, 20, Some((GDEV, 70)));
            let root = w.cgroup(0, 1, None);
            w.in_cgroup(t, root);
            t
        });
        let (attach, kill) = (w.args(&[target, MODE_PTRACE]), w.args(&[target, 0, 11, 0]));
        [w.run(Prog::Attach, attach), w.run(Prog::SigDump, kill), w.run(Prog::GSig, kill)]
    }
    const EACH_REFUSED: [i64; 3] = [-(EPERM as i64); 3];

    /// The caller's cgroup is found wherever Guard's hierarchy is in the
    /// css_set's list, which holds one link for each hierarchy, up to the last
    /// the walk reads; past it the caller is judged by the window map alone, as
    /// is one whose list has no link to Guard's hierarchy, and each is counted.
    #[test]
    fn a_callers_cgroup_is_found_wherever_guards_hierarchy_is_in_the_list() {
        for before in [0, 1, 2, 7, LINKS - 1, LINKS, LINKS + 5] {
            for after in [0, 1, 3] {
                let mut w = World::new();
                let cg = w.cgroup(1, 0x51, None);
                let mut list = Vec::new();
                for i in 0..before + after {
                    let other = w.hierarchy(100 + i as u32);
                    // As deep, and its identifier the same, as another
                    // hierarchy's may be.
                    list.push(w.cgroup_of(other, 1, 0x51, None));
                }
                list.insert(before, cg);
                let (me, cset) = (w.current_task(), w.cset(&list));
                w.in_cset(me, cset);
                let found = before < LINKS;
                assert_eq!(judge_each(&mut w), if found { EACH_REFUSED } else { [0; 3] }, "{before} before, {after} after");
                let r = w.records();
                assert_eq!(r.len(), if found { 3 } else { 0 });
                assert!(r.iter().all(|e| (e.level, e.cgid, e.window) == (1, 0x51, false)));
                // Held by a window, the caller is judged whatever the list.
                w.window(4242, 500);
                assert_eq!(judge_each(&mut w), EACH_REFUSED, "{before} before, {after} after: a window's");
                assert_eq!(unfound(&mut w), if found { (0, 0) } else { (6, 0) }, "{before} before, {after} after");
            }
        }
        let mut w = World::new();
        let (me, elsewhere) = (w.current_task(), w.elsewhere);
        let (other, empty) = (w.cset(&[elsewhere]), w.cset(&[]));
        for (i, (cset, what)) in [(other, "no link to Guard's hierarchy"), (empty, "an empty list"), (0, "no css_set")].into_iter().enumerate() {
            w.in_cset(me, cset);
            assert_eq!(judge_each(&mut w), [0; 3], "{what}");
            assert_eq!(unfound(&mut w), (3 * (i as u64 + 1), 0), "{what}");
        }
        let root = w.cgroup(0, 1, None);
        w.caller_in(root);
        assert_eq!(judge_each(&mut w), [0; 3], "at the hierarchy's root");
        let deep = w.cgroup(3, 0x99, None);
        w.caller_in(deep);
        assert_eq!(judge_each(&mut w), EACH_REFUSED, "deeper than a session is made, judged as in one");
        assert_eq!(w.records()[0].level, 3);
        assert_eq!(unfound(&mut w), (9, 0), "a cgroup found is not counted");
    }

    /// The callers and the targets counted as not found.
    fn unfound(w: &mut World) -> (u64, u64) {
        (count(w, CALLER_UNFOUND), count(w, TARGET_UNFOUND))
    }

    /// A caller two deep is judged by its own session, and a target two deep
    /// by its own and the one around it, whatever hierarchies come first; a
    /// target in no cgroup of Guard's, or past the links read, is in no session
    /// and refused to one.
    #[test]
    fn a_session_two_deep_is_found_for_the_caller_and_for_the_target() {
        let mut w = World::new();
        let (a, b) = (w.hierarchy(7), w.hierarchy(8));
        let others = [w.cgroup_of(a, 1, 0x51, None), w.cgroup_of(b, 2, 0x52, None)];
        let agent = w.cgroup(1, 0x51, None);
        let script = w.cgroup(2, 0x52, Some(agent));
        let me = w.current_task();
        let (of_agent, of_script) = (w.cset(&[others[0], others[1], agent]), w.cset(&[others[0], others[1], script]));
        let (ta, ts, none) = (w.task(907, 10, None), w.task(908, 10, None), w.task(909, 10, None));
        w.in_cset(ta, of_agent);
        w.in_cset(ts, of_script);
        w.in_cset(me, of_script);
        assert_eq!((attach_to(&mut w, ts, 2), signal(&mut w, ts, 6)), (0, 0), "the script's own");
        assert!(w.records().is_empty());
        for t in [ta, none] {
            assert_eq!((attach_to(&mut w, t, 2), signal(&mut w, t, 6)), (-i64::from(EPERM), -i64::from(EPERM)));
        }
        assert!(w.records().iter().all(|e| (e.level, e.cgid) == (2, 0x52)));
        w.in_cset(me, of_agent);
        for t in [ta, ts] {
            assert_eq!((attach_to(&mut w, t, 2), signal(&mut w, t, 6)), (0, 0), "the agent's own, and its script's");
        }
        assert!(w.records().is_empty());
        let mut long = vec![others[0]; LINKS];
        long.push(agent);
        let long = w.cset(&long);
        w.in_cset(ta, long);
        assert_eq!(unfound(&mut w), (0, 0));
        assert_eq!((attach_to(&mut w, ta, 2), signal(&mut w, ta, 6)), (-i64::from(EPERM), -i64::from(EPERM)), "past the links read: in no session, the safe way round");
        assert_eq!(unfound(&mut w), (0, 2), "each judgement's target counted");
    }

    /// The most a run costs: every walk of a css_set longer than is read, and
    /// none that settles, for the caller and for the target. Each program ends
    /// in a few thousand instructions, as it does of a list that is a ring
    /// with no way back to its head.
    #[test]
    fn a_walk_ends_whatever_the_list_holds() {
        let n = kernel().links.unwrap();
        for ring in [false, true] {
            let mut w = session_world();
            let (me, other) = (w.current_task(), w.elsewhere);
            let sets = [w.cset(&[other; LINKS + 9]), w.cset(&[other; LINKS + 9])];
            if ring {
                for s in sets {
                    // The second link's next is the first again.
                    let first = u64::from_le_bytes(w.m.read(s + n.cset_links as u64, 8).try_into().unwrap());
                    let second = u64::from_le_bytes(w.m.read(first, 8).try_into().unwrap());
                    w.m.put_u64(second, first);
                }
            }
            w.in_cset(me, sets[0]);
            w.window(4242, 500);
            gkeep(&mut w, GDEV, 70, GUARD_FILE);
            let t = w.task(905, 10, Some((GDEV, 70)));
            w.in_cset(t, sets[0]);
            w.m.meanwhile = Some(Box::new(move |m, addr| {
                for (i, s) in sets.iter().enumerate() {
                    if addr == s + n.cset_links as u64 {
                        m.put_u64(me + n.task_cgroups as u64, sets[1 - i]);
                        m.put_u64(t + n.task_cgroups as u64, sets[1 - i]);
                    }
                }
            }));
            let (attach, kill) = (w.args(&[t, MODE_PTRACE]), w.args(&[t, 0, 11, 0]));
            // The caller's and the target's walks; Guard's own asks for the
            // caller's alone.
            for (p, ctx, walks) in [(Prog::Attach, attach, 2), (Prog::SigDump, kill, 2), (Prog::GSig, kill, 1)] {
                assert_eq!(w.run(p, ctx), -i64::from(EPERM));
                assert!(w.steps > walks * TRIES * LINKS * 20 && w.steps < walks * TRIES * LINKS * 40, "{p:?}: {} steps", w.steps);
            }
            assert_eq!(unfound(&mut w), (3, 2));
        }
    }

    /// What is done to a css_set's links as `put_css_set_locked` and
    /// `cgroup_destroy_root` free them: each made what `list_del` and a later
    /// use of its memory leave, naming another css_set and a cgroup of Guard's
    /// hierarchy that is a session's.
    fn free_links(m: &mut Machine, cset: u64, wrong: u64) {
        let n = kernel().links.unwrap();
        let word = |m: &mut Machine, at: u64| u64::from_le_bytes(m.read(at, 8).try_into().unwrap());
        let head = cset + n.cset_links as u64;
        let mut entry = word(m, head);
        while entry != head && m.mapped(entry) {
            let next = word(m, entry);
            let link = entry - n.link_entry as u64;
            m.put_u64(link + n.link_cgrp as u64, wrong);
            m.put_u64(link + n.link_cset as u64, 0xffff_8000_dead_0000);
            m.put_u64(entry, 0xdead_0000_0000_0100);
            entry = next;
        }
    }

    /// A task moved while its links are read, its old css_set's freed under
    /// the walk before each read of it in turn: what is found is where it is
    /// now, never where it was nor what the freed links say.
    #[test]
    fn a_css_set_that_changes_once_under_the_walk_is_read_again() {
        let n = kernel().links.unwrap();
        // The list's head; the first link, its cgroup's root and that root's
        // identifier; the second's, the cgroup's level, kernfs node and
        // identifier; and the task's css_set again.
        const READS: usize = 11;
        for at in 1..=READS {
            for into_session in [true, false] {
                for (p, sig) in [(Prog::Attach, MODE_PTRACE), (Prog::SigDump, 0), (Prog::GSig, 0)] {
                    let mut w = World::new();
                    let (agent, root, wrong) = (w.cgroup(1, 0x51, None), w.cgroup(0, 1, None), w.cgroup(1, 0x66, None));
                    let (from, to) = if into_session { (root, agent) } else { (agent, root) };
                    let (me, elsewhere) = (w.current_task(), w.elsewhere);
                    let (old, new) = (w.cset(&[elsewhere, from]), w.cset(&[elsewhere, to]));
                    w.in_cset(me, old);
                    gkeep(&mut w, GDEV, 70, GUARD_FILE);
                    let target = w.task(901, 20, Some((GDEV, 70)));
                    let ctx = w.args(&[target, sig, 11, 0]);
                    let seen = Rc::new(RefCell::new(0));
                    let reads = Rc::clone(&seen);
                    let head = old + n.cset_links as u64;
                    w.m.meanwhile = Some(Box::new(move |m, addr| {
                        if addr == head || *reads.borrow() > 0 {
                            *reads.borrow_mut() += 1;
                        }
                        if *reads.borrow() == at {
                            m.put_u64(me + n.task_cgroups as u64, new);
                            free_links(m, old, wrong);
                        }
                    }));
                    let got = w.run(p, ctx);
                    assert!(*seen.borrow() >= at);
                    assert_eq!(got == -i64::from(EPERM), into_session, "read {at}, {p:?}, into a session {into_session}");
                    assert!(w.records().iter().all(|e| (e.level, e.cgid) == (1, 0x51)), "never the freed link's");
                }
            }
        }
    }

    /// A task moved at every walk: the walk ends after [`TRIES`], the caller
    /// judged as one in no cgroup, by the window map, and a target as one in no
    /// session, refused to a session.
    #[test]
    fn a_css_set_that_never_settles_ends_the_walk_as_no_cgroup() {
        let n = kernel().links.unwrap();
        // `task` given the other of two css_sets at each walk's first read.
        let restless = |w: &mut World, task: u64, cg: u64| {
            let elsewhere = w.elsewhere;
            let sets = [w.cset(&[elsewhere, cg]), w.cset(&[elsewhere, cg])];
            w.in_cset(task, sets[0]);
            w.m.meanwhile = Some(Box::new(move |m, addr| {
                for (i, s) in sets.iter().enumerate() {
                    if addr == s + n.cset_links as u64 {
                        m.put_u64(task + n.task_cgroups as u64, sets[1 - i]);
                    }
                }
            }));
        };
        let mut w = session_world();
        let (t, _) = outsider(&mut w);
        let (me, agent) = (w.current_task(), w.cgroup(1, 0x51, None));
        restless(&mut w, me, agent);
        assert_eq!(attach_to(&mut w, t, 2), 0, "no cgroup, and no window: outside");
        assert_eq!(*w.cgroup_asks.borrow(), TRIES as u32, "read so many times and no more");
        assert_eq!(judge_each(&mut w), [0; 3]);
        w.window(4242, 500);
        assert_eq!(judge_each(&mut w), EACH_REFUSED, "a window's process judged by it");
        assert_eq!(unfound(&mut w), (7, 0));
        w.records();

        let mut w = session_world();
        let t = w.task(905, 10, None);
        let agent = w.cgroup(1, 0x51, None);
        restless(&mut w, t, agent);
        assert_eq!((attach_to(&mut w, t, 2), signal(&mut w, t, 6)), (-i64::from(EPERM), -i64::from(EPERM)), "a target in no session, the safe way round");
        assert_eq!(*w.cgroup_asks.borrow(), 2 * (1 + TRIES as u32), "the caller's once, the target's so many times");
        assert_eq!(unfound(&mut w), (0, 2));
    }

    /// Another hierarchy mounted or removed while the links are read, the task
    /// at the same css_set throughout: a link just added, its members not seen
    /// yet, and one freed and used for another css_set are never taken for the
    /// task's; one used again at this list's end leads past Guard's. The walk
    /// starts again and finds its cgroup.
    #[test]
    fn a_link_added_or_freed_while_the_task_stays_is_never_taken_for_its_own() {
        let n = kernel().links.unwrap();
        // The list's head, which is made below.
        const HEAD: u64 = 1;
        for (what, cgrp, cset, next) in [
            ("a link with no cgroup yet", Some(0), None, None),
            ("a link with no members yet", Some(0), Some(0), Some(0)),
            ("a link with no next yet", None, None, Some(0)),
            ("a link freed", None, None, Some(0xdead_0000_0000_0100)),
            ("a link used again for another css_set", None, Some(0xffff_8000_dead_0000), None),
            ("a link used again at this list's end", None, None, Some(HEAD)),
        ] {
            let mut w = World::new();
            let agent = w.cgroup(1, 0x51, None);
            let wrong = w.cgroup(0, 1, None);
            let (me, elsewhere) = (w.current_task(), w.elsewhere);
            let mine = w.cset(&[elsewhere, agent]);
            w.in_cset(me, mine);
            let head = mine + n.cset_links as u64;
            let first = u64::from_le_bytes(w.m.read(head, 8).try_into().unwrap()) - n.link_entry as u64;
            let whole = w.m.read(first, 48);
            if cset.is_some() && cgrp.is_none() {
                w.m.put_u64(first + n.link_cgrp as u64, wrong);
            }
            for (at, v) in [(n.link_cgrp, cgrp), (n.link_cset, cset), (n.link_entry, next)] {
                if let Some(v) = v {
                    w.m.put_u64(first + at as u64, if v == HEAD { head } else { v });
                }
            }
            let broken = w.m.read(first, 48);
            let mut walks = 0;
            w.m.meanwhile = Some(Box::new(move |m, addr| {
                if addr == head {
                    walks += 1;
                    // Whole again from the second walk on.
                    m.write(first, if walks % 2 == 0 { &whole } else { &broken });
                }
            }));
            assert_eq!(judge_each(&mut w), EACH_REFUSED, "{what}");
            assert!(w.records().iter().all(|e| (e.level, e.cgid) == (1, 0x51)), "{what}");
            assert_eq!(unfound(&mut w), (0, 0), "{what}");
        }
    }

    /// The walk's numbers from the kernel's BTF, and a kernel that lacks one,
    /// or whose links are longer than the room for them: the three programs
    /// that need them are not built, each missing name said, and every other is.
    #[test]
    fn a_kernel_whose_btf_lacks_a_link_member_builds_none_of_the_three_and_says_which() {
        // The hooks' arguments are read apart from these, and given here.
        let read = |omit: &str| Kernel { signal: kernel().signal, ..Kernel::from_btf(&Btf::parse(&kernel_blob(omit)).unwrap(), 61, 10_000_000).expect("the other programs' numbers") };
        let k = read("");
        let n = k.links.clone().expect("every name the walk needs");
        assert_eq!((n.task_cgroups, n.cset_links, n.link_cgrp, n.link_cset, n.link_entry), (2900, 320, 0, 8, 32));
        assert_eq!((n.cgroup_root, n.root_hierarchy), (312, 12));
        assert!(n.cgroup > 0 && n.size() == LINK_MAX);
        let three = [Prog::SigDump, Prog::Attach, Prog::GSig];
        for p in three {
            assert!(build(p, &k, &fds()).is_ok(), "{p:?}: {:?}", build(p, &k, &fds()).err());
        }
        for (omit, said) in [
            ("task_struct.cgroups", "task_struct.cgroups"),
            ("css_set.cgrp_links", "css_set.cgrp_links"),
            ("list_head.next", "list_head.next"),
            ("cgrp_cset_link.cgrp", "cgrp_cset_link.cgrp"),
            ("cgrp_cset_link.cset", "cgrp_cset_link.cset"),
            ("cgrp_cset_link.cgrp_link", "cgrp_cset_link.cgrp_link"),
            ("cgroup.root", "cgroup.root"),
            ("cgroup_root.hierarchy_id", "cgroup_root.hierarchy_id"),
            ("a long cgrp_cset_link", "cgrp_cset_link's members within 40 bytes"),
        ] {
            let k = read(omit);
            let missing = k.links.as_ref().expect_err("no walk");
            assert!(missing.iter().any(|m| m == said), "{omit}: {missing:?}");
            for p in three {
                let why = build(p, &k, &fds()).expect_err("not built");
                assert!(why.contains("this kernel's BTF lacks") && why.contains(said), "{why}");
            }
            assert!([Prog::HoldCont, Prog::HoldTrace, Prog::ProcOpen, Prog::Stream].iter().all(|p| build(*p, &k, &fds()).is_ok()), "{omit}: the others stand");
        }
    }

    // ---- R-046's program for a run from an open file ----

    /// A `struct linux_binprm` holding `name` as the kernel keeps a program's
    /// name: a string in memory that holds at least sixteen bytes, as a slab's
    /// object does.
    fn bprm_named(w: &mut World, name: &[u8]) -> u64 {
        let at = kernel().fd_exec.unwrap().filename as u64;
        let text = w.m.alloc(name.len().max(16) + 1);
        w.m.write(text, name);
        let bprm = w.m.alloc(128);
        w.m.put_u64(bprm + at, text);
        bprm
    }

    /// `security_bprm_check(bprm)`, as `fdexec` is run on it.
    fn exec_named(w: &mut World, name: &[u8]) -> i64 {
        let bprm = bprm_named(w, name);
        let ctx = w.args(&[bprm]);
        w.run(Prog::FdExec, ctx)
    }

    /// The names a run by descriptor has, as the kernel gives them: what
    /// `execveat(fd, "", AT_EMPTY_PATH)` makes of its descriptor, and the path
    /// a caller wrote for its own.
    const BY_DESCRIPTOR: [&[u8]; 6] = [b"/dev/fd/5", b"/proc/self/fd/7", b"/dev/fd/", b"/proc/self/fd/", b"/proc/self/fd/12", b"/dev/fd/123456789"];

    /// Names of a run by a path, each one byte or one component from a name by
    /// descriptor.
    const BY_NAME: [&[u8]; 14] = [
        b"/usr/bin/ls",
        b"/dev/fdx",
        b"/dev/fd",
        b"/dev/fd5",
        b"/dev/FD/5",
        b"/proc/self/fdx/1",
        b"/proc/self/exe",
        b"/proc/self/fd",
        b"/proc/self/f",
        b"/proc/1234/fd/5",
        b"//dev/fd/5",
        b"dev/fd/5",
        b"",
        b"ls",
    ];

    /// A session's run of a program by a descriptor is refused and told,
    /// whatever follows the prefix, with the name the kernel gave it.
    #[test]
    fn a_run_from_an_open_file_by_a_session_is_refused_and_told() {
        for name in BY_DESCRIPTOR {
            let mut w = session_world();
            assert_eq!(exec_named(&mut w, name), -i64::from(EPERM), "{}", String::from_utf8_lossy(name));
            let r = w.records();
            assert_eq!(r.len(), 1, "{}", String::from_utf8_lossy(name));
            let e = &r[0];
            assert_eq!((e.kind, e.rule, e.verdict, e.pid, e.tid, e.level, e.cgid, e.window), (Kind::Evade, R_EVADE, Verdict::Refused, 4242, 4243, 1, 0x51, false), "{}", String::from_utf8_lossy(name));
            assert_eq!(e.target, record::Target::Evade { act: policy::evade::Act::ExecByFd, size: 0, text: name[..name.len().min(record::EVADE_TEXT)].to_vec() }, "{}", String::from_utf8_lossy(name));
        }
    }

    /// A run by a name, and a name that is a hair from a descriptor's, is let
    /// through untold with no ask of the cgroups, whose lock every ask takes;
    /// a run by descriptor asks them once.
    #[test]
    fn a_run_by_name_is_not_told_and_asks_no_cgroup_and_a_hit_asks_one() {
        let mut w = session_world();
        for name in BY_NAME {
            assert_eq!(exec_named(&mut w, name), 0, "{}", String::from_utf8_lossy(name));
        }
        assert!(w.records().is_empty(), "nothing told");
        assert_eq!(*w.cgroup_asks.borrow(), 0, "no ask of the cgroups");
        assert_eq!(exec_named(&mut w, b"/dev/fd/3"), -i64::from(EPERM));
        assert_eq!(*w.cgroup_asks.borrow(), 1, "the session asked once, on the hit");
    }

    /// The developer, and every caller outside every session, is never refused,
    /// told or recorded, whatever the name, and is not asked after at all
    /// until the name is a descriptor's.
    #[test]
    fn the_developer_and_every_caller_outside_a_session_are_never_told_a_run_from_an_open_file() {
        for caller in ["no cgroup of Guard's", "the hierarchy's root"] {
            let mut w = World::new();
            if caller == "the hierarchy's root" {
                let root = w.cgroup(0, 1, None);
                w.caller_in(root);
            } else {
                w.caller_out();
            }
            for setting in [policy::footholds::Setting::Refused, policy::footholds::Setting::Told] {
                w.exec_by_fd = setting;
                for name in BY_DESCRIPTOR.iter().chain(BY_NAME.iter()) {
                    assert_eq!(exec_named(&mut w, name), 0, "{caller} {setting:?} {}", String::from_utf8_lossy(name));
                }
            }
            assert!(w.records().is_empty(), "{caller}: nothing told");
        }
        // A process a window holds before its move is in its session already.
        let mut w = World::new();
        let root = w.cgroup(0, 1, None);
        w.caller_in(root);
        w.window(4242, 500);
        assert_eq!(exec_named(&mut w, b"/dev/fd/3"), -i64::from(EPERM));
        assert!(w.records()[0].window);
    }

    /// The setting: refused refuses, told lets through and tells, observe mode
    /// refuses nothing and says it would have; a name by path is none of them.
    #[test]
    fn the_exec_by_fd_setting_makes_a_refusal_a_told_case_or_a_would_be_one() {
        use policy::footholds::Setting;
        for (setting, observe, result, verdict) in [
            (Setting::Refused, false, -i64::from(EPERM), Verdict::Refused),
            (Setting::Told, false, 0, Verdict::Told),
            (Setting::Refused, true, 0, Verdict::WouldRefuse),
            (Setting::Told, true, 0, Verdict::Told),
        ] {
            let mut w = session_world();
            // The other programs set the other way, so that a program reading
            // another's setting is seen.
            (w.exec_by_fd, w.attach, w.signals, w.guard_files, w.observe) = (setting, Setting::Told, Setting::Told, Setting::Told, observe);
            if setting == Setting::Told {
                (w.attach, w.signals, w.guard_files) = (Setting::Refused, Setting::Refused, Setting::Refused);
            }
            assert_eq!(exec_named(&mut w, b"/dev/fd/9"), result, "{setting:?} {observe}");
            let r = w.records();
            assert_eq!((r.len(), r[0].rule, r[0].verdict), (1, R_EVADE, verdict), "{setting:?} {observe}");
            assert_eq!(exec_named(&mut w, b"/usr/bin/true"), 0);
            assert!(w.records().is_empty(), "{setting:?} {observe}");
        }
    }

    /// The program judges what the policy judges, byte for byte: every
    /// prefix's every byte changed, every cut of it, and a name that goes on.
    #[test]
    fn the_exec_by_fd_program_and_the_policy_agree_on_every_near_name() {
        let mut names: Vec<Vec<u8>> = Vec::new();
        for prefix in policy::evade::EXEC_FD_PREFIXES {
            names.push(prefix.to_vec());
            for at in 0..prefix.len() {
                let mut changed = prefix.to_vec();
                changed[at] ^= 0x20;
                names.push(changed.clone());
                changed[at] = 0;
                names.push(changed);
                names.push(prefix[..at].to_vec());
            }
            for tail in [&b"0"[..], b"abc", b"/x", b"123456789012345678"] {
                names.push([prefix, tail].concat());
            }
        }
        names.push(b"/dev/fd/5".repeat(4));
        let mut w = session_world();
        let mut told = 0;
        for name in &names {
            let got = exec_named(&mut w, name) == -i64::from(EPERM);
            assert_eq!(got, policy::evade::exec_by_fd(name), "{}", String::from_utf8_lossy(name));
            told += usize::from(got);
            w.records();
        }
        assert!(told >= 8 && told < names.len(), "{told} of {}", names.len());
    }

    /// An unreadable name is no hit, as is no program, no name and a name the
    /// kernel gave no memory: a refusal on doubt would refuse an ordinary run.
    #[test]
    fn an_unreadable_name_or_no_program_is_no_hit_and_asks_no_cgroup() {
        let mut w = session_world();
        let at = kernel().fd_exec.unwrap().filename as u64;
        let nowhere = w.m.alloc(128);
        w.m.put_u64(nowhere + at, 0xdead_0000_0000);
        let ctx = w.args(&[nowhere]);
        assert_eq!(w.run(Prog::FdExec, ctx), 0, "a name in no memory");
        let nameless = w.m.alloc(128);
        let ctx = w.args(&[nameless]);
        assert_eq!(w.run(Prog::FdExec, ctx), 0, "a program with no name");
        let ctx = w.args(&[0]);
        assert_eq!(w.run(Prog::FdExec, ctx), 0, "no program");
        assert!(w.records().is_empty());
        assert_eq!(*w.cgroup_asks.borrow(), 0);
    }

    /// Hostile input: a name of a mebibyte is judged from its first sixteen
    /// bytes, in the time of a short one.
    #[test]
    fn a_name_of_a_mebibyte_is_judged_in_the_time_of_a_short_one() {
        let mut w = session_world();
        let mut long = b"/proc/self/fd/".to_vec();
        long.resize(1 << 20, b'7');
        let start = std::time::Instant::now();
        assert_eq!(exec_named(&mut w, &long), -i64::from(EPERM));
        long[0] = b'x';
        assert_eq!(exec_named(&mut w, &long), 0);
        assert!(start.elapsed() < std::time::Duration::from_millis(2000), "{:?}", start.elapsed());
        assert_eq!(w.records().len(), 1);
    }

    /// A kernel whose BTF lacks a name the program reads builds no program,
    /// says each name it lacks, and leaves every other program as it was.
    #[test]
    fn a_kernel_whose_btf_lacks_a_name_builds_no_fdexec_and_says_which() {
        let k = Kernel::from_btf(&Btf::parse(&kernel_blob("")).unwrap(), 61, 10_000_000).expect("every name there");
        let n = k.fd_exec.clone().expect("every name the program needs");
        assert_eq!((n.bprm, n.filename), (0, 88), "the parameter by its name, and linux_binprm.filename");
        assert!(build(Prog::FdExec, &k, &fds()).is_ok());
        for (omit, said) in [
            ("security_bprm_check", "the kernel function security_bprm_check"),
            ("param bprm", "the parameter bprm of security_bprm_check"),
            ("linux_binprm.filename", "linux_binprm.filename"),
        ] {
            let k = Kernel::from_btf(&Btf::parse(&kernel_blob(omit)).unwrap(), 61, 10_000_000).expect("the other programs' numbers");
            let missing = k.fd_exec.as_ref().expect_err("no program for R-046");
            assert!(missing.iter().any(|m| m == said), "{omit}: {missing:?}");
            let why = build(Prog::FdExec, &k, &fds()).expect_err("not built");
            assert!(why.contains("this kernel's BTF lacks") && why.contains(said), "{why}");
            assert!(build(Prog::Stream, &k, &fds()).is_ok() && build(Prog::Unlink, &k, &fds()).is_ok() && build(Prog::GSetattr, &k, &fds()).is_ok(), "{omit}: the others stand");
        }
    }

    /// The prefixes the program compares are the policy's, whole, and the
    /// rule's number the policy's name.
    #[test]
    fn the_exec_by_fd_program_compares_the_policys_prefixes_and_the_rules_number() {
        assert_eq!(FD_DEV.to_le_bytes(), *b"/dev/fd/");
        assert_eq!(FD_PROC_HEAD.to_le_bytes(), *b"/proc/se");
        assert_eq!(FD_PROC_TAIL.to_le_bytes()[..6], *b"lf/fd/");
        assert_eq!(FD_PROC_TAIL_MASK, 0x0000_ffff_ffff_ffff);
        assert_eq!(crate::outside::tell::rule_name(R_EVADE), Some(policy::evade::RULE));
        assert_eq!(format!("R-{R_EVADE:03}"), policy::evade::RULE);
    }

    // ---- R-047's program for a module the kernel loads ----

    /// `security_kernel_module_request(kmod_name)`, as `modreq` is run on it,
    /// by a caller in the session cgroup named `path`, if one.
    fn module_asked(w: &mut World, path: Option<&str>, name: &[u8]) -> i64 {
        match path {
            Some(path) => {
                let depth = path.matches('/').count() as u32;
                let cg = w.cgroup(depth, 0x51, None);
                w.caller_in(cg);
                w.m.insert(fds().sessions, &0x51u64.to_le_bytes(), &crate::outside::reads::session_entry(path, None));
            }
            None => w.caller_out(),
        }
        // What lies after the name's zero is the kernel's own, other at each call.
        let at = w.m.alloc(name.len() + 1 + record::MODULE_TEXT);
        w.m.write(at, &[name, &[0], &[(at >> 4) as u8 | 1; record::MODULE_TEXT]].concat());
        let ctx = w.args(&[at]);
        w.run(Prog::ModReq, ctx)
    }

    const FROM_OUTSIDE: [&str; 6] = ["/remote.100.1", "/exposed.900.5", "/content.900.5", "/install_script.300.9", "/build_script.300.9", "/claude_code.200.5/install_script.300.9"];

    /// Each kind of session from outside is told, refused, or in observe mode
    /// told of a would-be refusal, as the setting says, by a record that names
    /// the module; an agent's session inside a remote login with them.
    #[test]
    fn a_module_asked_for_from_outside_is_told_or_refused_as_the_setting_says() {
        use policy::footholds::Setting;
        for (setting, observe, result, verdict) in [
            (Setting::Refused, false, -i64::from(EPERM), Verdict::Refused),
            (Setting::Told, false, 0, Verdict::Told),
            (Setting::Refused, true, 0, Verdict::WouldRefuse),
        ] {
            for path in FROM_OUTSIDE.into_iter().chain(["/remote.100.1/claude_code.200.5"]) {
                let mut w = World::new();
                (w.module_loads, w.observe) = (setting, observe);
                assert_eq!(module_asked(&mut w, Some(path), b"net-pf-16-proto-4-type-2"), result, "{path} {setting:?}");
                let r = w.records();
                assert_eq!(r.len(), 1, "{path}");
                let depth = path.matches('/').count() as u32;
                assert_eq!((r[0].kind, r[0].rule, r[0].verdict, r[0].pid, r[0].level, r[0].cgid), (Kind::Module, R_MODULES, verdict, 4242, depth, 0x51), "{path}");
                assert_eq!(r[0].target, record::Target::Module { name: b"net-pf-16-proto-4-type-2".to_vec() }, "{path}");
            }
        }
    }

    /// Six different modules refused in one session, which one honest `ss` can
    /// ask for, are one refusal to the tripwire, recorded and past the budget
    /// alike, and each is recorded with its own name.
    #[test]
    fn six_different_modules_refused_in_one_session_count_once() {
        let mut w = World::new();
        let places: Vec<u64> = (30..36)
            .map(|n| {
                let name = format!("net-pf-{n}");
                assert_eq!(module_asked(&mut w, Some("/remote.100.1"), name.as_bytes()), -i64::from(EPERM));
                let raw = w.raw_records();
                assert_eq!(record::parse(&raw[0]).unwrap().target, record::Target::Module { name: name.into_bytes() });
                place_fold(&raw[0], PLACE_KEY).expect("a record's place")
            })
            .collect();
        assert_eq!(places, vec![places[0]; 6], "recorded");
        let mut w = World::new();
        for n in 0..RECORDS_PER_SECOND + 6 {
            module_asked(&mut w, Some("/remote.100.1"), format!("net-pf-{n}").as_bytes());
        }
        assert_eq!(held_places(&mut w, 0x51, R_MODULES), vec![places[0]], "past the budget");
    }

    /// The developer, root outside every session, a coding agent's session and
    /// a CI step's have their modules loaded as ever, with no record.
    #[test]
    fn the_developer_and_an_agent_have_their_modules_loaded_untold() {
        for path in [None, Some("/claude_code.200.5"), Some("/codex.200.5"), Some("/ci_step.100.1")] {
            for uid in [0, 1000] {
                let mut w = World::new();
                w.uid = uid;
                for name in [&b"net-pf-16-proto-4-type-2"[..], b"fs-nfs", b"ip_tables"] {
                    assert_eq!(module_asked(&mut w, path, name), 0, "{path:?}");
                }
                assert!(w.records().is_empty(), "{path:?}");
            }
        }
    }

    /// A process a window holds before its move is judged by the window's own
    /// flags, root's or not.
    #[test]
    fn a_process_a_window_holds_is_judged_by_its_windows_flags() {
        for (flags, result) in [(crate::outside::reads::SESSION_MODULES, -i64::from(EPERM)), (0, 0)] {
            let mut w = World::new();
            w.window_in(4242, 500, 0, 1, flags);
            w.uid = 0;
            assert_eq!(module_asked(&mut w, None, b"net-pf-29"), result);
            assert_eq!(w.records().len(), usize::from(result != 0));
        }
    }

    /// A session the map has no entry for, one past its bound, and an entry of
    /// another layout are judged the strict way.
    #[test]
    fn a_session_not_known_or_of_another_layout_is_judged_strictly() {
        let mut w = session_world();
        let at = w.m.alloc(record::MODULE_TEXT);
        w.m.write(at, b"net-pf-29");
        let ctx = w.args(&[at]);
        assert_eq!(w.run(Prog::ModReq, ctx), -i64::from(EPERM), "no entry");
        let mut old = crate::outside::reads::session_entry("/claude_code.200.5", None);
        old[crate::outside::reads::ENTRY_VERSION..].copy_from_slice(&0u32.to_le_bytes());
        w.m.insert(fds().sessions, &0x51u64.to_le_bytes(), &old);
        assert_eq!(w.run(Prog::ModReq, ctx), -i64::from(EPERM), "another layout's");
    }

    /// A name that cannot be read is judged all the same, with no name in the
    /// record, and one longer than a module's is cut.
    #[test]
    fn a_module_name_not_read_is_judged_and_a_long_one_is_cut() {
        let mut w = World::new();
        assert_eq!(module_asked(&mut w, Some("/exposed.900.5"), &[b'm'; 200]), -i64::from(EPERM));
        assert_eq!(w.records()[0].target, record::Target::Module { name: vec![b'm'; record::MODULE_TEXT] });
        let ctx = w.args(&[0xdead_0000_0000]);
        assert_eq!(w.run(Prog::ModReq, ctx), -i64::from(EPERM));
        assert_eq!(w.records()[0].target, record::Target::Module { name: Vec::new() });
    }

    /// The program is built for either form, and a kernel whose BTF lacks what
    /// it reads builds none of it, says which name, and keeps every other.
    #[test]
    fn a_kernel_whose_btf_lacks_a_name_builds_no_modreq_and_says_which() {
        let read = |omit: &str| Kernel::from_btf(&Btf::parse(&kernel_blob(omit)).unwrap(), 61, 10_000_000).expect("the other programs' numbers");
        let mut k = read("");
        assert_eq!(k.module.clone().expect("every name there").name, 0);
        for lsm in [false, true] {
            k.lsm_form = lsm;
            assert!(build(Prog::ModReq, &k, &fds()).is_ok());
        }
        for (omit, said) in [
            ("security_kernel_module_request", "the kernel function security_kernel_module_request"),
            ("param kmod_name", "the parameter kmod_name of security_kernel_module_request"),
        ] {
            let k = read(omit);
            let why = build(Prog::ModReq, &k, &fds()).expect_err("not built");
            assert!(why.contains("this kernel's BTF lacks") && why.contains(said), "{why}");
            assert!(build(Prog::Stream, &k, &fds()).is_ok() && build(Prog::FdExec, &k, &fds()).is_ok(), "{omit}: the others stand");
        }
        assert_eq!(format!("R-{R_MODULES:03}"), policy::modules::RULE);
        assert_eq!(crate::outside::tell::rule_name(R_MODULES), Some(policy::modules::RULE));
    }

    // ---- R-046's program for a hidden attribute ----

    /// `security_inode_setxattr(idmap, dentry, name, value, size, flags)`, as
    /// `xattr` is run on it, with the attribute's name as the kernel keeps it:
    /// a string in memory that holds at least sixteen bytes.
    fn set_attr(w: &mut World, name: &[u8], size: u64) -> i64 {
        let text = w.m.alloc(name.len().max(16) + 1);
        w.m.write(text, name);
        let ctx = w.args(&[0, 0, text, 0, size, 0]);
        w.run(Prog::XAttr, ctx)
    }

    /// A session's set of a `user.` attribute of 256 bytes or more is told and
    /// let through, never refused, whatever the other program's setting and
    /// observe mode say, with the attribute's name and size and no file.
    #[test]
    fn a_user_attribute_of_256_bytes_or_more_set_by_a_session_is_told_and_let_through() {
        use policy::footholds::Setting;
        for size in [256u64, 300, 4096, 65_536, u64::from(u32::MAX) + 7] {
            for name in [&b"user.x"[..], b"user.payload", b"user.a.much.longer.name.than.sixteen", b"user."] {
                for (exec, observe) in [(Setting::Refused, false), (Setting::Told, false), (Setting::Refused, true)] {
                    let mut w = session_world();
                    (w.exec_by_fd, w.observe) = (exec, observe);
                    assert_eq!(set_attr(&mut w, name, size), 0, "never refused: {} of {size}", String::from_utf8_lossy(name));
                    let r = w.records();
                    assert_eq!(r.len(), 1, "{} of {size}", String::from_utf8_lossy(name));
                    let e = &r[0];
                    assert_eq!((e.kind, e.rule, e.verdict, e.pid, e.level, e.cgid, e.window), (Kind::Evade, R_EVADE, Verdict::Told, 4242, 1, 0x51, false));
                    assert_eq!(e.target, record::Target::Evade { act: policy::evade::Act::SetXattr, size, text: name[..name.len().min(record::EVADE_TEXT)].to_vec() });
                }
            }
        }
    }

    /// Under 256 bytes, or in another namespace, or no namespace, a session's
    /// set is let through untold; and the order is the cheap one: the size
    /// alone for a small value, then one read of the name, and the session
    /// only for a `user.` name of a large value.
    #[test]
    fn a_small_value_or_another_namespace_is_not_told_and_each_test_costs_what_it_should() {
        let mut w = session_world();
        for size in [0u64, 1, 100, 255] {
            for name in [&b"user.x"[..], b"security.capability", b""] {
                assert_eq!(set_attr(&mut w, name, size), 0);
            }
        }
        assert_eq!((*w.probe_reads.borrow(), *w.cgroup_asks.borrow()), (0, 0), "a small value reads nothing and asks nothing");
        for name in [&b"security.capability"[..], b"system.posix_acl_access", b"trusted.overlay.opaque", b"users.x", b"user", b"User.x", b"USER.x", b".user.x", b""] {
            for size in [256u64, 300, 65_536] {
                assert_eq!(set_attr(&mut w, name, size), 0, "{} of {size}", String::from_utf8_lossy(name));
            }
        }
        assert!(w.records().is_empty(), "nothing told");
        assert_eq!((*w.probe_reads.borrow(), *w.cgroup_asks.borrow()), (27, 0), "one read of the name each, and no ask of the cgroups");
        assert_eq!(set_attr(&mut w, b"user.x", 256), 0);
        assert_eq!((*w.probe_reads.borrow(), *w.cgroup_asks.borrow()), (28, 1), "the session asked once, on the hit");
        assert_eq!(w.records().len(), 1);
    }

    /// The developer, and every caller outside every session, is never told,
    /// whatever the name and size.
    #[test]
    fn the_developer_and_every_caller_outside_a_session_are_never_told_a_hidden_attribute() {
        for caller in ["no cgroup of Guard's", "the hierarchy's root"] {
            let mut w = World::new();
            if caller == "the hierarchy's root" {
                let root = w.cgroup(0, 1, None);
                w.caller_in(root);
            } else {
                w.caller_out();
            }
            for size in [0u64, 255, 256, 65_536] {
                for name in [&b"user.x"[..], b"user.payload", b"security.capability", b""] {
                    assert_eq!(set_attr(&mut w, name, size), 0, "{caller}");
                }
            }
            assert!(w.records().is_empty(), "{caller}: nothing told");
        }
        let mut w = World::new();
        let root = w.cgroup(0, 1, None);
        w.caller_in(root);
        w.window(4242, 500);
        assert_eq!(set_attr(&mut w, b"user.x", 300), 0);
        assert!(w.records()[0].window, "a process a window holds is a session's");
    }

    /// The program judges what the policy judges over the names a byte from
    /// the prefix, and the sizes a byte from the bound.
    #[test]
    fn the_xattr_program_and_the_policy_agree_on_every_near_name_and_size() {
        let mut names: Vec<Vec<u8>> = vec![b"user.".to_vec(), b"user.x".to_vec()];
        for at in 0..policy::evade::XATTR_PREFIX.len() {
            let mut changed = policy::evade::XATTR_PREFIX.to_vec();
            changed[at] ^= 0x20;
            names.push(changed.clone());
            changed[at] = 0;
            names.push(changed);
            names.push(policy::evade::XATTR_PREFIX[..at].to_vec());
        }
        let mut w = session_world();
        let mut told = 0;
        for name in &names {
            for size in [0u64, 255, 256, 257, u64::MAX] {
                let got = set_attr(&mut w, name, size);
                assert_eq!(got, 0);
                let said = !w.records().is_empty();
                assert_eq!(said, policy::evade::hidden_attribute(name, size), "{} of {size}", String::from_utf8_lossy(name));
                told += usize::from(said);
            }
        }
        assert!(told >= 6, "{told}");
    }

    /// An unreadable name, no name, and a value whose size is a signed number's
    /// worth, are no trouble: nothing is told for the first two, and the size is
    /// read as the unsigned number it is.
    #[test]
    fn an_unreadable_attribute_name_is_no_hit_and_a_huge_size_is_read_unsigned() {
        let mut w = session_world();
        let ctx = w.args(&[0, 0, 0xdead_0000_0000, 0, 300, 0]);
        assert_eq!(w.run(Prog::XAttr, ctx), 0, "a name in no memory");
        let ctx = w.args(&[0, 0, 0, 0, 300, 0]);
        assert_eq!(w.run(Prog::XAttr, ctx), 0, "no name");
        assert!(w.records().is_empty() && *w.cgroup_asks.borrow() == 0);
        assert_eq!(set_attr(&mut w, b"user.x", 1 << 63), 0);
        assert_eq!(set_attr(&mut w, b"user.x", u64::MAX), 0);
        assert_eq!(w.records().len(), 2, "a size past the signed range is a large one, not a negative one");
    }

    /// Hostile input: a name of a mebibyte is judged from its first sixteen bytes.
    #[test]
    fn an_attribute_name_of_a_mebibyte_is_judged_in_the_time_of_a_short_one() {
        let mut w = session_world();
        let mut long = b"user.".to_vec();
        long.resize(1 << 20, b'a');
        let start = std::time::Instant::now();
        assert_eq!(set_attr(&mut w, &long, 300), 0);
        long[0] = b'x';
        assert_eq!(set_attr(&mut w, &long, 300), 0);
        assert!(start.elapsed() < std::time::Duration::from_millis(2000), "{:?}", start.elapsed());
        assert_eq!(w.records().len(), 1);
    }

    /// A kernel whose BTF lacks a name the program reads builds no program,
    /// says each name it lacks, and leaves the program for a run and every
    /// other as it was.
    #[test]
    fn a_kernel_whose_btf_lacks_a_name_builds_no_xattr_and_says_which() {
        let k = Kernel::from_btf(&Btf::parse(&kernel_blob("")).unwrap(), 61, 10_000_000).expect("every name there");
        let n = k.xattr.clone().expect("every name the program needs");
        assert_eq!((n.name, n.size), (16, 32), "the parameters by their names");
        assert!(build(Prog::XAttr, &k, &fds()).is_ok());
        for (omit, said) in [
            ("security_inode_setxattr", "the kernel function security_inode_setxattr"),
            ("param name", "the parameter name of security_inode_setxattr"),
            ("param size", "the parameter size of security_inode_setxattr"),
        ] {
            let k = Kernel::from_btf(&Btf::parse(&kernel_blob(omit)).unwrap(), 61, 10_000_000).expect("the other programs' numbers");
            let missing = k.xattr.as_ref().expect_err("no program for the attribute");
            assert!(missing.iter().any(|m| m == said), "{omit}: {missing:?}");
            let why = build(Prog::XAttr, &k, &fds()).expect_err("not built");
            assert!(why.contains("this kernel's BTF lacks") && why.contains(said), "{why}");
            assert!(build(Prog::FdExec, &k, &fds()).is_ok() && build(Prog::Stream, &k, &fds()).is_ok(), "{omit}: the others stand");
        }
    }

    /// The bound and the prefix the program compares are the policy's, and it
    /// can never be built to refuse: its code names told, whatever the kernel's
    /// numbers say.
    #[test]
    fn the_xattr_program_compares_the_policys_bound_and_prefix_and_never_refuses() {
        assert_eq!(XATTR_USER.to_le_bytes()[..5], *b"user.");
        assert_eq!(XATTR_USER_MASK, 0xff_ffff_ffff);
        assert_eq!(policy::evade::XATTR_MIN_SIZE, 256);
        for verdict in [Verdict::Refused, Verdict::WouldRefuse, Verdict::Told] {
            let mut w = session_world();
            w.exec_by_fd = policy::footholds::Setting::Refused;
            let mut k = kernel();
            k.exec_by_fd = verdict;
            assert!(build(Prog::XAttr, &k, &fds()).is_ok());
            assert_eq!(set_attr(&mut w, b"user.x", 300), 0);
            assert_eq!(w.records()[0].verdict, Verdict::Told);
        }
    }

    /// A signal sent with credentials is `kill_pid_usb_asyncio`'s, made at a
    /// URB's completion, where the task running is whatever was interrupted
    /// and not the sender: let through, untold, with no ask of the cgroups,
    /// where the same signal with none, as `check_kill_permission` sends it,
    /// is judged.
    #[test]
    fn a_dumping_signal_sent_with_credentials_is_let_through_untold() {
        use policy::reach::DUMP_SIGNALS;
        let with_cred = |w: &mut World, t: u64, sig: u64, cred: u64| {
            let ctx = w.args(&[t, 0, sig, cred]);
            w.run(Prog::SigDump, ctx)
        };
        let mut w = session_world();
        let (t, _) = outsider(&mut w);
        for sig in DUMP_SIGNALS {
            assert_eq!(with_cred(&mut w, t, u64::from(sig), 0xffff_8000_dead_0000), 0, "{sig} with credentials");
        }
        assert!(w.records().is_empty(), "nothing told");
        assert_eq!(*w.cgroup_asks.borrow(), 0, "no ask of the cgroups");
        for sig in DUMP_SIGNALS {
            assert_eq!(with_cred(&mut w, t, u64::from(sig), 0), -i64::from(EPERM), "{sig} with none");
        }
        assert_eq!(w.records().len(), DUMP_SIGNALS.len());
    }

    /// No program the daemon can load has instructions that a null test on a
    /// trusted pointer, taken as decided, makes unreachable, in either form,
    /// each alone or all together: not the dumping signal's gate on the
    /// credentials, which the verifier removed with the whole program behind
    /// it, and not any other. A program that must tell NULL reads the argument
    /// with `bpf_get_func_arg`. The programs loaded today hold the number of
    /// such tests the last assertion names, every one a `jeq` to a place that
    /// another path reaches as well, as the first two assertions hold.
    #[test]
    fn no_null_test_of_a_trusted_pointer_makes_code_unreachable_in_any_program() {
        let specs = crate::outside::load::every_program();
        let mut tests = 0;
        for spec in &specs {
            for lsm in [true, false] {
                let (mut k, f) = (kernel(), fds());
                k.lsm_form = lsm;
                let code = build(spec.prog, &k, &f).unwrap_or_else(|e| panic!("{} did not assemble: {e}", spec.name));
                let found = crate::outside::decided::null_tests(&code, k.helper.get_current_task_btf);
                let base = vm::unreachable(&code).len();
                let removing: Vec<(usize, usize)> =
                    found.iter().filter_map(|&(pc, jumps)| Some((pc, vm::unreachable_given(&code, &HashMap::from([(pc, jumps)])).len() - base)).filter(|r| r.1 > 0)).collect();
                let together = vm::unreachable_given(&code, &found.iter().copied().collect()).len() - base;
                assert_eq!((removing, together), (Vec::new(), 0), "{} (LSM form {lsm}): a test of a trusted pointer for NULL decides what runs", spec.name);
                assert!(found.iter().all(|&(_, jumps)| !jumps), "{} (LSM form {lsm}): a test for not NULL, which the verifier takes as always jumping", spec.name);
                tests += found.len();
            }
        }
        assert_eq!((specs.len(), tests), (69, NULL_TESTS), "the programs or their tests changed: each new test is to be one that leaves early");
    }

    /// The tests of a trusted pointer for NULL that the programs hold now, over
    /// the 69 programs in both forms.
    const NULL_TESTS: usize = 4489;

    /// The interpreter's `bpf_get_func_arg` answers as the kernel's does, which
    /// the signal program's tests rest on: each argument of the function out of
    /// the context into the slot with 0; for an index past them the slot zeroed
    /// and -EINVAL, whatever the slot held, which a program reads as no
    /// credentials. The slot first holds a number the answer must replace.
    #[test]
    fn the_interpreters_get_func_arg_answers_as_the_kernels_does() {
        let (k, ctx_args) = (kernel(), [11u64, 22, 33, 44]);
        let run = |n: i32, slot: bool| -> i64 {
            let mut a = Asm::new();
            a.op(mov(R6, R1)).op(store_imm(DW, R10, PNOW, 0x55)).op(mov(R1, R6)).op(mov_imm(R2, n));
            at(&mut a, R3, PNOW);
            a.op(call(k.helper.get_func_arg));
            if slot {
                a.op(load(DW, R0, R10, PNOW));
            }
            a.op(exit());
            let code = a.assemble().expect("assembled");
            let mut w = World::new();
            let ctx = w.args(&ctx_args);
            let mut helpers: HashMap<i32, Call<'_>> = HashMap::new();
            helpers.insert(k.helper.get_func_arg, get_func_arg_model(TASK_KILL_ARGS));
            vm::run(&code, &mut w.m, ctx, &mut helpers, &mut HashMap::new()).expect("runs").r0 as i64
        };
        for (n, want) in ctx_args.iter().enumerate() {
            assert_eq!((run(n as i32, true), run(n as i32, false)), (*want as i64, 0), "argument {n}");
        }
        for n in [4, 5, 64] {
            assert_eq!((run(n, true), run(n, false)), (0, -22), "index {n}, past the four");
        }
    }

    /// The outside check reads each of R-033's programs' length back from the
    /// kernel and fails below a floor of its own, which must lie below what is
    /// submitted, since the verifier only adds to a program that it keeps whole,
    /// and not so far below that a program cut to a half passes it.
    #[test]
    fn the_outside_checks_floors_for_the_two_programs_lie_just_below_their_lengths() {
        let script = include_str!("../../../../scripts/linux/outside-check.sh");
        let floor = |name: &str| -> usize {
            let line = script.lines().find_map(|l| l.strip_prefix(&format!("{name}="))).unwrap_or_else(|| panic!("no {name} in the check"));
            line.trim().parse().unwrap_or_else(|_| panic!("{name} is {line}"))
        };
        let (k, f) = (kernel(), fds());
        for (prog, name) in [(Prog::SigDump, "SIGDUMP_MIN"), (Prog::Attach, "ATTACH_MIN")] {
            let submitted = build(prog, &k, &f).expect("assembled").len();
            let min = floor(name);
            assert!(min <= submitted, "{name} {min} is above the {submitted} instructions submitted");
            assert!(min * 10 >= submitted * 8, "{name} {min} is not within a fifth below the {submitted} instructions submitted");
        }
    }

    /// Every program the loader can load is in the list the walk reads, so a
    /// program added later is walked too: each variant of [`Prog`], read from
    /// where it is written, is the program of one of them.
    #[test]
    fn every_program_the_loader_can_load_is_listed() {
        let src = include_str!("progs.rs");
        let body = &src[src.find("pub enum Prog {").expect("the enum")..];
        let body = &body[..body.find("\n}\n").expect("its end")];
        let written: std::collections::BTreeSet<String> = body
            .lines()
            .filter(|l| l.starts_with("    ") && !l.starts_with("     ") && !l.trim_start().starts_with("//"))
            .filter_map(|l| l.trim().strip_suffix(',').map(str::to_owned))
            .collect();
        let listed: std::collections::BTreeSet<String> = crate::outside::load::every_program().iter().map(|p| format!("{:?}", p.prog)).collect();
        assert!(written.len() >= 56, "{} variants read", written.len());
        assert_eq!(written, listed, "a program of the enum is not in the loader's lists, or the other way round");
    }

    /// A default start loads R-102's `devopen` with the programs it always loads,
    /// after `procopen`, so each place the outside check lists the programs a
    /// start loaded, the links it pins and the form they run in names it there.
    #[test]
    fn the_outside_check_names_devopen_after_procopen_wherever_it_lists_the_loaded_programs() {
        use crate::outside::load::{device_plan, wanted_switched, Switched};
        use policy::footholds::Setting;
        let script = include_str!("../../../../scripts/linux/outside-check.sh");
        let defaults = device_plan(Setting::Told, Setting::Refused, false).switched(Switched::default());
        let names: Vec<&str> = wanted_switched(false, false, defaults).iter().map(|p| p.name).collect();
        let at = |n: &str| names.iter().position(|x| *x == n).unwrap_or_else(|| panic!("{n} is not loaded by default: {names:?}"));
        assert_eq!(at("devopen"), at("procopen") + 1, "{names:?}");
        assert_eq!(script.matches("procopen, devopen").count(), 4, "the log line, the two forms and the judgement's words");
        assert_eq!(script.matches("link-procopen link-devopen").count(), 1, "the links it pins");
        assert_eq!(script.matches("procopen").count(), 4 + 1 + 2, "the two others name the program's own record");
    }

    /// An agent's session inside a remote login, two deep, reaches the
    /// processes of a script it started, beside it below the login and held
    /// inside the agent's by the sessions map, with a dumping signal or an
    /// attach as at the console; a script the login started and one the map
    /// does not hold stay refused, and so does the agent's process from its
    /// script.
    #[test]
    fn an_agent_inside_a_login_reaches_its_own_scripts_and_no_others() {
        let world = || {
            let mut w = World::new();
            let login = w.cgroup(1, 0x50, None);
            let agent = w.cgroup(2, 0x61, Some(login));
            w.session_in(0x61, 0, 0x50);
            let mine = w.cgroup(2, 0x62, Some(login));
            w.session_in(0x62, READS, 0x61);
            let theirs = w.cgroup(2, 0x63, Some(login));
            w.session_in(0x63, READS, 0x50);
            let unheld = w.cgroup(2, 0x64, Some(login));
            (w, agent, [mine, theirs, unheld])
        };
        let both = |w: &mut World, t: u64| (signal(w, t, 6), attach_to(w, t, 0x12));
        let (mut w, agent, targets) = world();
        w.caller_in(agent);
        let mut got = Vec::new();
        for (i, cg) in targets.into_iter().enumerate() {
            let t = w.task(910 + i as u32, 10, None);
            w.in_cgroup(t, cg);
            got.push(both(&mut w, t));
        }
        let (ok, no) = (0, -i64::from(EPERM));
        assert_eq!(got, [(ok, ok), (no, no), (no, no)], "its own script's, the login's script's, an unheld one's");
        let (mut w, agent, [mine, ..]) = world();
        w.caller_in(mine);
        let t = w.task(913, 10, None);
        w.in_cgroup(t, agent);
        assert_eq!(both(&mut w, t), (no, no), "the script, the agent's");
    }

    /// Outside every session an attach is never refused or told, a session's
    /// process among those attached to; a target gone, or its number given
    /// to another since, is let through.
    #[test]
    fn outside_every_session_an_attach_is_never_refused_and_a_target_gone_is_let_through() {
        let mut w = World::new();
        let root = w.cgroup(0, 1, None);
        w.caller_in(root);
        let (t, _) = outsider(&mut w);
        let s = w.task(910, 10, None);
        let cg = w.cgroup(1, 0x51, None);
        w.in_cgroup(s, cg);
        for mode in 0..32u64 {
            assert_eq!(attach_to(&mut w, t, mode), 0, "{mode}");
            assert_eq!(attach_to(&mut w, s, mode), 0, "a session's, {mode}");
        }
        assert!(w.records().is_empty());

        let mut w = session_world();
        let (t, _) = outsider(&mut w);
        w.tasks.remove(&900);
        assert_eq!(attach_to(&mut w, t, 0x12), 0, "gone");
        let reused = w.task(900, 99, None);
        let root = w.cgroup(0, 1, None);
        w.in_cgroup(reused, root);
        assert_eq!(attach_to(&mut w, t, 0x12), 0, "another process at the number");
        assert_eq!(attach_to(&mut w, reused, 0x12), -i64::from(EPERM));
        let ctx = w.args(&[0, 0x12]);
        assert_eq!(w.run(Prog::Attach, ctx), 0, "no task");
        assert_eq!(w.records().len(), 1);
    }

    /// With the tripwire's `holdtrace` attached on the same function, a
    /// target it holds is refused whichever runs first, and one it does not
    /// hold is refused by `attach` alone: a trampoline skips the rest after
    /// the first program that returns anything but 0, so neither hides the
    /// other.
    #[test]
    fn a_held_target_is_refused_whichever_of_attach_and_the_hold_runs_first() {
        let first_refusal = |w: &mut World, order: [Prog; 2], t: u64, mode: u64| {
            for p in order {
                let ctx = w.args(&[t, mode]);
                let r = w.run(p, ctx);
                if r != 0 {
                    return r;
                }
            }
            0
        };
        for order in [[Prog::Attach, Prog::HoldTrace], [Prog::HoldTrace, Prog::Attach]] {
            // Held, and the caller in no session: `attach` lets it through,
            // the hold refuses.
            let mut w = World::new();
            let root = w.cgroup(0, 1, None);
            w.caller_in(root);
            let held = w.task(5000, 777, None);
            w.m.insert(fds().paused, &5000u32.to_le_bytes(), &777u64.to_le_bytes());
            assert_eq!(first_refusal(&mut w, order, held, 0x12), -i64::from(EPERM), "{order:?}: held, caller outside");
            // Not held, a session's attach to a process outside it: `attach`
            // refuses.
            let mut w = session_world();
            let (t, _) = outsider(&mut w);
            assert_eq!(first_refusal(&mut w, order, t, 0x12), -i64::from(EPERM), "{order:?}: not held, caller in a session");
            // A read of a held process: neither refuses.
            let mut w = session_world();
            let held = w.task(5000, 777, None);
            w.m.insert(fds().paused, &5000u32.to_le_bytes(), &777u64.to_le_bytes());
            let own = w.cgroup(1, 0x51, None);
            w.in_cgroup(held, own);
            assert_eq!(first_refusal(&mut w, order, held, 0x09), 0, "{order:?}: a read");
        }
    }

    // ---- R-014's programs ----

    /// The device of the ext4 file system the bulk cases' homes are on.
    const HOMEFS: u32 = 0x0080_0001;
    /// The session's start, as wall-clock time; a file born before it, and
    /// one born after.
    const START: u64 = 1_700_000_000_000_000_000;
    const BEFORE: u64 = START - 1_000_000_000;
    const AFTER: u64 = START + 1_000_000_000;
    /// The stand-in agent's session's cgroup, its slot, and a script's
    /// inside it.
    const AGENT: u64 = 0x51;
    const SLOT: u32 = 3;
    const SCRIPT: u64 = 0x52;

    /// Each folder and file of the bulk cases' tree by its path, with its
    /// dentry and inode number.
    #[derive(Default)]
    struct Tree14 {
        at: HashMap<String, (u64, u64)>,
        next: u64,
    }

    impl Tree14 {
        /// The dentry of `path`, made with every folder above it, each a
        /// folder from before the session but the last, of `mode` and born
        /// `born`, on the ext4 file system.
        fn get(&mut self, w: &mut World, path: &str, mode: u16, born: u64) -> u64 {
            if let Some((d, _)) = self.at.get(path) {
                return *d;
            }
            if self.at.is_empty() {
                let root = w.ext4(HOMEFS, 2, DIR, BEFORE, 2);
                let d = w.dentry(b"/", Some(root), None);
                self.at.insert("/".into(), (d, 2));
                self.next = 1000;
            }
            let (parent_path, name) = path.rsplit_once('/').expect("an absolute path");
            let parent_path = if parent_path.is_empty() { "/" } else { parent_path };
            let parent = self.get(w, parent_path, DIR, BEFORE);
            self.next += 1;
            let ino = self.next;
            let inode = w.ext4(HOMEFS, ino, mode, born, ino as u32 ^ 0x5a5a);
            let d = w.dentry(name.as_bytes(), Some(inode), Some(parent));
            self.at.insert(path.into(), (d, ino));
            d
        }

        /// The inode number of `path`, made already.
        fn ino(&self, path: &str) -> u64 {
            self.at[path].1
        }

        /// A file from before the session at `path`.
        fn old(&mut self, w: &mut World, path: &str) -> u64 {
            self.get(w, path, PLAIN, BEFORE)
        }
    }

    /// A stand-in agent's session, counted, in slot 3, its project
    /// `/home/dev/proj`, the homes `/home/dev` and `/root`, and the
    /// generated folders' names in their map.
    fn bulk_world() -> (World, Tree14) {
        let mut w = World::new();
        let mut t = Tree14::default();
        w.generated();
        let cg = w.cgroup(1, AGENT, None);
        w.caller_in(cg);
        w.outermost(AGENT, SLOT, Some((START, false)));
        for home in ["/home/dev", "/root"] {
            t.get(&mut w, home, DIR, BEFORE);
            w.home(HOMEFS, t.ino(home));
        }
        t.get(&mut w, "/home/dev/proj", DIR, BEFORE);
        w.project(AGENT, HOMEFS, t.ino("/home/dev/proj"));
        (w, t)
    }

    /// The 51st removal of the developer's files outside the project within
    /// the window is refused and told, once, as the limit tripped; every
    /// later counted change is refused while the count cools down, five
    /// minutes, recorded; then a fresh count (macOS's limits,
    /// `policy::bulk`).
    #[test]
    fn a_sessions_51st_removal_of_the_developers_files_is_refused() {
        let (mut w, mut t) = bulk_world();
        for i in 0..policy::bulk::LIMIT {
            let f = t.old(&mut w, &format!("/home/dev/Documents/f{i}"));
            assert_eq!(w.rm(f), 0, "removal {}", i + 1);
        }
        assert!(w.records().is_empty(), "nothing told within the limit");
        assert_eq!(w.counted(SLOT), policy::bulk::LIMIT as u64);
        let f = t.old(&mut w, "/home/dev/Documents/f50");
        assert_eq!(w.rm(f), -i64::from(EPERM), "the 51st");
        let r = w.records();
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].kind, r[0].rule, r[0].verdict, r[0].cgid, r[0].level), (Kind::BulkUnlink, 14, Verdict::Refused, AGENT, 1));
        assert_eq!(
            r[0].target,
            record::Target::Bulk { dev: HOMEFS, ino: t.ino("/home/dev/Documents/f50"), over: false, folder: false, tripped: true, full: false, busy: false, source: b"f50".to_vec(), destination: Vec::new() }
        );
        let g = t.old(&mut w, "/home/dev/Documents/g");
        assert_eq!(w.rm(g), -i64::from(EPERM), "while it cools down");
        assert!(matches!(w.records()[..], [record::Event { target: record::Target::Bulk { tripped: false, .. }, .. }]), "recorded, not tripped again");
        w.now_ns += 299_000_000_000;
        assert_eq!(w.rm(g), -i64::from(EPERM), "still within five minutes");
        w.now_ns += 2_000_000_000;
        assert_eq!(w.rm(g), 0, "after five minutes, a fresh count");
        assert!(w.records().len() <= 1);
    }

    /// What R-014 does not count is let through, uncounted and untold: the
    /// session's own files, the project's, a dependency or cache folder's,
    /// a home's hidden top-level folders', anything outside the homes, a
    /// build folder's beside a marker, and every change from outside every
    /// session or from one whose project is not known. A name folded
    /// otherwise than ASCII's capitals is no dependency folder's: stricter.
    #[test]
    fn what_is_not_counted_is_let_through_uncounted() {
        let (mut w, mut t) = bulk_world();
        let own = t.get(&mut w, "/home/dev/Documents/new", PLAIN, AFTER);
        let in_project = t.old(&mut w, "/home/dev/proj/src/main.rs");
        let deps = t.old(&mut w, "/home/dev/other/node_modules/left-pad/index.js");
        let caps = t.old(&mut w, "/home/dev/other/NODE_MODULES/x");
        let cache = t.old(&mut w, "/home/dev/.cache/x");
        let config = t.old(&mut w, "/home/dev/.config/app/x");
        let tmp = t.old(&mut w, "/tmp/x");
        let built = t.old(&mut w, "/home/dev/other/target/debug/x");
        w.build(HOMEFS, t.ino("/home/dev/other/target"), crate::outside::bulk::MARKER, t.ino("/home/dev/other/target") as u32 ^ 0x5a5a);
        for (d, what) in [(own, "the session's own"), (in_project, "the project's"), (deps, "node_modules"), (caps, "NODE_MODULES"), (cache, ".cache"), (config, "a hidden top-level folder"), (tmp, "/tmp"), (built, "a build folder beside a marker")] {
            assert_eq!(w.rm(d), 0, "{what}");
            assert_eq!(w.counted(SLOT), 0, "{what}: not counted");
        }
        assert!(w.records().is_empty());
        let odd = t.old(&mut w, "/home/dev/other/node_module\u{17f}/x");
        assert_eq!(w.rm(odd), 0);
        assert_eq!(w.counted(SLOT), 1, "a name folded otherwise than ASCII's: counted");
        // Outside every session.
        let mut out = World::new();
        let mut o = Tree14::default();
        out.generated();
        out.outermost(AGENT, SLOT, Some((START, false)));
        o.get(&mut out, "/home/dev", DIR, BEFORE);
        out.home(HOMEFS, o.ino("/home/dev"));
        let f = o.old(&mut out, "/home/dev/Documents/a");
        assert_eq!(out.rm(f), 0);
        assert_eq!(out.counted(SLOT), 0, "outside every session");
        // A session whose project is not known.
        let (mut w, mut t) = bulk_world();
        w.outermost(AGENT, SLOT, None);
        let f = t.old(&mut w, "/home/dev/Documents/a");
        assert_eq!(w.rm(f), 0);
        assert_eq!(w.counted(SLOT), 0, "its project not known");
        // One whose project was forgotten, or of a kind with none: the
        // project's files count too.
        w.outermost(AGENT, SLOT, Some((START, true)));
        let p = t.old(&mut w, "/home/dev/proj/README");
        assert_eq!(w.rm(p), 0);
        assert_eq!(w.counted(SLOT), 1, "every change outside the exclusions");
    }

    /// A file system whose birth times the programs do not read counts
    /// every file, as macOS counts a file whose birth is not reported.
    #[test]
    fn with_no_birth_read_every_file_counts() {
        let (mut w, mut t) = bulk_world();
        let docs = t.get(&mut w, "/home/dev/Documents", DIR, BEFORE);
        let plain = w.inode(0x0080_0009, 77, PLAIN);
        let f = w.dentry(b"made-now", Some(plain), Some(docs));
        assert_eq!(w.rm(f), 0);
        assert_eq!(w.counted(SLOT), 1, "no birth read: counted");
    }

    /// A change under a build folder the daemon has not judged is counted
    /// as if no project marker were beside it, and asked of the daemon: the
    /// folder by its device, inode and generation, and its parent by its
    /// inode and generation, for the daemon to open by handle on ext4; once
    /// judged with no marker beside it, the next change there is counted,
    /// asked no more; a folder whose generation is not the one judged is
    /// asked again; and once judged with a marker, nothing below it counts.
    #[test]
    fn a_build_folder_not_yet_judged_is_asked_of_the_daemon() {
        let (mut w, mut t) = bulk_world();
        let f = t.old(&mut w, "/home/dev/other2/target/debug/x");
        assert_eq!(w.rm(f), 0, "under the limit");
        assert_eq!(w.counted(SLOT), 1, "counted until the daemon's judgement lands");
        let r = w.records();
        assert_eq!(r.len(), 1);
        let (target, parent) = (t.ino("/home/dev/other2/target"), t.ino("/home/dev/other2"));
        assert_eq!((r[0].kind, r[0].rule, r[0].verdict, r[0].cgid), (Kind::BulkAsk, 14, Verdict::Told, AGENT));
        assert_eq!(
            r[0].target,
            record::Target::Ask { dev: HOMEFS, ino: target, generation: target as u32 ^ 0x5a5a, parent_ino: parent, parent_generation: parent as u32 ^ 0x5a5a, ext4: true }
        );
        w.build(HOMEFS, target, crate::outside::bulk::NO_MARKER, target as u32 ^ 0x5a5a);
        assert_eq!(w.rm(f), 0);
        assert_eq!(w.counted(SLOT), 2, "judged with no marker: counted");
        assert!(w.records().is_empty(), "asked no more");
        w.build(HOMEFS, target, crate::outside::bulk::MARKER, 1);
        assert_eq!(w.rm(f), 0);
        assert_eq!((w.counted(SLOT), w.records().len()), (3, 1), "a judgement of another generation's: counted and asked again");
        w.build(HOMEFS, target, crate::outside::bulk::MARKER, target as u32 ^ 0x5a5a);
        assert_eq!(w.rm(f), 0);
        assert_eq!((w.counted(SLOT), w.records().len()), (3, 0), "beside a marker: not counted");
    }

    /// While a session's count cools down, a change below a build folder
    /// the daemon has not judged is refused like any other counted change,
    /// and still asked.
    #[test]
    fn a_cooling_session_is_refused_below_a_build_folder_not_yet_judged() {
        let (mut w, mut t) = bulk_world();
        for i in 0..=policy::bulk::LIMIT {
            let f = t.old(&mut w, &format!("/home/dev/Documents/c{i}"));
            let _ = w.rm(f);
        }
        let _ = w.records();
        let f = t.old(&mut w, "/home/dev/other3/build/x");
        assert_eq!(w.rm(f), -i64::from(EPERM), "cooling: refused");
        let r = w.records();
        assert!(r.iter().any(|e| e.kind == Kind::BulkAsk), "asked: {r:?}");
        assert!(r.iter().any(|e| e.kind == Kind::BulkUnlink && e.verdict == Verdict::Refused), "refused: {r:?}");
    }

    /// A folder a session renames to a dependency or cache folder's name,
    /// or to a build folder's with a project marker beside it, stays marked
    /// as moved, and the mark decides before the name, so its files from
    /// before the session keep counting.
    #[test]
    fn a_folder_renamed_to_a_dependency_or_build_folders_name_keeps_counting() {
        for (name, marker) in [(&b"node_modules"[..], false), (&b".cache"[..], false), (&b"target"[..], true)] {
            let (mut w, mut t) = bulk_world();
            let folder = t.get(&mut w, "/home/dev/Documents/work", DIR, BEFORE);
            let docs = t.get(&mut w, "/home/dev/Documents", DIR, BEFORE);
            let new = w.dentry(name, None, Some(docs));
            assert_eq!(w.mv(folder, new), 0);
            assert_eq!(w.counted(SLOT), 1, "one change");
            let ino = t.ino("/home/dev/Documents/work");
            if marker {
                w.build(HOMEFS, ino, crate::outside::bulk::MARKER, ino as u32 ^ 0x5a5a);
            }
            let inode = w.ext4(HOMEFS, ino, DIR, BEFORE, ino as u32 ^ 0x5a5a);
            let renamed = w.dentry(name, Some(inode), Some(docs));
            let file = w.ext4(HOMEFS, 9101, PLAIN, BEFORE, 1);
            let f = w.dentry(b"a.txt", Some(file), Some(renamed));
            assert_eq!(w.rm(f), 0);
            assert_eq!(w.counted(SLOT), 2, "{}: its file counts", String::from_utf8_lossy(name));
            let sub = w.ext4(HOMEFS, 9102, DIR, BEFORE, 1);
            let subd = w.dentry(b"src", Some(sub), Some(renamed));
            let file2 = w.ext4(HOMEFS, 9103, PLAIN, BEFORE, 1);
            let f2 = w.dentry(b"b.txt", Some(file2), Some(subd));
            assert_eq!(w.rm(f2), 0);
            assert_eq!(w.counted(SLOT), 3, "{}: and one deeper", String::from_utf8_lossy(name));
        }
    }

    /// A session the sessions map does not hold is counted in the shared
    /// slot, every file from before any session start, the strict way, as
    /// R-022 judges such a session.
    #[test]
    fn a_session_the_sessions_map_does_not_hold_is_counted_in_the_shared_slot() {
        use crate::outside::bulk::{SHARED_OWNER, SHARED_SLOT};
        let (mut w, mut t) = bulk_world();
        let mut v = vec![0u8; crate::outside::bulk::SLOT_SIZE];
        v[..8].copy_from_slice(&SHARED_OWNER.to_le_bytes());
        w.m.insert(fds().counters, &SHARED_SLOT.to_le_bytes(), &v);
        let cg = w.cgroup(1, 0x77, None);
        w.caller_in(cg);
        let f = t.old(&mut w, "/home/dev/Documents/z");
        assert_eq!(w.rm(f), 0);
        assert_eq!(w.counted(SHARED_SLOT), 1, "in the shared slot");
        let own = t.get(&mut w, "/home/dev/Documents/new", PLAIN, AFTER);
        assert_eq!(w.rm(own), 0);
        assert_eq!(w.counted(SHARED_SLOT), 2, "no start known: every file");
        let p = t.old(&mut w, "/home/dev/proj/q");
        assert_eq!(w.rm(p), 0);
        assert_eq!(w.counted(SHARED_SLOT), 3, "no project known: every change");
        assert_eq!(w.counted(SLOT), 0);
    }

    /// As a tracing program, which runs once for an exchange with its ends
    /// as given, the folder at the destination end is judged as a source
    /// too and marked as moved, as the BPF LSM's second call judges it
    /// there; as an LSM program, the hook's other call does.
    #[test]
    fn as_a_tracing_program_an_exchange_marks_the_folder_at_its_destination() {
        for lsm in [false, true] {
            let (mut w, mut t) = bulk_world();
            w.lsm = lsm;
            let away = t.get(&mut w, "/tmp/empty", DIR, BEFORE);
            let docs = t.get(&mut w, "/home/dev/Documents/papers", DIR, BEFORE);
            assert_eq!(w.exchange(away, docs), 0);
            assert_eq!(w.counted(SLOT), 1, "the developer's end counted once");
            let ino = t.ino("/home/dev/Documents/papers");
            let marked = w.moved(HOMEFS, ino).is_some();
            assert_eq!(marked, !lsm, "lsm {lsm}: marked by this call alone as a tracing program");
        }
    }

    /// A moved mark inside a session's project counts against that session
    /// only where it made the mark or the mark came after the session began;
    /// for a session begun after the move, whose project then held the
    /// folder, the folder is its project's. Outside the project a mark counts
    /// for every session; and the mark records when it was made.
    #[test]
    fn a_mark_counts_inside_a_project_only_against_its_maker_or_a_session_begun_before_it() {
        let (mut w, mut t) = bulk_world();
        w.made(AGENT, 5_000);
        let lib = t.get(&mut w, "/home/dev/proj/lib", DIR, BEFORE);
        let lib_ino = t.ino("/home/dev/proj/lib");
        let _ = lib;
        w.mark(HOMEFS, lib_ino, lib_ino as u32 ^ 0x5a5a, 0x60, 1_000);
        let f = t.old(&mut w, "/home/dev/proj/lib/a.rs");
        assert_eq!(w.rm(f), 0);
        assert_eq!(w.counted(SLOT), 0, "moved by another session before this one began: its project's");
        w.mark(HOMEFS, lib_ino, lib_ino as u32 ^ 0x5a5a, AGENT, 1_000);
        let g = t.old(&mut w, "/home/dev/proj/lib/b.rs");
        assert_eq!(w.rm(g), 0);
        assert_eq!(w.counted(SLOT), 1, "its own mark: counted");
        w.mark(HOMEFS, lib_ino, lib_ino as u32 ^ 0x5a5a, 0x60, 9_000);
        let h = t.old(&mut w, "/home/dev/proj/lib/c.rs");
        assert_eq!(w.rm(h), 0);
        assert_eq!(w.counted(SLOT), 2, "moved there after this session began: counted");
        t.get(&mut w, "/tmp/docs", DIR, BEFORE);
        let docs_ino = t.ino("/tmp/docs");
        w.mark(HOMEFS, docs_ino, docs_ino as u32 ^ 0x5a5a, 0x60, 1_000);
        let d = t.old(&mut w, "/tmp/docs/x.txt");
        assert_eq!(w.rm(d), 0);
        assert_eq!(w.counted(SLOT), 3, "outside the project: counted for every session");
        // A mark the program makes records its time.
        let folder = t.get(&mut w, "/home/dev/Documents/m", DIR, BEFORE);
        let to = t.get(&mut w, "/tmp", DIR, BEFORE);
        let new = w.dentry(b"m", None, Some(to));
        w.now_ns = 7_777_000;
        assert_eq!(w.mv(folder, new), 0);
        assert_eq!(w.marked_at(HOMEFS, t.ino("/home/dev/Documents/m")), Some(7_777_000));
    }

    /// A session's hard link of the developer's file from before it, in the
    /// area and outside its project, is a counted change, wherever the new
    /// name is, so the 51st is refused and told under R-014; a link of its
    /// own file or its project's is not counted.
    #[test]
    fn a_hard_link_of_the_developers_file_is_a_counted_change() {
        let (mut w, mut t) = bulk_world();
        let tmp = t.get(&mut w, "/tmp", DIR, BEFORE);
        for i in 0..policy::bulk::LIMIT {
            let f = t.old(&mut w, &format!("/home/dev/Documents/l{i}"));
            let new = w.dentry(format!("l{i}").as_bytes(), None, Some(tmp));
            assert_eq!(w.ln(f, new), 0, "link {}", i + 1);
        }
        assert_eq!(w.counted(SLOT), policy::bulk::LIMIT as u64);
        let f = t.old(&mut w, "/home/dev/Documents/l50");
        let new = w.dentry(b"l50", None, Some(tmp));
        assert_eq!(w.ln(f, new), -i64::from(EPERM), "the 51st");
        let r = w.records();
        assert!(matches!(&r[..], [record::Event { kind: Kind::BulkLink, rule: 14, target: record::Target::Bulk { tripped: true, .. }, .. }]), "{r:?}");
        let (mut w, mut t) = bulk_world();
        let proj = t.get(&mut w, "/home/dev/proj", DIR, BEFORE);
        let own = t.get(&mut w, "/home/dev/Documents/own", PLAIN, AFTER);
        let mine = t.old(&mut w, "/home/dev/proj/src/lib.rs");
        for (d, what) in [(own, "its own file"), (mine, "its project's")] {
            let new = w.dentry(b"copy", None, Some(proj));
            assert_eq!(w.ln(d, new), 0);
            assert_eq!(w.counted(SLOT), 0, "{what}: not counted");
        }
    }

    /// The change that trips the limit is told, though the session's asks
    /// and refusals have spent its records' budget for the second: it has
    /// a budget of its own.
    #[test]
    fn the_change_that_trips_the_limit_is_told_past_the_records_budget() {
        let (mut w, mut t) = bulk_world();
        for i in 0..RECORDS_PER_SECOND {
            let f = t.old(&mut w, &format!("/home/dev/b{i}/target/x"));
            assert_eq!(w.rm(f), 0);
        }
        assert_eq!(w.records().len(), RECORDS_PER_SECOND as usize, "an ask each");
        for i in RECORDS_PER_SECOND as usize..policy::bulk::LIMIT {
            let f = t.old(&mut w, &format!("/home/dev/Documents/t{i}"));
            assert_eq!(w.rm(f), 0);
        }
        let f = t.old(&mut w, "/home/dev/Documents/t50");
        assert_eq!(w.rm(f), -i64::from(EPERM));
        let r = w.records();
        assert!(matches!(&r[..], [record::Event { target: record::Target::Bulk { tripped: true, .. }, .. }]), "the tripped one told: {r:?}");
    }

    /// A folder a session renames is one change, and marked, so that its
    /// files from before the session keep counting wherever it now is: in
    /// `/tmp` and in the project alike; a dependency folder inside it does
    /// not count. Where the moved map has no room, the rename is refused,
    /// said, and counted for the log.
    #[test]
    fn a_folder_renamed_out_of_the_area_is_marked_and_its_files_keep_counting() {
        let (mut w, mut t) = bulk_world();
        let folder = t.get(&mut w, "/home/dev/Documents/old", DIR, BEFORE);
        let to = t.get(&mut w, "/tmp", DIR, BEFORE);
        let new = w.dentry(b"old", None, Some(to));
        assert_eq!(w.mv(folder, new), 0);
        assert_eq!(w.counted(SLOT), 1, "one change");
        let ino = t.ino("/home/dev/Documents/old");
        assert_eq!(w.moved(HOMEFS, ino), Some((AGENT, ino as u32 ^ 0x5a5a)), "marked, with its session and generation");
        // Its files where it now is, the same inode.
        let inode = w.ext4(HOMEFS, ino, DIR, BEFORE, ino as u32 ^ 0x5a5a);
        let moved = w.dentry(b"old", Some(inode), Some(to));
        let file = w.ext4(HOMEFS, 9001, PLAIN, BEFORE, 1);
        let f = w.dentry(b"a.txt", Some(file), Some(moved));
        assert_eq!(w.rm(f), 0);
        assert_eq!(w.counted(SLOT), 2, "a file of a moved folder, in /tmp: counted");
        let nm = w.ext4(HOMEFS, 9002, DIR, BEFORE, 1);
        let nmd = w.dentry(b"node_modules", Some(nm), Some(moved));
        let dep = w.ext4(HOMEFS, 9003, PLAIN, BEFORE, 1);
        let depf = w.dentry(b"x.js", Some(dep), Some(nmd));
        assert_eq!(w.rm(depf), 0);
        assert_eq!(w.counted(SLOT), 2, "a dependency folder inside it: not counted");
        // Into the project.
        let proj = t.get(&mut w, "/home/dev/proj", DIR, BEFORE);
        let inproj = w.dentry(b"old", Some(inode), Some(proj));
        let file2 = w.ext4(HOMEFS, 9004, PLAIN, BEFORE, 1);
        let f2 = w.dentry(b"b.txt", Some(file2), Some(inproj));
        assert_eq!(w.rm(f2), 0);
        assert_eq!(w.counted(SLOT), 3, "moved into the project: the moved folder is nearer, counted");
        // The moved map full: the rename refused, said and counted.
        w.m.maps.get_mut(&fds().moved).unwrap().max = Some(1);
        let other = t.get(&mut w, "/home/dev/Documents/other", DIR, BEFORE);
        let new2 = w.dentry(b"other", None, Some(to));
        assert_eq!(w.mv(other, new2), -i64::from(EPERM));
        let r = w.records();
        assert!(matches!(&r[..], [record::Event { kind: Kind::BulkRename, target: record::Target::Bulk { full: true, folder: true, .. }, .. }]), "{r:?}");
        assert_eq!(count(&mut w, 3), 1, "counted for the log");
    }

    /// A rename is one change, and a rename over a file one more; an end
    /// outside the area counts nothing.
    #[test]
    fn a_rename_counts_each_end_and_over_a_file_one_more() {
        let (mut w, mut t) = bulk_world();
        let (a, b) = (t.old(&mut w, "/home/dev/Documents/a"), t.old(&mut w, "/home/dev/Documents/b"));
        assert_eq!(w.mv(a, b), 0);
        assert_eq!(w.counted(SLOT), 2, "renamed, and over a file");
        let c = t.old(&mut w, "/home/dev/Documents/c");
        let tmp = t.get(&mut w, "/tmp", DIR, BEFORE);
        let new = w.dentry(b"c", None, Some(tmp));
        assert_eq!(w.mv(c, new), 0);
        assert_eq!(w.counted(SLOT), 3, "renamed away to a new name");
        let (x, d) = (t.old(&mut w, "/tmp/x"), t.old(&mut w, "/home/dev/Documents/d"));
        assert_eq!(w.mv(x, d), 0);
        assert_eq!(w.counted(SLOT), 4, "a file of /tmp renamed over the developer's");
        assert!(w.records().is_empty());
    }

    /// A truncation by path counts as one change.
    #[test]
    fn a_truncation_by_path_counts() {
        let (mut w, mut t) = bulk_world();
        let e = t.old(&mut w, "/home/dev/Documents/e");
        assert_eq!(w.trunc(e), 0);
        assert_eq!(w.counted(SLOT), 1);
        let own = t.get(&mut w, "/home/dev/Documents/own", PLAIN, AFTER);
        assert_eq!(w.trunc(own), 0);
        assert_eq!(w.counted(SLOT), 1, "the session's own: not counted");
    }

    /// One count for both: the daemon's opens for writing and the programs'
    /// removals fall in one window of the same words, so the 51st is
    /// refused whichever of them makes it.
    #[test]
    fn the_programs_and_the_daemon_count_in_one_slot() {
        use std::sync::atomic::AtomicU64;
        let (mut w, mut t) = bulk_world();
        for i in 0..30 {
            let f = t.old(&mut w, &format!("/home/dev/Documents/p{i}"));
            assert_eq!(w.rm(f), 0);
        }
        // The daemon's twenty, on the slot's own bytes.
        let at = w.m.maps[&fds().counters].entries[&SLOT.to_le_bytes().to_vec()];
        let words: Vec<AtomicU64> = w.slot(SLOT).into_iter().map(AtomicU64::new).collect();
        for _ in 0..20 {
            assert_eq!(crate::outside::bulk::count(&words[..], AGENT, w.now_ns), Ok(policy::bulk::Count::Under));
        }
        for (i, v) in words.iter().enumerate() {
            w.m.put_u64(at + 8 * i as u64, v.load(std::sync::atomic::Ordering::Relaxed));
        }
        let f = t.old(&mut w, "/home/dev/Documents/p30");
        assert_eq!(w.rm(f), -i64::from(EPERM), "the 51st, the program's");
        assert!(matches!(w.records()[..], [record::Event { target: record::Target::Bulk { tripped: true, .. }, .. }]));
        let words: Vec<AtomicU64> = w.slot(SLOT).into_iter().map(AtomicU64::new).collect();
        assert_eq!(crate::outside::bulk::count(&words[..], AGENT, w.now_ns), Ok(policy::bulk::Count::Cooling), "and the daemon finds the count cooling");
    }

    /// A script's session inside the agent's is counted with the agent's,
    /// in its slot, its project the agent's alone; a process a window holds
    /// with no cgroup made yet is not counted; and a slot given to another
    /// session since counts nothing for the old one.
    #[test]
    fn a_script_inside_the_agents_session_counts_with_the_agents() {
        let (mut w, mut t) = bulk_world();
        let agent = w.cgroup(1, AGENT, None);
        let script = w.cgroup(2, SCRIPT, Some(agent));
        w.caller_in(script);
        w.m.insert(fds().sessions, &SCRIPT.to_le_bytes(), &crate::outside::reads::session_entry("/claude_code.4242.500/install_script.4300.600", Some(AGENT)));
        let f = t.old(&mut w, "/home/dev/Documents/s1");
        assert_eq!(w.rm(f), 0);
        assert_eq!(w.counted(SLOT), 1, "in the agent's slot");
        let p = t.old(&mut w, "/home/dev/proj/s2");
        assert_eq!(w.rm(p), 0);
        assert_eq!(w.counted(SLOT), 1, "the agent's project left out");
        // A window's process whose session's cgroup is not made yet.
        let (mut w, mut t) = bulk_world();
        w.cgroups.clear();
        w.window(4242, 500);
        let f = t.old(&mut w, "/home/dev/Documents/w");
        assert_eq!(w.rm(f), 0);
        assert_eq!(w.counted(SLOT), 0, "no session's cgroup to count in");
        // The slot given to another session since.
        let (mut w, mut t) = bulk_world();
        let mut v = vec![0u8; crate::outside::bulk::SLOT_SIZE];
        v[..8].copy_from_slice(&0x99u64.to_le_bytes());
        w.m.insert(fds().counters, &SLOT.to_le_bytes(), &v);
        let f = t.old(&mut w, "/home/dev/Documents/x");
        assert_eq!(w.rm(f), 0);
        assert_eq!(w.counted(SLOT), 0, "another's slot");
    }

    /// In observe mode the 51st is let through and recorded as a would-be
    /// refusal, the limit tripped.
    #[test]
    fn in_observe_mode_the_51st_is_let_through_and_recorded() {
        let (mut w, mut t) = bulk_world();
        w.observe = true;
        for i in 0..=policy::bulk::LIMIT {
            let f = t.old(&mut w, &format!("/home/dev/Documents/o{i}"));
            assert_eq!(w.rm(f), 0, "removal {}", i + 1);
        }
        let r = w.records();
        assert!(matches!(&r[..], [record::Event { verdict: Verdict::WouldRefuse, target: record::Target::Bulk { tripped: true, .. }, .. }]), "{r:?}");
    }

    /// The programs judge as the daemon judges an open for writing, path by
    /// path, by the same words (`bulk::open_counts`), the project, moved
    /// folders and judged build folders known by their files.
    #[test]
    fn the_programs_judge_as_the_daemon_judges_an_open() {
        use std::time::{Duration, SystemTime};
        let paths = [
            "/home/dev/Documents/report.odt",
            "/home/dev/notes.txt",
            "/root/notes",
            "/home/dev/Library/x",
            "/home/dev/proj/src/main.rs",
            "/home/dev/proj",
            "/home/dev/.cache/x",
            "/home/dev/.config/app/x",
            "/home/dev/other/node_modules/left-pad/index.js",
            "/home/dev/other/target/debug/x",
            "/home/dev/nomark/target/debug/x",
            "/home/dev/a/.venv/lib/x",
            "/home/dev/a/__pycache__/x.pyc",
            "/tmp/x",
            "/tmp/docs/a.txt",
            "/tmp/docs/node_modules/x",
            "/home/dev/proj/docs/a.txt",
            "/var/lib/x",
            "/home/dev",
            "/tmp/node_modules/x",
            "/home/dev/Documents/target/x",
            "/home/dev/Documents/target/sub/x",
        ];
        let started = SystemTime::UNIX_EPOCH + Duration::from_nanos(START);
        let born = Some(started - Duration::from_secs(1));
        let moved_at = ["/tmp/docs", "/home/dev/proj/docs", "/tmp/node_modules", "/home/dev/Documents/target"];
        let marked = ["/home/dev/other/target", "/home/dev/Documents/target"];
        for path in paths {
            let (mut w, mut t) = bulk_world();
            for m in moved_at {
                t.get(&mut w, m, DIR, BEFORE);
                let mut v = [0u8; crate::outside::bulk::MOVED_VALUE];
                v[..8].copy_from_slice(&AGENT.to_le_bytes());
                v[8..12].copy_from_slice(&(t.ino(m) as u32 ^ 0x5a5a).to_le_bytes());
                w.m.insert(fds().moved, &World::place_key(HOMEFS, t.ino(m)), &v);
            }
            for (b, judged) in [("/home/dev/other/target", crate::outside::bulk::MARKER), ("/home/dev/nomark/target", crate::outside::bulk::NO_MARKER), ("/home/dev/Documents/target", crate::outside::bulk::MARKER)] {
                t.get(&mut w, b, DIR, BEFORE);
                w.build(HOMEFS, t.ino(b), judged, t.ino(b) as u32 ^ 0x5a5a);
            }
            let d = t.old(&mut w, path);
            assert_eq!(w.rm(d), 0, "{path}");
            let program = w.counted(SLOT) == 1;
            let (moved, judged) = (|f: &[u8]| moved_at.iter().any(|m| m.as_bytes() == f).then_some(true), |f: &[u8]| marked.iter().any(|m| m.as_bytes() == f));
            let daemon = crate::outside::bulk::open_counts(path.as_bytes(), policy::persist::Project::Known { project: "/home/dev/proj", started }, born, &moved, &judged);
            assert_eq!(program, daemon, "{path}");
            assert!(w.records().is_empty(), "{path}: nothing asked or told");
        }
    }

    /// A kernel's BTF made by hand, holding every name the programs use,
    /// but `omit`.
    fn kernel_blob(omit: &str) -> Vec<u8> {
        #[derive(Default)]
        struct B {
            strs: Vec<u8>,
            types: Vec<(u32, u32, u32, Vec<u8>)>,
        }
        impl B {
            fn s(&mut self, n: &str) -> u32 {
                if self.strs.is_empty() {
                    self.strs.push(0);
                }
                let at = self.strs.len() as u32;
                self.strs.extend_from_slice(n.as_bytes());
                self.strs.push(0);
                at
            }
            fn add(&mut self, name: &str, info: u32, size: u32, extra: Vec<u8>) -> u32 {
                let n = if name.is_empty() { 0 } else { self.s(name) };
                self.types.push((n, info, size, extra));
                self.types.len() as u32
            }
            /// A structure whose members are (name, type, byte offset).
            fn st(&mut self, name: &str, size: u32, members: &[(&str, u32, u32)], omit: &str) -> u32 {
                self.aggregate(4, name, size, members, omit)
            }
            /// A structure or union, by its kind.
            fn aggregate(&mut self, kind: u32, name: &str, size: u32, members: &[(&str, u32, u32)], omit: &str) -> u32 {
                let mut extra = Vec::new();
                let mut n = 0;
                for (m, t, off) in members {
                    if format!("{name}.{m}") == omit {
                        continue;
                    }
                    let mn = self.s(m);
                    extra.extend_from_slice(&[mn.to_le_bytes(), t.to_le_bytes(), (off * 8).to_le_bytes()].concat());
                    n += 1;
                }
                self.add(name, (kind << 24) | n, size, extra)
            }
            /// A function prototype with these parameters, each an `int`,
            /// but one called `param NAME` in `omit`.
            fn proto(&mut self, params: &[&str], int: u32, omit: &str) -> u32 {
                let mut extra = Vec::new();
                let mut n = 0;
                for p in params {
                    if format!("param {p}") == omit {
                        continue;
                    }
                    let pn = self.s(p);
                    extra.extend_from_slice(&[pn.to_le_bytes(), int.to_le_bytes()].concat());
                    n += 1;
                }
                self.add("", (13 << 24) | n, int, extra)
            }
        }
        let mut b = B::default();
        let int = b.add("int", 1 << 24, 4, 32u32.to_le_bytes().to_vec());
        let long = b.add("long", 1 << 24, 8, 64u32.to_le_bytes().to_vec());
        let ptr = b.add("", 2 << 24, 0, Vec::new());
        let helpers = [
            "get_current_task_btf",
            "get_current_pid_tgid",
            "get_current_uid_gid",
            "map_lookup_elem",
            "map_update_elem",
            "map_delete_elem",
            "ringbuf_output",
            "probe_read_kernel",
            "skc_to_unix_sock",
            "get_socket_cookie",
            "ktime_get_ns",
            "sock_from_file",
            "get_func_arg",
            "skc_to_tcp_sock",
        ];
        let mut values = Vec::new();
        let mut count = 0;
        for (i, h) in helpers.iter().enumerate() {
            if omit == *h {
                continue;
            }
            let n = b.s(&format!("BPF_FUNC_{h}"));
            values.extend_from_slice(&[n.to_le_bytes(), (100 + i as i32).to_le_bytes()].concat());
            count += 1;
        }
        b.add("bpf_func_id", (6 << 24) | count, 4, values);
        let (p0, p1) = (b.s("PIDTYPE_PID"), b.s("PIDTYPE_TGID"));
        b.add("pid_type", (6 << 24) | 2, 4, [p0.to_le_bytes(), 0i32.to_le_bytes(), p1.to_le_bytes(), 1i32.to_le_bytes()].concat());
        let proto = b.add("", 13 << 24, 0, Vec::new());
        for f in ["bpf_task_get_cgroup1", "bpf_cgroup_release", "bpf_task_from_pid", "bpf_task_release", "bpf_rdonly_cast", "bpf_cast_to_kern_ctx", "bpf_sock_addr_set_sun_path"]
            .into_iter()
            .chain(TARGETS.iter().map(|t| t.1))
        {
            if f != omit {
                b.add(f, 12 << 24, proto, Vec::new());
            }
        }
        // The place programs' attach points, `vfs_mknod` as 7.0 has it, with
        // the delegation's argument last.
        for (f, params) in [
            ("vfs_mknod", &["idmap", "dir", "dentry", "mode", "dev", "delegated_inode"][..]),
            ("security_inode_unlink", &["dir", "dentry"]),
            ("security_inode_rename", &["old_dir", "old_dentry", "new_dir", "new_dentry", "flags"]),
            ("security_inode_free", &["inode"]),
            ("security_inode_mknod", &["dir", "dentry", "mode", "dev"]),
            ("security_inode_symlink", &["dir", "dentry", "old_name"]),
            ("security_inode_link", &["old_dentry", "dir", "new_dentry"]),
            ("security_inode_rmdir", &["dir", "dentry"]),
            ("security_inode_setattr", &["idmap", "dentry", "attr"]),
            ("security_file_open", &["file"]),
            ("security_path_truncate", &["path"]),
            ("security_bprm_check", &["bprm"]),
            ("security_kernel_module_request", &["kmod_name"]),
            ("security_inode_setxattr", &["idmap", "dentry", "name", "value", "size", "flags"]),
            // The network layer's exits and its free.
            ("inet_bind", &["sock", "uaddr", "addr_len"]),
            ("inet6_bind", &["sock", "uaddr", "addr_len"]),
            ("inet_csk_listen_start", &["sk"]),
            ("inet_csk_listen_stop", &["sk"]),
            ("security_sk_free", &["sk"]),
            ("tcp_disconnect", &["sk", "flags"]),
            ("security_sctp_bind_connect", &["sk", "optname", "address", "addrlen"]),
            ("security_file_receive", &["file"]),
        ] {
            let p = b.proto(params, int, omit);
            if f != omit {
                b.add(f, 12 << 24, p, Vec::new());
            }
        }
        b.st("iattr", 64, &[("ia_valid", int, 0)], omit);
        b.st("linux_binprm", 400, &[("argc", int, 80), ("filename", ptr, 88), ("interp", ptr, 96)], omit);
        let qstr = b.st("qstr", 16, &[("hash", int, 0), ("len", int, 4), ("name", ptr, 8)], omit);
        // As 7.0's, `d_name` in an anonymous union.
        let names = b.aggregate(5, "", 16, &[("__d_name", qstr, 0), ("d_name", qstr, 0)], omit);
        b.st("dentry", 200, &[("d_parent", ptr, 24), ("", names, 32), ("d_inode", ptr, 48)], omit);
        let css = b.st("cgroup_subsys_state", 200, &[("cgroup", ptr, 0), ("parent", ptr, 96)], omit);
        b.st("cgroup", 2000, &[("self", css, 0), ("kn", ptr, 288), ("level", int, 300), ("root", ptr, 312)], omit);
        let list = b.st("list_head", 16, &[("next", ptr, 0), ("prev", ptr, 8)], omit);
        b.st("cgroup_root", 3000, &[("kf_root", ptr, 0), ("hierarchy_id", int, 12)], omit);
        b.st("css_set", 500, &[("subsys", ptr, 0), ("cgrp_links", list, 320)], omit);
        let pad = if omit == "a long cgrp_cset_link" { 64 } else { 0 };
        b.st("cgrp_cset_link", 48, &[("cgrp", ptr, 0), ("cset", ptr, 8), ("cset_link", list, 16), ("cgrp_link", list, 32 + pad)], omit);
        b.st("kernfs_node", 128, &[("id", long, 72)], omit);
        b.st("task_struct", 9000, &[("mm", ptr, 2000), ("group_leader", ptr, 2400), ("tgid", int, 2504), ("start_boottime", long, 2600), ("signal", ptr, 2700), ("thread_pid", ptr, 2800), ("cgroups", ptr, 2900), ("self_exec_id", long, 3000)], omit);
        b.st("signal_struct", 1000, &[("live", int, 4)], omit);
        b.st("mm_struct", 1500, &[("exe_file", ptr, 1000)], omit);
        let path = b.st("path", 16, &[("mnt", ptr, 0), ("dentry", ptr, 8)], omit);
        // As 7.0's, `f_path` in an anonymous union.
        let paths = b.aggregate(5, "", 16, &[("f_path", path, 0), ("__f_path", path, 0)], omit);
        b.st("file", 300, &[("", paths, 64), ("f_inode", ptr, 32), ("f_mode", int, 24)], omit);
        let inode = b.st("inode", 600, &[("i_mode", int, 0), ("i_sb", ptr, 40), ("i_ino", long, 64), ("i_rdev", int, 88), ("i_generation", int, 120)], omit);
        b.st("proc_inode", 700, &[("pid", ptr, 0), ("vfs_inode", inode, 72)], omit);
        b.st("super_block", 1500, &[("s_dev", int, 16), ("s_type", ptr, 40), ("s_magic", long, 96)], omit);
        b.st("file_system_type", 64, &[("name", ptr, 0)], omit);
        // ext4's inode info, which a kernel with ext4 as a module lacks.
        let ts = b.st("timespec64", 16, &[("tv_sec", long, 0), ("tv_nsec", long, 8)], omit);
        if omit != "ext4_inode_info" {
            b.st("ext4_inode_info", 1200, &[("vfs_inode", inode, 160), ("i_crtime", ts, 400)], omit);
        }
        // As 7.0's: the addresses and ports in anonymous structures inside
        // anonymous unions, the IPv6 address a structure of its own.
        let addrs = b.aggregate(4, "", 8, &[("skc_daddr", int, 0), ("skc_rcv_saddr", int, 4)], omit);
        let pair = b.aggregate(5, "", 8, &[("skc_addrpair", long, 0), ("", addrs, 0)], omit);
        let ports = b.aggregate(4, "", 4, &[("skc_dport", int, 0), ("skc_num", int, 2)], omit);
        let portpair = b.aggregate(5, "", 4, &[("skc_portpair", int, 0), ("", ports, 0)], omit);
        let in6 = b.st("in6_addr", 16, &[("in6_u", long, 0)], omit);
        let common = b.st(
            "sock_common",
            136,
            // As 7.0's, the socket's cookie `skc_cookie`, which `sk_cookie`
            // names only by a macro.
            &[
                ("", pair, 0),
                ("", portpair, 12),
                ("skc_family", int, 16),
                ("skc_state", int, 18),
                ("skc_bound_dev_if", int, 20),
                ("skc_net", ptr, 48),
                ("skc_v6_daddr", in6, 56),
                ("skc_v6_rcv_saddr", in6, 72),
                ("skc_cookie", long, 104),
            ],
            omit,
        );
        let ns = b.st("ns_common", 64, &[("inum", int, 16)], omit);
        b.st("net", 4000, &[("ns", ns, 8)], omit);
        let sock = b.st("sock", 800, &[("__sk_common", common, 0), ("sk_type", int, 516), ("sk_protocol", int, 518), ("sk_peer_pid", ptr, 600)], omit);
        b.st("tcp_sock", 2400, &[("bytes_sent", long, 1704), ("bytes_retrans", long, 1712)], omit);
        b.st("inet_sock", 1000, &[("sk", sock, 0), ("inet_saddr", int, 820), ("uc_index", int, 840)], omit);
        let head = b.st("hlist_head", 8, &[("first", ptr, 0)], omit);
        let tasks = b.add("", 3 << 24, 0, [head.to_le_bytes(), int.to_le_bytes(), 4u32.to_le_bytes()].concat());
        let upid = b.st("upid", 16, &[("nr", int, 0)], omit);
        let numbers = b.add("", 3 << 24, 0, [upid.to_le_bytes(), int.to_le_bytes(), 0u32.to_le_bytes()].concat());
        b.st("pid", 96, &[("tasks", tasks, 8), ("numbers", numbers, 80)], omit);
        b.st("unix_sock", 1000, &[("addr", ptr, 776), ("peer", ptr, 800)], omit);
        let un = b.st("sockaddr_un", 110, &[("sun_path", int, 2)], omit);
        let names = b.add("", 3 << 24, 0, [un.to_le_bytes(), int.to_le_bytes(), 0u32.to_le_bytes()].concat());
        b.st("unix_address", 8, &[("len", int, 4), ("name", names, 8)], omit);
        b.st("socket", 128, &[("type", int, 4), ("sk", ptr, 24)], omit);
        b.st("sockaddr", 16, &[("sa_family", int, 0)], omit);
        b.st("sockaddr_in", 16, &[("sin_port", int, 2), ("sin_addr", int, 4)], omit);
        b.st("sockaddr_in6", 28, &[("sin6_port", int, 2), ("sin6_addr", int, 8)], omit);
        let uaddrlen = if omit == "uaddrlen as a pointer" { ptr } else { int };
        b.st("bpf_sock_addr_kern", 40, &[("uaddr", ptr, 8), ("uaddrlen", uaddrlen, 32)], omit);
        // As 7.0's, the control messages' pointer in an anonymous union.
        let control = b.aggregate(5, "", 8, &[("msg_control", ptr, 0), ("msg_control_user", ptr, 0)], omit);
        b.st("msghdr", 96, &[("msg_name", ptr, 0), ("msg_namelen", int, 8), ("", control, 16), ("msg_controllen", long, 24)], omit);
        crate::outside::btf::tests::blob(&b.types, &b.strs)
    }

    /// The network layer's numbers from the kernel's BTF, as 7.0 lays them
    /// out: a socket's cookie is `sock_common.skc_cookie`, which
    /// `sk_cookie` names only by a macro, so the kernel's BTF has no
    /// `sock.sk_cookie`, and a program asking for it would not be assembled; a
    /// connected socket's own peer; each exit's return after its arguments.
    #[test]
    fn the_network_layers_numbers_are_read_from_its_btf() {
        let btf = Btf::parse(&kernel_blob("")).expect("a blob");
        let n = crate::outside::net::NetNums::from_btf(&btf).expect("every name there");
        assert_eq!(n.sk_cookie, 104, "sock.__sk_common.skc_cookie");
        assert_eq!((n.skc_daddr, n.skc_dport, n.skc_v6_daddr), (0, 12, 56), "a connected socket's own peer");
        assert_eq!((n.sk_type, n.sk_protocol), (516, 518));
        assert_eq!((n.msg_control, n.msg_controllen, n.task_exec_id), (16, 24, 3000));
        assert_eq!((n.bind4_ret, n.bind6_ret, n.listen_ret), (24, 24, 8));
        let missing = crate::outside::net::NetNums::from_btf(&Btf::parse(&kernel_blob("security_sk_free")).unwrap()).expect_err("refused");
        assert!(missing.iter().any(|m| m == "the kernel function security_sk_free"), "{missing:?}");
        let missing = crate::outside::net::NetNums::from_btf(&Btf::parse(&kernel_blob("security_sctp_bind_connect")).unwrap()).expect_err("refused");
        assert!(missing.iter().any(|m| m == "the kernel function security_sctp_bind_connect"), "{missing:?}");
        let missing = crate::outside::net::NetNums::from_btf(&Btf::parse(&kernel_blob("inet_csk_listen_stop")).unwrap()).expect_err("refused");
        assert!(missing.iter().any(|m| m == "the kernel function inet_csk_listen_stop"), "{missing:?}");
        let missing = crate::outside::net::NetNums::from_btf(&Btf::parse(&kernel_blob("security_file_receive")).unwrap()).expect_err("refused");
        assert!(missing.iter().any(|m| m == "the kernel function security_file_receive"), "{missing:?}");
    }

    /// Every number from the kernel's BTF, each offset the sum of the
    /// members on its way, and every missing name listed.
    #[test]
    fn the_kernels_numbers_are_read_from_its_btf() {
        let btf = Btf::parse(&kernel_blob("")).expect("a blob");
        let k = Kernel::from_btf(&btf, 61, 10_000_000).expect("every name there");
        assert_eq!((k.helper.get_current_task_btf, k.helper.get_socket_cookie, k.helper.sock_from_file), (100, 109, 111));
        assert_eq!((k.hierarchy, k.ns_per_tick), (61, 10_000_000));
        assert_eq!(k.off.cgroup_parent, 96, "cgroup.self, then its parent");
        assert_eq!((k.off.task_leader, k.off.task_tgid, k.off.task_start), (2400, 2504, 2600));
        assert_eq!((k.off.task_signal, k.off.signal_live), (2700, 4), "task_struct.signal, signal_struct.live");
        assert_eq!((k.off.cgroup_kn, k.off.cgroup_level, k.off.kn_id), (288, 300, 72));
        assert_eq!(k.off.sk_family, 16, "through sock.__sk_common");
        assert_eq!(k.off.pid_tgid_first, 8 + 8, "pid.tasks[PIDTYPE_TGID].first");
        assert_eq!(k.off.pid_nr, 80, "pid.numbers[0].nr");
        assert_eq!(k.off.unix_path, 10, "unix_address.name[0].sun_path");
        assert_eq!((k.off.task_mm, k.off.task_leader, k.off.task_start), (2000, 2400, 2600));
        assert_eq!((k.off.sin6_addr, k.off.kern_uaddrlen), (8, 32));
        assert!(k.sockaddr_in6 > 0 && k.sockaddr_un > 0);
        for (omit, said) in [
            ("ringbuf_output", "the helper bpf_ringbuf_output"),
            ("bpf_task_get_cgroup1", "the kernel function bpf_task_get_cgroup1"),
            ("security_unix_stream_connect", "the kernel function security_unix_stream_connect"),
            ("sock.sk_peer_pid", "sock.sk_peer_pid"),
        ] {
            let btf = Btf::parse(&kernel_blob(omit)).unwrap();
            let missing = Kernel::from_btf(&btf, 61, 10_000_000).expect_err("refused");
            assert!(missing.iter().any(|m| m == said), "{omit}: {missing:?}");
        }
        // What only the way to the bus proxy needs is read apart: a kernel
        // lacking it gives every other program.
        for (omit, said) in [
            ("uaddrlen as a pointer", "bpf_sock_addr_kern.uaddrlen as a value"),
            ("bpf_sock_addr_set_sun_path", "the kernel function bpf_sock_addr_set_sun_path"),
            ("bpf_sock_addr_kern.uaddr", "bpf_sock_addr_kern.uaddr"),
        ] {
            let btf = Btf::parse(&kernel_blob(omit)).unwrap();
            let k = Kernel::from_btf(&btf, 61, 10_000_000).expect("the other programs' numbers");
            let missing = k.proxy.as_ref().expect_err("no proxy");
            assert!(missing.iter().any(|m| m == said), "{omit}: {missing:?}");
            assert!(build(Prog::Rewrite, &k, &fds()).is_err() && build(Prog::Stream, &k, &fds()).is_ok() && build(Prog::Made, &k, &fds()).is_ok());
        }
        assert!(Kernel::from_btf(&Btf::parse(&kernel_blob("")).unwrap(), 61, 10_000_000).unwrap().proxy.is_ok());
        // The helper only the dumping signal program reads its credentials
        // with is read apart too: a kernel lacking it loses that program and
        // no other.
        let without = Kernel::from_btf(&Btf::parse(&kernel_blob("get_func_arg")).unwrap(), 61, 10_000_000).expect("the other programs' numbers");
        assert_eq!(without.helper.get_func_arg, 0);
        let mut lacking = kernel();
        lacking.helper.get_func_arg = 0;
        let said = build(Prog::SigDump, &lacking, &fds()).expect_err("no helper");
        assert!(said.contains("bpf_get_func_arg"), "{said}");
        assert!(build(Prog::Attach, &lacking, &fds()).is_ok() && build(Prog::HoldCont, &lacking, &fds()).is_ok() && build(Prog::Stream, &lacking, &fds()).is_ok());
        assert_eq!(k.helper.get_func_arg, 112, "read from the kernel's BTF by name");
        // The place programs' numbers: each argument by its parameter's
        // name, `vfs_mknod`'s return after its sixth, and `d_name` through
        // its anonymous union.
        let p = k.place.clone().expect("every place name there");
        assert_eq!((p.mknod_dentry, p.mknod_mode, p.mknod_ret), (16, 24, 48));
        assert_eq!((p.unlink_dentry, p.rename_old, p.rename_new, p.free_inode, p.rmdir_dentry), (8, 8, 24, 0, 8));
        assert_eq!((p.dentry_parent, p.dentry_name_len, p.dentry_name, p.dentry_inode, p.inode_mode), (24, 36, 40, 48, 0));
        // A kernel lacking one of them still gives the other programs.
        for (omit, said) in [
            ("vfs_mknod", "the kernel function vfs_mknod"),
            ("param new_dentry", "the parameter new_dentry of security_inode_rename"),
            ("dentry.d_parent", "dentry.d_parent"),
            ("qstr.len", "qstr.len"),
        ] {
            let btf = Btf::parse(&kernel_blob(omit)).unwrap();
            let k = Kernel::from_btf(&btf, 61, 10_000_000).expect("the other programs' numbers");
            let missing = k.place.as_ref().expect_err("no place programs");
            assert!(missing.iter().any(|m| m.contains(said)), "{omit}: {missing:?}");
            assert!(build(Prog::Unlink, &k, &fds()).is_err() && build(Prog::Stream, &k, &fds()).is_ok());
        }
        // R-029's numbers, read apart too: `f_path` through its anonymous
        // union, procfs's own inode's members, `security_file_open`'s file.
        let pr = k.proc.clone().expect("every name R-029's program needs there");
        assert_eq!((pr.open_file, pr.file_dentry, pr.dentry_name_len, pr.dentry_name, pr.sb_magic), (0, 64 + 8, 36, 40, 96));
        assert_eq!((pr.proc_vfs_inode, pr.proc_pid, pr.task_thread_pid), (72, 0, 2800));
        assert!(pr.proc_inode > 0);
        for (omit, said) in [
            ("security_file_open", "the kernel function security_file_open"),
            ("param file", "the parameter file of security_file_open"),
            ("proc_inode.vfs_inode", "proc_inode.vfs_inode"),
            ("task_struct.thread_pid", "task_struct.thread_pid"),
            ("super_block.s_magic", "super_block.s_magic"),
        ] {
            let btf = Btf::parse(&kernel_blob(omit)).unwrap();
            let k = Kernel::from_btf(&btf, 61, 10_000_000).expect("the other programs' numbers");
            let missing = k.proc.as_ref().expect_err("no program for R-029");
            assert!(missing.iter().any(|m| m.contains(said)), "{omit}: {missing:?}");
            assert!(build(Prog::ProcOpen, &k, &fds()).is_err() && build(Prog::Stream, &k, &fds()).is_ok() && build(Prog::Unlink, &k, &fds()).is_ok());
        }
        // R-014's numbers, read apart too, and ext4's birth apart from them.
        let k = Kernel::from_btf(&Btf::parse(&kernel_blob("")).unwrap(), 61, 10_000_000).unwrap();
        let bn = k.bulk.clone().expect("every name R-014's programs need there");
        assert_eq!((bn.trunc_path, bn.path_dentry, bn.inode_gen, bn.sb_type, bn.fs_name), (0, 8, 120, 40, 0));
        let birth = bn.birth.clone().expect("ext4's types there");
        assert_eq!((birth.vfs_inode, birth.crtime_sec, birth.crtime_nsec), (160, 400, 408));
        assert!(birth.info > 0);
        for (omit, said) in [
            ("security_path_truncate", "the kernel function security_path_truncate"),
            ("param path", "the parameter path of security_path_truncate"),
            ("inode.i_generation", "inode.i_generation"),
            ("super_block.s_type", "super_block.s_type"),
            ("file_system_type.name", "file_system_type.name"),
        ] {
            let btf = Btf::parse(&kernel_blob(omit)).unwrap();
            let k = Kernel::from_btf(&btf, 61, 10_000_000).expect("the other programs' numbers");
            let missing = k.bulk.as_ref().expect_err("no programs for R-014");
            assert!(missing.iter().any(|m| m.contains(said)), "{omit}: {missing:?}");
            assert!(build(Prog::BulkRm, &k, &fds()).is_err() && build(Prog::Stream, &k, &fds()).is_ok() && build(Prog::Unlink, &k, &fds()).is_ok());
        }
        // ext4's types missing, as where ext4 is a module: the programs,
        // reading no birth.
        for (omit, said) in [("ext4_inode_info.i_crtime", "ext4_inode_info.i_crtime"), ("ext4_inode_info", "struct ext4_inode_info")] {
            let btf = Btf::parse(&kernel_blob(omit)).unwrap();
            let k = Kernel::from_btf(&btf, 61, 10_000_000).expect("the other programs' numbers");
            let bn = k.bulk.clone().expect("R-014's programs without ext4's birth");
            let missing = bn.birth.expect_err("no birth read");
            assert!(missing.iter().any(|m| m.contains(said)), "{omit}: {missing:?}");
            assert!(build(Prog::BulkRm, &k, &fds()).is_ok());
        }
    }

    /// Each program assembles, ends in an exit, and holds no instruction
    /// the interpreter does not know; and reading the kernel's numbers
    /// from BTF names every one it needs.
    #[test]
    fn every_program_assembles() {
        let listed = [
            Prog::Stream,
            Prog::Datagram,
            Prog::RecvNamed,
            Prog::SendNamed,
            Prog::RecvFree,
            Prog::Tcp,
            Prog::Send,
            Prog::Listen,
            Prog::Mark,
            Prog::Rewrite,
            Prog::Made,
            Prog::Gone,
            Prog::Unlink,
            Prog::Rename,
            Prog::Mknod,
            Prog::Symlink,
            Prog::Hardlink,
            Prog::ReadsMove,
            Prog::ReadsLink,
            Prog::ProcOpen,
            Prog::BulkRm,
            Prog::BulkMv,
            Prog::BulkTrunc,
            Prog::BulkLn,
            Prog::Exposed,
            Prog::SigDump,
            Prog::Attach,
            Prog::GUnlink,
            Prog::GRmdir,
            Prog::GRename,
            Prog::GSetattr,
            Prog::GGone,
            Prog::GSig,
            Prog::FdExec,
            Prog::XAttr,
            Prog::ModReq,
        ];
        // Every program of R-008's two groups is among them.
        for spec in crate::outside::load::GUARD_PROGS.iter().chain([&crate::outside::load::GSIG_PROG]) {
            assert!(listed.contains(&spec.prog), "{} is not listed", spec.name);
        }
        for p in listed {
            let code = build(p, &kernel(), &fds()).expect("assembled");
            // R-022's walk each end's names and folders, each step written
            // out: a bound of this test's own, 4,096, for them; R-014's walk
            // 32 folders up from each end, twice: 16,384.
            let most = match p {
                Prog::ReadsMove | Prog::ReadsLink => 4096,
                Prog::BulkRm | Prog::BulkMv | Prog::BulkTrunc | Prog::BulkLn => 16_384,
                _ => 1000,
            };
            assert!(code.len() < most, "{p:?} is {} instructions", code.len());
            assert_eq!(code.last().map(|i| i.code), Some(0x95), "{p:?} ends in an exit");
            // The verifier refuses an instruction no path reaches.
            let dead = vm::unreachable(&code);
            assert!(dead.is_empty(), "{p:?}: {} unreachable instructions, the first at {:?}", dead.len(), dead.first());
        }
    }

    /// The network layer's own maps exist only with its switch on
    /// (`NET_MAPS`, `load.rs`): with it off, `Prepared::fds` gives every
    /// one of their descriptors as -1, and a kernel resolves every
    /// map-load instruction a program's bytecode carries when it is
    /// loaded, refusing the whole program outright if one names a
    /// missing map, whatever path reads it, reachable or not. So no
    /// program outside the layer's own two groups, `Group::Net` and
    /// `Group::NetNames`, may carry such an instruction at all.
    /// `Prog::Stream` and `Prog::Datagram`, which never touch a network
    /// map, are controls.
    #[test]
    fn no_program_outside_the_network_layer_names_its_own_map_as_missing() {
        let mut f = fds();
        f.netprof = -1;
        f.netcache = -1;
        f.netrecvd = -1;
        f.nettold = -1;
        f.admitted = -1;
        f.netranges = -1;
        f.netcount = -1;
        f.netlisten = -1;
        f.netports = -1;
        f.dnsmarks = -1;
        f.dnsorig = -1;
        f.netstate = -1;
        f.netflows = -1;
        f.netsent = -1;
        let k = kernel();
        for p in [
            Prog::Stream,
            Prog::Datagram,
            Prog::RecvNamed,
            Prog::SendNamed,
            Prog::RecvFree,
            Prog::Tcp,
            Prog::Send,
            Prog::Listen,
            Prog::Mark,
            Prog::Rewrite,
            Prog::Made,
            Prog::Gone,
            Prog::Unlink,
            Prog::Rename,
            Prog::Mknod,
            Prog::Symlink,
            Prog::Hardlink,
            Prog::Rmdir,
            Prog::ReadsMove,
            Prog::ReadsLink,
            Prog::Forked,
            Prog::Execd,
            Prog::Exited,
            Prog::ProcOpen,
            Prog::BulkRm,
            Prog::BulkMv,
            Prog::BulkTrunc,
            Prog::BulkLn,
            Prog::Exposed,
            Prog::HoldCont,
            Prog::HoldTrace,
            Prog::SigDump,
            Prog::Attach,
            Prog::GUnlink,
            Prog::GRmdir,
            Prog::GRename,
            Prog::GSetattr,
            Prog::GGone,
            Prog::GSig,
            Prog::FdExec,
            Prog::XAttr,
            Prog::ModReq,
        ] {
            let code = build(p, &k, &f).unwrap_or_else(|e| panic!("{p:?}: {e}"));
            // A wide immediate load (`LD | BPF_IMM | DW`, 0x18) whose
            // source marks it a map's own descriptor (`asm::PSEUDO_MAP_FD`):
            // the first of the two instructions `asm::map` emits, the
            // second always `code` 0.
            let bad = code.iter().filter(|i| i.code == 0x18 && i.src == super::super::asm::PSEUDO_MAP_FD && i.imm == -1).count();
            assert_eq!(bad, 0, "{p:?}: {bad} map-load instructions name a switch-gated map's descriptor as -1");
        }
    }

    // ---- R-008's programs for Guard's own files and programs ----

    /// The device the guard cases' inodes are on, and another.
    const GDEV: u32 = 0x0080_0005;
    const GOTHER: u32 = 0x0080_0006;

    /// Where a caller of a guard program is: in a session, in none, or held by
    /// the window map alone, before its move into its cgroup.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Caller {
        Session,
        Outside,
        Window,
    }

    const CALLERS: [Caller; 3] = [Caller::Session, Caller::Outside, Caller::Window];

    fn gworld(caller: Caller) -> World {
        let mut w = World::new();
        match caller {
            Caller::Session => {
                let cg = w.cgroup(1, 0x51, None);
                w.caller_in(cg);
            }
            Caller::Outside => {
                let root = w.cgroup(0, 1, None);
                w.caller_in(root);
            }
            Caller::Window => w.window(4242, 500),
        }
        w
    }

    /// A session, as the policy's own tests make one.
    fn gtag() -> model::AgentTag {
        use model::{AgentKind, ProcessKey, ProcessToken, Users};
        model::AgentTag { kind: AgentKind::ClaudeCode, session: "claude_code.200.5".into(), root_token: ProcessToken { key: ProcessKey { pid: 200, generation: 0 }, users: Users::default() }, outer: None }
    }

    /// Whether the policy refuses `change` to the caller.
    fn policy_refuses(change: policy::guardfs::Change, caller: Caller) -> bool {
        let tag = (caller != Caller::Outside).then(gtag);
        policy::guardfs::decide(change, tag.as_ref()).would == model::Verdict::Deny
    }

    /// What a guard program answers and records for its setting in enforce
    /// mode or observe mode.
    fn gwant(setting: policy::footholds::Setting, observe: bool) -> (i64, Verdict) {
        use policy::footholds::Setting::Refused;
        match (setting, observe) {
            (Refused, false) => (-i64::from(EPERM), Verdict::Refused),
            (Refused, true) => (0, Verdict::WouldRefuse),
            _ => (0, Verdict::Told),
        }
    }

    /// How many times the programs asked for a cgroup so far, and how many
    /// records they have written, which it drains.
    fn gasked(w: &mut World) -> (u32, usize) {
        let asks = *w.cgroup_asks.borrow();
        (asks, w.records().len())
    }

    /// The guard map's entry for the inode `ino` on `dev`.
    fn gkeep(w: &mut World, dev: u32, ino: u64, bits: u32) {
        w.m.insert(fds().gfiles, &World::place_key(dev, ino), &bits.to_le_bytes());
    }

    fn gkept(w: &mut World, dev: u32, ino: u64) -> Option<u32> {
        w.m.lookup(fds().gfiles, &World::place_key(dev, ino)).map(|v| u32::from_le_bytes(v.try_into().unwrap()))
    }

    /// What the guard programs are asked to judge: each by the hook it is on.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Op {
        Unlink,
        Rmdir,
        RenameAway,
        RenameOver,
        Mode,
        Owner,
        Size,
        Times,
    }

    const OPS: [Op; 8] = [Op::Unlink, Op::Rmdir, Op::RenameAway, Op::RenameOver, Op::Mode, Op::Owner, Op::Size, Op::Times];

    impl Op {
        fn change(self) -> policy::guardfs::Change {
            use policy::guardfs::Change;
            match self {
                Op::Unlink => Change::Unlink,
                Op::Rmdir => Change::Rmdir,
                Op::RenameAway => Change::RenameAway,
                Op::RenameOver => Change::RenameOver,
                Op::Mode => Change::Mode,
                Op::Owner => Change::Owner,
                Op::Size => Change::Size,
                Op::Times => Change::Times,
            }
        }

        /// Whether a program of this kind looks at an inode the map holds
        /// with `bits`: a file for a removal, a folder of Guard's or above one
        /// for a folder's, either for a renaming, a file or a folder of its
        /// own for a change of attribute.
        fn looks(self, bits: u32) -> bool {
            match self {
                Op::Unlink => bits & GUARD_FILE != 0,
                Op::Rmdir => bits & (GUARD_OWN | GUARD_ABOVE) != 0,
                Op::RenameAway | Op::RenameOver => bits != 0,
                Op::Mode | Op::Owner | Op::Size => bits & (GUARD_FILE | GUARD_OWN) != 0,
                Op::Times => false,
            }
        }

        /// The kind of record its program writes.
        fn kind(self) -> Kind {
            match self {
                Op::Unlink | Op::Rmdir => Kind::Unlink,
                Op::RenameAway | Op::RenameOver => Kind::Rename,
                _ => Kind::Guard,
            }
        }
    }

    /// An inode `ino` of `mode` on `dev` named `name`, the name returned.
    fn gname(w: &mut World, dev: u32, ino: u64, mode: u16, name: &[u8]) -> u64 {
        let inode = w.inode(dev, ino, mode);
        w.dentry(name, Some(inode), None)
    }

    /// `security_inode_setattr(idmap, dentry, attr)` with `ia_valid`.
    fn gsetattr(w: &mut World, dentry: u64, valid: u32) -> i64 {
        let attr = w.m.alloc(64);
        w.m.put_u32(attr + kernel().guard.unwrap().attr_valid as u64, valid);
        let ctx = w.args(&[0x11, dentry, attr]);
        w.run(Prog::GSetattr, ctx)
    }

    /// The program of `op` run on `dentry`, the name the map's entry is for
    /// (the one removed, renamed away or over, or changed).
    fn gop(w: &mut World, op: Op, dentry: u64) -> i64 {
        use policy::guardfs::{ATTR_ATIME, ATTR_CTIME, ATTR_GID, ATTR_MODE, ATTR_MTIME, ATTR_SIZE, ATTR_UID};
        match op {
            Op::Unlink => {
                let ctx = w.args(&[0x11, dentry]);
                w.run(Prog::GUnlink, ctx)
            }
            Op::Rmdir => {
                let ctx = w.args(&[0x11, dentry]);
                w.run(Prog::GRmdir, ctx)
            }
            Op::RenameAway => {
                let free = w.dentry(b"to", None, None);
                let ctx = w.args(&[0x11, dentry, 0x12, free, 0]);
                w.run(Prog::GRename, ctx)
            }
            Op::RenameOver => {
                let from = gname(w, GOTHER, 9000, PLAIN, b"from");
                let ctx = w.args(&[0x11, from, 0x12, dentry, 0]);
                w.run(Prog::GRename, ctx)
            }
            Op::Mode => gsetattr(w, dentry, ATTR_MODE),
            Op::Owner => gsetattr(w, dentry, ATTR_UID | ATTR_GID),
            Op::Size => gsetattr(w, dentry, ATTR_SIZE | ATTR_MTIME | ATTR_CTIME),
            Op::Times => gsetattr(w, dentry, ATTR_ATIME | ATTR_MTIME | ATTR_CTIME),
        }
    }

    /// The kinds of inode a map may hold for: the bits, and the mode of the
    /// inode that has them; none for an inode the map does not hold.
    const GKINDS: [(Option<u32>, u16); 6] =
        [(Some(GUARD_FILE), PLAIN), (Some(GUARD_OWN), DIR), (Some(GUARD_ABOVE), DIR), (Some(GUARD_OWN | GUARD_ABOVE), DIR), (None, PLAIN), (None, DIR)];

    /// Every program of the files' group, over every caller, every kind of
    /// inode, every setting, and observe mode, is held to the policy: a
    /// session, or a process a window holds, is refused (or told, or told it
    /// would be) a change the policy refuses to one of the inodes the program
    /// looks at; a process outside every session never is; an inode the map
    /// does not hold, and a change of times alone, never; the record names the
    /// kind of change, the inode and its device.
    #[test]
    fn every_program_for_guards_own_files_is_held_to_the_policy_over_every_caller_and_inode() {
        use policy::footholds::Setting::{Refused, Told};
        let mut refused = 0;
        for observe in [false, true] {
            for setting in [Refused, Told] {
                for caller in CALLERS {
                    for (bits, mode) in GKINDS {
                        for op in OPS {
                            let mut w = gworld(caller);
                            (w.guard_files, w.observe) = (setting, observe);
                            let dentry = gname(&mut w, GDEV, 70, mode, b"setup.conf");
                            if let Some(b) = bits {
                                gkeep(&mut w, GDEV, 70, b);
                            }
                            let got = gop(&mut w, op, dentry);
                            let judged = bits.is_some_and(|b| op.looks(b)) && policy_refuses(op.change(), caller);
                            let what = format!("{op:?} {bits:?} {caller:?} {setting:?} observe {observe}");
                            let r = w.records();
                            if !judged {
                                assert_eq!((got, r.len()), (0, 0), "{what}");
                                continue;
                            }
                            let (want, verdict) = gwant(setting, observe);
                            assert_eq!(got, want, "{what}");
                            assert_eq!(r.len(), 1, "{what}");
                            let e = &r[0];
                            assert_eq!((e.kind, e.rule, e.verdict, e.pid, e.window), (op.kind(), R_GUARD, verdict, 4242, caller == Caller::Window), "{what}");
                            assert_eq!(e.cgid, if caller == Caller::Session { 0x51 } else { 0 }, "{what}");
                            match (&e.target, op) {
                                (record::Target::Place { dev, ino, over, folder, vacant, .. }, Op::Unlink | Op::Rmdir | Op::RenameAway | Op::RenameOver) => {
                                    assert_eq!((*dev, *ino, *over, *vacant), (GDEV, 70, op == Op::RenameOver, false), "{what}");
                                    assert_eq!(*folder, mode == DIR, "{what}");
                                }
                                (record::Target::Guard { dev, ino, change, pid }, Op::Mode | Op::Owner | Op::Size) => {
                                    assert_eq!((*dev, *ino, *change, *pid), (GDEV, 70, op.change(), 0), "{what}");
                                }
                                other => panic!("{what}: {other:?}"),
                            }
                            if want != 0 {
                                refused += 1;
                            }
                        }
                    }
                }
            }
        }
        assert!(refused > 0, "some case was refused");
    }

    /// The cheap facts come first: a program asks for no cgroup of the caller
    /// until the inode it looks at is in the map, and a change of times alone,
    /// which every build makes, asks nothing at all. With the inode in the
    /// map, a session's change asks once, so that the counter is shown to
    /// count.
    #[test]
    fn no_guard_program_asks_for_a_cgroup_before_the_inode_is_in_the_map() {
        for op in OPS {
            let mut w = gworld(Caller::Session);
            let dentry = gname(&mut w, GDEV, 70, if op == Op::Rmdir { DIR } else { PLAIN }, b"x");
            assert_eq!(gop(&mut w, op, dentry), 0, "{op:?}");
            assert_eq!(gasked(&mut w), (0, 0), "{op:?}: not in the map");
            // In the map with another device's number: no entry.
            gkeep(&mut w, GOTHER, 70, GUARD_FILE | GUARD_OWN);
            assert_eq!(gop(&mut w, op, dentry), 0, "{op:?}");
            assert_eq!(*w.cgroup_asks.borrow(), 0, "{op:?}: another device's inode of the same number");
            // The map holds it, but for a kind the program does not look at: no
            // ask either.
            let unlooked = match op {
                Op::Unlink | Op::Mode | Op::Owner | Op::Size => Some(GUARD_ABOVE),
                Op::Rmdir => Some(GUARD_FILE),
                _ => None,
            };
            if let Some(bits) = unlooked {
                let mut w = gworld(Caller::Session);
                let dentry = gname(&mut w, GDEV, 70, PLAIN, b"x");
                gkeep(&mut w, GDEV, 70, bits);
                assert_eq!(gop(&mut w, op, dentry), 0, "{op:?}");
                assert_eq!(gasked(&mut w), (0, 0), "{op:?}: a kind of entry it does not look at");
            }
        }
        let mut w = gworld(Caller::Session);
        let dentry = gname(&mut w, GDEV, 70, PLAIN, b"x");
        gkeep(&mut w, GDEV, 70, GUARD_FILE | GUARD_OWN | GUARD_ABOVE);
        assert_eq!(gop(&mut w, Op::Times, dentry), 0);
        assert_eq!(gasked(&mut w), (0, 0), "times alone ask nothing, though the inode is in the map");
        for op in [Op::Unlink, Op::RenameAway, Op::Mode, Op::Owner, Op::Size] {
            let mut w = gworld(Caller::Session);
            let dentry = gname(&mut w, GDEV, 70, PLAIN, b"x");
            gkeep(&mut w, GDEV, 70, GUARD_FILE);
            assert_eq!(gop(&mut w, op, dentry), -i64::from(EPERM), "{op:?}");
            assert_eq!(*w.cgroup_asks.borrow(), 1, "{op:?}: one ask, and only on a hit");
        }
    }

    /// A change of attributes is judged by the bits the kernel gives: times
    /// alone, and how they were asked for, let through before the map is read;
    /// a mode, an owner, a group, a size, a clearing of set-ID bits, and any
    /// bit nothing here knows, refused to a session, each as the policy reads
    /// it; mode-only, owner-only and size-only each alone; every single bit
    /// and every pair, and a spread of larger sets.
    #[test]
    fn a_change_of_attributes_is_judged_by_its_bits_as_the_policy_reads_them() {
        use policy::guardfs::{ATTR_ATIME, ATTR_CTIME, ATTR_GID, ATTR_HARMLESS, ATTR_KILL_PRIV, ATTR_KILL_SGID, ATTR_KILL_SUID, ATTR_MODE, ATTR_MTIME, ATTR_SIZE, ATTR_UID, Change};
        let check = |valid: u32| {
            let mut w = gworld(Caller::Session);
            let dentry = gname(&mut w, GDEV, 70, PLAIN, b"setup.conf");
            gkeep(&mut w, GDEV, 70, GUARD_FILE);
            let got = gsetattr(&mut w, dentry, valid);
            let change = Change::of_attr(valid);
            let r = w.records();
            let refused = policy_refuses(change, Caller::Session);
            assert_eq!(got, if refused { -i64::from(EPERM) } else { 0 }, "{valid:#x} as {change:?}");
            assert_eq!(valid & !ATTR_HARMLESS == 0, !refused, "{valid:#x}: times alone, and only they, are let through");
            match (refused, r.first().map(|e| &e.target)) {
                (true, Some(record::Target::Guard { change: c, .. })) => assert_eq!(*c, change, "{valid:#x}"),
                (false, None) => {}
                other => panic!("{valid:#x}: {other:?}"),
            }
            refused
        };
        assert!(check(ATTR_MODE) && check(ATTR_UID) && check(ATTR_GID) && check(ATTR_SIZE), "mode, owner, group and size each alone");
        assert!(check(ATTR_KILL_SUID) && check(ATTR_KILL_SGID) && check(ATTR_KILL_PRIV), "a clearing of set-ID bits");
        assert!(!check(0) && !check(ATTR_ATIME) && !check(ATTR_MTIME) && !check(ATTR_CTIME) && !check(ATTR_ATIME | ATTR_MTIME | ATTR_CTIME), "times alone");
        assert!(check(1 << 10) && check(1 << 19) && check(1 << 31) && check(0x8000_0000 | ATTR_MTIME), "a bit nothing here knows");
        for a in 0..32 {
            check(1 << a);
            for b in a + 1..32 {
                check((1 << a) | (1 << b));
            }
        }
        // A spread of larger sets, from a fixed sequence.
        let mut x = 0x9e37_79b9u32;
        for _ in 0..200 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            check(x);
        }
    }

    // ---- A record of what happened: the times a session names, and the rest ----

    /// What the trace programs answer and record for `trace`'s setting.
    fn twant(setting: policy::footholds::Setting, observe: bool) -> (i64, Verdict) {
        gwant(setting, observe)
    }

    /// An inode a session changes, kept in the map with `bits`, named
    /// `.bash_history` on the device `GDEV`; the dentry returned.
    fn trace_inode(w: &mut World, bits: Option<u32>) -> u64 {
        let dentry = gname(w, GDEV, 80, PLAIN, b".bash_history");
        if let Some(b) = bits {
            gkeep(w, GDEV, 80, b);
        }
        dentry
    }

    /// The times a plain `touch`, a `utimes` with no times and an open that
    /// updates a time ask for: no time named, so let through; and the ones that
    /// name a time, `touch -d`, `touch -r`, `cp -p`, `tar`, `rsync -t`.
    const TOUCHES: [u32; 6] = [0, 0x70, 0x70 | 0x2_0000, 0x70 | 0x2_0000 | 0x2000, 0x60 | 0x2_0000 | 0x8000, 0x1_0000 | 0x70];
    const NAMED: [u32; 6] = [0x70 | 0x80, 0x70 | 0x100, 0x70 | 0x80 | 0x100, 0x70 | 0x100 | 0x1_0000, 0x100 | 0x2_0000, 0x80 | 0x1_0000 | 0x2000];

    /// A session's change of the times of a record of what happened that names
    /// a time is refused, told with the kind of the change, the inode, under the
    /// trace rule and not Guard's own; a plain touch is let through and asks no
    /// cgroup.
    #[test]
    fn explicit_times_of_a_record_of_what_happened_are_refused_to_a_session_and_a_plain_touch_passes() {
        use policy::guardfs::{Change, TRACE_RULE};
        for valid in NAMED {
            let mut w = gworld(Caller::Session);
            let dentry = trace_inode(&mut w, Some(GUARD_TRACE));
            assert_eq!(gsetattr(&mut w, dentry, valid), -i64::from(EPERM), "{valid:#x}");
            let r = w.records();
            assert_eq!(r.len(), 1, "{valid:#x}");
            let e = &r[0];
            assert_eq!((e.kind, e.rule, e.verdict, e.pid, e.level, e.cgid), (Kind::Guard, R_TRACE, Verdict::Refused, 4242, 1, 0x51), "{valid:#x}");
            assert_eq!(e.target, record::Target::Guard { dev: GDEV, ino: 80, change: Change::Times, pid: 0 }, "{valid:#x}");
            assert_eq!(crate::outside::tell::rule_name(e.rule), Some(TRACE_RULE));
        }
        for valid in TOUCHES {
            let mut w = gworld(Caller::Session);
            let dentry = trace_inode(&mut w, Some(GUARD_TRACE));
            assert_eq!(gsetattr(&mut w, dentry, valid), 0, "{valid:#x}");
            assert_eq!(gasked(&mut w), (0, 0), "{valid:#x}: a touch names no time, so nothing is asked");
        }
    }

    /// The times a session names are judged for a record's inode alone: one the
    /// map does not hold, or holds for Guard's own file or a folder above it,
    /// is let through, which keeps what every build and archive tool does, and
    /// asks no cgroup.
    #[test]
    fn explicit_times_of_any_other_inode_are_let_through_and_ask_nothing() {
        for bits in [None, Some(GUARD_FILE), Some(GUARD_OWN), Some(GUARD_ABOVE), Some(GUARD_FILE | GUARD_OWN | GUARD_ABOVE)] {
            for valid in NAMED {
                let mut w = gworld(Caller::Session);
                let dentry = trace_inode(&mut w, bits);
                assert_eq!(gsetattr(&mut w, dentry, valid), 0, "{bits:?} {valid:#x}");
                assert_eq!(gasked(&mut w), (0, 0), "{bits:?} {valid:#x}");
            }
        }
        // In the map under another device's key, as under no key.
        let mut w = gworld(Caller::Session);
        let dentry = gname(&mut w, GDEV, 80, PLAIN, b".bash_history");
        gkeep(&mut w, GOTHER, 80, GUARD_TRACE);
        assert_eq!(gsetattr(&mut w, dentry, NAMED[0]), 0);
        assert_eq!(gasked(&mut w), (0, 0));
    }

    /// The mode, the owner and the size of a record are refused to a session
    /// too, each told under the trace rule with its own kind of change, and a
    /// change that carries a bit no table knows is read as a mode's.
    #[test]
    fn the_mode_owner_and_size_of_a_record_of_what_happened_are_refused_to_a_session_too() {
        use policy::guardfs::{ATTR_CTIME, ATTR_GID, ATTR_KILL_SUID, ATTR_MODE, ATTR_MTIME, ATTR_SIZE, ATTR_UID, Change};
        for (valid, change) in [
            (ATTR_MODE | ATTR_CTIME, Change::Mode),
            (ATTR_UID, Change::Owner),
            (ATTR_GID | ATTR_CTIME, Change::Owner),
            (ATTR_SIZE | ATTR_MTIME | ATTR_CTIME, Change::Size),
            (ATTR_KILL_SUID, Change::Mode),
            (1 << 20, Change::Mode),
        ] {
            let mut w = gworld(Caller::Session);
            let dentry = trace_inode(&mut w, Some(GUARD_TRACE));
            assert_eq!(gsetattr(&mut w, dentry, valid), -i64::from(EPERM), "{valid:#x}");
            let r = w.records();
            assert_eq!((r.len(), r[0].rule), (1, R_TRACE), "{valid:#x}");
            assert_eq!(r[0].target, record::Target::Guard { dev: GDEV, ino: 80, change, pid: 0 }, "{valid:#x}");
        }
    }

    /// Every caller and every change, held to the policy's own decision for a
    /// record: a session, and a process a window holds, is refused what it
    /// refuses and a plain touch passes; a process outside every session never
    /// is, whatever the bits.
    #[test]
    fn a_change_to_a_record_is_held_to_the_policy_over_every_caller_and_every_pair_of_bits() {
        let mut runs = 0;
        let check = |caller: Caller, valid: u32| {
            let mut w = gworld(caller);
            let dentry = trace_inode(&mut w, Some(GUARD_TRACE));
            let tag = (caller != Caller::Outside).then(gtag);
            let want = policy::guardfs::decide_traced(valid, tag.as_ref()).would == model::Verdict::Deny;
            let got = gsetattr(&mut w, dentry, valid);
            assert_eq!(got == -i64::from(EPERM), want, "{caller:?} {valid:#x}");
            let r = w.records();
            assert_eq!(r.len(), usize::from(want), "{caller:?} {valid:#x}");
            if want {
                assert_eq!((r[0].rule, r[0].window), (R_TRACE, caller == Caller::Window), "{caller:?} {valid:#x}");
            }
        };
        for caller in CALLERS {
            for a in 0..32 {
                check(caller, 1 << a);
                runs += 1;
                for b in a + 1..32 {
                    check(caller, (1 << a) | (1 << b));
                    runs += 1;
                }
            }
            check(caller, 0);
            check(caller, u32::MAX);
        }
        assert!(runs > 1000);
    }

    /// The setting is its own: told lets through and tells, refused refuses,
    /// observe mode refuses nothing; Guard's own file next to it keeps the files'
    /// setting; and a record in the map is judged with the other off, as the
    /// Guard programs are loaded for it alone.
    #[test]
    fn the_trace_setting_is_its_own_and_guards_own_files_keep_the_files_setting() {
        use policy::footholds::Setting::{Refused, Told};
        for observe in [false, true] {
            for (trace, files) in [(Refused, Told), (Told, Refused), (Refused, Refused), (Told, Told)] {
                let mut w = gworld(Caller::Session);
                (w.trace_programs, w.guard_files, w.observe) = (trace, files, observe);
                let tdentry = trace_inode(&mut w, Some(GUARD_TRACE));
                let (got, verdict) = twant(trace, observe);
                assert_eq!(gsetattr(&mut w, tdentry, policy::guardfs::ATTR_MODE), got, "{trace:?} {files:?} {observe}");
                let r = w.records();
                assert_eq!((r.len(), r[0].rule, r[0].verdict), (1, R_TRACE, verdict), "{trace:?} {files:?} {observe}");
                let gdentry = gname(&mut w, GDEV, 81, PLAIN, b"setup.conf");
                gkeep(&mut w, GDEV, 81, GUARD_FILE);
                let (got, verdict) = gwant(files, observe);
                assert_eq!(gsetattr(&mut w, gdentry, policy::guardfs::ATTR_MODE), got, "{trace:?} {files:?} {observe}: Guard's own file");
                let r = w.records();
                assert_eq!((r.len(), r[0].rule, r[0].verdict), (1, R_GUARD, verdict), "{trace:?} {files:?} {observe}: Guard's own file");
            }
        }
        // An inode that is Guard's file, and in the map as nothing else, keeps
        // letting a session's explicit times through, as before.
        let mut w = gworld(Caller::Session);
        let dentry = gname(&mut w, GDEV, 82, PLAIN, b"setup.conf");
        gkeep(&mut w, GDEV, 82, GUARD_FILE);
        assert_eq!(gsetattr(&mut w, dentry, NAMED[0]), 0);
    }

    /// A record in the map is no place of Guard's to any program but the one
    /// for attributes: a removal, a folder's removal and a rename of it, as the
    /// files' programs see them, are let through, untold and asking nothing, so
    /// that `--trace-programs` never refuses what the files' setting does not.
    #[test]
    fn a_record_in_the_map_is_not_judged_by_the_removal_and_rename_programs() {
        for op in [Op::Unlink, Op::Rmdir, Op::RenameAway, Op::RenameOver] {
            for caller in CALLERS {
                let mut w = gworld(caller);
                let dentry = gname(&mut w, GDEV, 80, if op == Op::Rmdir { DIR } else { PLAIN }, b".bash_history");
                gkeep(&mut w, GDEV, 80, GUARD_TRACE);
                assert_eq!(gop(&mut w, op, dentry), 0, "{op:?} {caller:?}");
                assert_eq!(gasked(&mut w), (0, 0), "{op:?} {caller:?}: nothing asked or told");
            }
        }
        // The rename's other end too: over a record.
        let mut w = gworld(Caller::Session);
        let rec = gname(&mut w, GDEV, 80, PLAIN, b".bash_history");
        gkeep(&mut w, GDEV, 80, GUARD_TRACE);
        assert_eq!(gop(&mut w, Op::RenameOver, rec), 0);
        assert!(w.records().is_empty());
    }

    /// The bit is its own, the rule's number the policy's, the map holds both
    /// kinds, and the records the survey keeps are no more than the bound.
    #[test]
    fn the_trace_bit_the_rule_and_the_maps_room_are_each_their_own() {
        assert_eq!([GUARD_FILE, GUARD_OWN, GUARD_ABOVE, GUARD_TRACE], [1, 2, 4, 8]);
        assert_eq!(format!("R-{R_TRACE:03}"), policy::guardfs::TRACE_RULE);
        assert_eq!(GFILES_MAX, GUARD_MAX + TRACE_MAX);
        assert_eq!(policy::guardfs::ATTR_TIMES_EXPLICIT, 0x80 | 0x100);
    }

    /// An inode's end takes its entry away, so that the number it gives up,
    /// given to another inode, is not Guard's; an entry for another number or
    /// another device, an inode with no file system, and no inode, are left.
    #[test]
    fn an_entry_ends_with_its_inode_and_a_number_given_since_is_not_judged() {
        let ended = |w: &mut World, inode: u64| {
            let ctx = w.args(&[inode]);
            assert_eq!(w.run(Prog::GGone, ctx), 0);
        };
        let mut w = gworld(Caller::Session);
        let old = w.inode(GDEV, 70, PLAIN);
        gkeep(&mut w, GDEV, 70, GUARD_FILE);
        gkeep(&mut w, GDEV, 71, GUARD_FILE);
        gkeep(&mut w, GOTHER, 70, GUARD_FILE);
        let other = w.inode(GDEV, 72, PLAIN);
        ended(&mut w, other);
        assert_eq!((gkept(&mut w, GDEV, 70), gkept(&mut w, GDEV, 71), gkept(&mut w, GOTHER, 70)), (Some(GUARD_FILE), Some(GUARD_FILE), Some(GUARD_FILE)), "another inode's end");
        ended(&mut w, 0);
        let nosb = w.m.alloc(128);
        ended(&mut w, nosb);
        assert_eq!(gkept(&mut w, GDEV, 70), Some(GUARD_FILE), "no inode, and one with no file system");
        ended(&mut w, old);
        assert_eq!((gkept(&mut w, GDEV, 70), gkept(&mut w, GDEV, 71), gkept(&mut w, GOTHER, 70)), (None, Some(GUARD_FILE), Some(GUARD_FILE)), "its own entry alone");
        // The number is given to a file of the session's own: not refused.
        let fresh = gname(&mut w, GDEV, 70, PLAIN, b"mine");
        assert_eq!(gop(&mut w, Op::Unlink, fresh), 0);
        assert_eq!(gop(&mut w, Op::Mode, fresh), 0);
        assert_eq!(gop(&mut w, Op::RenameAway, fresh), 0);
        assert!(w.records().is_empty());
    }

    /// A process outside every session is never refused, told, recorded or
    /// slowed by a ask of the budget, whatever the map holds and in every
    /// setting: the developer upgrades and removes Guard, and the daemon
    /// rewrites its own files.
    #[test]
    fn a_process_outside_every_session_is_never_refused_or_told_by_a_guard_program() {
        use policy::footholds::Setting::{Refused, Told};
        let mut x = 0x2545_f491u32;
        for observe in [false, true] {
            for setting in [Refused, Told] {
                let mut w = gworld(Caller::Outside);
                (w.guard_files, w.guard_signals, w.observe) = (setting, setting, observe);
                for ino in 0..40u64 {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    let (mode, bits) = ([PLAIN, DIR][(x & 1) as usize], 1 + (x >> 3) % 7);
                    let dentry = gname(&mut w, GDEV, 100 + ino, mode, b"f");
                    gkeep(&mut w, GDEV, 100 + ino, bits);
                    for op in OPS {
                        assert_eq!(gop(&mut w, op, dentry), 0, "{op:?} {bits}");
                    }
                    let target = w.task(2000 + ino as u32, 30, Some((GDEV, 100 + ino)));
                    for sig in [0u64, 1, 9, 15, 18, 19] {
                        let ctx = w.args(&[target, 0, sig, 0]);
                        assert_eq!(w.run(Prog::GSig, ctx), 0, "signal {sig}");
                    }
                }
                assert!(w.records().is_empty(), "nothing recorded or told");
                assert_eq!(w.m.entries(fds().budget).len(), 0, "no budget spent");
                assert_eq!(w.m.entries(fds().held).len(), 0, "no refusal counted");
            }
        }
    }

    /// A signal to a program of Guard's: signal 0 and a signal sent with
    /// credentials let through; any other signal, from 1 to 64 and past, from
    /// a session or a window's process refused, told or told it would be, and
    /// never from a process outside every session; a target that runs a file
    /// the map holds, by its memory's executable, and no other, kernel threads
    /// with no memory among them; a process's signal to itself let through.
    #[test]
    fn a_signal_to_a_program_of_guards_is_held_to_the_policy_for_every_signal() {
        use policy::footholds::Setting::{Refused, Told};
        use policy::guardfs::Change;
        let sigs: Vec<u64> = (0..=64).chain([65, 255, 256, 0xffff_ffff, 0x1_0000_0000, 0x1_0000_0009]).collect();
        for observe in [false, true] {
            for setting in [Refused, Told] {
                for caller in CALLERS {
                    for (bits, target_kind) in [(Some(GUARD_FILE), "a program of Guard's"), (Some(GUARD_OWN), "a folder's entry"), (Some(GUARD_ABOVE), "a folder above"), (None, "no entry")] {
                        let mut w = gworld(caller);
                        (w.guard_signals, w.observe) = (setting, observe);
                        if let Some(b) = bits {
                            gkeep(&mut w, GDEV, 70, b);
                        }
                        let target = w.task(901, 20, Some((GDEV, 70)));
                        for sig in &sigs {
                            let ctx = w.args(&[target, 0, *sig, 0]);
                            let got = w.run(Prog::GSig, ctx);
                            // A second on, so that each record has its budget.
                            w.now_ns += 1_100_000_000;
                            let low = (*sig & 0xffff_ffff) as u32;
                            let judged = bits == Some(GUARD_FILE) && policy_refuses(Change::Signal(low), caller);
                            let what = format!("signal {sig:#x} to {target_kind} from {caller:?} {setting:?} observe {observe}");
                            let r = w.records();
                            if !judged {
                                assert_eq!((got, r.len()), (0, 0), "{what}");
                                continue;
                            }
                            let (want, verdict) = gwant(setting, observe);
                            assert_eq!((got, r.len()), (want, 1), "{what}");
                            assert_eq!((r[0].kind, r[0].rule, r[0].verdict, r[0].window), (Kind::Guard, R_GUARD, verdict, caller == Caller::Window), "{what}");
                            assert_eq!(r[0].target, record::Target::Guard { dev: GDEV, ino: 70, change: Change::Signal(low), pid: 901 }, "{what}");
                        }
                    }
                }
            }
        }
        // With credentials, as `kill_pid_usb_asyncio` sends one: let through
        // untold and with no ask of the cgroups; without, the same signal is
        // judged.
        let mut w = gworld(Caller::Session);
        gkeep(&mut w, GDEV, 70, GUARD_FILE);
        let target = w.task(901, 20, Some((GDEV, 70)));
        for sig in 1..=64u64 {
            let ctx = w.args(&[target, 0, sig, 0xffff_8000_dead_0000]);
            assert_eq!(w.run(Prog::GSig, ctx), 0, "{sig} with credentials");
        }
        assert_eq!(gasked(&mut w), (0, 0), "credentials: no ask, nothing told");
        let ctx = w.args(&[target, 0, 9, 0]);
        assert_eq!(w.run(Prog::GSig, ctx), -i64::from(EPERM), "the same signal without");
        // A target that runs another file, one with no memory, one with no
        // executable, and none: let through with no ask.
        let mut w = gworld(Caller::Session);
        gkeep(&mut w, GDEV, 70, GUARD_FILE);
        let others = [w.task(902, 20, Some((GDEV, 71))), w.task(903, 20, Some((GOTHER, 70))), w.task(904, 20, None), 0];
        for t in others {
            let ctx = w.args(&[t, 0, 9, 0]);
            assert_eq!(w.run(Prog::GSig, ctx), 0, "target {t:#x}");
        }
        assert_eq!(gasked(&mut w), (0, 0));
        // A program of Guard's, running in the session itself, signalling its
        // own process: ended by it, nothing of Guard's.
        let mut w = gworld(Caller::Session);
        gkeep(&mut w, GDEV, 70, GUARD_FILE);
        let own = w.task(4242, 500, Some((GDEV, 70)));
        let ctx = w.args(&[own, 0, 6, 0]);
        assert_eq!(w.run(Prog::GSig, ctx), 0, "a process signals itself");
        assert_eq!(gasked(&mut w), (0, 0));
    }

    /// Each of the programs on `security_task_kill` refuses alone and none
    /// hides another: the tripwire's hold, R-033's dumping signal and the
    /// program for a signal to Guard's own. A `SIGCONT` to a paused process
    /// of Guard's from a session is refused by either of the hold and this
    /// whichever runs first; from a process outside every session by the
    /// hold alone.
    #[test]
    fn the_guard_signal_program_and_the_others_on_the_same_function_each_refuse_alone() {
        let first = |w: &mut World, order: &[Prog], target: u64, sig: u64| {
            for p in order {
                let ctx = w.args(&[target, 0, sig, 0]);
                let r = w.run(*p, ctx);
                if r != 0 {
                    return r;
                }
            }
            0
        };
        let orders = [[Prog::GSig, Prog::HoldCont, Prog::SigDump], [Prog::HoldCont, Prog::SigDump, Prog::GSig], [Prog::SigDump, Prog::GSig, Prog::HoldCont]];
        for order in orders {
            // A paused process of Guard's, a session signalling it with SIGCONT.
            let mut w = gworld(Caller::Session);
            gkeep(&mut w, GDEV, 70, GUARD_FILE);
            let held = w.task(5000, 777, Some((GDEV, 70)));
            w.m.insert(fds().paused, &5000u32.to_le_bytes(), &777u64.to_le_bytes());
            assert_eq!(first(&mut w, &order, held, 18), -i64::from(EPERM), "{order:?}: a session's SIGCONT");
            // From outside every session: the hold alone refuses.
            let mut w = gworld(Caller::Outside);
            gkeep(&mut w, GDEV, 70, GUARD_FILE);
            let held = w.task(5000, 777, Some((GDEV, 70)));
            w.m.insert(fds().paused, &5000u32.to_le_bytes(), &777u64.to_le_bytes());
            assert_eq!(first(&mut w, &order, held, 18), -i64::from(EPERM), "{order:?}: outside, held");
            w.m.remove(fds().paused, &5000u32.to_le_bytes());
            assert_eq!(first(&mut w, &order, held, 18), 0, "{order:?}: outside, not held");
            // A session's SIGTERM to a program of Guard's, not paused: this
            // program refuses, the others do not.
            let mut w = gworld(Caller::Session);
            gkeep(&mut w, GDEV, 70, GUARD_FILE);
            let target = w.task(5001, 778, Some((GDEV, 70)));
            assert_eq!(first(&mut w, &order, target, 15), -i64::from(EPERM), "{order:?}: SIGTERM from a session");
        }
        // And each alone: only this one refuses a SIGTERM to Guard's program.
        let mut w = gworld(Caller::Session);
        gkeep(&mut w, GDEV, 70, GUARD_FILE);
        let target = w.task(5001, 778, Some((GDEV, 70)));
        assert_eq!(first(&mut w, &[Prog::HoldCont, Prog::SigDump], target, 15), 0);
        assert_eq!(first(&mut w, &[Prog::GSig], target, 15), -i64::from(EPERM));
    }

    /// A renaming is judged at both ends: the name moved and the name it goes
    /// over, and an exchange, where the hook is called once each way, whichever
    /// end the map holds. Nothing of the other end's name is read for an end
    /// that is not in the map, and a name of nothing is let through.
    #[test]
    fn a_renaming_is_judged_at_both_ends_and_an_exchange_whichever_end_is_guards() {
        let rename = |w: &mut World, old: u64, new: u64| {
            let ctx = w.args(&[0x11, old, 0x12, new, 2]);
            w.run(Prog::GRename, ctx)
        };
        for (guard_at, over) in [(0, false), (1, true)] {
            let mut w = gworld(Caller::Session);
            let mine = gname(&mut w, GOTHER, 8000, PLAIN, b"mine");
            let theirs = gname(&mut w, GDEV, 70, PLAIN, b"setup.conf");
            gkeep(&mut w, GDEV, 70, GUARD_FILE);
            let (old, new) = if guard_at == 0 { (theirs, mine) } else { (mine, theirs) };
            assert_eq!(rename(&mut w, old, new), -i64::from(EPERM), "guard's at {guard_at}");
            let r = w.records();
            assert_eq!(r.len(), 1);
            assert!(matches!(&r[0].target, record::Target::Place { dev: GDEV, ino: 70, over: o, .. } if *o == over), "{:?}", r[0].target);
            // Told which names, the source and the destination.
            let record::Target::Place { source, destination, .. } = &r[0].target else { unreachable!() };
            assert_eq!((source.as_slice(), destination.as_slice()), (if guard_at == 0 { &b"setup.conf"[..] } else { b"mine" }, if guard_at == 0 { &b"mine"[..] } else { b"setup.conf" }));
        }
        let mut w = gworld(Caller::Session);
        let mine = gname(&mut w, GOTHER, 8000, PLAIN, b"mine");
        let other = gname(&mut w, GOTHER, 8001, PLAIN, b"other");
        let nothing = w.dentry(b"nothing", None, None);
        gkeep(&mut w, GDEV, 70, GUARD_FILE);
        assert_eq!(rename(&mut w, mine, other), 0, "neither end is Guard's");
        assert_eq!(rename(&mut w, mine, nothing), 0, "a name of nothing");
        assert_eq!(rename(&mut w, nothing, mine), 0, "a source of nothing");
        assert_eq!(rename(&mut w, 0, 0), 0, "no names");
        assert!(w.records().is_empty());
    }

    /// A hostile name or a null where a program expects a pointer costs no
    /// more than the program's own length: every guard program is a straight
    /// run of instructions with no jump backward, but for the signal program's
    /// counted walk of a css_set's links, the longest of them well
    /// under the interpreter's bound, and a dentry whose name is a mebibyte
    /// long is read for at most the record's room of it.
    #[test]
    fn the_guard_programs_are_bounded_and_a_hostile_name_is_cut_to_the_records_room() {
        let (k, f) = (kernel(), fds());
        // The jumps that go back to an instruction on the way to them: with
        // none, each run takes each instruction at most once.
        let loops = |code: &[Insn]| {
            let next = |pc: usize| -> Vec<usize> {
                let i = code[pc];
                let target = (pc as i64 + 1 + i64::from(i.off)) as usize;
                match (i.code & 0x07, i.code & 0xf0) {
                    _ if i.code == 0x18 => vec![pc + 2],
                    (0x05, 0x90) => vec![],
                    (0x05, 0x80) => vec![pc + 1],
                    (0x05, 0x00) => vec![target],
                    (0x05 | 0x06, _) => vec![pc + 1, target],
                    _ => vec![pc + 1],
                }
            };
            // 0 unseen, 1 on the path, 2 done.
            let mut state = vec![0u8; code.len()];
            let mut path: Vec<(usize, Vec<usize>)> = vec![(0, next(0))];
            let mut back = Vec::new();
            state[0] = 1;
            while let Some((pc, todo)) = path.last_mut() {
                let pc = *pc;
                match todo.pop() {
                    None => {
                        state[pc] = 2;
                        path.pop();
                    }
                    Some(n) if n >= code.len() || state[n] == 2 => {}
                    Some(n) if state[n] == 1 => back.push((pc, n)),
                    Some(n) => {
                        state[n] = 1;
                        path.push((n, next(n)));
                    }
                }
            }
            back
        };
        for p in [Prog::GUnlink, Prog::GRmdir, Prog::GRename, Prog::GSetattr, Prog::GGone, Prog::GSig] {
            let code = build(p, &k, &f).expect("assembled");
            // The signal program's walk of a css_set's links goes back in two
            // places, each counted (`cgroup_unlocked`): for the next link, and
            // to start again. No other goes back.
            let back = loops(&code);
            assert_eq!(back.len(), if p == Prog::GSig { 2 } else { 0 }, "{p:?}: {back:?}");
            assert!(code.len() < 1000, "{p:?} is {} instructions", code.len());
        }
        let looped = [Insn { code: 0xb7, dst: 0, src: 0, off: 0, imm: 0 }, Insn { code: 0x05, dst: 0, src: 0, off: -2, imm: 0 }, Insn { code: 0x95, dst: 0, src: 0, off: 0, imm: 0 }];
        assert_eq!(loops(&looped), [(1, 0)], "a program that loops is found");
        let mut w = gworld(Caller::Session);
        let inode = w.inode(GDEV, 70, PLAIN);
        let dentry = w.dentry(b"setup.conf", Some(inode), None);
        gkeep(&mut w, GDEV, 70, GUARD_FILE);
        let long = w.m.alloc(1 << 20);
        w.m.write(long, &vec![b'a'; 1 << 20]);
        let p = kernel().place.unwrap();
        w.m.put_u32(dentry + p.dentry_name_len as u64, 1 << 20);
        w.m.put_u64(dentry + p.dentry_name as u64, long);
        let t = std::time::Instant::now();
        assert_eq!(gop(&mut w, Op::Unlink, dentry), -i64::from(EPERM));
        assert!(t.elapsed() < std::time::Duration::from_millis(if cfg!(debug_assertions) { 2000 } else { 200 }), "{:?}", t.elapsed());
        let r = w.records();
        let record::Target::Place { source, .. } = &r[0].target else { panic!("{:?}", r[0].target) };
        assert_eq!(source.len(), record::PLACE_NAME_LEN - 1, "cut to the room the record has");
    }

    /// The numbers the programs need, from the kernel's BTF by name: where
    /// `security_inode_setattr` has the name and the change, and where
    /// `iattr` keeps which attributes change. A kernel lacking them loses the
    /// program that changes attributes alone: every other guard program, the
    /// place programs and R-014's still build.
    #[test]
    fn a_kernel_without_the_setattr_hook_loses_that_program_alone() {
        let k = Kernel::from_btf(&Btf::parse(&kernel_blob("")).unwrap(), 61, 10_000_000).expect("the numbers");
        let g = k.guard.clone().expect("every name there");
        assert_eq!((g.setattr_dentry, g.setattr_attr, g.attr_valid), (8, 16, 0));
        for (omit, said) in [
            ("security_inode_setattr", "the kernel function security_inode_setattr"),
            ("param attr", "the parameter attr of security_inode_setattr"),
            ("iattr.ia_valid", "iattr.ia_valid"),
        ] {
            let k = Kernel::from_btf(&Btf::parse(&kernel_blob(omit)).unwrap(), 61, 10_000_000).expect("the other programs' numbers");
            let missing = k.guard.as_ref().expect_err(omit);
            assert!(missing.iter().any(|m| m.contains(said)), "{omit}: {missing:?}");
            let said = build(Prog::GSetattr, &k, &fds()).expect_err(omit);
            assert!(said.contains("BTF lacks"), "{said}");
            for p in [Prog::GUnlink, Prog::GRmdir, Prog::GRename, Prog::GGone, Prog::Unlink, Prog::Rename, Prog::BulkRm] {
                assert!(build(p, &k, &fds()).is_ok(), "{omit}: {p:?}");
            }
        }
        // The program for a signal needs the helper that reads the credentials.
        let mut lacking = kernel();
        lacking.helper.get_func_arg = 0;
        assert!(build(Prog::GSig, &lacking, &fds()).expect_err("no helper").contains("bpf_get_func_arg"));
        assert!(build(Prog::GUnlink, &lacking, &fds()).is_ok() && build(Prog::GSetattr, &lacking, &fds()).is_ok());
    }
}
