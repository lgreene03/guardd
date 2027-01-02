//! Loading the programs at the daemon's start, as root: every map reused
//! from its pin where one of the same shape is pinned, so that what the
//! last run recorded and its unread records stay, or made anew; the tables
//! filled; each program loaded, attached through a link, and the link
//! pinned in place of the last run's, so a restart keeps refusing with the
//! maps it left and a new start replaces the programs with no gap: the new
//! link is attached before the old one's pin is renamed over, which lets
//! the old one go (`simple_rename` in bpffs's `kernel/bpf/inode.c` replaces
//! the name).

use super::asm::Insn;
use super::progs::Prog;
use super::record::Verdict;

/// Where Guard's links and maps are pinned.
pub const PIN_DIR: &str = "/sys/fs/bpf/guard-linux";

/// A map: its name, which is its pin's, its type, key and value sizes and
/// entries, and the flag it is made with, by its name, or none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapSpec {
    pub name: &'static str,
    pub kind: &'static str,
    pub key: u32,
    pub value: u32,
    pub max: u32,
    pub flags: &'static str,
}

/// A map made with no flag.
const fn spec(name: &'static str, kind: &'static str, key: u32, value: u32, max: u32) -> MapSpec {
    MapSpec { name, kind, key, value, max, flags: "" }
}

/// The ring buffer's data, a power of two and a whole number of pages.
pub const EVENTS_SIZE: u32 = 256 * 1024;

pub const MAPS: [MapSpec; 30] = [
    spec("names", "BPF_MAP_TYPE_HASH", 112, 4, super::tables::NAMES_MAX as u32),
    spec("programs", "BPF_MAP_TYPE_HASH", 16, 4, 256),
    // A Unix stream or one-to-many socket received at least once, by its
    // cookie, so a later send through it is judged by its own current
    // peer, never assumed already judged. Always made, never the network
    // switch's own `NET_MAPS`, since `Prog::RecvNamed` and `Prog::SendNamed`,
    // the always-on half of the same check, need it whatever the switch: a
    // plain hash, not an LRU, for the same reason `netrecvd` is one.
    spec("unixrecvd", "BPF_MAP_TYPE_HASH", 8, 1, 65_536),
    // Recorded at listen, outside every session alone; least recently used
    // forgotten, which no session can cause.
    spec("listeners", "BPF_MAP_TYPE_LRU_HASH", 8, 4, 16384),
    // Each process a window holds: its start, and since R-022's renames its
    // session's cgroup, depth and flags (`reads.rs`).
    spec("window", "BPF_MAP_TYPE_HASH", 4, super::reads::WINDOW_SIZE as u32, 8192),
    spec("ports", "BPF_MAP_TYPE_HASH", 4, 4, 64),
    spec("addrs", "BPF_MAP_TYPE_HASH", 16, 4, 1024),
    spec("events", "BPF_MAP_TYPE_RINGBUF", 0, 0, EVENTS_SIZE),
    spec("marks", "BPF_MAP_TYPE_LRU_HASH", 8, 4, 16384),
    spec("proxies", "BPF_MAP_TYPE_HASH", 4, super::progs::PROXY_SIZE as u32, 1024),
    // Socket files made outside every session, and the folders above them,
    // by device and inode, each for its inode: added only by a making
    // outside every session, the start's survey and the closed paths' holds,
    // taken away at the inode's end, so no session in a cgroup can fill
    // them; a CI step's own commands, in no session to the programs, can, by
    // making sockets in that many folders.
    spec("files", "BPF_MAP_TYPE_HASH", 16, 8, 16384),
    spec("folders", "BPF_MAP_TYPE_HASH", 16, 8, 16384),
    // Each session's records written this second, by rule, or for a process
    // judged by its stamp or a window with no cgroup, the process's, least
    // recently used forgotten; and the programs' counts, per CPU.
    spec("budget", "BPF_MAP_TYPE_LRU_HASH", 16, 16, 4096),
    spec("counts", "BPF_MAP_TYPE_PERCPU_ARRAY", 4, 8, 8),
    // Each session's refusals past its budget, by the budget's key and the
    // place refused, counted for the tripwire, which the daemon reads and
    // never writes; least recently used forgotten, as the budget's are.
    spec("held", "BPF_MAP_TYPE_LRU_HASH", 24, 8, 4096),
    // Each process the tripwire holds paused, by its thread group, with its
    // start, the daemon's alone to write, at most so many, past which a
    // held process's continue is undone by the next second's stop.
    spec("paused", "BPF_MAP_TYPE_HASH", 4, 8, PAUSED_MAX),
    // Places a socket made outside every session left, by folder and name,
    // added only from outside every session, least recently used forgotten.
    spec("vacant", "BPF_MAP_TYPE_LRU_HASH", 64, 8, 16384),
    // Each session's cgroup, by its identifier, written by the daemon alone,
    // one for each session it makes, which a session can cause by starting
    // nested sessions, each with a live root, at most
    // `membership::NESTED_MAX` and one shared past them inside one session,
    // so that no session fills it for the rest; past its room a session is
    // judged as a script's, said loudly; the homes, by device and inode; and
    // R-022's names, the daemon's alone, written at the start (`reads.rs`). No
    // session writes any of them.
    spec("sessions", "BPF_MAP_TYPE_HASH", super::reads::SESSION_KEY as u32, super::reads::SESSION_SIZE as u32, super::reads::SESSIONS_MAX as u32),
    spec("homes", "BPF_MAP_TYPE_HASH", super::reads::HOME_KEY as u32, super::reads::HOME_SIZE as u32, super::reads::HOMES_MAX as u32),
    spec("readnames", "BPF_MAP_TYPE_HASH", super::reads::KEY_SIZE as u32, super::reads::VALUE_SIZE as u32, super::reads::TABLE_MAX as u32),
    // Each process's last exec, or fork of a process not yet applied, by its
    // number, with its start, as the kernel sent it to the process events
    // connector, taken away when its last thread ends, so it holds the
    // processes still running, and never forgets one while it runs; where it
    // has no room, the latest time, after which every process with no stamp is
    // judged strict until lineage is applied past it; and how far the daemon's
    // lineage is applied, with when it said so, the daemon's alone.
    spec("pending", "BPF_MAP_TYPE_HASH", 4, super::progs::PENDING_SIZE as u32, super::progs::PENDING_MAX as u32),
    spec("lineage", "BPF_MAP_TYPE_ARRAY", 4, super::progs::LINEAGE_SIZE as u32, 1),
    spec("overflow", "BPF_MAP_TYPE_ARRAY", 4, 8, 1),
    // R-014's (`bulk.rs`): each
    // outermost session's count, a slot each, the daemon's to give and both
    // the programs' and the daemon's to change, mapped into its memory; the
    // daemon's own projects of each, by identity; the folders sessions moved,
    // which the programs alone add, each costing a counted change, and the
    // daemon takes away when its session ends; the build folders the daemon
    // has judged, least recently used forgotten and asked again; and the
    // generated folders' names, the daemon's alone, written at the start.
    MapSpec {
        name: "counters",
        kind: "BPF_MAP_TYPE_ARRAY",
        key: 4,
        value: super::bulk::SLOT_SIZE as u32,
        max: super::bulk::SLOTS as u32,
        flags: "BPF_F_MMAPABLE",
    },
    spec("projects", "BPF_MAP_TYPE_HASH", super::bulk::PROJECT_KEY as u32, 4, super::bulk::PROJECTS_MAX as u32),
    spec("moved", "BPF_MAP_TYPE_HASH", 16, super::bulk::MOVED_VALUE as u32, super::bulk::MOVED_MAX as u32),
    spec("builds", "BPF_MAP_TYPE_LRU_HASH", 16, super::bulk::BUILDS_VALUE as u32, super::bulk::BUILDS_MAX as u32),
    spec("genames", "BPF_MAP_TYPE_HASH", super::bulk::GEN_KEY as u32, 4, super::bulk::GEN_MAX as u32),
    // Guard's own files, the folders that are its own and the folders above
    // them, by device and inode, each with what it is, the daemon's alone to
    // write: a survey made at the start and every few seconds, which keeps
    // each inode open so that none ends while Guard runs, and takes away what
    // is no longer there; the programs only take an entry away with its
    // inode. At most `progs::GUARD_MAX`, a full map said loudly.
    spec("gfiles", "BPF_MAP_TYPE_HASH", 16, 4, super::progs::GFILES_MAX as u32),
    // The folders and names no session may move, the daemon's alone to
    // write, from the walk of the homes (`kept.rs`), a full map said loudly.
    spec("kept", "BPF_MAP_TYPE_HASH", super::kept::KEY_SIZE as u32, super::kept::VALUE_SIZE as u32, super::kept::KEPT_MAX as u32),
];

/// The most processes the tripwire's hold refuses a `SIGCONT` to.
pub const PAUSED_MAX: u32 = 16_384;

/// R-014's maps, which its group alone needs, so that one the kernel will
/// not make fails that group alone.
pub const BULK_MAPS: [&str; 5] = ["counters", "projects", "moved", "builds", "genames"];

/// The exposed program's maps, made only with the exposed switch on: its
/// ring buffer of its own, which the worker reads itself after each read
/// of the connector, and
/// its count of the listens that ring had no room for, per CPU. One the
/// kernel will not make fails the exposed group alone.
pub const EXPOSED_MAPS: [MapSpec; 2] = [
    spec("listens", "BPF_MAP_TYPE_RINGBUF", 0, 0, super::listens::RING_SIZE),
    spec("listlost", "BPF_MAP_TYPE_PERCPU_ARRAY", 4, 8, 1),
];

/// The network layer's maps (`net.rs`), made only with its switch on,
/// one the kernel will not make failing its groups alone: the
/// profiles, an entry for each
/// index, written by the daemon alone; each socket's last verdict, least
/// recently used forgotten; the destinations told to each session, oldest
/// forgotten, so the record budget goes to new ones; the addresses admitted
/// for a list, filled from listed names alone, the daemon's, so no flood of
/// other lookups evicts one, full said loudly; the lists' ranges; each
/// session's refusals, per CPU, for the tripwire; this machine's bound and
/// listening Internet sockets with their holders; and the way to Guard's
/// forwarder, each query's mark, used once, and what each asked.
pub const NET_MAPS: [MapSpec; 12] = [
    spec("netprof", "BPF_MAP_TYPE_ARRAY", 4, super::net::PROF_SIZE as u32, policy::net::INDICES as u32),
    spec("netcache", "BPF_MAP_TYPE_LRU_HASH", 8, super::net::CACHE_SIZE as u32, 65_536),
    // A socket received at least once, by its cookie, so a later send
    // through it is judged by its own current peer, never assumed
    // already judged. A plain hash, not an LRU: an LRU evicts a live entry
    // under capacity pressure with no refusal to count, which a session's own
    // flood of its own hand-overs could use to flush a victim socket's mark
    // before ever marking its own; a plain hash instead refuses a new mark
    // once full, countable (`lost`, `LOST_RECVMARKS`), never evicting one
    // already made.
    spec("netrecvd", "BPF_MAP_TYPE_HASH", 8, 1, 65_536),
    // `unixrecvd`, the same kind of mark for a Unix stream or one-to-many
    // socket, is in `MAPS`, above, always made: `Prog::RecvNamed` and
    // `Prog::SendNamed` need it whatever the network switch.
    spec("nettold", "BPF_MAP_TYPE_LRU_HASH", super::net::TOLD_KEY as u32, 8, 65_536),
    spec("admitted", "BPF_MAP_TYPE_HASH", 16, super::net::ADMITTED_SIZE as u32, ADMITTED_MAX),
    MapSpec { name: "netranges", kind: "BPF_MAP_TYPE_LPM_TRIE", key: super::net::LPM_KEY as u32, value: 4, max: 256, flags: "BPF_F_NO_PREALLOC" },
    spec("netcount", "BPF_MAP_TYPE_PERCPU_HASH", 8, 8, 16_384),
    spec("netlisten", "BPF_MAP_TYPE_HASH", super::net::LISTEN_KEY as u32, super::net::LISTEN_VALUE as u32, 65_536),
    // Each port's strictest holder on any address, for an unspecified
    // destination.
    spec("netports", "BPF_MAP_TYPE_HASH", super::net::PORT_KEY as u32, 8, 65_536),
    spec("dnsmarks", "BPF_MAP_TYPE_HASH", 8, super::net::MARK_SIZE as u32, 65_536),
    spec("dnsorig", "BPF_MAP_TYPE_LRU_HASH", 8, super::net::ORIG_SIZE as u32, 65_536),
    // What the programs could not keep, counted, a word each, the daemon's
    // to read and settle.
    spec("netstate", "BPF_MAP_TYPE_ARRAY", 4, 8, super::net::STATE_ENTRIES as u32),
];

/// The maps of what sessions' connections send (`sent.rs`), one the kernel
/// will not make failing that group alone: each TCP connection a session made,
/// while it is open, a plain hash so that one session's connections push none
/// of another's out; and what each had sent at its end.
pub const SENT_MAPS: [MapSpec; 2] = [
    spec("netflows", "BPF_MAP_TYPE_HASH", 8, super::sent::NOTE as u32, super::sent::NOTED),
    spec("netsent", "BPF_MAP_TYPE_RINGBUF", 0, 0, super::sent::RING_SIZE),
];

/// The most addresses admitted at once.
pub const ADMITTED_MAX: u32 = 4_096;

/// How many CPUs `/sys/devices/system/cpu/possible`'s text names: ranges
/// and single numbers, separated by commas.
pub fn possible_cpus(text: &str) -> Option<usize> {
    let mut n = 0;
    for part in text.trim().split(',') {
        let (lo, hi) = part.split_once('-').unwrap_or((part, part));
        let (lo, hi): (usize, usize) = (lo.parse().ok()?, hi.parse().ok()?);
        n += hi.checked_sub(lo)? + 1;
    }
    Some(n)
}

/// A per-CPU value of eight-byte counts, summed.
pub fn per_cpu_sum(v: &[u8]) -> u64 {
    v.as_chunks::<8>().0.iter().map(|c| u64::from_le_bytes(*c)).fold(0, u64::wrapping_add)
}

/// The programs' groups: the core, which the start needs; the way to the
/// bus proxy; the place programs; R-022's renames and links; the stamps;
/// R-029's reads of another process's environment; and R-014's count of
/// bulk changes, each of which a kernel may refuse while the rest still run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    Core,
    /// A received socket already connected or bound to anything the names
    /// map names, judged the same way a direct connect is, and the mark
    /// that lets a later send through it be judged the same way again;
    /// always on, never the network switch's, but its own group rather
    /// than the core's, so a kernel that will not take one of its
    /// programs costs only this check, not everything the core group
    /// carries.
    Received,
    /// R-028's: a sign-in to this machine.
    SignIn,
    Proxy,
    Places,
    /// R-022's: a script's rename, exchange and hard link of the files it
    /// names.
    Reads,
    /// The stamps of each fork, exec and exit, which the place programs and
    /// R-022's read.
    Stamps,
    /// R-029's: a session's open of another process's `environ` or `auxv`.
    Proc,
    /// R-014's: a session's removals, renames and truncations by path
    /// counted, and refused past the limit.
    Bulk,
    /// The exposed kind's: each listen on an Internet socket outside every
    /// session recorded, with its switch on alone; no row of the coverage
    /// names it, its state said apart.
    Exposed,
    /// The network layer's judges and its listeners table (R-023), with
    /// its switch on alone.
    Net,
    /// The way to Guard's forwarder of names, apart, so a kernel refusing it
    /// leaves names unknown and the judges running.
    NetNames,
    /// The bytes sessions' connections send, counted at their end (R-023),
    /// apart, so a kernel refusing it leaves the judges running.
    NetSent,
    /// The probing tripwire's hold: a `SIGCONT` to a paused session's
    /// process refused, with the tripwire set to pause alone; no row of the
    /// coverage names it.
    Hold,
    /// R-033's: a session's dumping signal to a process outside it, told or
    /// refused; loaded only with `--signals` told or refused, off by
    /// default, and said apart from the coverage's rows, as the hold's is, by
    /// the status's own fields.
    Signals,
    /// R-033's: a session's attach to a process outside it, told or
    /// refused; loaded only with `--attach` told or refused, off by default.
    Attach,
    /// R-008's: a session's removal, renaming or change of mode, owner or
    /// size of one of Guard's own files and folders, told or refused; loaded
    /// only with `--guard-files` told or refused, off by default, a group of
    /// its own so that a kernel that refuses it still runs the place
    /// programs.
    Guard,
    /// R-008's: a session's signal to a process running one of Guard's own
    /// programs, told or refused; loaded only with `--guard-signals` told or
    /// refused, off unless asked for.
    GuardSignals,
    /// R-046's: a session's run of a program from an open file, told or
    /// refused; loaded only with `--exec-by-fd` told or refused, off by
    /// default, a group of its own so that a kernel that refuses it still runs
    /// every other.
    Evade,
    /// R-102's: a session's open of a device node, judged by its type and
    /// numbers; loaded only with `--device-capture` or `--device-raw` told or
    /// refused, a group of its own so that a kernel that refuses it costs only
    /// this check.
    Devices,
    /// R-047's: a request by a session from outside that the kernel load a
    /// module, told or refused; loaded only with `--module-loads` told or
    /// refused, off by default, a group of its own as [`Group::Evade`] is.
    Modules,
}

/// Every group, in the order the status names them, whatever order their
/// programs are attached in. The network layer's three groups are in this
/// list, unlike the exposed kind's and the tripwire's hold, which the
/// status says apart from these rows (`Group`'s own doc comments);
/// `report::outside_status` filters this list by what was actually asked for,
/// so a caller must still say whether the network layer was asked for at all.
pub const GROUPS: [Group; 12] =
    [Group::Core, Group::Received, Group::SignIn, Group::Proxy, Group::Places, Group::Reads, Group::Stamps, Group::Proc, Group::Bulk, Group::Net, Group::NetNames, Group::NetSent];

impl Group {
    /// The group's name, as the report socket's status gives it to `guard`.
    pub fn name(self) -> &'static str {
        use ::control::protocol::{
            OUTSIDE_ATTACH, OUTSIDE_BULK, OUTSIDE_BUS_PROXY, OUTSIDE_CORE, OUTSIDE_DEVICES, OUTSIDE_EXPOSED, OUTSIDE_GUARD, OUTSIDE_GUARD_SIGNALS, OUTSIDE_HOLD, OUTSIDE_NET, OUTSIDE_NET_NAMES, OUTSIDE_NET_SENT, OUTSIDE_PLACES,
            OUTSIDE_EVADE, OUTSIDE_MODULES, OUTSIDE_PROC, OUTSIDE_READS, OUTSIDE_RECEIVED, OUTSIDE_SIGN_IN, OUTSIDE_SIGNALS, OUTSIDE_STAMPS,
        };
        match self {
            Group::Core => OUTSIDE_CORE,
            Group::Received => OUTSIDE_RECEIVED,
            Group::SignIn => OUTSIDE_SIGN_IN,
            Group::Proxy => OUTSIDE_BUS_PROXY,
            Group::Places => OUTSIDE_PLACES,
            Group::Reads => OUTSIDE_READS,
            Group::Stamps => OUTSIDE_STAMPS,
            Group::Proc => OUTSIDE_PROC,
            Group::Bulk => OUTSIDE_BULK,
            Group::Exposed => OUTSIDE_EXPOSED,
            Group::Net => OUTSIDE_NET,
            Group::NetNames => OUTSIDE_NET_NAMES,
            Group::NetSent => OUTSIDE_NET_SENT,
            Group::Hold => OUTSIDE_HOLD,
            Group::Signals => OUTSIDE_SIGNALS,
            Group::Attach => OUTSIDE_ATTACH,
            Group::Guard => OUTSIDE_GUARD,
            Group::GuardSignals => OUTSIDE_GUARD_SIGNALS,
            Group::Evade => OUTSIDE_EVADE,
            Group::Devices => OUTSIDE_DEVICES,
            Group::Modules => OUTSIDE_MODULES,
        }
    }
}

/// What [`settle`] keeps, each link by its program's name, and each group
/// that failed, with why.
pub type Settled<L> = (Vec<(&'static str, L)>, Vec<(Group, String)>);

/// Each program's attachment settled by its group: the core's every one,
/// or the start fails with why; each other group all or none, those of a
/// group with any failure let go, and its first failure given.
pub fn settle<L>(each: Vec<(ProgSpec, Result<L, String>)>) -> Result<Settled<L>, String> {
    let mut failed: Vec<(Group, String)> = Vec::new();
    for (p, r) in &each {
        if let Err(e) = r {
            if p.group == Group::Core {
                return Err(e.clone());
            }
            if !failed.iter().any(|(g, _)| *g == p.group) {
                failed.push((p.group, e.clone()));
            }
        }
    }
    let kept = each.into_iter().filter(|(p, _)| !failed.iter().any(|(g, _)| *g == p.group)).filter_map(|(p, r)| r.ok().map(|l| (p.name, l))).collect();
    Ok((kept, failed))
}

/// A program: its name, its link's pin's, what it is, its type and attach
/// type, the kernel function it attaches to, or none for a cgroup's, and
/// the BPF LSM hook it attaches to instead where the kernel runs the `bpf`
/// LSM, for a program on a security function that has one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgSpec {
    pub name: &'static str,
    pub prog: Prog,
    pub prog_type: &'static str,
    pub attach: &'static str,
    pub target: Option<&'static str>,
    pub lsm: Option<&'static str>,
    pub group: Group,
}

/// How a program on a security function is attached. A tracing program's
/// trampoline keeps one count of its runs on each processor and skips the
/// program for a caller who finds it raised (`__bpf_prog_enter_recur` in
/// `kernel/bpf/trampoline.c`), which a run preempted on that processor leaves
/// raised; an LSM program's takes no such count (`bpf_prog_check_recur` in
/// `include/linux/bpf_verifier.h` is false for it, in 6.8 and 7.0). So where
/// the kernel runs the `bpf` LSM, each program on a hook it has is loaded as
/// an LSM program on that hook, and elsewhere as a tracing program, whose
/// skips are counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    Lsm,
    Tracing,
}

const fn tracing(name: &'static str, prog: Prog, attach: &'static str, target: &'static str, group: Group) -> ProgSpec {
    ProgSpec { name, prog, prog_type: "BPF_PROG_TYPE_TRACING", attach, target: Some(target), lsm: None, group }
}

/// A tracing program on `target`, a security function, or as an LSM
/// program on its hook `lsm`, whose arguments are the function's.
const fn hooked(name: &'static str, prog: Prog, attach: &'static str, target: &'static str, lsm: &'static str, group: Group) -> ProgSpec {
    ProgSpec { name, prog, prog_type: "BPF_PROG_TYPE_TRACING", attach, target: Some(target), lsm: Some(lsm), group }
}

pub const PROGS: [ProgSpec; 28] = [
    hooked("stream", Prog::Stream, "BPF_MODIFY_RETURN", "security_unix_stream_connect", "bpf_lsm_unix_stream_connect", Group::Core),
    hooked("datagram", Prog::Datagram, "BPF_MODIFY_RETURN", "security_unix_may_send", "bpf_lsm_unix_may_send", Group::Core),
    // The names map's own part of a received socket's check, beside
    // `stream`'s own `by_name`, never the network switch's, as `netubus`
    // and `netbsend` (`NET_PROGS`, below) are. Its own group, not the
    // core's: neither calls a helper that reads maps the network switch
    // alone makes (`count`, `lost`), since a kernel resolves such a map
    // whether or not the path that uses it is ever reached, so naming a
    // map the switch left unmade would refuse the whole program outright;
    // and the group's own failure, should some kernel quirk cause one,
    // costs only this check, never the core's.
    hooked("recvnamed", Prog::RecvNamed, "BPF_MODIFY_RETURN", "security_file_receive", "bpf_lsm_file_receive", Group::Received),
    hooked("sendnamed", Prog::SendNamed, "BPF_MODIFY_RETURN", "security_socket_sendmsg", "bpf_lsm_socket_sendmsg", Group::Received),
    // The mark `recvnamed` leaves on a received socket, by its cookie, so
    // a later send through it is judged again, taken away here when the
    // socket is freed: always on, the same as the mark itself. `netfree`
    // (`NET_PROGS`, below) also clears the same mark, since `netubus`
    // marks a socket by the same cookie whatever the switch, not only
    // when it is on, and `netbsend` only ever looks the same mark up,
    // never makes one of its own; either freeing program's delete runs
    // whether or not the other's group loaded.
    hooked("recvfree", Prog::RecvFree, "BPF_TRACE_FENTRY", "security_sk_free", "bpf_lsm_sk_free_security", Group::Received),
    hooked("tcp", Prog::Tcp, "BPF_MODIFY_RETURN", "security_socket_connect", "bpf_lsm_socket_connect", Group::SignIn),
    hooked("send", Prog::Send, "BPF_MODIFY_RETURN", "security_socket_sendmsg", "bpf_lsm_socket_sendmsg", Group::SignIn),
    hooked("listen", Prog::Listen, "BPF_TRACE_FENTRY", "security_socket_listen", "bpf_lsm_socket_listen", Group::Core),
    hooked("mark", Prog::Mark, "BPF_TRACE_FENTRY", "security_socket_connect", "bpf_lsm_socket_connect", Group::Proxy),
    ProgSpec { name: "rewrite", prog: Prog::Rewrite, prog_type: "BPF_PROG_TYPE_CGROUP_SOCK_ADDR", attach: "BPF_CGROUP_UNIX_CONNECT", target: None, lsm: None, group: Group::Proxy },
    // R-014's count, attached before the place programs and R-022's on the
    // functions they share, so run after them: a change another refuses is
    // never counted. A group of its own, so that a kernel which will not
    // take it, as one without
    // `security_path_truncate`, still runs every other.
    hooked("bulkrm", Prog::BulkRm, "BPF_MODIFY_RETURN", "security_inode_unlink", "bpf_lsm_inode_unlink", Group::Bulk),
    hooked("bulkmv", Prog::BulkMv, "BPF_MODIFY_RETURN", "security_inode_rename", "bpf_lsm_inode_rename", Group::Bulk),
    hooked("bulktrunc", Prog::BulkTrunc, "BPF_MODIFY_RETURN", "security_path_truncate", "bpf_lsm_path_truncate", Group::Bulk),
    // A hard link of the developer's file counted, before the place
    // programs' and R-022's on the same function.
    hooked("bulkln", Prog::BulkLn, "BPF_MODIFY_RETURN", "security_inode_link", "bpf_lsm_inode_link", Group::Bulk),
    // On no LSM hook: `vfs_mknod`'s end. `security_inode_free` calls its
    // hook, `inode_free_security`, first and with the same inode, in 6.8
    // and 7.0 (`security/security.c`), so `gone` takes it; the hook returns
    // nothing, so there it is an exit program.
    tracing("made", Prog::Made, "BPF_TRACE_FEXIT", "vfs_mknod", Group::Places),
    hooked("gone", Prog::Gone, "BPF_TRACE_FENTRY", "security_inode_free", "bpf_lsm_inode_free_security", Group::Places),
    hooked("unlink", Prog::Unlink, "BPF_MODIFY_RETURN", "security_inode_unlink", "bpf_lsm_inode_unlink", Group::Places),
    hooked("rename", Prog::Rename, "BPF_MODIFY_RETURN", "security_inode_rename", "bpf_lsm_inode_rename", Group::Places),
    hooked("mknod", Prog::Mknod, "BPF_MODIFY_RETURN", "security_inode_mknod", "bpf_lsm_inode_mknod", Group::Places),
    hooked("symlink", Prog::Symlink, "BPF_MODIFY_RETURN", "security_inode_symlink", "bpf_lsm_inode_symlink", Group::Places),
    hooked("hardlink", Prog::Hardlink, "BPF_MODIFY_RETURN", "security_inode_link", "bpf_lsm_inode_link", Group::Places),
    // A session's removal of a kept folder.
    hooked("rmdir", Prog::Rmdir, "BPF_MODIFY_RETURN", "security_inode_rmdir", "bpf_lsm_inode_rmdir", Group::Places),
    // Attached after the place programs on the functions they share, so
    // run before them: a group that only refuses before one with effects.
    // Named within the kernel's 15 bytes.
    hooked("readsmove", Prog::ReadsMove, "BPF_MODIFY_RETURN", "security_inode_rename", "bpf_lsm_inode_rename", Group::Reads),
    hooked("readslink", Prog::ReadsLink, "BPF_MODIFY_RETURN", "security_inode_link", "bpf_lsm_inode_link", Group::Reads),
    // On no LSM hook: each fork and exec, once the kernel has sent it to the
    // connector, which R-022's programs and the place programs read; a group
    // of their own, so that a kernel which will not take them still runs
    // those, judging without them.
    tracing("forked", Prog::Forked, "BPF_TRACE_FEXIT", "proc_fork_connector", Group::Stamps),
    tracing("execd", Prog::Execd, "BPF_TRACE_FEXIT", "proc_exec_connector", Group::Stamps),
    // And each process's stamp taken away when its last thread ends.
    tracing("exited", Prog::Exited, "BPF_TRACE_FEXIT", "proc_exit_connector", Group::Stamps),
    // R-029's, on a function no other group uses, a group of its own, so
    // that a kernel which will not take it still runs every other, said
    // loudly.
    hooked("procopen", Prog::ProcOpen, "BPF_MODIFY_RETURN", "security_file_open", "bpf_lsm_file_open", Group::Proc),
];

/// Every program tried, each by its name, and the groups that run as tracing
/// programs after a refusal as LSM ones, and why R-022's group was refused
/// with the test of what no session may move, where it runs without or not at
/// all.
pub type Tried<L> = (Vec<(ProgSpec, Result<L, String>)>, Groups, Option<String>);

/// What a program is built with that it can do without: the connection's, its
/// notes for the count of what is sent, and R-022's, the test of what no
/// session may move.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct With {
    pub noting: bool,
    pub kept: bool,
}

/// Why the programs that count what a session's connections send are let go
/// where the kernel took them but not the connection's program with its notes.
pub const NOT_NOTED: &str = "the kernel would not take the connection's program with what it notes for the count, and has it without";

/// Try each of `wanted`, by `one`: the program, its form, and what it is
/// built with. `lsm` has each
/// program on a security function tried as an LSM one first, and a group
/// refused so tried again whole as tracing programs. `not_tried` says why a
/// group's tables are not there. The counting never costs the judging: its
/// programs are tried first, and `hold` pins them and their maps, a failure of
/// it theirs alone; connections are noted only where both of them run and are
/// held; and in each form a connection's program refused with its notes is
/// tried without them, those programs then let go. Nor does the test of what
/// no session may move cost a script's rule ([`without_kept`]). Neither of the
/// two given up gives up the other.
pub fn try_each<L>(wanted: Vec<ProgSpec>, lsm: bool, not_tried: impl Fn(Group) -> Option<String>, hold: impl FnOnce(&[(&'static str, &L)]) -> Result<(), String>, mut one: impl FnMut(&ProgSpec, Form, With) -> Result<L, String>) -> Tried<L> {
    let (counting, judging): (Vec<ProgSpec>, Vec<ProgSpec>) = wanted.into_iter().partition(|p| p.group == Group::NetSent);
    let mut batch = |wanted: Vec<ProgSpec>, noting: bool| {
        let mut unnoted = None;
        let mut try_one = |p: &ProgSpec, form| {
            if !noting || p.prog != Prog::NetConnect {
                return one(p, form, With { noting: false, kept: true });
            }
            unnoted = None;
            one(p, form, With { noting: true, kept: true }).or_else(|e| {
                unnoted = Some(format!("{NOT_NOTED}: {e}"));
                one(p, form, With { noting: false, kept: true })
            })
        };
        let mut each: Vec<(ProgSpec, Form, Result<L, String>)> = wanted
            .into_iter()
            .map(|p| match not_tried(p.group) {
                Some(e) => (p, Form::Tracing, Err(e)),
                None => {
                    let form = if lsm && p.lsm.is_some() { Form::Lsm } else { Form::Tracing };
                    let r = try_one(&p, form);
                    (p, form, r)
                }
            })
            .collect();
        // In the same order, each LSM link let go as its tracing one is
        // attached.
        let not_lsm = to_retry(&each);
        for (g, _) in &not_lsm {
            for entry in each.iter_mut().filter(|(p, _, _)| p.group == *g) {
                entry.1 = Form::Tracing;
                entry.2 = try_one(&entry.0, Form::Tracing);
            }
        }
        (each, not_lsm, unnoted)
    };
    let (mut counting, mut not_lsm, _) = batch(counting, false);
    let ran: Vec<(&'static str, &L)> = counting.iter().filter_map(|(p, _, r)| r.as_ref().ok().map(|l| (p.name, l))).collect();
    let held = if ran.is_empty() || ran.len() < counting.len() { None } else { Some(hold(&ran)) };
    let noting = matches!(held, Some(Ok(())));
    if let Some(Err(e)) = held {
        for (_, _, r) in &mut counting {
            *r = Err(e.clone());
        }
    }
    let (mut judging, refused, unnoted) = batch(judging, noting);
    not_lsm.extend(refused);
    let no_kept = not_tried(Group::Reads).or_else(|| without_kept(&mut judging, lsm, |p, form| one(p, form, With { noting: false, kept: false })));
    let net = judging.iter().find_map(|(p, _, r)| r.as_ref().err().filter(|_| p.group == Group::Net));
    if let Some(e) = net.map(|e| format!("the network layer's judges do not run: {e}")).or(unnoted) {
        for (_, _, r) in counting.iter_mut().filter(|(_, _, r)| r.is_ok()) {
            *r = Err(e.clone());
        }
    }
    judging.extend(counting);
    // A group that ended as LSM programs after all is not among those that did
    // not.
    not_lsm.retain(|(g, _)| judging.iter().any(|(p, form, _)| p.group == *g && p.lsm.is_some() && *form == Form::Tracing));
    (judging.into_iter().map(|(p, _, r)| (p, r)).collect(), not_lsm, no_kept)
}

/// `map`, one of the count's found pinned, where both programs that take its
/// notes away are `pinned` still: with either gone, what is left in it is of
/// connections long ended.
pub fn still_kept<T>(map: Option<T>, pinned: impl Fn(&'static str) -> bool) -> Option<T> {
    map.filter(|_| NET_SENT_PROGS.iter().all(|p| pinned(p.name)))
}

impl ProgSpec {
    /// The program type, attach type and kernel function it is loaded for
    /// in `form`: its LSM hook as an LSM program where it has one.
    pub fn loaded(&self, form: Form) -> (&'static str, &'static str, Option<&'static str>) {
        match (form, self.lsm) {
            (Form::Lsm, Some(hook)) => ("BPF_PROG_TYPE_LSM", "BPF_LSM_MAC", Some(hook)),
            _ => (self.prog_type, self.attach, self.target),
        }
    }
}

/// Where the kernel's active LSMs are listed, comma-separated.
pub const LSM_LIST: &str = "/sys/kernel/security/lsm";

/// Whether [`LSM_LIST`]'s text names the `bpf` LSM, without which an LSM
/// program attaches and is never run.
pub fn bpf_lsm_active(lsm: &str) -> bool {
    lsm.trim().split(',').any(|n| n == "bpf")
}

/// The arguments of a security function its hook does not have, which no
/// program reads: `security_inode_rename`'s flags, since for an exchange
/// the function calls the hook once each way (`security/security.c`).
pub const LEFT_TO_FUNCTION: [(&str, &str); 1] = [("security_inode_rename", "flags")];

/// Whether a hook's parameters, by name, are its security function's, in
/// its order, but for those [`LEFT_TO_FUNCTION`] holds, so that every
/// argument a program reads lies where it does on the function.
pub fn args_fit(function: &str, of_function: &[String], of_hook: &[String]) -> bool {
    of_function.len() >= of_hook.len() && of_function[..of_hook.len()] == *of_hook && of_function[of_hook.len()..].iter().all(|p| LEFT_TO_FUNCTION.contains(&(function, p.as_str())))
}

/// Each group, in order, any of whose programs the kernel would not take
/// as an LSM program, with the first such refusal: the group is tried
/// again whole as tracing programs. A program not tried as an LSM program,
/// or whose group's table could not be had, is no such refusal.
pub fn to_retry<L>(each: &[(ProgSpec, Form, Result<L, String>)]) -> Vec<(Group, String)> {
    let mut out: Vec<(Group, String)> = Vec::new();
    for (p, form, r) in each {
        if let (Form::Lsm, Err(e)) = (form, r)
            && !out.iter().any(|(g, _)| *g == p.group)
        {
            out.push((p.group, e.clone()));
        }
    }
    out
}

/// Groups, each with why.
pub type Groups = Vec<(Group, String)>;

/// Of the groups refused as LSM programs, those that then settled as
/// tracing programs, for the line that says they run so; one refused
/// again as tracing programs is not among them, its failure given both
/// refusals.
pub fn after_retry(not_lsm: Groups, failed: Groups) -> (Groups, Groups) {
    let failed: Vec<(Group, String)> = failed
        .into_iter()
        .map(|(g, e)| match not_lsm.iter().find(|(n, _)| *n == g) {
            Some((_, l)) => (g, format!("{e}; and as BPF LSM programs: {l}")),
            None => (g, e),
        })
        .collect();
    let kept = not_lsm.into_iter().filter(|(g, _)| !failed.iter().any(|(f, _)| f == g)).collect();
    (kept, failed)
}

/// R-022's group, refused in every form it was tried in, tried again without
/// the test of what no session may move (`kept.rs`), so that a kernel that
/// will not take the longer programs keeps a script's rule: `one` loads a
/// program in a form, `lsm` where that form is had. Gives why the group was
/// refused with it, where it was.
pub fn without_kept<L>(each: &mut [(ProgSpec, Form, Result<L, String>)], lsm: bool, mut one: impl FnMut(&ProgSpec, Form) -> Result<L, String>) -> Option<String> {
    let group = |e: &&(ProgSpec, Form, Result<L, String>)| e.0.group == Group::Reads;
    let why = each.iter().filter(group).find_map(|(_, _, r)| r.as_ref().err().cloned())?;
    for form in [Form::Lsm, Form::Tracing] {
        if form == Form::Lsm && !lsm {
            continue;
        }
        for (p, f, r) in each.iter_mut().filter(|e| e.0.group == Group::Reads) {
            *f = if p.lsm.is_some() { form } else { Form::Tracing };
            *r = one(p, *f);
        }
        if each.iter().filter(group).all(|(_, _, r)| r.is_ok()) {
            break;
        }
    }
    Some(why)
}

/// The most instructions the verifier can take out of `code` without taking
/// out any that were to run: a jump it decides, which it makes a no-op and
/// removes (`opt_remove_nops`, as read), and the no-ops there already. Each
/// counts for one. The jumps it decides are the tests of a pointer it trusts
/// for NULL (`decided`), the ones it can; `task_helper` is the number of the
/// helper that gives the current task.
pub fn removable(code: &[Insn], task_helper: i32) -> usize {
    super::decided::null_tests(code, task_helper).len() + super::decided::nops(code)
}

/// Whether the verifier cut `code` down below what was submitted, given the
/// bytes the kernel keeps of it once it has loaded it. The verifier adds
/// instructions to a program (it expands each call to a kernel function and
/// each access through the context), and it removes the no-ops, which the
/// jumps it decides become, with the code behind the side never taken. So a
/// program kept whole is kept at least as long as it was submitted, less the
/// jumps it can decide ([`removable`]), and one kept shorter than that has had
/// code removed that was to run. Measured on Linux 7.0.0-44, aarch64, each of
/// 54 programs came out from 8 per cent to 2.2 times longer than it went in,
/// none shorter; a dumping signal program of 371 instructions whose gate it
/// decided was left with 12. What the margin allows is by counting, not measured: for
/// each program loaded, what the walk finds of it, which a test holds for all
/// of them (`the_margin_is_held_for_every_program_and_the_small_ones_are_named`).
/// It finds gross pruning only: a program cut by no more than that and what the
/// verifier adds back is not found. Not measured: x86_64, another kernel.
pub fn gutted(code: &[Insn], task_helper: i32, kept_bytes: u64) -> bool {
    kept_bytes / 8 + (removable(code, task_helper) as u64) < code.len() as u64
}

/// What is said of a program the verifier cut down, which is not attached.
pub fn gutted_said(name: &str, submitted: usize, kept_bytes: u64) -> String {
    format!(
        "the kernel's verifier cut the program {name} from {submitted} instructions to {}, removing code that was to run, so it is not attached",
        kept_bytes / 8
    )
}

/// Whether the program `name`, submitted as `code` and kept by the kernel as
/// what `kept` reads of its length in bytes, is whole: the reason it is not,
/// or that its length could not be read, which is as much a reason, since a
/// program that cannot be shown whole is not attached.
pub fn vet_loaded(name: &str, code: &[Insn], task_helper: i32, kept: Result<u64, String>) -> Result<(), String> {
    let kept = kept.map_err(|e| format!("cannot read the length of the loaded program {name}: {e}"))?;
    match gutted(code, task_helper, kept) {
        true => Err(gutted_said(name, code.len(), kept)),
        false => Ok(()),
    }
}

/// The runs the kernel skipped of each program attached as a tracing
/// program, by name, since it was loaded: their sum, and those skipped
/// named with their counts, for the line that says them.
pub fn skipped(misses: &[(&str, u64)]) -> (u64, String) {
    let total = misses.iter().map(|(_, n)| *n).fold(0, u64::saturating_add);
    let named: Vec<String> = misses.iter().filter(|(_, n)| *n > 0).map(|(name, n)| format!("{name} {n}")).collect();
    (total, named.join(", "))
}

/// The programs to attach: the way to the bus proxy only when a proxy is
/// configured.
pub fn wanted(proxy: bool) -> Vec<ProgSpec> {
    PROGS.into_iter().filter(|p| proxy || p.group != Group::Proxy).collect()
}

/// The exposed program, on `security_socket_listen` beside the listen
/// program, in a group of its own.
pub const EXPOSED_PROG: ProgSpec = hooked("exposed", Prog::Exposed, "BPF_TRACE_FENTRY", "security_socket_listen", "bpf_lsm_socket_listen", Group::Exposed);

/// The network layer's judges and the programs that keep its listeners
/// table: each judge where the R-028 group's is, as an LSM program where
/// the kernel runs the `bpf` LSM; the exits of `inet_bind`, `inet6_bind`
/// and `inet_csk_listen_start`, which the BPF LSM has no hook after, as
/// tracing programs; and the entry of `security_sk_free`. A listen's exit
/// is the one every TCP listen passes, MPTCP's on its subflow as well as
/// the plain one, which `inet_listen` is not.
pub const NET_PROGS: [ProgSpec; 16] = [
    hooked("netconn", Prog::NetConnect, "BPF_MODIFY_RETURN", "security_socket_connect", "bpf_lsm_socket_connect", Group::Net),
    hooked("netsend", Prog::NetSend, "BPF_MODIFY_RETURN", "security_socket_sendmsg", "bpf_lsm_socket_sendmsg", Group::Net),
    tracing("netbind4", Prog::NetBind4, "BPF_TRACE_FEXIT", "inet_bind", Group::Net),
    tracing("netbind6", Prog::NetBind6, "BPF_TRACE_FEXIT", "inet6_bind", Group::Net),
    tracing("netlistn", Prog::NetListen, "BPF_TRACE_FEXIT", "inet_csk_listen_start", Group::Net),
    // A session's own listen beyond loopback, beside the listen and
    // exposed programs on the same hook.
    hooked("netownlsn", Prog::NetOwnListen, "BPF_MODIFY_RETURN", "security_socket_listen", "bpf_lsm_socket_listen", Group::Net),
    // The kernel has taken a TCP listener's port from its sock by the time
    // it is freed, as traced on 7.0, so its entry is found here.
    tracing("netstop", Prog::NetStop, "BPF_TRACE_FENTRY", "inet_csk_listen_stop", Group::Net),
    hooked("netfree", Prog::NetFree, "BPF_TRACE_FENTRY", "security_sk_free", "bpf_lsm_sk_free_security", Group::Net),
    // A session's source route, by socket option, and its SCTP socket,
    // judged once made by the protocol it holds.
    hooked("netopt", Prog::NetOpt, "BPF_MODIFY_RETURN", "security_socket_setsockopt", "bpf_lsm_socket_setsockopt", Group::Net),
    hooked("netsock", Prog::NetSock, "BPF_MODIFY_RETURN", "security_socket_post_create", "bpf_lsm_socket_post_create", Group::Net),
    // An SCTP association's own address, for a profile `netsock` does not
    // already refuse at its socket's making.
    hooked("netassoc", Prog::NetAssoc, "BPF_MODIFY_RETURN", "security_sctp_bind_connect", "bpf_lsm_sctp_bind_connect", Group::Net),
    // A script's or a content session's connection to the system bus or
    // systemd-resolved's Varlink socket, beside the stream program on the
    // same hook.
    hooked("netbus", Prog::NetBus, "BPF_MODIFY_RETURN", "security_unix_stream_connect", "bpf_lsm_unix_stream_connect", Group::Net),
    // A connected socket received over a Unix socket or taken with
    // `pidfd_getfd`, both of which call this hook first.
    hooked("netrecv", Prog::NetRecv, "BPF_MODIFY_RETURN", "security_file_receive", "bpf_lsm_file_receive", Group::Net),
    // A Unix stream socket received over a Unix socket or taken with
    // pidfd_getfd, already connected to the system bus or
    // systemd-resolved's Varlink socket, beside the netrecv program on
    // the same hook.
    hooked("netubus", Prog::NetUBus, "BPF_MODIFY_RETURN", "security_file_receive", "bpf_lsm_file_receive", Group::Net),
    // A Unix stream socket `netubus` has ever marked, connected to the
    // system bus or systemd-resolved's Varlink socket only after it was
    // handed over, beside the netsend program on the same hook.
    hooked("netbsend", Prog::NetUBusSend, "BPF_MODIFY_RETURN", "security_socket_sendmsg", "bpf_lsm_socket_sendmsg", Group::Net),
    // An SCTP socket received over a Unix socket or taken with
    // pidfd_getfd, refused at receipt the same way its own making
    // already is, beside the netrecv and netubus programs on the same
    // hook.
    hooked("netrsctp", Prog::NetRecvSctp, "BPF_MODIFY_RETURN", "security_file_receive", "bpf_lsm_file_receive", Group::Net),
];

/// A program at the unified hierarchy's root, of the way to Guard's
/// forwarder.
const fn at_root(name: &'static str, prog: Prog, attach: &'static str) -> ProgSpec {
    ProgSpec { name, prog, prog_type: "BPF_PROG_TYPE_CGROUP_SOCK_ADDR", attach, target: None, lsm: None, group: Group::NetNames }
}

/// The way to Guard's forwarder: a marked query's connection and send sent
/// there, and its answer's source and its peer given back as asked.
pub const NET_NAME_PROGS: [ProgSpec; 8] = [
    at_root("dnsconn4", Prog::DnsConnect4, "BPF_CGROUP_INET4_CONNECT"),
    at_root("dnsconn6", Prog::DnsConnect6, "BPF_CGROUP_INET6_CONNECT"),
    at_root("dnssend4", Prog::DnsSend4, "BPF_CGROUP_UDP4_SENDMSG"),
    at_root("dnssend6", Prog::DnsSend6, "BPF_CGROUP_UDP6_SENDMSG"),
    at_root("dnsrecv4", Prog::DnsRecv4, "BPF_CGROUP_UDP4_RECVMSG"),
    at_root("dnsrecv6", Prog::DnsRecv6, "BPF_CGROUP_UDP6_RECVMSG"),
    at_root("dnspeer4", Prog::DnsPeer4, "BPF_CGROUP_INET4_GETPEERNAME"),
    at_root("dnspeer6", Prog::DnsPeer6, "BPF_CGROUP_INET6_GETPEERNAME"),
];

/// The programs at the end of a session's TCP connection, which read what it
/// sent: where its sock is freed, and where it is disconnected before that, by
/// a close that resets it among others, which puts the counts back to 0.
pub const NET_SENT_PROGS: [ProgSpec; 2] = [
    hooked("netclose", Prog::NetClosed, "BPF_TRACE_FENTRY", "security_sk_free", "bpf_lsm_sk_free_security", Group::NetSent),
    tracing("netcut", Prog::NetCut, "BPF_TRACE_FENTRY", "tcp_disconnect", Group::NetSent),
];

/// Every program of the network layer's.
pub fn net_wanted() -> Vec<ProgSpec> {
    NET_PROGS.into_iter().chain(NET_NAME_PROGS).chain(NET_SENT_PROGS).collect()
}

/// The tripwire's hold programs, on `security_task_kill` and
/// `security_ptrace_access_check`, in a group of their own.
pub const HOLD_PROG: ProgSpec = hooked("holdcont", Prog::HoldCont, "BPF_MODIFY_RETURN", "security_task_kill", "bpf_lsm_task_kill", Group::Hold);
pub const HOLD_TRACE_PROG: ProgSpec =
    hooked("holdtrace", Prog::HoldTrace, "BPF_MODIFY_RETURN", "security_ptrace_access_check", "bpf_lsm_ptrace_access_check", Group::Hold);

/// R-033's programs, each in a group of its own: a session's dumping signal
/// on `security_task_kill`, and its attach to another process on
/// `security_ptrace_access_check`, each beside the tripwire's hold on the
/// same function. A trampoline runs the program linked last first and skips
/// the rest after the first that returns anything but 0, so each refuses
/// alone and none hides another.
pub const SIGNALS_PROG: ProgSpec = hooked("sigdump", Prog::SigDump, "BPF_MODIFY_RETURN", "security_task_kill", "bpf_lsm_task_kill", Group::Signals);
pub const ATTACH_PROG: ProgSpec = hooked("attach", Prog::Attach, "BPF_MODIFY_RETURN", "security_ptrace_access_check", "bpf_lsm_ptrace_access_check", Group::Attach);

/// R-008's programs for Guard's own files, in a group of their own, each on
/// a function the place programs and R-014's count are on too, attached after
/// them and so run before them: a removal, a renaming and a change of an
/// attribute of one of Guard's own inodes refused or told, and an inode's
/// entry taken away when its inode ends. Loaded only with `--guard-files`
/// told or refused.
pub const GUARD_PROGS: [ProgSpec; 5] = [
    hooked("gunlink", Prog::GUnlink, "BPF_MODIFY_RETURN", "security_inode_unlink", "bpf_lsm_inode_unlink", Group::Guard),
    hooked("grmdir", Prog::GRmdir, "BPF_MODIFY_RETURN", "security_inode_rmdir", "bpf_lsm_inode_rmdir", Group::Guard),
    hooked("grename", Prog::GRename, "BPF_MODIFY_RETURN", "security_inode_rename", "bpf_lsm_inode_rename", Group::Guard),
    hooked("gsetattr", Prog::GSetattr, "BPF_MODIFY_RETURN", "security_inode_setattr", "bpf_lsm_inode_setattr", Group::Guard),
    hooked("ggone", Prog::GGone, "BPF_TRACE_FENTRY", "security_inode_free", "bpf_lsm_inode_free_security", Group::Guard),
];

/// R-008's program for a signal to one of Guard's own programs, on
/// `security_task_kill` beside the tripwire's hold and R-033's, in a group of
/// its own, loaded only with `--guard-signals` told or refused.
pub const GSIG_PROG: ProgSpec = hooked("gsig", Prog::GSig, "BPF_MODIFY_RETURN", "security_task_kill", "bpf_lsm_task_kill", Group::GuardSignals);

/// R-046's program for a run from an open file, on `security_bprm_check`
/// beside any other program there, in a group of its own, loaded only with
/// `--exec-by-fd` told or refused.
pub const FD_EXEC_PROG: ProgSpec = hooked("fdexec", Prog::FdExec, "BPF_MODIFY_RETURN", "security_bprm_check", "bpf_lsm_bprm_check_security", Group::Evade);

/// R-046's program for a hidden attribute, on `security_inode_setxattr`, in the
/// same group, loaded only with `--hidden-attributes told`.
pub const XATTR_PROG: ProgSpec = hooked("xattr", Prog::XAttr, "BPF_MODIFY_RETURN", "security_inode_setxattr", "bpf_lsm_inode_setxattr", Group::Evade);

/// R-102's program, on `security_file_open` beside R-029's `procopen` on the
/// same hook, in a group of its own: a session's open of a device node told,
/// or refused where its setting says. Loaded only with `--device-capture` or
/// `--device-raw` told or refused.
pub const DEV_PROG: ProgSpec = hooked("devopen", Prog::DevOpen, "BPF_MODIFY_RETURN", "security_file_open", "bpf_lsm_file_open", Group::Devices);

/// R-047's program, on `security_kernel_module_request`, in a group of its
/// own, loaded only with `--module-loads` told or refused.
pub const MODULE_PROG: ProgSpec = hooked("modreq", Prog::ModReq, "BPF_MODIFY_RETURN", "security_kernel_module_request", "bpf_lsm_kernel_module_request", Group::Modules);

/// Every program the daemon can load, whatever the switches: the ones the
/// loader plans from, in the order it takes them.
pub fn every_program() -> Vec<ProgSpec> {
    PROGS
        .iter()
        .chain([&EXPOSED_PROG, &HOLD_PROG, &HOLD_TRACE_PROG, &SIGNALS_PROG, &ATTACH_PROG])
        .chain(GUARD_PROGS.iter())
        .chain([&GSIG_PROG, &DEV_PROG])
        .chain([&FD_EXEC_PROG, &XATTR_PROG, &MODULE_PROG])
        .chain(NET_PROGS.iter())
        .chain(NET_NAME_PROGS.iter())
        .chain(NET_SENT_PROGS.iter())
        .copied()
        .collect()
}

/// The programs that load on a switch alone: the tripwire's hold with the
/// tripwire set to pause, and R-033's dumping signal and attach check only
/// with `--signals` and `--attach` told or refused. Both of R-033's are off
/// unless asked for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Switched {
    pub hold: bool,
    pub signals: bool,
    pub attach: bool,
    /// R-008's two groups for Guard's own files and programs, each by its own
    /// setting, off by default.
    pub guard_files: bool,
    pub guard_signals: bool,
    /// R-046's program for a run from an open file, by its own setting.
    pub exec_by_fd: bool,
    /// R-046's program for a hidden attribute, by its own.
    pub hidden_attributes: bool,
    /// R-102's program, loaded where either class of node is judged.
    pub devices: bool,
    /// R-047's program, by its own setting.
    pub module_loads: bool,
}

/// How a setting makes a program of R-033's judge: a refusal where it is
/// refused, but in observe mode only a would-be one, and where it is told a
/// record that lets the call through. None where it is off, when the program
/// is not loaded.
pub fn reach_verdict(setting: policy::footholds::Setting, observe: bool) -> Option<Verdict> {
    use policy::footholds::Setting;
    match (setting, observe) {
        (Setting::Off, _) => None,
        (Setting::Told, _) => Some(Verdict::Told),
        (Setting::Refused, false) => Some(Verdict::Refused),
        (Setting::Refused, true) => Some(Verdict::WouldRefuse),
    }
}

/// What R-033's two settings make of its two programs: which of them load
/// and the verdict each reads, none for one that is off. The daemon's start
/// takes every choice here, in one place the host's tests compile, and its
/// Linux-only call sites only carry the result over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReachPlan {
    pub signals: Option<Verdict>,
    pub attach: Option<Verdict>,
}

/// The plan for the signal program's setting `signals` and the attach
/// program's `attach`, in observe mode or not.
pub fn reach_plan(signals: policy::footholds::Setting, attach: policy::footholds::Setting, observe: bool) -> ReachPlan {
    ReachPlan { signals: reach_verdict(signals, observe), attach: reach_verdict(attach, observe) }
}

impl ReachPlan {
    /// The verdicts the kernel's numbers carry for the programs: each reads
    /// its own, and one that is off, which is never loaded, a told one.
    pub fn apply(self, k: &mut super::progs::Kernel) {
        k.signals = self.signals.unwrap_or(Verdict::Told);
        k.attach = self.attach.unwrap_or(Verdict::Told);
    }

    /// The programs that load on a switch alone: R-033's, each by its own
    /// setting, and the tripwire's hold where it is set to pause.
    pub fn switched(self, hold: bool) -> Switched {
        Switched { hold, signals: self.signals.is_some(), attach: self.attach.is_some(), ..Switched::default() }
    }
}

/// What R-008's two settings, `--guard-files` and `--guard-signals`, make of
/// the programs that keep Guard's own files and programs from a session:
/// which of them load and the verdict each reads, none for one that is off,
/// as [`ReachPlan`] makes R-033's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardPlan {
    pub files: Option<Verdict>,
    pub signals: Option<Verdict>,
}

/// The plan for the files' setting `files` and the signals' `signals`, in
/// observe mode or not.
pub fn guard_plan(files: policy::footholds::Setting, signals: policy::footholds::Setting, observe: bool) -> GuardPlan {
    GuardPlan { files: reach_verdict(files, observe), signals: reach_verdict(signals, observe) }
}

impl GuardPlan {
    /// The verdicts the kernel's numbers carry for the programs: each reads
    /// its own, and one that is off, which is never loaded, a told one.
    pub fn apply(self, k: &mut super::progs::Kernel) {
        k.guard_files = self.files.unwrap_or(Verdict::Told);
        k.guard_signals = self.signals.unwrap_or(Verdict::Told);
    }

    /// The programs that load on a switch alone, `switched` with these.
    pub fn switched(self, switched: Switched) -> Switched {
        Switched { guard_files: self.files.is_some(), guard_signals: self.signals.is_some(), ..switched }
    }
}

/// What R-046's two settings make of its two programs: whether each loads, and
/// the verdict the program for a run from an open file reads, none where it is
/// off, as [`GuardPlan`] makes R-008's. The program for a hidden attribute only
/// tells, so it carries no verdict, in observe mode too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvadePlan {
    pub exec_by_fd: Option<Verdict>,
    pub hidden_attributes: bool,
}

/// The plan for the setting `exec_by_fd` and the setting `hidden_attributes`,
/// in observe mode or not.
pub fn evade_plan(exec_by_fd: policy::footholds::Setting, hidden_attributes: policy::footholds::Setting, observe: bool) -> EvadePlan {
    EvadePlan { exec_by_fd: reach_verdict(exec_by_fd, observe), hidden_attributes: hidden_attributes.on() }
}

impl EvadePlan {
    /// The verdict the kernel's numbers carry for the program: one that is
    /// off, which is never loaded, a told one.
    pub fn apply(self, k: &mut super::progs::Kernel) {
        k.exec_by_fd = self.exec_by_fd.unwrap_or(Verdict::Told);
    }

    /// The programs that load on a switch alone, `switched` with these.
    pub fn switched(self, switched: Switched) -> Switched {
        Switched { exec_by_fd: self.exec_by_fd.is_some(), hidden_attributes: self.hidden_attributes, ..switched }
    }
}

/// What `--trace-programs` makes of the Guard programs: they load, with the
/// verdict they stamp a session's change to a record of what happened with,
/// none where it is off. The group is the files' own: its programs read the
/// guard map, which holds a record of what happened only with this setting on,
/// and Guard's own files only with `--guard-files` or `--guard-signals` on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TracePlan {
    pub trace: Option<Verdict>,
}

/// The plan for the setting `trace`, in observe mode or not.
pub fn trace_plan(trace: policy::footholds::Setting, observe: bool) -> TracePlan {
    TracePlan { trace: reach_verdict(trace, observe) }
}

impl TracePlan {
    /// The verdict the kernel's numbers carry: one that is off, with nothing in
    /// the map to judge, a told one.
    pub fn apply(self, k: &mut super::progs::Kernel) {
        k.trace_files = self.trace.unwrap_or(Verdict::Told);
    }

    /// The programs that load on a switch alone, `switched` with the files'
    /// group loaded where this is on.
    pub fn switched(self, switched: Switched) -> Switched {
        Switched { guard_files: switched.guard_files || self.trace.is_some(), ..switched }
    }
}

/// What R-102's two settings make of its one program: whether it loads, and
/// the verdict each class of node reads, none for a class that is off. A raw
/// node's read is told whatever its setting, which the program reads in the
/// code and not here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevicePlan {
    pub capture: Option<Verdict>,
    pub raw: Option<Verdict>,
}

/// The plan for `--device-capture` and `--device-raw`, in observe mode or
/// not.
pub fn device_plan(capture: policy::footholds::Setting, raw: policy::footholds::Setting, observe: bool) -> DevicePlan {
    DevicePlan { capture: reach_verdict(capture, observe), raw: reach_verdict(raw, observe) }
}

impl DevicePlan {
    /// The verdicts the kernel's numbers carry for the program.
    pub fn apply(self, k: &mut super::progs::Kernel) {
        k.device_capture = self.capture;
        k.device_raw = self.raw;
    }

    /// The programs that load on a switch alone, `switched` with this: the
    /// device program, where either class is judged.
    pub fn switched(self, switched: Switched) -> Switched {
        Switched { devices: self.capture.is_some() || self.raw.is_some(), ..switched }
    }
}

impl Switched {
    /// These, with R-047's program where its setting gives it a verdict.
    pub fn with_modules(self, verdict: Option<Verdict>) -> Switched {
        Switched { module_loads: verdict.is_some(), ..self }
    }
}

/// The character majors the kernel gave NVMe's nodes at this boot, from
/// `/proc/devices`, read to at most `policy::devices::MAX_DEVICES_TEXT` bytes;
/// none where it cannot be read, which leaves those nodes unjudged (the
/// numbers are not fixed, so none can be guessed).
pub fn raw_majors_now() -> Vec<u32> {
    use std::io::Read;
    let mut text = Vec::new();
    let Ok(file) = std::fs::File::open("/proc/devices") else { return Vec::new() };
    if file.take(policy::devices::MAX_DEVICES_TEXT as u64 + 1).read_to_end(&mut text).is_err() {
        return Vec::new();
    }
    policy::devices::dynamic_raw_majors(&String::from_utf8_lossy(&text))
}

/// [`wanted`], with the exposed program where the exposed switch is on.
pub fn wanted_with(proxy: bool, exposed: bool) -> Vec<ProgSpec> {
    let mut w = wanted(proxy);
    if exposed {
        w.push(EXPOSED_PROG);
    }
    w
}

/// [`wanted_with`], and each program `switched` asks for.
pub fn wanted_switched(proxy: bool, exposed: bool, switched: Switched) -> Vec<ProgSpec> {
    let mut w = wanted_with(proxy, exposed);
    if switched.hold {
        w.push(HOLD_PROG);
        w.push(HOLD_TRACE_PROG);
    }
    if switched.signals {
        w.push(SIGNALS_PROG);
    }
    if switched.attach {
        w.push(ATTACH_PROG);
    }
    if switched.guard_files {
        w.extend(GUARD_PROGS);
    }
    if switched.guard_signals {
        w.push(GSIG_PROG);
    }
    if switched.exec_by_fd {
        w.push(FD_EXEC_PROG);
    }
    if switched.hidden_attributes {
        w.push(XATTR_PROG);
        }
    if switched.devices {
        w.push(DEV_PROG);
    }
    if switched.module_loads {
        w.push(MODULE_PROG);
    }
    w
}

/// A pin's path: `map-NAME` or `link-NAME` in [`PIN_DIR`].
pub fn pin(kind: &str, name: &str) -> String {
    format!("{PIN_DIR}/{kind}-{name}")
}

/// Where a pin is first made, beside `path`, before it is renamed over it:
/// `PATH-new`, with no dot, since the BPF file system refuses a name with a
/// dot in a folder of its own with EPERM (kernel/bpf/inode.c, bpf_lookup).
pub fn pin_new(path: &str) -> String {
    format!("{path}-new")
}

/// Whether `/proc/self/mountinfo`'s text has the BPF file system mounted
/// at `/sys/fs/bpf`, where pins are made.
pub fn bpffs_mounted(mountinfo: &str) -> bool {
    // ID, parent, device, root, mount point, options, optional fields,
    // `-`, file system type (`proc_pid_mountinfo(5)`).
    mountinfo.lines().any(|l| {
        let f: Vec<&str> = l.split(' ').collect();
        let fstype = f.iter().position(|x| *x == "-").and_then(|i| f.get(i + 1));
        f.get(4) == Some(&"/sys/fs/bpf") && fstype == Some(&"bpf")
    })
}

/// The identifier of the cgroup version 1 hierarchy named `name`, from
/// `/proc/self/cgroup`'s text: the first field of its line (`cgroups(7)`).
pub fn hierarchy_id(cgroup: &str, name: &str) -> Option<i32> {
    let want = format!("name={name}");
    cgroup.lines().find_map(|l| {
        let mut f = l.splitn(3, ':');
        let (id, controllers) = (f.next()?, f.next()?);
        controllers.split(',').any(|c| c == want).then(|| id.parse().ok())?
    })
}

/// What the log says when the kernel has skipped runs of programs that
/// refuse, attached as tracing programs, with which and how many since
/// last said after it; `guard-setup.sh status` looks for these words.
pub const SKIPPED: &str = "THE KERNEL SKIPPED GUARD'S BPF PROGRAMS THAT REFUSE: a tracing program's trampoline skips it for a caller on a \
     processor where another run of the same program is preempted, so calls they judge may have gone through unjudged and unrecorded; \
     a session can cause such skips of its own calls, so the count shows that it happened, not whose";

/// What the log says when the kernel has skipped runs of `made`, with how
/// many after it; `guard-setup.sh status` looks for these words.
pub const SKIPPED_MADE: &str = "THE KERNEL SKIPPED GUARD'S BPF PROGRAM THAT KEEPS SOCKET FILES: a socket file made outside every session \
     while it was skipped may not have been kept, so the sockets bound now were surveyed again and each one held outside every session \
     is kept; one a session has already removed or replaced is not";

/// What the log says, not loudly, when the kernel has skipped runs of a
/// program whose skip refuses more, with which after it.
pub const SKIPPED_STRICTER: &str = "the kernel skipped runs of Guard's BPF programs whose skips refuse more, not less: gone keeps \
     an entry past its inode, and mark leaves a session's connection to its bus to the real bus's verdict";

/// What the log says of the network layer's recorders' skips.
pub const SKIPPED_LISTENERS: &str = "THE KERNEL SKIPPED GUARD'S BPF PROGRAMS THAT KEEP THIS MACHINE'S LISTENERS: a listener bound or listening while they were skipped \
     is judged as no socket's, let through to a session, until the network layer's keeper reseeds its table, at its next pass, every ten seconds, a longer pass said";

/// What the log says when the kernel has skipped runs of the programs that
/// stamp each fork and exec, with which after it.
pub const SKIPPED_UNSTAMPED: &str = "THE KERNEL SKIPPED GUARD'S BPF PROGRAMS THAT STAMP EACH FORK AND EXEC: a process forked or made by an exec \
     while they were skipped is judged by the place and R-022's programs as the daemon's lineage has it applied, so a script's root not yet \
     moved into its session may rename or link a file R-022 names, or take a socket's place, until the daemon moves it";

/// What the log says, loudly, when the kernel has skipped a run of either
/// program that frees a received socket's own mark, `recvfree` or
/// `netfree`, with which after it: the map the mark lives in is finite,
/// and each also leaks into `dnsmarks` or `netrecvd`, finite the same way,
/// so enough such skips eventually fill one, after which the check it
/// backs stops catching anything, for every session, until the machine
/// restarts or Guard's pins are removed; a daemon restart alone does not
/// recover it, since the daemon's own start reuses every already-pinned
/// map of the same shape rather than recreating it. With the network
/// switch on, either program alone still frees the mark, so only both
/// being skipped, or the whole received group being refused, actually
/// leaks it. `guard-setup.sh status` looks for these words, and for the
/// always-made counts map's own line said once a mark could not be made
/// at all, the map already full.
pub const SKIPPED_LEAKED: &str = "THE KERNEL SKIPPED GUARD'S BPF PROGRAM THAT FREES A RECEIVED SOCKET'S MARK: unixrecvd, the mark's own map, holds a \
     fixed 65,536 entries, so enough such skips eventually fill it; once full, the send-time re-check it backs for a newly received socket stops \
     catching anything, for every session, until the machine restarts or Guard's pins are removed";

/// What the log says when the kernel has skipped runs of the programs that
/// count what a session's connections send, with how many after it.
pub const SKIPPED_UNCOUNTED: &str = "the kernel skipped runs of Guard's BPF programs that read what a connection sent at its end, so what some of a session's connections \
     sent may not be counted (R-023)";

/// What a skipped run of a program exposes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Skip {
    /// A call it judges let through, unjudged and unrecorded; for
    /// `listen`, a listener left unrecorded, so a later call to it.
    Through,
    /// A socket file made outside every session perhaps not kept, so a
    /// session's later removal or renaming of it is not refused: `made`.
    Unkept,
    /// More refused, not less: `gone`'s entry kept past its inode, a
    /// session's connection left by `mark` to the real bus's verdict, or
    /// `exited`'s stamp kept past its process, which fills the pending map
    /// sooner.
    Stricter,
    /// A process's fork or exec not stamped, so judged as lineage has it
    /// applied, as without the stamps: `forked` and `execd`.
    Unstamped,
    /// A listen not recorded, so its listener marked only by a listing:
    /// `exposed`, which refuses nothing. Counted with the listens lost,
    /// which ask for a listing at once.
    Unrecorded,
    /// A bind or a listen not kept in the network layer's listeners table,
    /// so the listener is judged as no socket's until the keeper's next
    /// reseed, at its next pass: `netbind4`, `netbind6` and `netlistn`.
    ListenerUnkept,
    /// A mark left in a bounded map rather than freed, so the map's own
    /// entries, finite, run down a little further: `recvfree` and
    /// `netfree`, the two programs that ever free a received socket's own
    /// mark. Unlike `Stricter`, this never refuses more; left unchecked, it
    /// eventually refuses less, once the map it leaks into fills and the
    /// check it backs stops catching anything.
    Leaked,
    /// What a session's connection sent not counted: `netclose` and
    /// `netcut`, which refuse nothing.
    Uncounted,
}

/// What a skipped run of the program `name` exposes.
pub fn skip_of(name: &str) -> Skip {
    match name {
        "made" => Skip::Unkept,
        // `ggone`'s skip leaves an inode's entry in the guard map past its
        // inode, so a file given the number since is judged as Guard's until
        // the next survey takes it away.
        // `netstop`'s leaves a listener's entry its session's until the
        // keeper's passes, so another's on the port is held outside.
        "gone" | "mark" | "exited" | "ggone" | "netstop" => Skip::Stricter,
        // `recvfree` and `netfree` each free a mark rather than refusing a
        // call: a skip of either leaves the mark in place a little longer,
        // in a map of a fixed size, so enough such skips eventually fill it
        // and stop the check it backs from catching anything at all, which
        // is less checking over time, not more, unlike every `Stricter`
        // skip. `netfree` also deletes from `dnsmarks` and `netrecvd`, each
        // a plain hash of the same fixed size, so its own skip has the same
        // shape there too; its other two deletes, `dnsorig` and `netcache`,
        // are least-recently-used maps, which forget on their own, so a
        // skip there costs nothing.
        "recvfree" | "netfree" => Skip::Leaked,
        "netclose" | "netcut" => Skip::Uncounted,
        "forked" | "execd" => Skip::Unstamped,
        "exposed" => Skip::Unrecorded,
        "netbind4" | "netbind6" | "netlistn" => Skip::ListenerUnkept,
        _ => Skip::Through,
    }
}

/// The runs skipped since `before`, each program's rise: those of
/// programs that refuse, named; `made`'s; and those whose skips refuse
/// more, named.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rises {
    pub through: String,
    pub unkept: u64,
    pub stricter: String,
    pub unstamped: String,
    pub unrecorded: u64,
    pub listeners: String,
    pub leaked: String,
    pub uncounted: u64,
}

/// Each program's rise in `now` over `before`, a program missing there
/// counted from none.
pub fn rises(before: &[(&str, u64)], now: &[(&str, u64)]) -> Rises {
    let (mut through, mut stricter, mut unstamped, mut unkept, mut unrecorded, mut listeners, mut leaked, mut uncounted) = (Vec::new(), Vec::new(), Vec::new(), 0, 0, Vec::new(), Vec::new(), 0);
    for (name, n) in now {
        let was = before.iter().find(|(b, _)| b == name).map_or(0, |(_, m)| *m);
        let rise = n.saturating_sub(was);
        if rise == 0 {
            continue;
        }
        match skip_of(name) {
            Skip::Through => through.push(format!("{name} {rise}")),
            Skip::Unkept => unkept += rise,
            Skip::Stricter => stricter.push(format!("{name} {rise}")),
            Skip::Unstamped => unstamped.push(format!("{name} {rise}")),
            Skip::Unrecorded => unrecorded += rise,
            Skip::ListenerUnkept => listeners.push(format!("{name} {rise}")),
            Skip::Leaked => leaked.push(format!("{name} {rise}")),
            Skip::Uncounted => uncounted += rise,
        }
    }
    Rises {
        through: through.join(", "),
        unkept,
        stricter: stricter.join(", "),
        unstamped: unstamped.join(", "),
        unrecorded,
        listeners: listeners.join(", "),
        leaked: leaked.join(", "),
        uncounted,
    }
}

/// What the log says when a group the kernel would not take as BPF LSM
/// programs runs as tracing programs instead, with which and why after it.
pub const NOT_LSM: &str = "the kernel would not take these programs as BPF LSM programs, so they run as tracing programs, \
     whose skipped runs are counted and said";

/// Where the kernel names its preemption models, the one it runs in
/// brackets (`sched_dynamic_show` in `kernel/sched/debug.c`), with
/// `PREEMPT_DYNAMIC` alone.
pub const PREEMPT_FILE: &str = "/sys/kernel/debug/sched/preempt";

/// The preemption model [`PREEMPT_FILE`]'s text names as the one running:
/// `lazy` from 7.0's `full (lazy)`, `voluntary` from 6.8's `none
/// (voluntary) full`.
pub fn preempt_mode(text: &str) -> Option<&str> {
    let (_, rest) = text.split_once('(')?;
    let (mode, _) = rest.split_once(')')?;
    (!mode.is_empty() && mode.bytes().all(|b| b.is_ascii_lowercase())).then_some(mode)
}

/// Which programs that refuse, of those `as_tracing` names, run as
/// tracing programs on a kernel whose preemption model, `preempt`, may
/// preempt them mid-run, and on which, with their groups by name: any but
/// the none and voluntary models, an unread one among them, since the
/// lazy model preempts a task still in the kernel at the tick after its
/// request. Empty where none does. `made`'s skips are answered by the survey
/// and said in the log, and `gone`'s and `mark`'s refuse more, so neither is
/// named here.
pub fn skippable(as_tracing: &[&str], preempt: Option<&str>) -> (String, Vec<&'static str>) {
    let refusing: Vec<&str> = as_tracing.iter().copied().filter(|n| skip_of(n) == Skip::Through).collect();
    if refusing.is_empty() || matches!(preempt, Some("none" | "voluntary")) {
        return (String::new(), Vec::new());
    }
    let model = preempt.map_or_else(|| "a preemption model that could not be read".to_owned(), |m| format!("the {m} model"));
    (format!("{} run as tracing programs on {model}", refusing.join(", ")), groups_of(&refusing))
}

/// The groups, by name and in the order [`Group`] gives them, of the
/// programs `names` names.
fn groups_of(names: &[&str]) -> Vec<&'static str> {
    GROUPS
        .into_iter()
        .chain([Group::Signals, Group::Attach, Group::Guard, Group::GuardSignals, Group::Evade, Group::Modules])
        .filter(|g| PROGS.iter().chain([&SIGNALS_PROG, &ATTACH_PROG, &GSIG_PROG, &FD_EXEC_PROG, &XATTR_PROG, &MODULE_PROG]).chain(GUARD_PROGS.iter()).any(|p| p.group == *g && names.contains(&p.name)))
        .map(Group::name)
        .collect()
}

/// The skipped runs of programs that refuse, as the tables thread last
/// read them, for the stats line and the status: their sum since the
/// start, and the groups of the programs skipped, so that `guard
/// coverage` names them on the rows those groups hold.
#[derive(Debug, Default)]
pub struct Skips {
    total: std::sync::atomic::AtomicU64,
    groups: std::sync::Mutex<Vec<&'static str>>,
}

impl Skips {
    /// From each program's skipped runs since it was loaded, `misses`,
    /// those of programs that refuse alone.
    pub fn set(&self, misses: &[(&str, u64)]) {
        let refusing: Vec<(&str, u64)> = misses.iter().copied().filter(|(n, _)| skip_of(n) == Skip::Through).collect();
        let skipped_now: Vec<&str> = refusing.iter().filter(|(_, m)| *m > 0).map(|(n, _)| *n).collect();
        *self.groups.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = groups_of(&skipped_now);
        self.total.store(skipped(&refusing).0, std::sync::atomic::Ordering::Relaxed);
    }

    /// The runs skipped since the start.
    pub fn total(&self) -> u64 {
        self.total.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The groups of the programs skipped, by name.
    pub fn groups(&self) -> Vec<String> {
        self.groups.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().map(|g| (*g).to_owned()).collect()
    }
}

/// The parts of the BPF layer that have stopped since the start, each once,
/// for the status.
#[derive(Debug, Default)]
pub struct Stopped(std::sync::Mutex<Vec<&'static str>>);

impl Stopped {
    /// `part` has stopped.
    pub fn add(&self, part: &'static str) {
        let mut parts = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !parts.contains(&part) {
            parts.push(part);
        }
    }

    /// The parts stopped, by name.
    pub fn names(&self) -> Vec<String> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().map(|p| (*p).to_owned()).collect()
    }
}

/// What [`LSM_LIST`] said: `bpf` among the active LSMs, not, or the list
/// not read, with why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LsmList {
    Bpf,
    NoBpf,
    Unread(String),
}

/// The start's line on how the programs on security functions run: as BPF
/// LSM programs, which the kernel runs for every call, or as tracing
/// programs, whose skipped runs are counted; where none runs as an LSM
/// program, why, from `lsm` and `test_tracing`; and the preemption
/// model, by which a preempted run can hold one.
pub fn forms_line(lsm: &LsmList, test_tracing: bool, as_lsm: &[&str], as_tracing: &[&str], preempt: Option<&str>) -> String {
    let as_lsm = match (as_lsm.is_empty(), test_tracing, lsm) {
        (false, ..) => format!("{} as BPF LSM programs, which the kernel runs for every call", as_lsm.join(", ")),
        (true, true, _) => "none as BPF LSM programs, kept as tracing programs by --test-tracing, which is for checks alone".to_owned(),
        (true, false, LsmList::Bpf) => "none as BPF LSM programs".to_owned(),
        (true, false, LsmList::NoBpf) => "none as BPF LSM programs, since this kernel does not run the bpf LSM".to_owned(),
        (true, false, LsmList::Unread(e)) => format!("none as BPF LSM programs, since the kernel's list of active LSMs could not be read ({e})"),
    };
    let as_tracing = if as_tracing.is_empty() {
        String::new()
    } else {
        format!(
            "; {} as tracing programs, which the kernel skips for a caller on a processor where another run of the same program is preempted, \
             each skip said by what it exposes and those of the programs that refuse counted as outside_skipped",
            as_tracing.join(", ")
        )
    };
    let model = preempt.map_or_else(|| "this kernel's preemption model not read".to_owned(), |m| format!("this kernel preempts by the {m} model"));
    format!("Guard's BPF programs run {as_lsm}{as_tracing}; {model}")
}

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::HashMap;
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};

    use super::{EXPOSED_MAPS, Form, Group, MAPS, MapSpec, NET_MAPS, PIN_DIR, ProgSpec, SENT_MAPS, Switched, pin, wanted_switched};
    use crate::outside::btf::Btf;
    use crate::outside::progs::{self, Fds, Kernel};
    use crate::outside::record::Verdict;
    use crate::outside::sys::Sys;

    /// The maps, by name, and the kernel's numbers, ready for the tables and
    /// then the programs.
    pub struct Prepared {
        pub sys: std::sync::Arc<Sys>,
        pub btf: Btf,
        pub kernel: Kernel,
        pub maps: HashMap<&'static str, OwnedFd>,
        /// The maps made anew this start, whose pins are to be put in place.
        made: Vec<&'static str>,
        /// Each map found pinned and reused, for the log.
        pub reused: Vec<&'static str>,
        /// Whether the kernel runs the `bpf` LSM, so that the programs on
        /// security functions are tried as LSM programs; not where its list
        /// cannot be read.
        pub lsm: super::LsmList,
        /// Whether R-014's maps could be made, which only its own group
        /// needs: where one could not, that group alone is not tried, and
        /// why is given.
        pub bulk_maps: Result<(), String>,
        /// Whether the exposed program's maps were made, with the exposed
        /// switch on; None with it off, when none is made.
        pub exposed_maps: Option<Result<(), String>>,
        /// Whether the network layer's maps were made, with its switch on;
        /// None with it off, when none is made.
        pub net_maps: Option<Result<(), String>>,
        /// Whether the maps of what sessions' connections send were made, or
        /// why there is nothing to read them with.
        pub sent_maps: Result<(), String>,
        /// The secret that keys the place fold past the record budget, made
        /// at each start.
        pub place_key: u64,
    }

    /// Eight bytes from the kernel's random source, for the place key.
    fn random_key() -> Result<u64, String> {
        let mut b = [0u8; 8];
        // SAFETY: fills this function's buffer, of the length given.
        let n = unsafe { libc::getrandom(b.as_mut_ptr().cast(), b.len(), 0) };
        if usize::try_from(n).ok() != Some(b.len()) {
            return Err(format!("cannot make the place key: {}", std::io::Error::last_os_error()));
        }
        Ok(u64::from_le_bytes(b))
    }

    /// The kernel's BTF read, every number it gives, and each map reused
    /// from its pin or made.
    /// The pending map holds `pending_max` stamps, [`PENDING_MAX`] but
    /// for a check's.
    ///
    /// [`PENDING_MAX`]: super::progs::PENDING_MAX
    pub fn prepare(hierarchy: i32, observe: bool, bus: Verdict, pending_max: u32, exposed: bool, root_sockets: bool, net: Option<crate::outside::net::NetConf>) -> Result<Prepared, String> {
        let mountinfo = crate::procfs::read_mountinfo().ok_or("cannot read the mount table")?;
        if !super::bpffs_mounted(&mountinfo) {
            return Err("the BPF file system is not mounted at /sys/fs/bpf, so nothing can be pinned".into());
        }
        let blob = std::fs::read("/sys/kernel/btf/vmlinux").map_err(|e| format!("this kernel gives no BTF at /sys/kernel/btf/vmlinux: {e}"))?;
        let btf = Btf::parse(&blob).map_err(|e| format!("this kernel's BTF cannot be read: {e}"))?;
        let sys = std::sync::Arc::new(Sys::new(&btf).map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?);
        // SAFETY: asks for the clock ticks a second /proc counts in.
        let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        if ticks <= 0 || 1_000_000_000 % ticks != 0 {
            return Err(format!("the clock ticks {ticks} a second, which a start cannot be counted in"));
        }
        let mut kernel = Kernel::from_btf(&btf, hierarchy, (1_000_000_000 / ticks) as i32).map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
        if observe {
            kernel.refuse = Verdict::WouldRefuse;
        }
        // Flatpak's bus proxy follows the session bus's verdict.
        kernel.bus = if observe && bus == Verdict::Refused { Verdict::WouldRefuse } else { bus };
        // The exposed or the content switch: the stream program then
        // refuses the sockets as good as root to an exposed listener's child
        // or a content handler's.
        kernel.root_sockets = root_sockets;
        make_dir()?;
        let mut maps = HashMap::new();
        let (mut made, mut reused) = (Vec::new(), Vec::new());
        let mut bulk_maps = Ok(());
        for m in MAPS {
            let m = if m.name == "pending" { MapSpec { max: pending_max, ..m } } else { m };
            match reuse(&sys, &m) {
                Some(fd) => {
                    reused.push(m.name);
                    maps.insert(m.name, fd);
                }
                None => {
                    let made_now = (if m.flags.is_empty() { Ok(0) } else { sys.number(m.flags) })
                        .and_then(|flags| sys.map_create(m.kind, m.key, m.value, m.max, flags, &format!("guard_{}", m.name)).map_err(|e| e.to_string()))
                        .map_err(|e| format!("cannot make the map {}: {e}", m.name));
                    match made_now {
                        Ok(fd) => {
                            made.push(m.name);
                            maps.insert(m.name, fd);
                        }
                        // R-014's alone fails its own group.
                        Err(e) if super::BULK_MAPS.contains(&m.name) => {
                            if bulk_maps.is_ok() {
                                bulk_maps = Err(e);
                            }
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        // The exposed program's, with its switch on alone; one not made fails
        // its group alone.
        let exposed_maps = exposed.then(|| {
            for m in EXPOSED_MAPS {
                let fd = match reuse(&sys, &m) {
                    Some(fd) => {
                        reused.push(m.name);
                        fd
                    }
                    None => {
                        let fd = sys.map_create(m.kind, m.key, m.value, m.max, 0, &format!("guard_{}", m.name)).map_err(|e| format!("cannot make the map {}: {e}", m.name))?;
                        made.push(m.name);
                        fd
                    }
                };
                maps.insert(m.name, fd);
            }
            Ok(())
        });
        // The network layer's, with its switch on alone; one not made fails
        // its groups alone.
        if let Some(conf) = net {
            kernel.net_conf = conf;
        }
        let net_maps = net.map(|_| {
            for m in NET_MAPS {
                let fd = match reuse(&sys, &m) {
                    Some(fd) => {
                        reused.push(m.name);
                        fd
                    }
                    None => {
                        let flags = if m.flags.is_empty() { Ok(0) } else { sys.number(m.flags) };
                        let fd = flags
                            .and_then(|flags| sys.map_create(m.kind, m.key, m.value, m.max, flags, &format!("guard_{}", m.name)).map_err(|e| e.to_string()))
                            .map_err(|e| format!("cannot make the map {}: {e}", m.name))?;
                        made.push(m.name);
                        fd
                    }
                };
                maps.insert(m.name, fd);
            }
            Ok(())
        });
        let mut sent_maps = Ok(());
        if matches!(net_maps, Some(Ok(()))) {
            for m in SENT_MAPS {
                match super::still_kept(reuse(&sys, &m), |p| sys.get(&pin("link", p)).is_ok()) {
                    Some(fd) => {
                        reused.push(m.name);
                        maps.insert(m.name, fd);
                    }
                    None => match sys.map_create(m.kind, m.key, m.value, m.max, 0, &format!("guard_{}", m.name)) {
                        Ok(fd) => {
                            made.push(m.name);
                            maps.insert(m.name, fd);
                        }
                        Err(e) => {
                            sent_maps = Err(format!("cannot make the map {}: {e}", m.name));
                            break;
                        }
                    },
                }
            }
        }
        // Read on the start's thread, before anything is marked; securityfs
        // is never marked.
        let lsm = match std::fs::read_to_string(super::LSM_LIST) {
            Ok(t) if super::bpf_lsm_active(&t) => super::LsmList::Bpf,
            Ok(_) => super::LsmList::NoBpf,
            Err(e) => super::LsmList::Unread(e.to_string()),
        };
        let place_key = random_key()?;
        Ok(Prepared { sys, btf, kernel, maps, made, reused, lsm, bulk_maps, exposed_maps, net_maps, sent_maps, place_key })
    }

    /// What [`Prepared::attach`] attached, each in its form, and each group
    /// that is not, with why.
    pub struct Attached {
        pub done: Vec<&'static str>,
        pub failed: Vec<(Group, String)>,
        /// Each program attached as an LSM program.
        pub as_lsm: Vec<&'static str>,
        /// Each program attached as a tracing program, with its own
        /// descriptor, for the runs the kernel skips of it to be read.
        pub as_tracing: Vec<(&'static str, OwnedFd)>,
        /// Each group the kernel would not take as LSM programs, and why,
        /// which runs as tracing programs instead.
        pub not_lsm: Vec<(Group, String)>,
        /// Why R-022's programs run without the test of what no session may
        /// move, or do not run.
        pub no_kept: Option<String>,
    }

    /// A program attached: its link, which holds it, its own descriptor,
    /// and its form.
    pub struct Loaded {
        link: OwnedFd,
        prog: OwnedFd,
        form: Form,
    }

    /// The folder for the pins, root's alone, made if it is not there.
    fn make_dir() -> Result<(), String> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        match std::fs::DirBuilder::new().mode(0o700).create(PIN_DIR) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(format!("cannot make {PIN_DIR}: {e}")),
            _ => {}
        }
        let m = std::fs::symlink_metadata(PIN_DIR).map_err(|e| format!("{PIN_DIR}: {e}"))?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o077 != 0 {
            return Err(format!("{PIN_DIR} is not a folder of root's alone"));
        }
        Ok(())
    }

    /// The map pinned for `m`, if it is one of its shape.
    fn reuse(sys: &Sys, m: &MapSpec) -> Option<OwnedFd> {
        let fd = sys.get(&pin("map", m.name)).ok()?;
        let info = sys.map_info(fd.as_fd()).ok()?;
        let flags = if m.flags.is_empty() { Some(0) } else { sys.number(m.flags).ok() };
        (sys.number(m.kind).ok() == Some(info.kind) && info.key == m.key && info.value == m.value && info.max_entries == m.max && flags == Some(info.flags)).then_some(fd)
    }

    impl Prepared {
        pub fn fds(&self) -> Fds {
            // A map of R-014's not made is no program's but its group's,
            // which is not tried then.
            let fd = |n: &str| self.maps.get(n).map_or(-1, |m| m.as_raw_fd());
            Fds {
                names: fd("names"),
                programs: fd("programs"),
                listeners: fd("listeners"),
                window: fd("window"),
                ports: fd("ports"),
                addrs: fd("addrs"),
                events: fd("events"),
                marks: fd("marks"),
                proxies: fd("proxies"),
                files: fd("files"),
                folders: fd("folders"),
                budget: fd("budget"),
                counts: fd("counts"),
                vacant: fd("vacant"),
                sessions: fd("sessions"),
                homes: fd("homes"),
                readnames: fd("readnames"),
                pending: fd("pending"),
                lineage: fd("lineage"),
                overflow: fd("overflow"),
                counters: fd("counters"),
                projects: fd("projects"),
                moved: fd("moved"),
                builds: fd("builds"),
                genames: fd("genames"),
                listens: fd("listens"),
                listlost: fd("listlost"),
                netprof: fd("netprof"),
                netcache: fd("netcache"),
                netrecvd: fd("netrecvd"),
                unixrecvd: fd("unixrecvd"),
                nettold: fd("nettold"),
                admitted: fd("admitted"),
                netranges: fd("netranges"),
                netcount: fd("netcount"),
                netlisten: fd("netlisten"),
                netports: fd("netports"),
                dnsmarks: fd("dnsmarks"),
                dnsorig: fd("dnsorig"),
                netstate: fd("netstate"),
                netflows: fd("netflows"),
                netsent: fd("netsent"),
                held: fd("held"),
                paused: fd("paused"),
                gfiles: fd("gfiles"),
                kept: fd("kept"),
                place_key: self.place_key,
            }
        }

        /// One program loaded in `form` and attached through its link. As an
        /// LSM program only where its hook's arguments are its function's.
        /// `with` is what it is built with.
        fn one(&self, p: &ProgSpec, form: Form, with: super::With, fds: &Fds) -> Result<Loaded, String> {
            let (prog_type, attach, target) = p.loaded(form);
            // Built for its form: an LSM program reads its hook's arguments,
            // a tracing program its function's.
            let mut kernel = self.kernel.clone();
            kernel.lsm_form = form == Form::Lsm;
            kernel.kept = with.kept;
            kernel.noting = with.noting;
            let insns = progs::build(p.prog, &kernel, fds).map_err(|e| format!("cannot assemble the program {}: {e}", p.name))?;
            if let (Form::Lsm, Some(function), Some(hook)) = (form, p.target, target) {
                let (of_function, of_hook) = (self.btf.params(function).unwrap_or_default(), self.btf.params(hook).unwrap_or_default());
                if !super::args_fit(function, &of_function, &of_hook) {
                    return Err(format!("the hook {hook} takes ({}) where {function} takes ({})", of_hook.join(", "), of_function.join(", ")));
                }
            }
            let attach_btf_id = match target {
                Some(t) => self.btf.func(t).ok_or_else(|| format!("no kernel function {t}"))?,
                None => 0,
            };
            let prog = self.sys.prog_load(prog_type, attach, &insns, attach_btf_id, &format!("guard_{}", p.name)).map_err(|e| format!("the kernel would not load the program {}: {e}", p.name))?;
            // Before it is attached: a program the verifier gutted does
            // nothing of what it was written for, and would be said to.
            super::vet_loaded(p.name, &insns, kernel.helper.get_current_task_btf, self.sys.prog_len(prog.as_fd()).map_err(|e| e.to_string()))?;
            let link = match target {
                Some(_) => self.sys.link(prog.as_fd(), None, attach),
                None => {
                    let cg = std::fs::File::open("/sys/fs/cgroup").map_err(|e| format!("cannot open the unified cgroup hierarchy's root: {e}"))?;
                    self.sys.link(prog.as_fd(), Some(cg.as_fd()), attach)
                }
            }
            .map_err(|e| format!("cannot attach the program {}: {e}", p.name))?;
            Ok(Loaded { link, prog, form })
        }

        /// Load and attach each program, pin each link in place of the last
        /// run's, then the maps made anew; and take away the pins of what is
        /// no longer wanted. Each group but the core is all attached or none:
        /// where the kernel refuses one, the rest run without it, and why is
        /// given. R-022's group is not tried where its names table could not
        /// be put in place, `reads`, and why is given. Where the kernel runs
        /// the `bpf` LSM, each program on a security function is tried as an
        /// LSM program, and a group the kernel will not take so is tried
        /// again whole as tracing programs, and why is given, unless
        /// `tracing`, a check's, keeps them tracing programs. R-022's group,
        /// refused so too, is tried once more without the test of what no
        /// session may move ([`super::without_kept`]). Gives the programs
        /// attached.
        pub fn attach(&mut self, proxy: bool, reads: Result<(), String>, bulk: Result<(), String>, tracing: bool, switched: Switched) -> Result<Attached, String> {
            let fds = self.fds();
            let lsm = self.lsm == super::LsmList::Bpf && !tracing;
            let this = &*self;
            // The exposed program with its switch on alone, not tried where
            // its maps could not be made.
            let exposed = self.exposed_maps.clone();
            // The network layer's with its switch on alone, neither group
            // tried where its maps could not be made; nor the count's where its
            // own could not.
            let net = self.net_maps.clone();
            let sent = self.sent_maps.clone();
            // Every program tried, then settled by group: those of a group
            // with a failure let go, so that none of that group runs. R-022's
            // group and R-014's are not tried where their tables could not be
            // put in place.
            let net_progs = if net.is_some() { super::net_wanted() } else { Vec::new() };
            let wanted = wanted_switched(proxy, exposed.is_some(), switched).into_iter().chain(net_progs).collect();
            let not_tried = |g| match g {
                Group::Reads => reads.clone().err(),
                Group::Bulk => bulk.clone().err(),
                Group::Exposed => exposed.clone().and_then(Result::err),
                Group::Net | Group::NetNames => net.clone().and_then(Result::err),
                Group::NetSent => net.clone().and_then(Result::err).or_else(|| sent.clone().err()),
                _ => None,
            };
            // The count's own pins, put before the judges are tried, so that
            // one the kernel refuses is that group's failure and not the
            // start's.
            let counts = |n: &str| SENT_MAPS.iter().any(|m| m.name == n);
            let hold = |links: &[(&'static str, &Loaded)]| {
                for name in this.made.iter().filter(|n| counts(n)) {
                    put_pin(&this.sys, this.maps[name].as_fd(), &pin("map", name))?;
                }
                links.iter().try_for_each(|(name, l)| put_pin(&this.sys, l.link.as_fd(), &pin("link", name)))
            };
            let (each, not_lsm, no_kept) = super::try_each(wanted, lsm, not_tried, hold, |p, form, with| this.one(p, form, with, &fds));
            let (links, failed) = super::settle(each)?;
            let (not_lsm, failed) = super::after_retry(not_lsm, failed);
            let done: Vec<&'static str> = links.iter().map(|(n, _)| *n).collect();
            // Every new link attached first, then each pinned over the last
            // run's: both attached for that moment, never neither.
            for (name, l) in links.iter().filter(|(n, _)| !super::NET_SENT_PROGS.iter().any(|p| p.name == *n)) {
                put_pin(&self.sys, l.link.as_fd(), &pin("link", name))?;
            }
            let as_lsm = links.iter().filter(|(_, l)| l.form == Form::Lsm).map(|(n, _)| *n).collect();
            // A cgroup's program takes no recursion count, so only the tracing
            // programs are watched.
            let tracing = |n: &str| super::every_program().iter().any(|p| p.name == n && p.prog_type == "BPF_PROG_TYPE_TRACING");
            let as_tracing = links.into_iter().filter(|(n, l)| l.form == Form::Tracing && tracing(n)).map(|(n, l)| (n, l.prog)).collect();
            for name in self.made.iter().filter(|n| !counts(n)) {
                put_pin(&self.sys, self.maps[name].as_fd(), &pin("map", name))?;
            }
            self.made.clear();
            for p in super::every_program() {
                if !done.contains(&p.name) {
                    let _ = std::fs::remove_file(pin("link", p.name));
                }
            }
            Ok(Attached { done, failed, as_lsm, as_tracing, not_lsm, no_kept })
        }

        /// The exposed program's ring buffer, mapped for the worker to read
        /// itself, and its count of listens lost, where its maps were made.
        pub fn listens(&self) -> Option<Result<(crate::outside::ring::Ring, OwnedFd), String>> {
            let made = self.exposed_maps.as_ref()?;
            Some(made.clone().and_then(|()| {
                let fd = self.maps["listens"].try_clone().map_err(|e| format!("the listens' ring buffer's descriptor: {e}"))?;
                let ring = crate::outside::ring::Ring::new(fd, crate::outside::listens::RING_SIZE as usize).map_err(|e| format!("cannot map the listens' ring buffer: {e}"))?;
                let lost = self.maps["listlost"].try_clone().map_err(|e| format!("the count of listens lost: {e}"))?;
                Ok((ring, lost))
            }))
        }

        /// The ring buffer of what sessions' connections sent, mapped for
        /// reading, where the network layer's maps were made.
        pub fn sent_ring(&self) -> Result<crate::outside::ring::Ring, String> {
            let fd = self.maps.get("netsent").ok_or("no map netsent")?.try_clone().map_err(|e| format!("the descriptor of the ring buffer of what was sent: {e}"))?;
            crate::outside::ring::Ring::new(fd, crate::outside::sent::RING_SIZE as usize).map_err(|e| format!("cannot map the ring buffer of what was sent: {e}"))
        }

        /// The ring buffer, mapped for reading.
        pub fn ring(&self) -> Result<crate::outside::ring::Ring, String> {
            let fd = self.maps["events"].try_clone().map_err(|e| format!("the ring buffer's descriptor: {e}"))?;
            crate::outside::ring::Ring::new(fd, super::EVENTS_SIZE as usize).map_err(|e| format!("cannot map the ring buffer: {e}"))
        }
    }

    /// Pin `fd` at `path`, by a name beside it renamed over it.
    fn put_pin(sys: &Sys, fd: std::os::fd::BorrowedFd<'_>, path: &str) -> Result<(), String> {
        let new = super::pin_new(path);
        let _ = std::fs::remove_file(&new);
        sys.pin(fd, &new).map_err(|e| format!("cannot pin {new}: {e}"))?;
        std::fs::rename(&new, path).map_err(|e| {
            // Or a program let go would stay attached by it.
            let _ = std::fs::remove_file(&new);
            format!("cannot put {new} in place: {e}")
        })
    }

    /// Take away every pin of Guard's and the folder: what the programs do
    /// stops once nothing else holds them. Gives what could not be removed.
    pub fn remove_pins() -> Vec<String> {
        let mut left = Vec::new();
        let Ok(entries) = std::fs::read_dir(PIN_DIR) else { return left };
        for e in entries.flatten() {
            if let Err(err) = std::fs::remove_file(e.path()) {
                left.push(format!("{}: {err}", e.path().display()));
            }
        }
        if let Err(err) = std::fs::remove_dir(PIN_DIR) {
            left.push(format!("{PIN_DIR}: {err}"));
        }
        left
    }

    /// A map's descriptor of its own, for a thread that keeps its tables.
    pub fn dup(fd: &OwnedFd) -> std::io::Result<OwnedFd> {
        // SAFETY: duplicates a descriptor this process owns, close-on-exec.
        let raw = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if raw < 0 { Err(std::io::Error::last_os_error()) } else { Ok(unsafe { OwnedFd::from_raw_fd(raw) }) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each program's attachment settled by its group: the core's every
    /// one, or the start fails; each other group all or none, a failed one
    /// named, the others kept.
    #[test]
    fn each_group_stands_or_falls_alone() {
        let all = |fail: &[&str]| -> Vec<(ProgSpec, Result<u32, String>)> {
            wanted(true).into_iter().enumerate().map(|(i, p)| (p, if fail.contains(&p.name) { Err(format!("{} refused", p.name)) } else { Ok(i as u32) })).collect()
        };
        let (kept, failed) = settle(all(&[])).expect("all attached");
        assert_eq!(kept.len(), PROGS.len());
        assert!(failed.is_empty());
        let (kept, failed) = settle(all(&["rewrite", "unlink"])).expect("the core stands");
        let names: Vec<_> = kept.iter().map(|(n, _)| *n).collect();
        assert_eq!(
            names,
            [
                "stream", "datagram", "recvnamed", "sendnamed", "recvfree", "tcp", "send", "listen", "bulkrm", "bulkmv", "bulktrunc", "bulkln", "readsmove", "readslink", "forked", "execd", "exited",
                "procopen"
            ],
            "the proxy's and the places' groups gone whole"
        );
        assert_eq!(failed, vec![(Group::Proxy, "rewrite refused".to_owned()), (Group::Places, "unlink refused".to_owned())]);
        // R-022's group alone refused: every other runs, the stamps among
        // them; and the stamps alone refused, R-022's and the places' run
        // without them.
        let (kept, failed) = settle(all(&["readslink"])).expect("the core stands without R-022's");
        assert!(!kept.iter().any(|(n, _)| n.starts_with("reads")) && kept.iter().any(|(n, _)| *n == "rename") && kept.iter().any(|(n, _)| *n == "forked"), "R-022's group gone whole, the stamps kept");
        assert_eq!(failed, vec![(Group::Reads, "readslink refused".to_owned())]);
        let (kept, failed) = settle(all(&["execd"])).expect("the core stands without the stamps");
        assert!(!kept.iter().any(|(n, _)| ["forked", "execd", "exited"].contains(n)) && kept.iter().any(|(n, _)| *n == "readsmove") && kept.iter().any(|(n, _)| *n == "rename"), "the stamps gone whole, R-022's and the places' kept");
        assert_eq!(failed, vec![(Group::Stamps, "execd refused".to_owned())]);
        let (kept, failed) = settle(all(&["tcp"])).expect("the core stands without the sign-in");
        assert!(!kept.iter().any(|(n, _)| *n == "tcp" || *n == "send") && kept.iter().any(|(n, _)| *n == "made"), "the sign-in group gone whole");
        assert_eq!(failed, vec![(Group::SignIn, "tcp refused".to_owned())]);
        // R-029's alone refused: every other runs.
        let (kept, failed) = settle(all(&["procopen"])).expect("the core stands without R-029's");
        assert_eq!(kept.len(), PROGS.len() - 1, "every other program kept");
        assert_eq!(failed, vec![(Group::Proc, "procopen refused".to_owned())]);
        // R-014's alone refused, as on a kernel without
        // `security_path_truncate`: every other runs, the place programs and
        // R-022's on the same functions among them.
        let (kept, failed) = settle(all(&["bulktrunc"])).expect("the core stands without R-014's");
        assert_eq!(kept.len(), PROGS.len() - 4, "every other program kept");
        assert!(!kept.iter().any(|(n, _)| n.starts_with("bulk")) && kept.iter().any(|(n, _)| *n == "unlink") && kept.iter().any(|(n, _)| *n == "readsmove"));
        assert_eq!(failed, vec![(Group::Bulk, "bulktrunc refused".to_owned())]);
        assert!(settle(all(&["datagram"])).is_err(), "a core program refused: no start");
    }

    /// The counting of what sessions send never costs the judging of where
    /// they connect: whichever of its programs or maps the kernel refuses, in
    /// either form, every judging program runs, in the form it would without
    /// the counting; a connection is noted only where both programs at its end
    /// run, tried first; and where one is not noted, or the judges do not run,
    /// neither of the two is left attached.
    #[test]
    fn the_counting_never_costs_the_judging() {
        use std::cell::RefCell;
        type Refused = &'static [(&'static str, Option<Form>, Option<bool>)];
        let all = [&NET_PROGS[..], &NET_NAME_PROGS[..], &NET_SENT_PROGS[..]].concat();
        let run_held = |refuse: Refused, not_tried: &[Group], held: Result<(), &str>| {
            let tried = RefCell::new(Vec::new());
            let one = |p: &ProgSpec, form: Form, With { noting, .. }: With| {
                tried.borrow_mut().push(p.name);
                assert!(!noting || p.name == "netconn", "{}", p.name);
                let no = refuse.iter().any(|(n, f, w)| *n == p.name && f.is_none_or(|f| f == form) && w.is_none_or(|w| w == noting));
                if no { Err(format!("{} {form:?} {noting}", p.name)) } else { Ok((form, noting)) }
            };
            let holds = std::cell::Cell::new(false);
            let hold = |links: &[(&'static str, &(Form, bool))]| {
                assert_eq!(links.iter().map(|(n, _)| *n).collect::<Vec<_>>(), ["netclose", "netcut"]);
                assert!(!tried.borrow().contains(&"netconn"), "before any connection is noted");
                holds.set(true);
                held.map_err(str::to_owned)
            };
            let (each, not_lsm, _) = try_each(all.clone(), true, |g| not_tried.contains(&g).then(|| format!("no maps for {g:?}")), hold, one);
            assert_eq!(each.iter().map(|(p, _)| p.name).collect::<Vec<_>>(), all.iter().map(|p| p.name).collect::<Vec<_>>());
            let conn = each.iter().find(|(p, _)| p.name == "netconn").and_then(|(_, r)| r.clone().ok());
            let (links, failed) = settle(each).expect("no core program");
            assert!(links.iter().all(|(n, (_, noting))| !noting || *n == "netconn"));
            assert!(holds.get() || !conn.is_some_and(|(_, noting)| noting), "noted, and its end never held");
            (conn, failed, not_lsm.iter().map(|(g, _)| *g).collect::<Vec<_>>(), tried.into_inner())
        };
        let run = |refuse: Refused, not_tried: &[Group]| run_held(refuse, not_tried, Ok(()));
        use Form::{Lsm, Tracing};
        // A pin of the count's refused: that group's failure alone.
        let (conn, failed, ..) = run_held(&[], &[], Err("cannot pin netcut"));
        assert_eq!((conn, failed), (Some((Lsm, false)), vec![(Group::NetSent, "cannot pin netcut".into())]));
        let (conn, failed, not_lsm, tried) = run(&[], &[]);
        assert_eq!((conn, failed, not_lsm), (Some((Lsm, true)), vec![], vec![]));
        assert_eq!((&tried[..2], tried.len()), (&["netclose", "netcut"][..], all.len()));
        // A program at a connection's end refused: none is noted.
        for refused in [&[("netclose", None, None)] as Refused, &[("netcut", None, None)]] {
            let (conn, failed, _, _) = run(refused, &[]);
            assert_eq!((conn, failed.iter().map(|(g, _)| *g).collect::<Vec<_>>()), (Some((Lsm, false)), vec![Group::NetSent]), "{refused:?}");
        }
        assert_eq!(run(&[("netclose", Some(Lsm), None)], &[]).0, Some((Lsm, true)), "run as a tracing program");
        assert_eq!(run(&[("netclose", Some(Lsm), None)], &[]).2, [Group::NetSent]);
        // The connection's refused with its notes: had without, as an LSM
        // program still, and the count's let go.
        let noted: Refused = &[("netconn", None, Some(true))];
        let (conn, failed, not_lsm, _) = run(noted, &[]);
        assert_eq!((conn, not_lsm), (Some((Lsm, false)), vec![]));
        assert_eq!(failed, [(Group::NetSent, format!("{NOT_NOTED}: netconn Lsm true"))]);
        assert_eq!(run(&[("netconn", Some(Lsm), Some(true))], &[]).0, Some((Lsm, false)), "not a tracing program for the count's sake");
        // Refused as an LSM program either way, taken as a tracing one with them.
        let (conn, failed, not_lsm, _) = run(&[("netconn", Some(Lsm), None)], &[]);
        assert_eq!((conn, failed, not_lsm), (Some((Tracing, true)), vec![], vec![Group::Net]));
        let (conn, failed, ..) = run(&[("netconn", Some(Lsm), None), ("netconn", None, Some(true))], &[]);
        assert_eq!((conn, failed.len()), (Some((Tracing, false)), 1));
        // Its map not made: neither program is tried, nor a connection noted.
        let (conn, failed, _, tried) = run(&[], &[Group::NetSent]);
        assert_eq!((conn, failed), (Some((Lsm, false)), vec![(Group::NetSent, "no maps for NetSent".into())]));
        assert!(!tried.contains(&"netclose") && !tried.contains(&"netcut"));
        // The judges not run: nothing counted either.
        for (refused, not_tried) in [(&[("netsend", None, None)] as Refused, &[][..]), (&[], &[Group::Net, Group::NetNames])] {
            let (_, failed, ..) = run(refused, not_tried);
            assert!(failed.iter().any(|(g, _)| *g == Group::Net) && failed.iter().any(|(g, e)| *g == Group::NetSent && e.starts_with("the network layer's judges do not run")), "{failed:?}");
        }
        // With the layer off there is nothing to note.
        let (each, ..) = try_each(wanted(true), true, |_| None, |_| panic!("nothing to hold"), |_, _, with| if with.noting { Err(String::new()) } else { Ok(()) });
        assert_eq!((each.len(), each.iter().all(|(_, r)| r.is_ok())), (PROGS.len(), true));
        assert!(SENT_MAPS.iter().all(|m| !NET_MAPS.iter().chain(&MAPS).any(|n| n.name == m.name)), "none the judges need");
    }

    /// The connection's notes and the test of what no session may move are
    /// given up each alone: with either refused, or both, every program that
    /// judges runs still, as an LSM program, the other as it was, and what is
    /// said of each is what it runs with.
    #[test]
    fn the_notes_and_the_test_of_moves_are_given_up_each_alone() {
        type Refuse<'a> = &'a dyn Fn(&str, Form, With) -> bool;
        let all = [wanted(true), net_wanted()].concat();
        let run = |refuse: Refuse, not_tried: &[Group]| {
            let built = std::cell::RefCell::new(Vec::new());
            let one = |p: &ProgSpec, form: Form, with: With| {
                built.borrow_mut().push((p.group, with));
                if refuse(p.name, form, with) { Err(format!("{} {form:?}", p.name)) } else { Ok((form, with)) }
            };
            let (each, not_lsm, no_kept) = try_each(all.clone(), true, |g| not_tried.contains(&g).then(|| format!("no maps for {g:?}")), |_| Ok(()), one);
            assert!(built.borrow().iter().all(|(g, with)| (with.kept || *g == Group::Reads) && (!with.noting || *g == Group::Net)), "no other program is built without");
            let (links, failed) = settle(each).expect("the core stands");
            let had = |n: &str| links.iter().find(|(name, _)| *name == n).map(|(_, l)| *l);
            let gone: Vec<&str> = all.iter().map(|p| p.name).filter(|n| had(n).is_none()).collect();
            (["netconn", "readsmove", "readslink"].map(had), gone, failed, not_lsm.iter().map(|(g, _)| *g).collect::<Vec<_>>(), no_kept)
        };
        let conn = |n: &str, w: With| n == "netconn" && w.noting;
        let link = |n: &str, w: With| n == "readslink" && w.kept;
        for (notes, moves) in [(false, false), (true, false), (false, true), (true, true)] {
            let (had, gone, failed, not_lsm, no_kept) = run(&|n, _, w| (notes && conn(n, w)) || (moves && link(n, w)), &[]);
            let reads = Some((Form::Lsm, With { noting: false, kept: !moves }));
            assert_eq!(had, [Some((Form::Lsm, With { noting: !notes, kept: true })), reads, reads], "{notes} {moves}");
            assert_eq!(gone, if notes { vec!["netclose", "netcut"] } else { vec![] }, "{notes} {moves}");
            assert_eq!(failed, if notes { vec![(Group::NetSent, format!("{NOT_NOTED}: netconn Lsm"))] } else { vec![] });
            assert_eq!(no_kept.as_deref(), moves.then_some("readslink Tracing"), "{notes} {moves}");
            assert!(not_lsm.is_empty(), "{not_lsm:?}: each ended as an LSM program");
        }
        // Each in the other form: what is said of a group is of how it ended.
        let (had, _, failed, not_lsm, no_kept) = run(&|n, form, w| form == Form::Lsm && (n == "netclose" || link(n, w)), &[]);
        assert_eq!((had[0], had[1].map(|(f, w)| (f, w.kept))), (Some((Form::Lsm, With { noting: true, kept: true })), Some((Form::Tracing, true))));
        assert_eq!((failed, not_lsm, no_kept), (vec![], vec![Group::NetSent, Group::Reads], None));
        // R-022's group refused without the test too, or not tried: the count
        // goes on, and a move is said to be let through.
        let (had, gone, failed, _, no_kept) = run(&|n, _, _| n == "readslink", &[]);
        assert_eq!((had[0].map(|(_, w)| w.noting), gone, failed.len(), no_kept.is_some()), (Some(true), vec!["readsmove", "readslink"], 1, true));
        let (had, _, failed, _, no_kept) = run(&|n, _, w| conn(n, w), &[Group::Reads]);
        assert_eq!((had[0].map(|(_, w)| w.noting), had[1], had[2], no_kept.as_deref()), (Some(false), None, None, Some("no maps for Reads")));
        assert_eq!(failed.iter().map(|(g, _)| *g).collect::<Vec<_>>(), [Group::Reads, Group::NetSent]);
    }

    /// The count's maps are kept from a run before only where both its programs
    /// ran until now; and its pins are put by its own hold, never where a
    /// failure is the start's. What calls the kernel is read from the source.
    #[test]
    fn the_counts_maps_and_pins_are_its_own() {
        assert_eq!(still_kept(Some(1), |p| ["netclose", "netcut"].contains(&p)), Some(1));
        assert_eq!([still_kept(Some(1), |p| p == "netclose"), still_kept(Some(1), |p| p == "netcut"), still_kept(None, |_| true)], [None; 3]);
        let src = include_str!("load.rs");
        let src = &src[..src.find("\nmod tests {").unwrap()];
        for what in [
            "match super::still_kept(reuse(&sys, &m), |p| sys.get(&pin(\"link\", p)).is_ok()) {",
            "for name in this.made.iter().filter(|n| counts(n)) {",
            "for (name, l) in links.iter().filter(|(n, _)| !super::NET_SENT_PROGS.iter().any(|p| p.name == *n)) {",
            "for name in self.made.iter().filter(|n| !counts(n)) {",
        ] {
            assert_eq!(src.matches(what).count(), 1, "{what}");
        }
    }

    /// What the kernel's skips, the daemon's losses and an ended process say
    /// reaches the count, by the source of what runs only on Linux.
    #[test]
    fn what_the_count_is_told_reaches_it() {
        for (src, what) in [
            (include_str!("run.rs"), "leftovers.pass(std::time::Instant::now(), load::rises(&[], &now).uncounted, || t.notes(), runs)"),
            (include_str!("run.rs"), "self.procs.sent_by_own(&self.from, tag.root_token, self.telling.ns_per_tick)"),
            (include_str!("run.rs"), "        if lost {\n            net.lose_sent();"),
            (include_str!("run.rs"), "Ok(Offered::Full) => tables.lose_sent(),"),
            (include_str!("netrun.rs"), "        pub fn lose_sent(&self) {\n            self.uncounted.add();"),
            (include_str!("netrun.rs"), "            self.uncounted.with(out)\n"),
        ] {
            assert_eq!(src.matches(what).count(), 1, "{what}");
        }
    }

    /// What reads the bytes is there before the programs that give them attach,
    /// and where it cannot be the status says they are not counted: the count's
    /// group is then not tried.
    #[test]
    fn the_count_is_read_before_it_is_kept() {
        let src = include_str!("run.rs");
        let at = |what: &str| {
            assert_eq!(src.matches(what).count(), 1, "{what}");
            src.find(what).unwrap()
        };
        assert!(at("prepared.sent_ring()") < at("prepared.sent_maps = Err(e);") && at("prepared.sent_maps = Err(e);") < at("prepared.attach("));
    }

    /// The exposed program is wanted only with the exposed switch on, in
    /// a group of its own on
    /// `security_socket_listen` beside the listen program, so that a kernel
    /// refusing it runs every other program, the exposed kind's listeners
    /// then marked by the listing alone; its maps, its ring buffer of its own
    /// and its count of listens lost, are made only then, and a map not
    /// made fails its group alone. The tripwire's hold program, on
    /// `security_task_kill`, wanted with the tripwire set to pause alone, in
    /// a group of its own, so a kernel refusing it runs every other.
    #[test]
    fn the_hold_program_is_wanted_with_the_tripwire_paused_alone_in_a_group_of_its_own() {
        assert_eq!(wanted_switched(true, false, Switched::default()), wanted(true), "not paused: as before");
        let on = wanted_switched(false, false, Switched { hold: true, ..Switched::default() });
        let h: Vec<&ProgSpec> = on.iter().filter(|p| p.group == Group::Hold).collect();
        assert_eq!(h.len(), 2);
        assert_eq!((h[0].name, h[0].prog, h[0].target, h[0].lsm), ("holdcont", Prog::HoldCont, Some("security_task_kill"), Some("bpf_lsm_task_kill")));
        assert_eq!((h[1].name, h[1].prog, h[1].target, h[1].lsm), ("holdtrace", Prog::HoldTrace, Some("security_ptrace_access_check"), Some("bpf_lsm_ptrace_access_check")));
        let each: Vec<(ProgSpec, Result<u32, String>)> = on.into_iter().map(|p| (p, if p.group == Group::Hold { Err("refused".to_owned()) } else { Ok(0) })).collect();
        let (kept, failed) = settle(each).expect("the core stands without it");
        assert_eq!(kept.len(), wanted(false).len());
        assert_eq!(failed, vec![(Group::Hold, "refused".to_owned())]);
        assert_eq!(Group::Hold.name(), ::control::protocol::OUTSIDE_HOLD);
        assert!(!GROUPS.contains(&Group::Hold));
        assert!(HOLD_PROG.name.len() <= 15 && HOLD_TRACE_PROG.name.len() <= 15, "within the kernel's names");
    }

    /// R-033's two programs are wanted by their switches alone, each in a
    /// group of its own on the function the hold's program also uses, so a
    /// kernel that refuses one runs every other; a setting makes a program's
    /// verdict, none for off.
    #[test]
    fn the_signal_and_attach_programs_are_wanted_by_their_switches_in_groups_of_their_own() {
        use policy::footholds::Setting;
        let base = wanted(true);
        assert_eq!(wanted_switched(true, false, Switched::default()), base, "no switch: as before");
        let both = wanted_switched(true, false, Switched { signals: true, attach: true, ..Switched::default() });
        assert_eq!(both.len(), base.len() + 2);
        let signals = wanted_switched(false, false, Switched { signals: true, ..Switched::default() });
        let attach = wanted_switched(false, false, Switched { attach: true, ..Switched::default() });
        assert_eq!(signals.iter().filter(|p| p.group == Group::Signals).map(|p| (p.name, p.prog, p.target, p.lsm)).collect::<Vec<_>>(), [("sigdump", Prog::SigDump, Some("security_task_kill"), Some("bpf_lsm_task_kill"))]);
        assert_eq!(attach.iter().filter(|p| p.group == Group::Attach).map(|p| (p.name, p.prog, p.target, p.lsm)).collect::<Vec<_>>(), [("attach", Prog::Attach, Some("security_ptrace_access_check"), Some("bpf_lsm_ptrace_access_check"))]);
        assert!(!signals.iter().any(|p| p.group == Group::Attach) && !attach.iter().any(|p| p.group == Group::Signals), "each alone");
        // A group the kernel refuses is let go whole, the core standing.
        for (on, group) in [(signals, Group::Signals), (attach, Group::Attach)] {
            let each: Vec<(ProgSpec, Result<u32, String>)> = on.into_iter().map(|p| (p, if p.group == group { Err("refused".to_owned()) } else { Ok(0) })).collect();
            let (kept, failed) = settle(each).expect("the core stands without it");
            assert_eq!(kept.len(), wanted(false).len());
            assert_eq!(failed, vec![(group, "refused".to_owned())]);
        }
        assert_eq!((Group::Signals.name(), Group::Attach.name()), (::control::protocol::OUTSIDE_SIGNALS, ::control::protocol::OUTSIDE_ATTACH));
        assert!(!GROUPS.contains(&Group::Signals) && !GROUPS.contains(&Group::Attach), "said apart, by the status's own fields");
        assert!(SIGNALS_PROG.name.len() <= 15 && ATTACH_PROG.name.len() <= 15, "within the kernel's names");
        // A skip of either is told by its group's name.
        assert_eq!(groups_of(&["sigdump"]), [::control::protocol::OUTSIDE_SIGNALS]);
        assert_eq!(groups_of(&["attach", "stream"]), [::control::protocol::OUTSIDE_CORE, ::control::protocol::OUTSIDE_ATTACH]);
        assert_eq!((skip_of("sigdump"), skip_of("attach")), (Skip::Through, Skip::Through), "a skipped run lets a call through");
        // The settings.
        for (setting, observe, want) in [
            (Setting::Off, false, None),
            (Setting::Off, true, None),
            (Setting::Told, false, Some(Verdict::Told)),
            (Setting::Told, true, Some(Verdict::Told)),
            (Setting::Refused, false, Some(Verdict::Refused)),
            (Setting::Refused, true, Some(Verdict::WouldRefuse)),
        ] {
            assert_eq!(reach_verdict(setting, observe), want, "{setting:?} {observe}");
        }
    }

    /// Which program loads and which verdict each reads, over every pair of
    /// settings, in both modes: each program by its own setting alone, the
    /// two made apart in the pairs that differ, so that a plan that read the
    /// one's setting for the other is seen; and with no flags, as the
    /// daemon's configuration gives it, nothing of R-033's loads, so no
    /// `link/sigdump` nor `link/attach` pin is made.
    #[test]
    fn the_plan_loads_each_program_by_its_own_setting_and_none_by_default() {
        use policy::footholds::Setting::{self, Off, Refused, Told};
        let settings = [Off, Told, Refused];
        let want = |s: Setting, observe: bool| match (s, observe) {
            (Off, _) => None,
            (Told, _) => Some(Verdict::Told),
            (Refused, false) => Some(Verdict::Refused),
            (Refused, true) => Some(Verdict::WouldRefuse),
        };
        let mut pairs = 0;
        for observe in [false, true] {
            for signals in settings {
                for attach in settings {
                    pairs += 1;
                    let plan = reach_plan(signals, attach, observe);
                    assert_eq!((plan.signals, plan.attach), (want(signals, observe), want(attach, observe)), "{signals:?} {attach:?} {observe}");
                    for hold in [false, true] {
                        let s = plan.switched(hold);
                        assert_eq!((s.hold, s.signals, s.attach), (hold, signals != Off, attach != Off), "{signals:?} {attach:?}");
                        // The programs wanted are the ones the setting names.
                        let names: Vec<&str> = wanted_switched(false, false, s).iter().filter(|p| matches!(p.group, Group::Signals | Group::Attach)).map(|p| p.name).collect();
                        let mut expect = Vec::new();
                        if signals != Off {
                            expect.push("sigdump");
                        }
                        if attach != Off {
                            expect.push("attach");
                        }
                        assert_eq!(names, expect, "{signals:?} {attach:?}");
                    }
                    // The kernel's numbers: each program reads its own verdict.
                    let mut k = crate::outside::progs::tests::kernel();
                    plan.apply(&mut k);
                    assert_eq!((k.signals, k.attach), (plan.signals.unwrap_or(Verdict::Told), plan.attach.unwrap_or(Verdict::Told)), "{signals:?} {attach:?} {observe}");
                }
            }
        }
        assert_eq!(pairs, 18);
        // The pairs that differ, each side said.
        let mut k = crate::outside::progs::tests::kernel();
        reach_plan(Told, Refused, false).apply(&mut k);
        assert_eq!((k.signals, k.attach), (Verdict::Told, Verdict::Refused));
        reach_plan(Refused, Told, false).apply(&mut k);
        assert_eq!((k.signals, k.attach), (Verdict::Refused, Verdict::Told));
        // With no flags, nothing of R-033's loads: the plan of the
        // configuration's own defaults wants neither program.
        let c = match crate::config::parse_args(["--enforce", "--default-roots"].map(std::ffi::OsString::from)) {
            Ok(crate::config::Command::Run(c)) => *c,
            other => panic!("expected a config, got {other:?}"),
        };
        for observe in [false, true] {
            let plan = reach_plan(c.signals, c.attach, observe);
            assert_eq!((plan.signals, plan.attach), (None, None));
            assert!(!wanted_switched(true, false, plan.switched(false)).iter().any(|p| matches!(p.group, Group::Signals | Group::Attach)));
            assert_eq!(wanted_switched(true, false, plan.switched(false)), wanted(true), "as without R-033's programs");
        }
    }

    /// R-008's programs for Guard's own files and programs are wanted by their
    /// switches alone, the five of the files in one group and the one for a
    /// signal in another, each on functions the place programs, R-014's count
    /// and the tripwire's hold are on too, attached after them so that they
    /// run before; a kernel that refuses one group runs every other, the place
    /// programs among them; a setting makes a program's verdict, none for
    /// off, each by its own.
    #[test]
    fn the_guard_programs_are_wanted_by_their_switches_in_groups_of_their_own() {
        use policy::footholds::Setting::{Off, Refused, Told};
        let base = wanted(true);
        assert_eq!(wanted_switched(true, false, Switched::default()), base, "no switch: as before");
        let files = wanted_switched(false, false, Switched { guard_files: true, ..Switched::default() });
        let signals = wanted_switched(false, false, Switched { guard_signals: true, ..Switched::default() });
        let shown = |on: &[ProgSpec], group| on.iter().filter(|p| p.group == group).map(|p| (p.name, p.target, p.lsm)).collect::<Vec<_>>();
        assert_eq!(
            shown(&files, Group::Guard),
            [
                ("gunlink", Some("security_inode_unlink"), Some("bpf_lsm_inode_unlink")),
                ("grmdir", Some("security_inode_rmdir"), Some("bpf_lsm_inode_rmdir")),
                ("grename", Some("security_inode_rename"), Some("bpf_lsm_inode_rename")),
                ("gsetattr", Some("security_inode_setattr"), Some("bpf_lsm_inode_setattr")),
                ("ggone", Some("security_inode_free"), Some("bpf_lsm_inode_free_security")),
            ]
        );
        assert_eq!(shown(&signals, Group::GuardSignals), [("gsig", Some("security_task_kill"), Some("bpf_lsm_task_kill"))]);
        assert!(shown(&files, Group::GuardSignals).is_empty() && shown(&signals, Group::Guard).is_empty(), "each alone");
        assert_eq!(files.len(), wanted(false).len() + 5);
        assert_eq!(signals.len(), wanted(false).len() + 1);
        // Attached after every program on a function they share, so run before.
        let both = wanted_switched(true, true, Switched { hold: true, signals: true, attach: true, guard_files: true, guard_signals: true, exec_by_fd: false, hidden_attributes: false, devices: false, module_loads: false });
        let at = |name: &str| both.iter().position(|p| p.name == name).expect(name);
        for (guard, others) in [
            ("gunlink", &["unlink", "bulkrm"][..]),
            ("grmdir", &["rmdir"]),
            ("grename", &["rename", "readsmove", "bulkmv"]),
            ("gsig", &["holdcont", "sigdump"]),
        ] {
            for other in others {
                assert_eq!(both[at(guard)].target, both[at(other)].target, "{guard} and {other} share a function");
                assert!(at(guard) > at(other), "{guard} attached after {other}, so it runs first");
            }
        }
        // A group the kernel refuses is let go whole, the core and the place
        // programs standing, and the other guard group too.
        for (on, group) in [(wanted_switched(true, false, Switched { guard_files: true, guard_signals: true, ..Switched::default() }), Group::Guard), (wanted_switched(true, false, Switched { guard_files: true, guard_signals: true, ..Switched::default() }), Group::GuardSignals)] {
            let each: Vec<(ProgSpec, Result<u32, String>)> = on.into_iter().map(|p| (p, if p.group == group { Err("refused".to_owned()) } else { Ok(0) })).collect();
            let (kept, failed) = settle(each).expect("the core stands without it");
            assert_eq!(failed, vec![(group, "refused".to_owned())]);
            for name in ["unlink", "rename", "rmdir", "gone", "made", "stream", "holdcont"].into_iter().take(6) {
                assert!(kept.iter().any(|(n, _)| *n == name), "{name} kept");
            }
            let other = if group == Group::Guard { "gsig" } else { "gunlink" };
            assert!(kept.iter().any(|(n, _)| *n == other), "the other guard group runs: {other}");
            assert!(!kept.iter().any(|(n, _)| ["gunlink", "grmdir", "grename", "gsetattr", "ggone", "gsig"].contains(n) && GUARD_PROGS.iter().chain([&GSIG_PROG]).any(|p| p.name == *n && p.group == group)), "the group is let go whole");
        }
        // Tried again whole as tracing programs where the kernel will not take
        // one as an LSM program.
        let cut = "no hook".to_owned();
        let each: Vec<(ProgSpec, Form, Result<(), String>)> = vec![(GUARD_PROGS[3], Form::Lsm, Err(cut.clone())), (GUARD_PROGS[0], Form::Lsm, Ok(())), (GSIG_PROG, Form::Lsm, Ok(()))];
        assert_eq!(to_retry(&each), vec![(Group::Guard, cut)], "the files' group alone, with the reason");
        assert_eq!((Group::Guard.name(), Group::GuardSignals.name()), (::control::protocol::OUTSIDE_GUARD, ::control::protocol::OUTSIDE_GUARD_SIGNALS));
        assert_ne!(Group::Guard.name(), Group::GuardSignals.name());
        assert!(!GROUPS.contains(&Group::Guard) && !GROUPS.contains(&Group::GuardSignals), "said apart, by the status's own fields");
        for p in GUARD_PROGS.iter().chain([&GSIG_PROG]) {
            assert!(format!("guard_{}", p.name).len() < 16 && p.name.bytes().all(|b| b.is_ascii_lowercase()), "{}", p.name);
            let function = p.target.expect("a function").trim_start_matches("security_");
            let hook = if function == "inode_free" { "bpf_lsm_inode_free_security".to_owned() } else { format!("bpf_lsm_{function}") };
            assert_eq!(p.lsm, Some(hook.as_str()), "{}: its hook is its function's", p.name);
        }
        // A skip of a program lets a call through, but for the free's, which
        // leaves an entry past its inode.
        assert_eq!(groups_of(&["gsig"]), [::control::protocol::OUTSIDE_GUARD_SIGNALS]);
        assert_eq!(groups_of(&["gunlink", "stream"]), [::control::protocol::OUTSIDE_CORE, ::control::protocol::OUTSIDE_GUARD]);
        for name in ["gunlink", "grmdir", "grename", "gsetattr", "gsig"] {
            assert_eq!(skip_of(name), Skip::Through, "{name}: a skipped run lets a call through");
        }
        assert_eq!(skip_of("ggone"), Skip::Stricter, "a skipped free leaves an entry, which only refuses more");
        // The map is the daemon's alone to write, a device and inode to bits.
        let map = MAPS.iter().find(|m| m.name == "gfiles").expect("the guard map");
        assert_eq!((map.kind, map.key, map.value, map.max), ("BPF_MAP_TYPE_HASH", 16, 4, crate::outside::progs::GFILES_MAX as u32));
        assert!(!BULK_MAPS.contains(&"gfiles") && !EXPOSED_MAPS.iter().any(|m| m.name == "gfiles") && !NET_MAPS.iter().any(|m| m.name == "gfiles"), "always made, with the others");
        // A program reads the verdict its setting makes, none for off.
        for (setting, observe, want) in [
            (Off, false, None),
            (Told, true, Some(Verdict::Told)),
            (Refused, false, Some(Verdict::Refused)),
            (Refused, true, Some(Verdict::WouldRefuse)),
        ] {
            assert_eq!(reach_verdict(setting, observe), want, "{setting:?} {observe}");
        }
    }

    /// Which of R-008's programs load and which verdict each reads, over every
    /// pair of settings, in both modes: each program by its own setting alone,
    /// the two made apart in the pairs that differ; R-033's and the hold's
    /// kept; and with no flags, as the daemon's configuration gives it, neither
    /// loads, so no `link/gunlink` nor `link/gsig` pin is made.
    #[test]
    fn the_guard_plan_loads_each_program_by_its_own_setting_and_none_by_default() {
        use policy::footholds::Setting::{self, Off, Refused, Told};
        let want = |s: Setting, observe: bool| match (s, observe) {
            (Off, _) => None,
            (Told, _) => Some(Verdict::Told),
            (Refused, false) => Some(Verdict::Refused),
            (Refused, true) => Some(Verdict::WouldRefuse),
        };
        for observe in [false, true] {
            for files in [Off, Told, Refused] {
                for sig in [Off, Told, Refused] {
                    let plan = guard_plan(files, sig, observe);
                    assert_eq!((plan.files, plan.signals), (want(files, observe), want(sig, observe)));
                    let s = plan.switched(Switched { hold: true, signals: true, ..Switched::default() });
                    assert_eq!((s.hold, s.signals, s.attach, s.guard_files, s.guard_signals), (true, true, false, files != Off, sig != Off), "R-033's and the hold's are kept");
                    let mut k = crate::outside::progs::tests::kernel();
                    plan.apply(&mut k);
                    assert_eq!((k.guard_files, k.guard_signals), (plan.files.unwrap_or(Verdict::Told), plan.signals.unwrap_or(Verdict::Told)));
                    let names: Vec<&str> = wanted_switched(false, false, plan.switched(Switched::default())).iter().filter(|p| matches!(p.group, Group::Guard | Group::GuardSignals)).map(|p| p.name).collect();
                    assert_eq!(names.len(), 5 * usize::from(files != Off) + usize::from(sig != Off), "{files:?} {sig:?}");
                }
            }
        }
        // The pairs that differ, each side said.
        let mut k = crate::outside::progs::tests::kernel();
        guard_plan(Told, Refused, false).apply(&mut k);
        assert_eq!((k.guard_files, k.guard_signals), (Verdict::Told, Verdict::Refused));
        guard_plan(Refused, Told, false).apply(&mut k);
        assert_eq!((k.guard_files, k.guard_signals), (Verdict::Refused, Verdict::Told));
        // Off by default: the configuration's own defaults want neither group.
        let c = match crate::config::parse_args(["--enforce", "--default-roots"].map(std::ffi::OsString::from)) {
            Ok(crate::config::Command::Run(c)) => *c,
            other => panic!("expected a config, got {other:?}"),
        };
        for observe in [false, true] {
            let plan = guard_plan(c.guard_files, c.guard_signals, observe);
            assert_eq!((plan.files, plan.signals), (None, None));
            assert_eq!(wanted_switched(true, false, plan.switched(Switched::default())), wanted(true), "as without R-008's programs");
        }
    }

    /// The Linux-only lines that carry R-008's settings into the programs,
    /// hold Guard's own places and say them at the start, which no host build
    /// compiles, are held by their source: the plan made from the two
    /// settings, its verdicts put in the kernel's numbers, its groups loaded,
    /// the places held before the programs attach and again every pass, let go
    /// where neither group runs, and the lines and the status said once each.
    #[test]
    fn the_starts_call_sites_carry_the_guard_plan_and_hold_the_places() {
        let run = include_str!("run.rs");
        for want in [
            "load::guard_plan(config.guard_files, config.guard_signals, config.mode == Mode::Observe)",
            "guard.apply(&mut prepared.kernel)",
            "guard.switched(reach.switched(hold))",
            "super::keep::GuardHolds::new(Arc::clone(&prepared.sys), &prepared.maps, &config.test_guard_places)",
            "if !guard_on {\n        guard_holds = None;\n    }",
            "    if let Some(h) = &mut guard_holds {\n        for e in h.sync() {\n            log.warning(format!(\"{GUARD_NOT_HELD}: {e}\"));",
            "if let Some(h) = &mut guard_holds {\n                        for e in h.sync() {",
            "guard_held,\n        guard_known,",
            "pub fn with_guard(mut self, guard: GuardKnown) -> Telling",
        ] {
            assert_eq!(run.matches(want).count(), 1, "{want}");
        }
        // The holds take an entry away before the descriptor that held its
        // inode is let go, and make each hold through the one function.
        let keep = include_str!("keep.rs");
        let stale = keep.find("places::guard_stale(&keys, &survey.places)").expect("the entries no longer wanted");
        let dropped = keep.find("drop(left);").expect("the descriptors let go");
        assert!(stale < dropped, "an entry is taken away before its descriptor is let go");
        assert_eq!(keep.matches("places::guard_hold(").count(), 1);
        assert!(keep.contains("let (held, left) = (made.held, made.left);"), "what is wanted no more is kept until its entry is gone");
        assert!(keep.contains("std::mem::take(&mut self.held)"), "what is held is handed to the pass");
        // The first pass is made before the programs attach.
        assert!(run.find("GuardHolds::new").unwrap() < run.find("prepared.attach(").unwrap());
        assert!(!run.contains("kernel.guard_files =") && !run.contains("kernel.guard_signals ="), "the start chooses nothing");
        let daemon = include_str!("../daemon.rs");
        for want in [
            "report::guard_status(&mut status, config.guard_files, config.guard_signals, &failed)",
            "crate::outside::tell::guard_started(config.guard_files, config.guard_signals, &failed, config.mode == Mode::Observe)",
            ".with_guard(r.guard_known)",
            "match &r.guard_held {",
        ] {
            assert_eq!(daemon.matches(want).count(), 1, "{want}");
        }
        assert!(!daemon.contains("status.guard_files =") && !daemon.contains("status.guard_signals ="), "the status's fields are set by the one function");
    }

    /// The daemon's start carries the plan over and chooses nothing: the
    /// Linux-only lines that make the plan, put its verdicts in the kernel's
    /// numbers and load the programs it names, and the ones that say the
    /// settings in the status, are held by their source, which no host build
    /// compiles. The status and the start's lines are pure functions held by
    /// their own tests.
    #[test]
    fn the_starts_call_sites_carry_the_plan_and_choose_nothing() {
        let run = include_str!("run.rs");
        for want in [
            "load::reach_plan(config.signals, config.attach, config.mode == Mode::Observe)",
            "reach.apply(&mut prepared.kernel)",
            "reach.switched(hold)",
        ] {
            assert_eq!(run.matches(want).count(), 1, "{want}");
        }
        // No verdict or flag of R-033's chosen at the start's own lines.
        assert!(!run.contains("kernel.signals =") && !run.contains("kernel.attach =") && !run.contains("Switched {"), "the start chooses nothing");
        let daemon = include_str!("../daemon.rs");
        for want in [
            "report::reach_status(&mut status, config.signals, config.attach, &failed)",
            "crate::outside::tell::reach_started(config.signals, config.attach, &failed, config.mode == Mode::Observe)",
        ] {
            assert_eq!(daemon.matches(want).count(), 1, "{want}");
        }
        assert!(!daemon.contains("status.signals =") && !daemon.contains("status.attach ="), "the status's fields are set by the one function");
    }

    /// The Linux-only telling of R-008's records, which no host build
    /// compiles, is held by its source: a record of a change of one of
    /// Guard's own files or a signal to one of its programs goes to its own
    /// teller, a removal or renaming of one is named by the survey of Guard's
    /// own places and never by the sockets', under R-008 whatever the names it
    /// is given, and the place cache is not asked for it.
    #[test]
    fn the_telling_dispatches_guards_records_and_names_its_places_by_their_own_survey() {
        let run = include_str!("run.rs");
        for want in [
            "if let record::Target::Guard { dev, ino, .. } = e.target {\n            return self.tell_guard(e, dev, ino,",
            "let ours = e.rule == progs::R_GUARD;",
            "let known = held.or_else(|| if ours { None } else { self.places.get(dev, ino, now) });",
            "// A told line once a minute for each session and place, as R-033's.\n        if e.verdict != Verdict::Told || self.limiter.allow(&session, &String::from_utf8_lossy(&path), now) {\n            let (full, plain) = tell::place_lines(",
            "_ if ours => progs::R_GUARD,",
            "| record::Target::Guard { .. }",
        ] {
            assert_eq!(run.matches(want).count(), 1, "{want}");
        }
        let teller = &run[run.find("fn tell_guard(").expect("the teller")..];
        let teller = &teller[..teller.find("\n    /// Tell R-014's record").expect("its end")];
        for want in [
            "tell::guard_reason(e)",
            "tell::guard_record(e, &path, reached)",
            "tell::guard_lines(e, &path, &read, tag.as_ref(), &exe)",
            "e.verdict != Verdict::Told",
            "self.limiter.record(",
            "e.verdict != Verdict::Told || self.limiter.allow(&session, &String::from_utf8_lossy(&path), now)",
        ] {
            assert!(teller.contains(want), "{want}");
        }
    }

    /// The Linux-only lines that carry `--root-sockets` into the programs and
    /// say it at the start, which no host build compiles, are held by their
    /// source: the branch is built for the setting's answer, the refusal of
    /// every session set from its own, and the line said once.
    #[test]
    fn the_starts_call_sites_carry_the_root_sockets_setting() {
        let run = include_str!("run.rs");
        for want in ["let root_sockets = crate::exposed::root_sockets(config);", "prepared.kernel.root_all = crate::exposed::root_all(config);"] {
            assert_eq!(run.matches(want).count(), 1, "{want}");
        }
        assert!(run.contains("config.exposed.on(), root_sockets, net_conf)"), "the branch is built for the setting's answer");
        let daemon = include_str!("../daemon.rs");
        assert_eq!(daemon.matches("crate::exposed::root_sockets_line(&config, telling.is_some())").count(), 1);
        assert_eq!(daemon.matches("report::root_sockets_status(&mut status, config.root_sockets)").count(), 1, "the status says the setting");
    }

    /// What R-102's two settings make of its one program: it loads where
    /// either class is judged and not where both are off, reads each class's
    /// verdict as R-033's programs read theirs, a would-be refusal in observe
    /// mode, is in a group of its own named `devices`, apart from the status's
    /// own rows, and sits on `security_file_open` beside R-029's.
    #[test]
    fn the_device_program_loads_by_its_two_settings_in_a_group_of_its_own() {
        use policy::footholds::Setting::{Off, Refused, Told};
        let plan = device_plan;
        assert_eq!(plan(Told, Refused, false), DevicePlan { capture: Some(Verdict::Told), raw: Some(Verdict::Refused) });
        assert_eq!(plan(Told, Refused, true), DevicePlan { capture: Some(Verdict::Told), raw: Some(Verdict::WouldRefuse) });
        assert_eq!(plan(Refused, Told, false), DevicePlan { capture: Some(Verdict::Refused), raw: Some(Verdict::Told) });
        assert_eq!(plan(Off, Refused, false), DevicePlan { capture: None, raw: Some(Verdict::Refused) });
        assert_eq!(plan(Off, Off, false), DevicePlan { capture: None, raw: None });
        for (c, r, loads) in [(Told, Refused, true), (Off, Refused, true), (Refused, Off, true), (Off, Told, true), (Off, Off, false)] {
            let names: Vec<&str> = wanted_switched(true, false, plan(c, r, false).switched(Switched::default())).iter().map(|p| p.name).collect();
            assert_eq!(names.contains(&"devopen"), loads, "{c:?} {r:?}");
            assert!(names.contains(&"procopen"), "R-029's program is there either way");
        }
        let mut k = crate::outside::progs::tests::kernel();
        plan(Off, Told, false).apply(&mut k);
        assert_eq!((k.device_capture, k.device_raw), (None, Some(Verdict::Told)));
        assert_eq!(DEV_PROG.group, Group::Devices);
        assert_eq!((DEV_PROG.target, DEV_PROG.lsm, DEV_PROG.attach), (Some("security_file_open"), Some("bpf_lsm_file_open"), "BPF_MODIFY_RETURN"));
        assert_eq!(PROGS.iter().find(|p| p.name == "procopen").map(|p| (p.target, p.lsm)), Some((DEV_PROG.target, DEV_PROG.lsm)), "beside R-029's, on the same hook");
        assert_eq!(Group::Devices.name(), ::control::protocol::OUTSIDE_DEVICES);
        assert!(!GROUPS.contains(&Group::Devices), "said apart, by the status's own fields");
        assert!(every_program().iter().any(|p| p.name == "devopen"));
        let alone = wanted_switched(true, false, Switched { devices: true, ..Switched::default() });
        assert_eq!(alone.len(), wanted(true).len() + 1, "no other program comes with it");
    }

    /// The lines that carry R-102's settings into the programs and say them,
    /// which no host build compiles, are held by their source: the plan, its
    /// settings applied and its switch, the two starts' status, and the
    /// worker's telling of a device record.
    #[test]
    fn the_starts_call_sites_carry_the_device_settings() {
        let run = include_str!("run.rs");
        for want in [
            "let devices = load::device_plan(config.device_capture, config.device_raw, config.mode == Mode::Observe);",
            "devices.apply(&mut prepared.kernel);",
            "prepared.kernel.dev_raw_majors = load::raw_majors_now();",
            "devices.switched(trace.switched(evade.switched(guard.switched(reach.switched(hold)))))",
            "if let record::Target::Device { .. } = e.target {\n            return self.tell_device(",
        ] {
            assert_eq!(run.matches(want).count(), 1, "{want}");
        }
        let daemon = include_str!("../daemon.rs");
        assert_eq!(daemon.matches("report::devices_status(&mut status, config.device_capture, config.device_raw,").count(), 2, "the start that loaded the programs and the one that did not");
    }

    /// A program the verifier cut down is found, and not attached: the dumping
    /// signal program left with 12 instructions, as Linux 7.0.0-44 left one of
    /// 371 whose gate it decided, where every other program the kernel loaded came out longer than it
    /// went in, from 8 per cent to twice as long. What the verifier removes
    /// legitimately, the jumps it decides, is allowed for, and one instruction
    /// more is not.
    #[test]
    fn a_program_the_verifier_cut_down_is_found() {
        let (k, f) = (crate::outside::progs::tests::kernel(), crate::outside::progs::tests::fds());
        let task = k.helper.get_current_task_btf;
        let code = crate::outside::progs::build(Prog::SigDump, &k, &f).expect("assembled");
        let (len, margin) = (code.len(), removable(&code, task));
        let bytes = |n: usize| (n * 8) as u64;
        assert!(margin < len / 10, "{margin} of {len}");
        assert!(gutted(&code, task, bytes(12)), "12 instructions, as a kernel left one");
        assert!(!gutted(&code, task, bytes(len)) && !gutted(&code, task, bytes(len + len / 2)) && !gutted(&code, task, bytes(len * 2)), "as long as it went in, or longer");
        assert!(!gutted(&code, task, bytes(len - margin)), "the jumps it can decide, taken out");
        assert!(gutted(&code, task, bytes(len - margin - 1)), "one instruction more than that");
        assert!(!gutted(&[], task, 0), "no program");
        // A program cut to a half is found, in each of R-033's, R-008's, R-046's, R-047's and R-102's.
        for name in ["sigdump", "attach", "gunlink", "grmdir", "grename", "gsetattr", "gsig", "fdexec", "xattr", "modreq", "devopen"] {
            let spec = every_program().into_iter().find(|p| p.name == name).expect(name);
            let code = crate::outside::progs::build(spec.prog, &k, &f).expect("assembled");
            assert!(gutted(&code, task, bytes(code.len() / 2)), "{name} cut to a half");
        }
        // The margin is what the verifier decides, and not every jump: a
        // program of jumps nothing decides has none.
        let plain = [Insn { code: 0x15, dst: 1, src: 0, off: 1, imm: 7 }, Insn { code: 0xb7, dst: 0, src: 0, off: 0, imm: 0 }, Insn { code: 0x95, dst: 0, src: 0, off: 0, imm: 0 }];
        assert_eq!(removable(&plain, task), 0);
        assert!(gutted(&plain, task, bytes(2)) && !gutted(&plain, task, bytes(3)));
    }

    /// The margin for what the verifier removes is no wide share of any
    /// program: of the programs of a hundred instructions or more, the
    /// greatest share the tests of a pointer for NULL and the no-ops are of one
    /// is what the constant names, so a program cut by more than that and what
    /// the verifier adds back is found. Of the 69 programs in both forms.
    #[test]
    fn the_margin_for_what_the_verifier_removes_is_a_small_share_of_each_program() {
        let (mut k, f) = (crate::outside::progs::tests::kernel(), crate::outside::progs::tests::fds());
        let task = k.helper.get_current_task_btf;
        let mut most = 0;
        for spec in every_program() {
            for lsm in [true, false] {
                k.lsm_form = lsm;
                let code = crate::outside::progs::build(spec.prog, &k, &f).expect("assembled");
                if code.len() >= 100 {
                    most = most.max(removable(&code, task) * 1000 / code.len());
                }
            }
        }
        assert_eq!(most, MARGIN_PER_THOUSAND_MOST, "per thousand instructions");
    }

    /// The greatest margin, per thousand instructions, of a program of a
    /// hundred or more, over the programs loaded.
    const MARGIN_PER_THOUSAND_MOST: usize = 79;

    /// What the margin is for each of the 69 programs, small ones too, in both
    /// forms: every one is kept whole at its submitted length less its margin
    /// and found cut one instruction below that; none has a margin as long as
    /// itself; and the programs whose margin is a wider share than the most
    /// of those of a hundred or more are the three named, small ones, with the
    /// instructions each is allowed to lose.
    #[test]
    fn the_margin_is_held_for_every_program_and_the_small_ones_are_named() {
        let (mut k, f) = (crate::outside::progs::tests::kernel(), crate::outside::progs::tests::fds());
        let task = k.helper.get_current_task_btf;
        let bytes = |n: usize| (n * 8) as u64;
        let mut wide = std::collections::BTreeSet::new();
        let mut programs = 0;
        for spec in every_program() {
            for lsm in [true, false] {
                k.lsm_form = lsm;
                let code = crate::outside::progs::build(spec.prog, &k, &f).expect("assembled");
                let margin = removable(&code, task);
                assert!(margin < code.len(), "{}: a margin as long as the program", spec.name);
                assert!(!gutted(&code, task, bytes(code.len() - margin)), "{}: kept whole at its length less its margin", spec.name);
                assert!(gutted(&code, task, bytes(code.len() - margin - 1)), "{}: found cut one below", spec.name);
                if margin * 1000 / code.len() > MARGIN_PER_THOUSAND_MOST {
                    wide.insert((spec.name, margin, code.len()));
                }
            }
            programs += 1;
        }
        assert_eq!(programs, 69);
        assert_eq!(wide.into_iter().collect::<Vec<_>>(), [("exited", 2, 16), ("holdcont", 2, 25), ("holdtrace", 2, 24)]);
    }

    /// The programs as the daemon builds them for `--root-sockets scripts` and
    /// `all` carry a branch that refuses the sockets as good as root, which
    /// the default build lacks, in the three that read a socket's name, and
    /// every other program is built as before. Each of the three, in both
    /// forms, is held to the tests the default build is: no test of a trusted
    /// pointer for NULL, taken as the verifier decides it, makes any other
    /// instruction unreachable, and none is a test for not NULL; the margin is
    /// shorter than the program and a share no wider than the widest of the
    /// default build's of a hundred instructions or more; and the program is
    /// kept whole at its length less its margin and found cut one below.
    #[test]
    fn the_programs_built_for_each_root_sockets_setting_are_held_to_the_structural_tests() {
        use crate::outside::vm;
        use std::collections::HashMap;
        const READ_A_NAME: [&str; 3] = ["stream", "recvnamed", "sendnamed"];
        let f = crate::outside::progs::tests::fds();
        let bytes = |n: usize| (n * 8) as u64;
        let build_for = |root_sockets: bool, root_all: bool, lsm: bool, prog| {
            let mut k = crate::outside::progs::tests::kernel();
            (k.root_sockets, k.root_all, k.lsm_form) = (root_sockets, root_all, lsm);
            let task = k.helper.get_current_task_btf;
            (crate::outside::progs::build(prog, &k, &f).expect("assembled"), task)
        };
        let mut lengths = std::collections::BTreeMap::new();
        for spec in every_program() {
            for lsm in [true, false] {
                let (default, _) = build_for(false, false, lsm, spec.prog);
                for (setting, root_sockets, root_all) in [("default", false, false), ("scripts", true, false), ("all", true, true), ("all alone", false, true)] {
                    let (code, task) = build_for(root_sockets, root_all, lsm, spec.prog);
                    lengths.insert((setting, spec.name, lsm), code.len());
                    if !READ_A_NAME.contains(&spec.name) {
                        assert_eq!(code, default, "{setting}: {} is not one that reads a socket's name", spec.name);
                        continue;
                    }
                    let found = crate::outside::decided::null_tests(&code, task);
                    let base = vm::unreachable(&code).len();
                    let removing: Vec<(usize, usize)> =
                        found.iter().filter_map(|&(pc, jumps)| Some((pc, vm::unreachable_given(&code, &HashMap::from([(pc, jumps)])).len() - base)).filter(|r| r.1 > 0)).collect();
                    let together = vm::unreachable_given(&code, &found.iter().copied().collect()).len() - base;
                    assert_eq!((removing, together), (Vec::new(), 0), "{setting}: {} (LSM form {lsm}): a test of a trusted pointer for NULL decides what runs", spec.name);
                    assert!(found.iter().all(|&(_, jumps)| !jumps), "{setting}: {} (LSM form {lsm}): a test for not NULL", spec.name);
                    let margin = removable(&code, task);
                    assert!(margin < code.len(), "{setting}: {}: a margin as long as the program", spec.name);
                    if code.len() >= 100 {
                        assert!(margin * 1000 / code.len() <= MARGIN_PER_THOUSAND_MOST, "{setting}: {}: a margin of {margin} in {}", spec.name, code.len());
                    }
                    assert!(!gutted(&code, task, bytes(code.len() - margin)), "{setting}: {}: kept whole at its length less its margin", spec.name);
                    assert!(gutted(&code, task, bytes(code.len() - margin - 1)), "{setting}: {}: found cut one below", spec.name);
                }
            }
        }
        // The branch makes each of the three longer, and the refusal alone,
        // which `all` has in place of the read of the flag, shorter than it.
        for name in READ_A_NAME {
            for lsm in [true, false] {
                let len = |setting| lengths[&(setting, name, lsm)];
                assert!(len("scripts") > len("default"), "{name}: the branch is built");
                assert!(len("all") < len("scripts"), "{name}: the refusal alone is shorter than the read of the flag");
                assert_eq!(len("all alone"), len("all"), "{name}: the refusal needs no other setting");
            }
        }
    }

    /// The jumps to nowhere a program holds are in its margin, as the tests of
    /// a pointer for NULL are: each is an instruction the verifier removes.
    #[test]
    fn a_jump_to_nowhere_and_a_test_of_a_pointer_are_each_in_the_margin() {
        let jump = |off: i16| Insn { code: 0x05, dst: 0, src: 0, off, imm: 0 };
        let exit = Insn { code: 0x95, dst: 0, src: 0, off: 0, imm: 0 };
        let zero = Insn { code: 0xb7, dst: 0, src: 0, off: 0, imm: 0 };
        let task = 158;
        let nops = [zero, jump(0), jump(0), zero, exit];
        assert_eq!(removable(&nops, task), 2);
        assert!(!gutted(&nops, task, 3 * 8) && gutted(&nops, task, 2 * 8), "two no-ops may go and no more");
        // A jump that goes somewhere is no margin.
        let skip = [zero, jump(1), zero, exit];
        assert_eq!(removable(&skip, task), 0);
        // A test of a trusted pointer for NULL and a no-op, together.
        let call = Insn { code: 0x85, dst: 0, src: 0, off: 0, imm: task };
        let test = Insn { code: 0x55, dst: 0, src: 0, off: 1, imm: 0 };
        let both = [call, test, zero, jump(0), exit];
        assert_eq!(removable(&both, task), 2, "the test of the current task for NULL and the no-op");
        assert!(!gutted(&both, task, 3 * 8) && gutted(&both, task, 2 * 8));
    }

    /// A program is vetted on its length: whole, cut down, or one whose length
    /// could not be read, which is not shown whole and so is not attached.
    #[test]
    fn a_loaded_program_is_vetted_on_what_the_kernel_keeps_of_it() {
        let (k, f) = (crate::outside::progs::tests::kernel(), crate::outside::progs::tests::fds());
        let task = k.helper.get_current_task_btf;
        let code = crate::outside::progs::build(Prog::SigDump, &k, &f).expect("assembled");
        let bytes = |n: usize| (n * 8) as u64;
        assert_eq!(vet_loaded("sigdump", &code, task, Ok(bytes(code.len() + 54))), Ok(()));
        let cut = vet_loaded("sigdump", &code, task, Ok(bytes(12))).expect_err("cut down");
        assert_eq!(cut, gutted_said("sigdump", code.len(), bytes(12)));
        assert!(cut.contains(&format!("cut the program sigdump from {} instructions to 12", code.len())) && cut.ends_with("so it is not attached"), "{cut}");
        let unread = vet_loaded("sigdump", &code, task, Err("EBADF".to_owned())).expect_err("not read");
        assert!(unread.contains("cannot read the length of the loaded program sigdump") && unread.contains("EBADF"), "{unread}");
    }

    /// What the group makes of a program the verifier cut down: in LSM form its
    /// group is tried again as tracing programs, said; one cut down in that
    /// form too is let go, with both reasons, and the rest run; a core program
    /// ends the start; one kept whole runs. The loader's own seam calls the
    /// vetting between the load and the link, and nothing else: its Linux-only
    /// source is read, whole, so that nothing is put in between, around or
    /// instead.
    #[test]
    fn a_program_cut_down_in_either_form_costs_its_group_and_a_core_program_the_start() {
        let (k, f) = (crate::outside::progs::tests::kernel(), crate::outside::progs::tests::fds());
        let code = crate::outside::progs::build(Prog::SigDump, &k, &f).expect("assembled");
        let cut = vet_loaded("sigdump", &code, k.helper.get_current_task_btf, Ok(96)).expect_err("cut down");
        let each: Vec<(ProgSpec, Form, Result<(), String>)> = vec![(SIGNALS_PROG, Form::Lsm, Err(cut.clone())), (HOLD_PROG, Form::Lsm, Ok(()))];
        assert_eq!(to_retry(&each), vec![(Group::Signals, cut.clone())], "tried again as a tracing program, with the reason");
        let (kept, failed) = settle(vec![(SIGNALS_PROG, Err::<(), String>(cut.clone())), (HOLD_PROG, Ok(()))]).expect("not the core");
        assert_eq!((kept.len(), failed.clone()), (1, vec![(Group::Signals, cut.clone())]), "the other group runs");
        let (not_lsm, failed) = after_retry(to_retry(&each), failed);
        assert!(not_lsm.is_empty() && failed.len() == 1 && failed[0].1.starts_with(&cut) && failed[0].1.contains("and as BPF LSM programs: ") && failed[0].1.ends_with(&cut), "{failed:?}");
        let (kept, failed) = settle(vec![(SIGNALS_PROG, Ok::<(), String>(()))]).expect("whole");
        assert_eq!((kept.len(), failed.len()), (1, 0), "kept whole it runs");
        let core = every_program().into_iter().find(|p| p.group == Group::Core).expect("a core program");
        assert_eq!(settle(vec![(core, Err::<(), String>(cut.clone()))]).err(), Some(cut), "a core program cut down ends the start");
        let src = include_str!("load.rs");
        let one = &src[src.find("fn one(&self, p: &ProgSpec").expect("one")..];
        let from = one.find("let prog = self.sys.prog_load(").expect("the load");
        let to = one.find("let link = match target {").expect("the link");
        let between: Vec<&str> = one[from..to].lines().skip(1).map(str::trim).filter(|l| !l.is_empty()).collect();
        assert_eq!(
            between,
            [
                "// Before it is attached: a program the verifier gutted does",
                "// nothing of what it was written for, and would be said to.",
                "super::vet_loaded(p.name, &insns, kernel.helper.get_current_task_btf, self.sys.prog_len(prog.as_fd()).map_err(|e| e.to_string()))?;",
            ]
        );
    }

    #[test]
    fn the_exposed_program_is_wanted_with_its_switch_alone_in_a_group_of_its_own() {
        assert!(!wanted_with(true, false).iter().any(|p| p.group == Group::Exposed), "off: as before");
        assert_eq!(wanted_with(true, false), wanted(true));
        let on = wanted_with(false, true);
        let e: Vec<&ProgSpec> = on.iter().filter(|p| p.group == Group::Exposed).collect();
        assert_eq!(e.len(), 1);
        assert_eq!((e[0].name, e[0].prog, e[0].target, e[0].lsm), ("exposed", Prog::Exposed, Some("security_socket_listen"), Some("bpf_lsm_socket_listen")));
        assert_eq!(on.len(), wanted(false).len() + 1);
        let each = |fail: &str| -> Vec<(ProgSpec, Result<u32, String>)> {
            wanted_with(false, true).into_iter().map(|p| (p, if p.name == fail { Err(format!("{fail} refused")) } else { Ok(0) })).collect()
        };
        let (kept, failed) = settle(each("exposed")).expect("the core stands without it");
        assert_eq!(kept.len(), wanted(false).len());
        assert_eq!(failed, vec![(Group::Exposed, "exposed refused".to_owned())]);
        assert_eq!(Group::Exposed.name(), ::control::protocol::OUTSIDE_EXPOSED);
        assert!(!GROUPS.contains(&Group::Exposed), "no group of the coverage rows: the exposed kind's state is said apart");
        let rb = EXPOSED_MAPS.iter().find(|m| m.name == "listens").copied().unwrap();
        assert_eq!((rb.kind, rb.max), ("BPF_MAP_TYPE_RINGBUF", crate::outside::listens::RING_SIZE));
        let lost = EXPOSED_MAPS.iter().find(|m| m.name == "listlost").copied().unwrap();
        assert_eq!((lost.kind, lost.key, lost.value, lost.max), ("BPF_MAP_TYPE_PERCPU_ARRAY", 4, 8, 1));
        assert!(!MAPS.iter().any(|m| EXPOSED_MAPS.iter().any(|e| e.name == m.name)), "never made with the switch off");
    }

    /// Each group is named in the status as `guard` reads it
    /// (`control::protocol::LinuxOutside`).
    #[test]
    fn each_group_has_the_name_guard_reads() {
        use ::control::protocol::{OUTSIDE_BULK, OUTSIDE_BUS_PROXY, OUTSIDE_CORE, OUTSIDE_PLACES, OUTSIDE_PROC, OUTSIDE_READS, OUTSIDE_SIGN_IN, OUTSIDE_STAMPS};
        let names = [Group::Core, Group::SignIn, Group::Proxy, Group::Places, Group::Reads, Group::Stamps, Group::Proc, Group::Bulk].map(Group::name);
        assert_eq!(names, [OUTSIDE_CORE, OUTSIDE_SIGN_IN, OUTSIDE_BUS_PROXY, OUTSIDE_PLACES, OUTSIDE_READS, OUTSIDE_STAMPS, OUTSIDE_PROC, OUTSIDE_BULK]);
        assert_eq!(OUTSIDE_BULK, "bulk changes");
    }

    /// `unixrecvd`, the mark `Prog::RecvNamed` and `Prog::SendNamed` share
    /// with `Prog::NetUBus` and `Prog::NetUBusSend`, is always made, in
    /// `MAPS`, never `NET_MAPS`, which the network switch alone makes:
    /// the always-on half of the check needs it whatever the switch.
    #[test]
    fn unixrecvd_is_always_made_never_the_network_switchs_own() {
        assert!(MAPS.iter().any(|m| m.name == "unixrecvd"), "Prog::RecvNamed and Prog::SendNamed need it whatever the switch");
        assert!(!NET_MAPS.iter().any(|m| m.name == "unixrecvd"), "not remade when the network switch is on too");
    }

    /// R-014's maps: the counters an array the daemon maps into its own
    /// memory, a slot for each session counted at once, each a slot's
    /// words; the projects, moved and builds maps by identity; the
    /// generated names, room for every one (`bulk.rs`).
    #[test]
    fn r014s_maps_are_as_the_programs_and_the_daemon_read_them() {
        use crate::outside::bulk;
        let map = |n: &str| MAPS.iter().find(|m| m.name == n).copied().unwrap();
        let c = map("counters");
        assert_eq!((c.kind, c.key, c.value, c.max, c.flags), ("BPF_MAP_TYPE_ARRAY", 4, bulk::SLOT_SIZE as u32, bulk::SLOTS as u32, "BPF_F_MMAPABLE"));
        assert_eq!((map("projects").key, map("projects").value, map("projects").max), (bulk::PROJECT_KEY as u32, 4, bulk::PROJECTS_MAX as u32));
        assert_eq!((map("moved").kind, map("moved").key, map("moved").value), ("BPF_MAP_TYPE_HASH", 16, bulk::MOVED_VALUE as u32));
        assert_eq!((map("builds").kind, map("builds").key, map("builds").value), ("BPF_MAP_TYPE_LRU_HASH", 16, bulk::BUILDS_VALUE as u32));
        assert_eq!((map("genames").key, map("genames").max), (bulk::GEN_KEY as u32, bulk::GEN_MAX as u32));
        assert!(MAPS.iter().filter(|m| m.name != "counters").all(|m| m.flags.is_empty()), "the counters alone mappable");
        // R-014's maps, which fail its group alone.
        for name in BULK_MAPS {
            assert!(MAPS.iter().any(|m| m.name == name), "{name}");
        }
        let bulk: Vec<_> = PROGS.iter().filter(|p| p.group == Group::Bulk).map(|p| (p.name, p.target, p.lsm)).collect();
        assert_eq!(
            bulk,
            [
                ("bulkrm", Some("security_inode_unlink"), Some("bpf_lsm_inode_unlink")),
                ("bulkmv", Some("security_inode_rename"), Some("bpf_lsm_inode_rename")),
                ("bulktrunc", Some("security_path_truncate"), Some("bpf_lsm_path_truncate")),
                ("bulkln", Some("security_inode_link"), Some("bpf_lsm_inode_link"))
            ]
        );
    }

    #[test]
    fn the_way_to_the_proxy_is_attached_only_with_a_proxy() {
        let names = |p: bool| wanted(p).iter().map(|s| s.name).collect::<Vec<_>>();
        assert_eq!(
            names(false),
            [
                "stream", "datagram", "recvnamed", "sendnamed", "recvfree", "tcp", "send", "listen", "bulkrm", "bulkmv", "bulktrunc", "bulkln", "made", "gone", "unlink", "rename", "mknod", "symlink", "hardlink",
                "rmdir", "readsmove", "readslink", "forked", "execd", "exited", "procopen"
            ]
        );
        assert_eq!(
            names(true),
            [
                "stream", "datagram", "recvnamed", "sendnamed", "recvfree", "tcp", "send", "listen", "mark", "rewrite", "bulkrm", "bulkmv", "bulktrunc", "bulkln", "made", "gone", "unlink", "rename", "mknod", "symlink",
                "hardlink", "rmdir", "readsmove", "readslink", "forked", "execd", "exited", "procopen"
            ]
        );
        // The place programs are a group of their own, so that a kernel
        // which will not take one still runs the rest; R-022's another.
        let places: Vec<_> = PROGS.iter().filter(|p| p.group == Group::Places).map(|p| (p.name, p.target)).collect();
        assert_eq!(places, crate::outside::progs::PLACE_TARGETS.map(|(n, t)| (n, Some(t))));
        let reads: Vec<_> = PROGS.iter().filter(|p| p.group == Group::Reads).map(|p| (p.name, p.target)).collect();
        assert_eq!(reads, [("readsmove", Some("security_inode_rename")), ("readslink", Some("security_inode_link"))]);
        // The stamps its judgement of a root not yet moved needs, and the
        // places', a group of their own.
        let stamps: Vec<_> = PROGS.iter().filter(|p| p.group == Group::Stamps).map(|p| (p.name, p.target)).collect();
        assert_eq!(stamps, [("forked", Some("proc_fork_connector")), ("execd", Some("proc_exec_connector")), ("exited", Some("proc_exit_connector"))]);
        // R-029's, on a function no other program uses.
        let proc: Vec<_> = PROGS.iter().filter(|p| p.group == Group::Proc).map(|p| (p.name, p.target)).collect();
        assert_eq!(proc, [("procopen", Some("security_file_open"))]);
        assert_eq!(PROGS.iter().filter(|p| p.target == Some("security_file_open")).count(), 1);
        let map = |n: &str| MAPS.iter().find(|m| m.name == n).copied().unwrap();
        assert_eq!((map("files").key, map("files").value, map("folders").key, map("folders").value), (16, 8, 16, 8));
        assert_eq!(pin("link", "stream"), "/sys/fs/bpf/guard-linux/link-stream");
        // The ring buffer's size is a power of two of whole pages.
        assert!(EVENTS_SIZE.is_power_of_two() && EVENTS_SIZE.is_multiple_of(65536));
    }

    /// Several programs on one function: a trampoline runs the program
    /// linked last first, and the
    /// first refusal skips the rest, so on each function more than one
    /// group shares, a group that only refuses is attached after a group
    /// with effects, the place programs' keeping of a vacated place among
    /// them, and so runs before it: R-022's after the places'. Each
    /// program's name, `guard_` before it, fits the kernel's 15 bytes of a
    /// name, letters, digits and `_` alone, and its link's pin is one
    /// `guard-setup.sh status` lists, lower-case letters alone.
    #[test]
    fn a_group_that_only_refuses_runs_first_on_a_function_it_shares() {
        let at = |name: &str| PROGS.iter().position(|p| p.name == name).expect(name);
        for (refusing, effects) in [("readsmove", "rename"), ("readslink", "hardlink")] {
            assert_eq!(PROGS[at(refusing)].target, PROGS[at(effects)].target);
            assert!(at(refusing) > at(effects), "{refusing} attached after {effects}, so it runs first");
        }
        // R-014's count runs after every other program on the same call, so
        // that a change another refuses is never counted: it is attached
        // before them all.
        for (counting, others) in [("bulkrm", &["unlink"][..]), ("bulkmv", &["rename", "readsmove"][..]), ("bulkln", &["hardlink", "readslink"][..])] {
            for other in others {
                assert_eq!(PROGS[at(counting)].target, PROGS[at(other)].target);
                assert!(at(counting) < at(other), "{counting} attached before {other}, so it runs after it");
            }
        }
        assert_eq!(PROGS.iter().filter(|p| p.target == Some("security_path_truncate")).count(), 1, "bulktrunc alone there");
        for p in PROGS.iter().chain([&EXPOSED_PROG]) {
            assert!(format!("guard_{}", p.name).len() < 16, "{}", p.name);
            assert!(p.name.bytes().all(|b| b.is_ascii_lowercase()), "{}: a pin status lists", p.name);
        }
        // And each map's, the exposed kind's among them, which the kernel
        // refuses past its 15 bytes: `guard_listlost`, since
        // `guard_listenlost` would be one too long.
        for m in MAPS.iter().chain(EXPOSED_MAPS.iter()) {
            assert!(format!("guard_{}", m.name).len() < 16, "the map {}", m.name);
            assert!(m.name.bytes().all(|b| b.is_ascii_lowercase()), "the map {}", m.name);
        }
    }

    /// Where the kernel runs the `bpf` LSM, each program on a security
    /// function is loaded as an LSM program on that function's hook, which
    /// the trampoline runs with no recursion count to skip it by; elsewhere,
    /// and for the programs on no hook, as a tracing program.
    #[test]
    fn a_program_on_a_security_function_is_an_lsm_program_where_bpf_runs() {
        assert!(bpf_lsm_active("lockdown,capability,landlock,yama,apparmor,bpf,ima,evm\n"), "as Linux 7.0 lists it");
        assert!(!bpf_lsm_active("lockdown,capability,landlock,yama,apparmor,ima,evm\n"), "6.8's default, bpf not among them");
        assert!(!bpf_lsm_active("bpfx,apparmor") && !bpf_lsm_active(""));
        for p in PROGS {
            assert_eq!(p.loaded(Form::Tracing), (p.prog_type, p.attach, p.target), "{}", p.name);
            match p.target.and_then(|t| t.strip_prefix("security_")) {
                Some(hook) => {
                    // `security_inode_free`'s hook is `inode_free_security`,
                    // and `security_sk_free`'s is `sk_free_security`, each
                    // with "security" moved to the end rather than dropped.
                    let want = match hook {
                        "inode_free" => "bpf_lsm_inode_free_security".to_owned(),
                        "sk_free" => "bpf_lsm_sk_free_security".to_owned(),
                        _ => format!("bpf_lsm_{hook}"),
                    };
                    assert_eq!(p.lsm, Some(want.as_str()), "{}", p.name);
                    assert_eq!(p.loaded(Form::Lsm), ("BPF_PROG_TYPE_LSM", "BPF_LSM_MAC", Some(want.as_str())), "{}", p.name);
                }
                _ => assert_eq!((p.lsm, p.loaded(Form::Lsm)), (None, (p.prog_type, p.attach, p.target)), "{}", p.name),
            }
        }
        let left: Vec<_> = PROGS.iter().filter(|p| p.lsm.is_none()).map(|p| p.name).collect();
        assert_eq!(left, ["rewrite", "made", "forked", "execd", "exited"], "the programs on no LSM hook, which stay as they were");
    }

    /// An LSM program reads its hook's arguments where its security
    /// function has them, so a hook whose parameters differ is refused the
    /// LSM form; `security_inode_rename`'s flags, which its hook lacks and
    /// no program reads, alone excepted.
    #[test]
    fn a_hooks_arguments_must_be_its_security_functions() {
        let v = |s: &[&str]| s.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        let link = v(&["old_dentry", "dir", "new_dentry"]);
        assert!(args_fit("security_inode_link", &link, &link));
        let rename = v(&["old_dir", "old_dentry", "new_dir", "new_dentry", "flags"]);
        assert!(args_fit("security_inode_rename", &rename, &rename[..4]), "the flags left to the function");
        assert!(!args_fit("security_inode_link", &v(&["old_dentry", "dir", "new_dentry", "x"]), &link), "another argument left out");
        assert!(!args_fit("security_inode_rename", &rename, &v(&["old_dir", "new_dir", "old_dentry", "new_dentry"])), "another order");
        assert!(!args_fit("security_inode_link", &link, &v(&["old_dentry", "dir", "new_dentry", "extra"])), "more than the function's");
        // No place program reads the flags, so none is at the fifth argument.
        let p = crate::outside::progs::tests::kernel().place.unwrap();
        assert!([p.rename_old_dir, p.rename_old, p.rename_new_dir, p.rename_new].iter().all(|o| *o < 32));
    }

    /// A group the kernel will not take as LSM programs is tried again,
    /// whole, as tracing programs, with the first refusal given; a group
    /// refused as tracing programs, or not tried for want of its table, is
    /// not tried again.
    #[test]
    fn a_group_refused_as_lsm_programs_is_tried_again_as_tracing_ones() {
        let each = |fail: &[&str], tracing: &[&str]| -> Vec<(ProgSpec, Form, Result<u32, String>)> {
            wanted(false)
                .into_iter()
                .map(|p| {
                    let form = if p.lsm.is_some() && !tracing.contains(&p.name) { Form::Lsm } else { Form::Tracing };
                    (p, form, if fail.contains(&p.name) { Err(format!("{} refused", p.name)) } else { Ok(0) })
                })
                .collect()
        };
        assert!(to_retry(&each(&[], &[])).is_empty());
        assert_eq!(to_retry(&each(&["readslink", "rename", "unlink"], &[])), vec![(Group::Places, "unlink refused".to_owned()), (Group::Reads, "readslink refused".to_owned())]);
        assert!(to_retry(&each(&["made"], &[])).is_empty(), "made is a tracing program already");
        assert!(to_retry(&each(&["readsmove"], &["readsmove", "readslink"])).is_empty(), "not tried as an LSM program");
    }

    /// R-022's group is tried without the test of what no session may move
    /// only where it was refused with it in every form tried, first as LSM
    /// programs where that is had, the two together, and no other group with
    /// it.
    #[test]
    fn a_kernel_that_will_not_take_the_longer_programs_keeps_a_scripts_rule() {
        let tried = |refused: &dyn Fn(&str, Form) -> bool, first: Form, lsm: bool| {
            let mut each: Vec<(ProgSpec, Form, Result<u32, String>)> = wanted(false)
                .into_iter()
                .map(|p| {
                    let r = if p.name == "readslink" || p.name == "unlink" { Err(format!("{} too long", p.name)) } else { Ok(1) };
                    (p, first, r)
                })
                .collect();
            let asked = std::cell::RefCell::new(Vec::new());
            let why = without_kept(&mut each, lsm, |p, form| {
                asked.borrow_mut().push((p.name, form));
                if refused(p.name, form) { Err(format!("{} again", p.name)) } else { Ok(2) }
            });
            assert_eq!(why.as_deref(), Some("readslink too long"));
            for (p, form, r) in &each {
                if p.group != Group::Reads {
                    assert_eq!((*form, r.clone().ok()), (first, (p.name != "unlink").then_some(1)), "{}: left as it was", p.name);
                }
            }
            let ends: Vec<(Form, Result<u32, String>)> = each.into_iter().filter(|(p, _, _)| p.group == Group::Reads).map(|(_, f, r)| (f, r)).collect();
            (asked.into_inner(), ends)
        };
        let both = |form| vec![("readsmove", form), ("readslink", form)];
        assert_eq!(tried(&|_, _| false, Form::Tracing, true), (both(Form::Lsm), vec![(Form::Lsm, Ok(2)); 2]));
        assert_eq!(tried(&|_, _| false, Form::Tracing, false), (both(Form::Tracing), vec![(Form::Tracing, Ok(2)); 2]));
        let twice = [both(Form::Lsm), both(Form::Tracing)].concat();
        assert_eq!(tried(&|_, form| form == Form::Lsm, Form::Tracing, true), (twice.clone(), vec![(Form::Tracing, Ok(2)); 2]));
        let (asked, ends) = tried(&|name, _| name == "readsmove", Form::Tracing, true);
        assert_eq!((asked, ends), (twice, vec![(Form::Tracing, Err("readsmove again".to_owned())), (Form::Tracing, Ok(2))]));
        let mut whole: Vec<(ProgSpec, Form, Result<u32, String>)> = wanted(false).into_iter().map(|p| (p, Form::Lsm, if p.name == "unlink" { Err("x".to_owned()) } else { Ok(1) })).collect();
        assert_eq!(without_kept(&mut whole, true, |p, _| panic!("{} tried again", p.name)), None);
    }

    /// A skipped bind or listen recorder leaves a listener out of the network
    /// layer's table until the keeper's next reseed, a class of its own, not a
    /// refusal let through; a skipped judge lets one through.
    #[test]
    fn the_network_layers_skips_are_told_by_what_they_expose() {
        // Every name of `NET_PROGS` spelled out, rather than checking a
        // few by hand and leaving the rest to a default, which would let
        // one such as `netfree` be wrongly classified `Skip::Stricter`
        // unseen.
        const WANT: &[(&str, Skip)] = &[
            ("netconn", Skip::Through),
            ("netsend", Skip::Through),
            ("netbind4", Skip::ListenerUnkept),
            ("netbind6", Skip::ListenerUnkept),
            ("netlistn", Skip::ListenerUnkept),
            ("netownlsn", Skip::Through),
            ("netstop", Skip::Stricter),
            ("netfree", Skip::Leaked),
            ("netopt", Skip::Through),
            ("netsock", Skip::Through),
            ("netassoc", Skip::Through),
            ("netbus", Skip::Through),
            ("netrecv", Skip::Through),
            ("netubus", Skip::Through),
            ("netbsend", Skip::Through),
            ("netrsctp", Skip::Through),
            ("netclose", Skip::Uncounted),
            ("netcut", Skip::Uncounted),
        ];
        let walked: Vec<&str> = NET_PROGS.iter().chain(&NET_SENT_PROGS).map(|p| p.name).collect();
        assert_eq!(walked.len(), WANT.len(), "a program was added to or removed from the layer's with no matching entry in WANT above: {walked:?}");
        for name in &walked {
            assert!(WANT.iter().any(|(n, _)| n == name), "{name} has no explicit expected Skip in this test");
        }
        for (name, want) in WANT {
            assert_eq!(skip_of(name), *want, "{name}");
        }
        let r = rises(&[("netlistn", 1), ("netcut", 5)], &[("netlistn", 4), ("netconn", 2), ("netclose", 3), ("netcut", 6)]);
        assert_eq!((r.listeners.as_str(), r.through.as_str(), r.uncounted), ("netlistn 3", "netconn 2", 4));
        assert!(skippable(&["netclose", "netcut"], Some("lazy")).0.is_empty(), "they refuse nothing");
    }

    /// What a skipped run exposes, program by program: a call let through for
    /// each program that refuses, the recording `listen` among them; a socket
    /// file perhaps not kept for `made`; more refused, not less, for `gone`
    /// and `mark`. Each program's rise since the last told, named under its
    /// kind.
    #[test]
    fn each_programs_skips_are_told_by_what_they_expose() {
        // Every name of `PROGS`'s own tracing-eligible kind spelled out,
        // rather than a wildcard default: a program added with no entry
        // here fails loud instead of defaulting silently to `Skip::Through`
        // (`recvfree`, a free rather than a refusal, left to that default,
        // would be wrongly read as a refusal's own skip).
        const WANT: &[(&str, Skip)] = &[
            ("stream", Skip::Through),
            ("datagram", Skip::Through),
            ("recvnamed", Skip::Through),
            ("sendnamed", Skip::Through),
            ("recvfree", Skip::Leaked),
            ("tcp", Skip::Through),
            ("send", Skip::Through),
            ("listen", Skip::Through),
            ("mark", Skip::Stricter),
            ("bulkrm", Skip::Through),
            ("bulkmv", Skip::Through),
            ("bulktrunc", Skip::Through),
            ("bulkln", Skip::Through),
            ("made", Skip::Unkept),
            ("gone", Skip::Stricter),
            ("unlink", Skip::Through),
            ("rename", Skip::Through),
            ("mknod", Skip::Through),
            ("symlink", Skip::Through),
            ("hardlink", Skip::Through),
            ("rmdir", Skip::Through),
            ("readsmove", Skip::Through),
            ("readslink", Skip::Through),
            ("forked", Skip::Unstamped),
            ("execd", Skip::Unstamped),
            ("exited", Skip::Stricter),
            ("procopen", Skip::Through),
        ];
        let walked: Vec<&str> = PROGS.iter().filter(|p| p.prog_type == "BPF_PROG_TYPE_TRACING").map(|p| p.name).collect();
        assert_eq!(walked.len(), WANT.len(), "a program was added to or removed from PROGS with no matching entry in WANT above: {walked:?}");
        for name in &walked {
            assert!(WANT.iter().any(|(n, _)| n == name), "{name} has no explicit expected Skip in this test");
        }
        for (name, want) in WANT {
            assert_eq!(skip_of(name), *want, "{name}");
        }
        let before = [("stream", 1), ("made", 0), ("gone", 4), ("readsmove", 2), ("forked", 1), ("recvfree", 6)];
        let now = [("stream", 1), ("made", 2), ("gone", 9), ("readsmove", 5), ("forked", 3), ("execd", 1), ("recvfree", 7)];
        let r = rises(&before, &now);
        assert_eq!(
            (r.through.as_str(), r.unkept, r.stricter.as_str(), r.unstamped.as_str(), r.leaked.as_str()),
            ("readsmove 3", 2, "gone 5", "forked 2, execd 1", "recvfree 1"),
            "recvfree's own rise is counted apart from Stricter's, never more refused, since a leaked mark is less checking over time"
        );
        let none = rises(&now, &now);
        assert!(none.through.is_empty() && none.unkept == 0 && none.stricter.is_empty() && none.unstamped.is_empty() && none.leaked.is_empty());
        assert!(skippable(&["forked", "execd"], Some("lazy")).0.is_empty(), "an unstamped process is judged as lineage has it, as without the stamps, so not named among those that let a call through");
        let fresh = rises(&[], &[("stream", 4)]);
        assert_eq!(fresh.through, "stream 4", "a program not seen before: its whole count");
        // The exposed program refuses nothing, so a skipped run of it lets no
        // call through: it is a listen not recorded, counted with the listens
        // lost, which ask for a listing.
        assert_eq!(skip_of(EXPOSED_PROG.name), Skip::Unrecorded);
        let r = rises(&[("exposed", 1)], &[("exposed", 4), ("stream", 2)]);
        assert_eq!((r.through.as_str(), r.unrecorded), ("stream 2", 3));
        assert!(skippable(&["exposed"], Some("full")).0.is_empty(), "named among none that let a call through");
        assert!(SKIPPED.contains("a session can cause such skips of its own calls") && SKIPPED_STRICTER.contains("more, not less"));
        assert!(SKIPPED_LEAKED.contains("unixrecvd"), "names the map it leaks into");
        // Each line one sentence a search of the journal finds.
        for line in [SKIPPED, SKIPPED_STRICTER, SKIPPED_UNSTAMPED, SKIPPED_LEAKED] {
            assert!(!line.contains("  "), "{line}");
        }
    }

    /// Where a program that refuses runs as a tracing program on a model
    /// that may preempt it, which, why and their groups, for `guard status`
    /// and `guard coverage`; nothing on the voluntary or none model, nor
    /// for `gone` and `mark`, whose skips refuse more, nor for `made`,
    /// whose skips are answered by the survey.
    #[test]
    fn a_tracing_program_that_refuses_on_a_preemptible_model_is_named() {
        use ::control::protocol::{OUTSIDE_CORE, OUTSIDE_PLACES, OUTSIDE_READS, OUTSIDE_SIGN_IN};
        let none = (String::new(), Vec::new());
        assert_eq!(skippable(&["made"], Some("lazy")), none, "7.0's made alone: nothing a coverage row holds");
        assert_eq!(
            skippable(&["readsmove", "stream", "gone", "rename", "made"], Some("full")),
            ("readsmove, stream, rename run as tracing programs on the full model".to_owned(), vec![OUTSIDE_CORE, OUTSIDE_PLACES, OUTSIDE_READS])
        );
        assert_eq!(skippable(&["stream"], None), ("stream run as tracing programs on a preemption model that could not be read".to_owned(), vec![OUTSIDE_CORE]));
        assert_eq!(skippable(&["tcp", "listen"], Some("lazy")).1, vec![OUTSIDE_CORE, OUTSIDE_SIGN_IN], "listen's unrecorded listener lets a call through");
        assert_eq!(skippable(&["stream", "made"], Some("voluntary")), none);
        assert_eq!(skippable(&["stream"], Some("none")), none);
        assert_eq!(skippable(&["gone", "mark"], Some("full")), none, "skips that refuse more");
        assert_eq!(skippable(&[], Some("full")), none);
    }

    /// The skips the status counts: those of programs that refuse alone,
    /// summed, with the groups of the programs skipped, so that `guard
    /// coverage` names them on their own rows.
    #[test]
    fn the_status_counts_the_skips_of_programs_that_refuse_by_group() {
        use ::control::protocol::{OUTSIDE_CORE, OUTSIDE_PLACES, OUTSIDE_READS};
        let s = Skips::default();
        assert_eq!((s.total(), s.groups()), (0, Vec::<String>::new()));
        s.set(&[("made", 7), ("gone", 9), ("mark", 2), ("readsmove", 0), ("unlink", 0)]);
        assert_eq!((s.total(), s.groups()), (0, Vec::<String>::new()), "no program that refuses was skipped");
        s.set(&[("made", 7), ("readsmove", 3), ("unlink", 0), ("stream", 1)]);
        assert_eq!((s.total(), s.groups()), (4, vec![OUTSIDE_CORE.to_owned(), OUTSIDE_READS.to_owned()]));
        s.set(&[("readsmove", 3), ("stream", 1), ("unlink", u64::MAX)]);
        assert_eq!(s.total(), u64::MAX);
        assert_eq!(s.groups(), vec![OUTSIDE_CORE.to_owned(), OUTSIDE_PLACES.to_owned(), OUTSIDE_READS.to_owned()]);
    }

    /// A group refused as LSM programs and then as tracing programs is not
    /// said to run as tracing programs; its failure names both refusals.
    #[test]
    fn a_group_refused_both_ways_is_not_said_to_run() {
        let (kept, failed) = after_retry(vec![(Group::Reads, "lsm refused".into()), (Group::Places, "lsm too".into())], vec![(Group::Reads, "tracing refused".into())]);
        assert_eq!(kept, vec![(Group::Places, "lsm too".to_owned())], "the places ran as tracing programs");
        assert_eq!(failed, vec![(Group::Reads, "tracing refused; and as BPF LSM programs: lsm refused".to_owned())]);
        let (kept, failed) = after_retry(Vec::new(), vec![(Group::SignIn, "x".into())]);
        assert!(kept.is_empty());
        assert_eq!(failed, vec![(Group::SignIn, "x".to_owned())], "a group never tried as LSM programs: its failure as it was");
    }

    /// The runs the kernel skipped, summed and named, those with none left
    /// out.
    #[test]
    fn the_skipped_runs_are_summed_and_named() {
        assert_eq!(skipped(&[("made", 0), ("gone", 0)]), (0, String::new()));
        assert_eq!(skipped(&[("made", 2), ("gone", 0), ("readsmove", 5)]), (7, "made 2, readsmove 5".to_owned()));
        assert_eq!(skipped(&[("made", u64::MAX), ("gone", 1)]).0, u64::MAX);
    }

    /// The preemption model the kernel runs, read from its brackets, as 7.0
    /// and 6.8 print them; none from a text without them.
    #[test]
    fn the_running_preemption_model_is_the_one_in_brackets() {
        assert_eq!(preempt_mode("full (lazy) \n"), Some("lazy"), "Linux 7.0's");
        assert_eq!(preempt_mode("none (voluntary) full \n"), Some("voluntary"), "6.8's default");
        assert_eq!(preempt_mode("(none) voluntary full \n"), Some("none"));
        assert_eq!(preempt_mode("full lazy\n"), None);
        assert_eq!(preempt_mode("() full\n"), None);
    }

    /// The start's line names each program's form and the preemption
    /// model, and says the skips are counted wherever a tracing program on
    /// a security function runs; where none is an LSM program, why: the
    /// kernel, its list unread, or `--test-tracing`.
    #[test]
    fn the_start_says_how_the_programs_run() {
        let lsm = forms_line(&LsmList::Bpf, false, &["stream", "readsmove"], &["made"], Some("lazy"));
        assert_eq!(
            lsm,
            "Guard's BPF programs run stream, readsmove as BPF LSM programs, which the kernel runs for every call; made as tracing programs, \
             which the kernel skips for a caller on a processor where another run of the same program is preempted, each skip said by what it \
             exposes and those of the programs that refuse counted as outside_skipped; this kernel preempts by the lazy model"
        );
        let none = forms_line(&LsmList::NoBpf, false, &[], &["stream"], None);
        assert!(none.starts_with("Guard's BPF programs run none as BPF LSM programs, since this kernel does not run the bpf LSM; stream as tracing programs"), "{none}");
        assert!(none.ends_with("this kernel's preemption model not read"), "{none}");
        let unread = forms_line(&LsmList::Unread("No such file or directory".into()), false, &[], &["stream"], None);
        assert!(unread.contains("none as BPF LSM programs, since the kernel's list of active LSMs could not be read (No such file or directory)"), "{unread}");
        let kept = forms_line(&LsmList::Bpf, true, &[], &["stream"], None);
        assert!(kept.contains("none as BPF LSM programs, kept as tracing programs by --test-tracing, which is for checks alone"), "{kept}");
        assert!(!forms_line(&LsmList::Bpf, false, &["stream"], &[], Some("full")).contains("tracing"));
        for line in [SKIPPED, SKIPPED_MADE, SKIPPED_STRICTER, SKIPPED_UNSTAMPED, SKIPPED_LEAKED, NOT_LSM] {
            assert!(!line.contains('\u{2019}') && !line.contains('\u{2014}') && !line.contains('\u{2013}'), "{line}");
        }
    }

    /// A pin's first name, beside it: no dot in it, since the BPF file
    /// system's lookup refuses a name with a dot in a folder of its own with
    /// EPERM, keeping such names for itself (kernel/bpf/inode.c,
    /// bpf_lookup); no other pin's name; and taken by uninstall's removal
    /// of `link-*` and `map-*`, should a start end between the two steps.
    #[test]
    fn a_pins_first_name_has_no_dot_and_is_no_other_pins() {
        let all: Vec<String> = PROGS.iter().map(|p| pin("link", p.name)).chain(MAPS.iter().map(|m| pin("map", m.name))).collect();
        for p in &all {
            let new = pin_new(p);
            let (dir, name) = new.rsplit_once('/').unwrap();
            assert_eq!(dir, PIN_DIR, "{new}: beside the pin");
            assert!(!name.contains('.'), "{name}: the BPF file system refuses a name with a dot");
            assert!(!all.contains(&new), "{new}: another pin's name");
            assert!(name.starts_with("link-") || name.starts_with("map-"), "{name}: not taken by uninstall's removal");
        }
    }

    /// How many CPUs the kernel may have, from
    /// `/sys/devices/system/cpu/possible`, which a per-CPU map's value is
    /// laid out for; and a per-CPU value summed over them.
    #[test]
    fn per_cpu_values_are_summed_over_the_possible_cpus() {
        assert_eq!(possible_cpus("0-3\n"), Some(4));
        assert_eq!(possible_cpus("0\n"), Some(1));
        assert_eq!(possible_cpus("0-1,4-7\n"), Some(6));
        assert_eq!(possible_cpus(""), None);
        assert_eq!(possible_cpus("x"), None);
        let mut v = Vec::new();
        for n in [3u64, 0, 4, 1] {
            v.extend_from_slice(&n.to_le_bytes());
        }
        assert_eq!(per_cpu_sum(&v), 8);
        let map = |n: &str| MAPS.iter().find(|m| m.name == n).copied().unwrap();
        assert_eq!((map("budget").kind, map("budget").key, map("budget").value), ("BPF_MAP_TYPE_LRU_HASH", 16, 16));
        assert_eq!((map("held").kind, map("held").key, map("held").value), ("BPF_MAP_TYPE_LRU_HASH", 24, 8));
        assert_eq!((map("paused").kind, map("paused").key, map("paused").value, map("paused").max), ("BPF_MAP_TYPE_HASH", 4, 8, PAUSED_MAX));
        assert_eq!((map("counts").kind, map("counts").key, map("counts").value), ("BPF_MAP_TYPE_PERCPU_ARRAY", 4, 8));
        assert_eq!(map("counts").max, crate::outside::progs::TARGET_UNFOUND + 1, "an entry for each count");
    }

    #[test]
    fn the_bpf_file_system_is_found_in_the_mount_table() {
        let with = "25 31 0:22 / /sys/fs/bpf rw,nosuid,nodev,noexec,relatime shared:9 - bpf bpf rw,mode=700\n\
                    26 31 0:23 / /sys/fs/cgroup rw,nosuid shared:10 - cgroup2 cgroup2 rw\n";
        assert!(bpffs_mounted(with));
        assert!(!bpffs_mounted("26 31 0:23 / /sys/fs/cgroup rw,nosuid shared:10 - cgroup2 cgroup2 rw\n"));
        assert!(!bpffs_mounted("27 31 0:24 / /sys/fs/bpf rw shared:9 - tmpfs tmpfs rw\n"), "a tmpfs there is no BPF file system");
        assert!(!bpffs_mounted("27 31 0:24 / /sys/fs/bpf/x rw shared:9 - bpf bpf rw\n"), "elsewhere");
    }

    #[test]
    fn the_hierarchys_identifier_is_read_from_proc_self_cgroup() {
        let name = "guard-00112233445566778899aabbccddeeff";
        let text = format!("61:name={name}:/\n12:name=systemd:/\n0::/system.slice/guardd-linux.service\n");
        assert_eq!(hierarchy_id(&text, name), Some(61));
        assert_eq!(hierarchy_id(&text, "guard-other"), None);
        assert_eq!(hierarchy_id(&format!("x:name={name}:/\n"), name), None);
    }

    /// R-046's two settings load their programs and no other, none by default,
    /// the verdict the program for a run reads is its own, the other program
    /// reads none and never refuses, and their group is their own: a kernel
    /// that refuses it leaves every other group standing.
    #[test]
    fn the_evade_plan_loads_each_program_by_its_own_setting_and_none_by_default() {
        use policy::footholds::Setting::{self, Off, Refused, Told};
        let want = |s: Setting, observe: bool| match (s, observe) {
            (Off, _) => None,
            (Told, _) => Some(Verdict::Told),
            (Refused, false) => Some(Verdict::Refused),
            (Refused, true) => Some(Verdict::WouldRefuse),
        };
        for observe in [false, true] {
            for exec in [Off, Told, Refused] {
                for attr in [Off, Told] {
                    let plan = evade_plan(exec, attr, observe);
                    assert_eq!((plan.exec_by_fd, plan.hidden_attributes), (want(exec, observe), attr == Told), "{exec:?} {attr:?} {observe}");
                    let s = plan.switched(Switched { hold: true, signals: true, guard_files: true, ..Switched::default() });
                    assert_eq!((s.hold, s.signals, s.attach, s.guard_files, s.guard_signals, s.exec_by_fd, s.hidden_attributes), (true, true, false, true, false, exec != Off, attr != Off), "the others' are kept");
                    let mut k = crate::outside::progs::tests::kernel();
                    plan.apply(&mut k);
                    assert_eq!(k.exec_by_fd, want(exec, observe).unwrap_or(Verdict::Told));
                    let on = wanted_switched(false, false, plan.switched(Switched::default()));
                    let mut names: Vec<_> = on.iter().filter(|p| p.group == Group::Evade).map(|p| (p.name, p.target, p.lsm)).collect();
                    names.sort();
                    let mut expected = Vec::new();
                    if exec != Off {
                        expected.push(("fdexec", Some("security_bprm_check"), Some("bpf_lsm_bprm_check_security")));
                    }
                    if attr != Off {
                        expected.push(("xattr", Some("security_inode_setxattr"), Some("bpf_lsm_inode_setxattr")));
                    }
                    expected.sort();
                    assert_eq!(names, expected, "{exec:?} {attr:?}");
                    assert_eq!(on.len(), wanted(false).len() + expected.len(), "{exec:?} {attr:?}: nothing else");
                }
            }
        }
        // A kernel that refuses the group leaves the core and the rest.
        let on = wanted_switched(true, false, Switched { exec_by_fd: true, hidden_attributes: true, guard_files: true, ..Switched::default() });
        let each: Vec<(ProgSpec, Result<u32, String>)> = on.into_iter().map(|p| (p, if p.group == Group::Evade { Err("refused".to_owned()) } else { Ok(0) })).collect();
        let (kept, failed) = settle(each).expect("the core stands without it");
        assert_eq!(failed, vec![(Group::Evade, "refused".to_owned())]);
        assert!(!kept.iter().any(|(n, _)| *n == "fdexec" || *n == "xattr") && kept.iter().any(|(n, _)| *n == "gunlink") && kept.iter().any(|(n, _)| *n == "stream"));
        assert_eq!(Group::Evade.name(), ::control::protocol::OUTSIDE_EVADE);
        assert!(!GROUPS.contains(&Group::Evade), "said apart, by the status's own field");
        assert_eq!(groups_of(&["fdexec", "stream"]), [::control::protocol::OUTSIDE_CORE, ::control::protocol::OUTSIDE_EVADE]);
        assert_eq!(groups_of(&["xattr"]), [::control::protocol::OUTSIDE_EVADE]);
        assert!(every_program().iter().any(|p| p.name == "fdexec") && every_program().iter().any(|p| p.name == "xattr"));
        // Off by default: the configuration's own defaults want no group.
        let c = match crate::config::parse_args(["--enforce", "--default-roots"].map(std::ffi::OsString::from)) {
            Ok(crate::config::Command::Run(c)) => *c,
            other => panic!("expected a config, got {other:?}"),
        };
        for observe in [false, true] {
            let plan = evade_plan(c.exec_by_fd, c.hidden_attributes, observe);
            assert_eq!((plan.exec_by_fd, plan.hidden_attributes), (None, false));
            assert_eq!(wanted_switched(true, false, plan.switched(Switched::default())), wanted(true), "as without R-046's programs");
        }
    }

    /// R-047's setting loads its one program and no other, none by default, in
    /// a group of its own: a kernel that refuses it leaves every other group
    /// standing, and a run of it skipped is a request let through.
    #[test]
    fn the_module_program_loads_by_its_setting_in_a_group_of_its_own() {
        let with = |on: bool| wanted_switched(true, false, Switched::default().with_modules(on.then_some(Verdict::Told)));
        assert_eq!((with(false).len(), with(true).len()), (wanted(true).len(), wanted(true).len() + 1));
        assert!(with(true).iter().any(|p| p.name == "modreq") && !with(false).iter().any(|p| p.name == "modreq"));
        assert_eq!((MODULE_PROG.target, MODULE_PROG.lsm, MODULE_PROG.attach), (Some("security_kernel_module_request"), Some("bpf_lsm_kernel_module_request"), "BPF_MODIFY_RETURN"));
        let on = wanted_switched(true, false, Switched { module_loads: true, devices: true, ..Switched::default() });
        let each: Vec<(ProgSpec, Result<u32, String>)> = on.into_iter().map(|p| (p, if p.group == Group::Modules { Err("refused".to_owned()) } else { Ok(0) })).collect();
        let (kept, failed) = settle(each).expect("the core stands without it");
        assert_eq!(failed, vec![(Group::Modules, "refused".to_owned())]);
        assert!(kept.iter().any(|(n, _)| *n == "devopen") && kept.iter().any(|(n, _)| *n == "stream"));
        assert_eq!(Group::Modules.name(), ::control::protocol::OUTSIDE_MODULES);
        assert!(!GROUPS.contains(&Group::Modules), "said apart, by the status's own field");
        assert_eq!(groups_of(&["modreq"]), [::control::protocol::OUTSIDE_MODULES]);
        assert_eq!(skip_of("modreq"), Skip::Through);
        let c = match crate::config::parse_args(["--enforce", "--default-roots"].map(std::ffi::OsString::from)) {
            Ok(crate::config::Command::Run(c)) => *c,
            other => panic!("expected a config, got {other:?}"),
        };
        assert!(!c.module_loads.on(), "off by default");
    }

    /// The Linux-only lines that carry R-047's setting, held by their source.
    #[test]
    fn the_starts_call_sites_carry_the_module_setting() {
        let run = include_str!("run.rs");
        for want in [
            "let modules = load::reach_verdict(config.module_loads, config.mode == Mode::Observe);",
            "prepared.kernel.module_loads = modules.unwrap_or(Verdict::Told);",
            ".with_modules(modules);",
            "load::Group::Modules => MODULES_NOT_JUDGED",
            "if let record::Target::Module { .. } | record::Target::Evade { .. } = e.target {\n            return self.tell_evade(",
        ] {
            assert_eq!(run.matches(want).count(), 1, "{want}");
        }
        let daemon = include_str!("../daemon.rs");
        for (want, times) in [
            ("report::module_status(&mut status, config.module_loads,", 2),
            ("crate::outside::tell::module_loads_started(config.module_loads, &failed, config.mode == Mode::Observe)", 1),
            ("(config.module_loads.on(), crate::outside::run::MODULES_NOT_JUDGED)", 1),
        ] {
            assert_eq!(daemon.matches(want).count(), times, "{want}");
        }
    }

    /// The Linux-only lines that carry R-046's setting into the program and
    /// say it at the start, which no host build compiles, are held by their
    /// source: the plan made from the setting, its verdict put in the kernel's
    /// numbers, its group loaded, the status and the start's lines said once.
    #[test]
    fn the_starts_call_sites_carry_the_evade_plan() {
        let run = include_str!("run.rs");
        for want in [
            "load::evade_plan(config.exec_by_fd, config.hidden_attributes, config.mode == Mode::Observe)",
            "evade.apply(&mut prepared.kernel)",
            "evade.switched(guard.switched(reach.switched(hold)))",
            "load::Group::Evade => EVADE_NOT_JUDGED",
        ] {
            assert_eq!(run.matches(want).count(), 1, "{want}");
        }
        assert!(!run.contains("kernel.exec_by_fd ="), "the start chooses nothing");
        let daemon = include_str!("../daemon.rs");
        for want in [
            "report::evade_status(&mut status, config.exec_by_fd, config.hidden_attributes, &failed)",
            "crate::outside::tell::evade_started(config.exec_by_fd, config.hidden_attributes, &failed, config.mode == Mode::Observe)",
            "(config.exec_by_fd.on() || config.hidden_attributes.on(), crate::outside::run::EVADE_NOT_JUDGED)",
        ] {
            assert_eq!(daemon.matches(want).count(), 1, "{want}");
        }
        assert!(!daemon.contains("status.exec_by_fd =") && !daemon.contains("status.hidden_attributes ="), "the status's fields are set by the one function");
    }

    /// `--trace-programs` loads the files' group and no other, none by default,
    /// stamps with its own verdict, and keeps the other plans' choices.
    #[test]
    fn the_trace_plan_loads_the_files_group_by_its_own_setting_and_none_by_default() {
        use policy::footholds::Setting::{self, Off, Refused, Told};
        for observe in [false, true] {
            for setting in [Off, Told, Refused] {
                let plan = trace_plan(setting, observe);
                let want = match (setting, observe) {
                    (Off, _) => None,
                    (Told, _) => Some(Verdict::Told),
                    (Refused, false) => Some(Verdict::Refused),
                    (Refused, true) => Some(Verdict::WouldRefuse),
                };
                assert_eq!(plan.trace, want, "{setting:?} {observe}");
                let mut k = crate::outside::progs::tests::kernel();
                plan.apply(&mut k);
                assert_eq!(k.trace_files, want.unwrap_or(Verdict::Told));
                let s = plan.switched(Switched { hold: true, signals: true, exec_by_fd: true, ..Switched::default() });
                assert_eq!((s.hold, s.signals, s.exec_by_fd, s.guard_files, s.guard_signals, s.attach), (true, true, true, setting != Off, false, false), "the others' are kept");
                let on = wanted_switched(false, false, plan.switched(Switched::default()));
                assert_eq!(on.iter().filter(|p| p.group == Group::Guard).count(), 5 * usize::from(setting != Off), "{setting:?}: the files' five programs");
                assert!(on.iter().all(|p| p.group != Group::GuardSignals), "{setting:?}: not the signal program");
            }
        }
        // The files' own setting loads the group already: trace adds nothing.
        let both = trace_plan(Told, false).switched(guard_plan(Told, Off, false).switched(Switched::default()));
        assert_eq!(wanted_switched(false, false, both).iter().filter(|p| p.group == Group::Guard).count(), 5);
        // Off by default.
        let c = match crate::config::parse_args(["--enforce", "--default-roots"].map(std::ffi::OsString::from)) {
            Ok(crate::config::Command::Run(c)) => *c,
            other => panic!("expected a config, got {other:?}"),
        };
        assert_eq!((c.trace_programs, c.test_trace_places.len()), (Setting::Off, 0));
        assert_eq!(trace_plan(c.trace_programs, false).trace, None);
        // The call sites that carry the plan are held by their source.
        let run = include_str!("run.rs");
        for want in [
            "load::trace_plan(config.trace_programs, config.mode == Mode::Observe)",
            "trace.apply(&mut prepared.kernel)",
            "trace.switched(evade.switched(guard.switched(reach.switched(hold))))",
            "holds.with_trace(guard.files.is_some() || guard.signals.is_some(), trace.trace.map(|_| config.test_trace_places.clone()))",
        ] {
            assert_eq!(run.matches(want).count(), 1, "{want}");
        }
        let daemon = include_str!("../daemon.rs");
        for want in [
            "report::trace_status(&mut status, config.trace_programs, files_named, &failed)",
            "crate::outside::tell::trace_started(config.trace_programs, config.mode == Mode::Observe)",
            "(config.trace_programs.on(), crate::outside::run::TRACE_NOT_JUDGED)",
        ] {
            assert_eq!(daemon.matches(want).count(), 1, "{want}");
        }
        assert!(!daemon.contains("status.trace_programs ="), "the status's field is set by the one function");
    }
}
