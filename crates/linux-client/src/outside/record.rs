//! What a program writes to the ring buffer for each refusal and each told
//! case, and its reading by the daemon. One fixed layout of 160 bytes,
//! little-endian, the programs' own (`progs.rs`), the same for every kind:
//!
//! | Offset | Size | What |
//! |---|---|---|
//! | 0 | 4 | The kind: a Unix stream connection, a Unix datagram, a TCP connection; a removal or a renaming; R-022's rename and link; R-029's read of another process's environment; R-014's removal, rename and truncation, and its ask of a build folder; R-033's attach to another process or dumping signal to it; R-047's request for a kernel module |
//! | 4 | 4 | The rule's number, shifted left by 8, with the verdict in the low byte |
//! | 8 | 8 | The caller's process (high 32 bits) and thread (low 32), as `bpf_get_current_pid_tgid` gives them |
//! | 16 | 4 | The depth of the caller's cgroup in Guard's hierarchy: 1 for a session, 2 for one inside another |
//! | 20 | 4 | The listener's recorded process, by its number, where it was read; for a removal or a renaming, the file's device; for R-029's and R-033's, the process read, by its number |
//! | 24 | 8 | The caller's cgroup's identifier, its kernfs node's, 0 for a process held by a window |
//! | 32 | 8 | The listener's socket cookie, where it was read; for a removal or a renaming, the file's inode; for R-029's and R-033's, the start after boot of the process read, in nanoseconds |
//! | 40 | 4 | The listener's program, where it was judged by one; for a renaming, which end the file was and whether it is a folder; for R-029's, the entry read (`policy::environ::Entry`); for R-033's, the route (`policy::reach::Route`) |
//! | 44 | 4 | 1 if the caller was judged in a session by the daemon's window map |
//! | 160 | 8 | The caller's thread group's start after boot, in nanoseconds, so that the daemon names only that process |
//! | 48 | 112 | The listener's bound name, its path's bytes; for TCP the family, port and address; for a removal or a renaming, the source's name in the first 56 bytes and the destination's in the last; for R-029's, the thread the entry is of, by its number, in the first 4; for R-033's, the signal, 0 for an attach, in the first 4; for R-047's, the module's name in the first 56 |

pub const SIZE: usize = 168;
pub const KIND: usize = 0;
pub const CODE: usize = 4;
pub const PID_TGID: usize = 8;
pub const LEVEL: usize = 16;
pub const PEER: usize = 20;
pub const CGID: usize = 24;
pub const COOKIE: usize = 32;
pub const PROGRAM: usize = 40;
pub const WINDOW: usize = 44;
pub const NAME: usize = 48;
pub const NAME_LEN: usize = 112;
pub const START: usize = 160;

/// A removal's or a renaming's own fields, where a connection's listener's
/// are: the file's device, its inode, which end it was, and each end's name
/// in half the name's bytes.
pub const DEV: usize = PEER;
pub const INO: usize = COOKIE;
pub const END: usize = PROGRAM;
pub const SOURCE: usize = NAME;
pub const PLACE_NAME_LEN: usize = NAME_LEN / 2;
pub const DESTINATION: usize = NAME + PLACE_NAME_LEN;
/// The end's bits: the renaming's destination, renamed over or exchanged;
/// a folder.
pub const END_OVER: u32 = 1;
pub const END_FOLDER: u32 = 2;
/// The destination is a place a socket made outside every session left,
/// its folder's device and inode in the record.
pub const END_VACANT: u32 = 4;
/// R-014's: the change that tripped the limit, told once; and a folder's
/// rename refused because the moved map had no room for it.
pub const END_TRIPPED: u32 = 8;
pub const END_FULL: u32 = 16;
/// R-014's: a change that could not be counted, its bucket turned over by
/// other changes at each try, refused the safe way round.
pub const END_BUSY: u32 = 32;
/// Above the bits, of what no session may move (`kept.rs`): how many folders
/// up from the end refused the folder of the record's device and inode is, 0
/// for that folder itself.
pub const END_UP_SHIFT: u32 = 8;
/// A Guard record's end word: a change of an inode's attributes, whose
/// `ia_valid` is in the first four bytes of the name; or a signal, which is
/// there with the process signalled in the next four.
pub const GUARD_ATTR: u32 = 1;
pub const GUARD_SIGNAL: u32 = 2;
/// How many bytes of a name R-046's records carry.
pub const EVADE_TEXT: usize = 16;
/// How many bytes of a module's name R-047's records carry: the longest the
/// kernel takes, `MODULE_NAME_LEN` of `include/linux/module.h` on a 64-bit
/// kernel, its zero included.
pub const MODULE_TEXT: usize = 56;
/// A device record's end word: the node is a raw one, a block device or kernel
/// memory, and not a capture node; and it was opened for writing.
pub const DEVICE_RAW: u32 = 1;
pub const DEVICE_WRITE: u32 = 2;

/// What was connected to, or done to a socket's place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Stream = 1,
    Datagram = 2,
    Tcp = 3,
    Unlink = 4,
    Rename = 5,
    /// A socket, a symbolic link or a hard link made at a place a socket
    /// made outside every session left.
    Make = 6,
    /// A script's rename or exchange, and its hard link, of a file R-022
    /// names, or of a folder that holds them: the device and inode of the
    /// end refused, the source's file, or where the destination is the
    /// rule's name (`END_OVER`) the folder that name is in, and the ends'
    /// names, as a renaming's place is written.
    ReadsMove = 7,
    ReadsLink = 8,
    /// A session's open of another process's `environ` or `auxv` through
    /// `/proc` (R-029): the process read, by its number and its start, and
    /// which entry.
    Proc = 9,
    /// R-014's: a session's removal, rename or truncation by path of a file
    /// from before it, counted past the limit or while its count cools
    /// down; the file's device and inode and each end's name.
    BulkUnlink = 10,
    BulkRename = 11,
    BulkTrunc = 12,
    /// R-014's: a change under a build folder the daemon has not judged,
    /// counted as if no project marker were beside the folder, and asked of
    /// the daemon, which looks for one.
    BulkAsk = 13,
    /// R-014's: a session's hard link of a file from before it, counted as
    /// a change, since a change through the new name is counted by nothing;
    /// the file's device and inode and both names.
    BulkLink = 14,
    /// R-023's: a session's connection or send, refused or told by where it
    /// goes (`net.rs`): the destination read, its class, the socket's
    /// family, type and protocol, and the session's profile index, in the
    /// name's bytes; the socket's cookie in the cookie's.
    Net = 15,
    /// `netubus`'s and `netbsend`'s own: a Unix stream socket received
    /// already connected to, or connected to only after it was handed
    /// over, a name the names map itself names, or the system bus or
    /// resolved's Varlink socket, worded apart from `stream`'s own
    /// direct connection to the same, so a line tells the two apart.
    ReceivedUnix = 16,
    /// R-033's: a session's attach to a process outside it, or its dumping
    /// signal to one (`policy::reach`): the process read, by its number and
    /// start, the route and the signal.
    Reach = 17,
    /// R-008's, beyond a removal or a renaming (which are place records): a
    /// session's change of mode, owner or size of one of Guard's own files,
    /// or its signal to a process running one of Guard's own programs: the
    /// file's device and inode, which of the two it was, and the attribute
    /// bits or the signal and the process signalled.
    Guard = 18,
    /// R-046's: a session's run of a program from an open file, by the name
    /// the kernel gave it, its first sixteen bytes in the name's.
    Evade = 19,
    /// R-102's: a session's open of a device node, judged by its type and
    /// numbers: the node's kernel number in the peer word, and in the end
    /// word whether it is a raw node and whether it was opened for writing.
    Device = 20,
    /// R-047's: a session's request that the kernel load a module, by the
    /// name the kernel asks for.
    Module = 21,
}

impl Kind {
    /// The kind a record's first word names, if a program writes it.
    pub fn from_u32(v: u32) -> Option<Kind> {
        Some(match v {
            1 => Kind::Stream,
            2 => Kind::Datagram,
            3 => Kind::Tcp,
            4 => Kind::Unlink,
            5 => Kind::Rename,
            6 => Kind::Make,
            7 => Kind::ReadsMove,
            8 => Kind::ReadsLink,
            9 => Kind::Proc,
            10 => Kind::BulkUnlink,
            11 => Kind::BulkRename,
            12 => Kind::BulkTrunc,
            13 => Kind::BulkAsk,
            14 => Kind::BulkLink,
            15 => Kind::Net,
            16 => Kind::ReceivedUnix,
            17 => Kind::Reach,
            18 => Kind::Guard,
            19 => Kind::Evade,
            20 => Kind::Device,
            21 => Kind::Module,
            _ => return None,
        })
    }
}

/// What the program did: told, letting it through; refused it; or, in
/// observe mode, let through what it would have refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Told = 1,
    Refused = 2,
    WouldRefuse = 3,
}

/// A rule and its verdict, as the programs and their tables carry them.
pub const fn code(rule: u32, verdict: Verdict) -> u32 {
    (rule << 8) | verdict as u32
}

/// A program whose listener runs what it is sent: a terminal
/// multiplexer, an `ssh` master or an editor's server (R-016); Flatpak's
/// bus proxy, which follows the session bus's verdict (R-017); or this
/// machine's SSH server, whose login's listener is an agent or another
/// socket forwarded in from the far side (R-007); as the tables name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Program {
    Tmux = 1,
    Screen = 2,
    Ssh = 3,
    Nvim = 4,
    Emacs = 5,
    BusProxy = 6,
    Sshd = 7,
}

impl Program {
    pub fn from_u32(v: u32) -> Option<Program> {
        match v {
            1 => Some(Program::Tmux),
            2 => Some(Program::Screen),
            3 => Some(Program::Ssh),
            4 => Some(Program::Nvim),
            5 => Some(Program::Emacs),
            6 => Some(Program::BusProxy),
            7 => Some(Program::Sshd),
            _ => None,
        }
    }
}

/// One record, read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub kind: Kind,
    pub rule: u32,
    pub verdict: Verdict,
    pub pid: u32,
    pub tid: u32,
    pub level: u32,
    pub peer: u32,
    pub cgid: u64,
    pub cookie: u64,
    pub program: Option<Program>,
    pub window: bool,
    /// The caller's thread group's start after boot, in nanoseconds.
    pub start: u64,
    /// What was connected to, in words.
    pub target: Target,
    /// The place refused, folded by the daemon's place key as the programs
    /// fold one past the record budget (`progs::place_fold`); set by the
    /// ring's reader, which has the record's bytes.
    pub place: Option<u64>,
}

/// What was connected to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// A Unix socket's bound name, its bytes; empty where none was read.
    Unix(Vec<u8>),
    /// A TCP connection's address and port.
    Tcp(std::net::IpAddr, u16),
    /// A socket file made outside every session, or a folder above one,
    /// removed or renamed: its device and inode, whether it was the
    /// renaming's destination and whether it is a folder, and the names of
    /// the renaming's ends, or the removed file's alone.
    /// For a making at a vacated place, `vacant`, the device and inode
    /// are its folder's, and `source` the name made.
    Place { dev: u32, ino: u64, over: bool, folder: bool, vacant: bool, up: u32, source: Vec<u8>, destination: Vec<u8> },
    /// Another process's entry in `/proc`, opened from a session (R-029):
    /// the process read, its thread group's number and start after boot in
    /// nanoseconds, the thread the entry is of, by its number, the process's
    /// own for `/proc/PID/`, and the entry.
    Proc { pid: u32, tid: u32, start: u64, entry: policy::environ::Entry },
    /// Another process reached from a session (R-033): the process, its
    /// number and its start after boot in nanoseconds, the route, and the
    /// signal sent, 0 for an attach.
    Reach { pid: u32, start: u64, route: policy::reach::Route, signal: u32 },
    /// A session's change of one of Guard's own files, by its mode, owner or
    /// size, or its signal to a process running one of Guard's own programs
    /// (`policy::guardfs`): the file's device and inode, what the session
    /// did, and for a signal the process signalled, else 0.
    Guard { dev: u32, ino: u64, change: policy::guardfs::Change, pid: u32 },
    /// A session's run of a program from an open file, or its set of a large
    /// attribute (R-046): what it did, the first sixteen bytes of the name the
    /// kernel gave the program or the attribute, up to the first zero, and for
    /// an attribute its size, else 0.
    Evade { act: policy::evade::Act, size: u64, text: Vec<u8> },
    /// A device node a session opened (R-102): its kernel number, `MKDEV`'s
    /// form, whether it is a raw node, a disk device or kernel memory, rather
    /// than a capture node, and whether it was opened for writing.
    Device { rdev: u32, raw: bool, write: bool },
    /// A module a session had the kernel ask for (R-047), by its name; empty
    /// where the program could not read it.
    Module { name: Vec<u8> },
    /// A session's change counted under R-014 and refused: the file's
    /// device and inode, whether it was a rename's destination, renamed
    /// over, whether a folder, whether it tripped the limit, whether a
    /// folder's rename found the moved map full, and each end's name.
    Bulk { dev: u32, ino: u64, over: bool, folder: bool, tripped: bool, full: bool, busy: bool, source: Vec<u8>, destination: Vec<u8> },
    /// A change under a build folder the daemon has not judged (R-014):
    /// the folder's device, inode and generation, its parent's inode and
    /// generation, by which the daemon opens it, and whether its file
    /// system is ext4, whose handles are those.
    Ask { dev: u32, ino: u64, generation: u32, parent_ino: u64, parent_generation: u32, ext4: bool },
    /// R-023's (`net.rs`): the address and port the session's connection or
    /// send named, none where the programs did not read one, its class, the
    /// hook, connection or send, the socket's family, type and protocol, and
    /// the session's profile index.
    Net {
        addr: Option<std::net::IpAddr>,
        port: u16,
        class: policy::net::Class,
        send: bool,
        /// Whether this is a socket received over a Unix socket or taken
        /// with `pidfd_getfd`, judged by its own current peer rather
        /// than a connection's or a send's own, for the words a line uses.
        received: bool,
        family: u16,
        kind: u16,
        protocol: u16,
        index: u8,
    },
}

/// Read one record; one that is not whole, or names a kind or a verdict
/// no program writes, is refused.
pub fn parse(b: &[u8]) -> Result<Event, String> {
    if b.len() < SIZE {
        return Err(format!("a record of {} bytes, not {SIZE}", b.len()));
    }
    let u32_at = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
    let u64_at = |at: usize| u64::from(u32_at(at)) | (u64::from(u32_at(at + 4)) << 32);
    let kind = Kind::from_u32(u32_at(KIND)).ok_or_else(|| format!("a record of kind {}, which no program writes", u32_at(KIND)))?;
    let code = u32_at(CODE);
    let verdict = match code & 0xff {
        1 => Verdict::Told,
        2 => Verdict::Refused,
        3 => Verdict::WouldRefuse,
        v => return Err(format!("a record with verdict {v}, which no program writes")),
    };
    let pid_tgid = u64_at(PID_TGID);
    let name = &b[NAME..NAME + NAME_LEN];
    let target = match kind {
        Kind::Net => {
            use super::net::{F_ADDR, F_CLASS, F_FAMILY, F_HOOK, F_INDEX, F_PORT, F_PROTO, F_SFAMILY, F_TYPE, HOOK_RECEIVE, HOOK_SEND};
            let h = |at: usize| u16::from_le_bytes([name[at], name[at + 1]]);
            let Some(class) = policy::net::Class::from_code(name[F_CLASS]) else {
                return Err(format!("a network record of class {}, which no program writes", name[F_CLASS]));
            };
            let mut a = [0u8; 16];
            a.copy_from_slice(&name[F_ADDR..F_ADDR + 16]);
            let v6 = std::net::Ipv6Addr::from(a);
            let addr = match i32::from(h(F_FAMILY)) {
                f if f == super::progs::AF_INET || f == super::progs::AF_INET6 => Some(v6.to_ipv4_mapped().map_or(std::net::IpAddr::V6(v6), std::net::IpAddr::V4)),
                _ => None,
            };
            Target::Net {
                addr,
                port: u16::from_be_bytes([name[F_PORT], name[F_PORT + 1]]),
                class,
                send: i32::from(name[F_HOOK]) == HOOK_SEND,
                received: i32::from(name[F_HOOK]) == HOOK_RECEIVE,
                family: h(F_SFAMILY),
                kind: h(F_TYPE),
                protocol: h(F_PROTO),
                index: name[F_INDEX],
            }
        }
        Kind::Tcp => {
            let family = u16::from_le_bytes([name[0], name[1]]);
            let port = u16::from_be_bytes([name[2], name[3]]);
            let mut a = [0u8; 16];
            a.copy_from_slice(&name[4..20]);
            let v6 = std::net::Ipv6Addr::from(a);
            let addr = match v6.to_ipv4_mapped() {
                Some(v4) => std::net::IpAddr::V4(v4),
                None if i32::from(family) == super::progs::AF_INET => std::net::IpAddr::V4(std::net::Ipv4Addr::new(a[12], a[13], a[14], a[15])),
                None => std::net::IpAddr::V6(v6),
            };
            Target::Tcp(addr, port)
        }
        Kind::Proc => {
            let entry = u32_at(END);
            let Some(entry) = policy::environ::Entry::from_u32(entry) else {
                return Err(format!("a record of another process's entry {entry}, which no program writes"));
            };
            return Ok(Event {
                place: None,
                kind,
                rule: code >> 8,
                verdict,
                pid: (pid_tgid >> 32) as u32,
                tid: pid_tgid as u32,
                level: u32_at(LEVEL),
                peer: 0,
                cgid: u64_at(CGID),
                cookie: 0,
                program: None,
                window: u32_at(WINDOW) == 1,
                start: u64_at(START),
                target: Target::Proc { pid: u32_at(PEER), tid: u32_at(NAME), start: u64_at(COOKIE), entry },
            });
        }
        Kind::Reach => {
            use policy::reach::Route;
            let route = match Route::from_u32(u32_at(END)) {
                Some(r @ (Route::Attach | Route::DumpSignal)) => r,
                _ => return Err(format!("a record of route {}, which no program writes", u32_at(END))),
            };
            return Ok(Event {
                place: None,
                kind,
                rule: code >> 8,
                verdict,
                pid: (pid_tgid >> 32) as u32,
                tid: pid_tgid as u32,
                level: u32_at(LEVEL),
                peer: 0,
                cgid: u64_at(CGID),
                cookie: 0,
                program: None,
                window: u32_at(WINDOW) == 1,
                start: u64_at(START),
                target: Target::Reach { pid: u32_at(PEER), start: u64_at(COOKIE), route, signal: u32_at(NAME) },
            });
        }
        Kind::Device => {
            let end = u32_at(END);
            if end & !(DEVICE_RAW | DEVICE_WRITE) != 0 || (end & DEVICE_WRITE != 0 && end & DEVICE_RAW == 0) {
                return Err(format!("a device record with end word {end}, which no program writes"));
            }
            return Ok(Event {
                place: None,
                kind,
                rule: code >> 8,
                verdict,
                pid: (pid_tgid >> 32) as u32,
                tid: pid_tgid as u32,
                level: u32_at(LEVEL),
                peer: 0,
                cgid: u64_at(CGID),
                cookie: 0,
                program: None,
                window: u32_at(WINDOW) == 1,
                start: u64_at(START),
                target: Target::Device { rdev: u32_at(PEER), raw: end & DEVICE_RAW != 0, write: end & DEVICE_WRITE != 0 },
            });
        }
        Kind::Guard => {
            use policy::guardfs::Change;
            let (change, pid) = match u32_at(END) {
                GUARD_ATTR => (Change::of_attr(u32_at(NAME)), 0),
                GUARD_SIGNAL => (Change::Signal(u32_at(NAME)), u32_at(NAME + 4)),
                w => return Err(format!("a record of Guard change {w}, which no program writes")),
            };
            return Ok(Event {
                place: None,
                kind,
                rule: code >> 8,
                verdict,
                pid: (pid_tgid >> 32) as u32,
                tid: pid_tgid as u32,
                level: u32_at(LEVEL),
                peer: 0,
                cgid: u64_at(CGID),
                cookie: 0,
                program: None,
                window: u32_at(WINDOW) == 1,
                start: u64_at(START),
                target: Target::Guard { dev: u32_at(DEV), ino: u64_at(INO), change, pid },
            });
        }
        Kind::Evade => {
            let Some(act) = policy::evade::Act::from_u32(u32_at(END)) else {
                return Err(format!("a record of act {}, which no program writes", u32_at(END)));
            };
            let text = &name[..EVADE_TEXT];
            let text = text.iter().position(|c| *c == 0).map_or(text, |end| &text[..end]).to_vec();
            return Ok(Event {
                place: None,
                kind,
                rule: code >> 8,
                verdict,
                pid: (pid_tgid >> 32) as u32,
                tid: pid_tgid as u32,
                level: u32_at(LEVEL),
                peer: 0,
                cgid: u64_at(CGID),
                cookie: 0,
                program: None,
                window: u32_at(WINDOW) == 1,
                start: u64_at(START),
                target: Target::Evade { act, size: u64_at(COOKIE), text },
            });
        }
        Kind::Module => {
            let text = &name[..MODULE_TEXT];
            return Ok(Event {
                place: None,
                kind,
                rule: code >> 8,
                verdict,
                pid: (pid_tgid >> 32) as u32,
                tid: pid_tgid as u32,
                level: u32_at(LEVEL),
                peer: 0,
                cgid: u64_at(CGID),
                cookie: 0,
                program: None,
                window: u32_at(WINDOW) == 1,
                start: u64_at(START),
                target: Target::Module { name: text.iter().position(|c| *c == 0).map_or(text, |end| &text[..end]).to_vec() },
            });
        }
        Kind::Unlink | Kind::Rename | Kind::Make | Kind::ReadsMove | Kind::ReadsLink | Kind::BulkUnlink | Kind::BulkRename | Kind::BulkTrunc | Kind::BulkAsk | Kind::BulkLink => {
            let half = |at: usize| {
                let n = &b[at..at + PLACE_NAME_LEN];
                n.iter().position(|c| *c == 0).map_or(&n[..0], |end| &n[..end]).to_vec()
            };
            let end = u32_at(END);
            let place = match kind {
                Kind::BulkAsk => Target::Ask {
                    dev: u32_at(DEV),
                    ino: u64_at(INO),
                    generation: end,
                    parent_ino: u64_at(NAME),
                    parent_generation: u32_at(NAME + 8),
                    ext4: u32_at(NAME + 12) == 1,
                },
                Kind::BulkUnlink | Kind::BulkRename | Kind::BulkTrunc | Kind::BulkLink => Target::Bulk {
                    dev: u32_at(DEV),
                    ino: u64_at(INO),
                    over: end & END_OVER != 0,
                    folder: end & END_FOLDER != 0,
                    tripped: end & END_TRIPPED != 0,
                    full: end & END_FULL != 0,
                    busy: end & END_BUSY != 0,
                    source: half(SOURCE),
                    destination: half(DESTINATION),
                },
                _ => Target::Place { dev: u32_at(DEV), ino: u64_at(INO), over: end & END_OVER != 0, folder: end & END_FOLDER != 0, vacant: end & END_VACANT != 0, up: end >> END_UP_SHIFT, source: half(SOURCE), destination: half(DESTINATION) },
            };
            return Ok(Event {
                place: None,
                kind,
                rule: code >> 8,
                verdict,
                pid: (pid_tgid >> 32) as u32,
                tid: pid_tgid as u32,
                level: u32_at(LEVEL),
                peer: 0,
                cgid: u64_at(CGID),
                cookie: 0,
                program: None,
                window: u32_at(WINDOW) == 1,
                start: u64_at(START),
                target: place,
            });
        }
        // A path ends at its first NUL; an abstract name starts with one
        // and runs to its last byte that is not NUL.
        _ if name[0] == 0 => Target::Unix(name.iter().rposition(|c| *c != 0).map_or_else(Vec::new, |end| name[..=end].to_vec())),
        _ => Target::Unix(name.iter().position(|c| *c == 0).map_or(name, |end| &name[..end]).to_vec()),
    };
    Ok(Event {
        place: None,
        kind,
        rule: code >> 8,
        verdict,
        pid: (pid_tgid >> 32) as u32,
        tid: pid_tgid as u32,
        level: u32_at(LEVEL),
        peer: u32_at(PEER),
        cgid: u64_at(CGID),
        cookie: u64_at(COOKIE),
        program: Program::from_u32(u32_at(PROGRAM)),
        window: u32_at(WINDOW) == 1,
        start: u64_at(START),
        target,
    })
}

/// The bytes a program would write for `e`, for tests.
#[cfg(test)]
pub fn bytes(e: &Event) -> Vec<u8> {
    let mut b = vec![0u8; SIZE];
    b[KIND..KIND + 4].copy_from_slice(&(e.kind as u32).to_le_bytes());
    b[CODE..CODE + 4].copy_from_slice(&code(e.rule, e.verdict).to_le_bytes());
    b[PID_TGID..PID_TGID + 8].copy_from_slice(&((u64::from(e.pid) << 32) | u64::from(e.tid)).to_le_bytes());
    b[LEVEL..LEVEL + 4].copy_from_slice(&e.level.to_le_bytes());
    b[PEER..PEER + 4].copy_from_slice(&e.peer.to_le_bytes());
    b[CGID..CGID + 8].copy_from_slice(&e.cgid.to_le_bytes());
    b[COOKIE..COOKIE + 8].copy_from_slice(&e.cookie.to_le_bytes());
    b[PROGRAM..PROGRAM + 4].copy_from_slice(&e.program.map_or(0, |p| p as u32).to_le_bytes());
    b[WINDOW..WINDOW + 4].copy_from_slice(&u32::from(e.window).to_le_bytes());
    b[START..START + 8].copy_from_slice(&e.start.to_le_bytes());
    match &e.target {
        Target::Unix(n) => b[NAME..NAME + n.len()].copy_from_slice(n),
        Target::Tcp(addr, port) => {
            let (family, octets) = match addr {
                std::net::IpAddr::V4(v) => (super::progs::AF_INET as u16, v.to_ipv6_mapped().octets()),
                std::net::IpAddr::V6(v) => (super::progs::AF_INET6 as u16, v.octets()),
            };
            b[NAME..NAME + 2].copy_from_slice(&family.to_le_bytes());
            b[NAME + 2..NAME + 4].copy_from_slice(&port.to_be_bytes());
            b[NAME + 4..NAME + 20].copy_from_slice(&octets);
        }
        Target::Place { dev, ino, over, folder, vacant, up, source, destination } => {
            b[DEV..DEV + 4].copy_from_slice(&dev.to_le_bytes());
            b[INO..INO + 8].copy_from_slice(&ino.to_le_bytes());
            b[END..END + 4].copy_from_slice(&((u32::from(*over) * END_OVER) | (u32::from(*folder) * END_FOLDER) | (u32::from(*vacant) * END_VACANT) | (up << END_UP_SHIFT)).to_le_bytes());
            b[SOURCE..SOURCE + source.len()].copy_from_slice(source);
            b[DESTINATION..DESTINATION + destination.len()].copy_from_slice(destination);
        }
        Target::Proc { pid, tid, start, entry } => {
            b[PEER..PEER + 4].copy_from_slice(&pid.to_le_bytes());
            b[NAME..NAME + 4].copy_from_slice(&tid.to_le_bytes());
            b[COOKIE..COOKIE + 8].copy_from_slice(&start.to_le_bytes());
            b[END..END + 4].copy_from_slice(&(*entry as u32).to_le_bytes());
        }
        Target::Device { rdev, raw, write } => {
            b[PEER..PEER + 4].copy_from_slice(&rdev.to_le_bytes());
            b[END..END + 4].copy_from_slice(&((u32::from(*raw) * DEVICE_RAW) | (u32::from(*write) * DEVICE_WRITE)).to_le_bytes());
        }
        Target::Reach { pid, start, route, signal } => {
            b[PEER..PEER + 4].copy_from_slice(&pid.to_le_bytes());
            b[COOKIE..COOKIE + 8].copy_from_slice(&start.to_le_bytes());
            b[END..END + 4].copy_from_slice(&(*route as u32).to_le_bytes());
            b[NAME..NAME + 4].copy_from_slice(&signal.to_le_bytes());
        }
        Target::Bulk { dev, ino, over, folder, tripped, full, busy, source, destination } => {
            b[DEV..DEV + 4].copy_from_slice(&dev.to_le_bytes());
            b[INO..INO + 8].copy_from_slice(&ino.to_le_bytes());
            let end = (u32::from(*over) * END_OVER) | (u32::from(*folder) * END_FOLDER) | (u32::from(*tripped) * END_TRIPPED) | (u32::from(*full) * END_FULL) | (u32::from(*busy) * END_BUSY);
            b[END..END + 4].copy_from_slice(&end.to_le_bytes());
            b[SOURCE..SOURCE + source.len()].copy_from_slice(source);
            b[DESTINATION..DESTINATION + destination.len()].copy_from_slice(destination);
        }
        Target::Guard { dev, ino, change, pid } => {
            use policy::guardfs::{ATTR_MODE, ATTR_MTIME, ATTR_SIZE, ATTR_UID, Change};
            b[DEV..DEV + 4].copy_from_slice(&dev.to_le_bytes());
            b[INO..INO + 8].copy_from_slice(&ino.to_le_bytes());
            let (end, word, other) = match change {
                Change::Signal(n) => (GUARD_SIGNAL, *n, *pid),
                Change::Owner => (GUARD_ATTR, ATTR_UID, 0),
                Change::Size => (GUARD_ATTR, ATTR_SIZE, 0),
                Change::Times => (GUARD_ATTR, ATTR_MTIME, 0),
                _ => (GUARD_ATTR, ATTR_MODE, 0),
            };
            b[END..END + 4].copy_from_slice(&end.to_le_bytes());
            b[NAME..NAME + 4].copy_from_slice(&word.to_le_bytes());
            b[NAME + 4..NAME + 8].copy_from_slice(&other.to_le_bytes());
        }
        Target::Net { addr, port, class, send, received, family, kind, protocol, index } => {
            use super::net::{F_ADDR, F_CLASS, F_FAMILY, F_HOOK, F_INDEX, F_PORT, F_PROTO, F_SFAMILY, F_TYPE, HOOK_CONNECT, HOOK_RECEIVE, HOOK_SEND};
            let n = NAME;
            if let Some(a) = addr {
                let fam = if a.is_ipv4() { super::progs::AF_INET } else { super::progs::AF_INET6 } as u16;
                b[n + F_FAMILY..n + F_FAMILY + 2].copy_from_slice(&fam.to_le_bytes());
                b[n + F_ADDR..n + F_ADDR + 16].copy_from_slice(&super::tables::addr_key(*a));
            }
            b[n + F_PORT..n + F_PORT + 2].copy_from_slice(&port.to_be_bytes());
            b[n + F_CLASS] = class.code();
            b[n + F_HOOK] = if *received { HOOK_RECEIVE } else if *send { HOOK_SEND } else { HOOK_CONNECT } as u8;
            b[n + F_TYPE..n + F_TYPE + 2].copy_from_slice(&kind.to_le_bytes());
            b[n + F_SFAMILY..n + F_SFAMILY + 2].copy_from_slice(&family.to_le_bytes());
            b[n + F_PROTO..n + F_PROTO + 2].copy_from_slice(&protocol.to_le_bytes());
            b[n + F_INDEX] = *index;
        }
        Target::Evade { act, size, text } => {
            b[END..END + 4].copy_from_slice(&(*act as u32).to_le_bytes());
            b[COOKIE..COOKIE + 8].copy_from_slice(&size.to_le_bytes());
            b[NAME..NAME + text.len().min(EVADE_TEXT)].copy_from_slice(&text[..text.len().min(EVADE_TEXT)]);
        }
        Target::Module { name } => b[NAME..NAME + name.len()].copy_from_slice(name),
        Target::Ask { dev, ino, generation, parent_ino, parent_generation, ext4 } => {
            b[DEV..DEV + 4].copy_from_slice(&dev.to_le_bytes());
            b[INO..INO + 8].copy_from_slice(&ino.to_le_bytes());
            b[END..END + 4].copy_from_slice(&generation.to_le_bytes());
            b[NAME..NAME + 8].copy_from_slice(&parent_ino.to_le_bytes());
            b[NAME + 8..NAME + 12].copy_from_slice(&parent_generation.to_le_bytes());
            b[NAME + 12..NAME + 16].copy_from_slice(&u32::from(*ext4).to_le_bytes());
        }
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn event(kind: Kind, target: Target) -> Event {
        Event {
            place: None,
            kind,
            rule: 17,
            verdict: Verdict::Refused,
            pid: 4242,
            tid: 4243,
            level: 1,
            peer: 0,
            cgid: 0x1_0000_0007,
            cookie: 12440,
            program: None,
            window: false,
            start: 5_000_004_000_000,
            target,
        }
    }

    #[test]
    fn a_record_reads_back_as_written() {
        let e = event(Kind::Stream, Target::Unix(b"/run/user/1000/systemd/private".to_vec()));
        let b = bytes(&e);
        assert_eq!(b.len(), SIZE);
        assert_eq!(u32::from_le_bytes(b[CODE..CODE + 4].try_into().unwrap()), code(17, Verdict::Refused));
        assert_eq!(u64::from_le_bytes(b[PID_TGID..PID_TGID + 8].try_into().unwrap()), (4242u64 << 32) | 4243);
        assert_eq!(parse(&b), Ok(e));
        let mut r16 = event(Kind::Stream, Target::Unix(b"/tmp/tmux-1000/default".to_vec()));
        (r16.rule, r16.program, r16.peer, r16.level) = (16, Some(Program::Tmux), 777, 2);
        assert_eq!(parse(&bytes(&r16)), Ok(r16));
        let mut told = event(Kind::Datagram, Target::Unix(b"/run/user/1000/bus".to_vec()));
        (told.verdict, told.window, told.cgid) = (Verdict::Told, true, 0);
        assert_eq!(parse(&bytes(&told)), Ok(told));
    }

    /// A TCP record carries the family, the port in network order and the
    /// address, an IPv4 one written as IPv6 maps it.
    #[test]
    fn a_tcp_record_names_its_address_and_port() {
        for addr in [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15)), IpAddr::V6(Ipv6Addr::LOCALHOST), "fe80::1".parse().unwrap()] {
            let mut e = event(Kind::Tcp, Target::Tcp(addr, 22));
            e.rule = 28;
            let b = bytes(&e);
            assert_eq!(&b[NAME + 2..NAME + 4], &22u16.to_be_bytes(), "the port in network order");
            assert_eq!(parse(&b), Ok(e), "{addr}");
        }
        let mut e = event(Kind::Tcp, Target::Tcp(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 2222));
        e.rule = 28;
        let b = bytes(&e);
        assert_eq!(&b[NAME + 4..NAME + 20], &Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets());
    }

    /// A removal's or a renaming's record carries the socket file's or the
    /// folder's device and inode, which end of a renaming it was, and each
    /// end's own name, cut at its first NUL.
    #[test]
    fn a_places_record_names_the_file_and_each_end() {
        let place = |kind, over, folder, source: &[u8], destination: &[u8]| {
            let mut e = event(kind, Target::Place { dev: 0x0080_0002, ino: 0x1_0000_0042, over, folder, vacant: false, up: 0, source: source.to_vec(), destination: destination.to_vec() });
            // Their slots hold the file's device and inode instead.
            (e.rule, e.peer, e.cookie) = (7, 0, 0);
            e
        };
        let gone = place(Kind::Unlink, false, false, b"S.gpg-agent.ssh", b"");
        let b = bytes(&gone);
        assert_eq!(u32::from_le_bytes(b[DEV..DEV + 4].try_into().unwrap()), 0x0080_0002);
        assert_eq!(u64::from_le_bytes(b[INO..INO + 8].try_into().unwrap()), 0x1_0000_0042);
        assert_eq!(&b[SOURCE..SOURCE + 15], b"S.gpg-agent.ssh");
        assert_eq!(parse(&b), Ok(gone));
        for (over, folder) in [(false, false), (true, false), (false, true), (true, true)] {
            let moved = place(Kind::Rename, over, folder, b"gnupg", b"gnupg.old");
            let b = bytes(&moved);
            assert_eq!(u32::from_le_bytes(b[END..END + 4].try_into().unwrap()), u32::from(over) | (u32::from(folder) << 1));
            assert_eq!(&b[DESTINATION..DESTINATION + 9], b"gnupg.old");
            assert_eq!(parse(&b), Ok(moved), "{over} {folder}");
        }
        for (over, folder, up) in [(false, true, 0), (true, false, 1), (true, true, 8)] {
            let mut kept = place(Kind::ReadsMove, over, folder, b".aws", b"x");
            if let Target::Place { up: u, .. } = &mut kept.target {
                *u = up;
            }
            let b = bytes(&kept);
            assert_eq!(u32::from_le_bytes(b[END..END + 4].try_into().unwrap()), u32::from(over) | (u32::from(folder) << 1) | (up << 8));
            assert_eq!(parse(&b), Ok(kept), "{over} {folder} {up}");
        }
        let mut made = place(Kind::Make, false, false, b"S.gpg-agent.ssh", b"");
        if let Target::Place { vacant, .. } = &mut made.target {
            *vacant = true;
        }
        let b = bytes(&made);
        assert_eq!(u32::from_le_bytes(b[END..END + 4].try_into().unwrap()), END_VACANT);
        assert_eq!(parse(&b), Ok(made), "a making at a vacated place");
        // R-022's: a rename and a link of a file the rule names, or of a
        // folder that holds them, its ends' names, the source's file.
        for kind in [Kind::ReadsMove, Kind::ReadsLink] {
            let mut moved = place(kind, true, false, b"x", b".env");
            moved.rule = 22;
            assert_eq!(parse(&bytes(&moved)), Ok(moved), "{kind:?}");
        }
        let mut b = bytes(&place(Kind::Unlink, false, false, b"bus", b""));
        b[SOURCE + 10] = b'x';
        b[DESTINATION + PLACE_NAME_LEN - 1] = b'y';
        let Target::Place { source, destination, .. } = parse(&b).unwrap().target else { panic!("a place") };
        assert_eq!((source, destination), (b"bus".to_vec(), b"".to_vec()), "what follows a NUL is no name; a name runs to its half's end at most");
    }

    /// R-029's record: the process read, by its number and start, and the
    /// entry, which must be one the rule names.
    #[test]
    fn a_read_of_another_processs_entry_names_the_process_and_the_entry() {
        for entry in policy::environ::ENTRIES {
            let mut e = event(Kind::Proc, Target::Proc { pid: 900, tid: 901, start: 7_000_004_000_000, entry });
            (e.rule, e.peer, e.cookie) = (29, 0, 0);
            let b = bytes(&e);
            assert_eq!(u32::from_le_bytes(b[PEER..PEER + 4].try_into().unwrap()), 900);
            assert_eq!(u32::from_le_bytes(b[NAME..NAME + 4].try_into().unwrap()), 901, "the thread's");
            assert_eq!(u64::from_le_bytes(b[COOKIE..COOKIE + 8].try_into().unwrap()), 7_000_004_000_000);
            assert_eq!(u32::from_le_bytes(b[KIND..KIND + 4].try_into().unwrap()), 9);
            assert_eq!(parse(&b), Ok(e), "{entry:?}");
        }
        let mut b = bytes(&event(Kind::Proc, Target::Proc { pid: 900, tid: 900, start: 1, entry: policy::environ::Entry::Auxv }));
        b[END..END + 4].copy_from_slice(&3u32.to_le_bytes());
        assert!(parse(&b).is_err(), "an entry no program writes");
    }

    /// R-033's record: the process reached, by its number and start, the
    /// route and the signal; a route no program writes, and a kind's
    /// number the programs share with no other, are refused.
    #[test]
    fn a_record_of_a_reach_names_the_process_the_route_and_the_signal() {
        use policy::reach::Route;
        for (route, signal) in [(Route::Attach, 0), (Route::DumpSignal, 11), (Route::DumpSignal, 3)] {
            let mut e = event(Kind::Reach, Target::Reach { pid: 900, start: 7_000_004_000_000, route, signal });
            (e.rule, e.peer, e.cookie) = (33, 0, 0);
            let b = bytes(&e);
            assert_eq!(u32::from_le_bytes(b[KIND..KIND + 4].try_into().unwrap()), 17);
            assert_eq!(u32::from_le_bytes(b[PEER..PEER + 4].try_into().unwrap()), 900);
            assert_eq!(u64::from_le_bytes(b[COOKIE..COOKIE + 8].try_into().unwrap()), 7_000_004_000_000);
            assert_eq!(u32::from_le_bytes(b[END..END + 4].try_into().unwrap()), route as u32);
            assert_eq!(u32::from_le_bytes(b[NAME..NAME + 4].try_into().unwrap()), signal);
            assert_eq!(parse(&b), Ok(e), "{route:?} {signal}");
        }
        for odd in [0u32, 1, 2, 3, 6, 7, 99] {
            let mut b = bytes(&event(Kind::Reach, Target::Reach { pid: 900, start: 1, route: Route::Attach, signal: 0 }));
            b[END..END + 4].copy_from_slice(&odd.to_le_bytes());
            assert!(parse(&b).is_err(), "route {odd}, which no program writes");
        }
        assert_eq!(Kind::from_u32(17), Some(Kind::Reach));
        assert_eq!(Kind::from_u32(18), Some(Kind::Guard));
        assert_eq!(Kind::from_u32(19), Some(Kind::Evade));
        assert_eq!(Kind::from_u32(20), Some(Kind::Device));
        assert_eq!(Kind::from_u32(21), Some(Kind::Module));
        assert_eq!(Kind::from_u32(22), None);
    }

    /// R-047's record: the module the session asked the kernel for, to the
    /// first zero or the longest name a kernel takes, and empty where the
    /// program could not read it.
    #[test]
    fn a_record_of_a_module_names_it() {
        for name in [&b"net-pf-29"[..], b"", b"can-proto-1", &[b'm'; MODULE_TEXT]] {
            let mut e = event(Kind::Module, Target::Module { name: name.to_vec() });
            (e.rule, e.peer, e.cookie) = (47, 0, 0);
            let b = bytes(&e);
            assert_eq!(u32::from_le_bytes(b[KIND..KIND + 4].try_into().unwrap()), 21);
            assert_eq!(parse(&b), Ok(e), "{}", String::from_utf8_lossy(name));
        }
        let mut b = bytes(&event(Kind::Module, Target::Module { name: b"net-pf-29".to_vec() }));
        b[NAME + 12] = b'x';
        b[NAME + MODULE_TEXT] = b'y';
        let Target::Module { name } = parse(&b).unwrap().target else { panic!("a module record") };
        assert_eq!(name, b"net-pf-29", "what follows the first zero is no part of the name");
    }

    /// R-046's record: what the session did and the first sixteen bytes of
    /// the name the kernel gave the program, to the first zero; an act no
    /// program writes is refused, and bytes past the sixteenth are no part of
    /// the name.
    #[test]
    fn a_record_of_a_run_from_an_open_file_names_the_act_and_the_name() {
        use policy::evade::Act;
        for text in [&b"/dev/fd/5"[..], b"/proc/self/fd/7", b"/proc/self/fd/12", b"", b"/dev/fd/1234567"] {
            let mut e = event(Kind::Evade, Target::Evade { act: Act::ExecByFd, size: 0, text: text.to_vec() });
            (e.rule, e.peer, e.cookie) = (46, 0, 0);
            let b = bytes(&e);
            assert_eq!(u32::from_le_bytes(b[KIND..KIND + 4].try_into().unwrap()), 19);
            assert_eq!(u32::from_le_bytes(b[END..END + 4].try_into().unwrap()), Act::ExecByFd as u32);
            assert_eq!(&b[NAME..NAME + text.len()], text);
            assert_eq!(parse(&b), Ok(e), "{}", String::from_utf8_lossy(text));
        }
        let mut b = bytes(&event(Kind::Evade, Target::Evade { act: Act::ExecByFd, size: 0, text: b"/dev/fd/5".to_vec() }));
        b[NAME + EVADE_TEXT] = b'x';
        b[NAME + 20] = b'y';
        let Target::Evade { text, .. } = parse(&b).unwrap().target else { panic!("an evade record") };
        assert_eq!(text, b"/dev/fd/5", "what follows the first zero is no part of the name");
        let mut full = bytes(&event(Kind::Evade, Target::Evade { act: Act::ExecByFd, size: 0, text: vec![b'a'; EVADE_TEXT] }));
        full[NAME + EVADE_TEXT] = b'z';
        let Target::Evade { text, .. } = parse(&full).unwrap().target else { panic!("an evade record") };
        assert_eq!(text.len(), EVADE_TEXT, "a name runs to the sixteenth byte at most");
        for odd in [0u32, 3, 99] {
            b[END..END + 4].copy_from_slice(&odd.to_le_bytes());
            assert!(parse(&b).is_err(), "act {odd}, which no program writes");
        }
    }

    /// R-046's record of a large attribute: the act, the attribute's first
    /// sixteen bytes and its size, whole, in the cookie's eight.
    #[test]
    fn a_record_of_a_hidden_attribute_names_the_attribute_and_its_size() {
        use policy::evade::Act;
        for (name, size) in [(&b"user.payload"[..], 300u64), (b"user.", 256), (b"user.a.long.name.x", 65_536), (b"user.x", u64::from(u32::MAX) + 1), (b"user.x", u64::MAX)] {
            let mut e = event(Kind::Evade, Target::Evade { act: Act::SetXattr, size, text: name[..name.len().min(EVADE_TEXT)].to_vec() });
            (e.rule, e.peer, e.cookie, e.verdict) = (46, 0, 0, Verdict::Told);
            let b = bytes(&e);
            assert_eq!(u64::from_le_bytes(b[COOKIE..COOKIE + 8].try_into().unwrap()), size);
            assert_eq!(u32::from_le_bytes(b[END..END + 4].try_into().unwrap()), Act::SetXattr as u32);
            assert_eq!(parse(&b), Ok(e), "{} {size}", String::from_utf8_lossy(name));
        }
    }

    /// R-008's record of a change of one of Guard's own files, or a signal
    /// to one of its programs: the file's device and inode, which of the two,
    /// the attribute bits the kernel gave or the signal and the process
    /// signalled; a word no program writes is refused, and a bit of the
    /// attributes this table does not know is read as a change of mode.
    #[test]
    fn a_record_of_a_change_of_guards_own_file_or_a_signal_to_its_program_reads_back() {
        use policy::guardfs::{ATTR_GID, ATTR_MODE, ATTR_SIZE, ATTR_UID, Change};
        for change in [Change::Mode, Change::Owner, Change::Size, Change::Signal(15), Change::Signal(9), Change::Signal(255), Change::Signal(256), Change::Signal(u32::MAX)] {
            let pid = if matches!(change, Change::Signal(_)) { 901 } else { 0 };
            let mut e = event(Kind::Guard, Target::Guard { dev: 0x800_003, ino: 4242, change, pid });
            (e.rule, e.peer, e.cookie) = (8, 0, 0);
            let b = bytes(&e);
            assert_eq!(u32::from_le_bytes(b[KIND..KIND + 4].try_into().unwrap()), 18);
            assert_eq!(u32::from_le_bytes(b[DEV..DEV + 4].try_into().unwrap()), 0x800_003);
            assert_eq!(u64::from_le_bytes(b[INO..INO + 8].try_into().unwrap()), 4242);
            assert_eq!(parse(&b), Ok(e), "{change:?}");
        }
        let at = |valid: u32| {
            let mut b = bytes(&event(Kind::Guard, Target::Guard { dev: 1, ino: 2, change: Change::Mode, pid: 0 }));
            b[NAME..NAME + 4].copy_from_slice(&valid.to_le_bytes());
            match parse(&b).map(|e| e.target) {
                Ok(Target::Guard { change, .. }) => change,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!((at(ATTR_MODE), at(ATTR_UID), at(ATTR_GID), at(ATTR_SIZE | ATTR_MODE)), (Change::Mode, Change::Owner, Change::Owner, Change::Size));
        assert_eq!(at(1 << 30), Change::Mode, "a bit no table here knows is a change of mode");
        let mut b = bytes(&event(Kind::Guard, Target::Guard { dev: 1, ino: 2, change: Change::Mode, pid: 0 }));
        for odd in [0u32, 3, 4, 99] {
            b[END..END + 4].copy_from_slice(&odd.to_le_bytes());
            assert!(parse(&b).is_err(), "word {odd}, which no program writes");
        }
    }

    /// R-014's records: a counted change refused, the file's device and
    /// inode, which end of a rename it was, whether a folder, whether it
    /// tripped the limit or the moved map had no room, and each end's name;
    /// and a change under a build folder not yet judged, asked of the
    /// daemon, the folder's device, inode and generation and its parent's
    /// inode and generation, and whether its file system is ext4.
    #[test]
    fn r014s_records_name_the_change_and_the_folder_asked_of() {
        for kind in [Kind::BulkUnlink, Kind::BulkRename, Kind::BulkTrunc, Kind::BulkLink] {
            for (over, folder, tripped, full, busy) in [(false, false, true, false, false), (true, false, false, false, false), (false, true, false, true, false), (false, false, false, false, true)] {
                let mut e = event(kind, Target::Bulk { dev: 0x0080_0002, ino: 0x1_0000_0042, over, folder, tripped, full, busy, source: b"report.odt".to_vec(), destination: b"x".to_vec() });
                (e.rule, e.peer, e.cookie) = (14, 0, 0);
                let b = bytes(&e);
                assert_eq!(
                    u32::from_le_bytes(b[END..END + 4].try_into().unwrap()),
                    u32::from(over) | (u32::from(folder) << 1) | (u32::from(tripped) << 3) | (u32::from(full) << 4) | (u32::from(busy) << 5)
                );
                assert_eq!(parse(&b), Ok(e), "{kind:?}");
            }
        }
        let mut ask = event(Kind::BulkAsk, Target::Ask { dev: 0x0080_0002, ino: 77, generation: 0xdead_beef, parent_ino: 76, parent_generation: 0x1234, ext4: true });
        (ask.rule, ask.verdict, ask.peer, ask.cookie) = (14, Verdict::Told, 0, 0);
        let b = bytes(&ask);
        assert_eq!(u32::from_le_bytes(b[KIND..KIND + 4].try_into().unwrap()), 13);
        assert_eq!(u64::from_le_bytes(b[NAME..NAME + 8].try_into().unwrap()), 76, "the parent's inode");
        assert_eq!(parse(&b), Ok(ask));
    }

    /// R-023's record: the destination, IPv4 as IPv6 maps it, or none
    /// where none was read; its class, the hook, the socket's family, type
    /// and protocol, and the profile index; a class no program writes
    /// refused.
    #[test]
    fn a_network_record_names_its_destination_and_class() {
        for (addr, send) in [(Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 66))), false), (Some("2001:db8::66".parse().unwrap()), true), (None, true)] {
            let mut e = event(Kind::Net, Target::Net { addr, port: 443, class: policy::net::Class::Other, send, received: false, family: 2, kind: 2, protocol: 17, index: 0x14 });
            (e.rule, e.peer) = (23, 0);
            let b = bytes(&e);
            assert_eq!(u32::from_le_bytes(b[KIND..KIND + 4].try_into().unwrap()), 15);
            assert_eq!(parse(&b), Ok(e), "{addr:?}");
        }
        // A received socket: neither a connection's nor a send's own hook.
        let mut e = event(
            Kind::Net,
            Target::Net { addr: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 66))), port: 443, class: policy::net::Class::Other, send: false, received: true, family: 2, kind: 1, protocol: 6, index: 0x14 },
        );
        (e.rule, e.peer) = (23, 0);
        let b = bytes(&e);
        assert_eq!(parse(&b), Ok(e), "a received socket");
        let mut e = event(Kind::Net, Target::Net { addr: None, port: 53, class: policy::net::Class::Dns, send: false, received: false, family: 10, kind: 1, protocol: 6, index: 1 });
        (e.rule, e.peer) = (23, 0);
        let mut b = bytes(&e);
        b[NAME + super::super::net::F_CLASS] = 99;
        assert!(parse(&b).is_err(), "a class no program writes");
    }

    #[test]
    fn a_record_cut_short_or_of_an_unknown_kind_is_refused() {
        let b = bytes(&event(Kind::Stream, Target::Unix(b"/x".to_vec())));
        assert!(parse(&b[..SIZE - 1]).is_err());
        let mut odd = b.clone();
        odd[KIND] = 15;
        assert!(parse(&odd).is_err());
        let mut odd = b.clone();
        odd[CODE] = 4;
        assert!(parse(&odd).is_err(), "a verdict no program writes");
        let mut odd = b;
        odd[PROGRAM] = 9;
        assert!(parse(&odd).is_ok(), "a program number not known is no program");
    }

    /// A bound name ends at its first NUL; an abstract name, which starts
    /// with one, is kept whole, with the bytes after it up to the last that
    /// is not NUL.
    #[test]
    fn a_bound_name_ends_at_its_first_nul_unless_it_is_abstract() {
        let mut b = bytes(&event(Kind::Stream, Target::Unix(b"/run/user/1000/bus".to_vec())));
        b[NAME + 30] = b'x';
        assert_eq!(parse(&b).unwrap().target, Target::Unix(b"/run/user/1000/bus".to_vec()), "garbage after the NUL is not the name");
        let mut abs = bytes(&event(Kind::Stream, Target::Unix(Vec::new())));
        abs[NAME + 1..NAME + 5].copy_from_slice(b"X11x");
        assert_eq!(parse(&abs).unwrap().target, Target::Unix(b"\0X11x".to_vec()));
    }
}
