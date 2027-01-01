//! Every process's sockets, read as the kernel describes them, and who holds
//! each: `proc_listpids`, `proc_pidinfo` with `PROC_PIDLISTFDS`, then
//! `proc_pidfdinfo` with `PROC_PIDFDSOCKETINFO` for each socket.
//!
//! Three readers share it: `guard-analyse`'s check of who holds the model
//! server's end of a connection (TCP), `guardd`'s listing of who listens on a
//! Unix-domain socket (R-007, R-016), and the exposure inventory's listing
//! of what listens to the network, in `guardd` as root and in `guard` as
//! the developer.
//!
//! Root can read any process's sockets. Anyone else reads only their own
//! account's: another account's processes show no sockets at all, so a
//! listing made by a user lists only that user's. A listing is a snapshot:
//! nothing tells a reader when a socket begins to listen.
//!
//! The kernel's `struct socket_fdinfo` is read as bytes at offsets measured
//! from the macOS 26.5 SDK's `sys/proc_info.h` by `sizeof` and `offsetof`.
//! The tests on this process's own sockets check them on the running kernel.
//!
//! It also makes a daemon's own Unix-domain socket safely ([`listen`]), for
//! `guardd` and any other root daemon that must not depend on it: bound in
//! a slot's folder of its own, then moved to its public path by rename.
//! And it keeps a daemon's standard error on its log file ([`stderr`]).

use std::net::SocketAddr;
use std::time::Instant;

use model::ProcessToken;

mod acl;
pub mod flows;
mod serve;
#[cfg(target_os = "macos")]
pub mod stderr;

#[cfg(target_os = "macos")]
pub use acl::acl_of;
pub use acl::has_acl;
pub use serve::{Reach, SLOT_WAIT, listen, listen_until, moved_to};

/// An Internet socket's protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn name(self) -> &'static str {
        match self {
            Proto::Tcp => "TCP",
            Proto::Udp => "UDP",
        }
    }
}

/// An Internet socket, TCP or UDP, IPv4 or IPv6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inet {
    pub proto: Proto,
    pub local: SocketAddr,
    pub foreign: SocketAddr,
    /// A TCP socket in the listening state (`TSI_S_LISTEN`).
    pub listening: bool,
    /// An IPv6 socket that takes IPv4 too: the kernel marks it as both
    /// (`INI_IPV4` and `INI_IPV6`), as it does a socket bound to `::` with
    /// `IPV6_V6ONLY` off (this crate's tests, on macOS 26.5). Its addresses
    /// are read as IPv4, but a wildcard is given as `::`, as it was bound.
    pub dual: bool,
}

impl Inet {
    /// A socket that waits for others to reach it: a TCP socket listening,
    /// or a UDP socket bound to a port and connected to none.
    pub fn waits(&self) -> bool {
        self.local.port() != 0
            && match self.proto {
                Proto::Tcp => self.listening,
                Proto::Udp => self.foreign.port() == 0 && self.foreign.ip().is_unspecified(),
            }
    }

    /// It waits on an address beyond loopback ([`beyond_loopback`]).
    pub fn exposed(&self) -> bool {
        self.waits() && beyond_loopback(self.local.ip())
    }
}

/// Whether an address a socket is bound to reaches beyond the Mac itself:
/// anything but loopback, 127.0.0.0/8 or `::1`. The wildcard addresses,
/// `0.0.0.0` and `::`, are every address the Mac has, so they reach beyond
/// it. The pure test lives with the classification of listeners.
pub use policy::listen::beyond_loopback;

/// One process's Internet socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    pub pid: i32,
    pub socket: Inet,
}

/// Whose processes to list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whose {
    /// Every process, as only root can read them all.
    All,
    /// One account's processes.
    User(u32),
}

/// What a listing found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scan {
    pub held: Vec<Held>,
    /// The processes listed.
    pub processes: usize,
    /// Processes whose descriptors could not be read whole, so whose
    /// sockets may be missing.
    pub unread: usize,
    /// False if the time allowed ran out before every process was read.
    pub finished: bool,
}

impl Scan {
    /// Every process listed was read whole, in time.
    pub fn whole(&self) -> bool {
        self.finished && self.unread == 0
    }
}

/// A process that holds a socket, as the kernel describes the image it runs
/// now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holder {
    pub token: ProcessToken,
    pub ppid: u32,
    /// Its executable, as the kernel names the file; empty if it cannot.
    pub path: String,
    /// The arguments it was started with, argv[0] first, at most
    /// [`MAX_ARGS`] of them, each cut to [`MAX_ARG`] bytes.
    pub args: Vec<String>,
    pub signing_id: Option<String>,
    pub team_id: Option<String>,
    /// The kernel's code-signing status flags for the image, as
    /// `kern/cs_blobs.h` defines them; None if the kernel cannot say.
    pub cs_flags: Option<u32>,
    /// The code directory hash of the image's code signature: the one
    /// identifier an ad hoc signed forgery of the same path, signing
    /// identifier and team cannot share with the code it copies, since it
    /// is derived from the signed content itself (`guard-broker`'s own
    /// answer, `es-client::broker_answer::CodeFacts`, reads this for
    /// exactly that reason). None if the signature has none, or the
    /// kernel cannot say.
    pub cdhash: Option<[u8; 20]>,
}

/// From `kern/cs_blobs.h` in the macOS 26.5 SDK's Kernel framework: the
/// status flags of a valid signature, an ad hoc one, one the linker made,
/// a platform binary, and a program that has a signature, valid or not. A program the linker signed, as `cargo` builds
/// one, shows the linker's flag and not the ad hoc one (this crate's test
/// binary on macOS 26.5), though `codesign` calls it both.
pub const CS_VALID: u32 = 0x0000_0001;
pub const CS_ADHOC: u32 = 0x0000_0002;
pub const CS_LINKER_SIGNED: u32 = 0x0002_0000;
pub const CS_PLATFORM_BINARY: u32 = 0x0400_0000;
pub const CS_SIGNED: u32 = 0x2000_0000;

impl Holder {
    /// An Apple platform binary.
    pub fn platform(&self) -> bool {
        self.cs_flags.is_some_and(|f| f & CS_PLATFORM_BINARY != 0)
    }

    /// Signed ad hoc, by no one: by hand or by the linker.
    pub fn adhoc(&self) -> bool {
        self.cs_flags.is_some_and(|f| f & (CS_ADHOC | CS_LINKER_SIGNED) != 0)
    }

    /// The kernel counts its signature valid.
    pub fn valid(&self) -> bool {
        self.cs_flags.is_some_and(|f| f & CS_VALID != 0)
    }

    /// Apple's own `ssh-agent` as launchd runs it for a job of `uid`'s:
    /// `/usr/bin/ssh-agent -l`, by its signing identifier, a valid platform
    /// signature, launchd's child, as `uid`. With `-l` it takes its socket
    /// from launchd alone, so outside a job it cannot start; Guard's keys'
    /// job runs it so, as Apple's own job does. The proxy knows the keys'
    /// agent by this, and `guardd` the sockets it listens on.
    pub fn launchd_ssh_agent(&self, uid: u32) -> bool {
        self.token.users.euid == uid
            && self.ppid == 1
            && self.path == APPLE_SSH_AGENT
            && self.signing_id.as_deref() == Some(policy::SSH_AGENT_ID)
            && self.platform()
            && self.valid()
            && self.args.iter().map(String::as_str).eq([APPLE_SSH_AGENT, "-l"])
    }
}

/// Apple's own `ssh-agent`.
pub const APPLE_SSH_AGENT: &str = "/usr/bin/ssh-agent";

/// The most arguments a [`Holder`] keeps, and the most bytes of each.
pub const MAX_ARGS: usize = 64;
pub const MAX_ARG: usize = 1024;

/// Every Internet socket of `whose` processes, TCP and UDP, IPv4 and IPv6,
/// read until `stop`. None if the processes cannot be listed at all.
pub fn internet(whose: Whose, stop: Instant) -> Option<Scan> {
    sys::internet(whose, stop)
}

/// What one process holds of the network.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Holding {
    /// Its Internet sockets, each with the kernel's own handle for it.
    pub sockets: Vec<(u64, Inet)>,
    /// Whether it holds a channel to the network that is no socket, as
    /// macOS's own frameworks open one, and which names no destination.
    pub channel: bool,
    /// Whether every descriptor was read.
    pub whole: bool,
}

/// What process `pid` holds of the network, reading at most `most` of its
/// sockets and leaving out any whose handle is in `read`, to which each one
/// read is added; nothing if it has ended or cannot be read. Of a process that
/// holds more, each `turn` reads the next `most`, and round again.
pub fn internet_of(pid: i32, most: usize, turn: usize, read: &mut std::collections::HashSet<u64>) -> Holding {
    sys::internet_of(pid, most, turn, read)
}

/// What the kernel says of process `pid` now; None if it has ended, cannot
/// be read, or changed while it was read.
pub fn holder(pid: i32) -> Option<Holder> {
    sys::holder(pid)
}

/// The image `pid` runs now, from its audit token: its key, and who it
/// runs as.
pub fn pid_token(pid: i32) -> Option<ProcessToken> {
    sys::pid_token(pid)
}

/// The executable of `pid`, as the kernel names its file.
pub fn exec_path(pid: i32) -> Option<String> {
    sys::exec_path(pid)
}

/// The arguments in a `KERN_PROCARGS2` area, argv[0] first, as the kernel
/// lays the area out: the argument count, the executable's path, NULs that
/// start the arguments on an 8-byte boundary from the path's first byte,
/// then that many arguments. Empty if the area is not laid out so. At most
/// [`MAX_ARGS`], each cut to [`MAX_ARG`] bytes.
pub fn argv(area: &[u8]) -> Vec<String> {
    let Some((argc, rest)) = area.split_first_chunk::<4>() else {
        return Vec::new();
    };
    let Ok(argc) = usize::try_from(i32::from_ne_bytes(*argc)) else {
        return Vec::new();
    };
    let Some(path) = rest.iter().position(|&b| b == 0).map(|p| p + 1) else {
        return Vec::new();
    };
    let start = path.next_multiple_of(8);
    match rest.get(path..start) {
        Some(pad) if pad.iter().all(|&b| b == 0) => {}
        _ => return Vec::new(),
    }
    rest[start..]
        .split_inclusive(|&b| b == 0)
        .filter_map(|s| s.strip_suffix(&[0]))
        .take(argc.min(MAX_ARGS))
        .map(|s| String::from_utf8_lossy(&s[..s.len().min(MAX_ARG)]).into_owned())
        .collect()
}

#[cfg(target_os = "macos")]
pub use sys::{MOST_FDS, SocketFdInfo, holds, listens_at, peer_handle, peer_token, pids_of, socket_fds, unix_listeners, unix_listeners_within};

#[cfg(target_os = "macos")]
mod sys {
    use std::ffi::{CStr, c_int, c_uint, c_void};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::ptr;
    use std::time::Instant;

    use model::ProcessToken;

    use super::{Held, Holder, Inet, MAX_ARG, Proto, Scan, Whose, argv};

    /// From <sys/proc_info.h> in the macOS 26.5 SDK, which the libc crate
    /// does not carry: proc_listpids' filters for every process and for
    /// one user's, proc_pidfdinfo's socket flavour, the kinds of an
    /// Internet socket's details (`SOCKINFO_IN`), a TCP socket's
    /// (`SOCKINFO_TCP`) and a Unix-domain socket's (`SOCKINFO_UN`), a TCP
    /// socket's listening state, and the address versions an Internet
    /// socket's details name.
    const PROC_ALL_PIDS: u32 = 1;
    const PROC_UID_ONLY: u32 = 4;
    const PROC_PIDFDSOCKETINFO: c_int = 3;
    const SOCKINFO_IN: i32 = 1;
    const SOCKINFO_TCP: i32 = 2;
    const SOCKINFO_UN: i32 = 3;
    const TSI_S_LISTEN: i32 = 1;
    const INI_IPV4: u8 = 0x1;
    const INI_IPV6: u8 = 0x2;
    /// The size of `struct socket_fdinfo`, and the byte offsets in it of
    /// `psi.soi_protocol`, `psi.soi_family`, `psi.soi_options` and
    /// `psi.soi_kind`; of the Internet details, `insi_fport`,
    /// `insi_lport`, `insi_vflag`, `insi_faddr` and `insi_laddr`, which are
    /// at the same place in `pri_in` and in `pri_tcp.tcpsi_ini`; of
    /// `pri_tcp.tcpsi_state`; and of a Unix-domain socket's bound address,
    /// `pri_un.unsi_addr`, a `struct sockaddr_un` in a union of
    /// SOCK_MAXADDRLEN (255) bytes. From the macOS 26.5 SDK's header by
    /// `sizeof` and `offsetof`.
    const SOCKET_FDINFO_SIZE: usize = 792;
    const AT_PROTOCOL: usize = 180;
    const AT_FAMILY: usize = 184;
    const AT_OPTIONS: usize = 188;
    const AT_KIND: usize = 256;
    const AT_FPORT: usize = 264;
    const AT_LPORT: usize = 268;
    const AT_VFLAG: usize = 288;
    const AT_FADDR: usize = 296;
    const AT_LADDR: usize = 312;
    const AT_TCP_STATE: usize = 344;
    const AT_UN_ADDR: usize = 280;
    const UN_ADDR_ROOM: usize = 255;
    /// And of `psi.soi_so`, the socket's own handle, and of a Unix-domain
    /// socket's `pri_un.unsi_conn_so`, the handle of the socket it is
    /// connected to, both 64-bit, by `offsetof` in the same header.
    const AT_SO: usize = 160;
    const AT_UN_CONN_SO: usize = 264;
    /// In `struct in4in6_addr`, the IPv4 address follows three words of
    /// padding.
    const V4_IN_46: usize = 12;

    /// A `struct socket_fdinfo`, read as bytes at the offsets above.
    #[repr(C, align(8))]
    pub struct SocketFdInfo([u8; SOCKET_FDINFO_SIZE]);

    impl Default for SocketFdInfo {
        fn default() -> Self {
            SocketFdInfo([0; SOCKET_FDINFO_SIZE])
        }
    }

    impl SocketFdInfo {
        /// Read descriptor `fd` of process `pid`; false if it is not a
        /// socket now, or cannot be read.
        pub fn read(&mut self, pid: libc::pid_t, fd: i32) -> bool {
            // SAFETY: `self.0` is writable for SOCKET_FDINFO_SIZE bytes, the
            // size of the socket_fdinfo PROC_PIDFDSOCKETINFO fills.
            let got = unsafe {
                libc::proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, self.0.as_mut_ptr().cast(), SOCKET_FDINFO_SIZE as c_int)
            };
            usize::try_from(got).is_ok_and(|g| g == SOCKET_FDINFO_SIZE)
        }

        fn bytes<const N: usize>(&self, at: usize) -> [u8; N] {
            let mut b = [0; N];
            b.copy_from_slice(&self.0[at..at + N]);
            b
        }

        fn int(&self, at: usize) -> i32 {
            i32::from_ne_bytes(self.bytes(at))
        }

        /// A port as the kernel keeps it: in network byte order, in the low
        /// sixteen bits of an int.
        fn port(&self, at: usize) -> u16 {
            u16::from_be(self.int(at) as u16)
        }

        /// IPv4 first where the kernel marks both, as it marks a connection
        /// a dual-stack socket took from an IPv4 peer, whose ends are IPv4.
        fn ip(&self, at: usize, vflag: u8) -> Option<IpAddr> {
            if vflag & INI_IPV4 != 0 {
                Some(IpAddr::V4(Ipv4Addr::from(self.bytes::<4>(at + V4_IN_46))))
            } else if vflag & INI_IPV6 != 0 {
                Some(IpAddr::V6(Ipv6Addr::from(self.bytes::<16>(at))))
            } else {
                None
            }
        }

        /// The Internet socket this is, TCP or UDP, if it is one.
        pub fn inet(&self) -> Option<Inet> {
            let family = self.int(AT_FAMILY);
            if family != libc::AF_INET && family != libc::AF_INET6 {
                return None;
            }
            let proto = match self.int(AT_KIND) {
                SOCKINFO_TCP => Proto::Tcp,
                SOCKINFO_IN if self.int(AT_PROTOCOL) == libc::IPPROTO_UDP => Proto::Udp,
                _ => return None,
            };
            let vflag = self.0[AT_VFLAG];
            let dual = vflag & (INI_IPV4 | INI_IPV6) == INI_IPV4 | INI_IPV6;
            // A dual-stack wildcard, read as 0.0.0.0, was bound as `::`.
            let wild = |ip: IpAddr| if dual && ip.is_unspecified() { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { ip };
            Some(Inet {
                proto,
                local: SocketAddr::new(wild(self.ip(AT_LADDR, vflag)?), self.port(AT_LPORT)),
                foreign: SocketAddr::new(wild(self.ip(AT_FADDR, vflag)?), self.port(AT_FPORT)),
                listening: proto == Proto::Tcp && self.int(AT_TCP_STATE) == TSI_S_LISTEN,
                dual,
            })
        }

        /// The socket's own handle, as the kernel hashes its address.
        pub fn handle(&self) -> u64 {
            u64::from_ne_bytes(self.bytes(AT_SO))
        }

        /// The handle of the socket a Unix-domain socket is connected to,
        /// if this is one and it is connected.
        pub fn peer(&self) -> Option<u64> {
            if self.int(AT_FAMILY) != libc::AF_UNIX || self.int(AT_KIND) != SOCKINFO_UN {
                return None;
            }
            let h = u64::from_ne_bytes(self.bytes(AT_UN_CONN_SO));
            (h != 0).then_some(h)
        }

        /// The path a listening Unix-domain socket is bound to, if this is
        /// one.
        pub fn listening_path(&self) -> Option<String> {
            let family = self.int(AT_FAMILY);
            let kind = self.int(AT_KIND);
            let options = i32::from(i16::from_ne_bytes(self.bytes(AT_OPTIONS)));
            if family != libc::AF_UNIX || kind != SOCKINFO_UN || options & libc::SO_ACCEPTCONN == 0 {
                return None;
            }
            // sun_len, sun_family, then the path, up to its NUL; a length not
            // set leaves only the NUL to end it.
            let len = match usize::from(self.0[AT_UN_ADDR]) {
                n if n > 2 => n - 2,
                _ => UN_ADDR_ROOM,
            }
            .min(UN_ADDR_ROOM - 2);
            let path = &self.0[AT_UN_ADDR + 2..AT_UN_ADDR + 2 + len];
            let end = path.iter().position(|&b| b == 0).unwrap_or(path.len());
            (end > 0).then(|| String::from_utf8_lossy(&path[..end]).into_owned())
        }
    }

    /// The pids `filter` with `arg` selects; None if they cannot be listed
    /// whole.
    fn pids(filter: u32, arg: u32) -> Option<Vec<libc::pid_t>> {
        let size = size_of::<libc::pid_t>();
        // SAFETY: a null buffer of no size asks only for the room needed.
        let n = unsafe { libc::proc_listpids(filter, arg, ptr::null_mut(), 0) };
        let mut room = usize::try_from(n).ok()? / size + 64;
        for _ in 0..4 {
            let mut pids: Vec<libc::pid_t> = vec![0; room];
            let bytes = c_int::try_from(room * size).ok()?;
            // SAFETY: `pids` is writable for `bytes` bytes.
            let got = unsafe { libc::proc_listpids(filter, arg, pids.as_mut_ptr().cast(), bytes) };
            let got = usize::try_from(got).ok()? / size;
            // A full buffer may have left some out: try again with more room.
            if got < room {
                pids.truncate(got);
                pids.retain(|&p| p > 0);
                return Some(pids);
            }
            room *= 2;
        }
        None
    }

    /// The pids of `uid`'s processes; None if they cannot be listed whole.
    pub fn pids_of(uid: u32) -> Option<Vec<libc::pid_t>> {
        pids(PROC_UID_ONLY, uid)
    }

    fn pids_whose(whose: Whose) -> Option<Vec<libc::pid_t>> {
        match whose {
            Whose::All => pids(PROC_ALL_PIDS, 0),
            Whose::User(uid) => pids_of(uid),
        }
    }

    /// The most descriptors of one process a listing reads, far above the
    /// most a process may open on macOS 26 (`kern.maxfilesperproc`,
    /// unverified as a fixed figure), so that only a race, a table grown
    /// each time it was read, leaves one unread.
    pub const MOST_FDS: usize = 1 << 20;

    /// The open file descriptors of `pid` that are sockets, into `fds`,
    /// reading at most `most`; empty if it has ended or cannot be read.
    /// True if they were read whole, or there were none to read; false if
    /// they could not be, which a listing then takes as unsure, never
    /// as "no sockets". The room is first asked of the kernel, which with
    /// no buffer gives the size of the process's descriptor table and a
    /// little over, then doubled while a read fills it.
    pub fn socket_fds(pid: libc::pid_t, fds: &mut Vec<libc::proc_fdinfo>, most: usize) -> bool {
        let whole = all_fds(pid, fds, most);
        fds.retain(|f| f.proc_fdtype == libc::PROX_FDTYPE_SOCKET as u32);
        whole
    }

    /// As [`socket_fds`], with every kind of descriptor.
    fn all_fds(pid: libc::pid_t, fds: &mut Vec<libc::proc_fdinfo>, most: usize) -> bool {
        let size = size_of::<libc::proc_fdinfo>();
        // SAFETY: a null buffer of no size asks only for the room needed.
        let needed = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, ptr::null_mut(), 0) };
        let mut room = usize::try_from(needed).map_or(0, |n| n / size).saturating_add(32).max(256);
        while room <= most {
            fds.clear();
            fds.resize(room, libc::proc_fdinfo { proc_fd: 0, proc_fdtype: 0 });
            let Ok(bytes) = c_int::try_from(room * size) else {
                break;
            };
            // SAFETY: `fds` holds `room` proc_fdinfo values, writable for
            // `bytes` bytes, as PROC_PIDLISTFDS needs.
            let got = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, fds.as_mut_ptr().cast(), bytes) };
            // It has ended, or cannot be read: no sockets.
            let Ok(got) = usize::try_from(got) else {
                fds.clear();
                return true;
            };
            if got / size < room {
                fds.truncate(got / size);
                return true;
            }
            room *= 2;
        }
        fds.clear();
        false
    }

    /// Every process of `uid` with a listening Unix-domain socket bound to a
    /// path, with that path as it gave it. None if the processes cannot be
    /// listed whole, or one process's descriptors cannot be, or the
    /// scan runs past `stop`. A process that ends meanwhile is passed over.
    pub fn unix_listeners(uid: u32, stop: Instant) -> Option<Vec<(libc::pid_t, String)>> {
        unix_listeners_within(uid, stop, MOST_FDS)
    }

    /// [`unix_listeners`], reading at most `most` descriptors of each
    /// process.
    pub fn unix_listeners_within(uid: u32, stop: Instant, most: usize) -> Option<Vec<(libc::pid_t, String)>> {
        let mut out = Vec::new();
        let mut fds = Vec::new();
        let mut info = SocketFdInfo::default();
        for pid in pids_of(uid)? {
            if Instant::now() >= stop {
                return None;
            }
            if !socket_fds(pid, &mut fds, most) {
                return None;
            }
            for f in &fds {
                if info.read(pid, f.proc_fd)
                    && let Some(path) = info.listening_path()
                {
                    out.push((pid, path));
                }
            }
        }
        Some(out)
    }

    /// The handle of the socket at the other end of this process's own
    /// Unix-domain connection `fd` (`unsi_conn_so`), as the kernel hashes a
    /// socket's address for anyone who reads it; None if `fd` is not a
    /// connected Unix-domain socket. That handle is the one the other end's
    /// holder shows as its own socket's (`soi_so`), so [`holds`] finds who
    /// holds the other end.
    pub fn peer_handle(fd: c_int) -> Option<u64> {
        let mut info = SocketFdInfo::default();
        // SAFETY: getpid has no preconditions.
        if !info.read(unsafe { libc::getpid() }, fd) {
            return None;
        }
        info.peer()
    }

    /// Whether process `pid` holds, on any descriptor, the socket whose
    /// handle is `handle` (`soi_so`): None if its descriptors cannot be
    /// read whole, so that a caller never takes "unreadable" for "not held".
    /// Root reads any process's; anyone else only their own account's.
    pub fn holds(pid: libc::pid_t, handle: u64) -> Option<bool> {
        let mut fds = Vec::new();
        if !socket_fds(pid, &mut fds, MOST_FDS) {
            return None;
        }
        let mut info = SocketFdInfo::default();
        Some(fds.iter().any(|f| info.read(pid, f.proc_fd) && info.handle() == handle))
    }

    /// Whether process `pid` holds a listening Unix-domain socket bound at
    /// `path`, as the kernel names its address: None if its descriptors
    /// cannot be read whole.
    pub fn listens_at(pid: libc::pid_t, path: &str) -> Option<bool> {
        let mut fds = Vec::new();
        if !socket_fds(pid, &mut fds, MOST_FDS) {
            return None;
        }
        let mut info = SocketFdInfo::default();
        Some(fds.iter().any(|f| info.read(pid, f.proc_fd) && info.listening_path().as_deref() == Some(path)))
    }

    /// The audit token of the process at the other end of the Unix-domain
    /// connection `fd`, from `LOCAL_PEERTOKEN` (the macOS 26.5 SDK's
    /// `sys/un.h`). XNU reads it when asked, not at the connection: it names
    /// the process that last sent or read on the other end, as that pid is
    /// at the call, and fails with `EINVAL` once that process has ended
    /// (measured on macOS 26).
    pub fn peer_token(fd: c_int) -> std::io::Result<ProcessToken> {
        let mut raw = [0u32; 8];
        let mut len = size_of::<[u32; 8]>() as libc::socklen_t;
        // SAFETY: `raw` is a writable audit_token_t, eight natural_t, and
        // `len` holds its size, as getsockopt(2) needs for LOCAL_PEERTOKEN.
        let r = unsafe { libc::getsockopt(fd, libc::SOL_LOCAL, libc::LOCAL_PEERTOKEN, raw.as_mut_ptr().cast(), &mut len) };
        if r != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if len as usize != size_of::<[u32; 8]>() {
            return Err(std::io::Error::other(format!("LOCAL_PEERTOKEN gave {len} bytes, not an audit token's 32")));
        }
        Ok(ProcessToken::from_fields(raw))
    }

    /// A Skywalk channel's descriptor type (`PROX_FDTYPE_CHANNEL`, the macOS
    /// 26.5 SDK's `sys/proc_info.h`), which `libc` does not name.
    const FDTYPE_CHANNEL: u32 = 10;

    pub(super) fn internet_of(pid: libc::pid_t, most: usize, turn: usize, read: &mut std::collections::HashSet<u64>) -> super::Holding {
        let mut fds = Vec::new();
        let listed = all_fds(pid, &mut fds, MOST_FDS);
        let channel = fds.iter().any(|f| f.proc_fdtype == FDTYPE_CHANNEL);
        fds.retain(|f| f.proc_fdtype == libc::PROX_FDTYPE_SOCKET as u32);
        let mut info = SocketFdInfo::default();
        let from = turn.wrapping_mul(most) % fds.len().max(1);
        let sockets = fds.iter().cycle().skip(from).take(most.min(fds.len())).filter_map(|f| if info.read(pid, f.proc_fd) { info.inet().map(|s| (info.handle(), s)) } else { None }).filter(|(h, _)| read.insert(*h)).collect();
        super::Holding { sockets, channel, whole: listed && fds.len() <= most }
    }

    pub(super) fn internet(whose: Whose, stop: Instant) -> Option<Scan> {
        let pids = pids_whose(whose)?;
        let mut scan = Scan {
            processes: pids.len(),
            ..Scan::default()
        };
        let mut fds = Vec::new();
        let mut info = SocketFdInfo::default();
        for pid in pids {
            if Instant::now() >= stop {
                return Some(scan);
            }
            if !socket_fds(pid, &mut fds, MOST_FDS) {
                scan.unread += 1;
                continue;
            }
            for f in &fds {
                if info.read(pid, f.proc_fd)
                    && let Some(socket) = info.inet()
                {
                    scan.held.push(Held { pid, socket });
                }
            }
        }
        scan.finished = true;
        Some(scan)
    }

    /// The audit token of the image `pid` runs now: its task name port,
    /// which root may have for any process and a user for its own, asked
    /// for `TASK_AUDIT_TOKEN`. The port is given back each time.
    pub(super) fn pid_token(pid: libc::pid_t) -> Option<ProcessToken> {
        use mach2::kern_return::KERN_SUCCESS;
        // SAFETY: reads the task's own port name, which never changes.
        let me = unsafe { mach2::traps::mach_task_self() };
        let mut name = 0;
        // SAFETY: `name` is a writable port name.
        if unsafe { mach2::traps::task_name_for_pid(me, pid, &mut name) } != KERN_SUCCESS {
            return None;
        }
        let mut raw = [0u32; 8];
        let mut count = raw.len() as u32;
        // SAFETY: `raw` is an audit_token_t's eight natural_t, `count` its
        // size in natural_t, as TASK_AUDIT_TOKEN requires; the port is ours
        // and given back after.
        let r = unsafe {
            let r = mach2::task::task_info(name, mach2::task_info::TASK_AUDIT_TOKEN, raw.as_mut_ptr().cast(), &mut count);
            mach2::mach_port::mach_port_deallocate(me, name);
            r
        };
        (r == KERN_SUCCESS && raw[5] == pid as u32).then_some(ProcessToken::from_fields(raw))
    }

    pub(super) fn exec_path(pid: libc::pid_t) -> Option<String> {
        let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: `buf` is writable for its whole length.
        let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        let n = usize::try_from(n).ok().filter(|&n| n > 0 && n <= buf.len())?;
        Some(String::from_utf8_lossy(&buf[..n]).into_owned())
    }

    fn parent(pid: libc::pid_t) -> Option<u32> {
        // SAFETY: a plain C struct of integers and byte arrays, for which
        // all zeroes is a valid value.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = c_int::try_from(size_of::<libc::proc_bsdinfo>()).ok()?;
        // SAFETY: `info` is writable for `size` bytes, as PROC_PIDTBSDINFO
        // needs.
        let got = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&raw mut info).cast(), size) };
        (got == size && info.pbi_pid == pid as u32).then_some(info.pbi_ppid)
    }

    /// The longest argument area a process can have (`kern.argmax`).
    fn arg_max() -> usize {
        let mut mib = [libc::CTL_KERN, libc::KERN_ARGMAX];
        let mut value: c_int = 0;
        let mut len = size_of::<c_int>();
        // SAFETY: `value` and `len` describe a writable c_int, and no new
        // value is set.
        let rc = unsafe { libc::sysctl(mib.as_mut_ptr(), 2, (&raw mut value).cast(), &mut len, ptr::null_mut(), 0) };
        match usize::try_from(value) {
            Ok(v) if rc == 0 && v > 0 => v,
            _ => 1 << 20,
        }
    }

    /// A process's arguments, from its argument area as the kernel keeps it
    /// (`KERN_PROCARGS2`). Root can read any process's; a user its own.
    fn arguments(pid: libc::pid_t) -> Vec<String> {
        let mut buf = vec![0u8; arg_max()];
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
        let mut len = buf.len();
        // SAFETY: `buf` is writable for `len` bytes, and no new value is set.
        let rc = unsafe { libc::sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr().cast(), &mut len, ptr::null_mut(), 0) };
        if rc != 0 {
            return Vec::new();
        }
        argv(&buf[..len.min(buf.len())])
    }

    /// From <sys/codesign.h>, which the SDK does not ship: the `csops`
    /// operations that copy out the status flags, the code directory hash,
    /// the signing identifier and the team ID of the code signature the
    /// kernel loaded with an image, as `guardd`'s start-up seed reads them.
    const CS_OPS_STATUS: c_uint = 0;
    const CS_OPS_CDHASH: c_uint = 5;
    const CS_OPS_IDENTITY: c_uint = 11;
    const CS_OPS_TEAMID: c_uint = 14;
    /// What the kernel puts before each string: a blob header.
    const CS_BLOB_HEADER: usize = 8;
    /// The code directory hash's own fixed length: unlike a string op,
    /// CS_OPS_CDHASH carries no header and refuses a buffer of any other
    /// size.
    const CDHASH_LEN: usize = 20;

    unsafe extern "C" {
        /// libsystem_kernel's wrapper of the `csops_audittoken` system call.
        /// It answers only for the image `token` names.
        fn csops_audittoken(pid: libc::pid_t, ops: c_uint, useraddr: *mut c_void, usersize: usize, token: *mut [u32; 8]) -> c_int;
    }

    fn cs_flags(token: ProcessToken) -> Option<u32> {
        let mut flags: u32 = 0;
        let mut raw = token.fields();
        // SAFETY: `flags` is writable for its four bytes, the size of the
        // status CS_OPS_STATUS copies out, and `raw` is an audit token, its
        // fields in its own order (`ProcessToken::fields`), which the call
        // only reads.
        let rc = unsafe {
            csops_audittoken(token.key.pid as libc::pid_t, CS_OPS_STATUS, (&raw mut flags).cast(), size_of::<u32>(), &mut raw)
        };
        (rc == 0).then_some(flags)
    }

    /// The code directory hash of an image's code signature; None where the
    /// signature has none, or the kernel cannot say.
    fn cdhash(token: ProcessToken) -> Option<[u8; 20]> {
        let mut buf = [0u8; CDHASH_LEN];
        let mut raw = token.fields();
        // SAFETY: `buf` is writable for CDHASH_LEN bytes, the exact size
        // CS_OPS_CDHASH requires, and `raw` is an audit token, which the
        // call only reads.
        let rc = unsafe { csops_audittoken(token.key.pid as libc::pid_t, CS_OPS_CDHASH, buf.as_mut_ptr().cast(), buf.len(), &mut raw) };
        (rc == 0).then_some(buf)
    }

    /// One of the kernel's strings for an image's code signature; None where
    /// the signature has none, or the kernel cannot say. An identifier
    /// longer than the room is left out rather than read again.
    fn code_string(token: ProcessToken, op: c_uint) -> Option<String> {
        let mut buf = vec![0u8; CS_BLOB_HEADER + 256];
        let mut raw = token.fields();
        // SAFETY: `buf` is writable for its whole length, and `raw` is an
        // audit token, which the call only reads.
        let rc = unsafe { csops_audittoken(token.key.pid as libc::pid_t, op, buf.as_mut_ptr().cast(), buf.len(), &mut raw) };
        if rc != 0 {
            return None;
        }
        let s = CStr::from_bytes_until_nul(buf.get(CS_BLOB_HEADER..)?).ok()?;
        (!s.is_empty()).then(|| String::from_utf8_lossy(s.to_bytes()).into_owned())
    }

    pub(super) fn holder(pid: libc::pid_t) -> Option<Holder> {
        let before = pid_token(pid)?;
        let ppid = parent(pid)?;
        let path = exec_path(pid).unwrap_or_default();
        let mut args = arguments(pid);
        for a in &mut args {
            // A byte the area held that is not UTF-8 reads as three.
            let mut end = a.len().min(MAX_ARG);
            while !a.is_char_boundary(end) {
                end -= 1;
            }
            a.truncate(end);
        }
        let cs_flags = cs_flags(before);
        let cdhash = cdhash(before);
        let signing_id = code_string(before, CS_OPS_IDENTITY);
        let team_id = code_string(before, CS_OPS_TEAMID);
        let after = pid_token(pid)?;
        // An exec, or a new process given the same pid, changes the
        // pidversion: an equal key means every read saw the same image.
        (before.key == after.key).then_some(Holder {
            token: after,
            ppid,
            path,
            args,
            signing_id,
            team_id,
            cs_flags,
            cdhash,
        })
    }
}

/// Elsewhere there are no such sockets to read.
#[cfg(not(target_os = "macos"))]
mod sys {
    use std::time::Instant;

    use model::ProcessToken;

    use super::{Holder, Scan, Whose};

    pub(super) fn internet_of(_pid: i32, _most: usize, _turn: usize, _read: &mut std::collections::HashSet<u64>) -> super::Holding {
        super::Holding::default()
    }

    pub(super) fn internet(_: Whose, _: Instant) -> Option<Scan> {
        None
    }

    pub(super) fn holder(_: i32) -> Option<Holder> {
        None
    }

    pub(super) fn pid_token(_: i32) -> Option<ProcessToken> {
        None
    }

    pub(super) fn exec_path(_: i32) -> Option<String> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inet(proto: Proto, local: &str, foreign: &str, listening: bool) -> Inet {
        Inet { proto, local: local.parse().unwrap(), foreign: foreign.parse().unwrap(), listening, dual: false }
    }

    /// A socket held above more descriptors than one reading takes is read at
    /// one of the next, and the process is said not to be read whole.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_socket_past_one_reading_is_read_at_another() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let _low: Vec<_> = (0..64).map(|_| a.try_clone().unwrap()).collect();
        let last = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = last.local_addr().unwrap();
        let pid = std::process::id() as i32;
        // Enough turns for whatever other tests of this process hold too.
        let found = (0..200).any(|turn| {
            let h = super::internet_of(pid, 16, turn, &mut std::collections::HashSet::new());
            assert!(!h.whole);
            h.sockets.iter().any(|(_, s)| s.local == at)
        });
        assert!(found);
        assert!(super::internet_of(pid, 1 << 16, 3, &mut std::collections::HashSet::new()).whole);
    }

    /// A TCP socket waits only while listening; a UDP socket while bound to
    /// a port and connected to none.
    #[test]
    fn a_socket_waits_when_it_listens_or_is_bound_unconnected() {
        assert!(inet(Proto::Tcp, "0.0.0.0:22", "0.0.0.0:0", true).exposed());
        assert!(!inet(Proto::Tcp, "127.0.0.1:9229", "0.0.0.0:0", true).exposed());
        assert!(inet(Proto::Tcp, "127.0.0.1:9229", "0.0.0.0:0", true).waits());
        assert!(!inet(Proto::Tcp, "192.168.1.2:50000", "17.0.0.1:443", false).waits(), "a connection");
        assert!(inet(Proto::Udp, "[::]:5353", "[::]:0", false).exposed());
        assert!(!inet(Proto::Udp, "192.168.1.2:50001", "1.1.1.1:53", false).waits(), "a connected UDP socket");
        assert!(!inet(Proto::Udp, "0.0.0.0:0", "0.0.0.0:0", false).waits(), "bound to no port");
    }

    /// Apple's agent as launchd runs it for the account's job, and nothing
    /// else: not a copy, another signature or arguments, an invalid or
    /// non-platform signature, a child of anything but launchd, or another
    /// account's.
    #[test]
    fn apples_agent_as_launchd_runs_it_is_told_apart() {
        let apple = Holder {
            token: ProcessToken { key: model::ProcessKey { pid: 50, generation: 1 }, users: model::Users { auid: 501, euid: 501, egid: 20, ruid: 501, rgid: 20, asid: 7 } },
            ppid: 1,
            path: APPLE_SSH_AGENT.into(),
            args: vec![APPLE_SSH_AGENT.into(), "-l".into()],
            signing_id: Some(policy::SSH_AGENT_ID.into()),
            team_id: None,
            cs_flags: Some(CS_VALID | CS_PLATFORM_BINARY),
            cdhash: None,
        };
        assert!(apple.launchd_ssh_agent(501));
        assert!(!apple.launchd_ssh_agent(502), "another account's");
        type Change = fn(&mut Holder);
        let changes: [(&str, Change); 7] = [
            ("a copy elsewhere", |h| h.path = "/Users/dev/ssh-agent".into()),
            ("another signature", |h| h.signing_id = Some("dev.agent".into())),
            ("not a platform binary", |h| h.cs_flags = Some(CS_VALID)),
            ("a signature not valid", |h| h.cs_flags = Some(CS_PLATFORM_BINARY)),
            ("started with other arguments", |h| h.args = vec![APPLE_SSH_AGENT.into(), "-a".into(), "/tmp/s".into()]),
            ("not launchd's child", |h| h.ppid = 700),
            ("run as another account", |h| h.token.users.euid = 502),
        ];
        for (why, change) in changes {
            let mut h = apple.clone();
            change(&mut h);
            assert!(!h.launchd_ssh_agent(501), "{why}");
        }
    }

    #[test]
    fn arguments_are_read_from_a_procargs_area() {
        let mut area = 3i32.to_ne_bytes().to_vec();
        area.extend_from_slice(b"/usr/bin/node\0");
        // The path's 14 bytes, padded to 16 from its first byte.
        area.extend_from_slice(&[0, 0]);
        area.extend_from_slice(b"node\0--inspect=0.0.0.0:9229\0server.js\0HOME=/Users/e2\0\0");
        assert_eq!(argv(&area), ["node", "--inspect=0.0.0.0:9229", "server.js"]);
        assert!(argv(&area[..3]).is_empty());
        let mut bad = area.clone();
        bad[4 + 14] = b'x';
        assert!(argv(&bad).is_empty(), "padding that is not NULs is not the kernel's layout");
        let mut long = 1i32.to_ne_bytes().to_vec();
        long.extend_from_slice(b"/x\0\0\0\0\0\0");
        long.extend_from_slice(&vec![b'a'; MAX_ARG + 10]);
        long.push(0);
        assert_eq!(argv(&long)[0].len(), MAX_ARG);
    }

    #[test]
    fn a_holders_signature_reads_from_its_flags() {
        let h = |f| Holder {
            token: ProcessToken::default(),
            ppid: 1,
            path: String::new(),
            args: vec![],
            signing_id: None,
            team_id: None,
            cs_flags: f,
            cdhash: None,
        };
        assert!(h(Some(CS_VALID | CS_PLATFORM_BINARY)).platform());
        assert!(h(Some(CS_VALID | CS_ADHOC)).adhoc() && !h(Some(CS_VALID | CS_ADHOC)).platform());
        assert!(h(Some(CS_VALID | CS_LINKER_SIGNED)).adhoc());
        assert!(!h(None).valid() && !h(None).adhoc() && !h(None).platform());
    }

    #[cfg(target_os = "macos")]
    mod on_macos {
        use super::*;
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream, UdpSocket};
        use std::time::Duration;

        fn me() -> i32 {
            std::process::id() as i32
        }

        fn my_uid() -> u32 {
            // SAFETY: getuid has no arguments and cannot fail.
            unsafe { libc::getuid() }
        }

        /// Held by every test here that makes a socket, for as long as it
        /// runs. A socket's handle is the kernel's hash of its address, and
        /// a socket closed in this process leaves that address to the next
        /// one made in it, by any thread: run beside the others, a test
        /// that looks for a closed end's handle found it again on a socket
        /// another test had just made (a TCP listener, a Unix-domain pair
        /// or listener). One at a time, no socket of another test in
        /// this module can be made while it looks.
        static MAKING: std::sync::Mutex<()> = std::sync::Mutex::new(());

        fn alone() -> std::sync::MutexGuard<'static, ()> {
            MAKING.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
        }

        /// This process's own sockets, as a listing of its account's
        /// processes finds them.
        fn mine() -> Vec<Inet> {
            let scan = internet(Whose::User(my_uid()), Instant::now() + Duration::from_secs(30)).expect("listed");
            assert!(scan.finished, "{scan:?}");
            scan.held.iter().filter(|h| h.pid == me()).map(|h| h.socket).collect()
        }

        /// This process's own TCP listeners and UDP sockets on 0.0.0.0, ::,
        /// 127.0.0.1 and ::1 are each found, at their address and port, read at
        /// the offsets measured from the SDK; and only those on 0.0.0.0 and ::
        /// are beyond loopback. It also settles that a UDP socket reports as
        /// `SOCKINFO_IN`.
        #[test]
        fn own_listeners_are_found_and_only_those_beyond_loopback_are_exposed() {
            let _alone = alone();
            let addrs: [IpAddr; 4] =
                [Ipv4Addr::UNSPECIFIED.into(), Ipv6Addr::UNSPECIFIED.into(), Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()];
            let tcp: Vec<TcpListener> = addrs.iter().map(|a| TcpListener::bind((*a, 0)).unwrap()).collect();
            let udp: Vec<UdpSocket> = addrs.iter().map(|a| UdpSocket::bind((*a, 0)).unwrap()).collect();
            let found = mine();
            for (proto, local) in tcp
                .iter()
                .map(|l| (Proto::Tcp, l.local_addr().unwrap()))
                .chain(udp.iter().map(|u| (Proto::Udp, u.local_addr().unwrap())))
            {
                // By the whole address: the kernel may give one port to a
                // socket on 127.0.0.1 and another on ::1.
                let hit: Vec<&Inet> = found.iter().filter(|s| s.proto == proto && s.local == local).collect();
                assert_eq!(hit.len(), 1, "{} {local}: {found:?}", proto.name());
                let s = hit[0];
                assert!(s.waits(), "{} {local} waits: {s:?}", proto.name());
                // A socket on `::` takes IPv4 too, as std leaves it.
                assert_eq!(s.dual, local.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED), "{} {local}: {s:?}", proto.name());
                assert_eq!(s.exposed(), local.ip().is_unspecified(), "{} {local}: {s:?}", proto.name());
            }
            let exposed: Vec<(Proto, SocketAddr)> = found.iter().filter(|s| s.exposed()).map(|s| (s.proto, s.local)).collect();
            for l in &tcp[2..] {
                assert!(!exposed.contains(&(Proto::Tcp, l.local_addr().unwrap())));
            }
        }

        /// A connection is not a listener, and its ends read as they are:
        /// the reader `guard-analyse` uses.
        #[test]
        fn a_connection_is_read_with_both_ends_and_does_not_wait() {
            let _alone = alone();
            for ip in [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)] {
                let listener = TcpListener::bind((ip, 0)).unwrap();
                let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
                let (_server, _) = listener.accept().unwrap();
                let (local, peer) = (client.local_addr().unwrap(), client.peer_addr().unwrap());
                let found = mine();
                let ends: Vec<&Inet> = found.iter().filter(|s| s.proto == Proto::Tcp && s.local == local && s.foreign == peer).collect();
                assert_eq!(ends.len(), 1, "{ip}: {found:?}");
                assert!(!ends[0].waits());
                assert!(found.iter().any(|s| s.local == peer && s.foreign == local), "the server's end, held here too");
            }
        }

        #[test]
        fn this_process_is_read_as_its_own_holder() {
            let h = holder(me()).expect("read");
            assert_eq!((h.token.key.pid, h.token.users.euid), (me() as u32, my_uid()));
            assert!(h.path.ends_with(&std::env::current_exe().unwrap().file_name().unwrap().to_string_lossy().into_owned()), "{}", h.path);
            assert_eq!(h.args.first().map(|a| a.rsplit('/').next().unwrap().to_owned()), std::env::args().next().map(|a| a.rsplit('/').next().unwrap().to_owned()));
            // SAFETY: getppid has no arguments and cannot fail.
            assert_eq!(h.ppid, unsafe { libc::getppid() } as u32);
            // The test binary is signed ad hoc by the linker.
            assert!(h.valid() && h.adhoc() && !h.platform() && h.team_id.is_none(), "{h:?}");
            // An ad hoc signature still carries a real code directory hash,
            // derived from the signed content itself; only an unsigned
            // image has none at all.
            assert!(h.cdhash.is_some_and(|c| c != [0; 20]), "{h:?}");
            assert_eq!(pid_token(me()), Some(h.token));
            assert_eq!(exec_path(me()), Some(h.path.clone()));
            assert!(holder(-1).is_none());
        }

        /// launchd is an Apple platform binary, root's; its code identity
        /// reads to anyone, its sockets only to root.
        #[test]
        fn launchd_reads_as_a_platform_binary() {
            if let Some(h) = holder(1) {
                assert!(h.platform(), "{h:?}");
                assert_eq!(h.signing_id.as_deref(), Some("com.apple.xpc.launchd"));
            }
        }

        /// The handle of a connection's other end, as one end reads it of
        /// itself, is the handle the other end's holder shows (`unsi_conn_so`
        /// and `soi_so`, both hashed alike by the kernel), so that whoever
        /// holds the other end can be found; a handle no socket has is held
        /// by no one, and a socket that is not a Unix-domain connection has
        /// no peer to name. A closed end's handle is free for the next
        /// socket made, so no other test in this module makes one meanwhile
        /// ([`alone`]).
        #[test]
        fn a_connections_other_end_is_found_by_its_handle() {
            use std::os::fd::AsRawFd;
            let _alone = alone();
            let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
            let far = peer_handle(a.as_raw_fd()).expect("a's peer");
            let near = peer_handle(b.as_raw_fd()).expect("b's peer");
            assert_ne!(far, near);
            assert_eq!(holds(me(), far), Some(true));
            assert_eq!(holds(me(), near), Some(true));
            assert_eq!(holds(me(), far ^ near ^ 1), Some(false), "a handle no socket here has");
            drop(b);
            assert_eq!(peer_handle(a.as_raw_fd()), None, "an end whose other end closed names no peer");
            // A test that takes no lock may make the next socket: then the
            // closed end's handle is held again, though never each time.
            let gone = (0..20).any(|_| {
                let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
                let far = peer_handle(a.as_raw_fd()).expect("a's peer");
                drop(b);
                holds(me(), far) == Some(false)
            });
            assert!(gone, "the other end closed");
            let l = std::os::unix::net::UnixListener::bind(std::env::temp_dir().join(format!("gsk-{}", me()))).unwrap();
            assert_eq!(peer_handle(l.as_raw_fd()), None, "a listening socket has no peer");
            let _ = std::fs::remove_file(std::env::temp_dir().join(format!("gsk-{}", me())));
            let t = TcpListener::bind("127.0.0.1:0").unwrap();
            assert_eq!(peer_handle(t.as_raw_fd()), None, "not a Unix-domain socket");
            assert_eq!(peer_handle(-1), None);
        }

        /// Whether a process listens at a path: here this very process, at
        /// the path it bound, and at no other.
        #[test]
        fn a_process_is_found_listening_at_its_path() {
            let _alone = alone();
            let p = std::env::temp_dir().join(format!("gsl-{}", me()));
            let _ = std::fs::remove_file(&p);
            let l = std::os::unix::net::UnixListener::bind(&p).unwrap();
            let at = p.to_string_lossy().into_owned();
            assert_eq!(listens_at(me(), &at), Some(true));
            assert_eq!(listens_at(me(), &format!("{at}x")), Some(false));
            drop(l);
            assert_eq!(listens_at(me(), &at), Some(false), "closed");
            let _ = std::fs::remove_file(&p);
        }

        /// The peer's audit token names the process at the other end, as
        /// that pid is now: here this very process, by its own key.
        #[test]
        fn a_connections_peer_is_named_by_its_audit_token() {
            use std::os::fd::AsRawFd;
            let _alone = alone();
            let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
            let t = peer_token(a.as_raw_fd()).expect("the peer's token");
            assert_eq!(Some(t), pid_token(me()));
            assert_eq!(t.users.euid, my_uid());
            assert!(peer_token(-1).is_err());
        }

        #[test]
        fn a_listing_out_of_time_says_so() {
            let scan = internet(Whose::User(my_uid()), Instant::now()).unwrap();
            assert!(!scan.finished && !scan.whole());
            assert!(scan.processes > 0);
        }
    }
}
