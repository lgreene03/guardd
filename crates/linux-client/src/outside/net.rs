//! The network layer's programs (R-023), built as `progs.rs`'s are, every
//! kernel number from [`Kernel`] and [`NetNums`]:
//!
//! - [`Prog::NetConnect`] and [`Prog::NetSend`]: on
//!   `security_socket_connect` and `security_socket_sendmsg`, as BPF LSM
//!   programs where the kernel runs the `bpf` LSM and modify-return programs
//!   elsewhere: a session's connection or send judged by where it goes, by
//!   its profile's entry in the profiles map, the cheap tests first so the
//!   cgroups' lock is never taken for a connected socket's data.
//! - [`Prog::NetBind4`], [`Prog::NetBind6`] and [`Prog::NetListen`]: the
//!   exits of `inet_bind`, `inet6_bind` and `inet_csk_listen_start`, a UDP socket's
//!   bind and a TCP socket's listen that succeeded kept in the listeners
//!   table with the session that holds it, or none; [`Prog::NetFree`], the
//!   entry of `security_sk_free`, taking a socket's entry away; and
//!   [`Prog::NetStop`], a TCP listener's stop, which finds the entry while
//!   the sock has its port.
//! - [`Prog::DnsConnect4`] to [`Prog::DnsPeer6`]: at the unified
//!   hierarchy's root, a query the judging programs marked sent to Guard's
//!   forwarder of names, and its answer given back the address asked.
//!
//! - [`Prog::NetClosed`] and [`Prog::NetCut`]: at the end of a TCP
//!   connection a session made, which [`Prog::NetConnect`] noted, the bytes the
//!   kernel counts it as having sent, given to the daemon (`sent.rs`).
//!
//! The record each refusal and told case writes is `record.rs`'s, of kind
//! [`Kind::Net`], its name's bytes as [`F_FAMILY`] and those after it lay
//! them out.

use super::asm::{Alu, Asm, Cond, B, DW, H, R0, R1, R10, R2, R3, R4, R5, R6, R7, R8, R9, W};
use super::asm::{alu, alu_imm, call, exit, kcall, load, map, mov, mov_imm, store, store_imm, wide};
use super::btf::Btf;
use super::progs::{at, bump, code, rec, root_judged, tell, tell_again, who, zero, Fds, Kernel, Prog, AF_INET, AF_INET6, AF_UNIX, K4, K8, R_ROOT, R_ROOTLESS, R_USER_MANAGER, SOCK_SEQPACKET, SOCK_STREAM, UNIXRECVD_FULL, VAL, VKEY, WFLAGS};
#[cfg(test)]
use super::progs::R_SSH_AGENT;
use super::reads::{ENTRY_PROFILE, ENTRY_VERSION, LAYOUT, WINDOW_PROFILE_SHIFT};
use super::record::{self, Kind, Verdict};
use super::sent;
use policy::net::{Class, LISTS_MAX};

/// Linux's own numbers, which BTF does not carry: the families returned at
/// once (`include/linux/socket.h`), the datagram and raw socket types
/// (`include/linux/net.h`) and the protocols (`include/uapi/linux/in.h`).
pub const AF_UNSPEC: i32 = 0;
pub const AF_NETLINK: i32 = 16;
pub const AF_ALG: i32 = 38;
pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_RAW: i32 = 3;
/// A packet socket's family.
pub const AF_PACKET: i32 = 17;
pub const IPPROTO_TCP: i32 = 6;
pub const IPPROTO_UDP: i32 = 17;
/// The echo sockets' protocols, IPv4's and IPv6's.
pub const IPPROTO_ICMP: i32 = 1;
pub const IPPROTO_ICMPV6: i32 = 58;
/// UDP-Lite's protocol (RFC 3828): `SOCK_DGRAM`, connected the same way UDP
/// is (`ip4_datagram_connect`, `udp_disconnect`).
pub const IPPROTO_UDPLITE: i32 = 136;
/// MPTCP's protocol: `SOCK_STREAM`, its main socket's own peer copied from
/// its first subflow's by `mptcp_copy_inaddrs` onto the same
/// `inet_daddr`/`inet_dport` fields a plain TCP socket's are.
pub const IPPROTO_MPTCP: i32 = 262;
/// L2TP's own IPv6 protocol: `sockaddr_l2tpip6`'s first fields match
/// `sockaddr_in6`'s own layout exactly, family, unused, flowinfo, then
/// the address at the same offset, 8 (`include/uapi/linux/l2tp.h`); a
/// zero family still names a real destination there
/// (`l2tp_ip6_sendmsg`, confirmed at v6.8 and v7.0: it refuses only a
/// non-zero, mismatched family).
pub const IPPROTO_L2TP: i32 = 115;
/// A connected socket's own state, `sock_common.skc_state`
/// (`include/net/tcp_states.h`): never a listener's, and never a socket
/// that has not connected, or has disconnected, which `TCP_CLOSE` is for
/// every protocol `received` reads, UDP's, UDP-Lite's and the echo
/// sockets' own `disconnect` among them, not only TCP's and MPTCP's own.
pub const TCP_CLOSE: i32 = 7;
pub const TCP_LISTEN: i32 = 10;
/// Connected, as every protocol `received` reads leaves a socket once it
/// is, by `__ip4_datagram_connect`/`__ip6_datagram_connect`'s own
/// `sk->sk_state = TCP_ESTABLISHED` alike, for TCP, MPTCP and UDP's own
/// (test fixtures only; the programs read anything but `TCP_CLOSE` or
/// `TCP_LISTEN` as connected, never this value by name).
#[cfg(test)]
pub const TCP_ESTABLISHED: i32 = 1;
/// Port 53, as its two bytes in the network's order read as a little-endian
/// half word, as the programs read a port.
pub const PORT_DNS: i32 = 0x3500;

/// The offsets in `struct bpf_sock_addr`, the socket-address programs'
/// context, a stable part of the kernel's interface
/// (`include/uapi/linux/bpf.h`), which a program reads and writes by them.
pub const SA_USER_IP4: i16 = 4;
pub const SA_USER_IP6: i16 = 8;
pub const SA_USER_PORT: i16 = 24;

/// 127.0.0.1 and ::1's last word and ::ffff:0:0/96's third, each as the
/// network orders its bytes, read as a little-endian word.
pub const LOOPBACK4: i32 = 0x0100_007f;
pub const LOOPBACK6_LAST: i32 = 0x0100_0000;
pub const MAPPED: u64 = 0xffff_0000;

/// The profiles map's value, one for each profile index
/// (`policy::net::Held::index`): the lists it reaches untold, its names,
/// the codes it gives another destination, a listener of this machine
/// outside the session, its own listen beyond loopback and a refusal of its
/// own (a name it may not ask, Guard's forwarder's port), each 0 for
/// untold; its forwarder's port, in the network's order; and the flags.
pub const PROF_SIZE: usize = 32;
pub const PROF_LISTS: usize = 0;
pub const PROF_DNS: usize = 4;
pub const PROF_OTHER: usize = 8;
pub const PROF_LOCAL: usize = 12;
pub const PROF_LISTEN: usize = 16;
pub const PROF_REFUSE: usize = 20;
pub const PROF_PORT: usize = 24;
pub const PROF_FLAGS: usize = 28;
/// The flags: Guard's forwarder answers; the way to it is attached.
pub const FLAG_FORWARDER: u32 = 1;
pub const FLAG_REWRITE: u32 = 1 << 1;
/// R-028's programs run, so a stream to this machine's SSH port is left to
/// them.
pub const FLAG_SIGNIN: u32 = 1 << 2;
/// The state map's words: binds and listens the listeners table could not
/// keep, which while not settled judge a port of this machine no entry holds
/// as a listener outside the session; query marks that could not be made;
/// refusals that could not be counted; a received socket's own mark that could
/// not be made.
pub const LOST_LISTENERS: u32 = 0;
pub const LOST_MARKS: u32 = 1;
pub const LOST_COUNTS: u32 = 2;
pub const LOST_RECVMARKS: u32 = 3;
/// Connections of sessions whose bytes could not be counted.
pub const LOST_SENT: u32 = 4;
pub const STATE_ENTRIES: usize = 5;
/// A profile's names, as `policy::net::Dns` orders them.
pub const DNS_NONE: u32 = 0;
pub const DNS_LISTS: u32 = 1;
pub const DNS_ANY: u32 = 2;

/// The cache of the last destination judged for each socket, by its
/// cookie: the process, the code given, its start in nanoseconds, the
/// destination as the record's first 20 name bytes hold it, until when, its
/// session's key, and the calling thread's exec, so that a root executed
/// and moved since is judged afresh.
pub const CACHE_SIZE: usize = 64;
const C_TGID: i16 = 0;
const C_CODE: i16 = 4;
const C_START: i16 = 8;
const C_DEST: i16 = 16;
const C_UNTIL: i16 = 40;
const C_SKEY: i16 = 48;
const C_EXEC: i16 = 56;
/// How long a socket's last verdict stands for a send to the same place by
/// the same process: a second, so a stream of packets is judged once a
/// second at most (QUIC's among them), and an admission that ends meanwhile
/// stands that long past it at most.
pub const CACHE_NS: u64 = 1_000_000_000;

/// The told map's key: the session's key, the address, the port, the class
/// and the protocol, so each destination is told once to a session, and a
/// destination told under one protocol does not silence another's.
pub const TOLD_KEY: usize = 32;
/// The admitted map's value: for each list, when the address's admission
/// for it ends, on the kernel's monotonic clock.
pub const ADMITTED_SIZE: usize = 8 * LISTS_MAX;
/// The ranges' trie's key: a prefix's length in bits, then an address in
/// IPv6's form.
pub const LPM_KEY: usize = 20;
/// The listeners table's key: the network namespace, the port in the
/// network's order, the protocol, a byte of nothing, and the address in
/// IPv6's form; its value, the holder's session key, 0 for none, and the
/// socket's cookie.
pub const LISTEN_KEY: usize = 24;
pub const LISTEN_VALUE: usize = 24;
const LV_HOLDER: i16 = 0;
const LV_COOKIE: i16 = 8;
const LV_FLAGS: i16 = 16;
/// An entry whose socket was freed: held by none known until the daemon's
/// reseed settles it, judged as a listener outside the session.
pub const LISTEN_STALE: u64 = 1;
/// The port summary's key, the listeners table key's first eight bytes:
/// its namespace, port and protocol.
pub const PORT_KEY: usize = 8;
/// In the port summary's word, the keeper's proposal, with the holder it
/// would make, none for the port taken away: judged as held outside; a
/// later pass makes it only where the word still stands, and any bind
/// meanwhile writes none over it, since its merge never finds it equal. No
/// session's cgroup number has this bit.
pub const PORT_PROPOSED: u64 = 1 << 63;
/// Held outside, a stale entry a session's bind or listen replaced, until
/// the keeper sees the session's sockets alone hold its key.
pub const LISTEN_PENDING: u64 = 1 << 1;
/// A query's mark, by its socket's cookie: the forwarder's port and the
/// profile index; and what was asked, for the answer: its family, port,
/// address and the forwarder's port it was sent to.
pub const MARK_SIZE: usize = 8;
pub const ORIG_SIZE: usize = 32;

/// Where a record's name bytes hold a connection's or a send's facts.
pub const F_FAMILY: usize = 0;
pub const F_PORT: usize = 2;
pub const F_ADDR: usize = 4;
pub const F_CLASS: usize = 20;
pub const F_HOOK: usize = 21;
pub const F_TYPE: usize = 22;
pub const F_SFAMILY: usize = 24;
pub const F_PROTO: usize = 26;
pub const F_INDEX: usize = 28;
pub const HOOK_CONNECT: i32 = 1;
pub const HOOK_SEND: i32 = 2;
/// A socket option set, and a socket made.
pub const HOOK_OPTION: i32 = 3;
pub const HOOK_SOCKET: i32 = 4;
/// An SCTP association given an address, by `security_sctp_bind_connect`.
pub const HOOK_ASSOC: i32 = 5;
/// A session's own listen, by `security_socket_listen`.
pub const HOOK_LISTEN: i32 = 6;
/// A connected socket received over a Unix socket or taken with
/// `pidfd_getfd`, by `security_file_receive`, judged as a connection: never
/// [`HOOK_SEND`], so the record reads as one.
pub const HOOK_RECEIVE: i32 = 7;

/// The levels and the numbers of the options and control messages that set
/// a source route (`include/uapi/linux/in.h`, `in6.h`): IPv4's options,
/// whose loose and strict source routes the kernel routes by
/// (`ip_options_get`), set as an option or per send as `IP_RETOPTS`; IPv6's
/// routing header, of type 2 or 4 for an ordinary account, set as
/// `IPV6_RTHDR` or by RFC 2292's names. SCTP's protocol number.
pub const SOL_IP: i32 = 0;
pub const SOL_IPV6: i32 = 41;
pub const IP_OPTIONS: i32 = 4;
pub const IP_RETOPTS: i32 = 7;
pub const IPV6_2292RTHDR: i32 = 5;
pub const IPV6_2292PKTOPTIONS: i32 = 6;
pub const IPV6_RTHDR: i32 = 57;

pub const IPPROTO_SCTP: i32 = 132;
/// The most control messages a send's are read for a source route; a send
/// with one past them is refused as setting one, closed.
pub const CMSGS: usize = 8;

/// `security_sctp_bind_connect`'s own `optname`s this hook reads by name
/// (`include/uapi/linux/sctp.h`): `SCTP_SOCKOPT_BINDX_ADD` gives one or
/// more of the session's own local addresses, packed; `SCTP_PRIMARY_ADDR`
/// gives one of the peer's own, already judged when the association was
/// made, this session's own sends to prefer; `SCTP_SET_PEER_PRIMARY_ADDR`
/// gives one of this session's own local addresses too, asking the
/// peer, already judged the same way, to prefer it. Every other `optname` this
/// hook is ever given, `SCTP_SOCKOPT_CONNECTX` and `SCTP_SENDMSG_CONNECT`
/// among them, each named in the test module alone, since nothing here tests
/// for them by name, is walked and judged the same way, so none needs a
/// name here.
pub const SCTP_PRIMARY_ADDR: i32 = 6;
pub const SCTP_SOCKOPT_BINDX_ADD: i32 = 100;
pub const SCTP_SET_PEER_PRIMARY_ADDR: i32 = 5;
/// The same hook is also called from the other side of an ASCONF
/// exchange: `sctp_process_asconf_param` (`net/sctp/sm_make_chunk.c`,
/// read at v6.8), the peer's own kernel processing the incoming ASCONF
/// chunk a `SCTP_SET_PEER_PRIMARY_ADDR` call sends, calls this hook again
/// on the PEER's own socket, with `SCTP_PARAM_SET_PRIMARY`, the ASCONF
/// parameter type, not a setsockopt `optname`, as the second argument,
/// naming the same address again from the receiving end. That constant
/// is internal to the kernel (no uapi header carries it) and is itself
/// `cpu_to_be16(0xC004)`, RFC 5061's Set Primary IP Address parameter
/// type; on a little-endian host, where every target this project builds
/// for runs, the native integer value a BPF program reads is the
/// byte-swapped 0x04C0, 1216, confirmed by tracing a live kernel's own call
/// rather than taken from a header. Without this, `SCTP_SET_PEER_PRIMARY_ADDR`
/// is wrongly told, on the server's own side, in a live ASCONF exchange.
pub const SCTP_PARAM_SET_PRIMARY: i32 = 1216;

// `sctp_process_asconf_param`'s sibling case, `SCTP_PARAM_ADD_IP` (RFC
// 5061's ADD-IP, a peer adding one of its own addresses to the
// association, value 448), calls this same hook too, deliberately left
// unnamed here and so walked and judged like any other call that is not
// skipped: unlike `SCTP_PARAM_SET_PRIMARY`'s address, which can only
// ever name one already in the association, ADD_IP's address could
// genuinely be a new destination, so skipping it would hide a script's
// own illegitimate address addition. Judging it through the ordinary path
// below is not reliable either, as seen on a live kernel: `who()` resolves the
// calling PROCESS's own cgroup, and the process the kernel is running when it
// processes a received ASCONF chunk is not reliably the socket's own owner
// (softirq, or, on loopback, inline within the sender's own syscall, seen with
// `bpftrace` to vary try to try on the same machine).
//
// A correct fix needs the socket's own session resolved from how the
// socket itself was made or cloned, not from whichever process the
// kernel happens to be running when the ASCONF arrives: tracked once at
// `socket_made` (`security_socket_post_create`, this group's own
// `netsock`, already reliable: it runs in the owning process's own
// call), carried across an accepted or peeled-off child by a new hook
// on `security_sctp_sk_clone` (`net/sctp/socket.c`, called with the
// original and the new `struct sock *` together: from `sctp_copy_sock`
// at v6.8, line 9498, and from `sctp_clone_sock` at 7.0, line 4907,
// after the renamed migrate step), read here for `SCTP_PARAM_ADD_IP`
// instead of `who()`, and freed at `netfree`'s existing
// `security_sk_free` hook. A listen-side hook alone (the listeners table's
// own, which does already fire for an SCTP socket's own bind, `sctp_bind`
// delegating through `inet_bind_sk` to the hook's own `inet_bind`, but never
// for its listen, `sctp_inet_listen` calling `sctp_listen_start` directly)
// would not be enough on its own: ASCONF handling is symmetric regardless of
// which side opened the association (`net/sctp/sm_statetable.c`), so a socket
// that only ever connected, never listened, can receive an ADD_IP too. Left
// open rather than forced: a new per-socket tracking table, threaded through
// three hooks, with its own test coverage, is a piece of work of its own, not
// a small addition here. `SCTP_PARAM_DEL_IP` (0x01C0's sibling, 0x02C0) does
// not call this hook at all: its own address must already be a known peer
// address (`sctp_assoc_lookup_paddr`), removed with no security check.

/// The most addresses an association's own call is read for, packed in
/// `SCTP_SOCKOPT_CONNECTX`'s buffer; past them the call is refused, closed,
/// as a send past [`CMSGS`] control messages is.
pub const MAX_ASSOC_ADDRS: usize = 8;

/// The destination's flags: judged as another destination whatever it
/// names (a raw or packet socket's, another family's, one not read).
const DEST_OTHER: i32 = 1;

/// The net programs' own places on the stack: in the shared places'
/// region from [`VKEY`], and below [`WFLAGS`], which their start zeroes.
const N_LISTS: i16 = VKEY;
const N_OTHER: i16 = VKEY + 8;
const N_REFUSE: i16 = VKEY + 16;
const N_PORT: i16 = VKEY + 24;
const N_FAM: i16 = VKEY + 32;
const N_PROTO: i16 = VKEY + 40;
const N_SKEY: i16 = VKEY + 48;
const N_CCODE: i16 = VKEY + 56;
/// The profile's own code for a listen beyond loopback, [`PROF_LISTEN`],
/// copied by [`session_profile`], in the room between [`N_CCODE`] and [`VAL`]
/// that no other net program's own stack place already named holds. This
/// offset is [`BVAL`]'s own too (`REC - 88`, the same as `VKEY + 64` here):
/// harmless only because every program that reads [`N_LISTEN`] does so before
/// calling [`tell`], which writes [`BKEY`] and `BVAL` itself; a future change
/// that read it after `tell` ran, or alongside a tail call into another
/// program sharing this stack frame, would not be safe.
const N_LISTEN: i16 = VKEY + 64;
/// [`names_bus`]'s own stash of the bound name's address and length,
/// read again once [`session_profile`] has written its own index over
/// part of the name it shares the record's room with: `who` and
/// `session_profile` keep nothing of R1 to R5 and R7 to R9, so a pointer and a
/// length that must survive them are kept here. `N_BUSLEN` is [`BKEY`]'s own
/// offset (`REC - 72`); the same caution as [`N_LISTEN`]'s applies, and does
/// hold today: `names_bus` reads both before its own call to `tell`.
const N_BUSPTR: i16 = VKEY + 72;
const N_BUSLEN: i16 = VKEY + 80;
const N_LKEY: i16 = -352;
const N_CACHE: i16 = -416;
const N_TOLD: i16 = -448;
const N_LPM: i16 = -480;
const N_COOKIE: i16 = -488;
const N_NETNS: i16 = -496;
/// How far `association`'s own walk of an association's address buffer
/// has read so far; [`N_COOKIE`]'s room, which judging a send or a
/// connection does not share a program with an association's walk.
const N_WALK: i16 = N_COOKIE;
/// Whether the destination is another namespace's loopback.
const N_OTHERNS: i16 = -500;
/// Whether a send's control messages set a source route, and each control
/// message's header as it is read, in the ranges' key's room, which is written
/// whole where it is used.
const N_ROUTE: i16 = -456;
const N_CMSG: i16 = N_LPM;
/// The control message's length as it is read.
const N_CLEN: i16 = -512;
/// Whether a send's destination was read from a marked socket's own
/// current peer rather than from this very send's own address, if any:
/// `judge`'s own DNS step reads it too, to route such a send as the
/// forwarder being down already is, never trusting a cgroup rewrite that
/// will not run for an already-connected send.
const N_REJUDGE: i16 = -504;

/// What the network layer's programs need of the running kernel beyond the
/// rest, read apart, so a kernel lacking any of it runs every other group.
#[derive(Clone, Debug)]
pub struct NetNums {
    pub skc_net: i16,
    pub net_inum: i16,
    pub skc_num: i16,
    pub skc_rcv_saddr: i16,
    pub skc_v6_rcv_saddr: i16,
    /// `sock_common.skc_daddr`, `skc_dport` and `skc_v6_daddr`: a
    /// connected socket's own peer, read as `getpeername` would.
    pub skc_daddr: i16,
    pub skc_dport: i16,
    pub skc_v6_daddr: i16,
    /// `sock_common.skc_state`, one byte: whether a received socket is
    /// connected, neither `TCP_CLOSE` nor `TCP_LISTEN`, never by its
    /// peer's port alone, which `connect(2)` never refuses as a
    /// destination.
    pub skc_state: i16,
    /// `sock.sk_protocol` and `sock.sk_type`, half words.
    pub sk_protocol: i16,
    pub sk_type: i16,
    /// `sock.sk_cookie`, `sock_common.skc_cookie` in the kernel's BTF, read
    /// as it is, 0 where none was ever given, so that a free asks for no
    /// cookie of a socket that never had one.
    pub sk_cookie: i16,
    /// `task_struct.self_exec_id`, which each exec raises, for a send's
    /// cached verdict.
    pub task_exec_id: i16,
    /// `msghdr.msg_control` and `msg_controllen`: a send's control
    /// messages, the kernel's copy of them.
    pub msg_control: i16,
    pub msg_controllen: i16,
    /// Where each exit's return value lies, after its arguments.
    pub bind4_ret: i16,
    pub bind6_ret: i16,
    pub listen_ret: i16,
}

impl NetNums {
    pub fn from_btf(btf: &Btf) -> Result<NetNums, Vec<String>> {
        let mut missing = Vec::new();
        let mut off = |path: &[(&str, &str)]| -> i16 {
            let sum: Option<u32> = path.iter().map(|(s, m)| btf.offset(s, m)).sum();
            match sum.and_then(|s| i16::try_from(s).ok()) {
                Some(v) => v,
                None => {
                    missing.push(format!("{path:?}"));
                    0
                }
            }
        };
        let skc_net = off(&[("sock", "__sk_common"), ("sock_common", "skc_net")]);
        let net_inum = off(&[("net", "ns"), ("ns_common", "inum")]);
        let skc_num = off(&[("sock", "__sk_common"), ("sock_common", "skc_num")]);
        let skc_rcv_saddr = off(&[("sock", "__sk_common"), ("sock_common", "skc_rcv_saddr")]);
        let skc_v6_rcv_saddr = off(&[("sock", "__sk_common"), ("sock_common", "skc_v6_rcv_saddr")]);
        let skc_daddr = off(&[("sock", "__sk_common"), ("sock_common", "skc_daddr")]);
        let skc_dport = off(&[("sock", "__sk_common"), ("sock_common", "skc_dport")]);
        let skc_v6_daddr = off(&[("sock", "__sk_common"), ("sock_common", "skc_v6_daddr")]);
        let skc_state = off(&[("sock", "__sk_common"), ("sock_common", "skc_state")]);
        let sk_protocol = off(&[("sock", "sk_protocol")]);
        let sk_type = off(&[("sock", "sk_type")]);
        // `sk_cookie` is a macro for the common part's `skc_cookie`.
        let sk_cookie = off(&[("sock", "__sk_common"), ("sock_common", "skc_cookie")]);
        let task_exec_id = off(&[("task_struct", "self_exec_id")]);
        let msg_control = off(&[("msghdr", "msg_control")]);
        let msg_controllen = off(&[("msghdr", "msg_controllen")]);
        let mut ret = |f: &str| -> i16 {
            match btf.func(f).and(btf.params(f)) {
                Some(ps) => 8 * ps.len() as i16,
                None => {
                    missing.push(format!("the kernel function {f}"));
                    0
                }
            }
        };
        let (bind4_ret, bind6_ret, listen_ret) = (ret("inet_bind"), ret("inet6_bind"), ret("inet_csk_listen_start"));
        for f in ["inet_csk_listen_stop", "security_sk_free", "security_sctp_bind_connect", "security_file_receive"] {
            if btf.func(f).is_none() {
                missing.push(format!("the kernel function {f}"));
            }
        }
        let n = NetNums {
            skc_net,
            net_inum,
            skc_num,
            skc_rcv_saddr,
            skc_v6_rcv_saddr,
            skc_daddr,
            skc_dport,
            skc_v6_daddr,
            skc_state,
            sk_protocol,
            sk_type,
            sk_cookie,
            task_exec_id,
            msg_control,
            msg_controllen,
            bind4_ret,
            bind6_ret,
            listen_ret,
        };
        if missing.is_empty() { Ok(n) } else { Err(missing) }
    }
}

/// What counting the bytes a connection sent needs, read apart, so a kernel
/// lacking any of it judges every connection and counts none.
#[derive(Clone, Copy, Debug)]
pub struct SentNums {
    pub skc_to_tcp_sock: i32,
    /// `tcp_sock.bytes_sent`, every byte of data sent, those sent again
    /// among them, and `bytes_retrans`, those sent again.
    pub bytes_sent: i16,
    pub bytes_retrans: i16,
}

impl SentNums {
    pub fn from_btf(btf: &Btf) -> Result<SentNums, Vec<String>> {
        let mut missing = Vec::new();
        let mut off = |member: &str| {
            btf.offset("tcp_sock", member).and_then(|v| i16::try_from(v).ok()).unwrap_or_else(|| {
                missing.push(format!("tcp_sock.{member}"));
                0
            })
        };
        let (bytes_sent, bytes_retrans) = (off("bytes_sent"), off("bytes_retrans"));
        let skc_to_tcp_sock = btf.enum_value("BPF_FUNC_skc_to_tcp_sock").and_then(|v| i32::try_from(v).ok()).unwrap_or_else(|| {
            missing.push("the helper bpf_skc_to_tcp_sock".into());
            0
        });
        if btf.func("tcp_disconnect").is_none() {
            missing.push("the kernel function tcp_disconnect".into());
        }
        if missing.is_empty() { Ok(SentNums { skc_to_tcp_sock, bytes_sent, bytes_retrans }) } else { Err(missing) }
    }
}

/// What the programs are built for, of this machine's: the daemon's
/// network namespace's inode, whose loopback holds the developer's
/// services, and Guard's forwarder's ports, `fwd_count` from `fwd_base`,
/// which a session reaches only through the rewrite.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetConf {
    pub netns: u32,
    pub fwd_base: u16,
    pub fwd_count: u16,
}

/// A program of the layer's.
pub fn build(p: Prog, a: &mut Asm, k: &Kernel, n: &NetNums, f: &Fds) {
    match p {
        Prog::NetConnect => judge(a, k, n, f, false),
        Prog::NetSend => judge(a, k, n, f, true),
        Prog::NetBind4 => holds(a, k, n, f, Hold::Bind4),
        Prog::NetBind6 => holds(a, k, n, f, Hold::Bind6),
        Prog::NetListen => holds(a, k, n, f, Hold::Listen),
        Prog::NetOwnListen => own_listen(a, k, n, f),
        Prog::NetBus => names_bus(a, k, f),
        Prog::NetRecv => received(a, k, n, f),
        Prog::NetUBus => received_bus(a, k, f, true),
        Prog::NetUBusSend => bus_send(a, k, f, true),
        Prog::NetRecvSctp => received_sctp(a, k, n, f),
        Prog::NetStop => stopped(a, k, n, f),
        Prog::NetFree => freed(a, k, n, f),
        Prog::NetClosed | Prog::NetCut => {
            let Ok(s) = &k.sent else { unreachable!("not built without its numbers") };
            closed(a, k, n, s, f);
        }
        Prog::NetOpt => option(a, k, n, f),
        Prog::NetSock => socket_made(a, k, n, f),
        Prog::NetAssoc => association(a, k, n, f),
        Prog::DnsConnect4 | Prog::DnsSend4 => to_forwarder(a, k, f, false),
        Prog::DnsConnect6 | Prog::DnsSend6 => to_forwarder(a, k, f, true),
        Prog::DnsRecv4 | Prog::DnsPeer4 => from_forwarder(a, k, f, false),
        Prog::DnsRecv6 | Prog::DnsPeer6 => from_forwarder(a, k, f, true),
        _ => unreachable!("not a program of the network layer's"),
    }
}

fn name(off: usize) -> i16 {
    rec(record::NAME + off)
}

/// The places below [`WFLAGS`] zeroed, so every key built there holds
/// nothing else.
fn zero_low(a: &mut Asm) {
    for off in (-512..WFLAGS).step_by(8) {
        a.op(store_imm(DW, R10, off, 0));
    }
}

/// `R1`, a port read as the network orders it, in the host's order, as
/// `R1`; uses `R2`.
fn swap16(a: &mut Asm) {
    a.op(mov(R2, R1)).op(alu_imm(Alu::Rsh, R2, 8)).op(alu_imm(Alu::And, R2, 0xff)).op(alu_imm(Alu::And, R1, 0xff)).op(alu_imm(Alu::Lsh, R1, 8)).op(alu(Alu::Or, R1, R2));
}

/// The record's destination's 16 bytes, four at a time, from `from` to
/// `to` on the stack.
fn copy_addr(a: &mut Asm, from: i16, to: i16) {
    for w in 0..4 {
        a.op(load(W, R1, R10, from + 4 * w)).op(store(W, R10, to + 4 * w, R1));
    }
}

/// One more in the per-processor count of the session's refusals, for the
/// tripwire, by [`N_SKEY`]; `p` naming the labels.
fn count(a: &mut Asm, k: &Kernel, f: &Fds, p: &str) {
    let (fresh, done) = (format!("{p}_new"), format!("{p}_counted"));
    a.ops(&map(R1, f.netcount));
    at(a, R2, N_SKEY);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, fresh.clone())
        .op(load(DW, R1, R0, 0))
        .op(alu_imm(Alu::Add, R1, 1))
        .op(store(DW, R0, 0, R1))
        .goto(done.clone())
        .label(fresh)
        .op(store_imm(DW, R10, VAL, 1))
        .ops(&map(R1, f.netcount));
    at(a, R2, N_SKEY);
    at(a, R3, VAL);
    a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem)).jump_imm(Cond::Eq, R0, 0, done.clone());
    // Not counted, the map full: counted apart.
    lost(a, k, f, LOST_COUNTS, &done);
    a.label(done);
}

/// A send's verdict, the code at [`N_CCODE`], cached for its socket by the
/// caller's process and start and the destination, for [`CACHE_NS`];
/// nothing for a connection, nor for an unspecified destination, where it
/// goes rests on a send's own source and the interfaces chosen, which the
/// cache does not key, nor for a send that sets a source route, refused for
/// the route alone. `p` names the labels.
fn cache(a: &mut Asm, k: &Kernel, n: &NetNums, f: &Fds, send: bool, p: &str) {
    if !send {
        return;
    }
    let (none, specified, skip) = (format!("{p}_nostart"), format!("{p}_specified"), format!("{p}_unspecified"));
    // Nor for a send that sets a source route, whose verdict is the
    // route's, not the destination's.
    a.op(load(W, R1, R10, N_ROUTE))
        .jump_imm(Cond::Ne, R1, 0, skip.clone())
        // Another destination whatever it names, cached though its address
        // was never read.
        .op(load(W, R1, R10, N_PROTO + 4))
        .jump_imm(Cond::Ne, R1, 0, specified.clone())
        .op(load(W, R1, R10, name(F_ADDR)))
        .op(load(W, R2, R10, name(F_ADDR + 4)))
        .op(alu(Alu::Or, R1, R2))
        .op(load(W, R2, R10, name(F_ADDR + 12)))
        .op(alu(Alu::Or, R1, R2))
        .jump_imm(Cond::Ne, R1, 0, specified.clone())
        .op(load(W, R1, R10, name(F_ADDR + 8)))
        .jump_imm(Cond::Eq, R1, 0, skip.clone())
        .ops(&wide(R2, MAPPED, 0))
        .jump_reg(Cond::Eq, R1, R2, skip.clone())
        .label(specified)
        .op(call(k.helper.get_current_pid_tgid))
        .op(alu_imm(Alu::Rsh, R0, 32))
        .op(store(W, R10, N_CACHE + C_TGID, R0))
        .op(load(W, R1, R10, N_CCODE))
        .op(store(W, R10, N_CACHE + C_CODE, R1))
        .op(call(k.helper.get_current_task_btf))
        .op(load(DW, R1, R0, n.task_exec_id))
        .op(store(DW, R10, N_CACHE + C_EXEC, R1))
        .op(load(DW, R1, R0, k.off.task_leader))
        .jump_imm(Cond::Eq, R1, 0, none.clone())
        .op(load(DW, R1, R1, k.off.task_start))
        .op(store(DW, R10, N_CACHE + C_START, R1))
        .label(none);
    for w in 0..5 {
        a.op(load(W, R1, R10, name(4 * w))).op(store(W, R10, N_CACHE + C_DEST + 4 * w as i16, R1));
    }
    a.op(call(k.helper.ktime_get_ns))
        .ops(&wide(R1, CACHE_NS, 0))
        .op(alu(Alu::Add, R0, R1))
        .op(store(DW, R10, N_CACHE + C_UNTIL, R0))
        .op(load(DW, R1, R10, N_SKEY))
        .op(store(DW, R10, N_CACHE + C_SKEY, R1))
        .ops(&map(R1, f.netcache));
    at(a, R2, N_COOKIE);
    at(a, R3, N_CACHE);
    a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem)).label(skip);
}

/// A TCP connection a session is let make to a place beyond this machine, by
/// its socket's cookie: whose it is, where it goes and the lists that hold
/// it, for [`closed`] to give the daemon with what it sent. Only a socket not
/// yet connected is noted, so another's, received connected, is never taken for
/// the session's. In [`N_CACHE`]'s room, which a connection does not use, and
/// which holds the lists already. One there is no room for is counted as lost.
fn note(a: &mut Asm, k: &Kernel, n: &NetNums, f: &Fds) {
    a.op(load(W, R1, R10, N_PROTO))
        .jump_imm(Cond::Ne, R1, IPPROTO_TCP, "noted")
        .op(load(W, R1, R10, N_FAM + 4))
        .jump_imm(Cond::Ne, R1, SOCK_STREAM, "noted")
        .op(load(W, R1, R10, N_PROTO + 4))
        .jump_imm(Cond::Ne, R1, 0, "noted")
        .op(load(DW, R1, R6, 0))
        .op(load(DW, R1, R1, k.off.socket_sk))
        .jump_imm(Cond::Eq, R1, 0, "noted")
        .op(load(B, R1, R1, n.skc_state))
        .jump_imm(Cond::Ne, R1, TCP_CLOSE, "noted")
        .op(call(k.helper.get_current_pid_tgid))
        .op(alu_imm(Alu::Rsh, R0, 32))
        .op(store(W, R10, N_CACHE + sent::PID as i16, R0))
        .op(call(k.helper.get_current_task_btf))
        .op(load(DW, R1, R0, k.off.task_leader))
        .jump_imm(Cond::Eq, R1, 0, "noted")
        .op(load(DW, R1, R1, k.off.task_start))
        .op(store(DW, R10, N_CACHE + sent::START as i16, R1))
        .op(load(DW, R1, R10, rec(record::CGID)))
        .op(store(DW, R10, N_CACHE + sent::CGID as i16, R1))
        .op(load(H, R1, R10, name(F_PORT)))
        .op(store(H, R10, N_CACHE + sent::PORT as i16, R1));
    copy_addr(a, name(F_ADDR), N_CACHE + sent::ADDR as i16);
    a.ops(&map(R1, f.netflows));
    at(a, R2, N_COOKIE);
    at(a, R3, N_CACHE);
    a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem)).jump_imm(Cond::Eq, R0, 0, "noted");
    lost(a, k, f, LOST_SENT, "noted");
    a.label("noted");
}

/// On the entry of `security_sk_free(sk)`, and of `tcp_disconnect(sk, flags)`,
/// which a close that resets its connection and a socket made ready for
/// another both call, and which puts the kernel's counts back to 0: where
/// [`note`] kept the socket's connection, what it sent, less what was sent
/// again, given to the daemon, and the note taken away. The place is the peer
/// the socket has: one that is not the place noted, as where a second thread
/// connects the socket to another meanwhile, is on no list. Any other socket's
/// end, a program's outside every session among them, is one lookup.
fn closed(a: &mut Asm, k: &Kernel, n: &NetNums, s: &SentNums, f: &Fds) {
    a.op(mov(R6, R1));
    zero_low(a);
    a.op(load(DW, R7, R6, 0))
        .jump_imm(Cond::Eq, R7, 0, "done")
        .op(load(DW, R1, R7, n.sk_cookie))
        .jump_imm(Cond::Eq, R1, 0, "done")
        .op(store(DW, R10, N_COOKIE, R1))
        .ops(&map(R1, f.netflows));
    at(a, R2, N_COOKIE);
    a.op(call(k.helper.map_lookup_elem)).jump_imm(Cond::Eq, R0, 0, "done");
    for w in (0..sent::NOTE as i16).step_by(8) {
        a.op(load(DW, R1, R0, w)).op(store(DW, R10, N_CACHE + w, R1));
    }
    a.ops(&map(R1, f.netflows));
    at(a, R2, N_COOKIE);
    a.op(call(k.helper.map_delete_elem))
        .op(mov(R1, R7))
        .op(call(s.skc_to_tcp_sock))
        .jump_imm(Cond::Eq, R0, 0, "done")
        .op(load(DW, R1, R0, s.bytes_sent))
        .op(load(DW, R2, R0, s.bytes_retrans))
        .jump_reg(Cond::Gt, R1, R2, "sent")
        .goto("done")
        .label("sent")
        .op(alu(Alu::Sub, R1, R2))
        .op(store(DW, R10, N_CACHE + sent::BYTES as i16, R1))
        .op(load(H, R1, R7, n.skc_dport))
        .op(load(H, R8, R10, N_CACHE + sent::PORT as i16))
        .op(store(H, R10, N_CACHE + sent::PORT as i16, R1))
        .op(alu(Alu::Xor, R8, R1))
        .op(load(H, R1, R7, k.off.sk_family))
        .jump_imm(Cond::Ne, R1, AF_INET6, "peer_4");
    for w in 0..4 {
        a.op(load(W, R1, R7, n.skc_v6_daddr + 4 * w));
        peer_word(a, w);
    }
    a.goto("peer").label("peer_4");
    for w in 0..4 {
        a.op(match w {
            0 | 1 => mov_imm(R1, 0),
            2 => mov_imm(R1, -65536),
            _ => load(W, R1, R7, n.skc_daddr),
        });
        peer_word(a, w);
    }
    a.label("peer")
        .jump_imm(Cond::Eq, R8, 0, "peer_noted")
        .op(store_imm(W, R10, N_CACHE + sent::LISTS_AT as i16, 0))
        .label("peer_noted")
        .ops(&map(R1, f.netsent));
    at(a, R2, N_CACHE);
    a.op(mov_imm(R3, sent::SIZE as i32)).op(mov_imm(R4, 0)).op(call(k.helper.ringbuf_output)).jump_imm(Cond::Eq, R0, 0, "done");
    lost(a, k, f, LOST_SENT, "done");
    a.label("done").op(mov_imm(R0, 0)).op(exit());
}

/// The word `w` of the peer's address, in `R1`, put in the note's place, and
/// `R8` left other than 0 where it was not the one noted.
fn peer_word(a: &mut Asm, w: i16) {
    let to = N_CACHE + sent::ADDR as i16 + 4 * w;
    a.op(load(W, R2, R10, to)).op(store(W, R10, to, R1)).op(load(W, R1, R10, to)).op(alu(Alu::Xor, R1, R2)).op(alu(Alu::Or, R8, R1));
}

/// The record's class.
fn class(a: &mut Asm, c: Class) {
    a.op(store_imm(B, R10, name(F_CLASS), i32::from(c.code())));
}

/// On `security_socket_connect(sock, address, addrlen)`, or, with `send`,
/// `security_socket_sendmsg(sock, msg, size)`: the numbered steps below.
fn judge(a: &mut Asm, k: &Kernel, n: &NetNums, f: &Fds, send: bool) {
    let conf = k.net_conf;
    let noting = !send && k.noting && k.sent.is_ok();
    a.op(mov(R6, R1));
    zero(a);
    zero_low(a);
    // 1. The cheap tests, by the socket's family and type, before whose it
    // is: a Unix, netlink or crypto socket returns at once.
    a.op(load(DW, R1, R6, 0)) // the struct socket
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(load(H, R4, R1, k.off.socket_type))
        .op(load(DW, R2, R1, k.off.socket_sk))
        .jump_imm(Cond::Eq, R2, 0, "allow")
        .op(load(H, R3, R2, k.off.sk_family))
        .jump_imm(Cond::Eq, R3, AF_UNIX, "allow")
        .jump_imm(Cond::Eq, R3, AF_NETLINK, "allow")
        .jump_imm(Cond::Eq, R3, AF_ALG, "allow")
        .op(store(W, R10, N_FAM, R3))
        .op(store(H, R10, name(F_SFAMILY), R3))
        .op(store(W, R10, N_FAM + 4, R4))
        .op(store(H, R10, name(F_TYPE), R4))
        .op(load(H, R5, R2, n.sk_protocol))
        .op(store(W, R10, N_PROTO, R5))
        .op(store(H, R10, name(F_PROTO), R5))
        .op(store_imm(B, R10, name(F_HOOK), if send { HOOK_SEND } else { HOOK_CONNECT }))
        // Its network namespace, whose loopback is its own.
        .op(load(DW, R5, R2, n.skc_net))
        .jump_imm(Cond::Eq, R5, 0, "family")
        .op(load(W, R5, R5, n.net_inum))
        .op(store(W, R10, N_NETNS, R5))
        .label("family")
        // Every family but these and the Internet's: another destination,
        // whatever it names, and so is a raw socket's.
        .jump_imm(Cond::Eq, R3, AF_INET, "inet")
        .jump_imm(Cond::Ne, R3, AF_INET6, "dest_other")
        .label("inet")
        .jump_imm(Cond::Eq, R4, SOCK_RAW, "dest_other");
    // 2. The address the kernel will use, read by the socket's family and
    // type, through a read-only view.
    if send {
        a.op(load(DW, R1, R6, 8)) // the message
            .jump_imm(Cond::Eq, R1, 0, "allow");
        control_scan(a, k, n);
        // A socket `received` or `received_bus` has ever marked, by its
        // cookie: judged below not simply by its current peer regardless of
        // this send's own address, which would open a silent bypass for UDP,
        // UDP-Lite, ping and an unconnected TCP or MPTCP socket's own
        // `MSG_FASTOPEN` send, each of which the kernel sends to the address
        // given, connected or not, never the socket's own default peer,
        // unless none is given at all (`udp_sendmsg`, `ping_v4_sendmsg`,
        // confirmed at v6.8: `usin` given sets `daddr`/`dport` from it; none
        // given refuses outright unless `sk->sk_state == TCP_ESTABLISHED`,
        // only then does a connected socket's own default peer apply). Since
        // any socket received is marked before `who` runs, a session need
        // only hand a socket to itself, a `socketpair` or `pidfd_getfd` of
        // its own, to mark it, so every one of those sends, self-marked,
        // judged by its peer regardless of the address given, would go
        // through wholly unjudged. So `marked`, below, reads the protocol
        // first, TCP and MPTCP's own peer standing only where the socket's
        // own state says connected, never where it does not, since an
        // unconnected one's own fast open send names its address itself;
        // every other protocol's own given address stands regardless of the
        // socket's state, its own peer read only where none is given at all
        // and the socket is connected, the one shape `udp_sendmsg`'s own
        // `connected` flag (confirmed above) actually takes. Asked of every
        // Internet send through a socket of any kind, marked or not, there
        // being no cheaper way to tell which first.
        a.op(load(DW, R1, R6, 0))
            .jump_imm(Cond::Eq, R1, 0, "allow")
            .op(load(DW, R1, R1, k.off.socket_sk))
            .jump_imm(Cond::Eq, R1, 0, "allow")
            .op(call(k.helper.get_socket_cookie))
            .op(store(DW, R10, N_COOKIE, R0))
            .ops(&map(R1, f.netrecvd));
        at(a, R2, N_COOKIE);
        a.op(call(k.helper.map_lookup_elem)).jump_imm(Cond::Ne, R0, 0, "marked");
        a.label("given_or_none")
            .op(load(DW, R1, R6, 8))
            .op(load(W, R4, R1, k.off.msg_namelen))
            .op(load(DW, R1, R1, k.off.msg_name))
            // An Internet socket's send with no address that is not raw and
            // sets no source route goes where its connection was judged to:
            // the lock never taken, for a socket never marked (above).
            .jump_imm(Cond::Eq, R1, 0, "no_address")
            .jump_imm(Cond::Eq, R4, 0, "no_address")
            .op(store(W, R10, K4, R4))
            .op(mov_imm(R2, k.sockaddr_in6))
            .op(kcall(k.kfunc.rdonly_cast))
            .op(mov(R1, R0))
            .op(load(W, R4, R10, K4))
            .goto("addr_parse");
        // Marked: TCP or MPTCP's own peer stands only where the socket is
        // actually connected; every other protocol reads the address this
        // send gives first, its own peer only where none is given and the
        // socket is connected.
        a.label("marked")
            .op(load(W, R1, R10, N_PROTO))
            .jump_imm(Cond::Eq, R1, IPPROTO_TCP, "marked_stream")
            .jump_imm(Cond::Eq, R1, IPPROTO_MPTCP, "marked_stream")
            .op(load(DW, R1, R6, 8))
            .op(load(W, R4, R1, k.off.msg_namelen))
            .op(load(DW, R1, R1, k.off.msg_name))
            .jump_imm(Cond::Eq, R1, 0, "marked_check_state")
            .jump_imm(Cond::Eq, R4, 0, "marked_check_state")
            // IPv6 UDP and UDP-Lite treat `AF_UNSPEC` as no name at all,
            // sending to the connected peer instead (`udpv6_sendmsg`,
            // confirmed at v6.8: `case AF_UNSPEC: msg->msg_name = sin6 =
            // NULL; msg->msg_namelen = addr_len = 0; daddr = NULL;`), so
            // it is read the same way here, never as a given address.
            .op(load(W, R2, R10, N_FAM))
            .jump_imm(Cond::Ne, R2, AF_INET6, "given_or_none")
            .op(mov_imm(R2, k.sockaddr_in6))
            .op(kcall(k.kfunc.rdonly_cast))
            .op(load(H, R2, R0, k.off.sa_family))
            .jump_imm(Cond::Eq, R2, AF_UNSPEC, "marked_check_state")
            .goto("given_or_none")
            .label("marked_stream")
            .op(load(DW, R1, R6, 0))
            .jump_imm(Cond::Eq, R1, 0, "allow")
            .op(load(DW, R2, R1, k.off.socket_sk))
            .jump_imm(Cond::Eq, R2, 0, "allow")
            .op(load(B, R1, R2, n.skc_state))
            .jump_imm(Cond::Eq, R1, TCP_CLOSE, "given_or_none")
            .jump_imm(Cond::Eq, R1, TCP_LISTEN, "given_or_none")
            .goto("peer_now")
            // No usable address was given: the socket's own current peer
            // stands only where it is actually connected; an unconnected
            // one's own send with no address is the kernel's own
            // `EDESTADDRREQ` to refuse regardless, moot either way.
            .label("marked_check_state")
            .op(load(DW, R1, R6, 0))
            .jump_imm(Cond::Eq, R1, 0, "allow")
            .op(load(DW, R2, R1, k.off.socket_sk))
            .jump_imm(Cond::Eq, R2, 0, "allow")
            .op(load(B, R1, R2, n.skc_state))
            .jump_imm(Cond::Eq, R1, TCP_CLOSE, "no_address")
            .jump_imm(Cond::Eq, R1, TCP_LISTEN, "no_address")
            .goto("peer_now");
    } else {
        a.op(load(DW, R1, R6, 8)) // the address asked for
            .jump_imm(Cond::Eq, R1, 0, "allow")
            .op(load(W, R4, R6, 16)); // its length
    }
    a.label("addr_parse")
        .op(load(H, R3, R1, k.off.sa_family))
        .jump_imm(Cond::Eq, R3, AF_INET, "v4")
        .jump_imm(Cond::Eq, R3, AF_INET6, "v6")
        // A family the programs cannot read, on an Internet socket: another
        // destination.
        .jump_imm(Cond::Ne, R3, AF_UNSPEC, "dest_other");
    if send {
        // `AF_UNSPEC`: an IPv4 datagram socket's send goes to the IPv4
        // address in it (raw sockets never reach here, already sent to
        // `dest_other` above, by type, whatever their family). An IPv6
        // socket's own depends on its protocol, never uniformly one
        // reading or the other: UDP and UDP-Lite treat `AF_UNSPEC` as no
        // name at all, sent to the connected peer instead
        // (`udpv6_sendmsg`, confirmed at v6.8); TCP, MPTCP, SCTP and
        // ICMPv6 ignore or refuse a name on an already-connected socket
        // the same way (`tcp_sendmsg_locked` never reads `msg_name` on
        // one that is established; a fast open send refuses `AF_UNSPEC`
        // outright, `EOPNOTSUPP`; SCTP and ICMPv6 read it only through
        // this same struct, which names nothing a zero family can), so a
        // send on any of them with this name is judged exactly as one
        // given no address at all: nothing new, whatever the kernel
        // already decided or itself refuses. L2TP/IPv6 is the one IPv6
        // protocol modelled here whose own address struct really does
        // share `sockaddr_in6`'s layout: `sockaddr_l2tpip6`'s first
        // fields match `sockaddr_in6`'s exactly, so a zero family still
        // names a real destination (`l2tp_ip6_sendmsg`, confirmed at
        // v6.8 and v7.0: it refuses only a non-zero, mismatched family),
        // parsed and judged the same as any other IPv6 destination. Every
        // other IPv6 protocol is judged as another destination instead,
        // its own address never read, rather than guessed at by a struct
        // this program does not model.
        a.op(load(W, R2, R10, N_FAM))
            .jump_imm(Cond::Ne, R2, AF_INET, "unspec_v6")
            .op(load(W, R2, R10, N_FAM + 4))
            .jump_imm(Cond::Ne, R2, SOCK_DGRAM, "allow")
            .goto("v4")
            .label("unspec_v6")
            .op(load(W, R2, R10, N_PROTO))
            .jump_imm(Cond::Eq, R2, IPPROTO_UDP, "allow")
            .jump_imm(Cond::Eq, R2, IPPROTO_UDPLITE, "allow")
            .jump_imm(Cond::Eq, R2, IPPROTO_TCP, "allow")
            .jump_imm(Cond::Eq, R2, IPPROTO_MPTCP, "allow")
            .jump_imm(Cond::Eq, R2, IPPROTO_SCTP, "allow")
            .jump_imm(Cond::Eq, R2, IPPROTO_ICMPV6, "allow")
            .jump_imm(Cond::Eq, R2, IPPROTO_L2TP, "v6")
            .goto("dest_other");
    } else {
        // A connection with `AF_UNSPEC` disconnects.
        a.goto("allow");
    }
    // IPv4, as IPv6 maps it; a length the kernel refuses left to it.
    a.label("v4")
        .jump_imm(Cond::Slt, R4, 16, "allow")
        .op(load(H, R2, R1, k.off.sin_port))
        .op(store(H, R10, name(F_PORT), R2))
        .op(load(W, R3, R1, k.off.sin_addr))
        .op(store_imm(H, R10, name(F_FAMILY), AF_INET))
        .op(store_imm(W, R10, name(F_ADDR + 8), -65536))
        .op(store(W, R10, name(F_ADDR + 12), R3))
        .goto("read")
        .label("v6")
        .jump_imm(Cond::Slt, R4, 24, "allow");
    if !send {
        a.op(mov_imm(R2, k.sockaddr_in6)).op(kcall(k.kfunc.rdonly_cast)).op(mov(R1, R0));
    }
    a.op(load(H, R2, R1, k.off.sin6_port)).op(store(H, R10, name(F_PORT), R2));
    for w in 0..4 {
        a.op(load(W, R3, R1, k.off.sin6_addr + 4 * w)).op(store(W, R10, name(F_ADDR + 4 * w as usize), R3));
    }
    a.op(store_imm(H, R10, name(F_FAMILY), AF_INET6)).goto("read");
    if send {
        a.label("no_address").op(load(W, R1, R10, N_ROUTE)).jump_imm(Cond::Ne, R1, 0, "read").goto("allow");
        // The socket's own current peer, read fresh exactly as `received`
        // itself reads it, reached only from `marked_stream` and
        // `marked_check_state` above, each already having settled that no
        // address this send gave stands ahead of it: TCP and MPTCP's own
        // connected peer, which their own send cannot be given a different
        // one to override, and, for every other protocol, the peer taken
        // only where this send gave no address at all and the socket is
        // connected. Taken by the mark alone, unconditionally, it would open a
        // silent bypass for every other protocol and state. Judged here rather
        // than through the DNS step below unchanged: that step's own
        // mark-and-trust-the-rewrite shortcut assumes a cgroup hook that only
        // runs where the send itself leaves the kernel's own `connected`
        // unset, which it does for every send an address is given on, address
        // and socket state both, but never for one with no address on a socket
        // already connected (`udp_sendmsg`, confirmed at v6.8: `connected` is
        // only ever set in the no-address, already-established branch, not
        // once `inet_sk(sk)->inet_dport` is set), so [`N_REJUDGE`] is set here
        // and read there instead, routing a marked socket's own port 53 as the
        // forwarder being down already is, never trusting a rewrite that will
        // not happen for this one send.
        a.label("peer_now")
            .op(store_imm(W, R10, N_REJUDGE, 1))
            .op(load(DW, R1, R6, 0))
            // The verifier's own proof that this is not null does not
            // carry from the first read above to this one, a fresh
            // load of the same trusted-or-null pointer: checked again (the
            // real verifier refuses what the host's own interpreter cannot).
            .jump_imm(Cond::Eq, R1, 0, "allow")
            .op(load(DW, R2, R1, k.off.socket_sk))
            .jump_imm(Cond::Eq, R2, 0, "allow")
            .op(load(W, R1, R10, N_FAM))
            .jump_imm(Cond::Eq, R1, AF_INET, "peer_now_v4");
        for w in 0..4 {
            a.op(load(W, R1, R2, n.skc_v6_daddr + 4 * w)).op(store(W, R10, name(F_ADDR + 4 * w as usize), R1));
        }
        a.op(load(H, R1, R2, n.skc_dport))
            .op(store(H, R10, name(F_PORT), R1))
            .op(store_imm(H, R10, name(F_FAMILY), AF_INET6))
            .goto("read")
            .label("peer_now_v4")
            .op(load(W, R1, R2, n.skc_daddr))
            .op(store_imm(W, R10, name(F_ADDR), 0))
            .op(store_imm(W, R10, name(F_ADDR + 4), 0))
            .op(store_imm(W, R10, name(F_ADDR + 8), -65536))
            .op(store(W, R10, name(F_ADDR + 12), R1))
            .op(load(H, R1, R2, n.skc_dport))
            .op(store(H, R10, name(F_PORT), R1))
            .op(store_imm(H, R10, name(F_FAMILY), AF_INET))
            .goto("read");
    }
    a.label("dest_other")
        .op(store_imm(W, R10, N_PROTO + 4, DEST_OTHER))
        // The socket's cookie, for its cache, its mark and the record.
        .label("read")
        .op(load(DW, R1, R6, 0))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(load(DW, R1, R1, k.off.socket_sk))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(call(k.helper.get_socket_cookie))
        .op(store(DW, R10, N_COOKIE, R0))
        .op(store(DW, R10, rec(record::COOKIE), R0));
    if send {
        // The last verdict for this socket, by the same process to the same
        // place within its second: the lock not taken again; never for a send
        // that sets a source route.
        a.op(load(W, R1, R10, N_ROUTE)).jump_imm(Cond::Ne, R1, 0, "whose").ops(&map(R1, f.netcache));
        at(a, R2, N_COOKIE);
        a.op(call(k.helper.map_lookup_elem))
            .jump_imm(Cond::Eq, R0, 0, "whose")
            .op(mov(R7, R0))
            .op(call(k.helper.get_current_pid_tgid))
            .op(alu_imm(Alu::Rsh, R0, 32))
            .op(load(W, R1, R7, C_TGID))
            .jump_reg(Cond::Ne, R0, R1, "whose")
            .op(call(k.helper.get_current_task_btf))
            .op(mov(R8, R0))
            .op(load(DW, R1, R8, n.task_exec_id))
            .op(load(DW, R2, R7, C_EXEC))
            .jump_reg(Cond::Ne, R1, R2, "whose")
            .op(load(DW, R1, R8, k.off.task_leader))
            .jump_imm(Cond::Eq, R1, 0, "whose")
            .op(load(DW, R1, R1, k.off.task_start))
            .op(load(DW, R2, R7, C_START))
            .jump_reg(Cond::Ne, R1, R2, "whose");
        for w in 0..5i16 {
            a.op(load(W, R1, R10, name(4 * w as usize))).op(load(W, R2, R7, C_DEST + 4 * w)).jump_reg(Cond::Ne, R1, R2, "whose");
        }
        a.op(call(k.helper.ktime_get_ns))
            .op(load(DW, R1, R7, C_UNTIL))
            .jump_reg(Cond::Gt, R0, R1, "whose")
            .op(load(DW, R2, R7, C_SKEY))
            .op(store(DW, R10, N_SKEY, R2))
            .op(load(W, R1, R7, C_CODE))
            .op(alu_imm(Alu::And, R1, 0xff))
            .jump_imm(Cond::Eq, R1, Verdict::Refused as i32, "cached_refused")
            .jump_imm(Cond::Ne, R1, Verdict::WouldRefuse as i32, "allow");
        count(a, k, f, "cw");
        a.goto("allow").label("cached_refused");
        count(a, k, f, "cr");
        a.goto("refuse");
    }
    // 3. Whose it is: a caller outside every session returns, recording
    // nothing.
    a.label("whose");
    who(a, k, f, "allow");
    session_profile(a, k, f);
    // A source route set by the send's control message: refused.
    a.op(load(W, R1, R10, N_ROUTE)).jump_imm(Cond::Ne, R1, 0, "source_route");
    // 4. A destination the programs do not read: another.
    a.op(load(W, R1, R10, N_PROTO + 4))
        .jump_imm(Cond::Ne, R1, 0, "other")
        // DNS: port 53, at any address, by TCP or UDP.
        .op(load(H, R1, R10, name(F_PORT)))
        .jump_imm(Cond::Ne, R1, PORT_DNS, "local")
        .op(load(W, R1, R10, N_PROTO))
        .jump_imm(Cond::Eq, R1, IPPROTO_TCP, "dns")
        .jump_imm(Cond::Ne, R1, IPPROTO_UDP, "local")
        .label("dns");
    class(a, Class::Dns);
    a.op(load(W, R1, R10, N_LISTS + 4))
        .jump_imm(Cond::Eq, R1, DNS_NONE as i32, "refused")
        // A destination read from a marked socket's own current peer
        // (`peer_now`, above): never the forwarder's own mark-and-trust,
        // whose rewrite needs a cgroup hook that does not run for an
        // already-connected send, routed as the forwarder being down
        // already is instead. `R2`, not `R1`, which `dns_down` still reads as
        // the profile's own DNS policy, loaded just above and not read again
        // before it.
        .op(load(W, R2, R10, N_REJUDGE))
        .jump_imm(Cond::Ne, R2, 0, "dns_down")
        .op(load(W, R2, R10, N_REFUSE + 4))
        .op(alu_imm(Alu::And, R2, (FLAG_FORWARDER | FLAG_REWRITE) as i32))
        .jump_imm(Cond::Ne, R2, (FLAG_FORWARDER | FLAG_REWRITE) as i32, "dns_down")
        .op(load(W, R2, R10, N_PORT))
        .jump_imm(Cond::Eq, R2, 0, "dns_down")
        // A socket in another network namespace is never marked: the
        // forwarder listens on the daemon's loopback alone, so its query is
        // judged by the address it asked.
        .op(load(W, R3, R10, N_NETNS))
        .ops(&wide(R4, u64::from(conf.netns), 0))
        .jump_reg(Cond::Ne, R3, R4, "local")
        // A mark the socket holds already for a stricter profile's port,
        // the lower in the forwarder's ports' order (lists before any names,
        // a list set before its supersets), kept: a socket two sessions
        // share sends each query to the stricter's port.
        .ops(&map(R1, f.dnsmarks));
    at(a, R2, N_COOKIE);
    a.op(call(k.helper.map_lookup_elem)).jump_imm(Cond::Eq, R0, 0, "mark").op(load(H, R1, R0, 0));
    swap16(a);
    a.op(store(W, R10, K4, R1)).op(load(H, R1, R10, N_PORT));
    swap16(a);
    a.op(load(W, R2, R10, K4))
        .jump_reg(Cond::Gt, R1, R2, "allow")
        // Marked for the rewrite, which sends it to the forwarder's port for
        // the profile; a mark that cannot be made leaves the query to the
        // address asked and that address's verdict.
        .label("mark")
        .op(load(W, R2, R10, N_PORT))
        .op(store(W, R10, VAL, R2))
        .op(load(W, R2, R10, N_PORT + 4))
        .op(store(W, R10, VAL + 4, R2))
        .ops(&map(R1, f.dnsmarks));
    at(a, R2, N_COOKIE);
    at(a, R3, VAL);
    a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem)).jump_imm(Cond::Eq, R0, 0, "allow");
    // Not made, the map full: counted for the daemon to say, and the query
    // judged by the address it asked.
    lost(a, k, f, LOST_MARKS, "local");
    a.goto("local")
        // The forwarder down, or its way not attached: a profile with its
        // lists' names alone refused, closed; one with any judged by the
        // address it asked, resolved's stubs let through.
        .label("dns_down")
        .jump_imm(Cond::Ne, R1, DNS_ANY as i32, "refused")
        .op(load(W, R1, R10, name(F_ADDR)))
        .op(load(W, R2, R10, name(F_ADDR + 4)))
        .op(alu(Alu::Or, R1, R2))
        .jump_imm(Cond::Ne, R1, 0, "local")
        .op(load(W, R1, R10, name(F_ADDR + 8)))
        .ops(&wide(R2, MAPPED, 0))
        .jump_reg(Cond::Ne, R1, R2, "local")
        .op(load(W, R1, R10, name(F_ADDR + 12)))
        .jump_imm(Cond::Eq, R1, 0x3500_007f, "allow") // 127.0.0.53
        .jump_imm(Cond::Eq, R1, 0x3600_007f, "allow"); // 127.0.0.54
    // 5. This machine: loopback, an unspecified address, or an address an
    // interface of the daemon's namespace holds.
    a.label("local")
        .op(load(W, R1, R10, name(F_ADDR)))
        .op(load(W, R2, R10, name(F_ADDR + 4)))
        .op(alu(Alu::Or, R1, R2))
        .jump_imm(Cond::Ne, R1, 0, "by_address")
        .op(load(W, R2, R10, name(F_ADDR + 8)))
        .op(load(W, R3, R10, name(F_ADDR + 12)))
        .jump_imm(Cond::Eq, R2, 0, "v6_low")
        .ops(&wide(R4, MAPPED, 0))
        .jump_reg(Cond::Ne, R2, R4, "by_address")
        .jump_imm(Cond::Eq, R3, 0, "loopback") // 0.0.0.0
        .op(mov(R4, R3))
        .op(alu_imm(Alu::And, R4, 0xff))
        .jump_imm(Cond::Eq, R4, 127, "loopback") // 127.0.0.0/8
        .goto("by_address")
        .label("v6_low")
        .jump_imm(Cond::Eq, R3, 0, "loopback") // ::
        .jump_imm(Cond::Eq, R3, LOOPBACK6_LAST, "loopback") // ::1
        .label("by_address")
        .ops(&map(R1, f.addrs));
    at(a, R2, name(F_ADDR));
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "lists")
        .goto("this_machine")
        // Another namespace's loopback is that namespace's own, judged by who
        // holds its port there, a port no entry holds as one outside the
        // session, since the start seeds the daemon's namespace alone: a
        // session may join a namespace of the developer's.
        .label("loopback")
        .op(load(W, R1, R10, N_NETNS))
        .ops(&wide(R2, u64::from(conf.netns), 0))
        .jump_reg(Cond::Eq, R1, R2, "this_machine")
        .op(store_imm(W, R10, N_OTHERNS, 1))
        .goto("table")
        .label("this_machine");
    // Guard's forwarder's ports, refused to a session's own connection.
    if conf.fwd_count > 0 {
        a.op(load(H, R1, R10, name(F_PORT)));
        swap16(a);
        a.op(alu_imm(Alu::Sub, R1, i32::from(conf.fwd_base))).jump_imm(Cond::Gt, R1, i32::from(conf.fwd_count) - 1, "not_forwarder");
        class(a, Class::Forwarder);
        a.goto("refused").label("not_forwarder");
    }
    // R-028's SSH ports stay R-028's, for a stream, while its programs run.
    a.op(load(W, R1, R10, N_REFUSE + 4))
        .op(alu_imm(Alu::And, R1, FLAG_SIGNIN as i32))
        .jump_imm(Cond::Eq, R1, 0, "table")
        .op(load(W, R1, R10, N_FAM + 4))
        .jump_imm(Cond::Ne, R1, SOCK_STREAM, "table")
        .op(load(H, R1, R10, name(F_PORT)))
        .op(store(W, R10, K4, R1))
        .ops(&map(R1, f.ports));
    at(a, R2, K4);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Ne, R0, 0, "allow")
        // The listener by who holds it: by its address, then its family's
        // wildcard, then the dual stack's.
        .label("table")
        .op(load(W, R1, R10, N_FAM + 4))
        .op(mov_imm(R2, IPPROTO_TCP))
        .jump_imm(Cond::Eq, R1, SOCK_STREAM, "keyed")
        .op(mov_imm(R2, IPPROTO_UDP))
        // Another type, SCTP's or DCCP's, as reaching a listener outside the
        // session.
        .jump_imm(Cond::Ne, R1, SOCK_DGRAM, "listener")
        // A datagram socket of UDP's keyed so; an echo socket's reaching
        // none, the kernel answering it; any other protocol's, UDP-Lite's,
        // whose listeners UDP's table never holds, as reaching a listener
        // outside the session.
        .op(load(W, R1, R10, N_PROTO))
        .jump_imm(Cond::Eq, R1, IPPROTO_UDP, "keyed")
        .jump_imm(Cond::Eq, R1, IPPROTO_ICMP, "no_listener")
        .jump_imm(Cond::Eq, R1, IPPROTO_ICMPV6, "no_listener")
        .goto("listener")
        .label("keyed")
        .op(store(B, R10, N_LKEY + 6, R2))
        .ops(&wide(R1, u64::from(conf.netns), 0))
        .op(load(W, R2, R10, N_OTHERNS))
        .jump_imm(Cond::Eq, R2, 0, "keyed_ns")
        .op(load(W, R1, R10, N_NETNS))
        .label("keyed_ns")
        .op(store(W, R10, N_LKEY, R1))
        .op(load(H, R1, R10, name(F_PORT)))
        .op(store(H, R10, N_LKEY + 4, R1));
    copy_addr(a, name(F_ADDR), N_LKEY + 8);
    // An unspecified destination, `0.0.0.0`, its mapped form or `::`, goes
    // where the socket's state and the send's own messages send it, which a
    // session sets and may change after the hook (an IPv6 socket with a
    // mapped source sends `::` to 127.0.0.1, `tcp_v6_connect`; `0.0.0.0`
    // follows the source and the interface chosen): judged by the
    // strictest holder of its port on any address of this machine, the
    // port's summary, with no state read.
    a.op(load(W, R1, R10, N_LKEY + 8))
        .op(load(W, R2, R10, N_LKEY + 12))
        .op(alu(Alu::Or, R1, R2))
        .op(load(W, R2, R10, N_LKEY + 20))
        .op(alu(Alu::Or, R1, R2))
        .jump_imm(Cond::Ne, R1, 0, "specified")
        .op(load(W, R1, R10, N_LKEY + 16))
        .jump_imm(Cond::Eq, R1, 0, "by_port")
        .ops(&wide(R2, MAPPED, 0))
        .jump_reg(Cond::Ne, R1, R2, "specified")
        // In another namespace, whose sockets the keeper never reads, the
        // table may lack a listener bound there before the programs ran: no
        // unspecified destination there is ever a session's own, closed.
        .label("by_port")
        .op(load(W, R1, R10, N_OTHERNS))
        .jump_imm(Cond::Ne, R1, 0, "listener")
        .ops(&map(R1, f.netports));
    at(a, R2, N_LKEY);
    a.op(call(k.helper.map_lookup_elem)).jump_imm(Cond::Ne, R0, 0, "holder_of").goto("unheld").label("specified");
    let lookup_listener = |a: &mut Asm| {
        a.ops(&map(R1, f.netlisten));
        at(a, R2, N_LKEY);
        a.op(call(k.helper.map_lookup_elem)).jump_imm(Cond::Ne, R0, 0, "holder");
    };
    lookup_listener(a);
    a.op(load(W, R1, R10, N_LKEY + 16)).ops(&wide(R2, MAPPED, 0)).jump_reg(Cond::Ne, R1, R2, "wild6").op(store_imm(W, R10, N_LKEY + 20, 0));
    lookup_listener(a);
    a.label("wild6");
    for w in 0..4 {
        a.op(store_imm(W, R10, N_LKEY + 8 + 4 * w, 0));
    }
    lookup_listener(a);
    // No entry holds the port. In another namespace, or while the table has
    // lost a bind or a listen it could not keep, judged as a listener outside
    // the session, closed; else no socket holds it, and the kernel refuses it.
    a.label("unheld")
        .op(load(W, R1, R10, N_OTHERNS))
        .jump_imm(Cond::Ne, R1, 0, "listener")
        .op(store_imm(W, R10, K4, LOST_LISTENERS as i32))
        .ops(&map(R1, f.netstate));
    at(a, R2, K4);
    a.op(call(k.helper.map_lookup_elem)).jump_imm(Cond::Eq, R0, 0, "no_listener").op(load(DW, R1, R0, 0)).jump_imm(Cond::Ne, R1, 0, "listener").label("no_listener");
    class(a, Class::NoListener);
    a.goto("allow_cache")
        .label("holder")
        // A pending entry, held outside until the keeper sees the session
        // it names alone hold the key.
        .op(load(DW, R1, R0, LV_FLAGS))
        .op(alu_imm(Alu::And, R1, LISTEN_PENDING as i32))
        .jump_imm(Cond::Eq, R1, 0, "holder_of")
        // The caller's own the one it names: said, and judged no otherwise,
        // so the daemon can see who holds it before it tells. Never in
        // another namespace, which the daemon cannot read.
        .op(load(DW, R1, R0, LV_HOLDER))
        .op(load(DW, R2, R10, N_SKEY))
        .jump_reg(Cond::Ne, R1, R2, "listener")
        .op(load(W, R1, R10, N_OTHERNS))
        .jump_imm(Cond::Ne, R1, 0, "listener");
    class(a, Class::OwnPending);
    a.goto("listener_verdict")
        .label("holder_of")
        .op(load(DW, R1, R0, 0)) // the holder's session, 0 for none
        .jump_imm(Cond::Eq, R1, 0, "listener")
        // The keeper's proposal, held outside.
        .op(mov(R2, R1))
        .op(alu_imm(Alu::Rsh, R2, 63))
        .jump_imm(Cond::Ne, R2, 0, "listener")
        .op(load(DW, R2, R10, N_SKEY))
        .jump_reg(Cond::Eq, R1, R2, "own")
        // One held inside the caller's session.
        .op(store(DW, R10, K8, R1))
        .ops(&map(R1, f.sessions));
    at(a, R2, K8);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "listener")
        .op(load(DW, R1, R0, 8))
        .op(load(DW, R2, R10, rec(record::CGID)))
        .jump_imm(Cond::Eq, R2, 0, "listener")
        .jump_reg(Cond::Eq, R1, R2, "own")
        .label("listener");
    class(a, Class::Listener);
    a.label("listener_verdict").op(load(W, R1, R10, N_OTHER + 4)).goto("verdict_code").label("own");
    class(a, Class::OwnListener);
    // 6. The lists: an address admitted for any list the profile allows, while
    // its admission stands; or in a range a list names.
    a.goto("allow_cache").label("lists").ops(&map(R1, f.admitted));
    at(a, R2, name(F_ADDR));
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "ranges")
        .op(mov(R7, R0))
        .op(call(k.helper.ktime_get_ns))
        .op(mov(R8, R0))
        .op(load(W, R9, R10, N_LISTS));
    for i in 0..LISTS_MAX {
        let next = format!("list_{i}");
        a.op(mov(R1, R9))
            .op(alu_imm(Alu::And, R1, 1 << i))
            .jump_imm(Cond::Eq, R1, 0, next.clone());
        if noting {
            a.op(store(W, R10, N_CACHE + sent::LISTS_AT as i16, R1));
        }
        a.op(load(DW, R2, R7, 8 * i as i16)).jump_reg(Cond::Gt, R2, R8, "listed").label(next);
    }
    a.label("ranges").op(store_imm(W, R10, N_LPM, 128));
    copy_addr(a, name(F_ADDR), N_LPM + 4);
    a.ops(&map(R1, f.netranges));
    at(a, R2, N_LPM);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "other")
        .op(load(W, R1, R0, 0))
        .op(load(W, R2, R10, N_LISTS))
        .op(alu(Alu::And, R1, R2));
    if noting {
        a.op(store(W, R10, N_CACHE + sent::LISTS_AT as i16, R1));
    }
    a.jump_imm(Cond::Ne, R1, 0, "listed")
        // 7. Any other destination: the profile's verdict.
        .label("other");
    class(a, Class::Other);
    if noting {
        // On none of the lists, whichever were looked for.
        a.op(store_imm(W, R10, N_CACHE + sent::LISTS_AT as i16, 0))
            .op(load(W, R1, R10, N_OTHER))
            .op(alu_imm(Alu::And, R1, 0xff))
            .jump_imm(Cond::Eq, R1, Verdict::Refused as i32, "other_code")
            .goto("note")
            .label("listed");
        class(a, Class::Listed);
        a.label("note");
        note(a, k, n, f);
        a.op(load(B, R1, R10, name(F_CLASS))).jump_imm(Cond::Eq, R1, i32::from(Class::Listed.code()), "allow_cache").label("other_code");
    }
    a.op(load(W, R1, R10, N_OTHER)).goto("verdict_code");
    if !noting {
        a.label("listed");
        class(a, Class::Listed);
        a.goto("allow_cache");
    }
    // A source route: refused while the layer judges.
    a.label("source_route");
    class(a, Class::SourceRoute);
    a.goto("refused")
        // A refusal of the profile's own, under R-023.
        .label("refused")
        .op(load(W, R1, R10, N_REFUSE))
        // The verdict a code gives: 0 untold; told once for each session
        // and destination; a refusal, or one that would be, counted.
        .label("verdict_code")
        .op(store(W, R10, rec(record::CODE), R1))
        .jump_imm(Cond::Eq, R1, 0, "allow_cache")
        .op(mov(R2, R1))
        .op(alu_imm(Alu::And, R2, 0xff))
        .jump_imm(Cond::Eq, R2, Verdict::Told as i32, "told");
    count(a, k, f, "rc");
    a.op(load(W, R1, R10, rec(record::CODE))).op(store(W, R10, N_CCODE, R1));
    cache(a, k, n, f, send, "crf");
    a.goto("tell")
        .label("told")
        .op(load(DW, R1, R10, N_SKEY))
        .op(store(DW, R10, N_TOLD, R1));
    copy_addr(a, name(F_ADDR), N_TOLD + 8);
    a.op(load(H, R1, R10, name(F_PORT)))
        .op(store(H, R10, N_TOLD + 24, R1))
        .op(load(B, R1, R10, name(F_CLASS)))
        .op(store(B, R10, N_TOLD + 26, R1))
        // The protocol too, so a destination told under one protocol does
        // not silence another's at the same address, port and class (an
        // SCTP association and a TCP connection to the same place among
        // them).
        .op(load(H, R1, R10, name(F_PROTO)))
        .op(store(H, R10, N_TOLD + 28, R1))
        .ops(&map(R1, f.nettold));
    at(a, R2, N_TOLD);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Ne, R0, 0, "allow_cache")
        .op(call(k.helper.ktime_get_ns))
        .op(store(DW, R10, VAL, R0))
        .ops(&map(R1, f.nettold));
    at(a, R2, N_TOLD);
    at(a, R3, VAL);
    a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem)).op(store_imm(W, R10, N_CCODE, 0));
    cache(a, k, n, f, send, "ctd");
    a.goto("tell").label("allow_cache").op(store_imm(W, R10, N_CCODE, 0));
    cache(a, k, n, f, send, "cal");
    a.goto("allow");
    tell(a, k, f, Kind::Net);
}

/// A send's control messages, the kernel's copy of them, read for a
/// source route, at most [`CMSGS`], each header read safely: [`N_ROUTE`] set
/// where one is found, and, closed, where another message still fits after the
/// last one read or the messages cannot be read, since the kernel reads every
/// one, passing over levels it does not know (`ip_cmsg_send`,
/// `ip6_datagram_send_ctl`). A header too short for itself ends the reading:
/// the kernel refuses the send (`CMSG_OK`). `R1` holds the message. Uses R0 to
/// R5 and R7 to R9.
///
/// `SCTP_DSTADDRV4` and `SCTP_DSTADDRV6`, naming a further peer address for
/// the one-to-many association a `sendmsg` starts, are read by
/// `sctp_sendmsg_new_asoc` itself with no security hook of its own
/// (`sctp_connect_add_peer`, `net/sctp/socket.c`, read at v6.8): a real
/// gap, not read here either. A flag for their mere presence in this scan,
/// judging the whole send as another destination by `msg_name`'s own
/// address, never the cmsg's, would change no enforced outcome:
/// `security_sctp_bind_connect(SCTP_SENDMSG_CONNECT)`, a call of its own
/// ([`association`]), judges `msg_name` again regardless, cmsg or not,
/// since it never reads this scan's flag either, and a profile that
/// refuses other destinations outright never reaches either program, its
/// socket already refused when made ([`socket_made`]). It would only
/// recolour an unrelated record without naming the one address this gap is
/// about. Reading and telling that address for real would need this scan
/// to run after `msg_name`'s own port is known (below), to tell it under
/// the same port `sctp_sendmsg_new_asoc` itself gives it
/// (`asoc->peer.port`, same file), a reordering and a [`tell_again`]
/// record of its own, not a flag here; left as a documented limit, not
/// built.
fn control_scan(a: &mut Asm, k: &Kernel, n: &NetNums) {
    a.op(load(DW, R9, R1, n.msg_controllen)) // its length
        .jump_imm(Cond::Eq, R9, 0, "scanned")
        .op(load(DW, R7, R1, n.msg_control))
        .jump_imm(Cond::Eq, R7, 0, "routed")
        .op(mov_imm(R8, 0)); // where the next header is
    // The data of the message whose header is at `R7 + R8`, `len` bytes
    // from `from` within it, read to the header's room; to `routed` where
    // it cannot be.
    let data = |a: &mut Asm, from: i32, len: i32| {
        at(a, R1, N_CMSG);
        a.op(mov_imm(R2, len))
            .op(mov(R3, R7))
            .op(alu(Alu::Add, R3, R8))
            .op(alu_imm(Alu::Add, R3, from))
            .op(call(k.helper.probe_read_kernel))
            .jump_imm(Cond::Ne, R0, 0, "routed");
    };
    for i in 0..CMSGS {
        let (v6, next) = (format!("cmsg_v6_{i}"), format!("cmsg_next_{i}"));
        a.op(mov(R1, R8)).op(alu_imm(Alu::Add, R1, 16)).jump_reg(Cond::Gt, R1, R9, "scanned");
        data(a, 0, 16);
        a.op(load(DW, R1, R10, N_CMSG)) // its length
            .op(store(DW, R10, N_CLEN, R1))
            .op(load(W, R1, R10, N_CMSG + 8)) // its level
            .op(load(W, R2, R10, N_CMSG + 12)) // its type
            .jump_imm(Cond::Ne, R1, SOL_IP, v6.clone())
            .jump_imm(Cond::Eq, R2, IP_RETOPTS, "routed")
            .goto(next.clone())
            .label(v6)
            .jump_imm(Cond::Ne, R1, SOL_IPV6, next.clone())
            .jump_imm(Cond::Eq, R2, IPV6_RTHDR, "routed")
            .jump_imm(Cond::Eq, R2, IPV6_2292RTHDR, "routed")
            .label(next)
            .op(load(DW, R1, R10, N_CLEN))
            .op(mov_imm(R2, 16))
            .jump_reg(Cond::Gt, R2, R1, "scanned")
            .op(alu_imm(Alu::Add, R1, 7))
            .op(alu_imm(Alu::And, R1, -8))
            .op(alu(Alu::Add, R8, R1));
    }
    // One past those read.
    a.op(mov(R1, R8)).op(alu_imm(Alu::Add, R1, 16)).jump_reg(Cond::Gt, R1, R9, "scanned").label("routed").op(store_imm(W, R10, N_ROUTE, 1)).label("scanned");
}

/// On `security_socket_setsockopt(sock, level, optname)`: a session's
/// source route, IPv4's options or an IPv6 routing header, refused under
/// R-023 while the layer judges, since what follows goes to a first hop the
/// judges never read. Any other option returns at once, before whose it is.
fn option(a: &mut Asm, k: &Kernel, n: &NetNums, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    zero_low(a);
    a.op(load(W, R1, R6, 8)) // the level
        .op(load(W, R2, R6, 16)) // the option
        .jump_imm(Cond::Eq, R1, SOL_IP, "v4")
        .jump_imm(Cond::Ne, R1, SOL_IPV6, "allow")
        .jump_imm(Cond::Eq, R2, IPV6_RTHDR, "routed")
        .jump_imm(Cond::Eq, R2, IPV6_2292RTHDR, "routed")
        .jump_imm(Cond::Eq, R2, IPV6_2292PKTOPTIONS, "routed")
        .goto("allow")
        .label("v4")
        .jump_imm(Cond::Ne, R2, IP_OPTIONS, "allow")
        .label("routed");
    socket_facts(a, k, n, HOOK_OPTION);
    who(a, k, f, "allow");
    session_profile(a, k, f);
    class(a, Class::SourceRoute);
    a.op(load(W, R1, R10, N_REFUSE)).op(store(W, R10, rec(record::CODE), R1)).jump_imm(Cond::Eq, R1, 0, "allow");
    count(a, k, f, "rc");
    a.goto("tell");
    tell(a, k, f, Kind::Net);
}

/// The socket's family, type and protocol in the record, from the struct
/// socket `ctx[0]`, and the hook; to `allow` for none.
fn socket_facts(a: &mut Asm, k: &Kernel, n: &NetNums, hook: i32) {
    a.op(load(DW, R1, R6, 0))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(load(H, R4, R1, k.off.socket_type))
        .op(store(H, R10, name(F_TYPE), R4))
        .op(load(DW, R2, R1, k.off.socket_sk))
        .jump_imm(Cond::Eq, R2, 0, "allow")
        .op(load(H, R3, R2, k.off.sk_family))
        .op(store(H, R10, name(F_SFAMILY), R3))
        .op(load(H, R3, R2, n.sk_protocol))
        .op(store(H, R10, name(F_PROTO), R3))
        .op(store_imm(B, R10, name(F_HOOK), hook));
}

/// On `security_socket_post_create(sock, family, type, protocol, kern)`: a
/// session's SCTP socket refused at its making where its profile refuses
/// other destinations, since no association it makes could ever be let
/// through, whatever address it is given; any other profile's made
/// untold, each association then judged by its own address at
/// `security_sctp_bind_connect` ([`association`]), since telling here, before
/// any address is asked for, would carry none. It is judged by the protocol
/// the made socket holds, since protocol 0 asks for its type's first, SCTP's
/// for `SOCK_SEQPACKET` once SCTP's module is loaded (`inet_create`).
///
/// A raw IP socket, and a packet socket of either type, is told once for each
/// session while its profile asks for anything here, and never refused: one
/// that only receives meets no later hook. ICMP's is not told: `ping` makes a
/// raw one where the system gives it no datagram one, as Ubuntu does. Any
/// other socket, and the kernel's own, return at once.
fn socket_made(a: &mut Asm, k: &Kernel, n: &NetNums, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    zero_low(a);
    a.op(load(W, R1, R6, 32)) // the kernel's own
        .jump_imm(Cond::Ne, R1, 0, "allow");
    socket_facts(a, k, n, HOOK_SOCKET);
    a.op(load(H, R1, R10, name(F_SFAMILY)))
        .jump_imm(Cond::Eq, R1, AF_PACKET, "judged")
        .jump_imm(Cond::Eq, R1, AF_INET, "inet")
        .jump_imm(Cond::Ne, R1, AF_INET6, "allow")
        .label("inet")
        .op(load(H, R1, R10, name(F_PROTO)))
        .jump_imm(Cond::Eq, R1, IPPROTO_SCTP, "judged")
        .jump_imm(Cond::Eq, R1, IPPROTO_ICMP, "allow")
        .jump_imm(Cond::Eq, R1, IPPROTO_ICMPV6, "allow")
        .op(load(H, R1, R10, name(F_TYPE)))
        .jump_imm(Cond::Ne, R1, SOCK_RAW, "allow")
        .label("judged");
    who(a, k, f, "allow");
    session_profile(a, k, f);
    a.op(load(W, R1, R10, N_OTHER))
        .op(load(H, R2, R10, name(F_SFAMILY)))
        .jump_imm(Cond::Eq, R2, AF_PACKET, "raw")
        .op(load(H, R2, R10, name(F_TYPE)))
        .jump_imm(Cond::Eq, R2, SOCK_RAW, "raw")
        .op(mov(R2, R1))
        .op(alu_imm(Alu::And, R2, 0xff))
        .jump_imm(Cond::Ne, R2, Verdict::Refused as i32, "allow");
    class(a, Class::Other);
    a.op(store(W, R10, rec(record::CODE), R1));
    count(a, k, f, "rc");
    a.goto("tell")
        .label("raw")
        // The profile's code for another destination, under its rule, told.
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(alu_imm(Alu::And, R1, !0xff))
        .op(alu_imm(Alu::Or, R1, Verdict::Told as i32))
        .op(store(W, R10, rec(record::CODE), R1));
    class(a, Class::RawSocket);
    // Its key holds the session and the class alone, so a second of another
    // family or protocol is no second line.
    a.op(load(DW, R1, R10, N_SKEY))
        .op(store(DW, R10, N_TOLD, R1))
        .op(load(B, R1, R10, name(F_CLASS)))
        .op(store(B, R10, N_TOLD + 26, R1))
        .ops(&map(R1, f.nettold));
    at(a, R2, N_TOLD);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Ne, R0, 0, "allow")
        .op(call(k.helper.ktime_get_ns))
        .op(store(DW, R10, VAL, R0))
        .ops(&map(R1, f.nettold));
    at(a, R2, N_TOLD);
    at(a, R3, VAL);
    a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem)).goto("tell");
    tell(a, k, f, Kind::Net);
}

/// On `security_sctp_bind_connect(sk, optname, address, addrlen)`: an
/// SCTP association given an address, by `SCTP_SOCKOPT_BINDX_ADD`,
/// `SCTP_SOCKOPT_CONNECTX`, `SCTP_SENDMSG_CONNECT`, `SCTP_PRIMARY_ADDR` or
/// `SCTP_SET_PEER_PRIMARY_ADDR`. None of `SCTP_SOCKOPT_BINDX_ADD`,
/// `SCTP_PRIMARY_ADDR` or `SCTP_SET_PEER_PRIMARY_ADDR` ever carries a new
/// destination, so all three return at once: the first and third give one of
/// the session's own local addresses, the second one of the peer's own,
/// already judged when the association was made; asking the peer to prefer the
/// third's local address sends the session's own ASCONF chunk, but to that
/// same already-judged peer, not a new one. A profile that refuses other
/// destinations never reaches here, its socket already refused when it
/// was made ([`socket_made`]); told, each address the call's own buffer
/// holds is walked and judged as another destination whatever it names, told
/// once for each session, address and protocol, as any other destination is:
/// `ctx[2]` and `ctx[3]`, `SCTP_SOCKOPT_CONNECTX`'s a packed array of one or
/// more addresses, the way a multi-homed peer is reached, which the kernel
/// passes to this hook whole, before its own walk of it
/// (`__sctp_setsockopt_connectx`, `net/sctp/socket.c`, read at v6.8);
/// `SCTP_SENDMSG_CONNECT`'s always one. Were only the first address read, a
/// peer's move to a second address given in the same call would leave nothing.
/// Up to [`MAX_ASSOC_ADDRS`] are read; past them the call is refused, closed,
/// as a send past [`CMSGS`] control messages is, since unlike those a BPF
/// program cannot walk a buffer whose length is read only at runtime. A family
/// the programs cannot read, or one too short for its kind, ends the walk
/// where it stands, read as far as it goes, for the kernel's own later
/// validation of what this leaves unread, which for `SCTP_SOCKOPT_CONNECTX` is
/// the whole buffer's own (`__sctp_connect`, same file). `ctx[0]` is `struct
/// sock *sk` itself, with no `struct socket` round it as
/// `security_socket_connect`'s argument has. Each address is read by
/// `bpf_probe_read_kernel`, never a trusted pointer, since its place in the
/// buffer is the walk's own, not the hook's typed argument, as `control_scan`
/// reads a send's control messages.
fn association(a: &mut Asm, k: &Kernel, n: &NetNums, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    zero_low(a);
    // `tell_again` does not set the caller's own facts, which do not
    // change across the addresses one call tells, so they are set once,
    // here, whether or not any address is told.
    a.op(call(k.helper.get_current_pid_tgid))
        .op(store(DW, R10, rec(record::PID_TGID), R0))
        .op(store_imm(W, R10, rec(record::KIND), Kind::Net as i32))
        .op(call(k.helper.get_current_task_btf))
        .op(load(DW, R1, R0, k.off.task_leader))
        .jump_imm(Cond::Eq, R1, 0, "facts_done")
        .op(load(DW, R1, R1, k.off.task_start))
        .op(store(DW, R10, rec(record::START), R1))
        .label("facts_done");
    a.op(load(DW, R2, R6, 0))
        .jump_imm(Cond::Eq, R2, 0, "allow")
        .op(load(H, R3, R2, k.off.sk_family))
        .op(store(H, R10, name(F_SFAMILY), R3))
        .op(load(H, R4, R2, n.sk_type))
        .op(store(H, R10, name(F_TYPE), R4))
        .op(load(H, R5, R2, n.sk_protocol))
        .op(store(H, R10, name(F_PROTO), R5))
        .op(store_imm(B, R10, name(F_HOOK), HOOK_ASSOC))
        // The call's own kind, `ctx[1]`: none of `SCTP_SOCKOPT_BINDX_ADD`,
        // `SCTP_PRIMARY_ADDR` or `SCTP_SET_PEER_PRIMARY_ADDR` ever carries
        // a destination this hook has not already judged, so all three
        // return at once. `sctp_setsockopt_bindx` binds the first's address,
        // this session's own. `sctp_setsockopt_primary_addr` looks the
        // second's up as an existing transport of the association
        // (`sctp_addr_id2transport`, which calls `sctp_endpoint_lookup_assoc`
        // with a peer address, `paddr` in its own signature, read at v6.8),
        // so it only picks which of the peer's addresses, already judged
        // when the association was made, this session's own sends prefer.
        // `sctp_setsockopt_peer_primary_addr`'s own kernel comment, same
        // file, is explicit that the third's address is local, not the
        // peer's: "the enclosed address must be one of the association's
        // locally bound addresses", checked there by `sctp_assoc_lookup_laddr`
        // before this hook is ever reached; what it sends, an ASCONF chunk
        // naming that local address, goes to the association's own peer,
        // already established and already judged when the association was
        // made, exactly as the second's own preference is. The sent ASCONF
        // chunk is not the thing to judge, nor does this option's buffer carry
        // a new destination: the buffer is read-only local. The peer's own
        // kernel calls this same hook a fourth way, processing that ASCONF
        // chunk on arrival, [`SCTP_PARAM_SET_PRIMARY`]: the same address
        // again, read from the other end, also not a new destination there
        // either, confirmed on a live kernel in a real ASCONF exchange
        // (`sctp_process_asconf_param`, `net/sctp/sm_make_chunk.c`, read at
        // v6.8).
        .op(load(W, R1, R6, 8))
        .jump_imm(Cond::Eq, R1, SCTP_SOCKOPT_BINDX_ADD, "allow")
        .jump_imm(Cond::Eq, R1, SCTP_PRIMARY_ADDR, "allow")
        .jump_imm(Cond::Eq, R1, SCTP_SET_PEER_PRIMARY_ADDR, "allow")
        .jump_imm(Cond::Eq, R1, SCTP_PARAM_SET_PRIMARY, "allow");
    who(a, k, f, "allow");
    session_profile(a, k, f);
    a.op(load(W, R1, R10, N_OTHER))
        .op(store(W, R10, rec(record::CODE), R1))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(mov(R2, R1))
        .op(alu_imm(Alu::And, R2, 0xff))
        .jump_imm(Cond::Ne, R2, Verdict::Told as i32, "refused");
    class(a, Class::Other);
    // Told: walk the address buffer, `ctx[2]` and its length `ctx[3]`, its
    // own offset in R8 within one address, in [`N_WALK`] across the told
    // map's calls and [`tell_again`], neither of which keeps R8 (a call
    // keeps nothing of R0 to R5, so an offset held in R4 would be lost past
    // the first address read).
    a.op(load(DW, R7, R6, 16))
        .jump_imm(Cond::Eq, R7, 0, "allow")
        .op(load(W, R9, R6, 24))
        .op(store_imm(DW, R10, N_WALK, 0));
    for i in 0..MAX_ASSOC_ADDRS {
        let (v4, told, cont) = (format!("assoc_v4_{i}"), format!("assoc_told_{i}"), format!("assoc_cont_{i}"));
        a.op(load(DW, R8, R10, N_WALK));
        // At least a family to read at the walk's own offset.
        a.op(mov(R1, R8))
            .op(alu_imm(Alu::Add, R1, 2))
            .jump_reg(Cond::Gt, R1, R9, "allow");
        at(a, R1, N_CACHE);
        a.op(mov_imm(R2, 2)).op(mov(R3, R7)).op(alu(Alu::Add, R3, R8)).op(call(k.helper.probe_read_kernel)).jump_imm(Cond::Ne, R0, 0, "allow");
        a.op(load(H, R3, R10, N_CACHE))
            .jump_imm(Cond::Eq, R3, AF_INET, v4.clone())
            .jump_imm(Cond::Ne, R3, AF_INET6, "allow")
            // v6: 28 bytes, as `sockaddr_in6`'s own length is.
            .op(mov(R1, R8))
            .op(alu_imm(Alu::Add, R1, 28))
            .jump_reg(Cond::Gt, R1, R9, "allow");
        at(a, R1, N_CACHE);
        a.op(mov_imm(R2, 28)).op(mov(R3, R7)).op(alu(Alu::Add, R3, R8)).op(call(k.helper.probe_read_kernel)).jump_imm(Cond::Ne, R0, 0, "allow")
            .op(load(H, R2, R10, N_CACHE + k.off.sin6_port))
            .op(store(H, R10, name(F_PORT), R2));
        for w in 0..4 {
            a.op(load(W, R3, R10, N_CACHE + k.off.sin6_addr + 4 * w)).op(store(W, R10, name(F_ADDR + 4 * w as usize), R3));
        }
        a.op(store_imm(H, R10, name(F_FAMILY), AF_INET6))
            .op(alu_imm(Alu::Add, R8, 28))
            .op(store(DW, R10, N_WALK, R8))
            .goto(told.clone())
            // v4: 16 bytes, `sockaddr_in`'s own length.
            .label(v4)
            .op(mov(R1, R8))
            .op(alu_imm(Alu::Add, R1, 16))
            .jump_reg(Cond::Gt, R1, R9, "allow");
        at(a, R1, N_CACHE);
        a.op(mov_imm(R2, 16)).op(mov(R3, R7)).op(alu(Alu::Add, R3, R8)).op(call(k.helper.probe_read_kernel)).jump_imm(Cond::Ne, R0, 0, "allow")
            .op(load(H, R2, R10, N_CACHE + k.off.sin_port))
            .op(store(H, R10, name(F_PORT), R2))
            .op(load(W, R3, R10, N_CACHE + k.off.sin_addr))
            .op(store_imm(H, R10, name(F_FAMILY), AF_INET))
            // The address's first eight bytes, zero in the mapped form, set
            // for each address: a connection's own single-address record sets
            // them once, but here a v4 address read after a v6 one in the same
            // buffer would keep that one's bytes there too.
            .op(store_imm(W, R10, name(F_ADDR), 0))
            .op(store_imm(W, R10, name(F_ADDR + 4), 0))
            .op(store_imm(W, R10, name(F_ADDR + 8), -65536))
            .op(store(W, R10, name(F_ADDR + 12), R3))
            .op(alu_imm(Alu::Add, R8, 16))
            .op(store(DW, R10, N_WALK, R8))
            .label(told);
        // Told once for this address, its port, class and protocol: a
        // destination told under one protocol must not silence another's.
        a.op(load(DW, R1, R10, N_SKEY)).op(store(DW, R10, N_TOLD, R1));
        copy_addr(a, name(F_ADDR), N_TOLD + 8);
        a.op(load(H, R1, R10, name(F_PORT)))
            .op(store(H, R10, N_TOLD + 24, R1))
            .op(load(B, R1, R10, name(F_CLASS)))
            .op(store(B, R10, N_TOLD + 26, R1))
            .op(load(H, R1, R10, name(F_PROTO)))
            .op(store(H, R10, N_TOLD + 28, R1))
            .ops(&map(R1, f.nettold));
        at(a, R2, N_TOLD);
        a.op(call(k.helper.map_lookup_elem))
            .jump_imm(Cond::Ne, R0, 0, cont.clone())
            .op(call(k.helper.ktime_get_ns))
            .op(store(DW, R10, VAL, R0))
            .ops(&map(R1, f.nettold));
        at(a, R2, N_TOLD);
        at(a, R3, VAL);
        a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem));
        tell_again(a, k, f, &format!("assoc_{i}"));
        a.label(cont);
    }
    // Past the bound: refused, closed.
    a.op(load(DW, R8, R10, N_WALK))
        .op(mov(R1, R8))
        .op(alu_imm(Alu::Add, R1, 2))
        .jump_reg(Cond::Gt, R1, R9, "allow")
        .label("refused");
    class(a, Class::Other);
    a.op(load(W, R1, R10, N_REFUSE)).op(store(W, R10, rec(record::CODE), R1));
    count(a, k, f, "rc");
    a.goto("tell");
    tell(a, k, f, Kind::Net);
}

/// After [`who`]: the session's key at [`N_SKEY`], its cgroup or, for a
/// process a window holds with none yet, the process with its top bit set,
/// as the budget keys it; and its profile's entry copied to the stack, by
/// its window's flags or its cgroup's entry of this layout, else the
/// strictest. To `allow` where the profiles map gives none.
fn session_profile(a: &mut Asm, k: &Kernel, f: &Fds) {
    a.op(load(DW, R1, R10, rec(record::CGID)))
        .jump_imm(Cond::Ne, R1, 0, "skey")
        .op(call(k.helper.get_current_pid_tgid))
        .op(alu_imm(Alu::Rsh, R0, 32))
        .ops(&wide(R1, 1 << 63, 0))
        .op(alu(Alu::Or, R1, R0))
        .label("skey")
        .op(store(DW, R10, N_SKEY, R1))
        // Its profile: by its window's flags, or its cgroup's entry of this
        // layout, else the strictest.
        .op(load(W, R1, R10, rec(record::WINDOW)))
        .jump_imm(Cond::Eq, R1, 0, "by_entry")
        .op(load(W, R1, R10, WFLAGS))
        .op(alu_imm(Alu::Rsh, R1, WINDOW_PROFILE_SHIFT as i32))
        .goto("indexed")
        .label("by_entry")
        .op(load(DW, R1, R10, rec(record::CGID)))
        .op(store(DW, R10, K8, R1))
        .ops(&map(R1, f.sessions));
    at(a, R2, K8);
    a.op(call(k.helper.map_lookup_elem))
        .op(mov_imm(R1, 0))
        .jump_imm(Cond::Eq, R0, 0, "indexed")
        .op(load(W, R2, R0, ENTRY_VERSION as i16))
        .jump_imm(Cond::Ne, R2, LAYOUT as i32, "indexed")
        .op(load(W, R1, R0, ENTRY_PROFILE as i16))
        .label("indexed")
        .op(alu_imm(Alu::And, R1, (policy::net::INDICES - 1) as i32))
        .op(store(W, R10, N_PORT + 4, R1))
        .op(store(W, R10, name(F_INDEX), R1))
        .ops(&map(R1, f.netprof));
    at(a, R2, N_PORT + 4);
    a.op(call(k.helper.map_lookup_elem)).jump_imm(Cond::Eq, R0, 0, "allow");
    for (from, to) in [
        (PROF_LISTS, N_LISTS),
        (PROF_DNS, N_LISTS + 4),
        (PROF_OTHER, N_OTHER),
        (PROF_LOCAL, N_OTHER + 4),
        (PROF_REFUSE, N_REFUSE),
        (PROF_FLAGS, N_REFUSE + 4),
        (PROF_PORT, N_PORT),
        (PROF_LISTEN, N_LISTEN),
    ] {
        a.op(load(W, R1, R0, from as i16)).op(store(W, R10, to, R1));
    }
}

/// Which socket the listeners table keeps.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hold {
    Bind4,
    Bind6,
    Listen,
}

/// The listeners table's key for the `struct sock` in `R7`, of a socket of
/// `proto`, at [`N_LKEY`]: to `none` for one not an Internet socket.
fn listener_key(a: &mut Asm, k: &Kernel, n: &NetNums, proto: u8, none: &str, p: &str) {
    let (v6, ns, addr) = (format!("{p}_v6"), format!("{p}_ns"), format!("{p}_addr"));
    a.op(load(H, R2, R7, k.off.sk_family))
        .jump_imm(Cond::Eq, R2, AF_INET6, v6.clone())
        .jump_imm(Cond::Ne, R2, AF_INET, none.to_owned())
        .op(store_imm(W, R10, N_LKEY + 16, -65536))
        .op(load(W, R1, R7, n.skc_rcv_saddr))
        .op(store(W, R10, N_LKEY + 20, R1))
        .goto(addr.clone())
        .label(v6);
    for w in 0..4 {
        a.op(load(W, R1, R7, n.skc_v6_rcv_saddr + 4 * w)).op(store(W, R10, N_LKEY + 8 + 4 * w, R1));
    }
    a.label(addr)
        .op(store_imm(B, R10, N_LKEY + 6, i32::from(proto)))
        .op(load(H, R1, R7, n.skc_num)); // its port, in the host's order
    swap16(a);
    a.op(store(H, R10, N_LKEY + 4, R1)).op(load(DW, R1, R7, n.skc_net)).jump_imm(Cond::Eq, R1, 0, ns.clone()).op(load(W, R1, R1, n.net_inum)).op(store(W, R10, N_LKEY, R1)).label(ns);
}

/// On the exit of `inet_bind` or `inet6_bind(sock, uaddr, addr_len)`, a
/// UDP socket's bind, or of `inet_csk_listen_start(sk)`, a TCP sock's
/// listen, MPTCP's on its subflow as well as the plain one, that succeeded:
/// kept in the listeners table with its holder's session, or none. It answers
/// nothing.
fn holds(a: &mut Asm, k: &Kernel, n: &NetNums, f: &Fds, which: Hold) {
    let (ret, kind, proto) = match which {
        Hold::Bind4 => (n.bind4_ret, SOCK_DGRAM, IPPROTO_UDP as u8),
        Hold::Bind6 => (n.bind6_ret, SOCK_DGRAM, IPPROTO_UDP as u8),
        Hold::Listen => (n.listen_ret, SOCK_STREAM, IPPROTO_TCP as u8),
    };
    a.op(mov(R6, R1));
    zero(a);
    zero_low(a);
    // What the call gave, an int in the eight bytes the context holds it in,
    // as `made` reads `vfs_mknod`'s.
    a.op(load(DW, R1, R6, ret))
        .op(alu_imm(Alu::Lsh, R1, 32))
        .op(alu_imm(Alu::Rsh, R1, 32))
        .jump_imm(Cond::Ne, R1, 0, "done");
    if which == Hold::Listen {
        // The sock the kernel listened on, its type a stream's.
        a.op(load(DW, R7, R6, 0)).jump_imm(Cond::Eq, R7, 0, "done").op(load(H, R2, R7, n.sk_type)).jump_imm(Cond::Ne, R2, kind, "done");
    } else {
        a.op(load(DW, R1, R6, 0)) // the socket
            .jump_imm(Cond::Eq, R1, 0, "done")
            .op(load(H, R2, R1, k.off.socket_type))
            .jump_imm(Cond::Ne, R2, kind, "done")
            .op(load(DW, R7, R1, k.off.socket_sk))
            .jump_imm(Cond::Eq, R7, 0, "done");
    }
    // Its own protocol, UDP's or TCP's alone: an echo or a UDP-Lite socket
    // shares no port with UDP; an MPTCP sock's own, or DCCP's, which reach the
    // listen's exit too, none with TCP.
    a.op(load(H, R2, R7, n.sk_protocol)).jump_imm(Cond::Ne, R2, i32::from(proto), "done");
    listener_key(a, k, n, proto, "done", "key");
    a.op(mov(R1, R7)).op(call(k.helper.get_socket_cookie)).op(store(DW, R10, N_CACHE + 8, R0));
    who(a, k, f, "outside");
    // A session's by its cgroup; a process a window holds before its
    // session's cgroup is made, held outside, the strictest.
    a.op(load(DW, R1, R10, rec(record::CGID)))
        .op(store(DW, R10, N_CACHE, R1))
        .label("outside")
        .ops(&map(R1, f.netlisten));
    at(a, R2, N_LKEY);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "fresh")
        .op(mov(R8, R0))
        // Held by none known since its socket's free: the new socket's.
        .op(load(DW, R1, R8, LV_FLAGS))
        .op(mov(R2, R1))
        .op(alu_imm(Alu::And, R2, LISTEN_STALE as i32))
        .jump_imm(Cond::Ne, R2, 0, "replace")
        // Pending, the session that would hold it named: its own second
        // socket keeps it pending; another's joining it makes it shared, held
        // outside for good, so the keeper never makes it a session's. Either
        // way, the same holder's: as it is. Another's, by `SO_REUSEPORT` or
        // the developer's joining a session's: shared, held outside, never a
        // session's own.
        .op(load(DW, R1, R8, LV_HOLDER))
        .op(load(DW, R2, R10, N_CACHE))
        .jump_reg(Cond::Eq, R1, R2, "merge")
        .label("shared")
        .op(store_imm(DW, R8, LV_HOLDER, 0))
        .op(store_imm(DW, R8, LV_FLAGS, 0))
        .goto("merge")
        // An entry names one socket, and a key under `SO_REUSEPORT` is held
        // by several, so one stale may still be held by another: a
        // session's bind or listen replacing it held outside, pending, until
        // the keeper sees the session's sockets alone hold the key. One whose
        // stopped listener was held by this session and no other, as
        // [`stopped`] leaves it, is its own again.
        .label("replace")
        .op(mov_imm(R9, 0)) // BPF_ANY
        .op(load(DW, R1, R8, LV_HOLDER))
        .jump_imm(Cond::Eq, R1, 0, "pend")
        .op(load(DW, R2, R10, N_CACHE))
        .jump_reg(Cond::Eq, R1, R2, "put")
        .goto("pend")
        // A key no entry holds, while the table has lost a bind or a listen:
        // a session's held outside, pending, as a replaced stale one is,
        // since the key may be one whose entry was lost.
        .label("fresh")
        .op(mov_imm(R9, 1)) // BPF_NOEXIST
        .op(store_imm(W, R10, K4, LOST_LISTENERS as i32))
        .ops(&map(R1, f.netstate));
    at(a, R2, K4);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "pend")
        .op(load(DW, R1, R0, 0))
        .jump_imm(Cond::Eq, R1, 0, "put")
        // The session that would hold it named, held outside by the flag.
        .label("pend")
        .op(load(DW, R1, R10, N_CACHE))
        .jump_imm(Cond::Eq, R1, 0, "put")
        .op(store_imm(DW, R10, N_CACHE + LV_FLAGS, LISTEN_PENDING as i32))
        .label("put")
        .ops(&map(R1, f.netlisten));
    at(a, R2, N_LKEY);
    at(a, R3, N_CACHE);
    a.op(mov(R4, R9)).op(call(k.helper.map_update_elem)).jump_imm(Cond::Eq, R0, 0, "merge");
    // Not kept, the table full: counted, and every port no entry holds
    // judged as a listener outside the session until the daemon's reseed
    // settles it.
    lost(a, k, f, LOST_LISTENERS, "merge");
    // The port's summary, by the key's first eight bytes, its namespace,
    // port and protocol: the holder written where none is, made none,
    // held outside, where another's is, so an unspecified destination is
    // judged by the strictest holder of its port on any address. Kept for the
    // daemon's namespace alone, the one the keeper brings to the kernel's
    // dump; another's is never consulted. The word merged is the entry's as
    // the bind left it, its holder where it is held plainly, none where it is
    // pending, shared, stale or was not kept, never the binder's own.
    a.label("merge")
        .op(load(W, R1, R10, N_LKEY))
        .ops(&wide(R2, u64::from(k.net_conf.netns), 0))
        .jump_reg(Cond::Ne, R1, R2, "done")
        .ops(&map(R1, f.netlisten));
    at(a, R2, N_LKEY);
    a.op(call(k.helper.map_lookup_elem))
        .op(mov_imm(R1, 0))
        .jump_imm(Cond::Eq, R0, 0, "merge_value")
        .op(load(DW, R2, R0, LV_FLAGS))
        .jump_imm(Cond::Ne, R2, 0, "merge_value")
        .op(load(DW, R1, R0, LV_HOLDER))
        .label("merge_value")
        .op(store(DW, R10, VAL, R1))
        .ops(&map(R1, f.netports));
    at(a, R2, N_LKEY);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "merge_new")
        .op(load(DW, R1, R0, 0))
        .op(load(DW, R2, R10, VAL))
        .jump_reg(Cond::Eq, R1, R2, "done")
        .op(store_imm(DW, R0, 0, 0))
        .goto("done")
        .label("merge_new")
        .ops(&map(R1, f.netports));
    at(a, R2, N_LKEY);
    at(a, R3, VAL);
    a.op(mov_imm(R4, 1)) // BPF_NOEXIST
        .op(call(k.helper.map_update_elem))
        .jump_imm(Cond::Eq, R0, 0, "done")
        // Another wrote it meanwhile, or the map is full: held outside, or
        // counted as lost, closed.
        .ops(&map(R1, f.netports));
    at(a, R2, N_LKEY);
    a.op(call(k.helper.map_lookup_elem)).jump_imm(Cond::Eq, R0, 0, "merge_lost").op(store_imm(DW, R0, 0, 0)).goto("done").label("merge_lost");
    lost(a, k, f, LOST_LISTENERS, "done");
    a.label("done").op(mov_imm(R0, 0)).op(exit());
}

/// On the entry of `security_socket_listen(sock, backlog)`, beside the
/// listen and exposed programs on the same hook: a session's own listen
/// on an IPv4 or IPv6 stream socket, its bound address and port read from
/// the socket as the exposed program reads one, takes the profile's own
/// verdict for a listen where that address is beyond loopback. A caller
/// outside every session, a socket not a stream's, not the Internet's, or
/// bound to loopback alone (127.0.0.0/8, ::1, or a mapped ::ffff:127.0.0.0/8),
/// is judged nothing. Told once for each session and address, as a connection
/// is; a refusal is never deduplicated, each counted for the tripwire.
fn own_listen(a: &mut Asm, k: &Kernel, n: &NetNums, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    zero_low(a); // N_TOLD's own key, built below, is not whole otherwise
    a.op(load(DW, R1, R6, 0)) // the struct socket
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(load(H, R2, R1, k.off.socket_type))
        .op(store(H, R10, name(F_TYPE), R2))
        .jump_imm(Cond::Ne, R2, SOCK_STREAM, "allow")
        .op(load(DW, R7, R1, k.off.socket_sk)) // R7 = the sock
        .jump_imm(Cond::Eq, R7, 0, "allow")
        .op(load(H, R3, R7, k.off.sk_family))
        .op(store(H, R10, name(F_FAMILY), R3))
        .op(store(H, R10, name(F_SFAMILY), R3))
        .op(load(H, R1, R7, n.skc_num)); // its bound port, the host's order
    swap16(a);
    a.op(store(H, R10, name(F_PORT), R1))
        .op(load(H, R5, R7, n.sk_protocol))
        .op(store(H, R10, name(F_PROTO), R5))
        .jump_imm(Cond::Eq, R3, AF_INET, "v4")
        .jump_imm(Cond::Ne, R3, AF_INET6, "allow");
    // IPv6, mapped or not, already in its own 16 bytes: copied four
    // words at a time, as `copy_addr` does, since the record's address
    // is not eight-byte aligned.
    for w in 0..4 {
        a.op(load(W, R4, R7, n.skc_v6_rcv_saddr + 4 * w)).op(store(W, R10, name(F_ADDR + 4 * w as usize), R4));
    }
    a.goto("local")
        .label("v4")
        .op(load(W, R4, R7, n.skc_rcv_saddr))
        .op(store_imm(W, R10, name(F_ADDR), 0))
        .op(store_imm(W, R10, name(F_ADDR + 4), 0))
        .op(store_imm(W, R10, name(F_ADDR + 8), -65536))
        .op(store(W, R10, name(F_ADDR + 12), R4))
        // Loopback alone, as a destination's is read, is judged nothing; every
        // other address, 0.0.0.0 and :: among them, is beyond it.
        .label("local")
        .op(load(W, R1, R10, name(F_ADDR)))
        .op(load(W, R2, R10, name(F_ADDR + 4)))
        .op(alu(Alu::Or, R1, R2))
        .jump_imm(Cond::Ne, R1, 0, "beyond")
        .op(load(W, R2, R10, name(F_ADDR + 8)))
        .op(load(W, R3, R10, name(F_ADDR + 12)))
        .jump_imm(Cond::Eq, R2, 0, "v6_low")
        .ops(&wide(R4, MAPPED, 0))
        .jump_reg(Cond::Ne, R2, R4, "beyond")
        .op(mov(R4, R3))
        .op(alu_imm(Alu::And, R4, 0xff))
        .jump_imm(Cond::Eq, R4, 127, "allow") // ::ffff:127.0.0.0/8
        .goto("beyond")
        .label("v6_low")
        .jump_imm(Cond::Eq, R3, LOOPBACK6_LAST, "allow") // ::1
        .label("beyond")
        .op(store_imm(B, R10, name(F_HOOK), HOOK_LISTEN));
    who(a, k, f, "allow");
    session_profile(a, k, f);
    class(a, Class::OwnListen);
    a.op(load(W, R1, R10, N_LISTEN))
        .op(store(W, R10, rec(record::CODE), R1))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(mov(R2, R1))
        .op(alu_imm(Alu::And, R2, 0xff))
        .jump_imm(Cond::Eq, R2, Verdict::Told as i32, "told");
    count(a, k, f, "ol");
    a.goto("tell")
        .label("told")
        .op(load(DW, R1, R10, N_SKEY))
        .op(store(DW, R10, N_TOLD, R1));
    copy_addr(a, name(F_ADDR), N_TOLD + 8);
    a.op(load(H, R1, R10, name(F_PORT)))
        .op(store(H, R10, N_TOLD + 24, R1))
        .op(load(B, R1, R10, name(F_CLASS)))
        .op(store(B, R10, N_TOLD + 26, R1))
        .op(load(H, R1, R10, name(F_PROTO)))
        .op(store(H, R10, N_TOLD + 28, R1))
        .ops(&map(R1, f.nettold));
    at(a, R2, N_TOLD);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Ne, R0, 0, "allow")
        .op(call(k.helper.ktime_get_ns))
        .op(store(DW, R10, VAL, R0))
        .ops(&map(R1, f.nettold));
    at(a, R2, N_TOLD);
    at(a, R3, VAL);
    a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem));
    a.goto("tell");
    tell(a, k, f, Kind::Net);
}

/// The system bus's bound name (`crate::logind::SYSTEM_BUS`).
const SYSTEM_BUS: &[u8] = b"/run/dbus/system_bus_socket";
/// systemd-resolved's Varlink socket's bound name, read directly from a
/// real `ss`-style listing of a running `systemd-resolve` process, not
/// guessed.
const RESOLVE_VARLINK: &[u8] = b"/run/systemd/resolve/io.systemd.Resolve";

/// `path`'s bytes, eight at a time, zero-padded past its own last byte,
/// with one whole word more of that padding again: read the same way
/// the record's own bytes are, as little-endian words, which a kernel's
/// own raw bytes are read as too, on every architecture this project
/// builds for. The extra, always-zero word is what lets [`matches_name`]
/// tell a longer real name apart from `path` whatever `path`'s own
/// length is, never resting on it falling short of a whole word by
/// chance.
fn name_words(path: &[u8]) -> Vec<u64> {
    (0..path.len().div_ceil(8) + 1)
        .map(|w| {
            let mut chunk = [0u8; 8];
            let start = w * 8;
            let end = (start + 8).min(path.len());
            if start < end {
                chunk[..end - start].copy_from_slice(&path[start..end]);
            }
            u64::from_le_bytes(chunk)
        })
        .collect()
}

/// Whether the name already read into [`rec`]`(`[`record::NAME`]`)`,
/// zeroed before it, is `path`'s own, word by word: `ok` where it is,
/// `next` (the next name to try, or none left) where it is not. A
/// shorter real name differs by the zero its own room keeps past it; a
/// longer one, whose own bytes hold no NUL before its end, differs
/// within the words read here, the extra, always-zero word among them.
/// Uses R1, R2.
fn matches_name(a: &mut Asm, path: &'static [u8], ok: &'static str, next: &'static str) {
    for (w, word) in name_words(path).into_iter().enumerate() {
        a.op(load(DW, R1, R10, rec(record::NAME + 8 * w)));
        a.ops(&wide(R2, word, 0));
        a.jump_reg(Cond::Ne, R1, R2, next);
    }
    a.goto(ok);
}

/// On the entry of `security_unix_stream_connect(sock, other, newsk)`,
/// beside the stream program on the same hook: a script's or a content
/// session's stream connection to the system bus or systemd-resolved's
/// Varlink socket, by its bound name as [`by_name`] reads one, refused,
/// so their names pass the forwarder or nowhere. An agent's, an exposed's or a
/// remote session's, whose profile's names are `Dns::Any`, is not refused
/// here; every other listener, and a caller outside every session, is the
/// stream and exposed programs' own, not this one's.
fn names_bus(a: &mut Asm, k: &Kernel, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R1, R6, 8)) // R1 = other, the listening socket the path led to
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(call(k.helper.skc_to_unix_sock))
        .jump_imm(Cond::Eq, R0, 0, "allow")
        .op(load(DW, R1, R0, k.off.unix_addr))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(load(W, R2, R1, k.off.unix_len))
        .op(alu_imm(Alu::Add, R2, -2))
        .jump_imm(Cond::Sle, R2, 0, "allow")
        .jump_imm(Cond::Sgt, R2, 108, "allow")
        .op(mov(R3, R1))
        .op(alu_imm(Alu::Add, R3, i32::from(k.off.unix_path)))
        // Kept to read the name again once `session_profile` has
        // written its own index over part of its room (below).
        .op(store(DW, R10, N_BUSPTR, R3))
        .op(store(W, R10, N_BUSLEN, R2));
    at(a, R1, rec(record::NAME));
    a.op(call(k.helper.probe_read_kernel)); // the name, into the zeroed record
    matches_name(a, SYSTEM_BUS, "matched", "varlink");
    a.label("varlink");
    matches_name(a, RESOLVE_VARLINK, "matched", "allow");
    a.label("matched");
    who(a, k, f, "allow");
    session_profile(a, k, f);
    a.op(load(W, R1, R10, N_LISTS + 4)) // the profile's own names, as DNS reads it
        .jump_imm(Cond::Eq, R1, DNS_ANY as i32, "allow")
        .op(load(W, R1, R10, N_REFUSE))
        .op(store(W, R10, rec(record::CODE), R1))
        .jump_imm(Cond::Eq, R1, 0, "allow");
    // `session_profile`'s own index (`name(F_INDEX)`, part of
    // `Kind::Net`'s own layout, which this is not) was written over
    // four of the name's own bytes: read again before telling it.
    a.op(load(DW, R3, R10, N_BUSPTR)).op(load(W, R2, R10, N_BUSLEN));
    at(a, R1, rec(record::NAME));
    a.op(call(k.helper.probe_read_kernel));
    count(a, k, f, "nb");
    a.goto("tell");
    // Told as a Unix socket's bound name is (`by_name`'s own records),
    // never `Kind::Net`'s address-shaped one, which this is not: the
    // name already read into the record is the path itself.
    tell(a, k, f, Kind::Stream);
}

/// On `security_file_receive(file)`: a Unix stream or one-to-many socket
/// received over a Unix socket or taken with `pidfd_getfd`, judged by its
/// own current peer's bound name, as `getpeername` would read it. Built
/// twice, for two programs that sit on this hook for two different
/// reasons:
///
/// - `with_bus` false, [`Prog::RecvNamed`], always on, `Group::Received`'s
///   own, beside [`Prog::Stream`]'s own hook, never the network switch's:
///   the names map's own entries, read the same way `stream`'s own
///   `by_name` reads one for a direct connect, with that entry's own rule
///   and verdict, never `netbus`'s own R-023 gate, the systemd user
///   manager's own private socket under R-017 and a forwarded agent
///   already named by path under R-007 among them. `stream`'s own
///   rootless and root dispatch, `root_flagged`, is read the same way
///   too, for the same two sentinel codes, gated the same way `stream`'s
///   own is, by `k.root_branch()`. The entry's own code is stored at once,
///   right after the lookup, the same way `by_name` itself already does
///   for `stream`'s own path, so `root_flagged`'s own "not flagged" exit
///   below has nothing to restore. Calls neither `count` nor any other
///   helper that reads a map the network switch alone makes, so the
///   program never names one.
/// - `with_bus` true, [`Prog::NetUBus`], beside `received` on the same
///   hook, `Group::Net`'s, loaded only with `--network`: the system bus
///   or systemd-resolved's Varlink socket, refused to a script's or a
///   content session's own, the same way `netbus` already refuses a
///   direct connection to either. The names map's own entries are `with_bus`
///   false's job, never read here, so a named socket is never told twice, once
///   by each half, when the switch is on.
///
/// Either way: accepted on `SOCK_SEQPACKET` as well as `SOCK_STREAM`,
/// `security_unix_stream_connect`'s own hook for both
/// (`unix_seqpacket_ops.connect`), which `stream` already reads either of.
/// A program of its own, not a further branch of `received`'s: that
/// one's own `tell` is already called once, with `Kind::Net`, which this
/// is not. What `stream` reads beyond its own names map lookup and that
/// same dispatch, a multiplexer's own listener identity under R-016 and a
/// forwarded agent's own listener identity under R-007 where its path is
/// not already named, is not read here either, each needing the
/// listener's own cookie, process and cgroup resolution `stream` itself does
/// with care, which a near-duplicate here would lack, the same reason the
/// listener table is not consulted either.
pub(super) fn received_bus(a: &mut Asm, k: &Kernel, f: &Fds, with_bus: bool) {
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R1, R6, 0)) // the struct file*
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(call(k.helper.sock_from_file))
        .jump_imm(Cond::Eq, R0, 0, "allow") // not a socket
        .op(load(H, R3, R0, k.off.socket_type))
        .jump_imm(Cond::Eq, R3, SOCK_STREAM, "rbus_type_ok")
        .jump_imm(Cond::Ne, R3, SOCK_SEQPACKET, "allow") // as `stream` reads either
        .label("rbus_type_ok")
        .op(load(DW, R1, R0, k.off.socket_sk))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(load(H, R2, R1, k.off.sk_family))
        .jump_imm(Cond::Ne, R2, AF_UNIX, "allow")
        // Marked by its cookie, connected or not, for the send-time re-check,
        // the same way `received` marks an Internet socket: the sender may
        // connect it to the bus or to a named socket only after handing it
        // over, which this program, checking only here, at receipt, cannot
        // itself see. Marked by both halves alike, so neither's own send-time
        // re-check depends on the other having run first.
        .op(mov(R2, R1))
        .op(call(k.helper.get_socket_cookie))
        .op(store(DW, R10, N_COOKIE, R0))
        .op(store_imm(B, R10, VAL, 1))
        .ops(&map(R1, f.unixrecvd));
    at(a, R2, N_COOKIE);
    at(a, R3, VAL);
    a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem)).jump_imm(Cond::Eq, R0, 0, "rbus_marked");
    // Not made, the map full: counted apart, on the always-made counts
    // map, never the network layer's own state map, since this mark is
    // made whatever the switch (`UNIXRECVD_FULL`); the socket still
    // judged this once, by receipt, only never re-checked on a later
    // send of its own.
    bump(a, k, f, UNIXRECVD_FULL, "rbus_marked");
    a.label("rbus_marked")
        // Every register from the marking's own calls read afresh.
        .op(load(DW, R1, R6, 0))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(call(k.helper.sock_from_file))
        .jump_imm(Cond::Eq, R0, 0, "allow")
        .op(load(DW, R1, R0, k.off.socket_sk))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(call(k.helper.skc_to_unix_sock)) // R0 = this end, as a Unix socket
        .jump_imm(Cond::Eq, R0, 0, "allow")
        .op(load(DW, R1, R0, k.off.unix_peer)) // R1 = the other end's sock
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(call(k.helper.skc_to_unix_sock)) // R0 = the other end, as a Unix socket
        .jump_imm(Cond::Eq, R0, 0, "allow")
        .op(load(DW, R1, R0, k.off.unix_addr))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(load(W, R2, R1, k.off.unix_len))
        .op(alu_imm(Alu::Add, R2, -2))
        .jump_imm(Cond::Sle, R2, 0, "allow")
        .jump_imm(Cond::Sgt, R2, 108, "allow")
        .op(mov(R3, R1))
        .op(alu_imm(Alu::Add, R3, i32::from(k.off.unix_path)))
        .op(store(DW, R10, N_BUSPTR, R3))
        .op(store(W, R10, N_BUSLEN, R2));
    at(a, R1, rec(record::NAME));
    a.op(call(k.helper.probe_read_kernel));
    who(a, k, f, "allow");
    if with_bus {
        matches_name(a, SYSTEM_BUS, "rbus_matched", "rbus_varlink");
        a.label("rbus_varlink");
        matches_name(a, RESOLVE_VARLINK, "rbus_matched", "allow");
        a.label("rbus_matched");
        session_profile(a, k, f);
        a.op(load(W, R1, R10, N_LISTS + 4))
            .jump_imm(Cond::Eq, R1, DNS_ANY as i32, "allow")
            .op(load(W, R1, R10, N_REFUSE))
            .op(store(W, R10, rec(record::CODE), R1))
            .jump_imm(Cond::Eq, R1, 0, "allow");
        a.op(load(DW, R3, R10, N_BUSPTR)).op(load(W, R2, R10, N_BUSLEN));
        at(a, R1, rec(record::NAME));
        a.op(call(k.helper.probe_read_kernel));
        count(a, k, f, "rb");
        a.goto("tell");
    } else {
        // The names map, `stream`'s own first step for a direct connect,
        // asked the same way here for a received socket already
        // connected: its own rule and verdict, never `netbus`'s own R-023
        // gate, which the system bus and resolved's Varlink socket keep
        // instead, `with_bus`'s own job.
        a.ops(&map(R1, f.names));
        at(a, R2, rec(record::NAME));
        a.op(call(k.helper.map_lookup_elem)).jump_imm(Cond::Eq, R0, 0, "allow");
        // Stored at once, as `by_name` itself does, so `root_flagged`'s
        // own "not flagged" exit below has nothing left to restore.
        a.op(load(W, R1, R0, 0)).op(store(W, R10, rec(record::CODE), R1));
        if k.root_branch() {
            a.jump_imm(Cond::Eq, R1, code(R_ROOTLESS, Verdict::Told), "rbus_rootless")
                .jump_imm(Cond::Ne, R1, code(R_ROOT, Verdict::Told), "rbus_named");
            root_judged(a, k, f, "rbus_root", "rbus_named", code(R_ROOT, k.refuse));
            a.label("rbus_rootless");
            root_judged(a, k, f, "rbus_rootless", "allow", code(R_USER_MANAGER, k.refuse));
            a.label("rbus_named");
        }
        a.goto("tell");
    }
    tell(a, k, f, Kind::ReceivedUnix);
}

/// On `security_socket_sendmsg(sock, msg, size)`: a Unix stream or
/// one-to-many socket [`received_bus`] has ever marked, by its cookie,
/// connected only after it was handed over, which the receipt programs,
/// checking only then, cannot themselves catch; its current peer read
/// fresh on every send through it, as [`received_bus`] itself reads it,
/// rather than assumed settled at receipt. Built twice, `with_bus`
/// reading the marked socket's peer apart the same way [`received_bus`]
/// does: `with_bus` false, [`Prog::SendNamed`], always on,
/// `Group::Received`'s own, beside `NetSend`'s own hook, the names map's
/// own entries, as [`received_bus`] reads them at receipt, calling no helper
/// that reads a map the network switch alone makes either; `with_bus` true,
/// [`Prog::NetUBusSend`], `Group::Net`'s, beside `netsend`, the system bus and
/// systemd-resolved's Varlink socket alone, never duplicating a record
/// [`Prog::SendNamed`] already told. A program of its own, not a further
/// branch of `netsend`'s: that one's own `tell` is already called once, with
/// `Kind::Net`, which a bus's own bound name is not.
pub(super) fn bus_send(a: &mut Asm, k: &Kernel, f: &Fds, with_bus: bool) {
    a.op(mov(R6, R1));
    zero(a);
    a.op(load(DW, R1, R6, 0)) // the struct socket
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(load(H, R4, R1, k.off.socket_type))
        .jump_imm(Cond::Eq, R4, SOCK_STREAM, "bsend_type_ok")
        .jump_imm(Cond::Ne, R4, SOCK_SEQPACKET, "allow") // as `received_bus` reads either
        .label("bsend_type_ok")
        .op(load(DW, R2, R1, k.off.socket_sk))
        .jump_imm(Cond::Eq, R2, 0, "allow")
        .op(load(H, R3, R2, k.off.sk_family))
        .jump_imm(Cond::Ne, R3, AF_UNIX, "allow")
        .op(mov(R1, R2))
        .op(call(k.helper.get_socket_cookie))
        .op(store(DW, R10, N_COOKIE, R0))
        .ops(&map(R1, f.unixrecvd));
    at(a, R2, N_COOKIE);
    a.op(call(k.helper.map_lookup_elem)).jump_imm(Cond::Eq, R0, 0, "allow")
        // Marked: its current peer, as `received_bus` itself reads it.
        .op(load(DW, R1, R6, 0))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(load(DW, R1, R1, k.off.socket_sk))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(call(k.helper.skc_to_unix_sock)) // R0 = this end, as a Unix socket
        .jump_imm(Cond::Eq, R0, 0, "allow")
        .op(load(DW, R1, R0, k.off.unix_peer)) // R1 = the other end's sock
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(call(k.helper.skc_to_unix_sock)) // R0 = the other end, as a Unix socket
        .jump_imm(Cond::Eq, R0, 0, "allow")
        .op(load(DW, R1, R0, k.off.unix_addr))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(load(W, R2, R1, k.off.unix_len))
        .op(alu_imm(Alu::Add, R2, -2))
        .jump_imm(Cond::Sle, R2, 0, "allow")
        .jump_imm(Cond::Sgt, R2, 108, "allow")
        .op(mov(R3, R1))
        .op(alu_imm(Alu::Add, R3, i32::from(k.off.unix_path)))
        .op(store(DW, R10, N_BUSPTR, R3))
        .op(store(W, R10, N_BUSLEN, R2));
    at(a, R1, rec(record::NAME));
    a.op(call(k.helper.probe_read_kernel));
    who(a, k, f, "allow");
    if with_bus {
        matches_name(a, SYSTEM_BUS, "bsend_matched", "bsend_varlink");
        a.label("bsend_varlink");
        matches_name(a, RESOLVE_VARLINK, "bsend_matched", "allow");
        a.label("bsend_matched");
        session_profile(a, k, f);
        a.op(load(W, R1, R10, N_LISTS + 4))
            .jump_imm(Cond::Eq, R1, DNS_ANY as i32, "allow")
            .op(load(W, R1, R10, N_REFUSE))
            .op(store(W, R10, rec(record::CODE), R1))
            .jump_imm(Cond::Eq, R1, 0, "allow");
        a.op(load(DW, R3, R10, N_BUSPTR)).op(load(W, R2, R10, N_BUSLEN));
        at(a, R1, rec(record::NAME));
        a.op(call(k.helper.probe_read_kernel));
        count(a, k, f, "us");
        a.goto("tell");
    } else {
        // The names map, the same way `received_bus` reads it too.
        a.ops(&map(R1, f.names));
        at(a, R2, rec(record::NAME));
        a.op(call(k.helper.map_lookup_elem)).jump_imm(Cond::Eq, R0, 0, "allow");
        // Stored at once, as `by_name` itself does.
        a.op(load(W, R1, R0, 0)).op(store(W, R10, rec(record::CODE), R1));
        if k.root_branch() {
            a.jump_imm(Cond::Eq, R1, code(R_ROOTLESS, Verdict::Told), "bsend_rootless")
                .jump_imm(Cond::Ne, R1, code(R_ROOT, Verdict::Told), "bsend_named");
            root_judged(a, k, f, "bsend_root", "bsend_named", code(R_ROOT, k.refuse));
            a.label("bsend_rootless");
            root_judged(a, k, f, "bsend_rootless", "allow", code(R_USER_MANAGER, k.refuse));
            a.label("bsend_named");
        }
        a.goto("tell");
    }
    tell(a, k, f, Kind::ReceivedUnix);
}

/// On the entry of `security_sk_free(sk)`, always on, `Group::Received`'s
/// own: [`received_bus`]'s own mark of a received socket, `unixrecvd`,
/// taken away by the cookie it was given, none where it never had one.
/// `unixrecvd` is made whatever the network switch, and were only [`freed`],
/// `Group::Net`'s own, to clear it, with the switch off nothing would: every
/// socket [`received_bus`] ever marked would stay marked for the daemon's
/// whole run, the map, a plain hash of a fixed size, filling for good. A
/// program of its own rather than a third call on `freed`'s own hook: `freed`
/// needs `NetNums`, read only with the network switch's own BTF resolved,
/// which this mark does not need any more than [`received_bus`] or
/// [`bus_send`] themselves do. Runs on every socket freed anywhere on the
/// machine, so an early exit on the family alone, before any cookie work,
/// keeps the cost of the other families' sockets, which `unixrecvd` could
/// never have marked, to one cheap load.
pub(super) fn recv_freed(a: &mut Asm, k: &Kernel, f: &Fds) {
    a.op(mov(R6, R1))
        .op(load(DW, R1, R6, 0)) // the struct sock*
        .jump_imm(Cond::Eq, R1, 0, "rfree_done")
        .op(load(H, R2, R1, k.off.sk_family))
        .jump_imm(Cond::Ne, R2, AF_UNIX, "rfree_done")
        .op(call(k.helper.get_socket_cookie))
        .op(store(DW, R10, N_COOKIE, R0))
        .ops(&map(R1, f.unixrecvd));
    at(a, R2, N_COOKIE);
    a.op(call(k.helper.map_delete_elem))
        .label("rfree_done")
        .op(mov_imm(R0, 0))
        .op(exit());
}

/// On `security_file_receive(file)`: a file descriptor received over a
/// Unix socket (`scm_detach_fds`, `scm_recv_one_fd`) or taken with
/// `pidfd_getfd(2)`, both of which call this hook first through
/// `receive_fd` or `receive_fd_replace`. A connected TCP, MPTCP, UDP, UDP-Lite
/// or echo socket's own peer, read as `getpeername` would read it, since no
/// address was asked for here as a connection's or a send's own is, is judged
/// as a connection the receiving session makes: an address on a list the
/// profile allows let through untold, or the profile's own verdict for any
/// other destination, told once for each session and destination or counted as
/// a connection's own is. Marked by its cookie, connected or not, for
/// `judge`'s own `netsend`, which reads a no-address send on a socket
/// marked here by its current peer, never assuming it already judged: the
/// sender may connect, or reconnect, the socket after handing it over, which
/// this session's own connect never sees. Any verdict already cached for the
/// socket's cookie is dropped too, a hygiene measure, not what closes a risk:
/// the cache's own match of the calling process's thread group, exec count and
/// start already keeps a different process, the receiving one among them, from
/// reading a verdict cached under another's.
///
/// Every other file is judged nothing here: one that is not a socket;
/// not the Internet's, Unix, netlink and the crypto sockets' among them,
/// as the cheap tests of a connection or a send read them; an Internet socket
/// that is not `SOCK_STREAM` or `SOCK_DGRAM`, a raw socket among them, whose
/// own current peer a program here does not read, a known gap; reads on such a
/// socket, already connected, handed in from outside every session, are left
/// open by this alone, though a raw socket's own sends are judged as another
/// destination regardless, by the receiving session's own call, the same way
/// any session's are; an SCTP socket among them too, but refused at receipt by
/// `netrsctp`, a program of its own: its association, if any, is not
/// `netassoc`'s own to catch, which never sees one already made elsewhere
/// before this session ever held the socket, the real protection a refusing
/// profile relies on being the one `socket_made` already gives a session's own
/// fresh socket, which a received one, made elsewhere, skips entirely; or one
/// whose own state, not merely its peer's port, says it has never connected or
/// has disconnected. This machine's own listeners are not read here either: a
/// received socket connected to one is judged as any other destination, not by
/// its holder, the same residual, which can read either way: a socket already
/// connected to a listener of this machine the session's own direct connect
/// would be told of, such as the developer's own, is refused here as another
/// destination instead; and one already connected to a listener a direct
/// connect would be refused or told more strictly, Guard's forwarder's port or
/// this machine's SSH port among them, is read here as another destination
/// too, more loosely; one already its own session's own listener, accepted by
/// one of a session's processes then handed to another of its own, read the
/// same undistinguished way, is refused outright as another destination, a
/// remote client's address being most often nothing a profile's own lists
/// would ever admit, where a direct connect to its own listener a session
/// already holds would not be refused at all. That is by choice: consulting
/// the listener table correctly needs the same hardening `judge`'s own copy of
/// it has, which a near-duplicate here would not have, so it is not done, the
/// table's own exposed function being `judge`'s own inline reading of its
/// stack's own destination fields, not a call any other program could make of
/// it as it stands. A Unix socket's own peer, where it is connected to the
/// system bus or systemd-resolved's Varlink socket, or anything else the names
/// map itself names, is read by `netubus` and `netbsend`, not here, the same
/// way `stream` already reads one for a session's own direct connection, the
/// calling account's own session bus among them, by the names map lookup. A
/// source route already set on the socket by whoever held it before handing it
/// over is not read here either: attributing it fairly needs kernel struct
/// navigation (`inet_sock.inet_opt`, `ipv6_pinfo`'s own) this layer does not
/// otherwise read at all; not for want of a "who set this" story, which
/// `received` already answers the same way for a connection's own peer,
/// pinning whatever state the socket already carries regardless of who gave
/// it, but for the cost and the risk of reading a kernel struct this layer
/// never otherwise touches. Even a session's own ordinary send on its own
/// socket does not read a sticky route this way either, `control_scan` reading
/// only a send's own control messages, never a socket's own persistent option
/// state set once and kept, though `option` itself already refuses the setting
/// of one a profile refuses, so a session's own socket carries one at all only
/// where its own profile already allowed it. A UDP socket corked by whoever
/// held it before handing it over outranks whatever address a later send gives
/// too, the same class of risk as a source route already set (`udp_sendmsg`,
/// confirmed at v6.8: `up->pending` is read before the address is, going
/// straight to the already-corked destination where it is set), a known gap
/// beside it. L2TP/IP and SMC, two further protocols `received` passes through
/// wholly unjudged alongside a raw or an SCTP socket's own, neither
/// `SOCK_STREAM` nor `SOCK_DGRAM`'s own protocol checks here naming either,
/// are left the same way, a known gap. And the read itself, of a socket's
/// current peer, races the protocol's own concurrent connect with no lock
/// taken, a modify-return hook holding none a socket's own state is safe
/// under: a known limit, read in the kernel's source, not reproduced on a live
/// kernel.
fn received(a: &mut Asm, k: &Kernel, n: &NetNums, f: &Fds) {
    a.op(mov(R6, R1)); // the context, the hook's one argument at its offset 0
    zero(a);
    zero_low(a); // N_TOLD's and N_LPM's own keys, built below, are not whole otherwise
    a.op(load(DW, R1, R6, 0)) // the struct file*
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(call(k.helper.sock_from_file))
        .jump_imm(Cond::Eq, R0, 0, "allow") // not a socket
        .op(mov(R1, R0)) // R1 = the struct socket
        .op(load(H, R4, R1, k.off.socket_type))
        .op(load(DW, R2, R1, k.off.socket_sk)) // R2 = the sock
        .jump_imm(Cond::Eq, R2, 0, "allow")
        .op(load(H, R3, R2, k.off.sk_family))
        .jump_imm(Cond::Eq, R3, AF_INET, "recv_inet")
        .jump_imm(Cond::Ne, R3, AF_INET6, "allow")
        .label("recv_inet")
        // `SOCK_STREAM` or `SOCK_DGRAM` alone: a raw socket's own peer, set
        // by `connect(2)` too, is read no further here, as the cheap tests
        // of a connection or a send always judge a raw socket as another
        // destination whatever it names, never by an address; and an SCTP
        // socket, one-to-one or one-to-many, is `netrsctp`'s own, not read
        // further here either.
        .jump_imm(Cond::Eq, R4, SOCK_STREAM, "recv_stream")
        .jump_imm(Cond::Ne, R4, SOCK_DGRAM, "allow")
        // UDP, UDP-Lite or an echo socket: each connected the same way
        // (`ip4_datagram_connect`/`ip6_datagram_connect`, `udp_disconnect`).
        .op(load(H, R5, R2, n.sk_protocol))
        .jump_imm(Cond::Eq, R5, IPPROTO_UDP, "recv_peer")
        .jump_imm(Cond::Eq, R5, IPPROTO_UDPLITE, "recv_peer")
        .jump_imm(Cond::Eq, R5, IPPROTO_ICMP, "recv_peer")
        .jump_imm(Cond::Eq, R5, IPPROTO_ICMPV6, "recv_peer")
        .goto("allow")
        // TCP or MPTCP: its own main socket carries the real peer too
        // (`mptcp_copy_inaddrs`, onto the same fields a plain TCP socket's
        // are).
        .label("recv_stream")
        .op(load(H, R5, R2, n.sk_protocol))
        .jump_imm(Cond::Eq, R5, IPPROTO_TCP, "recv_peer")
        .jump_imm(Cond::Ne, R5, IPPROTO_MPTCP, "allow")
        .label("recv_peer")
        // Marked as received at least once, for `judge`'s own `netsend`:
        // a no-address send later finding this is not the socket's first
        // judging, its own cookie read fresh then rather than assumed
        // already judged, kept whether or not it is connected yet, since the
        // sender may connect, or reconnect, it after handing it over.
        .op(mov(R1, R2))
        .op(call(k.helper.get_socket_cookie))
        .op(store(DW, R10, N_COOKIE, R0))
        .op(store_imm(B, R10, VAL, 1))
        .ops(&map(R1, f.netrecvd));
    at(a, R2, N_COOKIE);
    at(a, R3, VAL);
    a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem)).jump_imm(Cond::Eq, R0, 0, "recv_marked");
    // Not made, the map full: counted for the daemon to say, the socket still
    // judged this once, by its peer now, only never re-judged on a later send
    // of its own.
    lost(a, k, f, LOST_RECVMARKS, "recv_marked");
    a.label("recv_marked");
    // Every register from the marking's own calls read afresh: the
    // struct socket, for its type, and the sock, for the rest.
    a.op(load(DW, R1, R6, 0)) // the struct file* again: R6 is the context,
        // never the struct socket itself, which only `sock_from_file` gives
        // (reading the context's own offset 0 a second time here, as `judge`'s
        // own struct socket argument can be, would silently read the struct
        // file's bytes as if they were the sock's). Checked again before this
        // call too, as every fresh read of a trusted-or-null pointer needs its
        // own check, never kept from an earlier one (as in `judge`'s own copy
        // of this: the real verifier refuses what the host's own interpreter
        // cannot).
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(call(k.helper.sock_from_file))
        .jump_imm(Cond::Eq, R0, 0, "allow")
        .op(load(H, R4, R0, k.off.socket_type))
        .op(load(DW, R2, R0, k.off.socket_sk))
        .jump_imm(Cond::Eq, R2, 0, "allow")
        // Connected, or once was: never a listener's state, and never
        // one that has not connected or has disconnected, read by its
        // state, not by its peer's port alone, which `connect(2)` never
        // refuses as a destination.
        .op(load(B, R1, R2, n.skc_state))
        .jump_imm(Cond::Eq, R1, TCP_CLOSE, "allow")
        .jump_imm(Cond::Eq, R1, TCP_LISTEN, "allow")
        .op(load(H, R3, R2, k.off.sk_family))
        .op(load(H, R5, R2, n.sk_protocol))
        .op(load(H, R1, R2, n.skc_dport))
        .op(store(H, R10, name(F_PORT), R1))
        .op(store(H, R10, name(F_SFAMILY), R3))
        .op(store(H, R10, name(F_FAMILY), R3))
        .op(store(H, R10, name(F_TYPE), R4))
        .op(store(H, R10, name(F_PROTO), R5))
        .op(store_imm(B, R10, name(F_HOOK), HOOK_RECEIVE))
        .jump_imm(Cond::Eq, R3, AF_INET, "recv_v4");
    // IPv6, mapped or not, already in its own 16 bytes, copied as a
    // listen's own address is (`own_listen`).
    for w in 0..4 {
        a.op(load(W, R1, R2, n.skc_v6_daddr + 4 * w)).op(store(W, R10, name(F_ADDR + 4 * w as usize), R1));
    }
    a.goto("recv_cookie")
        .label("recv_v4")
        .op(load(W, R1, R2, n.skc_daddr))
        .op(store_imm(W, R10, name(F_ADDR), 0))
        .op(store_imm(W, R10, name(F_ADDR + 4), 0))
        .op(store_imm(W, R10, name(F_ADDR + 8), -65536))
        .op(store(W, R10, name(F_ADDR + 12), R1))
        .label("recv_cookie")
        .op(mov(R1, R2))
        .op(call(k.helper.get_socket_cookie))
        .op(store(DW, R10, N_COOKIE, R0))
        .op(store(DW, R10, rec(record::COOKIE), R0))
        // Any verdict cached for this socket's cookie is the sender's own,
        // judged by the sender's process and session: dropped, so the
        // receiving session's first send or connection on it is judged
        // afresh rather than reading a verdict not its own.
        .ops(&map(R1, f.netcache));
    at(a, R2, N_COOKIE);
    a.op(call(k.helper.map_delete_elem));
    who(a, k, f, "allow");
    session_profile(a, k, f);
    // The lists, as a connection's: an address admitted for any list the
    // profile allows is let through untold. The profile's own verdict for any
    // other destination otherwise; this machine's own listeners are not read
    // here, named above.
    a.ops(&map(R1, f.admitted));
    at(a, R2, name(F_ADDR));
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "recv_ranges")
        .op(mov(R7, R0))
        .op(call(k.helper.ktime_get_ns))
        .op(mov(R8, R0))
        .op(load(W, R9, R10, N_LISTS));
    for i in 0..LISTS_MAX {
        let next = format!("recv_list_{i}");
        a.op(mov(R1, R9))
            .op(alu_imm(Alu::And, R1, 1 << i))
            .jump_imm(Cond::Eq, R1, 0, next.clone())
            .op(load(DW, R2, R7, 8 * i as i16))
            .jump_reg(Cond::Gt, R2, R8, "recv_listed")
            .label(next);
    }
    a.label("recv_ranges").op(store_imm(W, R10, N_LPM, 128));
    copy_addr(a, name(F_ADDR), N_LPM + 4);
    a.ops(&map(R1, f.netranges));
    at(a, R2, N_LPM);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "recv_other")
        .op(load(W, R1, R0, 0))
        .op(load(W, R2, R10, N_LISTS))
        .op(alu(Alu::And, R1, R2))
        .jump_imm(Cond::Ne, R1, 0, "recv_listed")
        .label("recv_other");
    class(a, Class::Other);
    a.op(load(W, R1, R10, N_OTHER)).goto("recv_verdict").label("recv_listed");
    class(a, Class::Listed);
    a.goto("allow")
        .label("recv_verdict")
        .op(store(W, R10, rec(record::CODE), R1))
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(mov(R2, R1))
        .op(alu_imm(Alu::And, R2, 0xff))
        .jump_imm(Cond::Eq, R2, Verdict::Told as i32, "recv_told");
    count(a, k, f, "rr");
    a.goto("tell")
        .label("recv_told")
        .op(load(DW, R1, R10, N_SKEY))
        .op(store(DW, R10, N_TOLD, R1));
    copy_addr(a, name(F_ADDR), N_TOLD + 8);
    a.op(load(H, R1, R10, name(F_PORT)))
        .op(store(H, R10, N_TOLD + 24, R1))
        .op(load(B, R1, R10, name(F_CLASS)))
        .op(store(B, R10, N_TOLD + 26, R1))
        .op(load(H, R1, R10, name(F_PROTO)))
        .op(store(H, R10, N_TOLD + 28, R1))
        .ops(&map(R1, f.nettold));
    at(a, R2, N_TOLD);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Ne, R0, 0, "allow")
        .op(call(k.helper.ktime_get_ns))
        .op(store(DW, R10, VAL, R0))
        .ops(&map(R1, f.nettold));
    at(a, R2, N_TOLD);
    at(a, R3, VAL);
    a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem));
    a.goto("tell");
    tell(a, k, f, Kind::Net);
}

/// On `security_file_receive(file)`, beside `received` and `received_bus`
/// on the same hook: an SCTP socket, one-to-one or one-to-many, refused
/// at receipt the same way its own making already is, by the profile's
/// refusal of another destination, since `netassoc` never sees the
/// association it may already carry, made before its receipt,
/// and the receiving session made no socket of its own for `socket_made`
/// to have judged. Untold otherwise: telling here, before any address is asked
/// for, would carry none, the same reason `socket_made` itself gives none
/// either. A program of its own, not a further branch of `received`'s,
/// for the same reason `netubus` and `netbsend` are not: `who` and
/// `session_profile`'s own internal labels, like `tell`'s, are each
/// named once a program, so a second call within `received` itself
/// would not assemble.
fn received_sctp(a: &mut Asm, k: &Kernel, n: &NetNums, f: &Fds) {
    a.op(mov(R6, R1));
    zero(a);
    zero_low(a);
    a.op(load(DW, R1, R6, 0)) // the struct file*
        .jump_imm(Cond::Eq, R1, 0, "allow")
        .op(call(k.helper.sock_from_file))
        .jump_imm(Cond::Eq, R0, 0, "allow") // not a socket
        .op(load(H, R4, R0, k.off.socket_type))
        .op(load(DW, R2, R0, k.off.socket_sk))
        .jump_imm(Cond::Eq, R2, 0, "allow")
        .op(load(H, R3, R2, k.off.sk_family))
        .jump_imm(Cond::Eq, R3, AF_INET, "sctp_inet")
        .jump_imm(Cond::Ne, R3, AF_INET6, "allow")
        .label("sctp_inet")
        .op(load(H, R5, R2, n.sk_protocol))
        .jump_imm(Cond::Ne, R5, IPPROTO_SCTP, "allow")
        .op(store(H, R10, name(F_SFAMILY), R3))
        // Never `F_FAMILY`: that names a destination's own family, read
        // alongside its address, which this program never reads at all,
        // carrying none to tell: stored as `received` stores it, where it is
        // meaningful, it would leave `addr` decode as the all-zero address
        // rather than none at all.
        .op(store(H, R10, name(F_TYPE), R4))
        .op(store(H, R10, name(F_PROTO), R5))
        .op(store_imm(B, R10, name(F_HOOK), HOOK_RECEIVE));
    who(a, k, f, "allow");
    session_profile(a, k, f);
    // Refused the same way its own making already is; told the same way
    // too, where the profile's own verdict for another destination is Told
    // rather than untold outright: telling would carry no address only for a
    // brand new socket `socket_made` itself judges, never for one received
    // already carrying a real association, which must not go silently untold
    // for an agent's own profile.
    a.op(load(W, R1, R10, N_OTHER))
        .op(mov(R2, R1))
        .op(alu_imm(Alu::And, R2, 0xff))
        .jump_imm(Cond::Eq, R2, Verdict::Refused as i32, "sctp_refused")
        .jump_imm(Cond::Ne, R2, Verdict::Told as i32, "allow");
    class(a, Class::Other);
    a.op(store(W, R10, rec(record::CODE), R1));
    // Deduplicated the same way `received`'s own told path already is,
    // by the caller, the class and the protocol alone, there being no
    // real address to add to the key, else each receipt would write a record,
    // unlike every other told-destination path in this file.
    a.op(load(DW, R1, R10, N_SKEY))
        .op(store(DW, R10, N_TOLD, R1));
    copy_addr(a, name(F_ADDR), N_TOLD + 8);
    a.op(load(H, R1, R10, name(F_PORT)))
        .op(store(H, R10, N_TOLD + 24, R1))
        .op(load(B, R1, R10, name(F_CLASS)))
        .op(store(B, R10, N_TOLD + 26, R1))
        .op(load(H, R1, R10, name(F_PROTO)))
        .op(store(H, R10, N_TOLD + 28, R1))
        .ops(&map(R1, f.nettold));
    at(a, R2, N_TOLD);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Ne, R0, 0, "allow")
        .op(call(k.helper.ktime_get_ns))
        .op(store(DW, R10, VAL, R0))
        .ops(&map(R1, f.nettold));
    at(a, R2, N_TOLD);
    at(a, R3, VAL);
    a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem));
    a.goto("tell")
        .label("sctp_refused");
    class(a, Class::Other);
    a.op(store(W, R10, rec(record::CODE), R1));
    count(a, k, f, "rs");
    a.goto("tell");
    tell(a, k, f, Kind::Net);
}

/// One more in the state map's word `index`, at once, then on.
fn lost(a: &mut Asm, k: &Kernel, f: &Fds, index: u32, done: &str) {
    a.op(store_imm(W, R10, K4, index as i32)).ops(&map(R1, f.netstate));
    at(a, R2, K4);
    a.op(call(k.helper.map_lookup_elem)).jump_imm(Cond::Eq, R0, 0, done.to_owned()).op(mov_imm(R1, 1)).op(super::asm::atomic_add(R0, 0, R1));
}

/// On the entry of `inet_csk_listen_stop(sk)`, a TCP listener's close or
/// shutdown: its entry in the listeners table, where it is that socket's by
/// its cookie or one the start seeded with none, made stale. The sock's
/// port is 0 by the time [`freed`] sees it. An entry held plainly by a
/// session keeps its name, since any other's bind there would have made it
/// shared, so what is left on the port is that session's; one pending or
/// shared keeps none. A listener on a port the kernel chose at `listen` has
/// lost it already, and is the keeper's to settle.
fn stopped(a: &mut Asm, k: &Kernel, n: &NetNums, f: &Fds) {
    a.op(mov(R6, R1));
    zero_low(a);
    a.op(load(DW, R7, R6, 0))
        .jump_imm(Cond::Eq, R7, 0, "done")
        .op(load(H, R2, R7, n.sk_protocol))
        .jump_imm(Cond::Ne, R2, IPPROTO_TCP, "done")
        .op(load(DW, R1, R7, n.sk_cookie))
        .op(store(DW, R10, N_COOKIE, R1));
    listener_key(a, k, n, IPPROTO_TCP as u8, "done", "sk");
    a.ops(&map(R1, f.netlisten));
    at(a, R2, N_LKEY);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "done")
        .op(load(DW, R1, R0, LV_COOKIE))
        .jump_imm(Cond::Eq, R1, 0, "stale")
        .op(load(DW, R2, R10, N_COOKIE))
        .jump_reg(Cond::Ne, R1, R2, "done")
        .label("stale")
        .op(load(DW, R1, R0, LV_FLAGS))
        .jump_imm(Cond::Eq, R1, 0, "named")
        .op(store_imm(DW, R0, LV_HOLDER, 0))
        .label("named")
        .op(store_imm(DW, R0, LV_COOKIE, 0))
        .op(store_imm(DW, R0, LV_FLAGS, LISTEN_STALE as i32))
        .label("done")
        .op(mov_imm(R0, 0))
        .op(exit());
}

/// On the entry of `security_sk_free(sk)`, `Group::Net`'s own: an
/// Internet socket's query mark, what its queries asked, its cached
/// verdict and whether it was ever received taken away, by the cookie it was
/// given, none where it never had one; and a UDP or TCP socket's entry in the
/// listeners table, where it is that socket's by its cookie or one the start
/// seeded with none, held by none known, stale, never taken away: a port no
/// socket holds is the kernel's to refuse, and one another socket shares is
/// never let through before the daemon's reseed settles it. A Unix socket's
/// own received mark, `unixrecvd`, is taken away here too, not only by
/// [`recv_freed`]: `netubus`, this group's own, marks every Unix socket it
/// sees at receipt before testing whether the system bus or Varlink gate even
/// applies, so a socket only this group's own program has marked must have its
/// mark cleared by this group too, never left solely to [`recv_freed`]'s group
/// having loaded; `netbsend` only ever looks the same mark up, at send, never
/// makes one of its own. Deleting a key already gone is harmless: the map's
/// own delete gives an error this program does not read, the same as
/// [`recv_freed`]'s does.
fn freed(a: &mut Asm, k: &Kernel, n: &NetNums, f: &Fds) {
    a.op(mov(R6, R1));
    zero_low(a);
    a.op(load(DW, R7, R6, 0))
        .jump_imm(Cond::Eq, R7, 0, "done")
        .op(load(DW, R1, R7, n.sk_cookie))
        .jump_imm(Cond::Eq, R1, 0, "kinds")
        .op(store(DW, R10, N_COOKIE, R1));
    for m in [f.dnsmarks, f.dnsorig, f.netcache, f.netrecvd, f.unixrecvd] {
        a.ops(&map(R1, m));
        at(a, R2, N_COOKIE);
        a.op(call(k.helper.map_delete_elem));
    }
    a.label("kinds")
        .op(load(H, R2, R7, n.sk_protocol))
        .jump_imm(Cond::Eq, R2, IPPROTO_TCP, "tcp")
        .jump_imm(Cond::Eq, R2, IPPROTO_UDP, "udp")
        .goto("done")
        .label("tcp")
        .op(load(H, R2, R7, n.sk_type))
        .jump_imm(Cond::Ne, R2, SOCK_STREAM, "done");
    listener_key(a, k, n, IPPROTO_TCP as u8, "done", "tk");
    a.goto("look").label("udp").op(load(H, R2, R7, n.sk_type)).jump_imm(Cond::Ne, R2, SOCK_DGRAM, "done");
    listener_key(a, k, n, IPPROTO_UDP as u8, "done", "uk");
    a.label("look").ops(&map(R1, f.netlisten));
    at(a, R2, N_LKEY);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "wild")
        .op(load(DW, R1, R0, LV_COOKIE))
        .jump_imm(Cond::Eq, R1, 0, "stale")
        .op(load(DW, R2, R10, N_COOKIE))
        .jump_reg(Cond::Eq, R1, R2, "stale")
        // A UDP socket bound to its family's wildcard and then connected has
        // its bound address made its source, so its entry is looked for at
        // the wildcard too, by its own cookie alone.
        .label("wild");
    for w in 0..4 {
        a.op(store_imm(W, R10, N_LKEY + 8 + 4 * w, 0));
    }
    a.op(load(H, R2, R7, k.off.sk_family))
        .jump_imm(Cond::Ne, R2, AF_INET, "wild_look")
        .op(store_imm(W, R10, N_LKEY + 16, -65536))
        .label("wild_look")
        .ops(&map(R1, f.netlisten));
    at(a, R2, N_LKEY);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "wild_mapped")
        .op(load(DW, R1, R0, LV_COOKIE))
        .op(load(DW, R2, R10, N_COOKIE))
        .jump_imm(Cond::Eq, R2, 0, "done")
        .jump_reg(Cond::Eq, R1, R2, "stale")
        // An IPv6 socket bound to the mapped wildcard has its address made
        // the mapped source on a connection to a mapped address
        // (`__ip6_datagram_connect`): looked for there too.
        .label("wild_mapped")
        .op(load(H, R2, R7, k.off.sk_family))
        .jump_imm(Cond::Ne, R2, AF_INET6, "done")
        .op(store_imm(W, R10, N_LKEY + 16, -65536))
        .ops(&map(R1, f.netlisten));
    at(a, R2, N_LKEY);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "done")
        .op(load(DW, R1, R0, LV_COOKIE))
        .op(load(DW, R2, R10, N_COOKIE))
        .jump_imm(Cond::Eq, R2, 0, "done")
        .jump_reg(Cond::Ne, R1, R2, "done")
        .label("stale")
        .op(store_imm(DW, R0, LV_HOLDER, 0))
        .op(store_imm(DW, R0, LV_COOKIE, 0))
        .op(store_imm(DW, R0, LV_FLAGS, LISTEN_STALE as i32))
        .label("done")
        .op(mov_imm(R0, 0))
        .op(exit());
}

/// On `cgroup/connect4` and `sendmsg4`, or the IPv6 pair, at the unified
/// hierarchy's root: a query to port 53 on a socket the judging programs
/// marked, by its cookie, sent to Guard's forwarder's port for its profile
/// on loopback, what was asked kept for its answer. The mark is the
/// socket's for its life, never used up, so every call the security hook
/// let through as a query meets it here whatever call on the socket ran
/// between; a call to any other port is let be, judged by its address already.
/// While Guard's forwarder does not answer, a query on a marked socket is
/// refused, or, where a refusal is let through, sent to the server asked, told
/// already by the security hook. `netfree` takes the mark away.
fn to_forwarder(a: &mut Asm, k: &Kernel, f: &Fds, v6: bool) {
    const CK: i16 = -8;
    const MK: i16 = -16;
    const ORIG: i16 = -48;
    a.op(mov(R6, R1));
    for off in (-48..0).step_by(8) {
        a.op(store_imm(DW, R10, off, 0));
    }
    a.op(call(k.helper.get_socket_cookie)).op(store(DW, R10, CK, R0)).ops(&map(R1, f.dnsmarks));
    at(a, R2, CK);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "pass")
        .op(load(W, R7, R0, 0)) // R7 = the forwarder's port
        .jump_imm(Cond::Eq, R7, 0, "pass")
        .op(store(W, R10, MK, R7))
        .op(load(W, R1, R0, 4)) // its profile's index
        .op(store(W, R10, MK + 4, R1))
        // Port 53 alone.
        .op(load(W, R1, R6, SA_USER_PORT))
        .jump_imm(Cond::Ne, R1, PORT_DNS, "pass")
        // Sent there only while Guard's forwarder answers: with it down,
        // refused, so no other process that took its port hears the query.
        .ops(&map(R1, f.netprof));
    at(a, R2, MK + 4);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "refuse")
        .op(load(W, R1, R0, PROF_FLAGS as i16))
        .op(alu_imm(Alu::And, R1, FLAG_FORWARDER as i32))
        .jump_imm(Cond::Ne, R1, 0, "up")
        // Down: a profile that may ask any name sends to the server asked,
        // as the judge let it, a marked socket as an unmarked one, and so does
        // any other where a refusal is let through; else refused.
        .op(load(W, R1, R0, PROF_DNS as i16))
        .jump_imm(Cond::Eq, R1, DNS_ANY as i32, "pass")
        .op(load(W, R1, R0, PROF_REFUSE as i16))
        .op(alu_imm(Alu::And, R1, 0xff))
        .jump_imm(Cond::Eq, R1, Verdict::Refused as i32, "refuse")
        .goto("pass")
        .label("up")
        .op(store_imm(W, R10, ORIG, if v6 { AF_INET6 } else { AF_INET }))
        .op(load(W, R1, R6, SA_USER_PORT))
        .op(store(W, R10, ORIG + 4, R1));
    if v6 {
        for w in 0..4 {
            a.op(load(W, R1, R6, SA_USER_IP6 + 4 * w)).op(store(W, R10, ORIG + 8 + 4 * w, R1));
        }
    } else {
        a.op(load(W, R1, R6, SA_USER_IP4)).op(store(W, R10, ORIG + 8, R1));
    }
    a.op(load(W, R7, R10, MK)).op(store(W, R10, ORIG + 24, R7)).ops(&map(R1, f.dnsorig));
    at(a, R2, CK);
    at(a, R3, ORIG);
    a.op(mov_imm(R4, 0)).op(call(k.helper.map_update_elem)).op(load(W, R7, R10, MK));
    if v6 {
        a.op(mov_imm(R1, 0)).op(store(W, R6, SA_USER_IP6, R1)).op(store(W, R6, SA_USER_IP6 + 4, R1)).op(store(W, R6, SA_USER_IP6 + 8, R1)).op(mov_imm(R1, LOOPBACK6_LAST)).op(store(W, R6, SA_USER_IP6 + 12, R1));
    } else {
        a.op(mov_imm(R1, LOOPBACK4)).op(store(W, R6, SA_USER_IP4, R1));
    }
    a.op(store(W, R6, SA_USER_PORT, R7)).label("pass").op(mov_imm(R0, 1)).op(exit()).label("refuse").op(mov_imm(R0, 0)).op(exit());
}

/// On `cgroup/recvmsg4` and `getpeername4`, or the IPv6 pair: an answer
/// from Guard's forwarder, on a socket whose query was sent there, given
/// back the address and port asked, so the client sees the server it
/// asked; every other let be.
fn from_forwarder(a: &mut Asm, k: &Kernel, f: &Fds, v6: bool) {
    const CK: i16 = -8;
    a.op(mov(R6, R1)).op(store_imm(DW, R10, CK, 0)).op(call(k.helper.get_socket_cookie)).op(store(DW, R10, CK, R0)).ops(&map(R1, f.dnsorig));
    at(a, R2, CK);
    a.op(call(k.helper.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "pass")
        .op(mov(R7, R0)) // R7 = what was asked
        .op(load(W, R1, R6, SA_USER_PORT))
        .op(load(W, R2, R7, 24))
        .jump_reg(Cond::Ne, R1, R2, "pass")
        .op(load(W, R8, R7, 0)); // its family
    if v6 {
        a.op(load(W, R1, R6, SA_USER_IP6))
            .op(load(W, R2, R6, SA_USER_IP6 + 4))
            .op(alu(Alu::Or, R1, R2))
            .jump_imm(Cond::Ne, R1, 0, "pass")
            .op(load(W, R1, R6, SA_USER_IP6 + 8))
            .op(load(W, R2, R6, SA_USER_IP6 + 12))
            .jump_imm(Cond::Ne, R1, 0, "mapped")
            .jump_imm(Cond::Ne, R2, LOOPBACK6_LAST, "pass")
            .goto("whole")
            .label("mapped")
            .ops(&wide(R3, MAPPED, 0))
            .jump_reg(Cond::Ne, R1, R3, "pass")
            .jump_imm(Cond::Ne, R2, LOOPBACK4, "pass")
            .jump_imm(Cond::Ne, R8, AF_INET, "whole")
            // An IPv4 address asked from an IPv6 socket: given back mapped.
            .op(load(W, R1, R7, 8))
            .op(store(W, R6, SA_USER_IP6 + 12, R1))
            .goto("port")
            .label("whole")
            .jump_imm(Cond::Ne, R8, AF_INET6, "pass");
        for w in 0..4 {
            a.op(load(W, R1, R7, 8 + 4 * w)).op(store(W, R6, SA_USER_IP6 + 4 * w, R1));
        }
    } else {
        a.op(load(W, R1, R6, SA_USER_IP4)).jump_imm(Cond::Ne, R1, LOOPBACK4, "pass").jump_imm(Cond::Ne, R8, AF_INET, "pass").op(load(W, R1, R7, 8)).op(store(W, R6, SA_USER_IP4, R1));
    }
    a.label("port").op(load(W, R1, R7, 4)).op(store(W, R6, SA_USER_PORT, R1)).label("pass").op(mov_imm(R0, 1)).op(exit());
}

// ---- the daemon's side of the tables ----

/// A verdict as the programs carry it: the code R-023 is recorded under,
/// 0 for untold; a refusal let through as one that would be where
/// `would`.
pub fn code_of(v: policy::net::Verdict, would: bool) -> u32 {
    use policy::net::Verdict as V;
    match v {
        V::Untold => 0,
        V::Told => record::code(super::progs::R_NET, Verdict::Told),
        V::Refused if would => record::code(super::progs::R_NET, Verdict::WouldRefuse),
        V::Refused => record::code(super::progs::R_NET, Verdict::Refused),
    }
}

/// The profiles map's entry for `p`, its forwarder's port `port` in the
/// host's order, 0 for none, with `flags`.
pub fn profile_entry(p: &policy::net::Profile, would: bool, port: u16, flags: u32) -> [u8; PROF_SIZE] {
    use policy::net::{Dns, Verdict as V};
    let mut e = [0u8; PROF_SIZE];
    let dns = match p.dns {
        Dns::None => DNS_NONE,
        Dns::Lists => DNS_LISTS,
        Dns::Any => DNS_ANY,
    };
    let put = |e: &mut [u8; PROF_SIZE], at: usize, v: u32| e[at..at + 4].copy_from_slice(&v.to_le_bytes());
    put(&mut e, PROF_LISTS, p.lists.0);
    put(&mut e, PROF_DNS, dns);
    put(&mut e, PROF_OTHER, code_of(p.other, would));
    put(&mut e, PROF_LOCAL, code_of(p.local, would));
    put(&mut e, PROF_LISTEN, code_of(p.listen, would));
    // The layer off judges nothing, its own refusals among them.
    let refuse = if *p == policy::net::Profile::OPEN { V::Untold } else { V::Refused };
    put(&mut e, PROF_REFUSE, code_of(refuse, would));
    e[PROF_PORT..PROF_PORT + 2].copy_from_slice(&port.to_be_bytes());
    put(&mut e, PROF_FLAGS, flags);
    e
}

/// The forwarder's port for each kind of names a profile may ask: one for
/// each distinct list set and names among the profiles that ask any, in a
/// fixed order, from `base`: not one port for each profile, but one for each
/// of the few that differ.
pub fn forwarder_ports(s: &policy::net::Switches) -> Vec<(policy::net::Lists, policy::net::Dns)> {
    let mut out: Vec<(policy::net::Lists, policy::net::Dns)> = Vec::new();
    for i in 0..policy::net::INDICES as u8 {
        let p = policy::net::table_profile(i, s);
        if p.dns != policy::net::Dns::None && !out.contains(&(p.lists, p.dns)) {
            out.push((p.lists, p.dns));
        }
    }
    out.sort_by_key(|(l, d)| (*d as u8, l.0));
    out
}

/// Every profile index's entry, its port among `ports` from `base`.
pub fn profile_table(s: &policy::net::Switches, observe: bool, base: u16, flags: u32) -> Vec<[u8; PROF_SIZE]> {
    let ports = forwarder_ports(s);
    let would = policy::net::would_refuse(s, observe);
    (0..policy::net::INDICES as u8)
        .map(|i| {
            let p = policy::net::table_profile(i, s);
            let port = ports.iter().position(|x| *x == (p.lists, p.dns)).map_or(0, |at| base + at as u16);
            profile_entry(&p, would, if p.dns == policy::net::Dns::None { 0 } else { port }, flags)
        })
        .collect()
}

/// The ranges' trie's key for `addr` within `len` bits, in IPv6's form, an
/// IPv4 prefix mapped.
pub fn range_key(addr: std::net::IpAddr, len: u8) -> [u8; LPM_KEY] {
    let (octets, bits) = match addr {
        std::net::IpAddr::V4(v) => (v.to_ipv6_mapped().octets(), 96 + u32::from(len)),
        std::net::IpAddr::V6(v) => (v.octets(), u32::from(len)),
    };
    let mut k = [0u8; LPM_KEY];
    k[..4].copy_from_slice(&bits.to_le_bytes());
    k[4..].copy_from_slice(&octets);
    k
}

/// The listeners table's key for a socket in the namespace `netns`, of
/// `proto`, bound to `addr` and `port` in the host's order.
pub fn listen_key(netns: u32, proto: u8, addr: std::net::IpAddr, port: u16) -> [u8; LISTEN_KEY] {
    let mut k = [0u8; LISTEN_KEY];
    k[..4].copy_from_slice(&netns.to_le_bytes());
    k[4..6].copy_from_slice(&port.to_be_bytes());
    k[6] = proto;
    k[8..].copy_from_slice(&super::tables::addr_key(addr));
    k
}

/// Its value: the holder's session key, 0 for none, the cookie, and the
/// flags, none.
pub fn listen_value(holder: u64, cookie: u64) -> [u8; LISTEN_VALUE] {
    let mut v = [0u8; LISTEN_VALUE];
    v[..8].copy_from_slice(&holder.to_le_bytes());
    v[8..16].copy_from_slice(&cookie.to_le_bytes());
    v
}

/// An entry held by none known, its socket freed.
pub fn listen_value_stale() -> [u8; LISTEN_VALUE] {
    let mut v = listen_value(0, 0);
    v[16..24].copy_from_slice(&LISTEN_STALE.to_le_bytes());
    v
}

/// Whether an entry's value says its socket was freed.
pub fn listen_stale(v: &[u8]) -> bool {
    listen_flags(v) & LISTEN_STALE != 0
}

/// Whether an entry's value says a session's bind or listen replaced a
/// stale entry, held outside until the keeper sees the session's sockets
/// alone hold its key.
pub fn listen_pending(v: &[u8]) -> bool {
    listen_flags(v) & LISTEN_PENDING != 0
}

fn listen_flags(v: &[u8]) -> u64 {
    v.get(16..24).and_then(|b| <[u8; 8]>::try_from(b).ok()).map_or(0, u64::from_le_bytes)
}

/// The admitted map's value `old`, if any, with `list`'s admission ending at
/// `until` where that is later: an admission renewed, never shortened.
pub fn admitted_value(old: Option<&[u8]>, list: policy::net::List, until: u64) -> [u8; ADMITTED_SIZE] {
    let mut v = [0u8; ADMITTED_SIZE];
    if let Some(o) = old.filter(|o| o.len() == ADMITTED_SIZE) {
        v.copy_from_slice(o);
    }
    let at = 8 * list as usize;
    let was = u64::from_le_bytes(v[at..at + 8].try_into().unwrap_or([0; 8]));
    v[at..at + 8].copy_from_slice(&was.max(until).to_le_bytes());
    v
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::outside::progs::tests::{fds, kernel, World};
    use crate::outside::record::Target;
    use policy::net::{Held, HeldBy, List, NetKind, Switches};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    const DAEMON_NS: u32 = 4_026_531_840;
    const OTHER_NS: u32 = 4_026_532_999;
    const BASE: u16 = 890;

    fn idx(kind: NetKind) -> u32 {
        u32::from(Held { kind, by: HeldBy::Nothing, outside_remote: false }.index())
    }

    /// The world's profiles map written as the daemon writes it, with
    /// `flags`.
    fn profiles(w: &mut World, s: &Switches, flags: u32) {
        for (i, e) in profile_table(s, w.observe, BASE, flags).iter().enumerate() {
            w.m.insert(fds().netprof, &(i as u32).to_le_bytes(), e);
        }
    }

    /// A session at depth 1 of `kind`, its entry in the sessions map, the
    /// caller in it.
    fn session(w: &mut World, id: u64, kind: NetKind) {
        let cg = w.cgroup(1, id, None);
        w.caller_in(cg);
        let mut e = [0u8; crate::outside::reads::SESSION_SIZE];
        e[ENTRY_PROFILE..ENTRY_PROFILE + 4].copy_from_slice(&idx(kind).to_le_bytes());
        e[ENTRY_VERSION..ENTRY_VERSION + 4].copy_from_slice(&LAYOUT.to_le_bytes());
        w.m.insert(fds().sessions, &id.to_le_bytes(), &e);
    }

    /// A socket of `family` and `kind`, of `proto`, in the namespace `ns`,
    /// with its cookie.
    fn sock(w: &mut World, family: i32, kind: u16, proto: u16, ns: u32, cookie: u64) -> u64 {
        let any: SocketAddr = if family == AF_INET6 { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() };
        let sock = w.inet_sock(if family == AF_INET || family == AF_INET6 { family } else { AF_INET }, any, ns, cookie);
        let sk = u64::from_le_bytes(w.m.read(sock + kernel().off.socket_sk as u64, 8).try_into().unwrap());
        w.m.put_u16(sk + kernel().off.sk_family as u64, family as u16);
        w.m.put_u16(sk + net_nums().sk_protocol as u64, proto);
        w.m.put_u16(sk + net_nums().sk_type as u64, kind);
        w.m.put_u16(sock + kernel().off.socket_type as u64, kind);
        // Closed, as `sock_init_data` leaves every socket until it
        // connects or listens: never the host's own zeroed memory, which a
        // freshly made socket's state never genuinely is.
        w.m.write(sk + net_nums().skc_state as u64, &[TCP_CLOSE as u8]);
        sock
    }

    /// An address as the caller gave it: its family, then an IPv4 or IPv6
    /// address and port, in a `sockaddr_in6`'s room; its length.
    fn addr(w: &mut World, a: Option<SocketAddr>, family: u16) -> (u64, u64) {
        let k = kernel().off;
        let at = w.m.alloc(32);
        w.m.put_u16(at + k.sa_family as u64, family);
        match a {
            Some(SocketAddr::V4(v)) => {
                w.m.write(at + k.sin_port as u64, &v.port().to_be_bytes());
                w.m.write(at + k.sin_addr as u64, &v.ip().octets());
                (at, 16)
            }
            Some(SocketAddr::V6(v)) => {
                w.m.write(at + k.sin6_port as u64, &v.port().to_be_bytes());
                w.m.write(at + k.sin6_addr as u64, &v.ip().octets());
                (at, 28)
            }
            None => (at, 16),
        }
    }

    /// Several addresses packed one after another, no room between them,
    /// as `SCTP_SOCKOPT_CONNECTX` and `SCTP_SOCKOPT_BINDX_ADD` give a
    /// multi-homed call's own (`__sctp_setsockopt_connectx`,
    /// `sctp_setsockopt_bindx`, `net/sctp/socket.c`); its length.
    fn multi_addr(w: &mut World, addrs: &[SocketAddr]) -> (u64, u64) {
        let k = kernel().off;
        let total: usize = addrs.iter().map(|a| if a.is_ipv4() { 16 } else { 28 }).sum();
        let base = w.m.alloc(total);
        let mut at = base;
        for a in addrs {
            match a {
                SocketAddr::V4(v) => {
                    w.m.put_u16(at + k.sa_family as u64, AF_INET as u16);
                    w.m.write(at + k.sin_port as u64, &v.port().to_be_bytes());
                    w.m.write(at + k.sin_addr as u64, &v.ip().octets());
                    at += 16;
                }
                SocketAddr::V6(v) => {
                    w.m.put_u16(at + k.sa_family as u64, AF_INET6 as u16);
                    w.m.write(at + k.sin6_port as u64, &v.port().to_be_bytes());
                    w.m.write(at + k.sin6_addr as u64, &v.ip().octets());
                    at += 28;
                }
            }
        }
        (base, total as u64)
    }

    fn connect(w: &mut World, s: u64, a: SocketAddr) -> i64 {
        let fam = if a.is_ipv4() { AF_INET } else { AF_INET6 } as u16;
        connect_as(w, s, Some(a), fam)
    }

    fn connect_as(w: &mut World, s: u64, a: Option<SocketAddr>, family: u16) -> i64 {
        let (at, len) = addr(w, a, family);
        let ctx = w.args(&[s, at, len]);
        w.run(Prog::NetConnect, ctx)
    }

    /// A send on `s`, with an address of `family` or none.
    fn send(w: &mut World, s: u64, a: Option<SocketAddr>, family: u16) -> i64 {
        let k = kernel().off;
        let msg = w.m.alloc(64);
        if a.is_some() || family != AF_INET as u16 {
            let (at, len) = addr(w, a, family);
            w.m.put_u64(msg + k.msg_name as u64, at);
            w.m.put_u32(msg + k.msg_namelen as u64, len as u32);
        }
        let ctx = w.args(&[s, msg, 100]);
        w.run(Prog::NetSend, ctx)
    }

    fn sendto(w: &mut World, s: u64, a: SocketAddr) -> i64 {
        let fam = if a.is_ipv4() { AF_INET } else { AF_INET6 } as u16;
        send(w, s, Some(a), fam)
    }

    pub fn net_nums() -> NetNums {
        kernel().net.unwrap()
    }

    /// A listener's entry put as the start's seed or the keeper puts one,
    /// and its port's summary merged as `holds` merges it: the holder where
    /// none is, none where another's is; the daemon's namespace's alone.
    fn listening(w: &mut World, ns: u32, proto: u8, a: SocketAddr, holder: u64, cookie: u64) {
        let key = listen_key(ns, proto, a.ip(), a.port());
        w.m.insert(fds().netlisten, &key, &listen_value(holder, cookie));
        if ns != DAEMON_NS {
            return;
        }
        let summary = match w.m.lookup(fds().netports, &key[..PORT_KEY]) {
            Some(v) if u64::from_le_bytes(v[..8].try_into().unwrap()) != holder => 0,
            Some(_) | None => holder,
        };
        w.m.insert(fds().netports, &key[..PORT_KEY], &summary.to_le_bytes());
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// `a` admitted for `list` for `for_ns` from now, or ended that long ago.
    fn admit(w: &mut World, a: IpAddr, list: List, for_ns: i64) {
        let until = (w.now_ns as i64 + for_ns) as u64;
        let key = crate::outside::tables::addr_key(a);
        let old = w.m.lookup(fds().admitted, &key);
        w.m.insert(fds().admitted, &key, &admitted_value(old.as_deref(), list, until));
    }

    fn net_records(w: &mut World) -> Vec<(Verdict, Class, IpAddr, u16)> {
        w.records()
            .into_iter()
            .map(|e| match e.target {
                Target::Net { class, addr, port, .. } => {
                    assert_eq!(e.rule, 23);
                    (e.verdict, class, addr.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), port)
                }
                t => panic!("not a network record: {t:?}"),
            })
            .collect()
    }

    fn count_of(w: &mut World, key: u64) -> u64 {
        w.m.lookup(fds().netcount, &key.to_le_bytes()).map_or(0, |v| u64::from_le_bytes(v[..8].try_into().unwrap()))
    }

    const LISTED: &str = "203.0.113.10:443";
    const UNLISTED: &str = "203.0.113.66:443";

    /// `security_sctp_bind_connect`'s `optname`s nothing outside this
    /// module tests for by name, since each is walked and judged the same
    /// way as any other (`include/uapi/linux/sctp.h`, read at v6.8).
    const SCTP_SOCKOPT_CONNECTX: u64 = 110;
    const SCTP_SENDMSG_CONNECT: u64 = 126;

    /// Section 4.1 and 4.2 through the programs: an agent's connection to an
    /// unlisted address told once, to a listed one untold; a script's to
    /// both refused but the listed; a content session's to all refused; the
    /// developer's own untouched and unrecorded, its lock never asked for
    /// a Unix socket's; each refusal counted for the tripwire.
    #[test]
    fn a_connection_is_judged_by_its_sessions_profile_and_the_lists() {
        for form in [false, true] {
            let mut w = World::new();
            w.lsm = form;
            profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
            admit(&mut w, sa(LISTED).ip(), List::Npm, 60_000_000_000);
            // The developer's.
            let s = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 70);
            assert_eq!(connect(&mut w, s, sa(UNLISTED)), 0);
            assert!(w.records().is_empty(), "nothing recorded outside every session");
            session(&mut w, 0x51, NetKind::ClaudeCode);
            assert_eq!(connect(&mut w, s, sa(LISTED)), 0, "listed: untold");
            assert!(w.records().is_empty());
            assert_eq!(connect(&mut w, s, sa(UNLISTED)), 0, "told");
            assert_eq!(net_records(&mut w), vec![(Verdict::Told, Class::Other, sa(UNLISTED).ip(), 443)]);
            assert_eq!(connect(&mut w, s, sa(UNLISTED)), 0);
            assert!(w.records().is_empty(), "told once for each session and destination");
            let mut w2 = World::new();
            w2.lsm = form;
            profiles(&mut w2, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
            admit(&mut w2, sa(LISTED).ip(), List::Npm, 60_000_000_000);
            session(&mut w2, 0x52, NetKind::InstallScript);
            let s = sock(&mut w2, AF_INET, 1, 6, DAEMON_NS, 71);
            assert_eq!(connect(&mut w2, s, sa(LISTED)), 0, "npm's registry, admitted");
            assert_eq!(connect(&mut w2, s, sa(UNLISTED)), -1, "refused");
            assert_eq!(net_records(&mut w2), vec![(Verdict::Refused, Class::Other, sa(UNLISTED).ip(), 443)]);
            assert_eq!(connect(&mut w2, s, sa(UNLISTED)), -1);
            assert_eq!(count_of(&mut w2, 0x52), 2, "each refusal counted, the record budgeted or not");
            // An admission for a list the script is not given admits nothing.
            admit(&mut w2, sa("203.0.113.20:443").ip(), List::Anthropic, 60_000_000_000);
            assert_eq!(connect(&mut w2, s, sa("203.0.113.20:443")), -1);
            // An admission ended.
            admit(&mut w2, sa("203.0.113.30:443").ip(), List::Npm, -1);
            assert_eq!(connect(&mut w2, s, sa("203.0.113.30:443")), -1, "an admission past its time admits nothing");
        }
    }

    /// Each agent's vendor's list is its own kind's alone: an address
    /// admitted for it is untold to a session of that kind and told to one
    /// of any other agent's, and a registry's is untold to every agent's.
    /// Copilot CLI holds no list of its own: an address admitted for GitHub's
    /// is told to it as to any other agent.
    #[test]
    fn an_agents_provider_is_untold_to_its_own_kind_alone() {
        let agents = [
            (NetKind::ClaudeCode, Some(List::Anthropic)),
            (NetKind::Codex, Some(List::OpenAi)),
            (NetKind::GeminiCli, Some(List::Google)),
            (NetKind::CopilotCli, None),
            (NetKind::OpenCode, Some(List::OpenCode)),
            (NetKind::OtherAgent, None),
        ];
        for form in [false, true] {
            for (kind, own) in agents {
                for list in [List::Anthropic, List::OpenAi, List::Google, List::GitHub, List::OpenCode, List::Npm, List::Pypi, List::Crates] {
                    let mut w = World::new();
                    w.lsm = form;
                    profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
                    admit(&mut w, sa(LISTED).ip(), list, 60_000_000_000);
                    session(&mut w, 0x51, kind);
                    let s = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 70);
                    assert_eq!(connect(&mut w, s, sa(LISTED)), 0, "{kind:?}, {list:?}: told or untold, never refused");
                    let untold = own == Some(list) || policy::net::REGISTRIES.contains(&list);
                    let want = if untold { vec![] } else { vec![(Verdict::Told, Class::Other, sa(LISTED).ip(), 443)] };
                    assert_eq!(net_records(&mut w), want, "{kind:?}, {list:?}");
                }
            }
        }
    }

    /// A script holds no agent's vendor's list, whichever agent it runs
    /// inside: an address admitted for one is refused it.
    #[test]
    fn a_script_is_refused_every_agents_provider() {
        for list in [List::Anthropic, List::OpenAi, List::Google, List::GitHub, List::OpenCode] {
            for kind in [NetKind::InstallScript, NetKind::PythonBuild, NetKind::CargoBuild, NetKind::Content, NetKind::CiStep] {
                let mut w = World::new();
                profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
                admit(&mut w, sa(LISTED).ip(), list, 60_000_000_000);
                session(&mut w, 0x52, kind);
                let s = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 71);
                assert_eq!(connect(&mut w, s, sa(LISTED)), -1, "{kind:?}, {list:?}");
            }
        }
    }

    /// The profiles map's entry for each index holds the policy's lists for
    /// it; each vendor's kind is numbered after the ten before it and asks
    /// its own forwarder port, one for the kind's own set of names.
    #[test]
    fn the_profile_table_holds_each_agents_lists_as_the_policy_gives_them() {
        let s = Switches::default();
        let t = profile_table(&s, false, BASE, FLAG_REWRITE);
        let lists = |i: usize| u32::from_le_bytes(t[i][PROF_LISTS..PROF_LISTS + 4].try_into().unwrap());
        for i in 0..policy::net::INDICES {
            assert_eq!(lists(i), policy::net::table_profile(i as u8, &s).lists.0, "index {i}");
        }
        let ports = forwarder_ports(&s);
        for sw in [s, Switches { agents_refused: true, remote: policy::net::Switch::On, ..Switches::default() }, Switches { remote: policy::net::Switch::Off, ..Switches::default() }] {
            let n = forwarder_ports(&sw).len();
            assert!(n <= 16, "{n} ports, past the room a configured base leaves");
        }
        for (kind, number, list) in [(NetKind::Codex, 11, List::OpenAi), (NetKind::GeminiCli, 12, List::Google), (NetKind::OpenCode, 14, List::OpenCode)] {
            assert_eq!(idx(kind), number, "{kind:?}");
            let own = policy::net::Lists::of(&[list, List::Npm, List::Pypi, List::Crates]);
            assert_eq!(lists(idx(kind) as usize), own.0, "{kind:?}");
            let at = ports.iter().position(|p| *p == (own, policy::net::Dns::Any)).unwrap_or_else(|| panic!("{kind:?} asks no port of its own"));
            let port = u16::from_be_bytes([t[idx(kind) as usize][PROF_PORT], t[idx(kind) as usize][PROF_PORT + 1]]);
            assert_eq!(port, BASE + at as u16, "{kind:?}");
        }
        let registries = policy::net::Lists::of(&[List::Npm, List::Pypi, List::Crates]);
        assert_eq!(idx(NetKind::CopilotCli), 13);
        assert_eq!(lists(idx(NetKind::CopilotCli) as usize), registries.0, "no list of its own while its hosts cannot be matched exactly");
        assert_eq!(t[idx(NetKind::CopilotCli) as usize], t[idx(NetKind::OtherAgent) as usize], "held as an agent whose vendor's hosts are not gathered");
    }

    /// An exposed or a remote session's own traffic is judged by its own
    /// profile too, not only an agent's or a script's.
    #[test]
    fn an_exposed_or_a_remote_sessions_own_traffic_is_judged_by_its_profile() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x65, NetKind::Exposed);
        let s = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 960);
        assert_eq!(connect(&mut w, s, sa(UNLISTED)), 0, "an exposed session's own connection is told, not refused");
        assert_eq!(net_records(&mut w), vec![(Verdict::Told, Class::Other, sa(UNLISTED).ip(), 443)]);
        assert_eq!(own_listen(&mut w, AF_INET, "0.0.0.0:18120", 961), 0, "and its own listen beyond loopback");
        assert_eq!(net_records(&mut w), vec![(Verdict::Told, Class::OwnListen, sa("0.0.0.0:18120").ip(), 18120)]);
        let bus = w.unix_sock(SYSTEM_BUS, None, 962);
        assert_eq!(bus_connect(&mut w, bus), 0, "and the system bus, whose names any may ask");
        assert!(w.records().is_empty());
        // A remote login, told by default; refused once the switch is
        // turned on for it, its own listen beyond loopback still told either
        // way (own_profile's own `listen: Verdict::Told` for the remote kind,
        // unconditional on the switch).
        let mut w2 = World::new();
        profiles(&mut w2, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w2, 0x66, NetKind::Remote);
        let s2 = sock(&mut w2, AF_INET, 1, 6, DAEMON_NS, 963);
        assert_eq!(connect(&mut w2, s2, sa(UNLISTED)), 0, "a remote login's own connection is told by default");
        assert_eq!(net_records(&mut w2), vec![(Verdict::Told, Class::Other, sa(UNLISTED).ip(), 443)]);
        let mut w3 = World::new();
        profiles(&mut w3, &Switches { remote: policy::net::Switch::On, ..Switches::default() }, FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w3, 0x67, NetKind::Remote);
        let s3 = sock(&mut w3, AF_INET, 1, 6, DAEMON_NS, 964);
        assert_eq!(connect(&mut w3, s3, sa(UNLISTED)), -1, "refused once --network-remote refused is given");
        assert_eq!(net_records(&mut w3), vec![(Verdict::Refused, Class::Other, sa(UNLISTED).ip(), 443)]);
        assert_eq!(own_listen(&mut w3, AF_INET, "0.0.0.0:18121", 965), 0, "its own listen beyond loopback stays told either way");
        assert_eq!(net_records(&mut w3), vec![(Verdict::Told, Class::OwnListen, sa("0.0.0.0:18121").ip(), 18121)]);
    }

    /// The tripwire's feed: a refusal past the kernel's budget of
    /// [`crate::outside::progs::RECORDS_PER_SECOND`] records a second is
    /// counted exactly, in the held map `Telling::unrecorded` reads
    /// generically for any rule (`crate::outside::run`), under R-023's own
    /// rule number folded by the destination (`progs::place_fold`), the
    /// same fold `run.rs`'s ring reader gives `Event::place` for a record
    /// that did reach the ring: so a script retrying one refused host past
    /// the budget is one place however many times it tries, **on a new
    /// socket each time, as a retry commonly is** (`curl --retry`, a
    /// wait-for-it loop, Python's `socket.create_connection`, each its own
    /// socket), never folded by the caller's own socket cookie, which the
    /// record's `COOKIE` word holds for R-023 alone, unlike every kind
    /// `PLACE_WORDS` was written for: its plain `COOKIE` word, folded for
    /// every kind, would make a new socket to the same host a new place each
    /// time. A budget already spent on one host still counts every refusal of
    /// a second, different one apart from the first (check: a stand-in
    /// session's refused connections past the ring's budget are each counted,
    /// by their own destination, for the tripwire).
    #[test]
    fn refusals_past_the_record_budget_are_each_counted_by_their_own_destination() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x53, NetKind::InstallScript);
        for i in 0..40 {
            let s = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 100 + i);
            assert_eq!(connect(&mut w, s, sa(UNLISTED)), -1, "a new socket each try, as a real retry commonly is");
        }
        let raw = w.raw_records();
        assert_eq!(raw.len(), crate::outside::progs::RECORDS_PER_SECOND as usize, "the ring's budget spent");
        // The recorded path: the daemon's own fold of two of the ring's
        // actual records, each a different socket's, is one place, since a
        // new socket's record is never told apart from a retry's.
        let fold = |raw: &[u8]| crate::outside::progs::place_fold(raw, 0).expect("a record's place");
        assert_eq!(fold(&raw[0]), fold(&raw[1]), "two different sockets' own records are one place, by their destination alone");
        let held = |w: &mut World, rule: u64| -> Vec<u64> {
            let prefix = [0x53u64.to_le_bytes(), rule.to_le_bytes()].concat();
            w.m.entries(fds().held).into_iter().filter(|(k, _)| k.len() == 24 && k[..16] == prefix[..]).map(|(_, v)| u64::from_le_bytes(v.try_into().unwrap())).collect()
        };
        // The ring-budget path: every refusal past the 32 recorded, each
        // its own new socket, is still one place, the held map's own count
        // exactly the rest (40 - 32).
        assert_eq!(held(&mut w, 23), vec![8], "one place, every refusal past the budget counted on a new socket each time (40 - 32)");
        // A second, different host, within the same second: the ring's
        // budget for this session and rule is already spent, so every one
        // of these, each its own new socket too, is past it too, but it is
        // still its own place, never folded into the first host's.
        let other: &str = "203.0.113.77:443";
        for i in 0..40 {
            let s = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 200 + i);
            assert_eq!(connect(&mut w, s, sa(other)), -1);
        }
        let mut rows = held(&mut w, 23);
        rows.sort_unstable();
        assert_eq!(rows, vec![8, 40], "the first host's count unchanged, the second counted whole, its own place");
    }

    /// Section 4.5: the address as the kernel will use it, by the socket's
    /// family and type: an IPv4 address mapped in IPv6 as IPv4; an IPv6
    /// datagram socket's IPv4 address; an IPv4 datagram send's `AF_UNSPEC`
    /// as IPv4; an IPv6 datagram send's as no address; a connection's as a
    /// disconnection; a family not read, a raw socket's and another
    /// family's send another destination; a length the kernel refuses let
    /// through; a send with no address on an Internet socket let through
    /// before the lock.
    #[test]
    fn the_address_is_read_as_the_kernel_will_use_it() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x52, NetKind::InstallScript);
        admit(&mut w, sa(LISTED).ip(), List::Npm, 60_000_000_000);
        let tcp6 = sock(&mut w, AF_INET6, 1, 6, DAEMON_NS, 80);
        assert_eq!(connect(&mut w, tcp6, sa("[::ffff:203.0.113.10]:443")), 0, "mapped: judged as its IPv4 address, admitted");
        assert_eq!(connect(&mut w, tcp6, sa("[::ffff:203.0.113.66]:443")), -1);
        let r = net_records(&mut w);
        assert_eq!(r[0].2, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 66)));
        let udp6 = sock(&mut w, AF_INET6, 2, 17, DAEMON_NS, 81);
        assert_eq!(connect(&mut w, udp6, sa(UNLISTED)), -1, "an IPv6 datagram socket's IPv4 connection");
        assert_eq!(sendto(&mut w, udp6, sa(UNLISTED)), -1, "and its IPv4 send");
        assert_eq!(send(&mut w, udp6, Some(sa("[2001:db8::66]:443")), AF_UNSPEC as u16), 0, "AF_UNSPEC on IPv6: no address, the connected peer");
        let udp4 = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 82);
        assert_eq!(send(&mut w, udp4, Some(sa(UNLISTED)), AF_UNSPEC as u16), -1, "AF_UNSPEC on an IPv4 datagram send: its IPv4 address");
        assert_eq!(send(&mut w, udp4, Some(sa(LISTED)), AF_UNSPEC as u16), 0);
        assert_eq!(connect_as(&mut w, udp4, Some(sa(UNLISTED)), AF_UNSPEC as u16), 0, "a connection's AF_UNSPEC disconnects");
        let tcp4 = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 83);
        assert_eq!(send(&mut w, tcp4, None, AF_INET as u16), 0, "a connected stream's data: no address");
        assert_eq!(connect_as(&mut w, udp4, Some(sa(UNLISTED)), 42), -1, "a family not read on an Internet socket: another destination");
        let raw = sock(&mut w, AF_INET, 3, 255, DAEMON_NS, 84);
        assert_eq!(sendto(&mut w, raw, sa(LISTED)), -1, "a raw socket's send, IP_HDRINCL's among them, another destination whatever it names");
        assert_eq!(send(&mut w, raw, None, AF_INET as u16), -1, "even with no address");
        let vsock = sock(&mut w, 40, 1, 0, DAEMON_NS, 85);
        assert_eq!(send(&mut w, vsock, None, AF_INET as u16), -1, "AF_VSOCK: another destination");
        let r = net_records(&mut w);
        assert!(r.iter().all(|(_, c, ..)| *c == Class::Other));
        // A length the kernel refuses, left to it.
        let (at, _) = addr(&mut w, Some(sa(UNLISTED)), AF_INET as u16);
        let ctx = w.args(&[tcp4, at, 8]);
        assert_eq!(w.run(Prog::NetConnect, ctx), 0);
        // MPTCP's first subflow is a stream connection judged as any.
        let mptcp = sock(&mut w, AF_INET, 1, 262, DAEMON_NS, 86);
        assert_eq!(connect(&mut w, mptcp, sa(UNLISTED)), -1);
        assert_eq!(connect(&mut w, mptcp, sa(LISTED)), 0);
        // Unix, netlink and crypto sockets return at once, the lock never
        // asked for.
        for fam in [AF_UNIX, AF_NETLINK, AF_ALG] {
            let s = sock(&mut w, fam, 2, 0, DAEMON_NS, 90 + fam as u64);
            let before = *w.cgroup_asks.borrow();
            assert_eq!(send(&mut w, s, None, AF_INET as u16), 0);
            assert_eq!(*w.cgroup_asks.borrow(), before, "family {fam}: before whose it is");
        }
        let before = *w.cgroup_asks.borrow();
        assert_eq!(send(&mut w, udp4, None, AF_INET as u16), 0);
        assert_eq!(*w.cgroup_asks.borrow(), before, "a connected datagram's send: before whose it is");
    }

    /// Section 4.6: a send with an address judged once per socket, process
    /// and destination within its second, the lock not asked again; another
    /// destination, another process, or the second over judged afresh; a
    /// cached refusal still refused and counted.
    #[test]
    fn a_stream_of_sends_to_one_place_is_judged_once() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x51, NetKind::ClaudeCode);
        let udp = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 100);
        assert_eq!(sendto(&mut w, udp, sa(UNLISTED)), 0);
        assert_eq!(net_records(&mut w).len(), 1, "told");
        let asks = *w.cgroup_asks.borrow();
        for _ in 0..10 {
            assert_eq!(sendto(&mut w, udp, sa(UNLISTED)), 0);
        }
        assert_eq!(*w.cgroup_asks.borrow(), asks, "judged once");
        assert!(w.records().is_empty());
        assert_eq!(sendto(&mut w, udp, sa("203.0.113.67:443")), 0);
        assert_eq!(*w.cgroup_asks.borrow(), asks + 1, "another destination judged");
        w.now_ns += CACHE_NS + 1;
        assert_eq!(sendto(&mut w, udp, sa("203.0.113.67:443")), 0);
        assert_eq!(*w.cgroup_asks.borrow(), asks + 2, "the second over: judged again");
        assert!(net_records(&mut w).len() == 1, "the second destination told once");
        let mut s = World::new();
        profiles(&mut s, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut s, 0x52, NetKind::InstallScript);
        let udp = sock(&mut s, AF_INET, 2, 17, DAEMON_NS, 101);
        assert_eq!(sendto(&mut s, udp, sa(UNLISTED)), -1);
        let asks = *s.cgroup_asks.borrow();
        assert_eq!(sendto(&mut s, udp, sa(UNLISTED)), -1, "the cached refusal refused");
        assert_eq!(*s.cgroup_asks.borrow(), asks);
        assert_eq!(count_of(&mut s, 0x52), 2);
    }

    /// Section 4.3 in the judging programs: a query to port 53, at any
    /// address, by TCP or UDP, marked with the forwarder's port for its
    /// profile and let through untold; a profile with no names refused; the
    /// forwarder down, a script's refused, closed, and an agent's judged by
    /// the address asked, resolved's stubs let through; ICMP's port 53 no
    /// query; and the developer's never marked.
    #[test]
    fn a_query_is_marked_for_the_forwarder_or_refused_by_the_profile() {
        let mark = |w: &mut World, cookie: u64| w.m.lookup(fds().dnsmarks, &cookie.to_le_bytes()).map(|v| u16::from_be_bytes([v[0], v[1]]));
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        let udp = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 110);
        assert_eq!(sendto(&mut w, udp, sa("203.0.113.53:53")), 0);
        assert_eq!(mark(&mut w, 110), None, "the developer's query never marked");
        session(&mut w, 0x52, NetKind::InstallScript);
        assert_eq!(sendto(&mut w, udp, sa("203.0.113.53:53")), 0);
        let ports = forwarder_ports(&Switches::default());
        let npm_port = BASE + ports.iter().position(|(l, _)| *l == policy::net::Lists::of(&[List::Npm])).unwrap() as u16;
        assert_eq!(mark(&mut w, 110), Some(npm_port), "marked for npm's port");
        assert!(w.records().is_empty(), "untold");
        let tcp = sock(&mut w, AF_INET6, 1, 6, DAEMON_NS, 111);
        assert_eq!(connect(&mut w, tcp, sa("[2001:db8::53]:53")), 0);
        assert_eq!(mark(&mut w, 111), Some(npm_port), "TCP and IPv6 alike");
        let icmp = sock(&mut w, AF_INET, 2, 1, DAEMON_NS, 112);
        assert_eq!(sendto(&mut w, icmp, sa("203.0.113.53:53")), -1, "an echo socket's 53 is no query: another destination");
        assert_eq!(mark(&mut w, 112), None);
        // Content: no names at all.
        let mut c = World::new();
        profiles(&mut c, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut c, 0x53, NetKind::Content);
        let udp = sock(&mut c, AF_INET, 2, 17, DAEMON_NS, 120);
        assert_eq!(sendto(&mut c, udp, sa("127.0.0.53:53")), -1);
        assert_eq!(net_records(&mut c), vec![(Verdict::Refused, Class::Dns, sa("127.0.0.53:53").ip(), 53)]);
        // The forwarder down.
        for (kind, stub, other) in [(NetKind::InstallScript, -1, -1), (NetKind::ClaudeCode, 0, 0)] {
            let mut d = World::new();
            profiles(&mut d, &Switches::default(), FLAG_REWRITE);
            session(&mut d, 0x54, kind);
            let udp = sock(&mut d, AF_INET, 2, 17, DAEMON_NS, 130);
            assert_eq!(sendto(&mut d, udp, sa("127.0.0.53:53")), stub, "{kind:?}: resolved's stub");
            assert_eq!(sendto(&mut d, udp, sa("203.0.113.53:53")), other, "{kind:?}: another server");
            assert_eq!(mark(&mut d, 130), None, "nothing marked while the forwarder is down");
            if kind == NetKind::ClaudeCode {
                assert_eq!(net_records(&mut d), vec![(Verdict::Told, Class::Other, sa("203.0.113.53:53").ip(), 53)], "told by address alone");
            }
        }
        // A socket in another network namespace is never marked: its query
        // judged by the address asked, another namespace's loopback its own.
        let mut n = World::new();
        profiles(&mut n, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut n, 0x56, NetKind::InstallScript);
        let udp = sock(&mut n, AF_INET, 2, 17, OTHER_NS, 135);
        assert_eq!(sendto(&mut n, udp, sa("203.0.113.53:53")), -1, "another server, refused by its address");
        assert_eq!(sendto(&mut n, udp, sa("127.0.0.53:53")), -1, "its own namespace's loopback, judged by who holds the port there, none known");
        assert_eq!(mark(&mut n, 135), None);
        // The rewrite not attached is as the forwarder down.
        let mut r = World::new();
        profiles(&mut r, &Switches::default(), FLAG_FORWARDER);
        session(&mut r, 0x55, NetKind::InstallScript);
        let udp = sock(&mut r, AF_INET, 2, 17, DAEMON_NS, 140);
        assert_eq!(sendto(&mut r, udp, sa("127.0.0.53:53")), -1);
    }

    /// Section 4.4: this machine's listeners by who holds them; another
    /// namespace's loopback untold; Guard's forwarder's port refused to a
    /// session's own connection; R-028's SSH port left to R-028; a port no
    /// socket holds left to the kernel.
    #[test]
    fn this_machines_listeners_are_judged_by_who_holds_them() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        w.local(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
        w.port(22);
        let put = |w: &mut World, proto: u8, a: &str, holder: u64| {
            listening(w, DAEMON_NS, proto, sa(a), holder, 0);
        };
        put(&mut w, 6, "127.0.0.1:8080", 0); // the developer's
        put(&mut w, 6, "0.0.0.0:9090", 0); // on every address
        put(&mut w, 6, "[::]:7070", 0); // dual stack
        put(&mut w, 6, "127.0.0.1:6060", 0x51); // the agent's own
        put(&mut w, 17, "127.0.0.1:5050", 0x61); // a script's inside the agent's
        put(&mut w, 6, "127.0.0.1:4040", 0x71); // another session's
        let mut inner = [0u8; crate::outside::reads::SESSION_SIZE];
        inner[8..16].copy_from_slice(&0x51u64.to_le_bytes());
        w.m.insert(fds().sessions, &0x61u64.to_le_bytes(), &inner);
        session(&mut w, 0x51, NetKind::ClaudeCode);
        let tcp = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 150);
        let udp = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 151);
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:6060")), 0);
        assert_eq!(sendto(&mut w, udp, sa("127.0.0.1:5050")), 0, "one inside its session: its own");
        assert!(w.records().is_empty(), "its own: untold");
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:8080")), 0);
        assert_eq!(connect(&mut w, tcp, sa("192.0.2.7:9090")), 0, "the machine's own address, the wildcard's listener");
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:7070")), 0, "the dual stack's");
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:4040")), 0, "another session's");
        let r = net_records(&mut w);
        assert_eq!(r.iter().map(|x| (x.0, x.1)).collect::<Vec<_>>(), vec![(Verdict::Told, Class::Listener); 4], "{r:?}");
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:3030")), 0, "no listener: the kernel refuses");
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:22")), 0, "R-028's");
        assert!(w.records().is_empty());
        let other = sock(&mut w, AF_INET, 1, 6, OTHER_NS, 152);
        assert_eq!(connect(&mut w, other, sa("127.0.0.1:8181")), 0, "another namespace's loopback");
        assert_eq!(net_records(&mut w), vec![(Verdict::Told, Class::Listener, sa("127.0.0.1:8181").ip(), 8181)], "told, a port there no entry holds as one outside the session");
        // A script: refused each of the developer's, its own let through.
        let mut s = World::new();
        profiles(&mut s, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        s.local(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
        put(&mut s, 6, "127.0.0.1:8080", 0);
        put(&mut s, 6, "0.0.0.0:9090", 0);
        put(&mut s, 6, "[::]:7070", 0);
        put(&mut s, 6, "127.0.0.1:6060", 0x52);
        session(&mut s, 0x52, NetKind::InstallScript);
        let tcp = sock(&mut s, AF_INET, 1, 6, DAEMON_NS, 160);
        let tcp6 = sock(&mut s, AF_INET6, 1, 6, DAEMON_NS, 161);
        assert_eq!(connect(&mut s, tcp, sa("127.0.0.1:8080")), -1);
        assert_eq!(connect(&mut s, tcp, sa("192.0.2.7:9090")), -1);
        assert_eq!(connect(&mut s, tcp6, sa("[::1]:7070")), -1);
        assert_eq!(connect(&mut s, tcp6, sa("[::ffff:127.0.0.1]:8080")), -1, "mapped loopback");
        assert_eq!(connect(&mut s, tcp, sa("0.0.0.0:8080")), -1, "0.0.0.0 reaches this machine");
        assert_eq!(connect(&mut s, tcp6, sa("[::]:7070")), -1, ":: reaches this machine");
        assert_eq!(connect(&mut s, tcp, sa("127.0.0.1:6060")), 0, "its own");
        for p in [BASE, BASE + 1] {
            assert_eq!(connect(&mut s, tcp, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p)), -1, "the forwarder's port {p}");
        }
        let r = net_records(&mut s);
        assert_eq!(r.iter().filter(|x| x.1 == Class::Forwarder).count(), 2);
        assert_eq!(r.iter().filter(|x| x.1 == Class::Listener).count(), 6);
    }

    /// Observe mode and `--network told`: each refusal let through and
    /// recorded as one that would have been made, and counted; an agent's
    /// told destinations with `--network-agents refused` refused.
    #[test]
    fn observe_and_the_switches_set_the_verdicts() {
        for (observe, told) in [(true, false), (false, true)] {
            let mut w = World::new();
            w.observe = observe;
            let s = Switches { network: if told { policy::net::Switch::Told } else { policy::net::Switch::On }, ..Switches::default() };
            profiles(&mut w, &s, FLAG_FORWARDER | FLAG_REWRITE);
            session(&mut w, 0x52, NetKind::InstallScript);
            let tcp = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 170);
            assert_eq!(connect(&mut w, tcp, sa(UNLISTED)), 0);
            assert_eq!(net_records(&mut w), vec![(Verdict::WouldRefuse, Class::Other, sa(UNLISTED).ip(), 443)]);
            assert_eq!(count_of(&mut w, 0x52), 1);
        }
        let mut w = World::new();
        profiles(&mut w, &Switches { agents_refused: true, ..Switches::default() }, FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x51, NetKind::ClaudeCode);
        let tcp = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 171);
        assert_eq!(connect(&mut w, tcp, sa(UNLISTED)), -1);
    }

    /// A cgroup the sessions map does not hold, or holds in another
    /// layout, is judged by the strictest profile, a content session's; a
    /// process a window holds by its flags' profile index.
    #[test]
    fn a_session_not_held_or_of_another_layout_is_judged_the_strictest_way() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        let cg = w.cgroup(1, 0x58, None);
        w.caller_in(cg);
        let udp = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 180);
        assert_eq!(sendto(&mut w, udp, sa("127.0.0.53:53")), -1, "not held: no names");
        let mut old = [0u8; crate::outside::reads::SESSION_SIZE];
        old[ENTRY_PROFILE..ENTRY_PROFILE + 4].copy_from_slice(&idx(NetKind::ClaudeCode).to_le_bytes());
        w.m.insert(fds().sessions, &0x58u64.to_le_bytes(), &old);
        assert_eq!(sendto(&mut w, udp, sa("127.0.0.53:53")), -1, "another layout's entry: the strictest");
        let mut win = World::new();
        profiles(&mut win, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        win.window_in(4242, 500, 0, 1, (idx(NetKind::ClaudeCode)) << WINDOW_PROFILE_SHIFT);
        let tcp = sock(&mut win, AF_INET, 1, 6, DAEMON_NS, 181);
        assert_eq!(connect(&mut win, tcp, sa(UNLISTED)), 0, "an agent's window: told");
        let r = net_records(&mut win);
        assert_eq!(r, vec![(Verdict::Told, Class::Other, sa(UNLISTED).ip(), 443)]);
        assert_eq!(count_of(&mut win, 0), 0);
    }

    /// A list's range, Anthropic's, admits its addresses with no lookup.
    #[test]
    fn a_lists_range_admits_its_addresses() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        for (a, len) in List::Anthropic.ranges() {
            w.m.insert(fds().netranges, &range_key(a.parse().unwrap(), *len), &(1u32 << List::Anthropic as u32).to_le_bytes());
        }
        session(&mut w, 0x51, NetKind::ClaudeCode);
        let tcp = sock(&mut w, AF_INET6, 1, 6, DAEMON_NS, 190);
        assert_eq!(connect(&mut w, tcp, sa("160.79.105.1:443")), 0);
        assert_eq!(connect(&mut w, tcp, sa("[2607:6bc0::10]:443")), 0);
        assert!(w.records().is_empty(), "in the ranges: untold");
        let mut s = World::new();
        profiles(&mut s, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        for (a, len) in List::Anthropic.ranges() {
            s.m.insert(fds().netranges, &range_key(a.parse().unwrap(), *len), &(1u32 << List::Anthropic as u32).to_le_bytes());
        }
        session(&mut s, 0x52, NetKind::InstallScript);
        let tcp = sock(&mut s, AF_INET, 1, 6, DAEMON_NS, 191);
        assert_eq!(connect(&mut s, tcp, sa("160.79.105.1:443")), -1, "a script is not given the provider's");
    }

    /// A UDP socket's bind and a TCP socket's listen that succeeded kept with
    /// the holder's session, or none outside every session; a failed one not;
    /// at its socket's free the entry held by none known, stale, for the
    /// reseed to settle, never taken away; another socket's free on the same
    /// port leaves it as it is.
    #[test]
    fn binds_and_listens_are_kept_with_their_holders_and_freed() {
        let n = net_nums();
        let mut w = World::new();
        assert_eq!(n.bind4_ret, 24);
        let udp = w.inet_sock(AF_INET, sa("127.0.0.1:5353"), DAEMON_NS, 200);
        bound(&mut w, udp, 2, 17, 200);
        let key = listen_key(DAEMON_NS, 17, sa("127.0.0.1:0").ip(), 5353);
        assert_eq!(w.m.lookup(fds().netlisten, &key), Some(listen_value(0, 200).to_vec()), "outside every session: none");
        let cg = w.cgroup(1, 0x51, None);
        w.caller_in(cg);
        let tcp = w.inet_sock(AF_INET6, sa("[::]:8080"), DAEMON_NS, 201);
        bound(&mut w, tcp, 1, 6, 201);
        let key6 = listen_key(DAEMON_NS, 6, sa("[::]:0").ip(), 8080);
        assert_eq!(w.m.lookup(fds().netlisten, &key6), Some(listen_value(0x51, 201).to_vec()), "the session's");
        let failed = w.inet_sock(AF_INET, sa("127.0.0.1:9999"), DAEMON_NS, 202);
        let fsk = sk_of(&mut w, failed);
        w.m.put_u16(fsk + n.sk_protocol as u64, 6);
        w.m.put_u16(fsk + n.sk_type as u64, 1);
        let ctx = w.args(&[fsk, (-98i64) as u64]);
        w.run(Prog::NetListen, ctx);
        assert_eq!(w.m.lookup(fds().netlisten, &listen_key(DAEMON_NS, 6, sa("127.0.0.1:0").ip(), 9999)), None, "a listen that failed");
        // A connection's socket on the same port freed: the listener kept.
        let child = w.inet_sock(AF_INET6, sa("[::]:8080"), DAEMON_NS, 203);
        let csk = sk_of(&mut w, child);
        for (at, v) in [(n.sk_type, 1u16), (n.sk_protocol, 6)] {
            w.m.put_u16(csk + at as u64, v);
        }
        w.m.put_u64(csk + n.sk_cookie as u64, 203);
        freed_sock(&mut w, child);
        assert_eq!(w.m.lookup(fds().netlisten, &key6), Some(listen_value(0x51, 201).to_vec()), "another socket's free");
        freed_sock(&mut w, tcp);
        let v = w.m.lookup(fds().netlisten, &key6).expect("kept, stale");
        assert!(listen_stale(&v) && u64::from_le_bytes(v[..8].try_into().unwrap()) == 0, "its own free: held by none known");
        // A session's listen there holds it outside, pending, until the
        // keeper sees its sockets alone hold it; the developer's makes it the
        // developer's.
        let again = w.inet_sock(AF_INET6, sa("[::]:8080"), DAEMON_NS, 204);
        bound(&mut w, again, 1, 6, 204);
        let mut pending = listen_value(0x51, 204);
        pending[16..24].copy_from_slice(&LISTEN_PENDING.to_le_bytes());
        assert_eq!(w.m.lookup(fds().netlisten, &key6), Some(pending.to_vec()));
        freed_sock(&mut w, again);
        w.caller_out();
        let dev = w.inet_sock(AF_INET6, sa("[::]:8080"), DAEMON_NS, 205);
        bound(&mut w, dev, 1, 6, 205);
        assert_eq!(w.m.lookup(fds().netlisten, &key6), Some(listen_value(0, 205).to_vec()));
        // One the start seeded with no cookie goes stale with any socket's
        // free.
        w.m.insert(fds().netlisten, &key, &listen_value(0, 0));
        freed_sock(&mut w, udp);
        assert!(listen_stale(&w.m.lookup(fds().netlisten, &key).unwrap()));
    }

    /// The rewrite sends a marked query to the forwarder's port on loopback,
    /// IPv4 to 127.0.0.1 and IPv6 to ::1, the mark and what was asked
    /// kept; the answer from there given back the address and port
    /// asked, an IPv4 one asked from an IPv6 socket mapped; an unmarked socket
    /// and any other answer let be.
    #[test]
    fn the_rewrite_sends_a_marked_query_to_the_forwarder_and_back() {
        let ctx_of = |w: &mut World, ip4: [u8; 4], ip6: [u8; 16], port: u16, cookie: u64| {
            let c = w.m.alloc(72);
            w.m.write(c + SA_USER_IP4 as u64, &ip4);
            w.m.write(c + SA_USER_IP6 as u64, &ip6);
            w.m.write(c + SA_USER_PORT as u64, &port.to_be_bytes());
            w.cookie(c, cookie);
            c
        };
        let read = |w: &mut World, c: u64| {
            let ip4: [u8; 4] = w.m.read(c + SA_USER_IP4 as u64, 4).try_into().unwrap();
            let ip6: [u8; 16] = w.m.read(c + SA_USER_IP6 as u64, 16).try_into().unwrap();
            let port = u16::from_be_bytes(w.m.read(c + SA_USER_PORT as u64, 2).try_into().unwrap());
            (Ipv4Addr::from(ip4), Ipv6Addr::from(ip6), port)
        };
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        let mut m = [0u8; MARK_SIZE];
        m[..2].copy_from_slice(&891u16.to_be_bytes());
        w.m.insert(fds().dnsmarks, &300u64.to_le_bytes(), &m);
        let c = ctx_of(&mut w, [203, 0, 113, 53], [0; 16], 53, 300);
        assert_eq!(w.run(Prog::DnsSend4, c), 1);
        assert_eq!(read(&mut w, c), (Ipv4Addr::LOCALHOST, Ipv6Addr::UNSPECIFIED, 891));
        assert!(w.m.lookup(fds().dnsmarks, &300u64.to_le_bytes()).is_some(), "the socket's for its life");
        let again = ctx_of(&mut w, [203, 0, 113, 53], [0; 16], 53, 300);
        assert_eq!(w.run(Prog::DnsSend4, again), 1);
        assert_eq!(read(&mut w, again).0, Ipv4Addr::LOCALHOST, "its next query too");
        let unmarked = ctx_of(&mut w, [203, 0, 113, 53], [0; 16], 53, 399);
        assert_eq!(w.run(Prog::DnsSend4, unmarked), 1);
        assert_eq!(read(&mut w, unmarked).0, Ipv4Addr::new(203, 0, 113, 53), "no mark: let be");
        // The answer.
        let ans = ctx_of(&mut w, [127, 0, 0, 1], [0; 16], 891, 300);
        assert_eq!(w.run(Prog::DnsRecv4, ans), 1);
        assert_eq!(read(&mut w, ans), (Ipv4Addr::new(203, 0, 113, 53), Ipv6Addr::UNSPECIFIED, 53));
        let other = ctx_of(&mut w, [127, 0, 0, 1], [0; 16], 892, 300);
        w.run(Prog::DnsRecv4, other);
        assert_eq!(read(&mut w, other).2, 892, "from another port: let be");
        // IPv6.
        w.m.insert(fds().dnsmarks, &301u64.to_le_bytes(), &m);
        let asked: Ipv6Addr = "2001:db8::53".parse().unwrap();
        let c6 = ctx_of(&mut w, [0; 4], asked.octets(), 53, 301);
        assert_eq!(w.run(Prog::DnsConnect6, c6), 1);
        assert_eq!(read(&mut w, c6), (Ipv4Addr::UNSPECIFIED, Ipv6Addr::LOCALHOST, 891));
        let peer = ctx_of(&mut w, [0; 4], Ipv6Addr::LOCALHOST.octets(), 891, 301);
        assert_eq!(w.run(Prog::DnsPeer6, peer), 1);
        assert_eq!(read(&mut w, peer).1, asked);
        // An IPv4 address asked from an IPv6 socket: answered from the
        // mapped loopback, given back mapped.
        let mapped_lo = Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets();
        let back = ctx_of(&mut w, [0; 4], mapped_lo, 891, 300);
        assert_eq!(w.run(Prog::DnsRecv6, back), 1);
        assert_eq!((read(&mut w, back).1, read(&mut w, back).2), (Ipv4Addr::new(203, 0, 113, 53).to_ipv6_mapped(), 53));
    }

    /// Two calls on one socket, interleaved. Call A's security hook marks its
    /// query to an outside server's port 53; call B, to a loopback port no
    /// socket holds, is judged by its address; B's socket-address program runs
    /// first. The mark is the socket's for its life: B, not at port 53, is let
    /// be; A is still sent to the forwarder, and so is a connection's; the
    /// mark goes with the socket.
    #[test]
    fn a_marked_socket_sends_every_query_to_the_forwarder_whatever_runs_between() {
        let ctx_of = |w: &mut World, ip4: [u8; 4], port: u16, cookie: u64| {
            let c = w.m.alloc(72);
            w.m.write(c + SA_USER_IP4 as u64, &ip4);
            w.m.write(c + SA_USER_PORT as u64, &port.to_be_bytes());
            w.cookie(c, cookie);
            c
        };
        let dest = |w: &mut World, c: u64| {
            let ip4: [u8; 4] = w.m.read(c + SA_USER_IP4 as u64, 4).try_into().unwrap();
            (Ipv4Addr::from(ip4), u16::from_be_bytes(w.m.read(c + SA_USER_PORT as u64, 2).try_into().unwrap()))
        };
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x52, NetKind::InstallScript);
        let udp = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 410);
        assert_eq!(sendto(&mut w, udp, sa("198.51.100.66:53")), 0, "A, marked");
        assert_eq!(sendto(&mut w, udp, sa("127.0.0.1:9")), 0, "B, judged by its address");
        let cb = ctx_of(&mut w, [127, 0, 0, 1], 9, 410);
        w.run(Prog::DnsSend4, cb);
        assert_eq!(dest(&mut w, cb), (Ipv4Addr::LOCALHOST, 9), "B, not at port 53, let be");
        let ca = ctx_of(&mut w, [198, 51, 100, 66], 53, 410);
        w.run(Prog::DnsSend4, ca);
        assert_eq!(dest(&mut w, ca).0, Ipv4Addr::LOCALHOST, "A still sent to the forwarder");
        assert_ne!(dest(&mut w, ca).1, 53);
        // The connection's form: A's connect sent there, whatever B did.
        let udp2 = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 411);
        assert_eq!(connect(&mut w, udp2, sa("198.51.100.66:53")), 0);
        let _ = sendto(&mut w, udp2, sa("127.0.0.1:9"));
        let cb2 = ctx_of(&mut w, [127, 0, 0, 1], 9, 411);
        w.run(Prog::DnsSend4, cb2);
        let ca2 = ctx_of(&mut w, [198, 51, 100, 66], 53, 411);
        w.run(Prog::DnsConnect4, ca2);
        assert_eq!(dest(&mut w, ca2).0, Ipv4Addr::LOCALHOST, "A's connection sent to the forwarder");
        // The mark, what was asked and the cache go with the socket.
        assert!(w.m.lookup(fds().dnsmarks, &410u64.to_le_bytes()).is_some());
        let sk = u64::from_le_bytes(w.m.read(udp + kernel().off.socket_sk as u64, 8).try_into().unwrap());
        w.m.put_u64(sk + net_nums().sk_cookie as u64, 410);
        let ctx = w.args(&[sk]);
        w.run(Prog::NetFree, ctx);
        for m in [fds().dnsmarks, fds().dnsorig, fds().netcache] {
            assert_eq!(w.m.lookup(m, &410u64.to_le_bytes()), None, "map {m} keeps nothing of a freed socket");
        }
    }

    /// A mark no rewrite uses, as a TCP socket's send to port 53 that the
    /// protocol refuses leaves, goes with the socket.
    #[test]
    fn a_mark_no_rewrite_used_goes_with_its_socket() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x52, NetKind::InstallScript);
        for c in 0..100u64 {
            let tcp = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 5000 + c);
            assert_eq!(sendto(&mut w, tcp, sa("198.51.100.66:53")), 0);
            let sk = u64::from_le_bytes(w.m.read(tcp + kernel().off.socket_sk as u64, 8).try_into().unwrap());
            w.m.put_u64(sk + net_nums().sk_cookie as u64, 5000 + c);
            let ctx = w.args(&[sk]);
            w.run(Prog::NetFree, ctx);
        }
        assert_eq!(w.m.maps[&fds().dnsmarks].entries.len(), 0, "no mark left");
    }

    /// A marked socket's query is sent to the forwarder's port only while
    /// Guard's forwarder answers; with it down, refused, so no other process
    /// that took its port hears it.
    #[test]
    fn a_marked_query_is_refused_while_the_forwarder_is_down() {
        let rewrite = |w: &mut World, cookie: u64| {
            let c = w.m.alloc(72);
            w.m.write(c + SA_USER_IP4 as u64, &[198, 51, 100, 66]);
            w.m.write(c + SA_USER_PORT as u64, &53u16.to_be_bytes());
            w.cookie(c, cookie);
            let r = w.run(Prog::DnsSend4, c);
            (r, u16::from_be_bytes(w.m.read(c + SA_USER_PORT as u64, 2).try_into().unwrap()))
        };
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x52, NetKind::InstallScript);
        let udp = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 1050);
        assert_eq!(sendto(&mut w, udp, sa("198.51.100.66:53")), 0);
        assert_eq!(rewrite(&mut w, 1050), (1, BASE), "sent to the forwarder");
        profiles(&mut w, &Switches::default(), FLAG_REWRITE);
        assert_eq!(rewrite(&mut w, 1050), (0, 53), "the forwarder down: refused, sent nowhere");
        // An agent's marked socket, whose profile asks any name, sends to the
        // server asked, as its unmarked one does.
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x51, NetKind::ClaudeCode);
        let agent = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 1051);
        assert_eq!(sendto(&mut w, agent, sa("198.51.100.66:53")), 0);
        assert_ne!(rewrite(&mut w, 1051).1, 53, "marked while the forwarder answered");
        profiles(&mut w, &Switches::default(), FLAG_REWRITE);
        assert_eq!(rewrite(&mut w, 1051), (1, 53), "the forwarder down: an agent's to the server asked");
        assert_eq!(rewrite(&mut w, 1050), (0, 53), "a script's still refused");
    }

    /// Where a refusal is let through, told or in observe mode, no lookup of
    /// a script's or a content session's fails for Guard: a script's goes to
    /// the forwarder while it answers, and, down, to the server asked, on a
    /// marked socket and an unmarked one, by UDP and TCP, IPv4 and IPv6, told
    /// as one that would have been refused; a content session's to the server
    /// asked; and resolved's own socket is reached.
    #[test]
    fn no_lookup_is_refused_where_refusals_are_let_through() {
        let rewrite = |w: &mut World, p: Prog, cookie: u64| {
            let c = w.m.alloc(72);
            w.m.write(c + SA_USER_IP4 as u64, &[198, 51, 100, 66]);
            w.m.write(c + SA_USER_PORT as u64, &53u16.to_be_bytes());
            w.cookie(c, cookie);
            let r = w.run(p, c);
            (r, u16::from_be_bytes(w.m.read(c + SA_USER_PORT as u64, 2).try_into().unwrap()))
        };
        const ASKED: &str = "198.51.100.66:53";
        const ASKED6: &str = "[2001:db8::53]:53";
        for (observe, network) in [(true, policy::net::Switch::On), (false, policy::net::Switch::Told)] {
            let s = Switches { network, ..Switches::default() };
            let mut w = World::new();
            w.observe = observe;
            profiles(&mut w, &s, FLAG_FORWARDER | FLAG_REWRITE);
            session(&mut w, 0x52, NetKind::InstallScript);
            let udp = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 1060);
            assert_eq!(sendto(&mut w, udp, sa(ASKED)), 0);
            let tcp6 = sock(&mut w, AF_INET6, 1, 6, DAEMON_NS, 1061);
            assert_eq!(connect(&mut w, tcp6, sa(ASKED6)), 0);
            for (p, cookie) in [(Prog::DnsSend4, 1060), (Prog::DnsConnect6, 1061)] {
                assert_eq!(rewrite(&mut w, p, cookie), (1, BASE), "to the forwarder, which answers");
            }
            assert!(w.records().is_empty(), "the forwarder tells the name");
            profiles(&mut w, &s, FLAG_REWRITE);
            for (p, cookie) in [(Prog::DnsSend4, 1060), (Prog::DnsConnect6, 1061)] {
                assert_eq!(rewrite(&mut w, p, cookie), (1, 53), "a marked socket's, the forwarder down: to the server asked");
            }
            let udp = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 1062);
            assert_eq!(sendto(&mut w, udp, sa(ASKED)), 0);
            assert_eq!(rewrite(&mut w, Prog::DnsSend4, 1062), (1, 53), "an unmarked one's");
            assert_eq!(net_records(&mut w), vec![(Verdict::WouldRefuse, Class::Dns, sa(ASKED).ip(), 53)]);
            for name in [SYSTEM_BUS, RESOLVE_VARLINK] {
                let bus = w.unix_sock(name, None, 1063);
                assert_eq!(bus_connect(&mut w, bus), 0);
                assert_eq!(bus_records(&mut w, Kind::Stream), vec![(Verdict::WouldRefuse, name.to_vec())]);
            }
            let mut c = World::new();
            c.observe = observe;
            profiles(&mut c, &s, FLAG_FORWARDER | FLAG_REWRITE);
            session(&mut c, 0x53, NetKind::Content);
            let udp = sock(&mut c, AF_INET, 2, 17, DAEMON_NS, 1064);
            assert_eq!(sendto(&mut c, udp, sa("127.0.0.53:53")), 0);
            assert_eq!(rewrite(&mut c, Prog::DnsSend4, 1064), (1, 53));
            assert_eq!(net_records(&mut c), vec![(Verdict::WouldRefuse, Class::Dns, sa("127.0.0.53:53").ip(), 53)]);
        }
    }

    /// A socket two sessions share keeps the stricter profile's port in its
    /// mark, the lower in the forwarder's ports' order (lists before any
    /// names, a list set before its supersets), so a script's query sent
    /// between an agent's call and the script's rewrite still goes to the
    /// script's port, and an agent's on a socket a script marked to the
    /// script's.
    #[test]
    fn a_shared_sockets_mark_keeps_the_stricter_port() {
        let port_of = |w: &mut World, cookie: u64| {
            let c = w.m.alloc(72);
            w.m.write(c + SA_USER_IP4 as u64, &[198, 51, 100, 66]);
            w.m.write(c + SA_USER_PORT as u64, &53u16.to_be_bytes());
            w.cookie(c, cookie);
            w.run(Prog::DnsSend4, c);
            u16::from_be_bytes(w.m.read(c + SA_USER_PORT as u64, 2).try_into().unwrap())
        };
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x52, NetKind::InstallScript);
        let alone = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 1040);
        assert_eq!(sendto(&mut w, alone, sa("198.51.100.66:53")), 0);
        let script = port_of(&mut w, 1040);
        session(&mut w, 0x51, NetKind::ClaudeCode);
        let alone = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 1041);
        assert_eq!(sendto(&mut w, alone, sa("198.51.100.66:53")), 0);
        let agent = port_of(&mut w, 1041);
        assert!(script < agent, "{script} {agent}");
        let shared = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 1042);
        session(&mut w, 0x52, NetKind::InstallScript);
        assert_eq!(sendto(&mut w, shared, sa("198.51.100.66:53")), 0);
        session(&mut w, 0x51, NetKind::ClaudeCode);
        assert_eq!(sendto(&mut w, shared, sa("192.0.2.53:53")), 0);
        assert_eq!(port_of(&mut w, 1042), script, "the script's query between the agent's call and its rewrite");
        let other = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 1043);
        assert_eq!(sendto(&mut w, other, sa("192.0.2.53:53")), 0);
        session(&mut w, 0x52, NetKind::InstallScript);
        assert_eq!(sendto(&mut w, other, sa("198.51.100.66:53")), 0);
        assert_eq!(port_of(&mut w, 1043), script, "the agent's first, the script's after");
        // No port is stricter than one before it, under any switches.
        for s in [Switches::default(), Switches { agents_refused: true, remote: policy::net::Switch::On, ..Switches::default() }] {
            let ports = forwarder_ports(&s);
            for (i, (l, d)) in ports.iter().enumerate() {
                for (m, e) in &ports[i + 1..] {
                    assert!(!(m.0 & l.0 == m.0 && (*e as u8) <= (*d as u8)), "{m:?} {e:?} after {l:?} {d:?}");
                }
            }
        }
    }

    /// The sock of the struct socket `s`.
    fn sk_of(w: &mut World, s: u64) -> u64 {
        u64::from_le_bytes(w.m.read(s + kernel().off.socket_sk as u64, 8).try_into().unwrap())
    }

    /// A bind's exit, for the socket `s`, or a listen's, for its sock, as
    /// `inet_csk_listen_start(sk)` is given it, of `proto`.
    fn bound(w: &mut World, s: u64, kind: u16, proto: u16, cookie: u64) {
        let sk = sk_of(w, s);
        w.m.put_u16(s + kernel().off.socket_type as u64, kind);
        w.m.put_u16(sk + net_nums().sk_protocol as u64, proto);
        w.m.put_u16(sk + net_nums().sk_type as u64, kind);
        w.m.put_u64(sk + net_nums().sk_cookie as u64, cookie);
        let (p, ctx) = if kind == 2 { (Prog::NetBind4, w.args(&[s, 0, 16, 0])) } else { (Prog::NetListen, w.args(&[sk, 0])) };
        w.run(p, ctx);
    }

    fn freed_sock(w: &mut World, s: u64) {
        let sk = sk_of(w, s);
        let ctx = w.args(&[sk]);
        w.run(Prog::NetFree, ctx);
    }

    /// A TCP listener closed as the kernel does it: stopped, its port taken
    /// from it, then freed.
    fn closed_listener(w: &mut World, s: u64) {
        let sk = sk_of(w, s);
        let ctx = w.args(&[sk]);
        w.run(Prog::NetStop, ctx);
        w.m.put_u16(sk + net_nums().skc_num as u64, 0);
        freed_sock(w, s);
    }

    #[test]
    fn a_stopped_listeners_port_is_its_sessions_again_and_anothers_only_to_know() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        let key = listen_key(DAEMON_NS, 6, sa("127.0.0.1:0").ip(), 3001);
        let entry = |w: &mut World| {
            let v = w.m.lookup(fds().netlisten, &key).unwrap();
            (u64::from_le_bytes(v[..8].try_into().unwrap()), listen_pending(&v), listen_stale(&v))
        };
        session(&mut w, 0x52, NetKind::ClaudeCode);
        let tcp = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 1180);
        let mut cookie = 1181;
        let mut serve = |w: &mut World| {
            cookie += 1;
            let s = w.inet_sock(AF_INET, sa("127.0.0.1:3001"), DAEMON_NS, cookie);
            bound(w, s, 1, 6, cookie);
            s
        };
        let first = serve(&mut w);
        closed_listener(&mut w, first);
        assert_eq!(entry(&mut w), (0x52, false, true));
        // Its own server, started again: its own at once.
        let again = serve(&mut w);
        assert_eq!(entry(&mut w), (0x52, false, false));
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:3001")), 0);
        assert!(w.records().is_empty(), "untold");
        // An older socket's stop takes nothing from a newer one's entry.
        let ctx = { let sk = sk_of(&mut w, first); w.m.put_u16(sk + net_nums().skc_num as u64, 3001); w.args(&[sk]) };
        w.run(Prog::NetStop, ctx);
        assert_eq!(entry(&mut w), (0x52, false, false));
        closed_listener(&mut w, again);
        // Another session's there next: pending, and its own to know.
        session(&mut w, 0x53, NetKind::ClaudeCode);
        let theirs = serve(&mut w);
        assert_eq!(entry(&mut w), (0x53, true, false));
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:3001")), 0);
        assert_eq!(net_records(&mut w).last().map(|r| (r.0, r.1)), Some((Verdict::Told, Class::OwnPending)));
        // Stopped while pending: nobody's, since another may hold the port yet.
        closed_listener(&mut w, theirs);
        assert_eq!(entry(&mut w), (0, false, true));
        let theirs = serve(&mut w);
        assert_eq!(entry(&mut w), (0x53, true, false), "pending again, never its own at once");
        // One the developer shared: nobody's after.
        w.caller_out();
        let dev = serve(&mut w);
        assert_eq!(entry(&mut w), (0, false, false));
        closed_listener(&mut w, theirs);
        closed_listener(&mut w, dev);
        assert_eq!(entry(&mut w).0, 0);
        session(&mut w, 0x53, NetKind::ClaudeCode);
        serve(&mut w);
        assert!(!entry(&mut w).2 && (entry(&mut w).0 == 0 || entry(&mut w).1), "held outside until a pass");
    }

    /// The listeners table kept by the socket's own protocol, UDP's and TCP's
    /// alone, so an echo or UDP-Lite socket on a UDP listener's address and
    /// port takes nothing; a session sharing a developer's listener by
    /// `SO_REUSEPORT` never makes it its own, and its socket's free takes
    /// nothing; the developer's socket's free leaves the entry held outside,
    /// for the reseed to settle, never let through.
    #[test]
    fn the_listeners_table_cannot_be_claimed_or_emptied_by_a_session() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        // The developer's UDP listener and TCP listener with SO_REUSEPORT.
        let dev_udp = w.inet_sock(AF_INET, sa("127.0.0.1:5353"), DAEMON_NS, 900);
        bound(&mut w, dev_udp, 2, 17, 900);
        let dev_tcp = w.inet_sock(AF_INET, sa("127.0.0.1:8080"), DAEMON_NS, 901);
        bound(&mut w, dev_tcp, 1, 6, 901);
        session(&mut w, 0x52, NetKind::InstallScript);
        for proto in [1u16, 136] {
            let other = w.inet_sock(AF_INET, sa("127.0.0.1:5353"), DAEMON_NS, 910 + u64::from(proto));
            bound(&mut w, other, 2, proto, 910 + u64::from(proto));
            let udp = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 920 + u64::from(proto));
            assert_eq!(sendto(&mut w, udp, sa("127.0.0.1:5353")), -1, "protocol {proto}'s bind takes nothing");
            freed_sock(&mut w, other);
            assert_eq!(sendto(&mut w, udp, sa("127.0.0.1:5353")), -1, "nor does its free");
        }
        let joined = w.inet_sock(AF_INET, sa("127.0.0.1:8080"), DAEMON_NS, 930);
        bound(&mut w, joined, 1, 6, 930);
        let tcp = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 931);
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:8080")), -1, "a session sharing the developer's listener never makes it its own");
        freed_sock(&mut w, joined);
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:8080")), -1, "its free takes nothing");
        freed_sock(&mut w, dev_tcp);
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:8080")), -1, "the developer's socket freed: held outside until the reseed settles it");
        // A session's own listener, then the developer's on the same key:
        // shared, so held outside, the strictest.
        let own = w.inet_sock(AF_INET, sa("127.0.0.1:7070"), DAEMON_NS, 940);
        bound(&mut w, own, 1, 6, 940);
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:7070")), 0, "its own");
        w.caller_out();
        let dev_join = w.inet_sock(AF_INET, sa("127.0.0.1:7070"), DAEMON_NS, 941);
        bound(&mut w, dev_join, 1, 6, 941);
        session(&mut w, 0x52, NetKind::InstallScript);
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:7070")), -1, "shared with the developer: held outside");
    }

    /// A table that could not keep a bind or a listen fails closed: a port of
    /// this machine no entry holds is then judged as a listener outside the
    /// session, never let through.
    #[test]
    fn a_full_listeners_table_fails_closed() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        w.m.maps.get_mut(&fds().netlisten).unwrap().max = Some(1);
        let first = w.inet_sock(AF_INET, sa("127.0.0.2:1"), DAEMON_NS, 950);
        bound(&mut w, first, 2, 17, 950);
        let dev = w.inet_sock(AF_INET, sa("127.0.0.1:5353"), DAEMON_NS, 951);
        bound(&mut w, dev, 2, 17, 951);
        assert_eq!(w.m.lookup(fds().netlisten, &listen_key(DAEMON_NS, 17, sa("127.0.0.1:0").ip(), 5353)), None, "not kept");
        assert_ne!(w.m.lookup(fds().netstate, &0u32.to_le_bytes()).map(|v| u64::from_le_bytes(v[..8].try_into().unwrap())), Some(0), "counted");
        session(&mut w, 0x52, NetKind::InstallScript);
        let udp = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 952);
        assert_eq!(sendto(&mut w, udp, sa("127.0.0.1:5353")), -1, "judged as a listener outside the session");
    }

    /// A UDP socket bound to its family's wildcard and then connected has
    /// its bound address made its source, so a free that looked at that
    /// address alone would find no entry and leave the wildcard's held for
    /// good, filling the table in ordinary use (a QUIC client binds so) until
    /// it failed closed. Its free looks at the wildcard too, by its own cookie
    /// alone, so another socket's free at a wildcard listener's port takes
    /// nothing.
    #[test]
    fn a_connected_sockets_free_finds_its_wildcard_entry() {
        let mut w = World::new();
        let n = net_nums();
        let udp = w.inet_sock(AF_INET, sa("0.0.0.0:4433"), DAEMON_NS, 1010);
        bound(&mut w, udp, 2, 17, 1010);
        let key = listen_key(DAEMON_NS, 17, sa("0.0.0.0:0").ip(), 4433);
        assert_eq!(w.m.lookup(fds().netlisten, &key), Some(listen_value(0, 1010).to_vec()));
        let sk = sk_of(&mut w, udp);
        w.m.write(sk + n.skc_rcv_saddr as u64, &[192, 0, 2, 7]);
        freed_sock(&mut w, udp);
        assert!(listen_stale(&w.m.lookup(fds().netlisten, &key).unwrap()), "IPv4's wildcard");
        let udp6 = w.inet_sock(AF_INET6, sa("[::]:4434"), DAEMON_NS, 1011);
        bound(&mut w, udp6, 2, 17, 1011);
        let key6 = listen_key(DAEMON_NS, 17, sa("[::]:0").ip(), 4434);
        let sk6 = sk_of(&mut w, udp6);
        w.m.write(sk6 + n.skc_v6_rcv_saddr as u64, &Ipv6Addr::LOCALHOST.octets());
        freed_sock(&mut w, udp6);
        assert!(listen_stale(&w.m.lookup(fds().netlisten, &key6).unwrap()), "IPv6's");
        // An IPv6 socket bound to the mapped wildcard, connected to a mapped
        // address, its address made the mapped source.
        let mapped = w.inet_sock(AF_INET6, sa("[::ffff:0.0.0.0]:4436"), DAEMON_NS, 1014);
        bound(&mut w, mapped, 2, 17, 1014);
        let keym = listen_key(DAEMON_NS, 17, sa("[::ffff:0.0.0.0]:0").ip(), 4436);
        assert!(w.m.lookup(fds().netlisten, &keym).is_some_and(|v| !listen_stale(&v)));
        let skm = sk_of(&mut w, mapped);
        w.m.write(skm + n.skc_v6_rcv_saddr as u64, &Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped().octets());
        freed_sock(&mut w, mapped);
        assert!(listen_stale(&w.m.lookup(fds().netlisten, &keym).unwrap()), "IPv6's mapped wildcard");
        let l = w.inet_sock(AF_INET, sa("0.0.0.0:4435"), DAEMON_NS, 1012);
        bound(&mut w, l, 1, 6, 1012);
        let child = w.inet_sock(AF_INET, sa("127.0.0.1:4435"), DAEMON_NS, 1013);
        let csk = sk_of(&mut w, child);
        for (at, v) in [(n.sk_type, 1u16), (n.sk_protocol, 6)] {
            w.m.put_u16(csk + at as u64, v);
        }
        w.m.put_u64(csk + n.sk_cookie as u64, 1013);
        freed_sock(&mut w, child);
        assert_eq!(w.m.lookup(fds().netlisten, &listen_key(DAEMON_NS, 6, sa("0.0.0.0:0").ip(), 4435)), Some(listen_value(0, 1012).to_vec()), "a connection's free");
    }

    /// An entry names one socket, and a key under `SO_REUSEPORT` is held by
    /// several, so a stale entry a session's bind or listen replaces is held
    /// outside, pending, never the session's own, whoever else still holds its
    /// key: the session's listener after the developer joined it and its
    /// socket was freed, and a developer's worker recycled.
    #[test]
    fn a_stale_entry_a_session_replaces_is_held_outside() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x52, NetKind::InstallScript);
        let tcp = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 990);
        let own = w.inet_sock(AF_INET, sa("127.0.0.1:7070"), DAEMON_NS, 991);
        bound(&mut w, own, 1, 6, 991);
        w.caller_out();
        let dev = w.inet_sock(AF_INET, sa("127.0.0.1:7070"), DAEMON_NS, 992);
        bound(&mut w, dev, 1, 6, 992);
        session(&mut w, 0x52, NetKind::InstallScript);
        freed_sock(&mut w, own);
        let again = w.inet_sock(AF_INET, sa("127.0.0.1:7070"), DAEMON_NS, 993);
        bound(&mut w, again, 1, 6, 993);
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:7070")), -1, "the session listening again on a key the developer holds");
        let key = listen_key(DAEMON_NS, 6, sa("127.0.0.1:0").ip(), 7070);
        let v = w.m.lookup(fds().netlisten, &key).unwrap();
        assert_eq!(u64::from_le_bytes(v[..8].try_into().unwrap()), 0x52, "the session that would hold it named");
        assert!(listen_pending(&v), "held outside until the keeper sees the session's sockets alone hold it");
        // A developer's worker recycled.
        w.caller_out();
        let d1 = w.inet_sock(AF_INET, sa("127.0.0.1:8081"), DAEMON_NS, 994);
        bound(&mut w, d1, 1, 6, 994);
        let d2 = w.inet_sock(AF_INET, sa("127.0.0.1:8081"), DAEMON_NS, 995);
        bound(&mut w, d2, 1, 6, 995);
        freed_sock(&mut w, d1);
        session(&mut w, 0x52, NetKind::InstallScript);
        let s = w.inet_sock(AF_INET, sa("127.0.0.1:8081"), DAEMON_NS, 996);
        bound(&mut w, s, 1, 6, 996);
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:8081")), -1, "a developer's worker still holds it");
        // The keeper, its dump showing both holders: left outside.
        let dumped = [(key, 0x52u64, 993u64), (key, 0, 992)];
        let changes = |w: &mut World, dumped: &[([u8; LISTEN_KEY], u64, u64)]| {
            let keys: Vec<Vec<u8>> = w.m.maps[&fds().netlisten].entries.keys().cloned().collect();
            let current: Vec<(Vec<u8>, Vec<u8>)> = keys.into_iter().map(|k| (k.clone(), w.m.lookup(fds().netlisten, &k).unwrap())).collect();
            crate::outside::netrun::settle(DAEMON_NS, dumped, &current, &Default::default(), &crate::outside::netrun::Trust::whole())
        };
        assert!(changes(&mut w, &dumped).iter().all(|c| c.key != key), "shared in the dump");
        // A session's own server listening again on its own port: held
        // outside until the keeper sees the session's socket alone there,
        // then its own.
        let mine = w.inet_sock(AF_INET, sa("127.0.0.1:3000"), DAEMON_NS, 997);
        bound(&mut w, mine, 1, 6, 997);
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:3000")), 0);
        freed_sock(&mut w, mine);
        let mine = w.inet_sock(AF_INET, sa("127.0.0.1:3000"), DAEMON_NS, 998);
        bound(&mut w, mine, 1, 6, 998);
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:3000")), -1, "pending");
        let k3000 = listen_key(DAEMON_NS, 6, sa("127.0.0.1:0").ip(), 3000);
        let promoted = changes(&mut w, &[(k3000, 0x52, 998)]);
        let c = promoted.iter().find(|c| c.key == k3000).expect("promoted");
        assert_eq!(c.to, Some(listen_value(0x52, 998)));
        w.m.insert(fds().netlisten, &k3000, &c.to.unwrap());
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:3000")), 0, "its own again");
        // The developer joining a pending entry before the keeper's pass: never
        // promoted, whatever an older dump shows.
        freed_sock(&mut w, mine);
        let mine = w.inet_sock(AF_INET, sa("127.0.0.1:3000"), DAEMON_NS, 999);
        bound(&mut w, mine, 1, 6, 999);
        w.caller_out();
        let dev = w.inet_sock(AF_INET, sa("127.0.0.1:3000"), DAEMON_NS, 1000);
        bound(&mut w, dev, 1, 6, 1000);
        session(&mut w, 0x52, NetKind::InstallScript);
        assert!(changes(&mut w, &[(k3000, 0x52, 999)]).iter().all(|c| c.key != k3000), "joined: not pending");
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:3000")), -1);
    }

    /// A pending key joined by the same session's second socket stays pending,
    /// and the keeper makes it the session's when its dump shows both; another
    /// session's join makes it shared. While the table has lost a bind or a
    /// listen, a session's fresh entry is written pending, held outside, since
    /// the key may be one whose entry was lost; the developer's as it is.
    #[test]
    fn a_pending_key_is_its_sessions_alone_and_a_lossy_table_holds_fresh_keys_outside() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x52, NetKind::InstallScript);
        let tcp = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 1080);
        let first = w.inet_sock(AF_INET, sa("127.0.0.1:3001"), DAEMON_NS, 1081);
        bound(&mut w, first, 1, 6, 1081);
        freed_sock(&mut w, first);
        let a = w.inet_sock(AF_INET, sa("127.0.0.1:3001"), DAEMON_NS, 1082);
        bound(&mut w, a, 1, 6, 1082);
        let b = w.inet_sock(AF_INET, sa("127.0.0.1:3001"), DAEMON_NS, 1083);
        bound(&mut w, b, 1, 6, 1083);
        let key = listen_key(DAEMON_NS, 6, sa("127.0.0.1:0").ip(), 3001);
        let v = w.m.lookup(fds().netlisten, &key).unwrap();
        assert!(listen_pending(&v) && u64::from_le_bytes(v[..8].try_into().unwrap()) == 0x52, "its own second socket: still pending");
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:3001")), -1, "held outside meanwhile");
        assert_eq!(net_records(&mut w).last().map(|r| (r.0, r.1)), Some((Verdict::Refused, Class::OwnPending)), "and said to be its own to know");
        let current = vec![(key.to_vec(), v.clone())];
        let changes = crate::outside::netrun::settle(DAEMON_NS, &[(key, 0x52, 1082), (key, 0x52, 1083)], &current, &Default::default(), &crate::outside::netrun::Trust::whole());
        let c = changes.iter().find(|c| c.key == key).expect("promoted");
        w.m.insert(fds().netlisten, &key, &c.to.unwrap());
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:3001")), 0, "its own");
        // Another session's join of a pending key: shared.
        freed_sock(&mut w, a);
        freed_sock(&mut w, b);
        let c1 = w.inet_sock(AF_INET, sa("127.0.0.1:3001"), DAEMON_NS, 1084);
        bound(&mut w, c1, 1, 6, 1084);
        session(&mut w, 0x53, NetKind::InstallScript);
        let other = w.inet_sock(AF_INET, sa("127.0.0.1:3001"), DAEMON_NS, 1085);
        bound(&mut w, other, 1, 6, 1085);
        let v = w.m.lookup(fds().netlisten, &key).unwrap();
        assert!(!listen_pending(&v) && u64::from_le_bytes(v[..8].try_into().unwrap()) == 0, "another session's: shared");
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:3001")), -1);
        assert_eq!(net_records(&mut w).last().map(|r| r.1), Some(Class::Listener), "no longer its own to know");
        // A table that has lost a bind: a session's fresh key held outside.
        w.m.insert(fds().netstate, &LOST_LISTENERS.to_le_bytes(), &1u64.to_le_bytes());
        session(&mut w, 0x52, NetKind::InstallScript);
        let fresh = w.inet_sock(AF_INET, sa("127.0.0.1:3002"), DAEMON_NS, 1086);
        bound(&mut w, fresh, 1, 6, 1086);
        let v = w.m.lookup(fds().netlisten, &listen_key(DAEMON_NS, 6, sa("127.0.0.1:0").ip(), 3002)).unwrap();
        assert!(listen_pending(&v), "a session's fresh key while the table has lost one: pending");
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:3002")), -1);
        w.caller_out();
        let dev = w.inet_sock(AF_INET, sa("127.0.0.1:3003"), DAEMON_NS, 1087);
        bound(&mut w, dev, 1, 6, 1087);
        assert_eq!(w.m.lookup(fds().netlisten, &listen_key(DAEMON_NS, 6, sa("127.0.0.1:0").ip(), 3003)), Some(listen_value(0, 1087).to_vec()), "the developer's as it is");
    }

    /// `0.0.0.0` from a socket bound to an address of this machine's reaches
    /// that address; another namespace's loopback by who holds its port, none
    /// known judged as one outside the session; a socket of another type
    /// judged as reaching a listener outside the session; a listener a window
    /// holds before its session's cgroup is made held outside; R-028's port
    /// left to R-028 only while its programs run.
    #[test]
    fn this_machines_other_ways_in_are_judged_by_their_holders() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        w.local(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
        w.port(22);
        listening(&mut w, DAEMON_NS, 6, sa("192.0.2.7:9091"), 0, 1);
        listening(&mut w, DAEMON_NS, 6, sa("0.0.0.0:22"), 0, 2);
        listening(&mut w, OTHER_NS, 6, sa("127.0.0.1:7071"), 0x52, 3);
        session(&mut w, 0x52, NetKind::InstallScript);
        let bound_src = w.inet_sock(AF_INET, sa("192.0.2.7:0"), DAEMON_NS, 960);
        let sk = sk_of(&mut w, bound_src);
        w.m.put_u16(sk + net_nums().sk_protocol as u64, 6);
        assert_eq!(connect(&mut w, bound_src, sa("0.0.0.0:9091")), -1, "0.0.0.0 from a bound source reaches that address");
        let other = sock(&mut w, AF_INET, 1, 6, OTHER_NS, 961);
        assert_eq!(connect(&mut w, other, sa("127.0.0.1:8080")), -1, "another namespace's loopback, its port held by none known");
        assert_eq!(connect(&mut w, other, sa("127.0.0.1:7071")), 0, "its own listener there");
        let seq = sock(&mut w, AF_INET, 5, 132, DAEMON_NS, 962);
        assert_eq!(connect(&mut w, seq, sa("127.0.0.1:5000")), -1, "another type to this machine");
        let tcp = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 963);
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:22")), -1, "R-028's port judged while its programs do not run");
        let mut s = World::new();
        profiles(&mut s, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE | FLAG_SIGNIN);
        s.port(22);
        listening(&mut s, DAEMON_NS, 6, sa("0.0.0.0:22"), 0, 2);
        session(&mut s, 0x52, NetKind::InstallScript);
        let tcp = sock(&mut s, AF_INET, 1, 6, DAEMON_NS, 964);
        assert_eq!(connect(&mut s, tcp, sa("127.0.0.1:22")), 0, "left to R-028 while it runs");
        // A window's process with no cgroup yet binds: held outside.
        let mut win = World::new();
        win.window_in(4242, 500, 0, 1, 0);
        let l = win.inet_sock(AF_INET, sa("127.0.0.1:6061"), DAEMON_NS, 965);
        bound(&mut win, l, 1, 6, 965);
        let v = win.m.lookup(fds().netlisten, &listen_key(DAEMON_NS, 6, sa("127.0.0.1:0").ip(), 6061)).unwrap();
        assert_eq!(u64::from_le_bytes(v[..8].try_into().unwrap()), 0);
    }

    /// A send's cached verdict is the process's by its exec as well, so a root
    /// that executed since, and was moved into a stricter session, is judged
    /// afresh within the second.
    #[test]
    fn a_cached_verdict_does_not_outlive_its_exec() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x51, NetKind::ClaudeCode);
        let udp = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 430);
        assert_eq!(sendto(&mut w, udp, sa("198.51.100.66:9999")), 0);
        let _ = w.records();
        let t = w.current_task();
        w.m.put_u64(t + net_nums().task_exec_id as u64, 1);
        session(&mut w, 0x52, NetKind::CargoBuild);
        assert_eq!(sendto(&mut w, udp, sa("198.51.100.66:9999")), -1, "the root executed and moved: judged afresh");
    }

    /// A send on `s` to `a` carrying one control message of `level` and
    /// `kind`, or with no address where `a` is none.
    fn send_with_control(w: &mut World, s: u64, a: Option<SocketAddr>, level: u32, kind: u32) -> i64 {
        let (k, n) = (kernel().off, net_nums());
        let msg = w.m.alloc(64);
        if let Some(a) = a {
            let fam = if a.is_ipv4() { AF_INET } else { AF_INET6 } as u16;
            let (at, len) = addr(w, Some(a), fam);
            w.m.put_u64(msg + k.msg_name as u64, at);
            w.m.put_u32(msg + k.msg_namelen as u64, len as u32);
        }
        let ctl = w.m.alloc(64);
        w.m.put_u64(ctl, 24);
        w.m.put_u32(ctl + 8, level);
        w.m.put_u32(ctl + 12, kind);
        w.m.put_u64(msg + n.msg_control as u64, ctl);
        w.m.put_u64(msg + n.msg_controllen as u64, 24);
        let ctx = w.args(&[s, msg, 100]);
        w.run(Prog::NetSend, ctx)
    }

    /// A source route, by socket option or by a send's control message, sends
    /// to a first hop the judges never read, so a session's is refused under
    /// R-023 while the layer judges: IPv4's options and IPv6's routing
    /// headers; any other option or control message left as it is, before
    /// whose it is; the developer's own never.
    #[test]
    fn a_sessions_source_route_is_refused() {
        let opt = |w: &mut World, s: u64, level: u64, name: u64| {
            let ctx = w.args(&[s, level, name]);
            w.run(Prog::NetOpt, ctx)
        };
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        admit(&mut w, sa(LISTED).ip(), List::Npm, 60_000_000_000);
        let udp = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 970);
        assert_eq!(opt(&mut w, udp, 0, 4), 0, "the developer's own IP_OPTIONS");
        assert_eq!(send_with_control(&mut w, udp, Some(sa(LISTED)), 0, 7), 0, "and IP_RETOPTS");
        session(&mut w, 0x52, NetKind::InstallScript);
        for (level, name) in [(0u64, 4u64), (41, 57), (41, 5), (41, 6)] {
            assert_eq!(opt(&mut w, udp, level, name), -1, "level {level}, option {name}");
        }
        assert!(net_records(&mut w).iter().all(|r| r.1 == Class::SourceRoute && r.0 == Verdict::Refused));
        let asks = *w.cgroup_asks.borrow();
        assert_eq!(opt(&mut w, udp, 1, 2), 0, "SO_REUSEADDR");
        assert_eq!(opt(&mut w, udp, 0, 8), 0, "IP_PKTINFO");
        assert_eq!(*w.cgroup_asks.borrow(), asks, "another option, before whose it is");
        assert_eq!(send_with_control(&mut w, udp, Some(sa(LISTED)), 0, 7), -1, "IP_RETOPTS with a listed address");
        assert_eq!(send_with_control(&mut w, udp, None, 41, 57), -1, "an IPv6 routing header on a connected socket's send");
        assert_eq!(send_with_control(&mut w, udp, Some(sa(LISTED)), 0, 8), 0, "IP_PKTINFO with a listed address");
        let asks = *w.cgroup_asks.borrow();
        assert_eq!(send_with_control(&mut w, udp, None, 1, 1), 0, "SCM_RIGHTS-like, no address");
        assert_eq!(*w.cgroup_asks.borrow(), asks, "before whose it is");
        let r = net_records(&mut w);
        assert_eq!(r.iter().filter(|x| x.1 == Class::SourceRoute).count(), 2);
    }

    /// A session's SCTP socket refused where its profile refuses other
    /// destinations, since no association it could make would ever be let
    /// through; an agent's made untold, with nothing recorded yet, since its
    /// associations are [`association`]'s to judge, by their own address;
    /// TCP's untouched. It is judged after its making by the protocol it
    /// holds, since protocol 0 takes its type's first, SCTP's for
    /// `SOCK_SEQPACKET` once SCTP's module is loaded (`inet_create`); the
    /// kernel's own socket never.
    #[test]
    fn an_sctp_socket_is_judged_as_another_destination_at_its_making() {
        let make = |w: &mut World, family: i32, kind: u16, asked: u64, holds: u16, kern: u64| {
            let s = sock(w, family, kind, holds, DAEMON_NS, 1020);
            let ctx = w.args(&[s, family as u64, u64::from(kind), asked, kern]);
            w.run(Prog::NetSock, ctx)
        };
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        assert_eq!(make(&mut w, AF_INET, 1, 132, 132, 0), 0, "the developer's own");
        session(&mut w, 0x52, NetKind::InstallScript);
        assert_eq!(make(&mut w, AF_INET, 1, 132, 132, 0), -1);
        assert_eq!(make(&mut w, AF_INET6, 5, 132, 132, 0), -1);
        assert_eq!(make(&mut w, AF_INET, 5, 0, 132, 0), -1, "SOCK_SEQPACKET with protocol 0, made SCTP's");
        assert_eq!(make(&mut w, AF_INET6, 5, 0, 132, 0), -1);
        let asks = *w.cgroup_asks.borrow();
        assert_eq!(make(&mut w, AF_INET, 1, 0, 6, 0), 0, "TCP");
        assert_eq!(make(&mut w, AF_INET, 5, 0, 132, 1), 0, "the kernel's own");
        assert_eq!(*w.cgroup_asks.borrow(), asks, "before whose it is");
        let r = net_records(&mut w);
        assert_eq!(r.len(), 4);
        let mut a = World::new();
        profiles(&mut a, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut a, 0x51, NetKind::ClaudeCode);
        assert_eq!(make(&mut a, AF_INET, 1, 132, 132, 0), 0, "an agent's, let through unrecorded: its associations are judged on their own");
        assert_eq!(net_records(&mut a).len(), 0);
    }

    /// A raw IP socket and a packet socket, a receive-only one among them, are
    /// told once for each session at their making and refused to none, a
    /// script's among them. Everything ordinary work makes is let through
    /// untold: `ping`'s ICMP sockets, raw ones too, TCP, UDP, and the netlink
    /// socket `ip` opens, which is raw by type; so is the developer's own.
    #[test]
    fn a_raw_or_packet_socket_is_told_once_for_each_session_and_no_other_is() {
        const DGRAM: u16 = 2;
        const RAW: u16 = SOCK_RAW as u16;
        const NETLINK: i32 = 16;
        let make = |w: &mut World, family: i32, kind: u16, holds: u16| {
            let s = sock(w, family, kind, holds, DAEMON_NS, 1020);
            let ctx = w.args(&[s, family as u64, u64::from(kind), u64::from(holds), 0]);
            w.run(Prog::NetSock, ctx)
        };
        for (first, family, kind) in [(NetKind::ClaudeCode, AF_PACKET, RAW), (NetKind::InstallScript, AF_PACKET, DGRAM), (NetKind::ClaudeCode, AF_INET, RAW), (NetKind::InstallScript, AF_INET6, RAW)] {
            let mut w = World::new();
            profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
            assert_eq!(make(&mut w, family, kind, 0), 0, "the developer's own");
            session(&mut w, 0x52, first);
            for (family, kind, holds) in [(AF_INET, DGRAM, 1), (AF_INET6, DGRAM, 58), (AF_INET, RAW, 1), (AF_INET6, RAW, 58), (AF_INET, 1, 6), (AF_INET, DGRAM, 17), (NETLINK, RAW, 0), (1, 1, 0)] {
                assert_eq!(make(&mut w, family, kind, holds), 0, "family {family}, type {kind}");
            }
            assert_eq!(net_records(&mut w).len(), 0);
            assert_eq!(make(&mut w, family, kind, 6), 0, "{first:?}: let through");
            assert_eq!(make(&mut w, family, kind, 17), 0);
            assert_eq!(make(&mut w, AF_PACKET, RAW, 0), 0);
            let r = net_records(&mut w);
            assert_eq!(r.iter().map(|x| (x.0, x.1)).collect::<Vec<_>>(), vec![(Verdict::Told, Class::RawSocket)], "{first:?}: once");
            session(&mut w, 0x53, first);
            assert_eq!(make(&mut w, AF_PACKET, RAW, 0), 0);
            assert_eq!(net_records(&mut w).len(), 1, "another session");
        }
        let mut off = World::new();
        profiles(&mut off, &Switches { network: policy::net::Switch::Off, ..Switches::default() }, 0);
        session(&mut off, 0x52, NetKind::ClaudeCode);
        assert_eq!(make(&mut off, AF_PACKET, RAW, 0), 0);
        assert_eq!(net_records(&mut off).len(), 0, "the layer off");
    }

    /// An SCTP association given an address, at `security_sctp_bind_connect`,
    /// judged as another destination, with the address read for the record and
    /// the told map's key: an agent's first association to an address told,
    /// with that address in the record; a second to a different address told
    /// again; a repeat of the first not retold; `SCTP_SOCKOPT_CONNECTX` given
    /// two addresses packed in one buffer tells both, not the first alone,
    /// each on its own; a v6 address before a v4 one in the same buffer tells
    /// the v4 one by its own bytes, not the v6 one's left over;
    /// `SCTP_SOCKOPT_BINDX_ADD`'s addresses are the session's own local ones,
    /// not told at all; `SCTP_SET_PEER_PRIMARY_ADDR`'s own address is local
    /// too and is also not told, the ASCONF chunk it sends going to the
    /// association's own peer, already judged; a script's refused, its own
    /// socket already refused when it was made so this never runs for one in
    /// practice, but the program fails closed on its own, before it reads any
    /// address; the developer's own untouched.
    #[test]
    fn an_sctp_associations_own_address_is_judged_as_another_destination() {
        // `security_sctp_bind_connect`'s `sk` is `struct sock *` itself, not
        // the `struct socket *` `sock()` gives for the other hooks.
        let sk_of = |w: &mut World, sock: u64| u64::from_le_bytes(w.m.read(sock + kernel().off.socket_sk as u64, 8).try_into().unwrap());
        let assoc = |w: &mut World, s: u64, optname: u64, a: SocketAddr| {
            let fam = if a.is_ipv4() { AF_INET } else { AF_INET6 } as u16;
            let (at, len) = addr(w, Some(a), fam);
            let ctx = w.args(&[s, optname, at, len]);
            w.run(Prog::NetAssoc, ctx)
        };
        let connectx = |w: &mut World, s: u64, addrs: &[SocketAddr]| {
            let (at, len) = multi_addr(w, addrs);
            let ctx = w.args(&[s, SCTP_SOCKOPT_CONNECTX, at, len]);
            w.run(Prog::NetAssoc, ctx)
        };
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        let dev_sock = sock(&mut w, AF_INET, 5, 132, DAEMON_NS, 1060);
        let dev = sk_of(&mut w, dev_sock);
        assert_eq!(assoc(&mut w, dev, SCTP_SENDMSG_CONNECT, sa(LISTED)), 0, "the developer's own");
        assert_eq!(net_records(&mut w).len(), 0);
        session(&mut w, 0x53, NetKind::ClaudeCode);
        let agent_sock = sock(&mut w, AF_INET, 5, 132, DAEMON_NS, 1061);
        let agent = sk_of(&mut w, agent_sock);
        assert_eq!(assoc(&mut w, agent, SCTP_SENDMSG_CONNECT, sa(LISTED)), 0, "an agent's first association, told");
        let agent6_sock = sock(&mut w, AF_INET6, 5, 132, DAEMON_NS, 1062);
        let agent6 = sk_of(&mut w, agent6_sock);
        let second: SocketAddr = "[2001:db8::66]:443".parse().unwrap();
        assert_eq!(assoc(&mut w, agent6, SCTP_SENDMSG_CONNECT, second), 0, "a second, to a different address, told again");
        assert_eq!(assoc(&mut w, agent, SCTP_SENDMSG_CONNECT, sa(LISTED)), 0, "the first address again, not retold");
        let r = net_records(&mut w);
        assert_eq!(r.len(), 2, "{r:?}");
        assert!(r.iter().all(|x| x.0 == Verdict::Told && x.1 == Class::Other));
        assert_eq!(r[0].2, sa(LISTED).ip());
        assert_eq!(r[1].2, second.ip());
        // `SCTP_SOCKOPT_CONNECTX` given a silent address and a real one in the
        // same call tells both, not the first alone.
        let third: SocketAddr = "203.0.113.67:443".parse().unwrap();
        let connectx_sock = sock(&mut w, AF_INET, 5, 132, DAEMON_NS, 1064);
        let connectx_sk = sk_of(&mut w, connectx_sock);
        assert_eq!(connectx(&mut w, connectx_sk, &[sa(UNLISTED), third]), 0, "two addresses in one call, both told");
        let r = net_records(&mut w);
        assert_eq!(r.len(), 2, "{r:?}");
        assert_eq!((r[0].2, r[1].2), (sa(UNLISTED).ip(), third.ip()));
        // A v6 address before a v4 one in the same buffer must not leave the
        // v6 address's bytes in the v4 one's record: were the v4 branch to
        // overwrite only its own address's last eight bytes, the first eight,
        // zero for a lone v4 address, would keep the v6 address's own there
        // instead.
        let mixed_sock = sock(&mut w, AF_INET, 5, 132, DAEMON_NS, 1066);
        let mixed_sk = sk_of(&mut w, mixed_sock);
        let v6_first: SocketAddr = "[2001:db8::77]:443".parse().unwrap();
        let v4_second: SocketAddr = "203.0.113.68:443".parse().unwrap();
        assert_eq!(connectx(&mut w, mixed_sk, &[v6_first, v4_second]), 0, "a v6 address before a v4 one in one call, both told");
        let r = net_records(&mut w);
        assert_eq!(r.len(), 2, "{r:?}");
        assert_eq!((r[0].2, r[1].2), (v6_first.ip(), v4_second.ip()), "the v4 address named correctly, not with the v6 address's bytes still in it");
        // `SCTP_SOCKOPT_BINDX_ADD` gives the session's own local addresses,
        // never a destination: nothing told, whatever it names.
        let bindx_sock = sock(&mut w, AF_INET, 5, 132, DAEMON_NS, 1065);
        let bindx_sk = sk_of(&mut w, bindx_sock);
        assert_eq!(assoc(&mut w, bindx_sk, SCTP_SOCKOPT_BINDX_ADD as u64, sa(LISTED)), 0, "a local address, let through untold");
        assert_eq!(net_records(&mut w).len(), 0);
        // `SCTP_SET_PEER_PRIMARY_ADDR`'s own address is a local one too
        // (confirmed against `sctp_setsockopt_peer_primary_addr`'s own kernel
        // comment, "the enclosed address must be one of the association's
        // locally bound addresses", read at v6.8), and the ASCONF chunk it
        // sends goes to the association's own peer, already judged when the
        // association was made, so it is let through untold like the other
        // local ones, not judged as another destination.
        let peerprim_sock = sock(&mut w, AF_INET, 5, 132, DAEMON_NS, 1067);
        let peerprim_sk = sk_of(&mut w, peerprim_sock);
        let fourth: SocketAddr = "203.0.113.69:443".parse().unwrap();
        assert_eq!(assoc(&mut w, peerprim_sk, SCTP_SET_PEER_PRIMARY_ADDR as u64, fourth), 0, "a local address, let through untold");
        assert_eq!(net_records(&mut w).len(), 0);
        // Confirmed on a live kernel in a real ASCONF exchange: the peer's own
        // kernel calls this hook again, processing the ASCONF chunk on
        // arrival, SCTP_PARAM_SET_PRIMARY, naming the same address again from
        // the receiving end; also not a new destination, so also let through
        // untold.
        let peer_side_sock = sock(&mut w, AF_INET, 5, 132, DAEMON_NS, 1068);
        let peer_side_sk = sk_of(&mut w, peer_side_sock);
        let fifth: SocketAddr = "203.0.113.70:443".parse().unwrap();
        assert_eq!(assoc(&mut w, peer_side_sk, SCTP_PARAM_SET_PRIMARY as u64, fifth), 0, "the same address from the other end, let through untold too");
        assert_eq!(net_records(&mut w).len(), 0);
        let mut s = World::new();
        profiles(&mut s, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut s, 0x54, NetKind::InstallScript);
        let script_sock = sock(&mut s, AF_INET, 5, 132, DAEMON_NS, 1063);
        let script = sk_of(&mut s, script_sock);
        assert_eq!(assoc(&mut s, script, SCTP_SENDMSG_CONNECT, sa(LISTED)), -1, "the program itself fails closed too, though a script's socket is already refused");
        assert_eq!(net_records(&mut s), vec![(Verdict::Refused, Class::Other, "0.0.0.0".parse().unwrap(), 0)], "refused by the profile alone, before any address is read");
    }

    /// A send on `s` to `a`, or with no address where `a` is none, carrying
    /// `cmsgs`, each a control message's level, type and data, laid out as
    /// the kernel's copy of them is.
    fn send_with_cmsgs(w: &mut World, s: u64, a: Option<SocketAddr>, cmsgs: &[(i32, i32, &[u8])]) -> i64 {
        let (k, n) = (kernel().off, net_nums());
        let msg = w.m.alloc(64);
        if let Some(a) = a {
            let fam = if a.is_ipv4() { AF_INET } else { AF_INET6 } as u16;
            let (at, len) = addr(w, Some(a), fam);
            w.m.put_u64(msg + k.msg_name as u64, at);
            w.m.put_u32(msg + k.msg_namelen as u64, len as u32);
        }
        let room = |d: &[u8]| (16 + d.len() as u64 + 7) & !7;
        let total: u64 = cmsgs.iter().map(|c| room(c.2)).sum();
        let ctl = w.m.alloc(total as usize);
        let mut at = ctl;
        for (level, kind, data) in cmsgs {
            w.m.put_u64(at, 16 + data.len() as u64);
            w.m.put_u32(at + 8, *level as u32);
            w.m.put_u32(at + 12, *kind as u32);
            if !data.is_empty() {
                w.m.write(at + 16, data);
            }
            at += room(data);
        }
        w.m.put_u64(msg + n.msg_control as u64, ctl);
        w.m.put_u64(msg + n.msg_controllen as u64, total);
        let ctx = w.args(&[s, msg, 100]);
        w.run(Prog::NetSend, ctx)
    }

    /// The kernel reads every control message of a send, passing over levels
    /// it does not know, so a message past those the program reads may set a
    /// source route: a session's send where another still fits after the last
    /// one read is refused as one, closed, as is one whose messages cannot be
    /// read; eight of a level the kernel skips pass.
    #[test]
    fn a_source_route_past_the_messages_read_is_refused() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        admit(&mut w, sa(LISTED).ip(), List::Npm, 60_000_000_000);
        session(&mut w, 0x52, NetKind::InstallScript);
        let skipped: &[u8] = &[0; 8];
        let eight: Vec<(i32, i32, &[u8])> = (0..CMSGS).map(|_| (0x1234, 1, skipped)).collect();
        let udp = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 980);
        assert_eq!(send_with_cmsgs(&mut w, udp, Some(sa(LISTED)), &eight), 0, "eight messages the kernel skips");
        let mut nine = eight.clone();
        nine.push((SOL_IP, IP_RETOPTS, &[0; 8]));
        let udp = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 981);
        assert_eq!(send_with_cmsgs(&mut w, udp, Some(sa(LISTED)), &nine), -1, "IP_RETOPTS ninth");
        let mut nine6 = eight.clone();
        nine6.push((SOL_IPV6, IPV6_RTHDR, &[0; 24]));
        let udp = sock(&mut w, AF_INET6, 2, 17, DAEMON_NS, 982);
        assert_eq!(send_with_cmsgs(&mut w, udp, None, &nine6), -1, "a routing header ninth, with no address");
        let mut ninth_skipped = eight.clone();
        ninth_skipped.push((0x1234, 1, skipped));
        let udp = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 983);
        assert_eq!(send_with_cmsgs(&mut w, udp, Some(sa(LISTED)), &ninth_skipped), -1, "a ninth of any level, not read");
        // Messages the program cannot read.
        let udp = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 984);
        let msg = w.m.alloc(64);
        let (at, len) = addr(&mut w, Some(sa(LISTED)), AF_INET as u16);
        w.m.put_u64(msg + kernel().off.msg_name as u64, at);
        w.m.put_u32(msg + kernel().off.msg_namelen as u64, len as u32);
        w.m.put_u64(msg + net_nums().msg_control as u64, 0x7_dead_0000);
        w.m.put_u64(msg + net_nums().msg_controllen as u64, 32);
        let ctx = w.args(&[udp, msg, 100]);
        assert_eq!(w.run(Prog::NetSend, ctx), -1, "unreadable messages");
        let r = net_records(&mut w);
        assert_eq!(r.iter().filter(|x| x.1 == Class::SourceRoute && x.0 == Verdict::Refused).count(), 4, "{r:?}");
        assert_eq!(r.len(), 4, "the eight skipped passed untold");
    }

    /// An unspecified destination's verdict rests on no socket state nor any
    /// message of the send's, since the port's summary decides it: a datagram
    /// send carrying `IP_PKTINFO` or a mapped `IPV6_PKTINFO`, a socket bound
    /// to a multicast address, one tied to a device, a stream send carrying
    /// messages TCP never reads, each refused at a port the developer holds
    /// on any address and let through at one no one holds.
    #[test]
    fn an_unspecified_destinations_verdict_rests_on_no_socket_state() {
        const PKTINFO: i32 = 8;
        const PKTINFO6: i32 = 50;
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        w.local(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
        listening(&mut w, DAEMON_NS, 17, sa("192.0.2.7:9091"), 0, 9091);
        listening(&mut w, DAEMON_NS, 6, sa("127.0.0.1:5432"), 0, 5432);
        session(&mut w, 0x52, NetKind::InstallScript);
        let pktinfo = [0u32.to_le_bytes(), [192, 0, 2, 99], [0; 4]].concat();
        let pktinfo6 = [&Ipv4Addr::new(192, 0, 2, 99).to_ipv6_mapped().octets()[..], &0u32.to_le_bytes()].concat();
        let udp = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 1030);
        assert_eq!(sendto(&mut w, udp, sa("0.0.0.0:9091")), -1, "a plain send");
        assert_eq!(send_with_cmsgs(&mut w, udp, Some(sa("0.0.0.0:9091")), &[(SOL_IP, PKTINFO, &pktinfo)]), -1, "IP_PKTINFO naming another source");
        let udp6 = sock(&mut w, AF_INET6, 2, 17, DAEMON_NS, 1031);
        assert_eq!(send_with_cmsgs(&mut w, udp6, Some(sa("[::ffff:0.0.0.0]:9091")), &[(SOL_IPV6, PKTINFO6, &pktinfo6)]), -1, "a mapped IPV6_PKTINFO");
        assert_eq!(sendto(&mut w, udp6, sa("[::]:9091")), -1, "::");
        let multi = sock_at(&mut w, AF_INET, "224.0.0.1:5000", 2, 17, 1033);
        assert_eq!(sendto(&mut w, multi, sa("0.0.0.0:9091")), -1, "bound to a multicast address");
        let tcp = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 1034);
        assert_eq!(send_with_cmsgs(&mut w, tcp, Some(sa("0.0.0.0:5432")), &[(SOL_IP, PKTINFO, &pktinfo)]), -1, "a fast open send carrying IP_PKTINFO");
        for (s, a) in [(udp, "0.0.0.0:9094"), (udp6, "[::]:9094"), (multi, "0.0.0.0:9094")] {
            assert_eq!(sendto(&mut w, s, sa(a)), 0, "{a}: none holds it");
        }
        assert_eq!(connect(&mut w, tcp, sa("0.0.0.0:5433")), 0, "none holds it");
        let r = net_records(&mut w);
        assert!(r.iter().all(|x| x.0 == Verdict::Refused && x.1 == Class::Listener), "{r:?}");
        // Never cached: a port the developer binds within the second is
        // refused at once.
        assert!(w.m.maps[&fds().netcache].entries.is_empty(), "nothing cached");
        w.caller_out();
        let dev = w.inet_sock(AF_INET, sa("192.0.2.7:9094"), DAEMON_NS, 1035);
        bound(&mut w, dev, 2, 17, 1035);
        session(&mut w, 0x52, NetKind::InstallScript);
        assert_eq!(sendto(&mut w, udp, sa("0.0.0.0:9094")), -1, "the developer's, bound within the second");
    }

    /// A socket of `family`, `kind` and `proto` bound to `local`, made as
    /// `World::inet_sock` makes one, its type and protocol set.
    fn sock_at(w: &mut World, family: i32, local: &str, kind: u16, proto: u16, cookie: u64) -> u64 {
        let s = w.inet_sock(family, sa(local), DAEMON_NS, cookie);
        let sk = sk_of(w, s);
        w.m.put_u16(s + kernel().off.socket_type as u64, kind);
        w.m.put_u16(sk + net_nums().sk_protocol as u64, proto);
        w.m.put_u16(sk + net_nums().sk_type as u64, kind);
        s
    }

    /// Another destination's send is cached though it names no address the
    /// judge read, so a raw socket's second send within the second is not
    /// judged afresh; a datagram socket of another protocol than UDP's,
    /// UDP-Lite's, to this machine is judged as reaching a listener outside
    /// the session, since UDP's table never holds its listeners, and an echo
    /// socket's as reaching none, the kernel answering it.
    #[test]
    fn another_destinations_sends_are_cached_and_other_datagrams_judged_apart() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        listening(&mut w, DAEMON_NS, 17, sa("127.0.0.1:9100"), 0, 9100);
        session(&mut w, 0x52, NetKind::InstallScript);
        let raw = sock(&mut w, AF_INET, 3, 255, DAEMON_NS, 1110);
        assert_eq!(sendto(&mut w, raw, sa("203.0.113.66:0")), -1);
        let asks = *w.cgroup_asks.borrow();
        assert_eq!(sendto(&mut w, raw, sa("203.0.113.66:0")), -1, "refused from the cache");
        assert_eq!(*w.cgroup_asks.borrow(), asks, "not judged afresh");
        let lite = sock(&mut w, AF_INET, 2, 136, DAEMON_NS, 1111);
        assert_eq!(sendto(&mut w, lite, sa("127.0.0.1:9101")), -1, "UDP-Lite to this machine: a listener outside");
        let echo = sock(&mut w, AF_INET, 2, 1, DAEMON_NS, 1112);
        assert_eq!(sendto(&mut w, echo, sa("127.0.0.1:9100")), 0, "an echo socket, whose port is its own id: the kernel answers");
    }

    /// An unspecified destination is judged by the strictest holder of its
    /// port on any address of this machine, whatever the socket's state, since
    /// where the kernel sends it rests on that state, which a session sets and
    /// may change after the hook: an IPv6 socket bound to the mapped loopback
    /// connecting to `::`, which the kernel sends to 127.0.0.1
    /// (`tcp_v6_connect`); its UDP twin (`udpv6_sendmsg`); `0.0.0.0` to a port
    /// the developer holds on another address alone; a session's own listener
    /// on the wildcard reached by both forms; a port no one holds left to the
    /// kernel.
    #[test]
    fn an_unspecified_destination_is_judged_by_its_ports_strictest_holder() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        w.local(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
        w.caller_out();
        for (addr, kind, proto, cookie) in [("127.0.0.1:8080", 1, 6, 1100), ("127.0.0.1:8081", 2, 17, 1101), ("192.0.2.7:9095", 1, 6, 1102)] {
            let dev = w.inet_sock(AF_INET, sa(addr), DAEMON_NS, cookie);
            bound(&mut w, dev, kind, proto, cookie);
        }
        session(&mut w, 0x52, NetKind::InstallScript);
        let tcp6 = sock_at(&mut w, AF_INET6, "[::ffff:127.0.0.1]:0", 1, 6, 1103);
        assert_eq!(connect(&mut w, tcp6, sa("[::]:8080")), -1, "an IPv6 socket bound to the mapped loopback connecting to ::, which reaches 127.0.0.1");
        let udp6 = sock_at(&mut w, AF_INET6, "[::ffff:127.0.0.1]:0", 2, 17, 1104);
        assert_eq!(sendto(&mut w, udp6, sa("[::]:8081")), -1, "its UDP twin");
        let tcp = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 1105);
        assert_eq!(connect(&mut w, tcp, sa("0.0.0.0:9095")), -1, "a port the developer holds on another address alone");
        let own = w.inet_sock(AF_INET, sa("0.0.0.0:3005"), DAEMON_NS, 1106);
        bound(&mut w, own, 1, 6, 1106);
        assert_eq!(connect(&mut w, tcp, sa("0.0.0.0:3005")), 0, "its own");
        assert_eq!(connect(&mut w, tcp6, sa("[::]:3005")), 0, "its own by ::");
        assert_eq!(connect(&mut w, tcp, sa("0.0.0.0:3006")), 0, "none holds it: the kernel's to refuse");
        let r = net_records(&mut w);
        assert!(r.iter().filter(|x| x.0 == Verdict::Refused).all(|x| x.1 == Class::Listener), "{r:?}");
    }

    /// A listen made through MPTCP, as Go's listeners are from 1.24 on, never
    /// calls `inet_listen`: `mptcp_listen` listens on its first subflow, a TCP
    /// sock with a kernel socket of its own, by `__inet_listen_sk`, and every
    /// TCP listen, MPTCP's and the plain one, passes
    /// `inet_csk_listen_start(sk)`. Kept on that exit, given the subflow, the
    /// developer's listener holds its port at once, and a script is refused it
    /// before the keeper's next pass.
    #[test]
    fn a_listen_made_through_mptcp_is_kept_at_once() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        w.caller_out();
        let msk = w.inet_sock(AF_INET, sa("127.0.0.1:8090"), DAEMON_NS, 1200);
        let msk = sk_of(&mut w, msk);
        w.m.put_u16(msk + net_nums().sk_protocol as u64, 262); // IPPROTO_MPTCP
        w.m.put_u16(msk + net_nums().sk_type as u64, 1);
        let subflow = w.inet_sock(AF_INET, sa("127.0.0.1:8090"), DAEMON_NS, 1201);
        let ssk = sk_of(&mut w, subflow);
        w.m.put_u16(ssk + net_nums().sk_protocol as u64, 6);
        w.m.put_u16(ssk + net_nums().sk_type as u64, 1);
        w.m.put_u64(ssk + net_nums().sk_cookie as u64, 1201);
        let ctx = w.args(&[ssk, 0]);
        w.run(Prog::NetListen, ctx);
        let key = listen_key(DAEMON_NS, 6, sa("127.0.0.1:0").ip(), 8090);
        assert_eq!(w.m.lookup(fds().netlisten, &key), Some(listen_value(0, 1201).to_vec()), "the subflow's listen kept, held outside");
        session(&mut w, 0x53, NetKind::InstallScript);
        let tcp = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 1202);
        assert_eq!(connect(&mut w, tcp, sa("127.0.0.1:8090")), -1, "a script refused the developer's MPTCP listener at once");
        assert_eq!(connect(&mut w, tcp, sa("0.0.0.0:8090")), -1, "and by 0.0.0.0");
        // An MPTCP sock's own protocol is not TCP's: given it, nothing kept.
        let other = w.inet_sock(AF_INET, sa("127.0.0.1:8091"), DAEMON_NS, 1203);
        let osk = sk_of(&mut w, other);
        w.m.put_u16(osk + net_nums().sk_protocol as u64, 262);
        w.m.put_u16(osk + net_nums().sk_type as u64, 1);
        let ctx = w.args(&[osk, 0]);
        w.run(Prog::NetListen, ctx);
        assert_eq!(w.m.lookup(fds().netlisten, &listen_key(DAEMON_NS, 6, sa("127.0.0.1:0").ip(), 8091)), None, "only a TCP sock holds a TCP port");
    }

    /// The keeper's pass on the port summary, as `reseed` makes it: `now`,
    /// the summary as read, `table`, the listeners table as the pass left
    /// it, the changes made on the world's own map, so a bind run between
    /// the reads and the writes meets them as the kernel's would.
    fn keeper_ports(w: &mut World, now: &[(Vec<u8>, Vec<u8>)], table: &[(Vec<u8>, Vec<u8>)], whole: bool) {
        use crate::outside::netrun::{BPF_EXIST, BPF_NOEXIST, apply_port_changes, port_changes, summarise};
        let changes = port_changes(now, &summarise(table), whole);
        let fd = fds().netports;
        let w = std::cell::RefCell::new(w);
        apply_port_changes(
            &changes,
            |k| w.borrow_mut().m.lookup(fd, k),
            |k, to, flags| {
                let mut w = w.borrow_mut();
                let there = w.m.lookup(fd, k).is_some();
                match to {
                    Some(_) if flags == BPF_NOEXIST && there => Err(libc::EEXIST),
                    Some(_) if flags == BPF_EXIST && !there => Err(libc::ENOENT),
                    Some(h) => {
                        w.m.insert(fd, k, &h.to_le_bytes());
                        Ok(())
                    }
                    None if w.m.remove(fd, k) => Ok(()),
                    None => Err(libc::ENOENT),
                }
            },
        );
    }

    /// The keeper reads the port summary before the table, and a bind whose
    /// merge finds the word it would write changes nothing a comparison can
    /// see. So no port is taken away or made a session's in the pass that
    /// decides it: a pass that would loosen a port first writes a word judged
    /// as held outside, and only a later pass, finding that word still there,
    /// loosens it; any bind meanwhile has written none over it, which the
    /// later pass sees.
    #[test]
    fn a_bind_during_the_keepers_pass_is_never_lost_from_the_summary() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        w.local(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
        let key = |at: &str, p: u16| listen_key(DAEMON_NS, 6, sa(at).ip(), p);
        let now = |w: &mut World, ports: &[u16]| -> Vec<(Vec<u8>, Vec<u8>)> {
            ports.iter().filter_map(|p| { let k = key("127.0.0.1:0", *p)[..PORT_KEY].to_vec(); w.m.lookup(fds().netports, &k).map(|v| (k, v)) }).collect()
        };
        session(&mut w, 0x57, NetKind::InstallScript);
        let script = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 1500);
        let reach = |w: &mut World, p: u16| -> i64 {
            session(w, 0x57, NetKind::InstallScript);
            connect(w, script, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), p))
        };
        // A port taken away: the developer's server was down, its entry
        // gone from the table the pass read, its summary none; it binds
        // again after the table was read, a merge that writes nothing.
        w.m.insert(fds().netports, &key("127.0.0.1:0", 7500)[..PORT_KEY], &0u64.to_le_bytes());
        let read = now(&mut w, &[7500]);
        w.caller_out();
        let dev = w.inet_sock(AF_INET, sa("127.0.0.1:7500"), DAEMON_NS, 1501);
        bound(&mut w, dev, 1, 6, 1501);
        keeper_ports(&mut w, &read, &[], true);
        assert_eq!(reach(&mut w, 7500), -1, "the developer's bind during the pass still holds its port");
        let read = now(&mut w, &[7500]);
        keeper_ports(&mut w, &read, &[(key("127.0.0.1:0", 7500).to_vec(), listen_value(0, 1501).to_vec())], true);
        assert_eq!(reach(&mut w, 7500), -1, "and on the next pass, its entry read");
        // A port made a session's: its entry promoted this pass, the
        // summary none; the developer binds the port on another address
        // after the table was read, a merge of none into none.
        w.m.insert(fds().netports, &key("127.0.0.1:0", 7501)[..PORT_KEY], &0u64.to_le_bytes());
        let read = now(&mut w, &[7501]);
        w.caller_out();
        let dev2 = w.inet_sock(AF_INET, sa("192.0.2.7:7501"), DAEMON_NS, 1502);
        bound(&mut w, dev2, 1, 6, 1502);
        let promoted = [(key("127.0.0.1:0", 7501).to_vec(), listen_value(0x57, 1503).to_vec())];
        keeper_ports(&mut w, &read, &promoted, true);
        assert_eq!(reach(&mut w, 7501), -1, "not the session's while the developer's bind stands");
        // With nothing between, a later pass makes it the session's; a bind
        // between that pass's read and its write is seen, and stops it.
        w.m.insert(fds().netports, &key("127.0.0.1:0", 7502)[..PORT_KEY], &0u64.to_le_bytes());
        let alone = [(key("127.0.0.1:0", 7502).to_vec(), listen_value(0x57, 1504).to_vec())];
        let read = now(&mut w, &[7502]);
        keeper_ports(&mut w, &read, &alone, true);
        assert_eq!(reach(&mut w, 7502), -1, "proposed: still held outside");
        let read = now(&mut w, &[7502]);
        keeper_ports(&mut w, &read, &alone, false);
        assert_eq!(reach(&mut w, 7502), -1, "a pass that saw part of the sockets loosens nothing");
        let read = now(&mut w, &[7502]);
        keeper_ports(&mut w, &read, &alone, true);
        assert_eq!(reach(&mut w, 7502), 0, "the session's own, a pass later");
        w.m.insert(fds().netports, &key("127.0.0.1:0", 7503)[..PORT_KEY], &0u64.to_le_bytes());
        let both = [(key("127.0.0.1:0", 7503).to_vec(), listen_value(0x57, 1505).to_vec())];
        let read = now(&mut w, &[7503]);
        keeper_ports(&mut w, &read, &both, true);
        let read = now(&mut w, &[7503]);
        w.caller_out();
        let dev3 = w.inet_sock(AF_INET, sa("192.0.2.7:7503"), DAEMON_NS, 1506);
        bound(&mut w, dev3, 1, 6, 1506);
        keeper_ports(&mut w, &read, &both, true);
        assert_eq!(reach(&mut w, 7503), -1, "a bind after the later pass's read stops the promotion");
        // A port no socket holds is taken away a pass after it is retired,
        // unless a bind meets it between.
        let read = now(&mut w, &[7502]);
        keeper_ports(&mut w, &read, &[], true);
        assert_eq!(reach(&mut w, 7502), -1, "retired: held outside for a pass");
        let read = now(&mut w, &[7502]);
        keeper_ports(&mut w, &read, &[], true);
        assert_eq!(reach(&mut w, 7502), 0, "taken away: no socket holds it, the kernel's to refuse");
        w.m.insert(fds().netports, &key("127.0.0.1:0", 7504)[..PORT_KEY], &0x57u64.to_le_bytes());
        let read = now(&mut w, &[7504]);
        keeper_ports(&mut w, &read, &[], true);
        let read = now(&mut w, &[7504]);
        w.caller_out();
        let dev4 = w.inet_sock(AF_INET, sa("127.0.0.1:7504"), DAEMON_NS, 1507);
        bound(&mut w, dev4, 1, 6, 1507);
        keeper_ports(&mut w, &read, &[], true);
        assert_eq!(reach(&mut w, 7504), -1, "a bind meeting a retired port holds it outside, never taken away");
    }

    /// The port summary is merged from the entry as the bind left it, never
    /// the binder's own word: a session's second socket at its own pending
    /// key, or a session's socket joining another's entry, leaves the entry
    /// held outside, and where the summary lacks the port it is written held
    /// outside too, never the session's.
    #[test]
    fn the_summary_is_merged_from_the_entry_as_the_bind_left_it() {
        let mut w = World::new();
        let port = |w: &mut World, p: u16| w.m.lookup(fds().netports, &listen_key(DAEMON_NS, 6, sa("127.0.0.1:0").ip(), p)[..PORT_KEY]);
        // A pending entry of the session's, its summary missing.
        let key = listen_key(DAEMON_NS, 6, sa("127.0.0.1:0").ip(), 7400);
        let mut v = listen_value(0x55, 1400);
        v[16..24].copy_from_slice(&LISTEN_PENDING.to_le_bytes());
        w.m.insert(fds().netlisten, &key, &v);
        let cg = w.cgroup(1, 0x55, None);
        w.caller_in(cg);
        let second = w.inet_sock(AF_INET, sa("127.0.0.1:7400"), DAEMON_NS, 1401);
        bound(&mut w, second, 1, 6, 1401);
        assert!(listen_pending(&w.m.lookup(fds().netlisten, &key).unwrap()), "still pending");
        assert_eq!(port(&mut w, 7400), Some(0u64.to_le_bytes().to_vec()), "its summary held outside, as the entry is");
        // Another session's entry, shared by this one's socket.
        w.m.insert(fds().netlisten, &listen_key(DAEMON_NS, 6, sa("127.0.0.1:0").ip(), 7401), &listen_value(0x56, 1402));
        let joining = w.inet_sock(AF_INET, sa("127.0.0.1:7401"), DAEMON_NS, 1403);
        bound(&mut w, joining, 1, 6, 1403);
        assert_eq!(w.m.lookup(fds().netlisten, &listen_key(DAEMON_NS, 6, sa("127.0.0.1:0").ip(), 7401)), Some(listen_value(0, 1402).to_vec()), "shared, held outside");
        assert_eq!(port(&mut w, 7401), Some(0u64.to_le_bytes().to_vec()), "its summary held outside, as the entry is");
        // Its own fresh key: its own.
        let fresh = w.inet_sock(AF_INET, sa("127.0.0.1:7402"), DAEMON_NS, 1404);
        bound(&mut w, fresh, 1, 6, 1404);
        assert_eq!(port(&mut w, 7402), Some(0x55u64.to_le_bytes().to_vec()), "a fresh key's summary its own");
    }

    /// In another namespace the table holds only what was bound there while
    /// the programs ran, and the keeper never brings it to a dump, so a
    /// developer's listener there may have no entry. A session's own bind of
    /// the port on another address there makes no unspecified destination its
    /// own: `0.0.0.0` and `::` there are judged as reaching a listener outside
    /// the session, closed, as another namespace's loopback with no entry is;
    /// and no summary is kept for that namespace at all.
    #[test]
    fn another_namespaces_unspecified_destination_is_never_a_sessions_own() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x54, NetKind::InstallScript);
        // The developer's listener on 127.0.0.1:7300 there, bound before
        // the maps were made: no entry. The session's own on ::1 and on
        // 10.0.0.5, the same port.
        let own6 = w.inet_sock(AF_INET6, sa("[::1]:7300"), OTHER_NS, 1300);
        bound(&mut w, own6, 1, 6, 1300);
        let own4 = w.inet_sock(AF_INET, sa("10.0.0.5:7300"), OTHER_NS, 1301);
        bound(&mut w, own4, 2, 17, 1301);
        assert_eq!(w.m.lookup(fds().netlisten, &listen_key(OTHER_NS, 6, sa("[::1]:0").ip(), 7300)), Some(listen_value(0x54, 1300).to_vec()), "its entry kept");
        assert_eq!(w.m.lookup(fds().netports, &listen_key(OTHER_NS, 6, sa("[::1]:0").ip(), 7300)[..PORT_KEY]), None, "no summary for another namespace");
        let tcp = sock(&mut w, AF_INET, 1, 6, OTHER_NS, 1302);
        assert_eq!(connect(&mut w, tcp, sa("0.0.0.0:7300")), -1, "0.0.0.0 there reaches the developer's listener on its loopback");
        let tcp6 = sock(&mut w, AF_INET6, 1, 6, OTHER_NS, 1303);
        assert_eq!(connect(&mut w, tcp6, sa("[::]:7300")), -1, "and ::");
        assert_eq!(connect(&mut w, tcp6, sa("[::ffff:0.0.0.0]:7300")), -1, "and the mapped form");
        let udp = sock(&mut w, AF_INET, 2, 17, OTHER_NS, 1304);
        assert_eq!(sendto(&mut w, udp, sa("0.0.0.0:7300")), -1, "and a UDP send to 0.0.0.0");
        assert_eq!(connect(&mut w, tcp6, sa("[::1]:7300")), 0, "its own listener by its own address");
        let r = net_records(&mut w);
        assert!(r.iter().filter(|x| x.0 == Verdict::Refused).all(|x| x.1 == Class::Listener) && r.iter().filter(|x| x.0 == Verdict::Refused).count() == 4, "{r:?}");
    }

    /// A session's own listen on an address beyond loopback, read from the
    /// socket as the exposed program reads one.
    fn own_listen(w: &mut World, family: i32, local: &str, cookie: u64) -> i64 {
        let s = sock_at(w, family, local, SOCK_STREAM as u16, IPPROTO_TCP as u16, cookie);
        let ctx = w.args(&[s, 128]);
        w.run(Prog::NetOwnListen, ctx)
    }

    /// A session's own listen beyond loopback takes the profile's own verdict
    /// for a listen, loopback and a mapped loopback judged nothing whatever
    /// the profile, told once for each session and address, a refusal never
    /// deduplicated and each counted for the tripwire; a caller outside every
    /// session and a datagram socket are not this program's (the exposed and
    /// listen programs', and `holds`'s own).
    #[test]
    fn a_sessions_own_listen_beyond_loopback_takes_the_profiles_verdict() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        assert_eq!(own_listen(&mut w, AF_INET, "0.0.0.0:8080", 900), 0, "outside every session");
        assert!(w.records().is_empty());
        session(&mut w, 0x60, NetKind::ClaudeCode);
        assert_eq!(own_listen(&mut w, AF_INET, "127.0.0.1:8081", 901), 0, "loopback, judged nothing");
        assert!(w.records().is_empty());
        assert_eq!(own_listen(&mut w, AF_INET6, "[::1]:8082", 902), 0, "and ::1");
        assert!(w.records().is_empty());
        assert_eq!(own_listen(&mut w, AF_INET6, "[::ffff:127.0.0.1]:8083", 903), 0, "and a mapped loopback");
        assert!(w.records().is_empty());
        assert_eq!(own_listen(&mut w, AF_INET, "0.0.0.0:8080", 904), 0, "an agent is told");
        assert_eq!(net_records(&mut w), vec![(Verdict::Told, Class::OwnListen, sa("0.0.0.0:8080").ip(), 8080)]);
        assert_eq!(own_listen(&mut w, AF_INET, "0.0.0.0:8080", 905), 0);
        assert!(w.records().is_empty(), "told once for each session and address");
        let mut w2 = World::new();
        profiles(&mut w2, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w2, 0x61, NetKind::InstallScript);
        assert_eq!(own_listen(&mut w2, AF_INET, "127.0.0.1:9000", 906), 0, "a script's own, loopback, judged nothing");
        assert!(w2.records().is_empty());
        assert_eq!(own_listen(&mut w2, AF_INET, "203.0.113.5:9000", 907), -1, "a script refused");
        assert_eq!(net_records(&mut w2), vec![(Verdict::Refused, Class::OwnListen, sa("203.0.113.5:9000").ip(), 9000)]);
        assert_eq!(own_listen(&mut w2, AF_INET, "203.0.113.5:9000", 907), -1, "never deduplicated");
        assert_eq!(net_records(&mut w2), vec![(Verdict::Refused, Class::OwnListen, sa("203.0.113.5:9000").ip(), 9000)], "recorded again, not deduplicated");
        assert_eq!(count_of(&mut w2, 0x61), 2, "each refusal counted");
        let udp = sock_at(&mut w2, AF_INET, "203.0.113.6:9001", 2, 17, 908);
        let ctx = w2.args(&[udp, 128]);
        assert_eq!(w2.run(Prog::NetOwnListen, ctx), 0, "a datagram socket is not this program's");
        assert!(w2.records().is_empty());
    }

    /// A socket of `family`, `kind` and `proto`, already connected to
    /// `peer` (its own peer, as `getpeername` would read it), with its
    /// cookie.
    fn connected(w: &mut World, family: i32, kind: u16, proto: u16, peer: SocketAddr, cookie: u64) -> u64 {
        let s = sock(w, family, kind, proto, DAEMON_NS, cookie);
        let sk = sk_of(w, s);
        w.m.write(sk + net_nums().skc_dport as u64, &peer.port().to_be_bytes());
        match peer.ip() {
            IpAddr::V4(v4) => w.m.write(sk + net_nums().skc_daddr as u64, &v4.octets()),
            IpAddr::V6(v6) => w.m.write(sk + net_nums().skc_v6_daddr as u64, &v6.octets()),
        }
        w.m.write(sk + net_nums().skc_state as u64, &[TCP_ESTABLISHED as u8]);
        s
    }

    /// `security_file_receive`'s own program, on a fake file standing for `s`.
    fn received(w: &mut World, s: u64) -> i64 {
        let file = w.file_of(s);
        let ctx = w.args(&[file]);
        w.run(Prog::NetRecv, ctx)
    }

    /// A connected TCP or UDP socket received over a Unix socket or taken with
    /// `pidfd_getfd`, both of which pass `security_file_receive` first, is
    /// judged as a connection the receiving session makes, by the lists and
    /// the profile's own verdict for any other destination; a socket not yet
    /// connected, not the Internet's, or not `SOCK_STREAM` or
    /// `SOCK_DGRAM`, is not this program's; any verdict already cached
    /// for the socket's cookie is dropped.
    #[test]
    fn a_connected_socket_received_is_judged_as_a_connection_the_receiving_session_makes() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        admit(&mut w, sa(LISTED).ip(), List::Npm, 60_000_000_000);
        let unconnected = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 960);
        assert_eq!(received(&mut w, unconnected), 0, "outside every session, and never connected");
        assert!(w.records().is_empty());
        session(&mut w, 0x65, NetKind::ClaudeCode);
        assert_eq!(received(&mut w, unconnected), 0, "a socket never connected is not this program's");
        assert!(w.records().is_empty());
        let raw = sock(&mut w, AF_INET, 3, 6, DAEMON_NS, 961);
        assert_eq!(received(&mut w, raw), 0, "a raw socket's own peer is not read here");
        assert!(w.records().is_empty());
        let listed = connected(&mut w, AF_INET, 1, 6, sa(LISTED), 962);
        assert_eq!(received(&mut w, listed), 0, "listed: untold");
        assert!(w.records().is_empty());
        let unlisted = connected(&mut w, AF_INET, 1, 6, sa(UNLISTED), 963);
        assert_eq!(received(&mut w, unlisted), 0, "an agent is told");
        assert_eq!(net_records(&mut w), vec![(Verdict::Told, Class::Other, sa(UNLISTED).ip(), 443)]);
        assert!(w.m.lookup(fds().netrecvd, &963u64.to_le_bytes()).is_some(), "marked as received, for judge's own netsend");
        // MPTCP's own main socket carries the real peer the same way
        // TCP's does (`mptcp_copy_inaddrs`).
        let mptcp = connected(&mut w, AF_INET, 1, IPPROTO_MPTCP as u16, sa(UNLISTED), 9631);
        assert_eq!(received(&mut w, mptcp), 0, "an MPTCP socket's own peer is read the same way");
        assert_eq!(net_records(&mut w), vec![(Verdict::Told, Class::Other, sa(UNLISTED).ip(), 443)]);
        // UDP-Lite and an echo socket, connected the same way UDP is.
        let udplite = connected(&mut w, AF_INET, 2, IPPROTO_UDPLITE as u16, sa(UNLISTED), 9632);
        assert_eq!(received(&mut w, udplite), 0, "a UDP-Lite socket's own peer is read the same way");
        assert_eq!(net_records(&mut w), vec![(Verdict::Told, Class::Other, sa(UNLISTED).ip(), 443)]);
        let ping = connected(&mut w, AF_INET, 2, IPPROTO_ICMP as u16, sa(UNLISTED), 9633);
        assert_eq!(received(&mut w, ping), 0, "an echo socket's own peer is read the same way");
        assert_eq!(net_records(&mut w), vec![(Verdict::Told, Class::Other, sa(UNLISTED).ip(), 443)]);
        // A peer's port of 0 is never, on its own, a socket that has not
        // connected: `connect(2)` never refuses it as a destination, so
        // it is read by the socket's own state, not by the port alone.
        let port0 = connected(&mut w, AF_INET, 2, 17, SocketAddr::new(sa(UNLISTED).ip(), 0), 9634);
        assert_eq!(received(&mut w, port0), 0, "a socket connected to port 0 is still judged");
        assert_eq!(net_records(&mut w), vec![(Verdict::Told, Class::Other, sa(UNLISTED).ip(), 0)]);
        // Any verdict already cached for the socket's cookie, the
        // sender's own, is dropped.
        w.m.insert(fds().netcache, &962u64.to_le_bytes(), &[0u8; CACHE_SIZE]);
        assert!(w.m.lookup(fds().netcache, &962u64.to_le_bytes()).is_some(), "a stale entry planted");
        assert_eq!(received(&mut w, listed), 0);
        assert!(w.m.lookup(fds().netcache, &962u64.to_le_bytes()).is_none(), "dropped on receipt");
        let mut w2 = World::new();
        profiles(&mut w2, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        admit(&mut w2, sa(LISTED).ip(), List::Npm, 60_000_000_000);
        session(&mut w2, 0x66, NetKind::InstallScript);
        let listed2 = connected(&mut w2, AF_INET, 1, 6, sa(LISTED), 964);
        assert_eq!(received(&mut w2, listed2), 0, "npm's registry, admitted");
        let unlisted2 = connected(&mut w2, AF_INET6, 2, 17, "[::ffff:203.0.113.66]:443".parse().unwrap(), 965);
        assert_eq!(received(&mut w2, unlisted2), -1, "a script refused, a mapped address read as its IPv4 one");
        assert_eq!(net_records(&mut w2), vec![(Verdict::Refused, Class::Other, sa(UNLISTED).ip(), 443)]);
        assert_eq!(count_of(&mut w2, 0x66), 1, "counted for the tripwire");
    }

    /// A socket handed in unconnected, then connected (or reconnected) by
    /// whoever still holds it after handing it over, is never itself a fresh
    /// connection the receiving session's own `netconn` sees; its later
    /// no-address send would otherwise go unjudged, `judge`'s own
    /// shortcut assuming a send with no address always goes where its
    /// connection was judged to. A socket `received` has ever marked is
    /// judged there instead, by its current peer, exactly as a fresh
    /// connection would be; a socket never received keeps the shortcut,
    /// unchanged.
    #[test]
    fn a_no_address_send_on_a_received_socket_is_judged_by_its_current_peer() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x67, NetKind::InstallScript);
        let marked = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 970);
        assert_eq!(received(&mut w, marked), 0, "unconnected: nothing to judge yet");
        assert!(w.records().is_empty());
        assert!(w.m.lookup(fds().netrecvd, &970u64.to_le_bytes()).is_some(), "marked all the same");
        // The sender, outside every session, connects it after handing
        // it over: this session's own netconn never sees it.
        let unlisted_v4 = match sa(UNLISTED).ip() {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => unreachable!("UNLISTED is an IPv4 address"),
        };
        let sk = sk_of(&mut w, marked);
        w.m.write(sk + net_nums().skc_dport as u64, &443u16.to_be_bytes());
        w.m.write(sk + net_nums().skc_daddr as u64, &unlisted_v4.octets());
        w.m.write(sk + net_nums().skc_state as u64, &[TCP_ESTABLISHED as u8]);
        assert_eq!(send(&mut w, marked, None, AF_INET as u16), -1, "the script's own no-address send is refused, read by its current peer");
        assert_eq!(net_records(&mut w), vec![(Verdict::Refused, Class::Other, sa(UNLISTED).ip(), 443)]);
        // A second no-address send within the second reads from the
        // cache `judge`'s own "read" label just filled, never marked
        // afresh, and never taking the lock again.
        assert_eq!(send(&mut w, marked, None, AF_INET as u16), -1, "cached, not re-derived");
        assert_eq!(count_of(&mut w, 0x67), 2, "each refusal counted all the same");
        // A socket never received keeps the shortcut: connected the
        // same way, with no mark, its own no-address send goes through
        // unjudged.
        let unmarked = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 971);
        let usk = sk_of(&mut w, unmarked);
        w.m.write(usk + net_nums().skc_dport as u64, &443u16.to_be_bytes());
        w.m.write(usk + net_nums().skc_daddr as u64, &unlisted_v4.octets());
        w.m.write(usk + net_nums().skc_state as u64, &[TCP_ESTABLISHED as u8]);
        assert_eq!(send(&mut w, unmarked, None, AF_INET as u16), 0, "never received, never re-derived: the shortcut stands");
        assert!(w.records().is_empty());
    }

    /// A script that gives a marked socket's send any address at all,
    /// admitted or not, is judged all the same: TCP and MPTCP never read an
    /// address given on an already-connected socket, so were the socket's
    /// current peer read only where the send gave no address, such a send
    /// would go unjudged. A send on a marked, connected TCP or MPTCP socket
    /// is judged by its current peer, the address given or not.
    #[test]
    fn a_tcp_send_with_an_address_on_a_received_socket_is_still_judged_by_its_current_peer() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        admit(&mut w, sa(LISTED).ip(), List::Npm, 60_000_000_000);
        session(&mut w, 0x68, NetKind::InstallScript);
        let marked = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 980);
        assert_eq!(received(&mut w, marked), 0, "unconnected: nothing to judge yet");
        let unlisted_v4 = match sa(UNLISTED).ip() {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => unreachable!("UNLISTED is an IPv4 address"),
        };
        let sk = sk_of(&mut w, marked);
        w.m.write(sk + net_nums().skc_dport as u64, &443u16.to_be_bytes());
        w.m.write(sk + net_nums().skc_daddr as u64, &unlisted_v4.octets());
        w.m.write(sk + net_nums().skc_state as u64, &[TCP_ESTABLISHED as u8]);
        // TCP ignores `sendto`'s own address on an already-connected
        // socket (`man 2 send`): an admitted address given here is never
        // where the bytes actually go, which only the socket's own state
        // says, so the given address, however favourable, does not spare
        // it a refusal.
        assert_eq!(send(&mut w, marked, Some(sa(LISTED)), AF_INET as u16), -1, "given an admitted address, judged by its real, unlisted peer regardless");
        assert_eq!(net_records(&mut w), vec![(Verdict::Refused, Class::Other, sa(UNLISTED).ip(), 443)]);
    }

    /// A marked socket's current peer does not stand for every protocol,
    /// whatever address is given: `udp_sendmsg` and `ping_v4_sendmsg`
    /// (confirmed at v6.8) send to the address given whenever one is,
    /// connected or not, reading the socket's own connected peer only where
    /// none is given at all; an unconnected one's own send with no address
    /// is the kernel's own `EDESTADDRREQ` to refuse outright. Since
    /// `received` marks a socket before `who` runs, a session marking its
    /// own socket, a `socketpair` or a `pidfd_getfd` of its own, would
    /// otherwise reach a bypass: a marked, unconnected UDP socket's own
    /// `sendto`, given a real address, would read its peer instead,
    /// `0.0.0.0:0`, judged as this machine's own loopback with no listener
    /// there, allowed and unrecorded. `marked`'s own branch by protocol and
    /// the socket's state (above) closes it: UDP, UDP-Lite and ping's own
    /// given address stands regardless of the socket's own connected peer,
    /// and an unconnected TCP or MPTCP socket's own fast open send, which
    /// also names its own address, is read the same way.
    #[test]
    fn a_self_marked_sockets_own_given_address_is_still_judged() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x78, NetKind::InstallScript);
        // An unconnected UDP socket, marked by its own session (a
        // `socketpair` or a `pidfd_getfd` of one's own needs no outside
        // holder at all): its own `sendto`, given a real address, is
        // still judged by it, never by its own unconnected, zeroed peer.
        let udp = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 1020);
        assert_eq!(received(&mut w, udp), 0, "self-received, unconnected: nothing to judge yet");
        assert!(w.m.lookup(fds().netrecvd, &1020u64.to_le_bytes()).is_some(), "marked all the same, before who runs");
        assert_eq!(send(&mut w, udp, Some(sa(UNLISTED)), AF_INET as u16), -1, "an unconnected, self-marked UDP socket's own sendto is judged by the address it gives");
        assert_eq!(net_records(&mut w), vec![(Verdict::Refused, Class::Other, sa(UNLISTED).ip(), 443)]);
        // A connected UDP socket, self-marked: `sendto` given a different
        // address is still judged by that given address, never the
        // connected one, since UDP's own `connected` flag is unset for
        // any send an address is given on (confirmed at v6.8).
        let udp2 = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 1021);
        assert_eq!(received(&mut w, udp2), 0);
        let listed_v4 = match sa(LISTED).ip() {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => unreachable!("LISTED is an IPv4 address"),
        };
        let sk2 = sk_of(&mut w, udp2);
        w.m.write(sk2 + net_nums().skc_dport as u64, &443u16.to_be_bytes());
        w.m.write(sk2 + net_nums().skc_daddr as u64, &listed_v4.octets());
        w.m.write(sk2 + net_nums().skc_state as u64, &[TCP_ESTABLISHED as u8]);
        assert_eq!(send(&mut w, udp2, Some(sa(UNLISTED)), AF_INET as u16), -1, "connected to an admitted address, but sendto names an unlisted one: judged by the one given");
        assert_eq!(net_records(&mut w), vec![(Verdict::Refused, Class::Other, sa(UNLISTED).ip(), 443)], "judged by the given address, not the connected, admitted one");
        // An unconnected TCP socket, self-marked: a fast open send,
        // naming its own address, is judged by it, the same as a
        // never-marked socket's own fast open already is.
        let tcp = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 1022);
        assert_eq!(received(&mut w, tcp), 0);
        assert_eq!(send(&mut w, tcp, Some(sa(UNLISTED)), AF_INET as u16), -1, "an unconnected, self-marked TCP socket's own fast open send is judged by the address it gives");
        assert_eq!(net_records(&mut w), vec![(Verdict::Refused, Class::Other, sa(UNLISTED).ip(), 443)], "the fast open send told too");
        // Connected TCP, self-marked: the peer stands regardless, as the
        // earlier test above already shows for a socket received from
        // outside; a session marking its own socket changes nothing of
        // that.
    }

    /// Any non-null, non-empty name is an address given, but for IPv6 UDP or
    /// UDP-Lite's own `AF_UNSPEC`: the kernel reads that as no name at all,
    /// sending to the connected peer instead (`udpv6_sendmsg`, confirmed at
    /// v6.8: `case AF_UNSPEC: msg->msg_name = sin6 = NULL; ...`), so a marked
    /// IPv6 datagram socket's own send with `AF_UNSPEC` must be judged
    /// by its current peer, never allowed outright as `addr_parse`'s
    /// own existing IPv6 `AF_UNSPEC` shortcut, built for a socket never
    /// marked, would otherwise do.
    #[test]
    fn a_marked_ipv6_datagram_sockets_own_af_unspec_send_is_judged_by_its_peer() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x84, NetKind::InstallScript);
        let udp6 = sock(&mut w, AF_INET6, 2, 17, DAEMON_NS, 1040);
        assert_eq!(received(&mut w, udp6), 0, "self-received, unconnected: nothing to judge yet");
        let unlisted6: Ipv6Addr = "2001:db8::66".parse().unwrap();
        let sk = sk_of(&mut w, udp6);
        w.m.write(sk + net_nums().skc_dport as u64, &443u16.to_be_bytes());
        w.m.write(sk + net_nums().skc_v6_daddr as u64, &unlisted6.octets());
        w.m.write(sk + net_nums().skc_state as u64, &[TCP_ESTABLISHED as u8]);
        assert_eq!(send(&mut w, udp6, Some(sa("[2001:db8::10]:443")), AF_UNSPEC as u16), -1, "AF_UNSPEC on a marked IPv6 UDP socket: no address, judged by the real, unlisted peer");
        assert_eq!(net_records(&mut w), vec![(Verdict::Refused, Class::Other, IpAddr::V6(unlisted6), 443)]);
        // UDP-Lite's own v6 send shares `udpv6_sendmsg`, the same way.
        let udplite6 = sock(&mut w, AF_INET6, 2, IPPROTO_UDPLITE as u16, DAEMON_NS, 1041);
        assert_eq!(received(&mut w, udplite6), 0);
        let sk2 = sk_of(&mut w, udplite6);
        w.m.write(sk2 + net_nums().skc_dport as u64, &443u16.to_be_bytes());
        w.m.write(sk2 + net_nums().skc_v6_daddr as u64, &unlisted6.octets());
        w.m.write(sk2 + net_nums().skc_state as u64, &[TCP_ESTABLISHED as u8]);
        assert_eq!(send(&mut w, udplite6, Some(sa("[2001:db8::10]:443")), AF_UNSPEC as u16), -1, "and UDP-Lite's own AF_UNSPEC send");
    }

    /// `judge`'s own IPv6 `AF_UNSPEC` dispatch: L2TP/IPv6 treats a zero
    /// family as a real destination, never the connected peer
    /// (`l2tp_ip6_sendmsg`, confirmed at v6.8 and v7.0: `if
    /// (lsa->l2tp_family && lsa->l2tp_family != AF_INET6)` refuses only a
    /// non-zero, mismatched family, so a zero one still names a real
    /// destination at the same offset `sockaddr_in6`'s own address is
    /// at), so an unmarked L2TP/IPv6 socket's own `AF_UNSPEC` send is
    /// parsed and judged by that real address, the same as any other
    /// IPv6 destination, never by family alone.
    #[test]
    fn an_ipv6_l2tp_sockets_own_af_unspec_send_is_judged_by_its_real_address() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x85, NetKind::InstallScript);
        let l2tp6 = sock(&mut w, AF_INET6, 2, IPPROTO_L2TP as u16, DAEMON_NS, 1050);
        let unlisted6: SocketAddr = "[2001:db8::66]:443".parse().unwrap();
        assert_eq!(
            send(&mut w, l2tp6, Some(unlisted6), AF_UNSPEC as u16),
            -1,
            "family 0 on L2TP/IPv6 shares sockaddr_in6's own layout, so it is parsed as a real address, never the connected peer"
        );
        // The real address reached the record, not a placeholder: the
        // old, generic "another destination" path never parsed one at
        // all.
        assert_eq!(net_records(&mut w), vec![(Verdict::Refused, Class::Other, unlisted6.ip(), 443)]);
        // Control: UDP/IPv6's own `AF_UNSPEC`, unmarked, is unaffected,
        // still read as no address at all (moot: an unconnected socket's
        // own no-address send is the kernel's own `EDESTADDRREQ`
        // regardless).
        let udp6 = sock(&mut w, AF_INET6, 2, 17, DAEMON_NS, 1051);
        assert_eq!(send(&mut w, udp6, Some(unlisted6), AF_UNSPEC as u16), 0, "UDP/IPv6 unaffected: still no address");
    }

    /// TCP, MPTCP, SCTP and ICMPv6 all ignore or refuse a name on an
    /// already-connected socket on their own (`tcp_sendmsg_locked` never
    /// reads `msg_name` once established; a fast open send refuses
    /// `AF_UNSPEC` outright), so an unmarked socket's own send naming an
    /// `AF_UNSPEC` address on any of them must be judged exactly as one
    /// with no address at all: nothing new, no record, whatever the
    /// kernel already decided or itself refuses. Judging it as another
    /// destination instead would be a false refusal: the kernel never reads
    /// this name on these protocols either way.
    #[test]
    fn protocols_the_kernel_itself_ignores_an_af_unspec_name_on_get_no_record() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x86, NetKind::InstallScript);
        let unlisted6: SocketAddr = "[2001:db8::66]:443".parse().unwrap();
        for (kind, proto) in [(1, IPPROTO_TCP), (1, IPPROTO_MPTCP), (1, IPPROTO_SCTP), (2, IPPROTO_ICMPV6)] {
            let s = sock(&mut w, AF_INET6, kind, proto as u16, DAEMON_NS, 1060 + proto as u64);
            assert_eq!(send(&mut w, s, Some(unlisted6), AF_UNSPEC as u16), 0, "protocol {proto}: no address, no record");
            assert!(w.records().is_empty(), "protocol {proto}: no record at all");
        }
    }

    /// A marked socket's own current peer may be port 53, which `judge`'s own
    /// DNS step, unchanged, would mark for the forwarder and allow, trusting a
    /// cgroup rewrite that only ever runs for a session's own fresh
    /// connect or an unconnected datagram's send, never for a send through
    /// a socket already connected before this session ever saw it. Routed
    /// instead as the forwarder being down already is: refused outright
    /// for a profile with no "any" list, as here, and never marked.
    #[test]
    fn a_marked_sockets_peer_at_port_53_is_never_trusted_to_the_forwarders_own_rewrite() {
        let mark = |w: &mut World, cookie: u64| w.m.lookup(fds().dnsmarks, &cookie.to_le_bytes());
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x69, NetKind::InstallScript);
        let marked = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 981);
        assert_eq!(received(&mut w, marked), 0, "unconnected: nothing to judge yet");
        let other = match sa("203.0.113.53:53").ip() {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => unreachable!("an IPv4 address"),
        };
        let sk = sk_of(&mut w, marked);
        w.m.write(sk + net_nums().skc_dport as u64, &53u16.to_be_bytes());
        w.m.write(sk + net_nums().skc_daddr as u64, &other.octets());
        w.m.write(sk + net_nums().skc_state as u64, &[TCP_ESTABLISHED as u8]);
        assert_eq!(send(&mut w, marked, None, AF_INET as u16), -1, "an install script's own DNS list has no \"any\": refused, not marked for a rewrite that will never run");
        assert_eq!(mark(&mut w, 981), None, "never marked: there is no cgroup hook left ahead of this send to redirect by it");
        assert_eq!(net_records(&mut w), vec![(Verdict::Refused, Class::Dns, sa("203.0.113.53:53").ip(), 53)]);
    }

    /// `security_file_receive`'s own second program for an SCTP socket, on a
    /// fake file standing for `s`.
    fn received_sctp(w: &mut World, s: u64) -> i64 {
        let file = w.file_of(s);
        let ctx = w.args(&[file]);
        w.run(Prog::NetRecvSctp, ctx)
    }

    /// An SCTP socket, made elsewhere before this session ever held it,
    /// carries no association `socket_made` ever judged for this session, and
    /// `netassoc` never sees one already made at receipt either, so a
    /// profile that refuses other destinations would otherwise never
    /// refuse a received SCTP socket at all, the one real protection it
    /// relies on, `socket_made`'s own refusal at a fresh socket's making,
    /// skipped entirely by a socket made elsewhere. `netrsctp` gives it
    /// the same refusal at receipt instead.
    #[test]
    fn an_sctp_socket_received_is_refused_the_same_way_its_own_making_already_is() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x76, NetKind::InstallScript);
        let stream = sock(&mut w, AF_INET, 1, 132, DAEMON_NS, 1010);
        assert_eq!(received_sctp(&mut w, stream), -1, "one-to-one, a script's own profile refuses other destinations");
        let seq = sock(&mut w, AF_INET6, 5, 132, DAEMON_NS, 1011);
        assert_eq!(received_sctp(&mut w, seq), -1, "one-to-many, the same");
        let tcp = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 1012);
        assert_eq!(received_sctp(&mut w, tcp), 0, "not SCTP: not this program's");
        let recs = w.records();
        assert_eq!(recs.len(), 2, "only the two SCTP receipts told");
        assert!(recs.iter().all(|e| e.verdict == Verdict::Refused && e.kind == Kind::Net));
        // `F_FAMILY` never set here, so a received SCTP socket's own record
        // carries no address at all, not the all-zero one.
        assert!(recs.iter().all(|e| matches!(e.target, Target::Net { addr: None, .. })), "{recs:?}");
        let mut a = World::new();
        profiles(&mut a, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut a, 0x77, NetKind::ClaudeCode);
        let agent_stream = sock(&mut a, AF_INET, 1, 132, DAEMON_NS, 1013);
        assert_eq!(received_sctp(&mut a, agent_stream), 0, "an agent's own profile does not refuse other destinations");
        // Told, not silently let through, where the profile's own verdict for
        // another destination is Told, since this socket may already carry a
        // real association, unlike a brand new one `socket_made` itself never
        // tells of.
        let recs = a.records();
        assert_eq!(recs.len(), 1, "told once for the agent's own received association");
        assert_eq!((recs[0].verdict, recs[0].kind), (Verdict::Told, Kind::Net));
        assert!(matches!(recs[0].target, Target::Net { addr: None, .. }), "{recs:?}");
        // A second SCTP socket received by the same agent is not told again,
        // deduplicated by the caller, the class and the protocol alone, for
        // the session's whole life, an LRU map's own eviction the only limit
        // on it, never a time window.
        let agent_stream2 = sock(&mut a, AF_INET, 1, 132, DAEMON_NS, 1014);
        assert_eq!(received_sctp(&mut a, agent_stream2), 0);
        assert!(a.records().is_empty(), "told once for the session's whole life, not once a receipt");
    }

    /// A script's or a content session's connection to the system bus or
    /// systemd-resolved's Varlink socket is refused, so their names pass the
    /// forwarder or nowhere; an agent's own is not. A listener of neither
    /// name, and a caller outside every session, are not this program's.
    fn bus_connect(w: &mut World, listener: u64) -> i64 {
        let ctx = w.args(&[0x1, listener, 0x2]);
        w.run(Prog::NetBus, ctx)
    }
    /// The refusals recorded: the verdict and the bound name, a Unix
    /// path as [`by_name`]'s own records are, never `Kind::Net`'s
    /// address-shaped one. `kind` is `Kind::Stream` for a direct
    /// connect, `netbus`'s own, or `Kind::ReceivedUnix` for a received
    /// socket, `netubus`'s and `netbsend`'s, worded apart.
    fn bus_records(w: &mut World, kind: Kind) -> Vec<(Verdict, Vec<u8>)> {
        w.records()
            .into_iter()
            .map(|e| {
                assert_eq!(e.rule, 23);
                assert_eq!(e.kind, kind);
                match e.target {
                    Target::Unix(n) => (e.verdict, n),
                    t => panic!("not a Unix socket's record: {t:?}"),
                }
            })
            .collect()
    }
    #[test]
    fn a_scripts_connection_to_the_system_bus_or_resolveds_varlink_socket_is_refused() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        let bus = w.unix_sock(SYSTEM_BUS, None, 950);
        assert_eq!(bus_connect(&mut w, bus), 0, "outside every session");
        assert!(w.records().is_empty());
        session(&mut w, 0x62, NetKind::InstallScript);
        assert_eq!(bus_connect(&mut w, bus), -1, "a script's own connection to the system bus");
        assert_eq!(bus_records(&mut w, Kind::Stream), vec![(Verdict::Refused, SYSTEM_BUS.to_vec())]);
        let varlink = w.unix_sock(RESOLVE_VARLINK, None, 951);
        assert_eq!(bus_connect(&mut w, varlink), -1, "and to resolved's Varlink socket");
        assert_eq!(bus_records(&mut w, Kind::Stream), vec![(Verdict::Refused, RESOLVE_VARLINK.to_vec())]);
        let other = w.unix_sock(b"/run/some/other.sock", None, 952);
        assert_eq!(bus_connect(&mut w, other), 0, "a listener of neither name is not this program's");
        assert!(w.records().is_empty(), "nothing of the other listener's recorded here");
        let mut w2 = World::new();
        profiles(&mut w2, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w2, 0x63, NetKind::Content);
        let bus2 = w2.unix_sock(SYSTEM_BUS, None, 953);
        assert_eq!(bus_connect(&mut w2, bus2), -1, "a content session's own, refused the same way");
        let mut w3 = World::new();
        profiles(&mut w3, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w3, 0x64, NetKind::ClaudeCode);
        let bus3 = w3.unix_sock(SYSTEM_BUS, None, 954);
        assert_eq!(bus_connect(&mut w3, bus3), 0, "an agent's own is not refused, its names any may ask");
        assert!(w3.records().is_empty(), "untold: not a destination told of here");
    }

    /// A Unix stream socket already connected to the system bus or
    /// systemd-resolved's Varlink socket, handed in over a Unix socket or
    /// taken with `pidfd_getfd` the same way a connected Internet socket is,
    /// is refused to a script's or a content session's own, the same way
    /// `netbus` already refuses a direct connection to either; an
    /// agent's own is not; one connected to neither name is not this
    /// program's.
    #[test]
    fn a_unix_socket_received_already_connected_to_the_bus_is_refused_to_a_script() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x71, NetKind::InstallScript);
        let bus = w.unix_sock(SYSTEM_BUS, None, 990);
        let end = w.unix_sock(b"", None, 991);
        w.unix_peer_of(end, bus);
        let sock = w.socket(end, SOCK_STREAM as u16);
        let file = w.file_of(sock);
        let ctx = w.args(&[file]);
        assert_eq!(w.run(Prog::NetUBus, ctx), -1, "a script receiving a socket already connected to the system bus is refused it");
        assert_eq!(bus_records(&mut w, Kind::ReceivedUnix), vec![(Verdict::Refused, SYSTEM_BUS.to_vec())]);
        let varlink_bus = w.unix_sock(RESOLVE_VARLINK, None, 992);
        let varlink_end = w.unix_sock(b"", None, 993);
        w.unix_peer_of(varlink_end, varlink_bus);
        let varlink_sock = w.socket(varlink_end, SOCK_STREAM as u16);
        let varlink_file = w.file_of(varlink_sock);
        let ctx = w.args(&[varlink_file]);
        assert_eq!(w.run(Prog::NetUBus, ctx), -1, "and resolved's Varlink socket");
        let mut w2 = World::new();
        profiles(&mut w2, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w2, 0x72, NetKind::ClaudeCode);
        let bus2 = w2.unix_sock(SYSTEM_BUS, None, 994);
        let end2 = w2.unix_sock(b"", None, 995);
        w2.unix_peer_of(end2, bus2);
        let sock2 = w2.socket(end2, SOCK_STREAM as u16);
        let file2 = w2.file_of(sock2);
        let ctx2 = w2.args(&[file2]);
        assert_eq!(w2.run(Prog::NetUBus, ctx2), 0, "an agent receiving the same kind of socket is not refused");
        assert!(w2.records().is_empty());
        let mut w3 = World::new();
        profiles(&mut w3, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w3, 0x73, NetKind::InstallScript);
        let other = w3.unix_sock(b"/run/some/other.sock", None, 996);
        let end3 = w3.unix_sock(b"", None, 997);
        w3.unix_peer_of(end3, other);
        let sock3 = w3.socket(end3, SOCK_STREAM as u16);
        let file3 = w3.file_of(sock3);
        let ctx3 = w3.args(&[file3]);
        assert_eq!(w3.run(Prog::NetUBus, ctx3), 0, "connected to neither name: not this program's");
        assert!(w3.records().is_empty());
    }

    /// A Unix stream socket handed in unconnected, then connected to the
    /// system bus by whoever still holds it after handing it over, is never
    /// itself a fresh connection `netbus` sees, the same gap an Internet
    /// socket has. `received_bus` marks it all the same at receipt, connected
    /// or not; `netbsend` reads that mark on its later send, by its
    /// then-current peer, exactly as `received_bus` itself would have refused
    /// it at receipt had it been connected already.
    #[test]
    fn a_unix_socket_received_unconnected_then_connected_to_the_bus_is_refused_on_its_send() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x74, NetKind::InstallScript);
        let end = w.unix_sock(b"", None, 998);
        let sock = w.socket(end, SOCK_STREAM as u16);
        let file = w.file_of(sock);
        let ctx = w.args(&[file]);
        assert_eq!(w.run(Prog::NetUBus, ctx), 0, "unconnected: nothing to judge yet");
        assert!(w.records().is_empty());
        assert!(w.m.lookup(fds().unixrecvd, &998u64.to_le_bytes()).is_some(), "marked all the same");
        // The sender, outside every session, connects it to the bus
        // after handing it over: this session's own netubus never sees
        // it.
        let bus = w.unix_sock(SYSTEM_BUS, None, 999);
        w.unix_peer_of(end, bus);
        let send_ctx = w.args(&[sock]);
        assert_eq!(w.run(Prog::NetUBusSend, send_ctx), -1, "the script's own send on it is refused, read by its now-current peer");
        assert_eq!(bus_records(&mut w, Kind::ReceivedUnix), vec![(Verdict::Refused, SYSTEM_BUS.to_vec())]);
        // A socket never received this way keeps no mark: an ordinary
        // session-made Unix socket's own send is not this program's at
        // all.
        let mut w2 = World::new();
        profiles(&mut w2, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w2, 0x75, NetKind::InstallScript);
        let end2 = w2.unix_sock(b"", None, 1000);
        let bus2 = w2.unix_sock(SYSTEM_BUS, None, 1001);
        w2.unix_peer_of(end2, bus2);
        let sock2 = w2.socket(end2, SOCK_STREAM as u16);
        let ctx2 = w2.args(&[sock2]);
        assert_eq!(w2.run(Prog::NetUBusSend, ctx2), 0, "never received, never marked: this program is not netbus's own job either");
        assert!(w2.records().is_empty());
    }

    /// `netbsend`'s own later re-check, for a socket handed in unconnected
    /// then connected to a named socket only afterwards: the names map is
    /// read by [`Prog::RecvNamed`] and [`Prog::SendNamed`], always on;
    /// `Prog::NetUBus` and `Prog::NetUBusSend` do not read it at all, so
    /// they are confirmed untouched by the same socket.
    #[test]
    fn a_unix_socket_received_unconnected_then_connected_to_a_named_socket_is_refused_on_its_send() {
        const PRIVATE: &[u8] = b"/run/user/1000/systemd/private";
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        w.named(PRIVATE, R_USER_MANAGER, Verdict::Refused);
        session(&mut w, 0x83, NetKind::InstallScript);
        let end = w.unix_sock(b"", None, 1038);
        let sock = w.socket(end, SOCK_STREAM as u16);
        let file = w.file_of(sock);
        let ctx = w.args(&[file]);
        assert_eq!(w.run(Prog::RecvNamed, ctx), 0, "unconnected: nothing to judge yet");
        assert!(w.records().is_empty());
        let private = w.unix_sock(PRIVATE, None, 1039);
        w.unix_peer_of(end, private);
        let send_ctx = w.args(&[sock]);
        assert_eq!(w.run(Prog::SendNamed, send_ctx), -1, "the script's own send on it is refused, read by its now-current peer");
        let recs = w.records();
        assert_eq!(recs.len(), 1);
        assert_eq!((recs[0].rule, recs[0].verdict), (R_USER_MANAGER, Verdict::Refused));
        // `NetUBus` and `NetUBusSend`, the bus/Varlink half alone now,
        // never touch this socket: not the system bus or resolved's own.
        assert_eq!(w.run(Prog::NetUBus, ctx), 0, "the bus half: not its own name");
        assert_eq!(w.run(Prog::NetUBusSend, send_ctx), 0, "nor its own send");
        assert!(w.records().is_empty(), "no second record from the bus half");
    }

    /// A Unix socket already connected to anything else the names map
    /// itself names, handed in the same way one already connected to the
    /// system bus or resolved's Varlink socket is, meets the same rule as a
    /// direct connection: the systemd user manager's own private socket
    /// under R-017, which can start units outside the session, and a
    /// forwarded agent's own socket already named by path under R-007 among
    /// them. Read by [`Prog::RecvNamed`], always on.
    #[test]
    fn a_unix_socket_received_already_connected_to_a_named_socket_is_refused_under_its_own_rule() {
        const PRIVATE: &[u8] = b"/run/user/1000/systemd/private";
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        w.named(PRIVATE, R_USER_MANAGER, Verdict::Refused);
        session(&mut w, 0x79, NetKind::InstallScript);
        let private = w.unix_sock(PRIVATE, None, 1030);
        let end = w.unix_sock(b"", None, 1031);
        w.unix_peer_of(end, private);
        let sock = w.socket(end, SOCK_STREAM as u16);
        let file = w.file_of(sock);
        let ctx = w.args(&[file]);
        assert_eq!(w.run(Prog::RecvNamed, ctx), -1, "a script receiving a socket already connected to the user manager's own private socket is refused it");
        let recs = w.records();
        assert_eq!(recs.len(), 1);
        assert_eq!((recs[0].rule, recs[0].verdict, recs[0].kind), (R_USER_MANAGER, Verdict::Refused, Kind::ReceivedUnix));
        assert_eq!(recs[0].target, Target::Unix(PRIVATE.to_vec()));
        // `NetUBus`, the bus/Varlink half alone now, never touches it.
        assert_eq!(w.run(Prog::NetUBus, ctx), 0, "not the system bus or resolved's own");
        assert!(w.records().is_empty(), "no second record from the bus half");
        // An agent's own is refused the same way: this rule carries no
        // exception for one, unlike the system bus and resolved's
        // Varlink socket's own R-023 gate.
        let mut a = World::new();
        profiles(&mut a, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        a.named(PRIVATE, R_USER_MANAGER, Verdict::Refused);
        session(&mut a, 0x80, NetKind::ClaudeCode);
        let private2 = a.unix_sock(PRIVATE, None, 1032);
        let end2 = a.unix_sock(b"", None, 1033);
        a.unix_peer_of(end2, private2);
        let sock2 = a.socket(end2, SOCK_STREAM as u16);
        let file2 = a.file_of(sock2);
        let ctx2 = a.args(&[file2]);
        assert_eq!(a.run(Prog::RecvNamed, ctx2), -1, "an agent's own receipt of it is refused too");
        // A forwarded agent's own socket, already named by path under
        // R-007, the same way.
        const GPG: &[u8] = b"/run/user/1000/gnupg/S.gpg-agent.ssh";
        let mut g = World::new();
        profiles(&mut g, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        g.named(GPG, R_SSH_AGENT, Verdict::Refused);
        session(&mut g, 0x81, NetKind::InstallScript);
        let gpg = g.unix_sock(GPG, None, 1034);
        let end3 = g.unix_sock(b"", None, 1035);
        g.unix_peer_of(end3, gpg);
        let sock3 = g.socket(end3, SOCK_STREAM as u16);
        let file3 = g.file_of(sock3);
        let ctx3 = g.args(&[file3]);
        assert_eq!(g.run(Prog::RecvNamed, ctx3), -1, "a received socket already connected to a forwarded agent's own path is refused under R-007");
        assert_eq!(g.records()[0].rule, R_SSH_AGENT);
        // Not in the names map at all: not this program's.
        let mut n = World::new();
        profiles(&mut n, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut n, 0x82, NetKind::InstallScript);
        let other = n.unix_sock(b"/run/some/other.sock", None, 1036);
        let end4 = n.unix_sock(b"", None, 1037);
        n.unix_peer_of(end4, other);
        let sock4 = n.socket(end4, SOCK_STREAM as u16);
        let file4 = n.file_of(sock4);
        let ctx4 = n.args(&[file4]);
        assert_eq!(n.run(Prog::RecvNamed, ctx4), 0, "not named at all: connected to neither name nor anything the names map itself names");
        assert!(n.records().is_empty());
    }

    /// Every code class the names table can hold, through both
    /// [`Prog::RecvNamed`] (receipt) and [`Prog::SendNamed`] (the
    /// deferred send-time re-check), with `root_sockets` both on and
    /// off, each record a session's receipt makes actually parsing
    /// (`World::records`, which panics on a record `record::parse`
    /// refuses), not merely existing: a record of verdict 0 for an ordinary
    /// session's receipt of an R_ROOT-told socket would be refused by
    /// `record::parse` outright.
    #[test]
    fn every_names_table_code_class_gives_a_record_that_parses_through_recvnamed_and_sendnamed() {
        const DOCKER: &[u8] = b"/run/docker.sock";
        const ROOTLESS: &[u8] = b"/run/user/1000/docker.sock";
        const PLAIN: &[u8] = b"/run/some/plain.sock";
        let root = crate::outside::reads::SESSION_ROOT_SOCKETS;

        // A socket already connected to `listener` at receipt, judged by
        // `RecvNamed`.
        let received = |w: &mut World, listener: &[u8], cookie: u64| -> i64 {
            let l = w.unix_sock(listener, None, cookie);
            let end = w.unix_sock(b"", None, cookie + 1);
            w.unix_peer_of(end, l);
            let sock = w.socket(end, SOCK_STREAM as u16);
            let file = w.file_of(sock);
            let ctx = w.args(&[file]);
            w.run(Prog::RecvNamed, ctx)
        };
        // The same, but handed in unconnected, connected to `listener`
        // only afterwards, caught on `SendNamed`'s own deferred re-check.
        let sent = |w: &mut World, listener: &[u8], cookie: u64| -> i64 {
            let end = w.unix_sock(b"", None, cookie);
            let sock = w.socket(end, SOCK_STREAM as u16);
            let file = w.file_of(sock);
            let ctx = w.args(&[file]);
            assert_eq!(w.run(Prog::RecvNamed, ctx), 0, "unconnected: nothing to judge yet");
            let l = w.unix_sock(listener, None, cookie + 1);
            w.unix_peer_of(end, l);
            let send_ctx = w.args(&[sock]);
            w.run(Prog::SendNamed, send_ctx)
        };

        // An ordinary refused or told name bypasses `root_flagged`
        // entirely, root_sockets either way: the fallthrough `by_name`
        // itself already reaches directly.
        for root_sockets in [false, true] {
            let mut w = World::new();
            w.root_sockets = root_sockets;
            w.named(PLAIN, R_SSH_AGENT, Verdict::Refused);
            session(&mut w, 0x8_8000 + u64::from(root_sockets), NetKind::InstallScript);
            assert_eq!(received(&mut w, PLAIN, 1_200_000 + u64::from(root_sockets)), -1, "root_sockets {root_sockets}: an ordinary refused name");
            let recs = w.records();
            assert_eq!((recs[0].rule, recs[0].verdict), (R_SSH_AGENT, Verdict::Refused));
        }
        for root_sockets in [false, true] {
            let mut w = World::new();
            w.root_sockets = root_sockets;
            w.named(PLAIN, R_SSH_AGENT, Verdict::Told);
            session(&mut w, 0x8_9000 + u64::from(root_sockets), NetKind::InstallScript);
            assert_eq!(received(&mut w, PLAIN, 1_210_000 + u64::from(root_sockets)), 0, "root_sockets {root_sockets}: an ordinary told name");
            let recs = w.records();
            assert_eq!((recs[0].rule, recs[0].verdict), (R_SSH_AGENT, Verdict::Told));
        }

        // R_ROOT Told, root_sockets off: told exactly as stored,
        // `root_flagged` never even built.
        {
            let mut w = World::new();
            w.root_sockets = false;
            w.named(DOCKER, R_ROOT, Verdict::Told);
            let c = w.cgroup(1, 0x8_9100, None);
            w.caller_in(c);
            w.session(0x8_9100, 0);
            assert_eq!(received(&mut w, DOCKER, 1_220_000), 0, "root_sockets off: told, root_flagged unbuilt");
            let recs = w.records();
            assert_eq!(recs.len(), 1, "one record, correctly parsed");
            assert_eq!((recs[0].rule, recs[0].verdict), (R_ROOT, Verdict::Told));
        }
        // R_ROOT Told, root_sockets on, an ordinary (not flagged)
        // session: still told, by the code `by_name`'s own pattern
        // stores up front, never re-derived from `root_flagged`'s own "not
        // flagged" exit, where a 0 stored would be a verdict `record::parse`
        // refuses.
        {
            let mut w = World::new();
            w.root_sockets = true;
            w.named(DOCKER, R_ROOT, Verdict::Told);
            let c = w.cgroup(1, 0x8_9200, None);
            w.caller_in(c);
            w.session(0x8_9200, 0);
            assert_eq!(received(&mut w, DOCKER, 1_230_000), 0, "root_sockets on, not flagged: told");
            let recs = w.records();
            assert_eq!(recs.len(), 1, "one record, correctly parsed, not a verdict-0 one");
            assert_eq!((recs[0].rule, recs[0].verdict), (R_ROOT, Verdict::Told));
        }
        // R_ROOT Told, root_sockets on, a flagged (exposed) session:
        // refused under R_ROOT.
        {
            let mut w = World::new();
            w.root_sockets = true;
            w.named(DOCKER, R_ROOT, Verdict::Told);
            let c = w.cgroup(1, 0x8_9300, None);
            w.caller_in(c);
            w.session(0x8_9300, root);
            assert_eq!(received(&mut w, DOCKER, 1_240_000), -1, "root_sockets on, flagged: refused");
            let recs = w.records();
            assert_eq!((recs[0].rule, recs[0].verdict), (R_ROOT, Verdict::Refused));
        }
        // R_ROOTLESS Told, root_sockets off: told exactly as stored.
        {
            let mut w = World::new();
            w.root_sockets = false;
            w.named(ROOTLESS, R_ROOTLESS, Verdict::Told);
            let c = w.cgroup(1, 0x8_9400, None);
            w.caller_in(c);
            w.session(0x8_9400, 0);
            assert_eq!(received(&mut w, ROOTLESS, 1_250_000), 0, "root_sockets off: told");
            let recs = w.records();
            assert_eq!(recs.len(), 1);
            assert_eq!((recs[0].rule, recs[0].verdict), (R_ROOTLESS, Verdict::Told));
        }
        // R_ROOTLESS Told, root_sockets on, not flagged: let through untold,
        // as `stream`'s own rootless dispatch already reads it.
        {
            let mut w = World::new();
            w.root_sockets = true;
            w.named(ROOTLESS, R_ROOTLESS, Verdict::Told);
            let c = w.cgroup(1, 0x8_9500, None);
            w.caller_in(c);
            w.session(0x8_9500, 0);
            assert_eq!(received(&mut w, ROOTLESS, 1_260_000), 0, "root_sockets on, not flagged: untold");
            assert!(w.records().is_empty());
        }
        // R_ROOTLESS Told, root_sockets on, flagged: refused under
        // R_USER_MANAGER.
        {
            let mut w = World::new();
            w.root_sockets = true;
            w.named(ROOTLESS, R_ROOTLESS, Verdict::Told);
            let c = w.cgroup(1, 0x8_9600, None);
            w.caller_in(c);
            w.session(0x8_9600, root);
            assert_eq!(received(&mut w, ROOTLESS, 1_270_000), -1, "root_sockets on, flagged: refused");
            let recs = w.records();
            assert_eq!((recs[0].rule, recs[0].verdict), (R_USER_MANAGER, Verdict::Refused));
        }
        // The same R_ROOT and R_ROOTLESS cases again, through
        // `SendNamed`'s own deferred re-check, which shares
        // `root_flagged`'s own call sites with `RecvNamed`.
        {
            let mut w = World::new();
            w.root_sockets = true;
            w.named(DOCKER, R_ROOT, Verdict::Told);
            let c = w.cgroup(1, 0x8_9700, None);
            w.caller_in(c);
            w.session(0x8_9700, 0);
            assert_eq!(sent(&mut w, DOCKER, 1_280_000), 0, "SendNamed, root_sockets on, not flagged: told");
            let recs = w.records();
            assert_eq!(recs.len(), 1, "one record, correctly parsed, not a verdict-0 one");
            assert_eq!((recs[0].rule, recs[0].verdict), (R_ROOT, Verdict::Told));
        }
        {
            let mut w = World::new();
            w.root_sockets = true;
            w.named(ROOTLESS, R_ROOTLESS, Verdict::Told);
            let c = w.cgroup(1, 0x8_9800, None);
            w.caller_in(c);
            w.session(0x8_9800, root);
            assert_eq!(sent(&mut w, ROOTLESS, 1_290_000), -1, "SendNamed, root_sockets on, flagged: refused");
            let recs = w.records();
            assert_eq!((recs[0].rule, recs[0].verdict), (R_USER_MANAGER, Verdict::Refused));
        }
    }

    /// `stream`'s own root-group dispatch, `root_flagged`, runs only with
    /// `root_sockets` on, and so the received programs' does: run
    /// unconditionally, it would refuse a cgroup the sessions map does not
    /// hold at all, `root_flagged`'s own strict case, under R-027 at receipt
    /// even with the switch off, where a direct `stream` connect to the same
    /// socket only tells (never building `root_flagged` there either, by
    /// `stream`'s own `if k.root_sockets` gate).
    #[test]
    fn received_named_root_dispatch_is_gated_on_the_root_sockets_switch_as_streams_is() {
        const DOCKER: &[u8] = b"/run/docker.sock";
        let mut w = World::new();
        w.root_sockets = false;
        w.named(DOCKER, R_ROOT, Verdict::Told);
        let c = w.cgroup(1, 0x8_9900, None);
        w.caller_in(c);
        // No sessions map entry made at all: `root_flagged`'s own
        // strict case, reached only if it is built.
        let l = w.unix_sock(DOCKER, None, 1_310_000);
        let end = w.unix_sock(b"", None, 1_310_001);
        w.unix_peer_of(end, l);
        let sock = w.socket(end, SOCK_STREAM as u16);
        let file = w.file_of(sock);
        let ctx = w.args(&[file]);
        assert_eq!(w.run(Prog::RecvNamed, ctx), 0, "root_sockets off: told, root_flagged never built, an unheld cgroup included");
        let recs = w.records();
        assert_eq!((recs[0].rule, recs[0].verdict), (R_ROOT, Verdict::Told));
    }

    /// `security_unix_stream_connect` is `unix_seqpacket_ops.connect`'s
    /// own hook too (confirmed at v6.8 and v7.0), so a received
    /// `SOCK_SEQPACKET` socket connected to a named listener, or to the
    /// system bus, is refused the same way a received `SOCK_STREAM` one
    /// is, through both halves, [`Prog::RecvNamed`] and [`Prog::NetUBus`],
    /// and their own send-time re-checks.
    #[test]
    fn a_received_seqpacket_socket_is_judged_the_same_way_a_stream_one_is() {
        const PRIVATE: &[u8] = b"/run/user/1000/systemd/private";
        let mut w = World::new();
        w.named(PRIVATE, R_USER_MANAGER, Verdict::Refused);
        session(&mut w, 0x8_a000, NetKind::InstallScript);
        let private = w.unix_sock(PRIVATE, None, 1_300_000);
        let end = w.unix_sock(b"", None, 1_300_001);
        w.unix_peer_of(end, private);
        let sock = w.socket(end, SOCK_SEQPACKET as u16);
        let file = w.file_of(sock);
        let ctx = w.args(&[file]);
        assert_eq!(w.run(Prog::RecvNamed, ctx), -1, "a received SEQPACKET socket, the names map");
        assert_eq!(w.records()[0].rule, R_USER_MANAGER);

        let mut b = World::new();
        profiles(&mut b, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut b, 0x8_a001, NetKind::InstallScript);
        let bus = b.unix_sock(SYSTEM_BUS, None, 1_300_002);
        let end2 = b.unix_sock(b"", None, 1_300_003);
        b.unix_peer_of(end2, bus);
        let sock2 = b.socket(end2, SOCK_SEQPACKET as u16);
        let file2 = b.file_of(sock2);
        let ctx2 = b.args(&[file2]);
        assert_eq!(b.run(Prog::NetUBus, ctx2), -1, "a received SEQPACKET socket, the system bus");
        assert_eq!(bus_records(&mut b, Kind::ReceivedUnix), vec![(Verdict::Refused, SYSTEM_BUS.to_vec())]);

        // `SendNamed`'s own deferred re-check accepts one too.
        let mut s = World::new();
        s.named(PRIVATE, R_USER_MANAGER, Verdict::Refused);
        session(&mut s, 0x8_a002, NetKind::InstallScript);
        let end3 = s.unix_sock(b"", None, 1_300_004);
        let sock3 = s.socket(end3, SOCK_SEQPACKET as u16);
        let file3 = s.file_of(sock3);
        let ctx3 = s.args(&[file3]);
        assert_eq!(s.run(Prog::RecvNamed, ctx3), 0, "unconnected: nothing to judge yet");
        let private3 = s.unix_sock(PRIVATE, None, 1_300_005);
        s.unix_peer_of(end3, private3);
        let send_ctx = s.args(&[sock3]);
        assert_eq!(s.run(Prog::SendNamed, send_ctx), -1, "a marked SEQPACKET socket's own send");
    }

    /// The names map's own part of a received socket's check, and its
    /// mark's own free, build and run with no need at all of the network
    /// layer's own BTF numbers, a kernel lacking them among them, unlike
    /// the system bus and Varlink half, which still needs them: so a
    /// default install, `--network` never given, enforces the names
    /// map's own entries at receipt and on send regardless, and frees
    /// their mark, where only `Prog::NetUBus` and `Prog::NetUBusSend`,
    /// `Group::Net`'s own, loaded only with the switch on, ever reached
    /// this check, and `Prog::NetFree` alone ever freed the mark.
    #[test]
    fn recv_named_send_named_and_recv_free_need_no_network_btf_unlike_netubus() {
        let mut k = kernel();
        k.net = Err(vec!["this kernel lacks the network layer's own BTF".to_owned()]);
        assert!(super::super::progs::build(Prog::RecvNamed, &k, &fds()).is_ok(), "no NetNums needed");
        assert!(super::super::progs::build(Prog::SendNamed, &k, &fds()).is_ok());
        assert!(super::super::progs::build(Prog::RecvFree, &k, &fds()).is_ok());
        assert!(super::super::progs::build(Prog::NetUBus, &k, &fds()).is_err(), "Group::Net's own: needs NetNums");
        assert!(super::super::progs::build(Prog::NetUBusSend, &k, &fds()).is_err());
    }

    /// `Prog::RecvFree`, always on: [`received_bus`]'s own mark of a
    /// received socket, `unixrecvd`, taken away by the socket's cookie
    /// when it is freed, whatever the network switch: were only
    /// `Prog::NetFree`, `Group::Net`'s own, to clear it, with the switch off
    /// nothing would, and the mark, in a plain hash of a fixed size, would
    /// stay until the daemon's own restart.
    #[test]
    fn a_received_sockets_own_mark_is_freed_with_its_socket_whatever_the_network_switch() {
        let mut w = World::new();
        session(&mut w, 0x90, NetKind::InstallScript);
        const PLAIN: &[u8] = b"/run/some/plain.sock";
        w.named(PLAIN, R_SSH_AGENT, Verdict::Told);
        let l = w.unix_sock(PLAIN, None, 2_000_000);
        let end = w.unix_sock(b"", None, 2_000_001);
        w.unix_peer_of(end, l);
        let sock = w.socket(end, SOCK_STREAM as u16);
        let file = w.file_of(sock);
        let ctx = w.args(&[file]);
        assert_eq!(w.run(Prog::RecvNamed, ctx), 0, "an ordinary told name");
        assert!(w.m.lookup(fds().unixrecvd, &2_000_001u64.to_le_bytes()).is_some(), "marked at receipt");
        // Freed: the mark goes with it.
        let free_ctx = w.args(&[end]);
        w.run(Prog::RecvFree, free_ctx);
        assert!(w.m.lookup(fds().unixrecvd, &2_000_001u64.to_le_bytes()).is_none(), "the mark goes with the freed socket");
        // A socket never marked: `recvfree` still reads its cookie and
        // attempts the map's own delete on it, which finds no entry and
        // is harmless, the same as a map's delete of any absent key is.
        let other = w.unix_sock(b"", None, 2_000_002);
        let free_ctx2 = w.args(&[other]);
        w.run(Prog::RecvFree, free_ctx2);
        assert!(w.m.lookup(fds().unixrecvd, &2_000_002u64.to_le_bytes()).is_none(), "the attempt makes no entry either");
    }

    /// `netubus`, loaded only with the network switch on, marks
    /// `unixrecvd` by a socket's own cookie before it even tests whether
    /// the socket is connected to the system bus or Varlink, the same
    /// way `recvnamed` does; so with the switch on, `netfree` must take
    /// the same mark away too, never leaving it solely to `recvfree`'s
    /// group having loaded.
    #[test]
    fn netfree_frees_the_mark_netubus_leaves_too_not_only_recvfree() {
        let mut w = World::new();
        session(&mut w, 0x74, NetKind::InstallScript);
        let end = w.unix_sock(b"", None, 992);
        let sock = w.socket(end, SOCK_STREAM as u16);
        let file = w.file_of(sock);
        let ctx = w.args(&[file]);
        assert_eq!(w.run(Prog::NetUBus, ctx), 0, "unconnected: nothing for this half to judge yet");
        assert!(w.m.lookup(fds().unixrecvd, &992u64.to_le_bytes()).is_some(), "marked all the same, before that test even runs");
        // `NetFree`'s own delete reads the sock's raw `sk_cookie` field
        // directly, not the helper `netubus` marked by: given it the same
        // value here, as a real kernel's own field and its own
        // `get_socket_cookie` helper always carry.
        w.m.put_u64(end + net_nums().sk_cookie as u64, 992);
        let free_ctx = w.args(&[end]);
        w.run(Prog::NetFree, free_ctx);
        assert!(w.m.lookup(fds().unixrecvd, &992u64.to_le_bytes()).is_none(), "netfree frees the mark netubus left, not only recvfree");
    }

    /// `recvfree` runs on every socket freed anywhere on the machine, so
    /// its early exit on the family alone, before any cookie work, must
    /// never act on a socket `unixrecvd` could not itself have marked.
    /// Proven with a contrived cookie collision across families, since a
    /// real kernel draws every socket's cookie from one shared counter
    /// and so never gives two sockets the same one: without the family
    /// check, freeing the Internet socket here would delete the Unix
    /// socket's own mark too, since both carry the same cookie in this
    /// test.
    #[test]
    fn recv_free_never_acts_on_a_socket_outside_the_unix_family() {
        let mut w = World::new();
        session(&mut w, 0x75, NetKind::InstallScript);
        let end = w.unix_sock(b"", None, 777);
        let sock = w.socket(end, SOCK_STREAM as u16);
        let file = w.file_of(sock);
        let ctx = w.args(&[file]);
        assert_eq!(w.run(Prog::NetUBus, ctx), 0, "unconnected: nothing for this half to judge yet");
        assert!(w.m.lookup(fds().unixrecvd, &777u64.to_le_bytes()).is_some(), "the Unix socket's own mark");
        let inet = w.inet_sock(AF_INET, sa("0.0.0.0:0"), 1, 777);
        let inet_sk = sk_of(&mut w, inet);
        let free_ctx = w.args(&[inet_sk]);
        w.run(Prog::RecvFree, free_ctx);
        assert!(w.m.lookup(fds().unixrecvd, &777u64.to_le_bytes()).is_some(), "an Internet socket's own free, even sharing the same cookie, never touches the Unix mark");
    }

    /// A received socket's mark the always-made counts map had no room
    /// for is counted on `UNIXRECVD_FULL`, read the same way `KEPT_FULL`
    /// and `PENDING_FULL` are.
    #[test]
    fn a_full_unixrecvd_map_is_counted_on_unixrecvd_full() {
        let f = fds();
        let mut w = World::new();
        session(&mut w, 0x76, NetKind::InstallScript);
        w.m.insert(f.unixrecvd, &9999u64.to_le_bytes(), &[1u8]);
        w.m.maps.get_mut(&f.unixrecvd).unwrap().max = Some(1);
        let end = w.unix_sock(b"", None, 3_000_000);
        let sock = w.socket(end, SOCK_STREAM as u16);
        let file = w.file_of(sock);
        let ctx = w.args(&[file]);
        assert_eq!(w.run(Prog::RecvNamed, ctx), 0, "unconnected: nothing to judge yet, but still tried to mark it");
        assert!(w.m.lookup(f.unixrecvd, &3_000_000u64.to_le_bytes()).is_none(), "no room to mark it");
        assert_eq!(u64::from_le_bytes(w.m.lookup(f.counts, &UNIXRECVD_FULL.to_le_bytes()).unwrap().try_into().unwrap()), 1);
    }

    fn sent_nums() -> SentNums {
        kernel().sent.unwrap()
    }

    /// The connection of `s`, of cookie `cookie`, to `peer` made and open, and
    /// what the kernel counts it as having sent since, `again` of it sent again.
    fn carried(w: &mut World, s: u64, cookie: u64, peer: SocketAddr, bytes: u64, again: u64) {
        let (sk, n) = (sk_of(w, s), net_nums());
        w.m.put_u64(sk + n.sk_cookie as u64, cookie);
        w.m.write(sk + n.skc_state as u64, &[TCP_ESTABLISHED as u8]);
        w.m.write(sk + n.skc_dport as u64, &peer.port().to_be_bytes());
        match peer.ip() {
            IpAddr::V4(a) => w.m.write(sk + n.skc_daddr as u64, &a.octets()),
            IpAddr::V6(a) => w.m.write(sk + n.skc_v6_daddr as u64, &a.octets()),
        }
        w.m.put_u64(sk + sent_nums().bytes_sent as u64, bytes);
        w.m.put_u64(sk + sent_nums().bytes_retrans as u64, again);
    }

    /// The end of `s`, by its free, or, reset, by its disconnection and then
    /// its free: what the daemon is given of it.
    fn ended(w: &mut World, s: u64, reset: bool) -> Vec<sent::Sent> {
        let sk = sk_of(w, s);
        if reset {
            let ctx = w.args(&[sk, 0]);
            assert_eq!(w.run(Prog::NetCut, ctx), 0);
            w.m.put_u64(sk + sent_nums().bytes_sent as u64, 0);
            w.m.put_u64(sk + sent_nums().bytes_retrans as u64, 0);
            w.m.write(sk + net_nums().skc_state as u64, &[TCP_CLOSE as u8]);
        }
        let ctx = w.args(&[sk]);
        assert_eq!(w.run(Prog::NetClosed, ctx), 0);
        w.amounts()
    }

    fn lost_sent(w: &mut World) -> u64 {
        w.m.lookup(fds().netstate, &LOST_SENT.to_le_bytes()).map_or(0, |v| u64::from_le_bytes(v[..8].try_into().unwrap()))
    }

    fn noted(w: &World) -> usize {
        w.m.maps[&fds().netflows].entries.len()
    }

    const NPM: u32 = 1 << List::Npm as u32;

    /// What a session's connection sent is given at its end, once, whether it
    /// closes or is reset, with whose it is and where it went and the list
    /// that held the place, less what was sent again; and the note goes.
    #[test]
    fn what_a_sessions_connection_sent_is_given_at_its_end() {
        for (form, reset) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut w = World::new();
            w.lsm = form;
            profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
            admit(&mut w, sa(LISTED).ip(), List::Npm, 60_000_000_000);
            let (ranged, ended_since) = ("198.51.100.7:443", "203.0.113.30:443");
            admit(&mut w, sa(ended_since).ip(), List::Npm, -1);
            w.m.insert(fds().netranges, &range_key(sa(ranged).ip(), 24), &NPM.to_le_bytes());
            session(&mut w, 0x51, NetKind::ClaudeCode);
            let start = {
                let k = kernel().off;
                let t = w.current_task();
                let leader = u64::from_le_bytes(w.m.read(t + k.task_leader as u64, 8).try_into().unwrap());
                u64::from_le_bytes(w.m.read(leader + k.task_start as u64, 8).try_into().unwrap())
            };
            for (n, (to, lists)) in [(LISTED, NPM), (ranged, NPM), (UNLISTED, 0), (ended_since, 0), ("[2001:db8::9]:8443", 0)].into_iter().enumerate() {
                let cookie = 1000 + n as u64;
                let s = sock(&mut w, if sa(to).is_ipv4() { AF_INET } else { AF_INET6 }, 1, 6, DAEMON_NS, cookie);
                assert_eq!(connect(&mut w, s, sa(to)), 0);
                assert_eq!(noted(&w), 1, "{to}");
                carried(&mut w, s, cookie, sa(to), 5_000_000, 1_500);
                let given = ended(&mut w, s, reset);
                assert_eq!(given.len(), 1, "{to}, once");
                let (f, bytes) = (given[0].from, given[0].bytes);
                assert_eq!((f.pid, f.start, f.cgid, f.addr, f.port), (4242, start, 0x51, sa(to).ip(), sa(to).port()), "{to}");
                assert_eq!((f.on(), bytes), (policy::net::Lists(lists), 4_998_500), "{to}");
                assert_eq!((noted(&w), lost_sent(&mut w)), (0, 0));
            }
        }
    }

    /// Only what a session sends over TCP to a place beyond this machine is
    /// noted: nothing of the developer's, no refused connection, no datagram's
    /// socket, no listener of this machine's; and a connection that sent
    /// nothing is given to nobody.
    #[test]
    fn what_is_not_a_sessions_own_sending_is_not_noted() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        let s = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 1100);
        assert_eq!(connect(&mut w, s, sa(UNLISTED)), 0, "the developer's");
        assert_eq!(noted(&w), 0);
        carried(&mut w, s, 1100, sa(UNLISTED), 90_000_000, 0);
        assert!(ended(&mut w, s, true).is_empty() && lost_sent(&mut w) == 0);
        session(&mut w, 0x51, NetKind::ClaudeCode);
        // One received from outside, connected already, whatever is asked of it.
        let s = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 1101);
        carried(&mut w, s, 1101, sa(UNLISTED), 90_000_000, 0);
        connect(&mut w, s, sa(UNLISTED));
        assert_eq!(noted(&w), 0, "another's connection");
        let udp = sock(&mut w, AF_INET, 2, 17, DAEMON_NS, 1102);
        connect(&mut w, udp, sa(UNLISTED));
        let raw = sock(&mut w, AF_INET, 3, 6, DAEMON_NS, 1103);
        connect(&mut w, raw, sa(UNLISTED));
        let mptcp = sock(&mut w, AF_INET, 1, 262, DAEMON_NS, 1104);
        connect(&mut w, mptcp, sa(UNLISTED));
        listening(&mut w, DAEMON_NS, 6, sa("127.0.0.1:8080"), 0x51, 1105);
        let own = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 1106);
        assert_eq!(connect(&mut w, own, sa("127.0.0.1:8080")), 0);
        assert_eq!(noted(&w), 0);
        for (n, (bytes, again)) in [(0, 0), (700, 700), (700, 900)].into_iter().enumerate() {
            let cookie = 1110 + n as u64;
            let s = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, cookie);
            assert_eq!(connect(&mut w, s, sa(UNLISTED)), 0);
            carried(&mut w, s, cookie, sa(UNLISTED), bytes, again);
            assert!(ended(&mut w, s, false).is_empty() && noted(&w) == 0, "{bytes} sent, {again} of them again");
        }
        session(&mut w, 0x52, NetKind::InstallScript);
        let s = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 1120);
        assert_eq!(connect(&mut w, s, sa(UNLISTED)), -1);
        assert_eq!(noted(&w), 0, "refused");
        w.observe = true;
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        assert_eq!(connect(&mut w, s, sa(UNLISTED)), 0, "let through in observe mode");
        assert_eq!(noted(&w), 1);
        w.observe = false;
    }

    /// The place is the one the socket reached: a socket noted for a listed
    /// address, and connected to another meanwhile by a second thread, is given
    /// as on no list and to the address it had; one whose first connection
    /// failed is noted again for its next.
    #[test]
    fn a_connection_is_counted_to_the_place_it_reached() {
        for (listed, unlisted) in [(LISTED, UNLISTED), ("[2001:db8::1]:443", "[2001:db8::9]:443")] {
            let family = if sa(listed).is_ipv4() { AF_INET } else { AF_INET6 };
            let mut w = World::new();
            profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
            admit(&mut w, sa(listed).ip(), List::Npm, 60_000_000_000);
            session(&mut w, 0x51, NetKind::ClaudeCode);
            let other_port = SocketAddr::new(sa(listed).ip(), 8443);
            for (n, peer) in [sa(unlisted), other_port].into_iter().enumerate() {
                let cookie = 1200 + n as u64;
                let s = sock(&mut w, family, 1, 6, DAEMON_NS, cookie);
                connect(&mut w, s, peer);
                connect(&mut w, s, sa(listed));
                carried(&mut w, s, cookie, peer, 5_000, 0);
                let given = ended(&mut w, s, false);
                assert_eq!(given.iter().map(|g| (g.from.addr, g.from.port, g.from.on())).collect::<Vec<_>>(), [(peer.ip(), peer.port(), policy::net::Lists::NONE)]);
            }
            let s = sock(&mut w, family, 1, 6, DAEMON_NS, 1210);
            connect(&mut w, s, sa(unlisted));
            connect(&mut w, s, sa(listed));
            assert_eq!(noted(&w), 1);
            carried(&mut w, s, 1210, sa(listed), 5_000, 0);
            assert_eq!(ended(&mut w, s, false).iter().map(|g| (g.from.addr, g.from.on())).collect::<Vec<_>>(), [(sa(listed).ip(), policy::net::Lists(NPM))]);
        }
    }

    /// With no room for a note, or for what is given, the loss is counted and
    /// the connection judged as ever.
    #[test]
    fn a_connection_there_is_no_room_to_count_is_counted_as_lost() {
        let mut w = World::new();
        profiles(&mut w, &Switches::default(), FLAG_FORWARDER | FLAG_REWRITE);
        session(&mut w, 0x51, NetKind::ClaudeCode);
        w.m.maps.get_mut(&fds().netflows).unwrap().max = Some(1);
        let first = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 1300);
        assert_eq!(connect(&mut w, first, sa(UNLISTED)), 0);
        assert_eq!(lost_sent(&mut w), 0);
        let second = sock(&mut w, AF_INET, 1, 6, DAEMON_NS, 1301);
        assert_eq!(connect(&mut w, second, sa(UNLISTED)), 0);
        assert_eq!((noted(&w), lost_sent(&mut w)), (1, 1));
        carried(&mut w, first, 1300, sa(UNLISTED), 5_000, 0);
        w.ring_full = true;
        assert!(ended(&mut w, first, false).is_empty());
        assert_eq!((noted(&w), lost_sent(&mut w)), (0, 2));
    }

    /// A kernel without what the count needs judges every connection as ever,
    /// and notes none; the numbers are read apart from the judges' own.
    #[test]
    fn a_kernel_without_the_counts_numbers_still_judges() {
        let mut k = kernel();
        k.sent = Err(vec!["tcp_sock.bytes_sent".into()]);
        for p in [Prog::NetClosed, Prog::NetCut] {
            let e = super::super::progs::build(p, &k, &fds()).unwrap_err();
            assert!(e.contains("tcp_sock.bytes_sent"), "{e}");
        }
        let without = super::super::progs::build(Prog::NetConnect, &k, &fds()).unwrap();
        assert!(crate::outside::vm::unreachable(&without).is_empty());
        let flows = |code: &[crate::outside::asm::Insn]| code.iter().any(|i| i.code == 0x18 && i.src == crate::outside::asm::PSEUDO_MAP_FD && i.imm == fds().netflows);
        let with = |p| super::super::progs::build(p, &kernel(), &fds()).unwrap();
        // Nor where the numbers are there and the programs at its end do not run.
        let mut unnoted = kernel();
        unnoted.noting = false;
        assert_eq!(super::super::progs::build(Prog::NetConnect, &unnoted, &fds()).unwrap(), without);
        assert!(flows(&with(Prog::NetConnect)) && !flows(&without) && !flows(&with(Prog::NetSend)));
        assert!(!with(Prog::NetFree).iter().any(|i| i.code == 0x18 && i.imm == fds().netflows));
    }

    /// Every program of the layer's assembles, in both forms, with no
    /// instruction the verifier would find unreachable; and its maps' and
    /// programs' names, `guard_` before each, are within the kernel's
    /// sixteen bytes with their NUL.
    #[test]
    fn every_program_assembles_whole_and_every_name_fits_the_kernel() {
        for lsm in [false, true] {
            let mut k = kernel();
            k.lsm_form = lsm;
            for p in super::super::load::net_wanted() {
                let code = super::super::progs::build(p.prog, &k, &fds()).unwrap_or_else(|e| panic!("{}: {e}", p.name));
                assert!(crate::outside::vm::unreachable(&code).is_empty(), "{} has unreachable instructions", p.name);
                assert!(format!("guard_{}", p.name).len() < 16, "the program {}", p.name);
            }
        }
        // Every map and program of Guard's, the layer's and the others',
        // each name once among its kind, its pin's name apart.
        use super::super::load::{EXPOSED_MAPS, EXPOSED_PROG, MAPS, NET_MAPS, PROGS, SENT_MAPS, net_wanted};
        let maps: Vec<&str> = MAPS.iter().chain(EXPOSED_MAPS.iter()).chain(NET_MAPS.iter()).chain(SENT_MAPS.iter()).map(|m| m.name).collect();
        let progs: Vec<&str> = PROGS.iter().map(|p| p.name).chain([EXPOSED_PROG.name]).chain(net_wanted().iter().map(|p| p.name)).collect();
        for (kind, names) in [("map", &maps), ("program", &progs)] {
            for (i, n) in names.iter().enumerate() {
                assert!(format!("guard_{n}").len() < 16, "the {kind} {n}'s name past the kernel's sixteen bytes");
                assert!(!names[i + 1..].contains(n), "the {kind} {n} named twice");
            }
        }
    }

    /// No bit or byte of the layer's means two things: its flags, its
    /// names' modes, the destination's flag, its record's places, its
    /// stack's places, and the profile index's room beside the window's
    /// flags.
    #[test]
    fn no_bit_or_place_of_the_layers_is_shared() {
        assert_eq!(FLAG_FORWARDER & FLAG_REWRITE, 0);
        assert_eq!((FLAG_FORWARDER | FLAG_REWRITE).count_ones(), 2);
        const { assert!(DNS_NONE != DNS_LISTS && DNS_LISTS != DNS_ANY && DNS_NONE != DNS_ANY) };
        let fields = [(F_FAMILY, 2), (F_PORT, 2), (F_ADDR, 16), (F_CLASS, 1), (F_HOOK, 1), (F_TYPE, 2), (F_SFAMILY, 2), (F_PROTO, 2), (F_INDEX, 4)];
        let prof = [(PROF_LISTS, 4), (PROF_DNS, 4), (PROF_OTHER, 4), (PROF_LOCAL, 4), (PROF_LISTEN, 4), (PROF_REFUSE, 4), (PROF_PORT, 2), (PROF_FLAGS, 4)];
        let cache = [(C_TGID as usize, 4), (C_CODE as usize, 4), (C_START as usize, 8), (C_DEST as usize, 20), (C_UNTIL as usize, 8), (C_SKEY as usize, 8), (C_EXEC as usize, 8)];
        let stack: Vec<(usize, usize)> = [(N_LKEY, 24), (N_CACHE, 64), (N_OTHERNS, 4), (N_ROUTE, 4), (N_CLEN, 8), (N_REJUDGE, 4), (N_TOLD, 32), (N_LPM, 24), (N_COOKIE, 8), (N_NETNS, 8), (N_LISTS, 8), (N_OTHER, 8), (N_REFUSE, 8), (N_PORT, 8), (N_FAM, 8), (N_PROTO, 8), (N_SKEY, 8), (N_CCODE, 8), (WFLAGS, 8)]
            .iter()
            .map(|(o, n)| ((512 + *o as i32) as usize, *n))
            .collect();
        let note = [(sent::PID, 4), (sent::LISTS_AT, 4), (sent::START, 8), (sent::CGID, 8), (sent::ADDR, 16), (sent::PORT, 2), (sent::BYTES, 8)];
        const { assert!(sent::NOTE == sent::BYTES && sent::PORT + 2 <= sent::NOTE && sent::SIZE <= CACHE_SIZE) };
        for (set, size, what) in [(&note[..], sent::SIZE, "a connection's note"), (&fields[..], record::NAME_LEN, "the record's name"), (&prof[..], PROF_SIZE, "a profile's entry"), (&cache[..], CACHE_SIZE, "a cache entry"), (&stack[..], 512, "the stack")] {
            for (i, (a, an)) in set.iter().enumerate() {
                assert!(a + an <= size, "{what}: {a}+{an} past {size}");
                for (b, bn) in &set[i + 1..] {
                    assert!(a + an <= *b || b + bn <= *a, "{what}: {a}+{an} and {b}+{bn} overlap");
                }
            }
        }
        assert!(N_CACHE + CACHE_SIZE as i16 <= N_LKEY && N_LKEY + LISTEN_KEY as i16 <= WFLAGS, "the stack's keys apart from the shared places");
        const { assert!(policy::net::INDICES <= 1 << 8, "an index fits the window flags' byte") };
        assert_eq!(crate::outside::reads::WINDOW_FLAG_BITS & (0xff << WINDOW_PROFILE_SHIFT), 0);
        assert!((policy::net::LISTS.len()) <= LISTS_MAX && ADMITTED_SIZE == 8 * LISTS_MAX);
    }

    /// The daemon's tables: an entry's codes under R-023 for each verdict,
    /// a would-be refusal in observe mode and with `--network told`; a
    /// profile with no names given no port, the others one each by what
    /// they ask; a range's key in IPv6's form; an admission renewed, never
    /// shortened.
    #[test]
    fn the_daemons_tables_are_written_as_the_programs_read_them() {
        let s = Switches::default();
        let t = profile_table(&s, false, BASE, FLAG_REWRITE);
        assert_eq!(t.len(), policy::net::INDICES);
        let code = |e: &[u8; PROF_SIZE], at: usize| u32::from_le_bytes(e[at..at + 4].try_into().unwrap());
        let npm = &t[idx(NetKind::InstallScript) as usize];
        assert_eq!(code(npm, PROF_OTHER), record::code(23, Verdict::Refused));
        assert_eq!(code(npm, PROF_FLAGS), FLAG_REWRITE);
        let claude = &t[idx(NetKind::ClaudeCode) as usize];
        assert_eq!(code(claude, PROF_OTHER), record::code(23, Verdict::Told));
        assert_eq!(code(claude, PROF_LISTS), policy::net::Lists::of(&[List::Anthropic, List::Npm, List::Pypi, List::Crates]).0);
        assert_eq!(u16::from_be_bytes([t[0][PROF_PORT], t[0][PROF_PORT + 1]]), 0, "the strictest asks no name");
        let would = profile_table(&s, true, BASE, 0);
        assert_eq!(code(&would[idx(NetKind::InstallScript) as usize], PROF_OTHER), record::code(23, Verdict::WouldRefuse));
        let ports: std::collections::BTreeSet<u16> = t.iter().map(|e| u16::from_be_bytes([e[PROF_PORT], e[PROF_PORT + 1]])).filter(|p| *p != 0).collect();
        assert_eq!(ports.len(), forwarder_ports(&s).len());
        assert!(ports.iter().all(|p| (BASE..BASE + ports.len() as u16).contains(p)));
        assert_eq!(range_key("160.79.104.0".parse().unwrap(), 23)[..4], (96u32 + 23).to_le_bytes());
        let v = admitted_value(None, List::Npm, 100);
        let v = admitted_value(Some(&v), List::Npm, 50);
        assert_eq!(u64::from_le_bytes(v[8..16].try_into().unwrap()), 100, "never shortened");
        let v = admitted_value(Some(&v), List::Pypi, 70);
        assert_eq!((u64::from_le_bytes(v[8..16].try_into().unwrap()), u64::from_le_bytes(v[16..24].try_into().unwrap())), (100, 70));
    }
}
