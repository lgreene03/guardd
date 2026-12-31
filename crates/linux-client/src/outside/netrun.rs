//! The network layer's daemon side (R-023): the profiles map written
//! from `policy::net` at the start and as the
//! forwarder comes and goes, the lists' ranges, the listeners table seeded
//! from the kernel's own list of sockets, the naming table, and the socket
//! Guard's forwarder asks for admissions on. The parts that read nothing of
//! the machine's are built and tested on every system.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::config::Network;
use crate::dns_wire::{self, Said};

/// The naming table: the names sessions' own lookups last gave each
/// address, its last [`NAMES_EACH`], the latest first, so that one
/// session's lookup never hides another's name for it; the last [`NAMES_MAX`]
/// addresses, oldest forgotten. A lost name costs a told line its name, never
/// a verdict.
#[derive(Default)]
pub struct Naming {
    by: HashMap<IpAddr, Vec<String>>,
    order: VecDeque<IpAddr>,
}

pub const NAMES_EACH: usize = 3;

pub const NAMES_MAX: usize = 4_096;

impl Naming {
    pub fn put(&mut self, name: &str, addrs: &[IpAddr]) {
        for a in addrs {
            match self.by.get_mut(a) {
                Some(names) => {
                    names.retain(|n| n != name);
                    names.insert(0, name.to_owned());
                    names.truncate(NAMES_EACH);
                }
                None => {
                    self.by.insert(*a, vec![name.to_owned()]);
                    self.order.push_back(*a);
                }
            }
            while self.order.len() > NAMES_MAX {
                if let Some(old) = self.order.pop_front() {
                    self.by.remove(&old);
                }
            }
        }
    }

    pub fn get(&self, a: &IpAddr) -> &[String] {
        let a = match a {
            IpAddr::V6(v) => v.to_ipv4_mapped().map_or(*a, IpAddr::V4),
            IpAddr::V4(_) => *a,
        };
        self.by.get(&a).map_or(&[], Vec::as_slice)
    }
}

/// The forwarder's table: a port for each kind of names a profile asks,
/// from `n.dns_port`, each saying whether a name it may not ask is refused
/// or, told or in observe mode, let through; and each list's hosts, Guard's
/// and those added.
pub fn forwarder_table(n: &Network, observe: bool) -> dns_wire::Table {
    use dns_wire::Refusals;
    let refusals = |dns| match dns {
        policy::net::Dns::Any => Refusals::Unsaid,
        _ if policy::net::would_refuse(&n.switches, observe) => Refusals::LetThrough,
        _ => Refusals::Made,
    };
    let ports = super::net::forwarder_ports(&n.switches).into_iter().enumerate().map(|(i, (lists, dns))| (n.dns_port + i as u16, dns, lists, refusals(dns))).collect();
    let lists = policy::net::LISTS.iter().map(|l| (*l, n.hosts_of(*l))).collect();
    dns_wire::Table { ports, lists }
}

/// The netlink message type of a socket diagnostics request, and the
/// flags of a dump (`include/uapi/linux/sock_diag.h`, `netlink.h`).
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_DUMP_REQUEST: u16 = 0x301;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
/// A socket's states as a TCP socket's are numbered: listening, and a UDP
/// socket bound and not connected, which the kernel calls closed.
pub const TCP_LISTEN: u32 = 10;
pub const TCP_CLOSE: u32 = 7;
pub const TCP_ESTABLISHED: u32 = 1;

/// The most keys a pass of the keeper's folds from the kernel's dump, twice
/// the listeners table's room, past which the table cannot hold what the
/// kernel shows whatever is done: a pass past them counts the table as
/// having lost one, closed. Sockets sharing a key are folded into it as they
/// are read, so no number of them cuts a pass.
pub const KEYS_MAX: usize = 131_072;
/// The most cookies a pass keeps past each key's first: a pending entry
/// whose own socket's cookie is past them is not made its session's that
/// pass, the stricter way.
pub const COOKIES_MAX: usize = 1_048_576;
/// The most descriptors a pass reads of one process, and of all the
/// processes of one holder, each session's apart and those outside every
/// session's together, for the holders of the dump's sockets; a socket
/// past them is unseen, its key changed only the stricter way. One holder's
/// descriptors leave only its own processes unread.
pub const FDS_EACH: usize = 16_384;
pub const FDS_MAX: usize = 262_144;
/// Each socket inode's holders, each a process, its holder, the session
/// it is in or none, and whether its descriptors were read whole.
pub type Holders = HashMap<u32, Vec<(u32, u64, bool)>>;

/// What a pass's reading of the processes' descriptors left unread: each
/// process read in part, with its holder; and, for each holder, how many
/// of its processes went unread past the bound in all.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unread {
    pub processes: Vec<(u32, u64)>,
    pub holders: HashMap<u64, usize>,
}

/// Each socket inode's holders, from the processes `procs`, each with its
/// holder, and `fds_of`, a process's descriptors, each a socket's inode or
/// none for another kind, read lazily: at most [`FDS_EACH`] of one and
/// [`FDS_MAX`] of one holder's processes in all, each holder's bound its
/// own; what was left unread.
pub fn read_holders<D: Iterator<Item = Option<u32>>>(procs: impl Iterator<Item = (u32, u64)>, mut fds_of: impl FnMut(u32) -> D) -> (Holders, Unread) {
    let mut out: Holders = HashMap::new();
    let mut unread = Unread::default();
    let mut spent: HashMap<u64, usize> = HashMap::new();
    for (pid, holder) in procs {
        let read = spent.entry(holder).or_insert(0);
        if *read >= FDS_MAX {
            *unread.holders.entry(holder).or_insert(0) += 1;
            continue;
        }
        let bound = FDS_EACH.min(FDS_MAX - *read);
        let mut found = Vec::new();
        let mut whole = true;
        for (taken, fd) in fds_of(pid).enumerate() {
            if taken == bound {
                whole = false;
                break;
            }
            *read += 1;
            if let Some(ino) = fd {
                found.push(ino);
            }
        }
        if !whole {
            unread.processes.push((pid, holder));
        }
        for ino in found {
            let pids = out.entry(ino).or_default();
            if !pids.iter().any(|p| p.0 == pid) {
                pids.push((pid, holder, whole));
            }
        }
    }
    (out, unread)
}

/// What a pass saw of one key's sockets: their holder, none where two
/// differ; their cookies; whether one was found in no process read, and
/// whether one was found in a process read in part.
#[derive(Clone, Debug)]
struct Seen {
    holder: u64,
    cookies: Vec<u64>,
    unseen: bool,
    partly: bool,
}

/// The kernel's dump folded key by key as it is read, each socket's
/// holders from [`read_holders`]: what [`settle`] takes, and what the pass
/// may trust. Bounded by keys, never by sockets, so sockets sharing a key
/// cannot cut a pass.
pub struct Sight {
    netns: u32,
    keys: HashMap<[u8; super::net::LISTEN_KEY], Seen>,
    order: Vec<[u8; super::net::LISTEN_KEY]>,
    kept: usize,
    whole: bool,
    past: HashMap<u64, usize>,
}

impl Sight {
    pub fn new(netns: u32) -> Sight {
        Sight { netns, keys: HashMap::new(), order: Vec::new(), kept: 0, whole: true, past: HashMap::new() }
    }

    /// One socket of the dump, of `proto`, its holders from `holders`;
    /// `outside_unread`, whether processes outside every session went
    /// unread past their bound in all, which may hold any socket: a socket
    /// found in sessions' processes alone is then partly seen, never made
    /// a session's on what was read.
    pub fn add(&mut self, proto: u8, s: &InetSock, holders: &Holders, outside_unread: bool) {
        let found = holders.get(&s.inode);
        let holder = found.map_or(0, |pids| holder_of_all(&pids.iter().map(|p| p.1).collect::<Vec<_>>()));
        let key = super::net::listen_key(self.netns, proto, s.addr, s.port);
        let unseen = found.is_none();
        let partly = found.is_some_and(|pids| pids.iter().any(|p| !p.2) || (outside_unread && pids.iter().all(|p| p.1 != 0)));
        if self.keys.len() >= KEYS_MAX && !self.keys.contains_key(&key) {
            self.whole = false;
            *self.past.entry(holder).or_insert(0) += 1;
            return;
        }
        match self.keys.get_mut(&key) {
            Some(seen) => {
                if seen.holder != holder {
                    seen.holder = 0;
                }
                seen.unseen |= unseen;
                seen.partly |= partly;
                if self.kept < COOKIES_MAX {
                    seen.cookies.push(s.cookie);
                    self.kept += 1;
                }
            }
            None => {
                self.keys.insert(key, Seen { holder, cookies: vec![s.cookie], unseen, partly });
                self.order.push(key);
            }
        }
    }

    /// The dump's sockets as [`settle`] takes them, each cookie kept with
    /// its key's holder; what the pass may trust; and, where sockets past a
    /// bound were not folded, the holder of most of them.
    #[allow(clippy::type_complexity)]
    pub fn finish(self) -> (Vec<([u8; super::net::LISTEN_KEY], u64, u64)>, Trust, Option<u64>) {
        let mut dumped = Vec::new();
        let mut trust = Trust { whole: self.whole, ..Trust::default() };
        for k in &self.order {
            let seen = &self.keys[k];
            if seen.unseen {
                trust.unseen.insert(*k);
            }
            if seen.partly {
                trust.partly.insert(*k);
            }
            dumped.extend(seen.cookies.iter().map(|c| (*k, seen.holder, *c)));
        }
        let most = self.past.into_iter().max_by_key(|(h, n)| (*n, std::cmp::Reverse(*h))).map(|(h, _)| h);
        (dumped, trust, most)
    }
}

/// A map update's flags: only where the key is there, and only where it
/// is not (`include/uapi/linux/bpf.h`).
pub const BPF_NOEXIST: u64 = 1;
pub const BPF_EXIST: u64 = 2;

/// A dump request for every Internet socket of `family` and `protocol` in
/// `states` (`struct inet_diag_req_v2`, `include/uapi/linux/inet_diag.h`):
/// its netlink header, then the family, protocol, no extension, the states
/// and an empty socket identity.
pub fn inet_request(seq: u32, family: u8, protocol: u8, states: u32) -> Vec<u8> {
    let mut m = Vec::with_capacity(72);
    m.extend_from_slice(&72u32.to_ne_bytes());
    m.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    m.extend_from_slice(&NLM_F_DUMP_REQUEST.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&[family, protocol, 0, 0]);
    m.extend_from_slice(&states.to_ne_bytes());
    m.extend_from_slice(&[0u8; 48]);
    m
}

/// One socket of a dump: its family, bound address and port in the host's
/// order, inode and cookie.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InetSock {
    pub addr: IpAddr,
    pub port: u16,
    pub inode: u32,
    pub cookie: u64,
}

/// The sockets of one reply (`struct inet_diag_msg`), and whether the dump
/// is done.
pub fn parse_inet(buf: &[u8]) -> Result<(Vec<InetSock>, bool), String> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 16 <= buf.len() {
        let len = u32::from_ne_bytes(buf[at..at + 4].try_into().unwrap_or([0; 4])) as usize;
        let kind = u16::from_ne_bytes([buf[at + 4], buf[at + 5]]);
        if len < 16 || at + len > buf.len() {
            return Err("a netlink message cut short".into());
        }
        match kind {
            NLMSG_DONE => return Ok((out, true)),
            NLMSG_ERROR => return Err("the kernel answered the socket dump with an error".into()),
            SOCK_DIAG_BY_FAMILY => {
                let d = &buf[at + 16..at + len];
                if d.len() < 72 {
                    return Err("a socket's record cut short".into());
                }
                let family = d[0];
                let port = u16::from_be_bytes([d[4], d[5]]);
                let addr = if i32::from(family) == super::progs::AF_INET6 {
                    let mut a = [0u8; 16];
                    a.copy_from_slice(&d[8..24]);
                    IpAddr::V6(Ipv6Addr::from(a))
                } else {
                    IpAddr::V4(Ipv4Addr::new(d[8], d[9], d[10], d[11]))
                };
                let cookie = u64::from(u32::from_ne_bytes(d[44..48].try_into().unwrap_or([0; 4]))) | (u64::from(u32::from_ne_bytes(d[48..52].try_into().unwrap_or([0; 4]))) << 32);
                let inode = u32::from_ne_bytes(d[68..72].try_into().unwrap_or([0; 4]));
                out.push(InetSock { addr, port, inode, cookie: if cookie == u64::MAX { 0 } else { cookie } });
            }
            _ => {}
        }
        at += (len + 3) & !3;
    }
    Ok((out, false))
}

/// Each port's strictest holder on any address, from the listeners
/// table's entries, `table`: a session's where every entry at the port is
/// that session's own, none, held outside, where any is held outside,
/// stale or pending, or two differ.
pub fn summarise(table: &[(Vec<u8>, Vec<u8>)]) -> HashMap<[u8; super::net::PORT_KEY], u64> {
    use super::net::{PORT_KEY, listen_pending, listen_stale};
    let mut out: HashMap<[u8; PORT_KEY], u64> = HashMap::with_capacity(table.len());
    for (k, v) in table {
        let Ok(port) = <[u8; PORT_KEY]>::try_from(k.get(..PORT_KEY).unwrap_or(&[])) else { continue };
        let holder = if listen_stale(v) || listen_pending(v) { 0 } else { v.get(..8).and_then(|b| <[u8; 8]>::try_from(b).ok()).map_or(0, u64::from_le_bytes) };
        out.entry(port).and_modify(|h| if *h != holder { *h = 0 }).or_insert(holder);
    }
    out
}

/// Who holds `port`, a port summary's key, on any address, from the
/// listeners table's `entries`, for a refusal's line of an unspecified
/// destination: each session by its cgroup's path from `known`, and
/// anything held outside, each once; a stale entry, held by none known,
/// left out. A session binding the port anywhere to have another's own sends
/// there refused is so named.
pub fn port_holders(entries: &[(Vec<u8>, Vec<u8>)], port: &[u8], known: &HashMap<String, u64>) -> Vec<String> {
    use super::net::{PORT_KEY, listen_stale};
    let mut out: Vec<String> = Vec::new();
    for (k, v) in entries {
        if k.get(..PORT_KEY) != Some(port) || listen_stale(v) {
            continue;
        }
        let holder = v.get(..8).and_then(|b| <[u8; 8]>::try_from(b).ok()).map_or(0, u64::from_le_bytes);
        let name = if holder == 0 {
            "processes outside the session's own".to_string()
        } else {
            match known.iter().find(|(_, h)| **h == holder) {
                Some((path, _)) => format!("the session at {}", crate::telling::visible(path.as_bytes())),
                None => format!("the session {holder:#x}"),
            }
        };
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// The passes tellings asked for of late, each made to learn who holds a
/// port: when, for which session and port, and whether the session alone did.
#[derive(Default)]
pub struct Asked(VecDeque<(std::time::Instant, (u64, u16), bool)>);

impl Asked {
    /// How long a pass answers for its own session and port.
    const HOLDS: std::time::Duration = std::time::Duration::from_secs(2);
    /// At most this many passes are asked for within [`Asked::WITHIN`], so
    /// that a session's servers started together are each looked at, and one
    /// that connects in a loop costs the worker no more than this.
    const MOST: usize = 5;
    const WITHIN: std::time::Duration = std::time::Duration::from_secs(10);

    /// The answer for `of` with no pass made: a late one's, or no where
    /// passes enough were made. None where a pass is to be made.
    pub fn known(&mut self, now: std::time::Instant, of: (u64, u16)) -> Option<bool> {
        self.0.retain(|(at, ..)| now.saturating_duration_since(*at) < Self::WITHIN);
        let late = self.0.iter().rev().find(|(at, o, _)| *o == of && now.saturating_duration_since(*at) < Self::HOLDS);
        late.map(|(.., alone)| *alone).or((self.0.len() >= Self::MOST).then_some(false))
    }

    /// A pass made at `at` for `of`, and what it showed.
    pub fn made(&mut self, at: std::time::Instant, of: (u64, u16), alone: bool) {
        self.0.push_back((at, of, alone));
    }
}

/// Whether the listeners table's entry `v`, as a whole pass left it, shows no
/// holder but the session `session`: held by it plainly, or freed since.
pub fn no_other(v: &[u8], session: u64) -> bool {
    use super::net::{listen_pending, listen_stale};
    let holder = v.get(..8).and_then(|b| <[u8; 8]>::try_from(b).ok()).map_or(0, u64::from_le_bytes);
    listen_stale(v) || (session != 0 && holder == session && !listen_pending(v))
}

/// One change the keeper makes to the port summary, as [`Change`] does to
/// the listeners table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortChange {
    pub key: [u8; super::net::PORT_KEY],
    pub was: Option<Vec<u8>>,
    pub to: Option<u64>,
    /// Made only where the summary is still as read.
    pub guarded: bool,
}

/// The port summary brought towards `desired` from `now`, its words read
/// before the table was. A bind's merge that finds the word it would write
/// writes nothing, so no comparison can see it, and the pass's table may not
/// hold it. So a change that only holds a port stricter, to none or to a word
/// judged as none, is made whatever a bind wrote since; one that loosens a
/// port, taking it away or making it a session's, takes two passes: the first
/// writes [`super::net::PORT_PROPOSED`] with the holder it would make, judged
/// as held outside, and a later pass that saw every socket, `whole`, finding
/// the table still wanting it, makes it, guarded, only where that word still
/// stands, since any bind meanwhile has written none over it.
pub fn port_changes(now: &[(Vec<u8>, Vec<u8>)], desired: &HashMap<[u8; super::net::PORT_KEY], u64>, whole: bool) -> Vec<PortChange> {
    use super::net::{PORT_KEY, PORT_PROPOSED};
    let word = |v: &[u8]| v.get(..8).and_then(|b| <[u8; 8]>::try_from(b).ok()).map(u64::from_le_bytes);
    let held: HashMap<&[u8], &Vec<u8>> = now.iter().map(|(k, v)| (&k[..], v)).collect();
    let mut out = Vec::new();
    for (key, holder) in desired {
        let was = held.get(&key[..]).map(|v| v.to_vec());
        let is = was.as_deref().and_then(word);
        let to = if is == Some(*holder) {
            continue;
        } else if *holder == 0 {
            (0, false)
        } else if is == Some(PORT_PROPOSED | holder) {
            if !whole {
                continue;
            }
            (*holder, true)
        } else {
            (PORT_PROPOSED | holder, false)
        };
        out.push(PortChange { key: *key, was, to: Some(to.0), guarded: to.1 });
    }
    for (k, v) in now {
        let Ok(key) = <[u8; PORT_KEY]>::try_from(&k[..]) else { continue };
        if desired.contains_key(&key) {
            continue;
        }
        if word(v) != Some(PORT_PROPOSED) {
            out.push(PortChange { key, was: Some(v.clone()), to: Some(PORT_PROPOSED), guarded: false });
        } else if whole {
            out.push(PortChange { key, was: Some(v.clone()), to: None, guarded: true });
        }
    }
    out
}

/// The port summary's `changes` made through `read`, the summary's word
/// at a key now, and `write`, a word put with the map's flags or, for
/// none, the key taken away, giving the error's number where it failed:
/// a guarded change only where the summary is still as read. Gives
/// whether every write fitted.
pub fn apply_port_changes(changes: &[PortChange], mut read: impl FnMut(&[u8]) -> Option<Vec<u8>>, mut write: impl FnMut(&[u8], Option<u64>, u64) -> Result<(), i32>) -> bool {
    let mut fitted = true;
    for c in changes {
        if c.guarded && read(&c.key) != c.was {
            continue;
        }
        let flags = if !c.guarded { 0 } else if c.was.is_none() { BPF_NOEXIST } else { BPF_EXIST };
        match write(&c.key, c.to, flags) {
            Ok(()) => {}
            Err(e) if c.to.is_none() || e == libc::EEXIST || e == libc::ENOENT => {}
            Err(_) => fitted = false,
        }
    }
    fitted
}

/// One change the keeper makes to the listeners table: at `key`, from what
/// it read there, `was`, none for no entry, to `to`, none to take it away;
/// made only where the entry is still as read, so a program's newer word
/// stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub key: [u8; super::net::LISTEN_KEY],
    pub was: Option<Vec<u8>>,
    pub to: Option<[u8; super::net::LISTEN_VALUE]>,
}

/// What `current`'s entries held by a socket are, each key with its
/// cookie, for the next pass's [`settle`].
pub fn held_now(current: &[(Vec<u8>, Vec<u8>)]) -> std::collections::HashSet<Vec<u8>> {
    current.iter().filter(|(_, v)| !super::net::listen_stale(v)).map(|(k, v)| [&k[..], v.get(8..16).unwrap_or(&[])].concat()).collect()
}

/// The listeners table brought to what the kernel's dump of the namespace
/// `netns` shows, `dumped`, each socket's key with its holder and cookie,
/// from `current`, the table's entries now, each looked up by its key once,
/// so a pass is linear in both. Every key the dump shows is judged: one the
/// table lacks, or holds stale, put with its holder, a key two holders share
/// held outside; an entry held otherwise than the dump shows made the
/// stricter, outside, never a session's; a pending one, a stale entry a
/// session's bind replaced, made the session's only where the dump shows the
/// entry's own socket and the session's sockets alone. A stale key the dump
/// does not show is taken away; an entry of `netns` the dump does not show
/// that `before`, the last pass's [`held_now`], held with the same socket is
/// made stale, its socket gone or moved without its free finding it. What a
/// pass saw of the kernel's sockets: whether its dump was whole, each part
/// within its bound; the keys a socket of which was found in no process read,
/// `unseen`; and the keys a socket of which was found in a process not read
/// whole, past its descriptors' bound, `partly`, each key trusted apart, so
/// one process past its bound hides only what it holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Trust {
    pub whole: bool,
    pub unseen: std::collections::HashSet<[u8; super::net::LISTEN_KEY]>,
    pub partly: std::collections::HashSet<[u8; super::net::LISTEN_KEY]>,
}

impl Trust {
    /// A pass that saw everything.
    #[cfg(test)]
    pub fn whole() -> Trust {
        Trust { whole: true, ..Trust::default() }
    }

    /// Whether every socket of the key `k` was seen whole.
    fn full(&self, k: &[u8; super::net::LISTEN_KEY]) -> bool {
        self.whole && !self.unseen.contains(k) && !self.partly.contains(k)
    }
}

pub fn settle(netns: u32, dumped: &[([u8; super::net::LISTEN_KEY], u64, u64)], current: &[(Vec<u8>, Vec<u8>)], before: &std::collections::HashSet<Vec<u8>>, trust: &Trust) -> Vec<Change> {
    use super::net::{listen_pending, listen_stale, listen_value, listen_value_stale};
    let word = |v: &[u8], at: usize| v.get(at..at + 8).and_then(|b| <[u8; 8]>::try_from(b).ok()).map_or(0, u64::from_le_bytes);
    let mut wanted: HashMap<[u8; super::net::LISTEN_KEY], (u64, Vec<u64>)> = HashMap::with_capacity(dumped.len());
    let mut order = Vec::new();
    for (k, holder, cookie) in dumped {
        match wanted.get_mut(k) {
            Some((h, cookies)) => {
                if *h != *holder {
                    *h = 0;
                }
                cookies.push(*cookie);
            }
            None => {
                wanted.insert(*k, (*holder, vec![*cookie]));
                order.push(*k);
            }
        }
    }
    let table: HashMap<&[u8], &Vec<u8>> = current.iter().map(|(k, v)| (&k[..], v)).collect();
    // A pass that saw only part of the sockets makes only changes that
    // hold an entry stricter: no key a session's, no promotion; with a cut
    // dump nothing taken away or made stale for being unseen; with holders
    // unread no demotion, since an unseen holder reads as none.
    let mut out = Vec::new();
    for k in &order {
        let (holder, cookies) = &wanted[k];
        let full = trust.full(k);
        let change = |to| Change { key: *k, was: table.get(&k[..]).map(|v| v.to_vec()), to: Some(to) };
        match table.get(&k[..]) {
            Some(v) if listen_pending(v) => {
                // The session it names alone, its own socket seen whole.
                if full && *holder != 0 && *holder == word(v, 0) && cookies.contains(&word(v, 8)) {
                    out.push(change(listen_value(*holder, word(v, 8))));
                }
            }
            Some(v) if !listen_stale(v) => {
                // Every socket's holders seen: an unseen holder could only
                // add to them, so a difference is a demotion.
                if !trust.unseen.contains(k) && word(v, 0) != 0 && word(v, 0) != *holder {
                    out.push(change(listen_value(0, word(v, 8))));
                }
            }
            // None, or stale: put, a session's pending where the key was
            // not seen whole, so every socket has its entry and the lost
            // count can settle.
            _ => {
                if full || *holder == 0 {
                    out.push(change(listen_value(*holder, cookies[0])));
                } else {
                    let mut v = listen_value(*holder, cookies[0]);
                    v[16..24].copy_from_slice(&super::net::LISTEN_PENDING.to_le_bytes());
                    out.push(change(v));
                }
            }
        }
    }
    for (k, v) in current {
        let Ok(key) = <[u8; super::net::LISTEN_KEY]>::try_from(&k[..]) else { continue };
        if !trust.whole || wanted.contains_key(&key) {
            continue;
        }
        if listen_stale(v) {
            out.push(Change { key, was: Some(v.clone()), to: None });
        } else if k[..4] == netns.to_le_bytes() && before.contains(&[&k[..], v.get(8..16).unwrap_or(&[])].concat()) {
            out.push(Change { key, was: Some(v.clone()), to: Some(listen_value_stale()) });
        }
    }
    out
}

/// The most connections on the forwarder's socket heard at once; one past
/// them is closed unheard.
pub const HEARERS_MAX: usize = 64;

/// The log's lines, at `now`, for a name the forwarder refused or let
/// through; none for anything else it says.
pub fn name_lines(names: &mut dns_wire::NamesSaid, said: &Said, now: std::time::Instant) -> Vec<String> {
    let (Said::Refused { port, name } | Said::Told { port, name }) = said else { return Vec::new() };
    let told = matches!(said, Said::Told { .. });
    let (say, held) = names.name(*port, name, told, now);
    let mut out: Vec<String> = held.map(|n| held_line(*port, told, n)).into_iter().collect();
    if say {
        let shown = crate::telling::visible(name.as_bytes());
        out.push(if told {
            format!("R-023: told of a session's lookup of {shown}, at Guard's forwarder's port {port}, let through: a lookup of names its profile may not ask, which would have been refused")
        } else {
            format!("R-023: Guard's forwarder refused a session's lookup of {shown}, at its port {port}, relayed nowhere: a lookup of names its profile may not ask")
        });
    }
    out
}

/// The line for `n` lookups at `port` held back.
pub fn held_line(port: u16, told: bool, n: u64) -> String {
    if told {
        format!("R-023: {n} more lookups let through by Guard's forwarder at its port {port} not named in the last minute")
    } else {
        format!("R-023: {n} more of Guard's forwarder's refused lookups at its port {port} held back in the last minute")
    }
}

/// Whether an admitted address's every admission has ended by `now`, so
/// the sweep takes it away.
pub fn admission_ended(v: &[u8], now: u64) -> bool {
    v.as_chunks::<8>().0.iter().all(|c| u64::from_le_bytes(*c) <= now)
}

/// The holder of a socket held by `holders`, each a process's session
/// key: theirs where they agree, none, outside, where they differ.
pub fn holder_of_all(holders: &[u64]) -> u64 {
    match holders.split_first() {
        Some((first, rest)) if rest.iter().all(|h| h == first) => *first,
        _ => 0,
    }
}

/// The path of the cgroup in Guard's hierarchy numbered `hid` in a
/// process's `/proc/PID/cgroup` text.
pub fn guard_path(text: &str, hid: i32) -> Option<String> {
    let prefix = format!("{hid}:");
    text.lines().find_map(|l| l.strip_prefix(&prefix).and_then(|rest| rest.split_once(':')).map(|(_, p)| p.to_owned()))
}

/// A namespace's inode from its link's text, `net:[4026531840]`.
pub fn ns_number(link: &str) -> Option<u32> {
    link.strip_prefix("net:[")?.strip_suffix(']')?.parse().ok()
}

/// An account's number in `/etc/passwd`'s text.
pub fn uid_of(passwd: &str, name: &str) -> Option<u32> {
    passwd.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next() == Some(name)).then(|| f.nth(1)).flatten().and_then(|u| u.parse().ok())
    })
}

/// Whether the forwarder's ports, `count` from `base`, reach the machine's
/// unprivileged port start, whose text is `start`
/// (`/proc/sys/net/ipv4/ip_unprivileged_port_start`), so any account may
/// take one while the forwarder is down.
pub fn ports_unprivileged(start: &str, base: u16, count: u16) -> bool {
    start.trim().parse::<u32>().is_ok_and(|s| u32::from(base) + u32::from(count.max(1)) > s)
}

/// Where the machine's unprivileged port start is read.
pub const UNPRIVILEGED_START: &str = "/proc/sys/net/ipv4/ip_unprivileged_port_start";

pub const PORTS_UNPRIVILEGED: &str = "GUARD'S FORWARDER'S PORTS ARE OPEN TO ANY ACCOUNT HERE: net.ipv4.ip_unprivileged_port_start is at or below them, \
     so while the forwarder is down another process may take one; a session's lookups are refused meanwhile, never sent there (R-023)";

/// How often the keeper reseeds the listeners table, sweeps and says what
/// the programs lost.
pub const KEEP_EVERY: std::time::Duration = std::time::Duration::from_secs(10);

/// The connections whose bytes the daemon itself could not count: the programs
/// add to their own word of the state map as they run, which a read and a write
/// from the daemon would undo.
#[derive(Default)]
pub struct Uncounted(std::sync::atomic::AtomicU64);

impl Uncounted {
    pub fn add(&self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// `losses`, the state map's words, with these.
    pub fn with(&self, mut losses: [u64; super::net::STATE_ENTRIES]) -> [u64; super::net::STATE_ENTRIES] {
        let sent = &mut losses[super::net::LOST_SENT as usize];
        *sent = sent.saturating_add(self.0.load(std::sync::atomic::Ordering::Relaxed));
        losses
    }
}

/// What the log says of the layer.
pub const LISTENERS_LOST: &str = "THE NETWORK LAYER'S LISTENERS TABLE COULD NOT KEEP A BIND OR A LISTEN: until a reseed settles it, a port of this machine no entry holds \
     is judged as a listener outside the session, refused to a script and told to an agent";
pub const MARKS_LOST: &str = "THE NETWORK LAYER COULD NOT MARK A SESSION'S LOOKUP FOR GUARD'S FORWARDER: such a lookup was judged by the address it asked";
pub const KEEPER_PARTIAL: &str = "THE NETWORK LAYER'S KEEPER SAW ONLY PART OF THIS MACHINE'S SOCKETS: for the listeners it could not see whole it made only \
     changes that hold an entry stricter, so a session's own listener there stays held outside while this lasts";
pub const KEEPER_SLOW: &str = "THE NETWORK LAYER'S KEEPER TOOK LONGER THAN ITS TEN SECONDS FOR A PASS: its listeners table is settled, its admissions swept \
     and a skipped recorder's listener kept that much later";
pub const COUNTS_LOST: &str ="the network layer could not count a session's refusal for the tripwire, its count map full";
pub const RECVMARKS_LOST: &str = "THE NETWORK LAYER COULD NOT MARK A RECEIVED SOCKET FOR ITS OWN LATER RE-CHECK: such a socket's own later send, address given or not, \
     went where its connection was judged to, as if it had never been received";
pub const SENT_LOST: &str = "the network layer could not count what some of a session's connections sent, so an amount past a limit may not be told (R-023)";
pub const FORWARDER_UP: &str = "Guard's forwarder of names answers: sessions' lookups are sent to it (R-023)";
pub const FORWARDER_DOWN: &str = "GUARD'S FORWARDER OF NAMES DOES NOT ANSWER: a script's and a content session's lookups are refused, closed, \
     and an agent's, an exposed session's and a remote login's go to the server asked, their destinations told by address alone";
/// [`FORWARDER_DOWN`] where a refusal is let through.
pub const FORWARDER_DOWN_TOLD: &str = "GUARD'S FORWARDER OF NAMES DOES NOT ANSWER: every session's lookups go to the server asked, a script's and a content session's \
     told as ones that would have been refused, and their destinations are told by address alone";

/// What is said of a forwarder that does not answer, `would` where a
/// refusal is let through.
pub fn forwarder_down(would: bool) -> &'static str {
    if would { FORWARDER_DOWN_TOLD } else { FORWARDER_DOWN }
}
pub const ADMITTED_FULL: &str = "THE ADMITTED MAP IS FULL: a listed name's addresses past its room are not admitted, so a script is refused them, closed";
pub const NET_NOT_JUDGED: &str = "A SESSION'S CONNECTIONS ARE NOT JUDGED BY WHERE THEY GO: the network layer's programs do not run, so a session reaches any \
     address and port by TCP, UDP or any other protocol, and this machine's listeners (R-023)";
pub const SENT_NOT_COUNTED: &str = "HOW MUCH A SESSION SENDS IS NOT COUNTED: its connections are judged by where they go alone, and no amount is told (R-023)";
pub const NAMES_UNKNOWN: &str = "THE WAY TO GUARD'S FORWARDER OF NAMES IS NOT IN PLACE: a script's and a content session's lookups are refused, closed, \
     and an agent's go to the server asked, told by address alone (R-023)";

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{HashMap, HashSet};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::IpAddr;
    use std::os::fd::{AsFd, AsRawFd, OwnedFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    use super::{ADMITTED_FULL, FORWARDER_UP, Naming, forwarder_down};
    use crate::config::Network;
    use crate::dns_wire::{self, Said};
    use crate::logging::Log;
    use crate::outside::net::{self, FLAG_FORWARDER, FLAG_REWRITE};
    use crate::outside::sys::Sys;

    /// This daemon's network namespace's inode, whose loopback holds the
    /// developer's services.
    pub fn net_inode() -> Option<u32> {
        let l = std::fs::read_link("/proc/self/ns/net").ok()?;
        super::ns_number(&l.to_string_lossy())
    }

    /// The kernel's monotonic clock, the programs' `bpf_ktime_get_ns`.
    fn now_ns() -> u64 {
        let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: fills the time it is given.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
        (t.tv_sec as u64) * 1_000_000_000 + t.tv_nsec as u64
    }

    /// The layer's maps the daemon writes, and what it writes them from.
    pub struct NetTables {
        sys: Arc<Sys>,
        prof: OwnedFd,
        admitted: OwnedFd,
        ranges: OwnedFd,
        listen: OwnedFd,
        ports: OwnedFd,
        marks: OwnedFd,
        state: OwnedFd,
        count: OwnedFd,
        sessions: OwnedFd,
        /// The connections noted for the count of what they send, where that
        /// is counted.
        flows: Option<OwnedFd>,
        uncounted: super::Uncounted,
        pub network: Network,
        observe: bool,
        flags: Mutex<u32>,
        /// Live connections of a forwarder's that said `HELLO`.
        up: Mutex<u32>,
        /// Guard's hierarchy's number, and each session's cgroup by its
        /// path, which the hierarchy's sink keeps, for a socket's holder.
        hid: i32,
        known: Arc<Mutex<HashMap<String, u64>>>,
        /// The names said refused or let through, and the connections heard
        /// now.
        names_said: Mutex<dns_wire::NamesSaid>,
        hearers: std::sync::atomic::AtomicUsize,
        /// The listeners table's entries held by a socket when the keeper
        /// last read it ([`super::held_now`]).
        before: Mutex<HashSet<Vec<u8>>>,
        /// One pass at a time, with the last one a telling asked for.
        pass: Mutex<super::Asked>,
    }

    impl NetTables {
        pub fn new(sys: Arc<Sys>, maps: &HashMap<&'static str, OwnedFd>, network: Network, observe: bool, hid: i32, known: Arc<Mutex<HashMap<String, u64>>>) -> std::io::Result<NetTables> {
            let dup = |n: &str| crate::outside::load::dup(maps.get(n).ok_or_else(|| std::io::Error::other(format!("no map {n}")))?);
            Ok(NetTables {
                prof: dup("netprof")?,
                admitted: dup("admitted")?,
                ranges: dup("netranges")?,
                listen: dup("netlisten")?,
                ports: dup("netports")?,
                marks: dup("dnsmarks")?,
                state: dup("netstate")?,
                count: dup("netcount")?,
                sessions: dup("sessions")?,
                flows: dup("netflows").ok(),
                uncounted: super::Uncounted::default(),
                sys,
                network,
                observe,
                flags: Mutex::new(0),
                up: Mutex::new(0),
                hid,
                known,
                names_said: Mutex::new(dns_wire::NamesSaid::new(dns_wire::NAMES_PER_MINUTE)),
                hearers: std::sync::atomic::AtomicUsize::new(0),
                before: Mutex::default(),
                pass: Mutex::default(),
            })
        }

        /// Every query mark a run before left taken away at the start, so a
        /// map a session filled is never kept: each live socket is marked
        /// again at its next query.
        pub fn clear_marks(&self) -> usize {
            let keys = self.sys.keys(self.marks.as_fd(), 8, 1 << 17).unwrap_or_default();
            keys.iter().filter(|k| self.sys.delete(self.marks.as_fd(), k).is_ok()).count()
        }

        /// The state map's words: what the programs could not keep, with what
        /// the daemon could not count.
        pub fn losses(&self) -> [u64; net::STATE_ENTRIES] {
            let mut out = [0; net::STATE_ENTRIES];
            for (i, o) in out.iter_mut().enumerate() {
                *o = self.sys.lookup(self.state.as_fd(), &(i as u32).to_le_bytes(), 8).ok().flatten().map_or(0, |v| u64::from_le_bytes(v[..8].try_into().unwrap_or([0; 8])));
            }
            self.uncounted.with(out)
        }

        /// One more whose bytes the daemon could not count.
        pub fn lose_sent(&self) {
            self.uncounted.add();
        }

        /// The connections noted, each by its socket's cookie, with its process
        /// and that one's start after boot, in nanoseconds.
        pub fn notes(&self) -> Vec<(u64, u32, u64)> {
            let Some(flows) = &self.flows else { return Vec::new() };
            let keys = self.sys.keys(flows.as_fd(), 8, crate::outside::sent::NOTED as usize).unwrap_or_default();
            keys.iter()
                .filter_map(|k| {
                    let v = self.sys.lookup(flows.as_fd(), k, crate::outside::sent::NOTE).ok().flatten()?;
                    let (pid, start) = crate::outside::sent::noted(&v)?;
                    Some((u64::from_le_bytes(k.as_slice().try_into().ok()?), pid, start))
                })
                .collect()
        }

        /// Take the note of the socket `cookie` away, its bytes uncounted.
        pub fn forget(&self, cookie: u64) {
            if self.flows.as_ref().is_some_and(|f| self.sys.delete(f.as_fd(), &cookie.to_le_bytes()).is_ok()) {
                self.lose_sent();
            }
        }

        /// Who holds `port` of `proto` on any address of this namespace, as
        /// the listeners table names them now, for a refusal's line of an
        /// unspecified destination (`super::port_holders`).
        pub fn port_holders(&self, proto: u8, port: u16) -> Vec<String> {
            let Some(netns) = net_inode() else { return Vec::new() };
            let key = net::listen_key(netns, proto, std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), port);
            let at = &key[..net::PORT_KEY];
            let entries: Vec<(Vec<u8>, Vec<u8>)> = self
                .sys
                .keys(self.listen.as_fd(), net::LISTEN_KEY, 1 << 17)
                .unwrap_or_default()
                .into_iter()
                .filter(|k| k.get(..net::PORT_KEY) == Some(at))
                .filter_map(|k| self.sys.lookup(self.listen.as_fd(), &k, net::LISTEN_VALUE).ok().flatten().map(|v| (k, v)))
                .collect();
            let known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
            super::port_holders(&entries, at, &known)
        }

        /// Whether nobody but the session `session` holds the TCP port `port`
        /// at `addr`, for a connection the programs classed
        /// [`policy::net::Class::OwnPending`]: the session was the last to
        /// listen there, and only a socket that shared the port with the one
        /// freed before it could be another's. A pass over the kernel's list
        /// is made to see, unless one is under way or [`super::Asked`] says
        /// otherwise, and only a whole one is believed.
        pub fn alone_at(&self, session: u64, addr: IpAddr, port: u16) -> bool {
            let Some(netns) = net_inode() else { return false };
            let Ok(mut last) = self.pass.try_lock() else { return false };
            let at = std::time::Instant::now();
            if let Some(alone) = last.known(at, (session, port)) {
                return alone;
            }
            let whole = matches!(self.reseed_now(), Ok((_, _, None)));
            let keys = [addr.to_canonical(), IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)].map(|a| net::listen_key(netns, 6, a, port));
            let alone = whole && keys.iter().all(|k| self.sys.lookup(self.listen.as_fd(), k, net::LISTEN_VALUE).is_ok_and(|v| v.is_none_or(|v| super::no_other(&v, session))));
            last.made(at, (session, port), alone);
            alone
        }

        /// One more in the state map's word `index`, as the programs count
        /// what they could not keep.
        fn lose(&self, index: u32) {
            let was = self.losses()[index as usize];
            let _ = self.sys.update(self.state.as_fd(), &index.to_le_bytes(), &(was + 1).to_le_bytes());
        }

        /// The listeners table brought to the kernel's dump of this
        /// namespace's listening and bound sockets (`super::settle`); where
        /// every socket fitted and none was lost meanwhile, the lost count
        /// settled, so a port no entry holds is again the kernel's to refuse.
        /// Gives how many were put, whether the lost count was settled, and
        /// what cut the pass where it saw only part of the sockets.
        pub fn reseed(&self) -> Result<(usize, bool, Option<String>), String> {
            let _one = self.pass.lock().unwrap_or_else(PoisonError::into_inner);
            self.reseed_now()
        }

        /// [`NetTables::reseed`], with `pass` held.
        fn reseed_now(&self) -> Result<(usize, bool, Option<String>), String> {
            let lost_before = self.losses()[net::LOST_LISTENERS as usize];
            let netns = net_inode().ok_or("this daemon's network namespace cannot be read")?;
            // Every process's holder, its session by its cgroup or none, and
            // its descriptors read first, each bounded; then the dump folded
            // key by key as it is read, each socket's holders from them, each
            // key trusted by what was seen of its own sockets.
            let known = self.known.lock().unwrap_or_else(PoisonError::into_inner).clone();
            let (holders, unread) = holders(|pid| {
                let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
                super::guard_path(&text, self.hid).and_then(|p| known.get(&p).copied()).unwrap_or(0)
            });
            let outside_unread = unread.holders.contains_key(&0);
            let mut sight = super::Sight::new(netns);
            // A UDP socket bound and connected as well as one bound alone,
            // so the dump shows every socket an entry may name.
            let udp = (1u32 << super::TCP_CLOSE) | (1 << super::TCP_ESTABLISHED);
            for (family, proto, states) in [(2u8, 6u8, 1u32 << super::TCP_LISTEN), (10, 6, 1 << super::TCP_LISTEN), (2, 17, udp), (10, 17, udp)] {
                dump(family, proto, states, |s| sight.add(proto, s, &holders, outside_unread))?;
            }
            let (dumped, trust, most) = sight.finish();
            // Past the bound the rest is not kept, counted as lost, so a port
            // no entry holds is judged as a listener outside the session,
            // closed.
            if !trust.whole {
                self.lose(net::LOST_LISTENERS);
            }
            let cut = cut_said(&unread, trust.whole, most, &known);
            // The port summary read before the table, so a bind made
            // between is in the table and never taken away from the summary.
            let ports_now: Vec<(Vec<u8>, Vec<u8>)> = self
                .sys
                .keys(self.ports.as_fd(), net::PORT_KEY, 1 << 17)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|k| self.sys.lookup(self.ports.as_fd(), &k, 8).ok().flatten().map(|v| (k, v)))
                .collect();
            let current: Vec<(Vec<u8>, Vec<u8>)> = self
                .sys
                .keys(self.listen.as_fd(), net::LISTEN_KEY, 1 << 17)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|k| self.sys.lookup(self.listen.as_fd(), &k, net::LISTEN_VALUE).ok().flatten().map(|v| (k, v)))
                .collect();
            let changes = {
                let mut before = self.before.lock().unwrap_or_else(PoisonError::into_inner);
                let changes = super::settle(netns, &dumped, &current, &before, &trust);
                *before = super::held_now(&current);
                changes
            };
            // Each change made only where the entry is still as read, a
            // key the table lacked put only while it still does. The lost
            // count settles where the dump was whole and every socket's entry
            // fitted, however its holders were read, since a key not seen
            // whole is put held outside.
            let mut fitted = trust.whole;
            let mut made = 0;
            let mut table: HashMap<Vec<u8>, Vec<u8>> = current.iter().cloned().collect();
            // The ports of keys the table had no room for, held outside in
            // the summary, which the table as left cannot show.
            let mut unfit: HashSet<[u8; net::PORT_KEY]> = HashSet::new();
            for c in &changes {
                let now = self.sys.lookup(self.listen.as_fd(), &c.key, net::LISTEN_VALUE).ok().flatten();
                if now != c.was {
                    continue;
                }
                match &c.to {
                    Some(v) => match self.sys.update_with(self.listen.as_fd(), &c.key, v, if c.was.is_none() { super::BPF_NOEXIST } else { super::BPF_EXIST }) {
                        Ok(()) => {
                            made += 1;
                            table.insert(c.key.to_vec(), v.to_vec());
                        }
                        Err(e) if matches!(e.raw_os_error(), Some(libc::EEXIST | libc::ENOENT)) => {}
                        Err(_) => {
                            fitted = false;
                            if let Ok(p) = <[u8; net::PORT_KEY]>::try_from(&c.key[..net::PORT_KEY]) {
                                unfit.insert(p);
                            }
                        }
                    },
                    None => {
                        if self.sys.delete(self.listen.as_fd(), &c.key).is_ok() {
                            table.remove(&c.key[..]);
                        }
                    }
                }
            }
            // The port summary brought towards the table as the pass left
            // it, a loosening in two passes and only where the summary is
            // still as read, a stricter change at once; of this namespace
            // alone, the one the dump reads, so another's summary is taken
            // away.
            let table: Vec<(Vec<u8>, Vec<u8>)> = table.into_iter().filter(|(k, _)| k.get(..4) == Some(&netns.to_le_bytes()[..])).collect();
            let mut desired = super::summarise(&table);
            for p in unfit {
                desired.insert(p, 0);
            }
            let changes = super::port_changes(&ports_now, &desired, trust.whole);
            let ports = self.ports.as_fd();
            fitted &= super::apply_port_changes(
                &changes,
                |k| self.sys.lookup(ports, k, 8).ok().flatten(),
                |k, to, flags| match to {
                    Some(h) => self.sys.update_with(ports, k, &h.to_le_bytes(), flags).map_err(|e| e.raw_os_error().unwrap_or(0)),
                    None => self.sys.delete(ports, k).map_err(|e| e.raw_os_error().unwrap_or(0)),
                },
            );
            let settled = fitted && lost_before != 0 && self.losses()[net::LOST_LISTENERS as usize] == lost_before && self.sys.update(self.state.as_fd(), &net::LOST_LISTENERS.to_le_bytes(), &0u64.to_le_bytes()).is_ok();
            Ok((made, settled, cut))
        }

        /// Admitted addresses whose every admission has ended taken away, and
        /// refusal counts of sessions gone. Gives how many of each.
        pub fn sweep(&self) -> (usize, usize) {
            let now = now_ns();
            let mut ended = 0;
            for k in self.sys.keys(self.admitted.as_fd(), 16, crate::outside::load::ADMITTED_MAX as usize * 2).unwrap_or_default() {
                if self.sys.lookup(self.admitted.as_fd(), &k, net::ADMITTED_SIZE).ok().flatten().is_some_and(|v| super::admission_ended(&v, now)) && self.sys.delete(self.admitted.as_fd(), &k).is_ok() {
                    ended += 1;
                }
            }
            let mut gone = 0;
            for k in self.sys.keys(self.count.as_fd(), 8, 1 << 15).unwrap_or_default() {
                let key = u64::from_le_bytes(k[..8].try_into().unwrap_or([0; 8]));
                let live = if key & (1 << 63) != 0 {
                    std::path::Path::new(&format!("/proc/{}", key as u32)).exists()
                } else {
                    self.sys.lookup(self.sessions.as_fd(), &k, crate::outside::reads::SESSION_SIZE).ok().flatten().is_some()
                };
                if !live && self.sys.delete(self.count.as_fd(), &k).is_ok() {
                    gone += 1;
                }
            }
            (ended, gone)
        }

        /// Every profile index's entry, with the flags as they are.
        pub fn write_profiles(&self) -> Result<(), String> {
            let flags = *self.flags.lock().unwrap_or_else(PoisonError::into_inner);
            for (i, e) in net::profile_table(&self.network.switches, self.observe, self.network.dns_port, flags).iter().enumerate() {
                self.sys.update(self.prof.as_fd(), &(i as u32).to_le_bytes(), e).map_err(|e| format!("the profiles map could not be written: {e}"))?;
            }
            Ok(())
        }

        /// A flag set or cleared, and the profiles written again where it
        /// changed.
        pub fn set_flag(&self, flag: u32, on: bool) -> Result<(), String> {
            {
                let mut f = self.flags.lock().unwrap_or_else(PoisonError::into_inner);
                let was = *f;
                *f = if on { was | flag } else { was & !flag };
                if *f == was {
                    return Ok(());
                }
            }
            self.write_profiles()
        }

        /// The lists' ranges in the trie.
        pub fn fill_ranges(&self) -> Result<usize, String> {
            let mut n = 0;
            for l in policy::net::LISTS {
                for (a, len) in l.ranges() {
                    let addr: IpAddr = a.parse().map_err(|_| format!("the list {} names a range {a} that is no address", l.name()))?;
                    let key = net::range_key(addr, *len);
                    let old = self.sys.lookup(self.ranges.as_fd(), &key, 4).ok().flatten().map_or(0, |v| u32::from_le_bytes(v[..4].try_into().unwrap_or([0; 4])));
                    self.sys.update(self.ranges.as_fd(), &key, &(old | (1 << l as u32)).to_le_bytes()).map_err(|e| format!("the ranges map could not be written: {e}"))?;
                    n += 1;
                }
            }
            Ok(n)
        }

        /// `addrs` admitted for `list` for their time to live, capped, and
        /// the grace; an admission renewed, never shortened.
        pub fn admit(&self, list: policy::net::List, ttl: u32, addrs: &[IpAddr]) -> Result<(), String> {
            let lasts = match self.network.test_grace {
                Some(g) => ttl.min(policy::net::TTL_CAP_SECS) + g,
                None => policy::net::admitted_for(ttl),
            };
            let until = now_ns() + u64::from(lasts) * 1_000_000_000;
            for a in addrs {
                let key = crate::outside::tables::addr_key(*a);
                let old = self.sys.lookup(self.admitted.as_fd(), &key, net::ADMITTED_SIZE).ok().flatten();
                let v = net::admitted_value(old.as_deref(), list, until);
                self.sys.update(self.admitted.as_fd(), &key, &v).map_err(|e| format!("{ADMITTED_FULL}: {e}"))?;
            }
            Ok(())
        }

        /// The listeners table seeded at the start from the kernel's list of
        /// this namespace's listening TCP and bound UDP sockets, each with its
        /// holder's session, by the process that holds its inode, from the
        /// sessions now, `cgroups`, before any session's cgroup is told to the
        /// sink. Gives how many.
        pub fn seed_listeners(&self, cgroups: &[(String, u64, Option<u64>)]) -> Result<usize, String> {
            {
                let mut known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
                for (p, id, _) in cgroups {
                    known.entry(p.clone()).or_insert(*id);
                }
            }
            self.reseed().map(|(n, ..)| n)
        }

        fn forwarder(&self, here: bool, log: &Log) {
            let mut up = self.up.lock().unwrap_or_else(PoisonError::into_inner);
            *up = if here { *up + 1 } else { up.saturating_sub(1) };
            let on = *up > 0;
            drop(up);
            let was = *self.flags.lock().unwrap_or_else(PoisonError::into_inner) & FLAG_FORWARDER != 0;
            if let Err(e) = self.set_flag(FLAG_FORWARDER, on) {
                log.warning(e);
            }
            if was != on {
                if on { log.info(FORWARDER_UP) } else { log.warning(self.down()) }
            }
        }

        /// The log's lines for a name the forwarder says.
        fn name_said(&self, said: &Said) -> Vec<String> {
            super::name_lines(&mut self.names_said.lock().unwrap_or_else(PoisonError::into_inner), said, std::time::Instant::now())
        }

        /// The lines for names held back whose minute is over.
        fn names_held(&self) -> Vec<String> {
            let due = self.names_said.lock().unwrap_or_else(PoisonError::into_inner).due(std::time::Instant::now());
            due.into_iter().map(|(port, told, n)| super::held_line(port, told, n)).collect()
        }

        /// What is said while the forwarder does not answer.
        pub fn down(&self) -> &'static str {
            forwarder_down(policy::net::would_refuse(&self.network.switches, self.observe))
        }

        /// Whether the way to the forwarder is attached.
        pub fn rewrite(&self, on: bool) -> Result<(), String> {
            self.set_flag(FLAG_REWRITE, on)
        }

        /// Whether Guard's forwarder of names currently answers, for
        /// `guard status` and `guard coverage`: its own process's own live
        /// state, read now, not its BPF groups, which attach whether or not it
        /// does.
        pub fn forwarder_up(&self) -> bool {
            *self.up.lock().unwrap_or_else(PoisonError::into_inner) > 0
        }
    }

    /// One dump of the kernel's Internet sockets, each given to `each` as
    /// it is read, none kept.
    fn dump(family: u8, proto: u8, states: u32, mut each: impl FnMut(&super::InetSock)) -> Result<(), String> {
        // SAFETY: a netlink socket of the socket diagnostics family.
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, libc::NETLINK_SOCK_DIAG) };
        if fd < 0 {
            return Err(format!("cannot open the socket diagnostics: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: the descriptor just made, owned from here.
        let fd = unsafe { <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) };
        let req = super::inet_request(1, family, proto, states);
        // SAFETY: sends the request's bytes on the descriptor.
        if unsafe { libc::send(fd.as_raw_fd(), req.as_ptr().cast(), req.len(), 0) } < 0 {
            return Err(format!("cannot ask for the sockets: {}", std::io::Error::last_os_error()));
        }
        let mut buf = vec![0u8; 65_536];
        for _ in 0..10_000 {
            // SAFETY: reads into the buffer, within its length.
            let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n <= 0 {
                return Err(format!("the sockets' dump ended early: {}", std::io::Error::last_os_error()));
            }
            let (s, done) = super::parse_inet(&buf[..n as usize])?;
            s.iter().for_each(&mut each);
            if done {
                return Ok(());
            }
        }
        Err("the sockets' dump did not end".into())
    }

    /// Each socket inode's holders, from every process's descriptors in
    /// `/proc`, each process's holder by `holder_of`, read within the
    /// bounds of [`super::read_holders`], so a session's descriptors bound
    /// a pass's work; and what was left unread, since a key whose sockets were
    /// not all seen is changed only the stricter way. `/proc` unread, every
    /// socket is unseen.
    fn holders(holder_of: impl FnMut(u32) -> u64) -> (super::Holders, super::Unread) {
        let Ok(procs) = std::fs::read_dir("/proc") else { return (HashMap::new(), super::Unread::default()) };
        let pids = procs.flatten().filter_map(|p| p.file_name().to_str().and_then(|s| s.parse::<u32>().ok()));
        let mut holder_of = holder_of;
        super::read_holders(pids.map(|pid| (pid, holder_of(pid))), |pid| {
            std::fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten().map(|f| {
                let l = std::fs::read_link(f.path()).ok()?;
                l.to_string_lossy().strip_prefix("socket:[").and_then(|r| r.strip_suffix(']')).and_then(|i| i.parse::<u32>().ok())
            })
        })
    }

    /// Who `holder` is, for a line: a session by its cgroup's path, from
    /// `known`, or the processes outside every session.
    fn who(holder: u64, known: &HashMap<String, u64>) -> String {
        if holder == 0 {
            return "outside every session".into();
        }
        match known.iter().find(|(_, h)| **h == holder) {
            Some((path, _)) => format!("of the session at {}", crate::telling::visible(path.as_bytes())),
            None => format!("of the session {holder:#x}"),
        }
    }

    /// What cut a pass that saw only part of the sockets, for
    /// [`super::KEEPER_PARTIAL`]'s line: the dump past its bound, with the
    /// holder of most of what it did not fold; each holder whose processes
    /// went unread past its bound in all; and each process read in part,
    /// by its number, name and executable, and its holder. None for a pass
    /// that saw every socket.
    fn cut_said(unread: &super::Unread, whole: bool, most: Option<u64>, known: &HashMap<String, u64>) -> Option<String> {
        let mut said = Vec::new();
        if !whole {
            said.push(format!("the kernel's dump past its bound, most of what it did not fold {}", most.map_or_else(|| "unknown".into(), |h| who(h, known))));
        }
        let mut holders: Vec<_> = unread.holders.iter().collect();
        holders.sort();
        for (h, n) in holders.into_iter().take(4) {
            said.push(format!("the processes {} past {} descriptors in all, {n} of them unread", who(*h, known), super::FDS_MAX));
        }
        for (pid, h) in unread.processes.iter().take(4) {
            let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
            let exe = std::fs::read_link(format!("/proc/{pid}/exe")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
            said.push(format!("process {pid} ({}, {}) {} read in part", crate::telling::visible(comm.trim_end().as_bytes()), crate::telling::visible(exe.as_bytes()), who(*h, known)));
        }
        if said.is_empty() { None } else { Some(said.join("; ")) }
    }

    /// The keeper, a thread of its own: every [`super::KEEP_EVERY`] the
    /// listeners table reseeded and settled, ended admissions and gone
    /// sessions' counts swept, and each rise in what the programs lost said
    /// loudly, once a minute at most. Its first pass at once, for a listen
    /// made between the start's seed and the programs' attach.
    pub fn keep(tables: Arc<NetTables>, log: Log) -> Result<(), String> {
        std::thread::Builder::new()
            .name("net-keeper".into())
            .spawn(move || {
                let said = log.clone();
                let ended = crate::watchdog::contained(move || {
                    let mut last = tables.losses();
                    let mut told: Option<std::time::Instant> = None;
                    let mut slow: Option<std::time::Instant> = None;
                    let mut partial: Option<std::time::Instant> = None;
                    let mut open = false;
                    let count = net::forwarder_ports(&tables.network.switches).len() as u16;
                    loop {
                        let began = std::time::Instant::now();
                        // The forwarder's ports open to any account, said
                        // when first seen.
                        let now_open = std::fs::read_to_string(super::UNPRIVILEGED_START).is_ok_and(|t| super::ports_unprivileged(&t, tables.network.dns_port, count));
                        if now_open && !open {
                            log.warning(super::PORTS_UNPRIVILEGED);
                        }
                        open = now_open;
                        match tables.reseed() {
                            Ok((_, true, _)) => log.info("R-023: the listeners table settled by a reseed: a port of this machine no entry holds is again the kernel's to refuse"),
                            Ok((_, _, Some(cut))) if partial.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) => {
                                log.warning(format!("{}: {cut}", super::KEEPER_PARTIAL));
                                partial = Some(std::time::Instant::now());
                            }
                            Ok(_) => {}
                            Err(e) => log.warning(format!("the network layer's listeners table could not be reseeded: {e}")),
                        }
                        let _ = tables.sweep();
                        tables.names_held().into_iter().for_each(|l| log.info(l));
                        // A pass longer than its period said, once a minute
                        // at most.
                        let took = began.elapsed();
                        if took > super::KEEP_EVERY && slow.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                            log.warning(format!("{}: {} ms", super::KEEPER_SLOW, took.as_millis()));
                            slow = Some(std::time::Instant::now());
                        }
                        let now = tables.losses();
                        if now.iter().zip(last.iter()).any(|(n, l)| n > l) && told.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                            for (i, words) in [super::LISTENERS_LOST, super::MARKS_LOST, super::COUNTS_LOST, super::RECVMARKS_LOST, super::SENT_LOST].iter().enumerate() {
                                if now[i] > last[i] {
                                    log.warning(format!("{words}: {} since last said", now[i] - last[i]));
                                }
                            }
                            told = Some(std::time::Instant::now());
                            last = now;
                        }
                        std::thread::sleep(super::KEEP_EVERY);
                    }
                });
                let Err(e) = ended;
                said.warning(format!("THE NETWORK LAYER'S KEEPER HAS STOPPED, so its listeners table is no longer reseeded and its admissions no longer swept: {e}"));
            })
            .map_err(|e| format!("cannot start the network layer's keeper: {e}"))?;
        Ok(())
    }

    /// The peer's account on a Unix connection.
    fn peer_uid(s: &UnixStream) -> Option<u32> {
        let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: reads the peer's credentials into `cred`.
        let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &mut len) };
        (r == 0).then_some(cred.uid)
    }

    /// One line from the forwarder, within its bound.
    fn line(r: &mut impl BufRead) -> Option<String> {
        let mut l = String::new();
        match r.take(dns_wire::LINE_MAX as u64 + 1).read_line(&mut l) {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(l.trim_end_matches('\n').to_owned()),
        }
    }

    /// The socket the forwarder asks on, owned by its account alone, and a
    /// thread to hear it: its table at `HELLO`, then its word that it
    /// answers, each admission written before its `OK`, and each name kept.
    pub fn serve(tables: Arc<NetTables>, naming: Arc<Mutex<Naming>>, log: Log) -> Result<(), String> {
        let n = &tables.network;
        let passwd = std::fs::read_to_string("/etc/passwd").map_err(|e| format!("cannot read /etc/passwd for the forwarder's account: {e}"))?;
        let uid = super::uid_of(&passwd, &n.dns_account).ok_or_else(|| format!("there is no account {} for Guard's forwarder", n.dns_account))?;
        let path = n.dns_socket.clone();
        if let Some(dir) = std::path::Path::new(&path).parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("cannot make {}: {e}", dir.display()))?;
        }
        let _ = std::fs::remove_file(&path);
        let l = UnixListener::bind(&path).map_err(|e| format!("cannot listen on {path}: {e}"))?;
        std::os::unix::fs::chown(&path, Some(uid), None).map_err(|e| format!("cannot give {path} to {}: {e}", n.dns_account))?;
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).map_err(|e| format!("cannot narrow {path}: {e}"))?;
        let table = dns_wire::table_lines(&super::forwarder_table(n, tables.observe));
        std::thread::Builder::new()
            .name("net-forwarder".into())
            .spawn(move || {
                let (said, down) = (log.clone(), tables.down());
                let ended = crate::watchdog::contained(move || {
                    for c in l.incoming() {
                        let Ok(c) = c else { continue };
                        if peer_uid(&c).is_none_or(|u| u != uid && u != 0) {
                            continue;
                        }
                        // A bounded number heard at once.
                        if tables.hearers.fetch_add(1, std::sync::atomic::Ordering::AcqRel) >= super::HEARERS_MAX {
                            tables.hearers.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                            continue;
                        }
                        let (tables, naming, log, table) = (Arc::clone(&tables), Arc::clone(&naming), log.clone(), table.clone());
                        let spawned = std::thread::Builder::new().name("net-forwarder-conn".into()).spawn({
                            let tables = Arc::clone(&tables);
                            move || {
                                hear(c, &tables, &naming, &log, &table);
                                tables.hearers.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                            }
                        });
                        if spawned.is_err() {
                            tables.hearers.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                        }
                    }
                });
                if let Err(e) = ended {
                    said.warning(format!("{down}: the thread that hears it stopped: {e}"));
                }
            })
            .map_err(|e| format!("cannot start the thread that hears the forwarder: {e}"))?;
        Ok(())
    }

    fn hear(c: UnixStream, tables: &NetTables, naming: &Mutex<Naming>, log: &Log, table: &str) {
        let _ = c.set_read_timeout(Some(Duration::from_secs(3)));
        let Ok(w) = c.try_clone() else { return };
        let mut w = w;
        let mut r = BufReader::new(c);
        let Some(first) = line(&mut r) else { return };
        match dns_wire::parse(&first) {
            Ok(Said::Hello) => {
                if w.write_all(table.as_bytes()).is_err() {
                    return;
                }
                tables.forwarder(true, log);
                // Up while it says so each second.
                while let Some(l) = line(&mut r) {
                    if dns_wire::parse(&l) != Ok(Said::Alive) {
                        break;
                    }
                }
                tables.forwarder(false, log);
            }
            Ok(Said::Admit { list, ttl, addresses }) => {
                let answer = match tables.admit(list, ttl, &addresses) {
                    Ok(()) => "OK\n",
                    Err(e) => {
                        log.warning(e);
                        "FULL\n"
                    }
                };
                let _ = w.write_all(answer.as_bytes());
            }
            Ok(Said::Name { name, addresses }) => naming.lock().unwrap_or_else(PoisonError::into_inner).put(&name, &addresses),
            Ok(said @ (Said::Refused { .. } | Said::Told { .. })) => tables.name_said(&said).into_iter().for_each(|l| log.info(l)),
            Ok(Said::Alive) | Err(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_daemon_could_not_count_is_said_with_the_programs() {
        use crate::outside::net::{LOST_SENT, STATE_ENTRIES};
        let u = Uncounted::default();
        let mut losses = [7; STATE_ENTRIES];
        assert_eq!(u.with(losses), losses);
        u.add();
        u.add();
        let said = u.with(losses);
        losses[LOST_SENT as usize] = 9;
        assert_eq!(said, losses);
    }

    /// The naming table keeps the last names, oldest forgotten, an IPv4
    /// address mapped in IPv6 named as itself; each address's last three
    /// names, the latest first, so one session's lookup never hides
    /// another's name for it.
    #[test]
    fn the_naming_table_keeps_the_last_names() {
        let mut n = Naming::default();
        let a: IpAddr = "203.0.113.66".parse().unwrap();
        n.put("exfil.guard.test", &[a]);
        assert_eq!(n.get(&a), ["exfil.guard.test"]);
        assert_eq!(n.get(&IpAddr::V6(Ipv4Addr::new(203, 0, 113, 66).to_ipv6_mapped())), ["exfil.guard.test"]);
        for name in ["b.test", "c.test", "b.test", "d.test"] {
            n.put(name, &[a]);
        }
        assert_eq!(n.get(&a), ["d.test", "b.test", "c.test"], "the last three, the latest first, each once");
        for i in 0..NAMES_MAX as u32 {
            n.put("x.test", &[IpAddr::V6(Ipv6Addr::from(u128::from(i) + 1))]);
        }
        assert!(n.get(&a).is_empty(), "the oldest forgotten");
        assert_eq!(n.by.len(), NAMES_MAX);
    }

    /// The forwarder's table: a port for each kind of names, from the
    /// first port given, none for a profile with no names, and each list's
    /// hosts with those added.
    #[test]
    fn the_forwarders_table_is_made_from_the_configuration() {
        let mut n = Network { switches: policy::net::Switches::default(), ..Network::default() };
        n.hosts.push((policy::net::List::Npm, "registry.guard.test".into()));
        let t = forwarder_table(&n, false);
        assert_eq!(t.ports.len(), super::super::net::forwarder_ports(&n.switches).len());
        assert!(t.ports.iter().enumerate().all(|(i, (p, ..))| *p == n.dns_port + i as u16));
        assert!(t.ports.iter().all(|(_, d, ..)| *d != policy::net::Dns::None));
        assert_eq!(t.lists_of("registry.guard.test"), vec![policy::net::List::Npm]);
        assert_eq!(t.lists_of("registry.npmjs.org"), vec![policy::net::List::Npm]);
        assert_eq!(dns_wire::parse_table(&dns_wire::table_lines(&t)), Ok(t));
    }

    /// Each script's port says its refusals are made with the layer on, and
    /// let through with it told or in observe mode; a port that may ask any
    /// name says neither.
    #[test]
    fn the_forwarders_table_says_whether_a_refusal_is_let_through() {
        use dns_wire::Refusals;
        use policy::net::{Dns, Switch, Switches};
        for (network, observe, want) in [(Switch::On, false, Refusals::Made), (Switch::Told, false, Refusals::LetThrough), (Switch::On, true, Refusals::LetThrough)] {
            let n = Network { switches: Switches { network, ..Switches::default() }, ..Network::default() };
            let t = forwarder_table(&n, observe);
            assert!(t.ports.iter().any(|(_, d, ..)| *d == Dns::Lists) && t.ports.iter().any(|(_, d, ..)| *d == Dns::Any));
            for (p, d, _, r) in &t.ports {
                assert_eq!(*r, if *d == Dns::Any { Refusals::Unsaid } else { want }, "{network:?} {observe} at {p}");
            }
            assert_eq!(dns_wire::parse_table(&dns_wire::table_lines(&t)), Ok(t));
        }
    }

    /// What is said of a forwarder down is what then happens: a script's
    /// lookups refused, or, where refusals are let through, told. Each
    /// begins alike, which status reads.
    #[test]
    fn a_forwarder_down_is_said_as_the_layer_is_set() {
        assert!(forwarder_down(false).contains("lookups are refused, closed"));
        assert!(!forwarder_down(true).contains("closed") && forwarder_down(true).contains("would have been refused"));
        for w in [false, true] {
            assert!(forwarder_down(w).starts_with("GUARD'S FORWARDER OF NAMES DOES NOT ANSWER: "));
        }
    }

    /// A dump's request asks for the family, protocol and states given;
    /// its reply gives each socket's address, port, inode and cookie, and
    /// says when it is done.
    #[test]
    fn the_kernels_sockets_are_asked_for_and_read() {
        let r = inet_request(7, 10, 17, 1 << TCP_CLOSE);
        assert_eq!(r.len(), 72);
        assert_eq!((r[16], r[17]), (10, 17));
        assert_eq!(u32::from_ne_bytes(r[20..24].try_into().unwrap()), 1 << TCP_CLOSE);
        let msg = |family: u8, addr: &[u8], port: u16, inode: u32, cookie: u64| {
            let mut d = vec![0u8; 72];
            d[0] = family;
            d[4..6].copy_from_slice(&port.to_be_bytes());
            d[8..8 + addr.len()].copy_from_slice(addr);
            d[44..48].copy_from_slice(&(cookie as u32).to_ne_bytes());
            d[48..52].copy_from_slice(&((cookie >> 32) as u32).to_ne_bytes());
            d[68..72].copy_from_slice(&inode.to_ne_bytes());
            let mut m = Vec::new();
            m.extend_from_slice(&(16 + d.len() as u32).to_ne_bytes());
            m.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
            m.extend_from_slice(&[0u8; 10]);
            m.extend_from_slice(&d);
            m
        };
        let mut buf = msg(2, &[127, 0, 0, 1], 8080, 4242, 0x1_0000_0007);
        buf.extend(msg(10, &Ipv6Addr::LOCALHOST.octets(), 53, 4243, u64::MAX));
        let (s, done) = parse_inet(&buf).unwrap();
        assert!(!done);
        assert_eq!(s[0], InetSock { addr: "127.0.0.1".parse().unwrap(), port: 8080, inode: 4242, cookie: 0x1_0000_0007 });
        assert_eq!((s[1].addr, s[1].cookie), (IpAddr::V6(Ipv6Addr::LOCALHOST), 0), "no cookie");
        let mut done_msg = vec![0u8; 20];
        done_msg[..4].copy_from_slice(&20u32.to_ne_bytes());
        done_msg[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
        assert!(parse_inet(&done_msg).unwrap().1);
        assert!(parse_inet(&buf[..30]).is_err(), "cut short");
    }

    /// A holder by its process's cgroup in Guard's hierarchy, by number;
    /// an account by its name; a namespace by its link.
    #[test]
    fn holders_accounts_and_namespaces_are_read() {
        let text = "13:name=systemd:/user.slice\n12:name=guard:/claude_code.200.5\n0::/user.slice\n";
        assert_eq!(guard_path(text, 12).as_deref(), Some("/claude_code.200.5"));
        assert_eq!(guard_path(text, 3), None);
        assert_eq!(uid_of("root:x:0:0::/root:/bin/sh\nguard-dns:x:998:998::/nonexistent:/usr/sbin/nologin\n", "guard-dns"), Some(998));
        assert_eq!(uid_of("root:x:0:0::/root:/bin/sh", "guard-dns"), None);
        assert_eq!(ns_number("net:[4026531840]"), Some(4_026_531_840));
        assert_eq!(ns_number("pid:[1]"), None);
    }
}

#[cfg(test)]
mod keeper_tests {
    use super::*;
    use crate::outside::net::{listen_key, listen_stale, listen_value, listen_value_stale, LISTEN_PENDING};

    fn stale() -> Vec<u8> {
        listen_value_stale().to_vec()
    }

    /// A pending entry, held outside, the session that would hold it named.
    fn pending(session: u64, cookie: u64) -> Vec<u8> {
        let mut v = listen_value(session, cookie).to_vec();
        v[16..24].copy_from_slice(&LISTEN_PENDING.to_le_bytes());
        v
    }

    /// Servers started together are each looked at; an answer is its own
    /// session's and port's alone, for two seconds; and a loop's passes are
    /// bounded, the rest told.
    #[test]
    fn a_pass_is_asked_for_each_port_and_a_bounded_number_of_times() {
        let start = std::time::Instant::now();
        let at = |ms: u64| start + std::time::Duration::from_millis(ms);
        let mut asked = Asked::default();
        assert_eq!(asked.known(at(0), (0x51, 3000)), None);
        asked.made(at(0), (0x51, 3000), true);
        assert_eq!(asked.known(at(1999), (0x51, 3000)), Some(true));
        assert_eq!(asked.known(at(10), (0x51, 8080)), None, "a second port at once");
        assert_eq!(asked.known(at(10), (0x52, 3000)), None, "another session's");
        asked.made(at(10), (0x51, 8080), false);
        assert_eq!(asked.known(at(20), (0x51, 8080)), Some(false));
        assert_eq!(asked.known(at(20), (0x51, 3000)), Some(true));
        assert_eq!(asked.known(at(2000), (0x51, 3000)), None, "looked at again");
        for n in 0..3 {
            asked.made(at(2000 + n), (0x51, 9000), true);
        }
        assert_eq!(asked.known(at(5000), (0x51, 4000)), Some(false), "passes enough: told");
        assert_eq!(asked.known(at(10_000), (0x51, 4000)), None, "the first is past");
        assert!(asked.0.len() < Asked::MOST);
    }

    #[test]
    fn a_port_is_a_sessions_alone_where_a_pass_leaves_no_other_holder() {
        assert!(no_other(&listen_value(0x51, 9), 0x51));
        assert!(no_other(&stale(), 0x51), "its server has stopped since");
        for (v, session) in [(listen_value(0, 9).to_vec(), 0x51), (listen_value(0x52, 9).to_vec(), 0x51), (pending(0x51, 9), 0x51), (listen_value(0, 9).to_vec(), 0), (Vec::new(), 0x51)] {
            assert!(!no_other(&v, session), "{v:?} for {session:#x}");
        }
    }

    /// The reseed: every key the dump shows judged: one the table lacks, or
    /// holds stale, put with the dump's holder, a key two holders share held
    /// outside; an entry the dump shows held otherwise made the stricter,
    /// outside, never made a session's; a pending one made the session's
    /// only where the dump shows its own socket and the session's sockets
    /// alone; a stale key no socket holds taken away; an entry of this
    /// namespace's that the last pass read and no socket now holds made
    /// stale, its socket gone or moved; each change carrying what it was
    /// read as, to be made only where the entry still is so.
    #[test]
    fn the_reseed_settles_the_table_by_what_the_kernel_shows() {
        const NS: u32 = 7;
        let k = |port| listen_key(NS, 6, "127.0.0.1".parse().unwrap(), port);
        let other_ns = listen_key(NS + 1, 6, "127.0.0.1".parse().unwrap(), 12);
        let dumped = vec![
            (k(1), 0x51, 11),
            (k(2), 0x52, 12),
            (k(3), 0x53, 13),
            (k(3), 0, 14),
            (k(4), 0x54, 15),
            (k(7), 0x57, 17),
            (k(8), 0x58, 18),
            (k(9), 0x59, 19),
            (k(9), 0, 20),
            (k(10), 0x5a, 21),
            (k(11), 0x5b, 23),
        ];
        let current = vec![
            (k(2).to_vec(), stale()),
            (k(4).to_vec(), listen_value(0x99, 99).to_vec()),
            (k(5).to_vec(), stale()),
            (k(6).to_vec(), listen_value(0, 16).to_vec()),
            (k(7).to_vec(), listen_value(0, 17).to_vec()),
            (k(8).to_vec(), pending(0x58, 18)),
            (k(9).to_vec(), pending(0x59, 19)),
            (k(10).to_vec(), pending(0x5a, 22)),
            (k(11).to_vec(), listen_value(0x5b, 23).to_vec()),
            (k(12).to_vec(), listen_value(0x5c, 24).to_vec()),
            (other_ns.to_vec(), listen_value(0x5c, 25).to_vec()),
        ];
        let before = held_now(&[(k(12).to_vec(), listen_value(0x5c, 24).to_vec()), (other_ns.to_vec(), listen_value(0x5c, 25).to_vec())]);
        let changes = settle(NS, &dumped, &current, &before, &Trust::whole());
        let to = |key: [u8; crate::outside::net::LISTEN_KEY]| changes.iter().find(|c| c.key == key).map(|c| c.to.map(|v| v.to_vec()));
        assert_eq!(to(k(1)), Some(Some(listen_value(0x51, 11).to_vec())), "one the table lacks");
        assert_eq!(changes.iter().find(|c| c.key == k(1)).unwrap().was, None);
        assert_eq!(to(k(2)), Some(Some(listen_value(0x52, 12).to_vec())), "one it holds stale");
        assert_eq!(changes.iter().find(|c| c.key == k(2)).unwrap().was, Some(stale()));
        assert_eq!(to(k(3)), Some(Some(listen_value(0, 13).to_vec())), "shared: outside");
        assert_eq!(to(k(4)), Some(Some(listen_value(0, 99).to_vec())), "held otherwise: the stricter");
        assert_eq!(to(k(5)), Some(None), "a stale key no socket holds taken away");
        assert_eq!(to(k(6)), None, "not read before: left");
        assert_eq!(to(k(7)), None, "outside, never made a session's");
        assert_eq!(to(k(8)), Some(Some(listen_value(0x58, 18).to_vec())), "pending, its socket the session's alone");
        assert_eq!(to(k(9)), None, "pending, shared");
        assert_eq!(to(k(10)), None, "pending, its own socket not shown");
        assert_eq!(to(k(11)), None, "as it is");
        assert_eq!(to(k(12)), Some(Some(stale())), "read before, held by no socket now");
        assert_eq!(to(other_ns), None, "another namespace's, which the dump does not show");
        assert_eq!(changes.len(), 7);
        assert!(!listen_stale(&changes.iter().find(|c| c.key == k(2)).unwrap().to.unwrap()));
        assert_eq!(holder_of_all(&[0x51, 0x51]), 0x51);
        assert_eq!(holder_of_all(&[0x51, 0]), 0, "differing: outside");
        assert_eq!(holder_of_all(&[]), 0);
    }

    /// Each port's summary, its strictest holder on any address, from the
    /// listeners table: a session's where every entry at the port is that
    /// session's own, none where any is held outside, stale or pending, or two
    /// differ; the summary map brought to it, each change carrying what it was
    /// read as, a port the table no longer holds taken away. A loosening in
    /// two passes, the first proposing it, held outside, the second making it,
    /// guarded, and only on a pass that saw every socket; a stricter change at
    /// once, unguarded.
    #[test]
    fn each_ports_summary_is_its_strictest_holder() {
        use crate::outside::net::PORT_PROPOSED;
        let k = |port, addr: &str| listen_key(7, 6, addr.parse().unwrap(), port);
        let table = vec![
            (k(80, "127.0.0.1").to_vec(), listen_value(0x51, 1).to_vec()),
            (k(81, "127.0.0.1").to_vec(), listen_value(0x51, 2).to_vec()),
            (k(81, "192.0.2.7").to_vec(), listen_value(0, 3).to_vec()),
            (k(82, "127.0.0.1").to_vec(), pending(0x51, 4)),
            (k(83, "127.0.0.1").to_vec(), stale()),
            (k(84, "127.0.0.1").to_vec(), listen_value(0x52, 5).to_vec()),
            (k(84, "::1").to_vec(), listen_value(0x52, 6).to_vec()),
            (k(86, "127.0.0.1").to_vec(), listen_value(0x51, 7).to_vec()),
            (k(86, "::1").to_vec(), listen_value(0x53, 8).to_vec()),
        ];
        let port = |p: u16| <[u8; crate::outside::net::PORT_KEY]>::try_from(&k(p, "127.0.0.1")[..crate::outside::net::PORT_KEY]).unwrap();
        let desired = summarise(&table);
        let want: HashMap<_, _> = [(port(80), 0x51), (port(81), 0), (port(82), 0), (port(83), 0), (port(84), 0x52), (port(86), 0)].into_iter().collect();
        assert_eq!(desired, want);
        let now = vec![(port(80).to_vec(), 0u64.to_le_bytes().to_vec()), (port(81).to_vec(), 0u64.to_le_bytes().to_vec()), (port(85).to_vec(), 0x51u64.to_le_bytes().to_vec())];
        let changes = port_changes(&now, &desired, true);
        let to = |p: u16| changes.iter().find(|c| c.key == port(p)).map(|c| (c.to, c.guarded));
        assert_eq!(to(80), Some((Some(PORT_PROPOSED | 0x51), false)), "the table's entries its session's alone: proposed");
        assert_eq!(changes.iter().find(|c| c.key == port(80)).unwrap().was, Some(0u64.to_le_bytes().to_vec()));
        assert_eq!(to(81), None, "as it is");
        assert_eq!(to(82), Some((Some(0), false)), "held outside at once");
        assert_eq!(to(84), Some((Some(PORT_PROPOSED | 0x52), false)));
        assert_eq!(changes.iter().find(|c| c.key == port(84)).unwrap().was, None);
        assert_eq!(to(85), Some((Some(PORT_PROPOSED), false)), "a port the table no longer holds: proposed for taking away");
        assert_eq!(changes.len(), 6);
        // The next pass, the table as it was.
        let now = vec![(port(80).to_vec(), (PORT_PROPOSED | 0x51).to_le_bytes().to_vec()), (port(84).to_vec(), (PORT_PROPOSED | 0x51).to_le_bytes().to_vec()), (port(85).to_vec(), PORT_PROPOSED.to_le_bytes().to_vec())];
        let changes = port_changes(&now, &desired, true);
        let to = |p: u16| changes.iter().find(|c| c.key == port(p)).map(|c| (c.to, c.guarded));
        assert_eq!(to(80), Some((Some(0x51), true)), "made the session's, where the proposal still stands");
        assert_eq!(to(84), Some((Some(PORT_PROPOSED | 0x52), false)), "another session's proposal: this one's proposed afresh");
        assert_eq!(to(85), Some((None, true)), "taken away, where the proposal still stands");
        let partial = port_changes(&now, &desired, false);
        assert!(partial.iter().all(|c| !c.guarded) && partial.iter().all(|c| c.key != port(80) && c.key != port(85)), "a pass that saw part of the sockets loosens nothing: {partial:?}");
    }

    /// What a pass may change rests on what it saw of each key. A key a cut
    /// dump may lack sockets of, or one of whose sockets was found in a
    /// process not read whole, is put held outside, a session's pending, never
    /// promoted; with a cut dump nothing is taken away or made stale for
    /// being unseen; a key of whose sockets one was found in no process is
    /// never demoted, while one whose holders were all seen is, since an
    /// unseen holder only adds to them. Every other key is settled as on a
    /// whole pass, however many others a process past its bound hid.
    #[test]
    fn a_partial_pass_makes_only_stricter_changes() {
        const NS: u32 = 7;
        let k = |port| listen_key(NS, 6, "127.0.0.1".parse().unwrap(), port);
        let dumped = vec![(k(1), 0x51, 11), (k(2), 0, 12), (k(3), 0x53, 13), (k(4), 0x54, 14), (k(5), 0x55, 15), (k(8), 0x58, 18)];
        let current = vec![
            (k(3).to_vec(), stale()),
            (k(4).to_vec(), pending(0x54, 14)),
            (k(5).to_vec(), listen_value(0x99, 15).to_vec()),
            (k(6).to_vec(), stale()),
            (k(7).to_vec(), listen_value(0x57, 17).to_vec()),
            (k(8).to_vec(), pending(0x58, 18)),
        ];
        let before = held_now(&current);
        let to = |changes: &[Change], key: [u8; crate::outside::net::LISTEN_KEY]| changes.iter().find(|c| c.key == key).map(|c| c.to.map(|v| v.to_vec()));
        let cut = settle(NS, &dumped, &current, &before, &Trust { whole: false, ..Trust::whole() });
        assert_eq!(to(&cut, k(1)), Some(Some(pending(0x51, 11))), "a session's key put pending, held outside");
        assert_eq!(to(&cut, k(2)), Some(Some(listen_value(0, 12).to_vec())), "one put held outside");
        assert_eq!(to(&cut, k(3)), Some(Some(pending(0x53, 13))), "a stale key put pending");
        assert_eq!(to(&cut, k(4)), None, "no promotion");
        assert_eq!(to(&cut, k(5)), Some(Some(listen_value(0, 15).to_vec())), "a demotion");
        assert_eq!(to(&cut, k(6)), None, "nothing deleted for being unseen");
        assert_eq!(to(&cut, k(7)), None, "nothing made stale for being unseen");
        let partly = Trust { partly: [k(1), k(4), k(5)].into_iter().collect(), ..Trust::whole() };
        let read = settle(NS, &dumped, &current, &before, &partly);
        assert_eq!(to(&read, k(1)), Some(Some(pending(0x51, 11))), "a holder in a process not read whole: pending");
        assert_eq!(to(&read, k(4)), None, "not promoted");
        assert_eq!(to(&read, k(5)), Some(Some(listen_value(0, 15).to_vec())), "its holders seen: demoted");
        assert_eq!(to(&read, k(8)), Some(Some(listen_value(0x58, 18).to_vec())), "another key promoted, whatever a process hid");
        assert_eq!(to(&read, k(6)), Some(None), "a whole dump still takes a stale key away");
        let unseen = Trust { unseen: [k(5)].into_iter().collect(), ..Trust::whole() };
        assert_eq!(to(&settle(NS, &dumped, &current, &before, &unseen), k(5)), None, "a socket found in no process: not demoted");
        let whole = settle(NS, &dumped, &current, &before, &Trust::whole());
        assert_eq!(to(&whole, k(1)), Some(Some(listen_value(0x51, 11).to_vec())));
        assert_eq!(to(&whole, k(4)), Some(Some(listen_value(0x54, 14).to_vec())), "promoted, its own session's socket alone");
        assert_eq!(to(&whole, k(7)), Some(Some(stale())));
    }

    fn sock(addr: &str, port: u16, inode: u32) -> InetSock {
        InetSock { addr: addr.parse().unwrap(), port, inode, cookie: u64::from(inode) }
    }

    /// The trust a pass builds from what it read, each key by its own sockets:
    /// a key whose socket was found in a process past its bound is partly
    /// seen, one whose socket was found in no process unseen, one found in two
    /// processes of two holders held by none, and every other key, however
    /// many a process hid, whole.
    #[test]
    fn a_pass_trusts_each_key_by_what_it_saw_of_its_sockets() {
        const NS: u32 = 7;
        let fds = |pid: u32| -> Vec<Option<u32>> {
            match pid {
                10 => std::iter::once(Some(100)).chain(std::iter::repeat_n(None, FDS_EACH)).collect(),
                20 | 21 => vec![None, Some(300)],
                22 => vec![Some(400)],
                _ => Vec::new(),
            }
        };
        let (holders, unread) = read_holders([(10, 0x51), (20, 0x51), (21, 0), (22, 0x52)].into_iter(), |pid| fds(pid).into_iter());
        assert_eq!(unread.processes, vec![(10, 0x51)], "the process past its bound");
        assert!(unread.holders.is_empty());
        let mut sight = Sight::new(NS);
        for (s, proto) in [(sock("127.0.0.1", 1, 100), 6), (sock("127.0.0.1", 2, 200), 6), (sock("127.0.0.1", 3, 300), 6), (sock("::1", 4, 400), 17)] {
            sight.add(proto, &s, &holders, false);
        }
        let (dumped, trust, _) = sight.finish();
        let k = |a: &str, p: u16, proto: u8| listen_key(NS, proto, a.parse().unwrap(), p);
        assert_eq!(dumped, vec![(k("127.0.0.1", 1, 6), 0x51, 100), (k("127.0.0.1", 2, 6), 0, 200), (k("127.0.0.1", 3, 6), 0, 300), (k("::1", 4, 17), 0x52, 400)]);
        assert!(trust.whole);
        assert_eq!(trust.partly, [k("127.0.0.1", 1, 6)].into_iter().collect(), "its socket in a process read in part");
        assert_eq!(trust.unseen, [k("127.0.0.1", 2, 6)].into_iter().collect(), "its socket in no process");
    }

    /// Sockets sharing one key, however many, by `SO_REUSEADDR`, are folded
    /// into it as the dump is read and never cut the pass; so one process's
    /// 65,537 UDP sockets on one port leave every other key, and the lost
    /// count's settling, as they were.
    #[test]
    fn many_sockets_sharing_a_key_never_cut_the_pass() {
        let mut holders: Holders = (1..=65_537).map(|i| (i, vec![(30, 0x53, true)])).collect();
        holders.insert(99_999, vec![(31, 0, true)]);
        let mut sight = Sight::new(7);
        for i in 1..=65_537 {
            sight.add(17, &sock("127.0.0.1", 5353, i), &holders, false);
        }
        sight.add(17, &sock("127.0.0.1", 6000, 99_999), &holders, false);
        let (dumped, trust, _) = sight.finish();
        assert!(trust.whole, "one key's many sockets do not cut the pass");
        assert!(dumped.iter().any(|(k, h, _)| *k == listen_key(7, 17, "127.0.0.1".parse().unwrap(), 6000) && *h == 0), "the developer's key past them seen");
    }

    /// An unspecified destination is refused where any address holds its port,
    /// which a hostile session can use against another's own server by binding
    /// the port anywhere; so the refusal's line names who holds the port on
    /// this machine, each session by its cgroup's path, once each.
    #[test]
    fn a_ports_holders_are_named_for_a_refusals_line() {
        let k = |port, addr: &str| listen_key(7, 6, addr.parse().unwrap(), port);
        let entries = vec![
            (k(80, "127.0.0.1").to_vec(), listen_value(0x51, 1).to_vec()),
            (k(80, "192.0.2.7").to_vec(), listen_value(0x52, 2).to_vec()),
            (k(80, "::1").to_vec(), listen_value(0x51, 3).to_vec()),
            (k(80, "10.0.0.1").to_vec(), listen_value(0, 4).to_vec()),
            (k(80, "10.0.0.2").to_vec(), stale()),
            (k(81, "127.0.0.1").to_vec(), listen_value(0x53, 5).to_vec()),
        ];
        let known: HashMap<String, u64> = [("/guard/s1".to_string(), 0x51), ("/guard/s2".to_string(), 0x52)].into_iter().collect();
        assert_eq!(port_holders(&entries, &k(80, "0.0.0.0")[..crate::outside::net::PORT_KEY], &known), vec!["the session at /guard/s1", "the session at /guard/s2", "processes outside the session's own"]);
        assert_eq!(port_holders(&entries, &k(82, "0.0.0.0")[..crate::outside::net::PORT_KEY], &known), Vec::<String>::new());
    }

    /// Past [`KEYS_MAX`] keys, more than the listeners table could hold
    /// whatever is done, the pass is cut, closed, and the holder of most of
    /// what it did not fold is named.
    #[test]
    fn keys_past_the_bound_cut_the_pass_and_name_their_holder() {
        let n = KEYS_MAX as u32 + 3;
        let holders: Holders = (0..n).map(|i| (i, vec![(50, if i < KEYS_MAX as u32 + 1 { 0 } else { 0x57 }, true)])).collect();
        let mut sight = Sight::new(7);
        for i in 0..n {
            let addr = format!("127.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255);
            sight.add(17, &sock(&addr, 1, i), &holders, false);
        }
        let (dumped, trust, most) = sight.finish();
        assert!(!trust.whole);
        assert_eq!(dumped.len(), KEYS_MAX);
        assert_eq!(most, Some(0x57), "the session holding most of the keys past the bound");
    }

    /// Each holder's processes are read within a bound of their own, so one
    /// session's descriptors, sixteen processes of [`FDS_EACH`] each and more,
    /// leave its own later processes unread and no other session's, nor those
    /// outside every session.
    #[test]
    fn one_holders_descriptors_hide_only_its_own_processes() {
        let procs: Vec<(u32, u64)> = (1..=17).map(|p| (p, 0x54)).chain([(100, 0x55), (101, 0)]).collect();
        let (holders, unread) = read_holders(procs.into_iter(), |pid| -> Box<dyn Iterator<Item = Option<u32>>> {
            match pid {
                100 => Box::new(std::iter::once(Some(500))),
                101 => Box::new(std::iter::once(Some(600))),
                _ => Box::new(std::iter::repeat_n(None, FDS_EACH)),
            }
        });
        assert_eq!(holders.get(&500), Some(&vec![(100, 0x55, true)]), "another session's process read");
        assert_eq!(holders.get(&600), Some(&vec![(101, 0, true)]), "and one outside every session");
        assert_eq!(unread.holders, [(0x54, 1)].into_iter().collect(), "the heavy session's own later process unread");
    }

    /// With a process outside every session unread, which may hold any socket,
    /// a key whose sockets were found in sessions' processes alone is partly
    /// seen, never made a session's; one found in a process outside is as
    /// seen.
    #[test]
    fn an_unread_process_outside_holds_sessions_keys_partly_seen() {
        let holders: Holders = [(700, vec![(40, 0x56, true)]), (800, vec![(41, 0x56, true), (42, 0, true)])].into_iter().collect();
        for outside_unread in [false, true] {
            let mut sight = Sight::new(7);
            sight.add(6, &sock("127.0.0.1", 7, 700), &holders, outside_unread);
            sight.add(6, &sock("127.0.0.1", 8, 800), &holders, outside_unread);
            let (_, trust, _) = sight.finish();
            let k = |p| listen_key(7, 6, "127.0.0.1".parse().unwrap(), p);
            assert_eq!(trust.partly.contains(&k(7)), outside_unread, "outside unread: {outside_unread}");
            assert!(!trust.partly.contains(&k(8)));
        }
    }

    /// The table's entries and the dump's sockets at `n` each, every
    /// socket's key apart from every entry's, each entry stale.
    #[allow(clippy::type_complexity)]
    fn apart(n: u32) -> (Vec<([u8; crate::outside::net::LISTEN_KEY], u64, u64)>, Vec<(Vec<u8>, Vec<u8>)>) {
        let ip = |b: u8, i: u32| IpAddr::V4(Ipv4Addr::new(127, b, (i >> 8) as u8, i as u8));
        let dumped = (0..n).map(|i| (listen_key(7, 17, ip(1, i), 1000), 0x52, u64::from(i) + 1)).collect();
        let current = (0..n).map(|i| (listen_key(7, 17, ip(2, i), 1000).to_vec(), stale())).collect();
        (dumped, current)
    }

    /// A pass is linear in the dump and the table, so a session's sockets and
    /// stale entries cannot make it take tens of seconds: the table's whole
    /// room of each, 65,536, which a pass that was not linear took 35 s over,
    /// optimised, within three unoptimised.
    #[test]
    fn the_keepers_pass_is_linear() {
        let (dumped, current) = apart(65_536);
        let t = std::time::Instant::now();
        let changes = settle(7, &dumped, &current, &Default::default(), &Trust::whole());
        assert!(t.elapsed() < std::time::Duration::from_secs(3), "{:?}", t.elapsed());
        assert_eq!(changes.len(), 2 * 65_536);
    }

    /// The pass's time at the table's whole room, printed: run with
    /// `--release --ignored --nocapture`.
    #[test]
    #[ignore = "a measure, not a check"]
    fn the_keepers_pass_measured() {
        for n in [4_096, 16_384, 65_536] {
            let (dumped, current) = apart(n);
            let t = std::time::Instant::now();
            let changes = settle(7, &dumped, &current, &Default::default(), &Trust::whole());
            println!("settle n={n} changes={} ms={}", changes.len(), t.elapsed().as_millis());
        }
    }

    /// The forwarder's ports said open to any account where the machine's
    /// unprivileged port start is at or below the last.
    #[test]
    fn the_forwarders_ports_are_said_open_below_the_unprivileged_start() {
        assert!(!ports_unprivileged("1024\n", 890, 4));
        assert!(ports_unprivileged("0\n", 890, 4));
        assert!(ports_unprivileged("893", 890, 4));
        assert!(!ports_unprivileged("894", 890, 4));
        assert!(!ports_unprivileged("unreadable", 890, 4));
    }

    /// A name let through is told once at its port, in words that say so; a
    /// refused one is said each time, both at the port's rate, and what was
    /// held back is counted in the words of its kind. Nothing else the
    /// forwarder says is a line here.
    #[test]
    fn a_name_let_through_is_told_once() {
        let mut s = dns_wire::NamesSaid::new(dns_wire::NAMES_PER_MINUTE);
        let t = std::time::Instant::now();
        let told = |port, name: &str| Said::Told { port, name: name.into() };
        let line = name_lines(&mut s, &told(890, "exfil.guard.test"), t);
        assert_eq!(line.len(), 1);
        assert!(line[0].starts_with("R-023: told of a session's lookup of exfil.guard.test,") && line[0].contains("let through") && line[0].contains("would have been refused"), "{line:?}");
        assert!(name_lines(&mut s, &told(890, "exfil.guard.test"), t).is_empty(), "once");
        for i in 1..dns_wire::NAMES_PER_MINUTE {
            assert_eq!(name_lines(&mut s, &told(890, &format!("n{i}.test")), t).len(), 1);
        }
        assert!(name_lines(&mut s, &told(890, "late.test"), t).is_empty(), "past the rate");
        let later = name_lines(&mut s, &told(890, "late.test"), t + std::time::Duration::from_secs(61));
        assert_eq!(later.len(), 2, "{later:?}");
        assert!(later[0].contains("1 more lookups let through") && later[1].contains("lookup of late.test"));
        for _ in 0..2 {
            let refused = name_lines(&mut s, &Said::Refused { port: 892, name: "exfil.guard.test".into() }, t);
            assert_eq!(refused.len(), 1);
            assert!(refused[0].contains("refused a session's lookup of exfil.guard.test") && refused[0].contains("relayed nowhere"));
        }
        assert!(held_line(892, false, 3).contains("3 more of Guard's forwarder's refused lookups"));
        assert!(name_lines(&mut s, &Said::Alive, t).is_empty() && name_lines(&mut s, &Said::Name { name: "a.test".into(), addresses: vec![] }, t).is_empty());
    }

    /// The Linux-only half gives each of these what it must: the table, made
    /// with the daemon's own mode, which the start passes; every name the
    /// forwarder says, logged; what was held back, said by the keeper with no
    /// later name; and a forwarder down, said as the layer is set.
    #[test]
    fn the_forwarders_answers_and_lines_are_wired_to_the_layers_setting() {
        let squeeze = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
        let me = squeeze(include_str!("netrun.rs").split("#[cfg(test)]\nmod tests {").next().unwrap());
        let run = squeeze(include_str!("run.rs"));
        for (what, text, n) in [
            ("the table", "let table = dns_wire::table_lines(&super::forwarder_table(n, tables.observe));", 1),
            ("handed to each hearer", "hear(c, &tables, &naming, &log, &table);", 1),
            ("a name", "Ok(said @ (Said::Refused { .. } | Said::Told { .. })) => tables.name_said(&said).into_iter().for_each(|l| log.info(l)),", 1),
            ("its lines", "super::name_lines(&mut self.names_said.lock().unwrap_or_else(PoisonError::into_inner), said, std::time::Instant::now())", 1),
            ("their rate", "names_said: Mutex::new(dns_wire::NamesSaid::new(dns_wire::NAMES_PER_MINUTE)),", 1),
            ("held back", "tables.names_held().into_iter().for_each(|l| log.info(l));", 1),
            ("down", "forwarder_down(policy::net::would_refuse(&self.network.switches, self.observe))", 1),
            ("said down", "if on { log.info(FORWARDER_UP) } else { log.warning(self.down()) }", 1),
            ("said stopped", "let (said, down) = (log.clone(), tables.down());", 1),
        ] {
            assert_eq!(me.matches(text).count(), n, "{what}");
        }
        assert_eq!(run.matches("config.network.clone(), config.mode == Mode::Observe, hid,").count(), 1);
        assert_eq!(run.matches("log.warning(format!(\"{}: {e}\", t.down()))").count(), 1);
    }

    /// An admitted address is swept once every list's admission has ended.
    #[test]
    fn an_admission_ended_for_every_list_is_swept() {
        let v = crate::outside::net::admitted_value(None, policy::net::List::Npm, 100);
        assert!(!admission_ended(&v, 99));
        assert!(admission_ended(&v, 100));
        let v = crate::outside::net::admitted_value(Some(&v), policy::net::List::Pypi, 200);
        assert!(!admission_ended(&v, 150), "PyPI's still stands");
    }
}
