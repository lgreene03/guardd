//! A session's connections, seen by reading its processes' sockets (R-023):
//! what the network layer has on macOS while no content filter answers. It
//! tells and never refuses, since a socket is read once it is connected or
//! connecting. A look sees one only while it is open, and of a program that
//! uses macOS's own network frameworks only that it holds a channel, so the
//! kernel's own feed of flows is read beside the looks (`sockets::flows`): it
//! gives each connection as it closes, however short, and where a channel
//! leads. Without the feed, those two are what is missed.
//!
//! Only processes in a session are read, but for the listeners of the whole
//! machine, read to tell a connection taken from one made and kept a second. A destination is known by its address alone. The hosts a
//! session may reach untold are looked up here by name, so that an address
//! of one of them is not told; a host that shares an address with one of
//! them is not told either.
//!
//! The feed also says how much each connection sent, which is added up here
//! for each session ([`Sent`]), whether or not where it leads is told.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use model::{AgentTag, ProcessInfo, ProcessKey};
use sockets::flows::Flow;
use sockets::{Inet, Proto};

/// How long between two looks: `curl` to a near host holds its connection
/// about this long.
pub const EVERY: Duration = Duration::from_millis(250);
/// The most processes one look takes, the most sockets it reads of each, and
/// how long it may read: past any of them it is cut short, counted, and the
/// next look goes on from there.
pub const MOST_PROCESSES: usize = 16_384;
pub const MOST_SOCKETS: usize = 2048;
pub const BUDGET: Duration = Duration::from_millis(100);
/// The most connections waiting for names, and the most remembered: past it
/// the half found longest ago is let go, and told again if open still.
pub const MOST_WAITING: usize = 1024;
const MOST_SEEN: usize = 65_536;
/// How long a connection no look finds stays remembered, so that one a look
/// cut short did not reach is not taken for a new one.
const FORGET: Duration = Duration::from_secs(60);
/// How many looks a connection is left for the machine's listeners to be read
/// whole, before it is taken for one made here.
const TRIES: u8 = 8;
/// A filter that answered within this is there to judge a connection first
/// seen now: it is asked before one is made.
pub const FILTER_THERE: Duration = Duration::from_secs(5);
/// How long the machine's listeners stay known once read.
const LISTENERS_KEPT: Duration = Duration::from_secs(1);
/// The first port the kernel gives a connection that names none of its own
/// (`net.inet.ip.portrange.first`), and the first an account other than root
/// may bind.
const EPHEMERAL: u16 = 49_152;
const UNPRIVILEGED: u16 = 1024;
/// The port the lists' hosts are fetched from.
const HTTPS: u16 = 443;
/// How long a connection to an address no list names waits for the lists'
/// hosts to be looked up again before it is judged by the names there are.
const WAIT: Duration = Duration::from_secs(15);
/// The least time between two look-ups, and how long an address stays a
/// host's after the last look-up that gave it.
const LOOK_UP_GAP: Duration = Duration::from_secs(10);
const KEPT: Duration = Duration::from_secs(3600);
/// How long between two askings of how much the open connections have sent, so
/// that one kept open is counted before it closes; each gives every flow on
/// the Mac.
pub const COUNT_EVERY: Duration = Duration::from_secs(5);
/// How many askings may leave out a flow whose count is remembered before it is
/// taken for one that closed unseen.
const COUNT_KEPT: u32 = 120;

/// One socket of a session's process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Open {
    pub key: ProcessKey,
    /// The kernel's handle for the socket, one however many processes hold it.
    pub handle: u64,
    pub socket: Inet,
}

/// What a look finds, known from one look to the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Id {
    /// A connection: its socket, its own port and where it leads. The port
    /// tells a new one from one whose socket the kernel used again.
    Socket(u64, u16, SocketAddr),
    /// A process that holds a network channel.
    Channel(ProcessKey),
    /// A process that sent datagrams with no connection.
    Unconnected(ProcessKey),
}

impl Open {
    pub fn id(&self) -> Id {
        Id::Socket(self.handle, self.socket.local.port(), self.socket.foreign)
    }
}

struct Seen {
    last: Instant,
    /// Judged, or waiting to be, so not to be given again.
    done: bool,
    /// Looks at which what listens at its port was not known.
    tries: u8,
}

/// What the looks have found, so that each is given until it is dealt with
/// and not after.
#[derive(Default)]
pub struct Watch {
    seen: HashMap<Id, Seen>,
    /// What listened when last read; None if that reading was not whole,
    /// which is kept as long, so that failing costs no more than succeeding.
    listeners: Option<(Instant, Option<Vec<SocketAddr>>)>,
    /// The look room was last made at.
    let_go: Option<Instant>,
    /// Those let go before they were dealt with.
    pub lost: u64,
    /// The connections dealt with, by what the kernel's feed gives of one
    /// too, so that its last report is not told again, and whether each was
    /// taken from another machine.
    dealt: HashMap<Way, (Instant, bool)>,
    /// Where a session's process listened, and when last.
    listened: HashMap<SocketAddr, Instant>,
    /// What each open flow had sent when last read, by when its socket was
    /// made, whether it is UDP's, and its own port: where a datagram's socket
    /// leads can change, and what it has sent goes on.
    counted: HashMap<(u64, bool, u16), Counted>,
    asked: u32,
    sent: Vec<Sent>,
}

struct Counted {
    bytes: u64,
    since: Instant,
    /// The asking it was last given at.
    asked: u32,
}

/// More bytes a session's process sent to another machine; `to` is None for
/// datagrams whose places the feed does not say.
#[derive(Clone, Debug)]
pub struct Sent {
    pub key: ProcessKey,
    pub tag: AgentTag,
    pub to: Option<SocketAddr>,
    pub bytes: u64,
    /// When its flow was first counted.
    pub since: Instant,
    pub image: Option<Arc<Image>>,
}

/// A connection's protocol, own port and other end.
type Way = (bool, u16, SocketAddr);

fn way(proto: Proto, local: SocketAddr, foreign: SocketAddr) -> Way {
    // A socket's own link-local address holds its interface where the feed's
    // holds nothing.
    let foreign = match foreign {
        SocketAddr::V6(v) if v.ip().is_unicast_link_local() => {
            let mut s = v.ip().segments();
            s[1] = 0;
            SocketAddr::new(IpAddr::from(s), v.port())
        }
        other => other,
    };
    (proto == Proto::Udp, local.port(), foreign)
}

/// How long a connection dealt with is remembered once no look finds it: the
/// kernel can keep one its other end does not close for a minute and more.
const DEALT: Duration = Duration::from_secs(600);

/// The most connections the feed gave kept until they are judged.
pub const MOST_HELD: usize = 8192;
/// How long a port is taken for one listened at after it was last seen so.
const LISTENED: Duration = Duration::from_secs(2);

/// A flow the feed gave, until it is judged.
#[derive(Clone, Copy, Debug)]
pub struct Held {
    pub flow: Flow,
    looks: u8,
}

/// One the feed gave that a session made to another machine: `to` is None for
/// datagrams sent with no connection, whose places it does not say.
#[derive(Clone, Debug)]
pub struct Found {
    pub key: ProcessKey,
    pub tag: AgentTag,
    pub to: Option<SocketAddr>,
    pub image: Option<Arc<Image>>,
}

/// The ports a resolver asks at, for every program on the machine.
const RESOLVING: [u16; 2] = [53, 853];
const NOWHERE: SocketAddr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);

fn away(f: &Flow) -> bool {
    leaves(&f.foreign) && f.foreign.ip() != f.local.ip()
}

/// Whose a flow is.
#[derive(Clone, Debug)]
pub enum Whom {
    /// This process of a session's, and what it ran where that is known.
    In(ProcessKey, AgentTag, Option<Arc<Image>>),
    /// A program's outside every session.
    Out,
    /// Not known, or not yet; `lost` if it may have been a session's once.
    Unknown { lost: bool },
}

/// The processes a question about `held` and `open` names.
pub fn asked(held: &[Held], open: &[Flow]) -> HashSet<u32> {
    held.iter().map(|h| &h.flow).chain(open).flat_map(|f| [f.pid, f.for_pid]).filter(|p| *p != 0).collect()
}

/// Whose `f` is of the process that made it, `by`, and the one it was made for,
/// which counts only where it says a destination: the system's resolver asks
/// for a process.
fn owner<'a>(f: &Flow, [by, made_for]: &'a [Whom; 2]) -> &'a Whom {
    let named = f.foreign != NOWHERE && !RESOLVING.contains(&f.foreign.port());
    match (by, made_for) {
        (Whom::In(..), _) => by,
        (_, Whom::In(..)) if named => made_for,
        (Whom::Unknown { .. }, _) => by,
        (_, Whom::Unknown { .. }) if named => made_for,
        _ => &Whom::Out,
    }
}

impl Watch {
    /// Whether `id`, found at `now`, is still to be dealt with.
    pub fn is_new(&mut self, id: Id, now: Instant) -> bool {
        if let Some(s) = self.seen.get_mut(&id) {
            s.last = now;
            return !s.done;
        }
        // Once a look, and never what this look found: what one look finds is
        // bounded by its time.
        if self.seen.len() >= MOST_SEEN && self.let_go.replace(now) != Some(now) {
            let mut at: Vec<Instant> = self.seen.values().map(|s| s.last).collect();
            let half = at.len() / 2;
            let middle = *at.select_nth_unstable(half).1;
            self.keep(|s| s.last > middle || s.last == now);
        }
        self.seen.insert(id, Seen { last: now, done: false, tries: 0 });
        true
    }

    /// `id`, if it is remembered, was found at `now`.
    pub fn still(&mut self, id: Id, now: Instant) {
        if let Some(s) = self.seen.get_mut(&id) {
            s.last = now;
        }
    }

    fn keep(&mut self, keep: impl Fn(&Seen) -> bool) {
        let lost = &mut self.lost;
        self.seen.retain(|_, s| {
            let kept = keep(s);
            *lost += u64::from(!kept && !s.done);
            kept
        });
    }

    /// `id` is one told nowhere: not remembered, so that many of them take no
    /// room from the rest.
    pub fn forget(&mut self, id: Id) {
        self.seen.remove(&id);
    }

    /// `id` was dealt with.
    pub fn done(&mut self, id: Id) {
        if let Some(s) = self.seen.get_mut(&id) {
            s.done = true;
        }
    }

    /// Of `open`, what a look at `now` found, each connection still to be
    /// dealt with that a process of a session made to another machine, and
    /// none it took from one. `listeners` reads every listener on the machine,
    /// and gives None if it could not read them all.
    pub fn new_in(&mut self, open: &[Open], now: Instant, listeners: &dyn Fn() -> Option<Vec<SocketAddr>>) -> Vec<Open> {
        self.listened.retain(|_, at| now.saturating_duration_since(*at) < LISTENED);
        for o in open.iter().filter(|o| o.socket.listening) {
            if self.listened.len() < MOST_SEEN {
                self.listened.insert(o.socket.local, now);
            }
        }
        let own: Vec<SocketAddr> = self.listened.keys().copied().collect();
        let kept = if self.dealt.len() < MOST_SEEN { DEALT } else { FORGET };
        self.dealt.retain(|_, (at, _)| now.saturating_duration_since(*at) < kept);
        // First, so that no room is made by letting go one that is still open.
        for o in open {
            self.still(o.id(), now);
            self.dealt.entry(way(o.socket.proto, o.socket.local, o.socket.foreign)).and_modify(|(at, _)| *at = now);
        }
        let mut new = Vec::new();
        for o in open {
            if o.socket.listening || !leaves(&o.socket.foreign) || o.socket.foreign.ip() == o.socket.local.ip() || !self.is_new(o.id(), now) {
                continue;
            }
            match self.taken(&o.socket, &own, now, listeners) {
                Some(true) => {
                    self.done(o.id());
                    self.dealt.insert(way(o.socket.proto, o.socket.local, o.socket.foreign), (now, true));
                }
                Some(false) => new.push(*o),
                None => {
                    let Some(s) = self.seen.get_mut(&o.id()) else { continue };
                    s.tries += 1;
                    if s.tries >= TRIES {
                        new.push(*o);
                    }
                }
            }
        }
        self.keep(|s| now.saturating_duration_since(s.last) < FORGET);
        new
    }

    /// `o`, found by a look at `now`, was dealt with or let through, so its
    /// last report from the feed is nothing new.
    pub fn deal(&mut self, o: &Open, now: Instant) {
        self.dealt.insert(way(o.socket.proto, o.socket.local, o.socket.foreign), (now, false));
    }

    /// Keep of `flows`, which the feed gave, those that may be a session's
    /// connection to another machine, in `held` until the next look. A datagram
    /// sent out by a socket that names no other machine, or no longer does, is
    /// kept with no destination.
    pub fn hold(&mut self, held: &mut Vec<Held>, flows: Vec<Flow>) {
        for mut flow in flows {
            // One still open is found by its socket, where it has one.
            if !flow.closed && !flow.framework {
                continue;
            }
            let udp = flow.proto == Proto::Udp;
            let to = flow.foreign.ip().to_canonical();
            let unset = to.is_unspecified();
            if !away(&flow) {
                // Not one to a multicast or broadcast address, by which what is
                // near is found.
                if udp && flow.closed && flow.sent_out > 0 && (unset || to.is_loopback() || flow.foreign.ip() == flow.local.ip()) {
                    flow.foreign = NOWHERE;
                } else if unset || !flow.framework {
                    continue;
                }
            } else if udp && flow.closed && flow.sent == 0 {
                // It asked by which address it would leave, and sent nothing.
                continue;
            }
            if held.len() >= MOST_HELD {
                self.lost += 1;
                continue;
            }
            held.push(Held { flow, looks: 0 });
        }
    }

    /// Of `held`, each a process of a session made to another machine and no
    /// look has dealt with; one whose process is not known yet is held on for
    /// [`TRIES`] looks. `whose` says whose each is, first by the process that
    /// made it and then by the one it was made for, if any, which counts only
    /// where it says a destination: the system's resolver asks for a process.
    pub fn judged(&mut self, held: &mut Vec<Held>, whose: &[[Whom; 2]], now: Instant, listeners: &dyn Fn() -> Option<Vec<SocketAddr>>) -> Vec<Found> {
        let own: Vec<SocketAddr> = self.listened.iter().filter(|(_, at)| now.saturating_duration_since(**at) < LISTENED).map(|(l, _)| *l).collect();
        let mut found = Vec::new();
        let mut whose = whose.iter();
        held.retain_mut(|h| {
            let f = h.flow;
            h.looks += 1;
            let last = h.looks >= TRIES;
            let Some(of) = whose.next() else { return !last };
            let to = Some(f.foreign).filter(|t| *t != NOWHERE);
            let (key, tag, image) = match owner(&f, of) {
                Whom::In(k, t, i) => (*k, t.clone(), i.clone()),
                Whom::Unknown { lost } => {
                    self.lost += u64::from(last && *lost);
                    return !last;
                }
                Whom::Out => return false,
            };
            if f.framework {
                // Where its channel leads is known, here or elsewhere.
                self.is_new(Id::Channel(key), now);
                self.done(Id::Channel(key));
            }
            if to.is_none() {
                self.count(&f, (key, &tag, &image), to, now);
                if self.is_new(Id::Unconnected(key), now) {
                    self.done(Id::Unconnected(key));
                    found.push(Found { key, tag, to, image });
                }
                return false;
            }
            if !away(&f) {
                return false;
            }
            let way = way(f.proto, f.local, f.foreign);
            let dealt = if f.closed { self.dealt.remove(&way) } else { self.dealt.get_mut(&way).map(|(at, taken)| (std::mem::replace(at, now), *taken)) };
            let taken = match dealt {
                Some((_, taken)) => Some(taken),
                None => {
                    let s = Inet { proto: f.proto, local: f.local, foreign: f.foreign, listening: false, dual: false };
                    self.taken(&s, &own, now, listeners)
                }
            };
            match taken {
                Some(true) => return false,
                None if !last => return true,
                _ => {}
            }
            self.count(&f, (key, &tag, &image), to, now);
            if dealt.is_some() {
                return false;
            }
            if !f.closed {
                self.dealt.insert(way, (now, false));
            }
            found.push(Found { key, tag, to, image });
            false
        });
        found
    }

    /// Count what each of `open`, the flows of sockets still open that the feed
    /// gave, has sent of late, `whose` saying whose each is as for
    /// [`Watch::judged`]. Nothing is told of where one leads, which a look at
    /// its socket does.
    pub fn count_open(&mut self, open: &[Flow], whose: &[[Whom; 2]], now: Instant, listeners: &dyn Fn() -> Option<Vec<SocketAddr>>) {
        let own: Vec<SocketAddr> = self.listened.iter().filter(|(_, at)| now.saturating_duration_since(**at) < LISTENED).map(|(l, _)| *l).collect();
        for (f, of) in open.iter().zip(whose) {
            let mut f = *f;
            let to = away(&f).then_some(f.foreign);
            if to.is_none() {
                // Datagrams that left this machine by a socket that names none.
                if f.proto != Proto::Udp || !f.foreign.ip().is_unspecified() || f.sent_out == 0 {
                    continue;
                }
                f.foreign = NOWHERE;
            }
            let Whom::In(key, tag, image) = owner(&f, of) else { continue };
            if to.is_some() {
                let s = Inet { proto: f.proto, local: f.local, foreign: f.foreign, listening: false, dual: false };
                let taken = match self.dealt.get(&way(f.proto, f.local, f.foreign)) {
                    Some((_, taken)) => Some(*taken),
                    None => self.taken(&s, &own, now, listeners),
                };
                // One not known yet is counted whole at the next asking.
                if taken != Some(false) {
                    continue;
                }
            }
            self.count(&f, (*key, tag, image), to, now);
        }
    }

    /// Note what `f` has sent since it was last counted.
    fn count(&mut self, f: &Flow, (key, tag, image): (ProcessKey, &AgentTag, &Option<Arc<Image>>), to: Option<SocketAddr>, now: Instant) {
        let udp = f.proto == Proto::Udp;
        // Less what a datagram's socket sent within this machine, where said.
        let bytes = if udp && (f.sent_out > 0 || to.is_none()) { f.sent_out } else { f.sent };
        let id = (f.start, udp, f.local.port());
        let (before, since) = self.counted.get(&id).map_or((0, now), |c| (c.bytes, c.since));
        if f.closed {
            self.counted.remove(&id);
        } else if self.counted.len() < MOST_SEEN || self.counted.contains_key(&id) {
            self.counted.insert(id, Counted { bytes: bytes.max(before), since, asked: self.asked });
        } else {
            // Counted whole as it closes.
            return;
        }
        let bytes = bytes.saturating_sub(before);
        if bytes > 0 {
            self.sent.push(Sent { key, tag: tag.clone(), to, bytes, since, image: image.clone() });
        }
    }

    /// The feed is asked for every open flow, and will give what each has sent.
    pub fn counting(&mut self) {
        self.asked = self.asked.wrapping_add(1);
        let asked = self.asked;
        self.counted.retain(|_, c| asked.wrapping_sub(c.asked) < COUNT_KEPT);
    }

    /// What was counted since this was last asked.
    pub fn sent(&mut self) -> Vec<Sent> {
        std::mem::take(&mut self.sent)
    }

    /// Whether the channel of `key`, still to be told, has waited long enough
    /// for the feed to say where it leads.
    pub fn waited(&mut self, key: ProcessKey) -> bool {
        self.seen.get_mut(&Id::Channel(key)).is_none_or(|s| {
            s.tries += 1;
            s.tries >= TRIES
        })
    }

    /// Whether `s` is a connection taken from another machine: one at the
    /// address of a listener, `own` being those of sessions. A port below
    /// [`UNPRIVILEGED`] at the other end is a service's, so the connection was
    /// made from here, whatever listens at its own port. A login's listener is
    /// launchd's, in no session, so the machine's are read for a port no
    /// connection is given by default; None if they could not be.
    fn taken(&mut self, s: &Inet, own: &[SocketAddr], now: Instant, listeners: &dyn Fn() -> Option<Vec<SocketAddr>>) -> Option<bool> {
        let takes = |l: &SocketAddr| l.port() == s.local.port() && (l.ip().is_unspecified() || l.ip().to_canonical() == s.local.ip().to_canonical());
        if s.proto != Proto::Tcp || s.foreign.port() < UNPRIVILEGED {
            return Some(false);
        }
        if own.iter().any(takes) {
            return Some(true);
        }
        if s.local.port() >= EPHEMERAL {
            return Some(false);
        }
        let fresh = self.listeners.as_ref().is_some_and(|(at, _)| now.saturating_duration_since(*at) < LISTENERS_KEPT);
        if !fresh {
            self.listeners = Some((now, listeners()));
        }
        self.listeners.as_ref()?.1.as_ref().map(|l| l.iter().any(takes))
    }
}

/// A program a session's process ran, and when, by the feed's clock.
#[derive(Debug)]
pub struct Image {
    pub tag: AgentTag,
    pub program: ProcessInfo,
    from: u64,
    until: AtomicU64,
}

/// The programs sessions ran of late, by process, so that a flow is the one's
/// that ran when it was made: a connection told once its process has ended, or
/// has run another program since. The newest [`MOST_RAN`].
#[derive(Default)]
pub struct Ran {
    by_pid: HashMap<u32, VecDeque<Arc<Image>>>,
    order: VecDeque<u32>,
    /// The processes some of whose were let go for room, when, and until when
    /// by the feed's clock the last of those ran.
    gone: HashMap<u32, (Instant, u64)>,
    /// The same in the order they were let go, so that the oldest are found
    /// without a search.
    gone_order: VecDeque<(Instant, u32)>,
}

const MOST_RAN: usize = 16_384;
const MOST_GONE: usize = 65_536;
/// How long after one was let go a flow may still be given that was its: the
/// kernel held one whose other end read nothing for over nine minutes.
const MAY_BE_LOST: Duration = Duration::from_secs(1200);

impl Ran {
    /// `program` runs from `at` in the session `tag`. What its process did
    /// before is its session's too, but for a session that starts with it.
    pub fn note(&mut self, tag: &AgentTag, program: &ProcessInfo, at: u64, now: Instant) {
        let key = program.token.key;
        let started = self.started(tag);
        let images = self.by_pid.entry(key.pid).or_default();
        if images.back().is_some_and(|i| i.program.token.key == key) {
            return;
        }
        if let Some(i) = images.back() {
            i.until.fetch_min(at, Ordering::Relaxed);
        }
        let from = if images.is_empty() && tag.root_token.key != key { started.min(at) } else { at };
        images.push_back(Arc::new(Image { tag: tag.clone(), program: program.clone(), from, until: AtomicU64::new(u64::MAX) }));
        self.order.push_back(key.pid);
        while self.order.len() > MOST_RAN {
            let Some(pid) = self.order.pop_front() else { break };
            if let Some(i) = self.by_pid.get_mut(&pid) {
                if let Some(old) = i.pop_front() {
                    self.gone.insert(pid, (now, old.until.load(Ordering::Relaxed)));
                    self.gone_order.push_back((now, pid));
                }
                if i.is_empty() {
                    self.by_pid.remove(&pid);
                }
            }
        }
        while let Some((at, pid)) = self.gone_order.front().copied() {
            if self.gone_order.len() <= MOST_GONE && now.saturating_duration_since(at) < MAY_BE_LOST {
                break;
            }
            self.gone_order.pop_front();
            // Not one let go again since.
            if self.gone.get(&pid).is_some_and(|(last, _)| *last == at) {
                self.gone.remove(&pid);
            }
        }
    }

    /// When the session of `tag` started, zero if that was not told: nothing a
    /// process of it holds from before is the session's.
    fn started(&self, tag: &AgentTag) -> u64 {
        // A session is named for its root's image, and a script's inside an
        // agent's may hold what the agent opened.
        let (pid, generation) = match &tag.outer {
            None => (tag.root_token.key.pid, tag.root_token.key.generation),
            Some(o) => match o.session.split_once('.').map(|(p, g)| (p.parse(), g.parse())) {
                Some((Ok(p), Ok(g))) => (p, g),
                _ => return 0,
            },
        };
        let Some(images) = self.by_pid.get(&pid) else { return 0 };
        images.binary_search_by_key(&generation, |i| i.program.token.key.generation).ok().and_then(|n| images.get(n)).map_or(0, |i| i.from)
    }

    /// `key` ended at `at`, or a process outside every session began as it, and
    /// with it what its process ran before, should an exec or an end since not
    /// have been told of.
    pub fn ended(&mut self, key: ProcessKey, at: u64) {
        if let Some(i) = self.by_pid.get(&key.pid).and_then(VecDeque::back).filter(|i| i.program.token.key.generation <= key.generation) {
            i.until.fetch_min(at, Ordering::Relaxed);
        } else if let Some((_, until)) = self.gone.get_mut(&key.pid) {
            *until = at.min(*until);
        }
    }

    /// Whose a flow of process `pid` made at `start` is, `live` being what
    /// lineage knows of processes now. One from before `guardd` started has no
    /// program noted, and is known by `live` alone.
    pub fn whose(&self, pid: u32, start: u64, live: &Live, now: Instant) -> Whom {
        let is = |i: &Arc<Image>| Whom::In(i.program.token.key, i.tag.clone(), Some(Arc::clone(i)));
        let now_out = matches!(live.get(&pid), Some(None));
        let images = self.by_pid.get(&pid);
        if let Some(images) = images {
            let after = if start == 0 { images.len() } else { images.partition_point(|i| i.from <= start) };
            if let Some(i) = after.checked_sub(1).and_then(|n| images.get(n)) {
                let until = i.until.load(Ordering::Relaxed);
                // One not told to have ended has, where its process is one
                // outside every session now.
                if start <= until && !(until == u64::MAX && now_out) {
                    return is(i);
                }
            }
        }
        match live.get(&pid) {
            Some(Some((key, tag))) if images.is_none() => Whom::In(*key, tag.clone(), None),
            _ if self.gone.get(&pid).is_some_and(|(at, until)| start <= *until && now.saturating_duration_since(*at) < MAY_BE_LOST) => Whom::Unknown { lost: true },
            _ if now_out || images.is_some_and(|i| i.front().is_some_and(|i| start < i.from)) => Whom::Out,
            _ => Whom::Unknown { lost: false },
        }
    }
}

/// Which process has a pid, and its session if it is in one
/// (`lineage::Tracker::by_pid`).
pub type Live = HashMap<u32, Option<(ProcessKey, AgentTag)>>;

/// The address of every listening TCP socket on this machine; None if they
/// were not all read within [`BUDGET`].
pub fn listeners() -> Option<Vec<SocketAddr>> {
    let scan = sockets::internet(sockets::Whose::All, Instant::now() + BUDGET).filter(|s| s.finished)?;
    Some(scan.held.iter().filter(|h| h.socket.listening).map(|h| h.socket.local).collect())
}

/// `held`, sorted, from the first process after `last`, the one a look cut
/// short read last, and round to it.
pub fn from_where_it_stopped<T>(mut held: Vec<(ProcessKey, T)>, last: Option<u32>) -> Vec<(ProcessKey, T)> {
    held.sort_unstable_by_key(|(k, _)| (k.pid, k.generation));
    if let Some(last) = last {
        let at = held.partition_point(|(k, _)| k.pid <= last);
        held.rotate_left(at);
    }
    held
}

/// Whether `to` is another machine's address: a port and an address, not this
/// machine's own loopback, nor a multicast or broadcast one, by which a
/// machine is found on its own network.
fn leaves(to: &SocketAddr) -> bool {
    let ip = to.ip().to_canonical();
    let broadcast = matches!(ip, IpAddr::V4(v) if v.is_broadcast());
    to.port() != 0 && !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() && !broadcast
}

/// The addresses of the hosts on the lists, of those packages are sent to, and
/// of the package hosts told less often, as last looked up.
#[derive(Default)]
pub struct Names {
    known: Mutex<Known>,
    wanted: AtomicBool,
}

#[derive(Default)]
struct Known {
    hosts: HashMap<&'static str, HashMap<IpAddr, Instant>>,
    /// When the last look-up to finish began.
    looked: Option<Instant>,
}

impl Known {
    /// Whether `host` was found at `to`'s address, which is then kept.
    fn is(&mut self, host: &str, to: SocketAddr, now: Instant) -> bool {
        self.hosts.get_mut(host).and_then(|a| a.get_mut(&to.ip().to_canonical())).map(|at| *at = now.max(*at)).is_some()
    }
}

impl Names {
    /// The host on `lists` that `to` is, at the port they are fetched from.
    /// Its address is kept while one connection to it is open, which is asked
    /// of at every look, and [`KEPT`] after.
    pub fn host(&self, to: SocketAddr, lists: policy::net::Lists, now: Instant) -> Option<&'static str> {
        self.found(to, lists, now).map(|(_, host)| host)
    }

    /// As [`Names::host`], with its list.
    pub fn found(&self, to: SocketAddr, lists: policy::net::Lists, now: Instant) -> Option<(policy::net::List, &'static str)> {
        self.among(policy::net::LISTS.into_iter().filter(|l| lists.has(*l)).flat_map(|l| l.hosts().iter().map(move |h| (l, *h))), to, now)
    }

    /// The registry whose packages are sent to `to`, and the host they are sent
    /// to: for the count of what a session sends, and never for whether it may
    /// reach it.
    pub fn published_to(&self, to: SocketAddr, now: Instant) -> Option<(policy::net::List, &'static str)> {
        self.among(policy::net::PUBLISHED_TO.into_iter().map(|(h, l)| (l, h)), to, now)
    }

    fn among(&self, mut hosts: impl Iterator<Item = (policy::net::List, &'static str)>, to: SocketAddr, now: Instant) -> Option<(policy::net::List, &'static str)> {
        if to.port() != HTTPS {
            return None;
        }
        let mut known = lock(&self.known);
        hosts.find(|(_, h)| known.is(h, to, now))
    }

    /// The package hosts told less often (`policy::often`) that `to` is,
    /// known as [`Names::host`] knows a listed one.
    pub fn packages(&self, to: SocketAddr, now: Instant) -> Vec<&'static str> {
        if to.port() != HTTPS {
            return Vec::new();
        }
        let mut known = lock(&self.known);
        policy::often::HOSTS.into_iter().filter(|h| known.is(h, to, now)).collect()
    }

    /// Whether a connection first seen at `since` can be judged at `now`:
    /// the hosts were looked up after it, or it has waited long enough. Asks
    /// for a look-up if not.
    pub fn settled(&self, since: Instant, now: Instant) -> bool {
        let done = lock(&self.known).looked.is_some_and(|l| l >= since) || now.saturating_duration_since(since) >= WAIT;
        if !done {
            self.wanted.store(true, Ordering::Relaxed);
        }
        done
    }

    /// Look the hosts up with `look` if a connection waits on it and the last
    /// time is not too near `now`.
    pub fn look_up(&self, now: Instant, look: &dyn Fn(&str) -> Vec<IpAddr>) {
        if lock(&self.known).looked.is_some_and(|l| now.saturating_duration_since(l) < LOOK_UP_GAP) || !self.wanted.swap(false, Ordering::Relaxed) {
            return;
        }
        // The lists' hosts first, each known at once, so that a slow resolver
        // does not hold them back for the rest.
        let published = policy::net::PUBLISHED_TO.map(|(h, _)| h);
        for host in policy::net::LISTS.into_iter().flat_map(|l| l.hosts()).copied().chain(published).chain(policy::often::HOSTS) {
            // Outside the lock: a look-up can take as long as the resolver likes.
            let ips = look(host);
            let mut known = lock(&self.known);
            let kept = known.hosts.entry(host).or_default();
            kept.extend(ips.into_iter().map(|ip| (ip.to_canonical(), now)));
            kept.retain(|_, at| now.saturating_duration_since(*at) < KEPT);
        }
        lock(&self.known).looked = Some(now);
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `host`'s addresses, from the system's resolver.
pub fn resolve(host: &str) -> Vec<IpAddr> {
    use std::net::ToSocketAddrs;
    (host, 443).to_socket_addrs().map(|a| a.map(|s| s.ip()).collect()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use policy::net::{List, Lists};

    fn open(handle: u64, local: &str, foreign: &str) -> Open {
        let socket = Inet { proto: Proto::Tcp, local: local.parse().unwrap(), foreign: foreign.parse().unwrap(), listening: foreign == "0.0.0.0:0", dual: false };
        Open { key: ProcessKey { pid: 7, generation: 1 }, handle, socket }
    }

    fn none() -> Option<Vec<SocketAddr>> {
        Some(Vec::new())
    }

    /// One look, each given dealt with.
    fn look(w: &mut Watch, open: &[Open], now: Instant) -> Vec<Open> {
        let new = w.new_in(open, now, &none);
        new.iter().for_each(|o| w.done(o.id()));
        new
    }

    fn tag_of(root: model::ProcessToken) -> AgentTag {
        AgentTag { kind: model::AgentKind::ClaudeCode, session: "7.1".into(), root_token: root, outer: None }
    }

    fn made(local: &str, foreign: &str) -> Flow {
        Flow { proto: Proto::Tcp, local: local.parse().unwrap(), foreign: foreign.parse().unwrap(), pid: 7, for_pid: 0, closed: true, framework: false, sent: 9, sent_out: 9, start: 100 }
    }

    fn mine() -> [Whom; 2] {
        let t = model::ProcessToken::for_test(7, 1);
        [Whom::In(t.key, tag_of(t), None), Whom::Out]
    }

    fn listening(local: &str) -> Open {
        Open { key: model::ProcessToken::for_test(7, 1).key, handle: 9, socket: Inet { proto: Proto::Tcp, local: local.parse().unwrap(), foreign: "0.0.0.0:0".parse().unwrap(), listening: true, dual: false } }
    }

    /// What `w` finds of `flows`, each the session's own process's.
    fn found(w: &mut Watch, flows: Vec<Flow>, now: Instant) -> Vec<Option<String>> {
        let mut held = Vec::new();
        w.hold(&mut held, flows);
        let whose: Vec<_> = held.iter().map(|_| mine()).collect();
        w.judged(&mut held, &whose, now, &|| Some(Vec::new())).iter().map(|f| f.to.map(|t| t.to_string())).collect()
    }

    /// One at a port a session listened at until just now is taken from another
    /// machine; a port only bound and closed is no listener's.
    #[test]
    fn a_flow_taken_at_a_listener_since_closed_is_not_told() {
        let now = Instant::now();
        let taken = made("10.0.0.2:8000", "203.0.113.9:50000");
        let told = [Some("203.0.113.9:50000".to_owned())];
        assert_eq!(found(&mut Watch::default(), vec![made("0.0.0.0:8000", "0.0.0.0:0"), taken], now), told);
        let mut w = Watch::default();
        w.new_in(&[listening("0.0.0.0:8000")], now, &|| None);
        assert!(found(&mut w, vec![taken], now + LISTENED / 2).is_empty());
        w.new_in(&[], now + LISTENED, &|| None);
        assert_eq!(found(&mut w, vec![taken], now + LISTENED), told);
    }

    #[test]
    fn what_waits_is_bounded_and_counted() {
        let now = Instant::now();
        let taken = made("10.0.0.2:8000", "203.0.113.9:50000");
        let (mut w, mut held) = (Watch::default(), Vec::new());
        w.hold(&mut held, vec![taken; MOST_HELD + 3]);
        assert_eq!((held.len(), w.lost), (MOST_HELD, 3));
        assert_eq!(asked(&[Held { flow: Flow { for_pid: 9, ..taken }, looks: 0 }], &[Flow { pid: 5, for_pid: 0, ..taken }]), HashSet::from([5, 7, 9]));
        // Of a process not known yet: held on for some looks and no more, and
        // counted if it may have been a session's.
        for (lost, more) in [(false, 0), (true, 1)] {
            let whose = [[Whom::Unknown { lost }, Whom::Out]];
            let (mut held, before) = (vec![Held { flow: taken, looks: 0 }], w.lost);
            for _ in 1..TRIES {
                assert!(w.judged(&mut held, &whose, now, &|| None).is_empty());
                assert_eq!(held.len(), 1);
            }
            assert!(w.judged(&mut held, &whose, now, &|| None).is_empty() && held.is_empty());
            assert_eq!(w.lost, before + more);
        }
    }

    /// What of UDP is told: not a connect that sent nothing, by which a program
    /// asks its own address; and what was sent out by a socket since connected
    /// to this machine is, with no place.
    #[test]
    fn a_datagram_is_told_by_whether_it_was_sent() {
        let now = Instant::now();
        let udp = |foreign: &str, sent, sent_out| Flow { proto: Proto::Udp, sent, sent_out, ..made("10.0.0.2:50000", foreign) };
        let one = |f| found(&mut Watch::default(), vec![f], now);
        assert!(one(udp("203.0.113.9:53", 0, 0)).is_empty());
        assert_eq!(one(udp("203.0.113.9:53", 9, 0)), [Some("203.0.113.9:53".to_owned())]);
        assert_eq!(one(udp("127.0.0.1:9", 9, 9)), [None]);
        assert_eq!(one(udp("0.0.0.0:0", 9, 9)), [None]);
        assert!(one(udp("127.0.0.1:9", 9, 0)).is_empty() && one(udp("0.0.0.0:0", 0, 0)).is_empty());
        assert!(one(udp("239.1.2.3:18083", 9, 9)).is_empty(), "what finds what is near");
        assert!(one(Flow { framework: true, closed: false, ..udp("0.0.0.0:0", 9, 9) }).is_empty(), "one still open, not connected yet");
        // This machine's own address.
        assert!(one(made("10.0.0.2:50000", "10.0.0.2:80")).is_empty());
    }

    /// The system's resolver asks for a process, by a socket connected nowhere
    /// or to a name server: neither is that process's connection. One another
    /// program makes for it anywhere else is.
    #[test]
    fn a_look_up_made_for_a_process_is_not_its_connection() {
        let now = Instant::now();
        let made_for = |foreign: &str, whose: [Whom; 2]| {
            let (mut w, mut held) = (Watch::default(), Vec::new());
            w.hold(&mut held, vec![Flow { proto: Proto::Udp, for_pid: 7, pid: 3, ..made("10.0.0.2:50000", foreign) }]);
            let n = w.judged(&mut held, &[whose], now, &|| None).len();
            assert!(held.is_empty());
            n
        };
        let [me, out] = mine();
        for (to, told) in [("0.0.0.0:0", 0), ("203.0.113.1:53", 0), ("203.0.113.1:853", 0), ("203.0.113.1:443", 1)] {
            assert_eq!(made_for(to, [out.clone(), me.clone()]), told, "{to}");
        }
        assert_eq!(made_for("0.0.0.0:0", [me, out]), 1, "its own");
    }

    /// One a look dealt with is not told as it closes, for as long as its
    /// socket stayed open and minutes after, and by either way a link-local
    /// address is written.
    #[test]
    fn a_connection_told_once_is_not_told_as_it_closes() {
        let t0 = Instant::now();
        let looked = |foreign: &str| Open { socket: Inet { foreign: foreign.parse().unwrap(), local: "10.0.0.2:50000".parse().unwrap(), listening: false, ..listening("0.0.0.0:1").socket }, ..listening("0.0.0.0:1") };
        for (look, feed) in [("203.0.113.9:443", "203.0.113.9:443"), ("[fe80:7::12]:443", "[fe80::12]:443")] {
            let (mut w, o) = (Watch::default(), looked(look));
            assert_eq!(w.new_in(&[o], t0, &|| None).len(), 1);
            w.done(o.id());
            w.deal(&o, t0);
            // Open for an hour, and closed by the other end minutes after.
            for s in 1..=60 {
                assert!(w.new_in(&[o], t0 + s * FORGET, &|| None).is_empty());
            }
            let after = t0 + 60 * FORGET + DEALT / 2;
            w.new_in(&[], after, &|| None);
            assert!(found(&mut w, vec![made("10.0.0.2:50000", feed)], after).is_empty(), "{look}");
            assert_eq!(found(&mut w, vec![made("10.0.0.2:50000", feed)], after).len(), 1, "another from the same port");
        }
    }

    /// The machine's listeners, where they could not be read, are asked for
    /// again before a connection is told as one made here.
    #[test]
    fn a_flow_waits_for_the_listeners_to_be_read() {
        let now = Instant::now();
        let mut w = Watch::default();
        let mut held = Vec::new();
        w.hold(&mut held, vec![made("10.0.0.2:8000", "203.0.113.9:50000")]);
        assert!(w.judged(&mut held, &[mine()], now, &|| None).is_empty() && held.len() == 1);
        let read = || Some(vec!["0.0.0.0:8000".parse().unwrap()]);
        assert!(w.judged(&mut held, &[mine()], now + LISTENERS_KEPT, &read).is_empty() && held.is_empty(), "taken");
    }

    #[test]
    fn many_connections_dealt_with_are_remembered_for_less_long() {
        let t0 = Instant::now();
        let mut w = Watch::default();
        for n in 0..MOST_SEEN {
            w.dealt.insert((false, (n % 60_000) as u16, SocketAddr::new(IpAddr::from([10, 0, (n / 60_000) as u8, 1]), 443)), (t0, false));
        }
        assert_eq!(w.dealt.len(), MOST_SEEN);
        w.new_in(&[], t0 + FORGET, &|| None);
        assert!(w.dealt.is_empty());
    }

    /// A channel the feed says leads within this machine, or to a place told,
    /// is not told as one Guard could not read.
    #[test]
    fn a_channel_the_feed_explains_is_settled() {
        let now = Instant::now();
        let key = model::ProcessToken::for_test(7, 1).key;
        let mut w = Watch::default();
        assert!(w.is_new(Id::Channel(key), now) && !w.waited(key));
        assert!(found(&mut w, vec![Flow { framework: true, closed: false, ..made("127.0.0.1:50000", "127.0.0.1:80") }], now).is_empty());
        assert!(!w.is_new(Id::Channel(key), now));
        let mut w = Watch::default();
        w.is_new(Id::Channel(key), now);
        assert_eq!((1..=TRIES).filter(|_| w.waited(key)).count(), 1, "after some looks");
    }

    /// What `w` counts of `flows`, each the session's own process's: where it
    /// went, and how much.
    fn counts(w: &mut Watch, flows: &[Flow], now: Instant, listeners: &[&str]) -> Vec<(Option<String>, u64)> {
        let read = || Some(listeners.iter().map(|l| l.parse().unwrap()).collect());
        let open: Vec<Flow> = flows.iter().filter(|f| !f.closed && !f.framework).copied().collect();
        w.count_open(&open, &open.iter().map(|_| mine()).collect::<Vec<_>>(), now, &read);
        let mut held = Vec::new();
        w.hold(&mut held, flows.to_vec());
        let whose: Vec<_> = held.iter().map(|_| mine()).collect();
        w.judged(&mut held, &whose, now, &read);
        w.sent().iter().map(|s| (s.to.map(|t| t.to_string()), s.bytes)).collect()
    }

    /// Each byte once: as a connection goes on, as it closes, after another
    /// from the same port to the same place, and whether or not it was told;
    /// a count that goes down is no more bytes, nor fewer.
    #[test]
    fn what_a_connection_sent_is_counted_once() {
        let now = Instant::now();
        let place = "203.0.113.9:443";
        let flow = |sent, closed, start| Flow { sent, closed, start, ..made("10.0.0.2:50000", place) };
        for framework in [false, true] {
            let mut w = Watch::default();
            let mut one = |sent, closed, start| counts(&mut w, &[Flow { framework, ..flow(sent, closed, start) }], now, &[]).iter().map(|(to, n)| (to.as_deref() == Some(place), *n)).collect::<Vec<_>>();
            assert_eq!(one(100, false, 1), [(true, 100)]);
            assert_eq!(one(100, false, 1), []);
            assert_eq!([one(250, false, 1), one(40, false, 1), one(250, false, 1), one(260, false, 1)], [vec![(true, 150)], vec![], vec![], vec![(true, 10)]]);
            assert_eq!([one(300, true, 1), one(70, false, 2), one(70, true, 2), one(5, true, 3)], [vec![(true, 40)], vec![(true, 70)], vec![], vec![(true, 5)]], "framework: {framework}");
        }
        // Its last report, of one a look told of.
        let (mut w, o) = (Watch::default(), Open { socket: Inet { proto: Proto::Tcp, local: "10.0.0.2:50000".parse().unwrap(), foreign: place.parse().unwrap(), listening: false, dual: false }, ..listening("0.0.0.0:1") });
        w.deal(&o, now);
        assert_eq!(counts(&mut w, &[flow(300, true, 1)], now, &[]), [(Some(place.to_owned()), 300)]);
        assert!(w.counted.is_empty());
        // Two begun at one moment, from two ports or by two protocols.
        let mut w = Watch::default();
        for (local, proto) in [("10.0.0.2:50000", Proto::Tcp), ("10.0.0.2:50001", Proto::Tcp), ("10.0.0.2:50001", Proto::Udp)] {
            let f = Flow { proto, sent: 70, sent_out: 70, closed: false, start: 1, ..made(local, place) };
            assert_eq!(counts(&mut w, &[f], now, &[]), [(Some(place.to_owned()), 70)], "{local} {proto:?}");
        }
        // When it was first counted, by which its place's name is waited for.
        let mut w = Watch::default();
        for (sent, at) in [(1, now), (2, now + COUNT_EVERY)] {
            w.count_open(&[flow(sent, false, 1)], &[mine()], at, &|| None);
        }
        assert!(w.sent().iter().map(|s| s.since).eq([now, now]));
    }

    /// What stays on this machine, what another machine asked for of a server
    /// here, and what no session's process sent are not counted.
    #[test]
    fn what_a_session_did_not_send_out_is_not_counted() {
        let now = Instant::now();
        let mut w = Watch::default();
        let open = |local: &str, foreign: &str| Flow { closed: false, ..made(local, foreign) };
        let udp = |foreign: &str, sent_out| Flow { proto: Proto::Udp, sent_out, ..open("10.0.0.2:50001", foreign) };
        for closed in [false, true] {
            for f in [open("127.0.0.1:50000", "127.0.0.1:80"), open("[::1]:50000", "[::1]:80"), open("10.0.0.2:50000", "10.0.0.2:80"), udp("127.0.0.1:9", 0), udp("0.0.0.0:0", 0), udp("239.1.2.3:18083", 9)] {
                assert_eq!(counts(&mut w, &[Flow { closed, ..f }], now, &[]), [], "{f:?}");
            }
            assert_eq!(counts(&mut w, &[Flow { closed, ..open("10.0.0.2:8000", "203.0.113.9:50000") }], now, &["0.0.0.0:8000"]), [], "taken, closed: {closed}");
        }
        // Taken where a session's process listens, and closed once that has.
        w.new_in(&[listening("0.0.0.0:61000"), Open { handle: 10, socket: Inet { listening: false, foreign: "203.0.113.9:50000".parse().unwrap(), local: "10.0.0.2:61000".parse().unwrap(), ..listening("0.0.0.0:1").socket }, ..listening("0.0.0.0:1") }], now, &none);
        let served = open("10.0.0.2:61000", "203.0.113.9:50000");
        assert_eq!(counts(&mut w, &[served], now, &[]), []);
        assert_eq!(counts(&mut w, &[Flow { closed: true, ..served }], now + LISTENED, &[]), []);
        // One whose listener could not be looked for is counted once it is.
        let from_low = open("10.0.0.2:8000", "198.51.100.9:50000");
        w.listeners = None;
        w.count_open(&[from_low], &[mine()], now, &|| None);
        assert!(w.sent().is_empty());
        assert_eq!(counts(&mut w, &[from_low], now + LISTENERS_KEPT, &[]).len(), 1);
        // Of no session, or of a process not known yet.
        for whose in [Whom::Out, Whom::Unknown { lost: true }] {
            w.count_open(&[open("10.0.0.2:50009", "203.0.113.9:443")], &[[whose, Whom::Out]], now, &|| Some(Vec::new()));
            assert!(w.sent().is_empty());
        }
    }

    /// Datagrams are counted by what left this machine, where that is said, and
    /// by a socket that names no place with none; one socket's go on from what
    /// it had sent, wherever it leads now.
    #[test]
    fn datagrams_are_counted_by_what_left_this_machine() {
        let now = Instant::now();
        let mut w = Watch::default();
        let mut one = |foreign: &str, sent, sent_out, closed| counts(&mut w, &[Flow { proto: Proto::Udp, sent, sent_out, closed, ..made("10.0.0.2:50000", foreign) }], now, &[]);
        let to = |a: &str| Some(a.to_owned());
        assert_eq!(one("203.0.113.9:443", 90, 0, false), [(to("203.0.113.9:443"), 90)], "not said by which interface");
        assert_eq!(one("203.0.113.9:443", 100, 95, false), [(to("203.0.113.9:443"), 5)]);
        assert_eq!(one("0.0.0.0:0", 1000, 100, false), [(None, 5)]);
        assert_eq!(one("[::]:0", 1000, 110, false), [(None, 10)]);
        assert_eq!(one("198.51.100.9:443", 1000, 120, false), [(to("198.51.100.9:443"), 10)]);
        assert_eq!(one("127.0.0.1:9", 2000, 125, true), [(None, 5)]);
        // Another program's, that the system's resolver sent to find a name.
        let [me, out] = mine();
        for foreign in ["0.0.0.0:0", "[::]:0", "203.0.113.1:53"] {
            w.count_open(&[Flow { proto: Proto::Udp, closed: false, pid: 3, for_pid: 7, ..made("10.0.0.2:50001", foreign) }], &[[out.clone(), me.clone()]], now, &|| None);
            assert!(w.sent().is_empty(), "{foreign}");
        }
    }

    /// What is remembered of open flows is bounded: one there is no room for is
    /// counted whole as it closes, and one never given again is let go, by how
    /// often the rest were asked for and not by time, in which no feed may have
    /// been read.
    #[test]
    fn the_open_flows_counted_are_bounded() {
        let now = Instant::now();
        let mut w = Watch::default();
        let flow = |start, sent, closed| Flow { sent, closed, start, ..made("10.0.0.2:50000", "203.0.113.9:443") };
        assert_eq!(counts(&mut w, &[flow(1, 10, false)], now, &[]).len(), 1);
        for n in 1..MOST_SEEN as u64 {
            w.counted.insert((n + 1000, false, 1), Counted { bytes: 1, since: now, asked: 0 });
        }
        assert_eq!([counts(&mut w, &[flow(2, 10, false)], now, &[]).len(), counts(&mut w, &[flow(2, 20, false)], now, &[]).len()], [0, 0]);
        assert_eq!(w.counted.len(), MOST_SEEN);
        assert_eq!(counts(&mut w, &[flow(1, 15, false), flow(2, 30, true)], now, &[]).iter().map(|(_, n)| *n).collect::<Vec<_>>(), [5, 30]);
        for _ in 1..COUNT_KEPT {
            w.counting();
        }
        assert_eq!(w.counted.len(), MOST_SEEN);
        assert_eq!(counts(&mut w, &[flow(1, 17, false)], now + KEPT, &[]).iter().map(|(_, n)| *n).collect::<Vec<_>>(), [2]);
        w.counting();
        assert_eq!(w.counted.len(), 1, "the one given of late");
    }

    /// Whose a flow is goes by what ran when it was made.
    #[test]
    fn a_flow_is_the_programs_that_ran_when_it_was_made() {
        let now = Instant::now();
        let tok = model::ProcessToken::for_test;
        let info = |t: model::ProcessToken, path: &str| ProcessInfo { pid: t.key.pid, token: t, path: path.into(), signing_id: None, team_id: None, code: None };
        let mut ran = Ran::default();
        // The session's root: a launcher ran in its process before.
        ran.note(&tag_of(tok(7, 5)), &info(tok(7, 5), "/claude"), 100, now);
        // A child that opened a connection, and then became another program.
        ran.note(&tag_of(tok(7, 5)), &info(tok(8, 1), "/bash"), 200, now);
        ran.note(&tag_of(tok(7, 5)), &info(tok(8, 2), "/ls"), 300, now);
        ran.note(&tag_of(tok(7, 5)), &info(tok(8, 2), "/ls"), 310, now);
        // A script's session inside it: what its process holds from the agent's.
        let script = AgentTag { outer: Some(model::Outer { kind: model::AgentKind::ClaudeCode, session: "7.5".into(), outside: None }), ..tag_of(tok(11, 1)) };
        ran.note(&script, &info(tok(12, 1), "/bash"), 500, now);
        ran.ended(tok(8, 2).key, 400);
        ran.ended(tok(8, 1).key, 1);
        let none = Live::new();
        let is = |pid, start, live: &Live| match ran.whose(pid, start, live, now) {
            Whom::In(_, _, image) => image.map_or("known", |i| if i.program.path == "/claude" { "claude" } else if i.program.path == "/bash" { "bash" } else { "ls" }),
            Whom::Out => "out",
            Whom::Unknown { lost } => if lost { "lost" } else { "unknown" },
        };
        assert_eq!([is(7, 99, &none), is(7, 100, &none), is(7, 9999, &none)], ["out", "claude", "claude"]);
        assert_eq!([is(8, 150, &none), is(8, 250, &none), is(8, 350, &none), is(8, 0, &none)], ["bash", "bash", "ls", "ls"], "a socket from before its fork is its session's");
        assert_eq!(is(8, 99, &none), "out", "one from before the session is not");
        assert_eq!([is(12, 99, &none), is(12, 150, &none)], ["out", "bash"]);
        // The pid is another program's since.
        assert_eq!([is(8, 401, &none), is(8, 401, &Live::from([(8, None)]))], ["unknown", "out"]);
        assert_eq!(is(8, 401, &Live::from([(8, Some((tok(8, 2).key, tag_of(tok(7, 5)))))])), "unknown", "not said to have ended yet");
        // One whose later exec was not told of ends with its process, and one
        // whose end was not is not taken for the program that has its pid now.
        let mut missed = Ran::default();
        missed.note(&tag_of(tok(7, 5)), &info(tok(10, 1), "/bash"), 100, now);
        assert!(matches!(missed.whose(10, 500, &Live::from([(10, None)]), now), Whom::Out));
        assert!(matches!(missed.whose(10, 500, &none, now), Whom::In(..)));
        missed.ended(tok(10, 3).key, 400);
        assert!(matches!(missed.whose(10, 500, &none, now), Whom::Unknown { lost: false }));
        assert!(matches!(missed.whose(10, 300, &Live::from([(10, None)]), now), Whom::In(..)), "made before it ended");
        // From before Guard started.
        assert_eq!([is(9, 5, &none), is(9, 5, &Live::from([(9, Some((tok(9, 1).key, tag_of(tok(7, 5)))))]))], ["unknown", "known"]);
    }

    #[test]
    fn the_programs_kept_are_the_newest() {
        let now = Instant::now();
        let mut ran = Ran::default();
        let most = MOST_RAN as u32;
        for n in 1..=most + 5 {
            let t = model::ProcessToken::for_test(n, 1);
            ran.note(&tag_of(t), &ProcessInfo { pid: n, token: t, path: String::new(), signing_id: None, team_id: None, code: None }, 1, now);
        }
        assert_eq!((ran.by_pid.len(), ran.order.len()), (MOST_RAN, MOST_RAN));
        assert!(matches!(ran.whose(5, 1, &Live::new(), now), Whom::Unknown { lost: true }));
        assert!(matches!(ran.whose(5, 1, &Live::new(), now + MAY_BE_LOST), Whom::Unknown { lost: false }));
        assert!(matches!(ran.whose(6, 1, &Live::new(), now), Whom::In(..)));
        // Many of one process.
        for g in 1..=most {
            let t = model::ProcessToken::for_test(1, g);
            ran.note(&tag_of(t), &ProcessInfo { pid: 1, token: t, path: String::new(), signing_id: None, team_id: None, code: None }, u64::from(g), now);
        }
        assert_eq!((ran.by_pid.len(), ran.by_pid[&1].len(), ran.order.len()), (1, MOST_RAN, MOST_RAN));
        // The older of one process's let go: what it made is lost, and not
        // another's, though its pid is one outside a session's now.
        let t = model::ProcessToken::for_test(1, most + 1);
        ran.note(&tag_of(t), &ProcessInfo { pid: 1, token: t, path: String::new(), signing_id: None, team_id: None, code: None }, u64::from(most + 1), now);
        assert!(matches!(ran.whose(1, 1, &Live::from([(1, None)]), now), Whom::Unknown { lost: true }));
        assert!(matches!(ran.whose(1, 2, &Live::new(), now), Whom::In(..)));
        // What it made after the one let go ended is no loss of that one's.
        ran.ended(model::ProcessToken::for_test(1, most + 1).key, u64::from(most) + 9);
        assert!(matches!(ran.whose(1, u64::from(most) + 10, &Live::from([(1, None)]), now), Whom::Out));
        assert!(matches!(ran.whose(5, 1, &Live::from([(5, None)]), now), Whom::Unknown { lost: true }));
        ran.ended(model::ProcessToken::for_test(5, 9).key, 7);
        assert!(matches!(ran.whose(5, 8, &Live::from([(5, None)]), now), Whom::Out), "ended since it was let go");
    }

    /// However many are let go, what is kept of them is bounded, the oldest
    /// goes first, and none is searched for: full, a note costs no more.
    #[test]
    fn what_is_kept_of_the_programs_let_go_is_bounded() {
        let t0 = Instant::now();
        let mut ran = Ran::default();
        let note = |ran: &mut Ran, pid: u32, now| {
            let t = model::ProcessToken::for_test(pid, 1);
            ran.note(&tag_of(t), &ProcessInfo { pid, token: t, path: String::new(), signing_id: None, team_id: None, code: None }, 1, now);
        };
        let (kept, gone) = (MOST_RAN as u32, MOST_GONE as u32);
        for pid in 1..=kept + gone + 3 {
            note(&mut ran, pid, t0);
        }
        assert_eq!((ran.gone.len(), ran.gone_order.len()), (MOST_GONE, MOST_GONE));
        assert!(!ran.gone.contains_key(&3) && ran.gone.contains_key(&4));
        note(&mut ran, kept + gone + 4, t0 + MAY_BE_LOST);
        assert_eq!((ran.gone.len(), ran.gone_order.len()), (1, 1), "those too old");
    }

    #[test]
    fn a_connection_is_given_until_it_is_dealt_with_and_not_after() {
        let (mut w, t) = (Watch::default(), Instant::now());
        let a = open(1, "10.0.0.2:50000", "203.0.113.9:443");
        let b = open(2, "10.0.0.2:50001", "203.0.113.9:443");
        assert_eq!(w.new_in(&[a], t, &none), [a]);
        assert_eq!(look(&mut w, &[a], t), [a], "not dealt with at the first look");
        assert_eq!(look(&mut w, &[a, b], t), [b]);
        assert!(look(&mut w, &[b], t).is_empty());
        assert!(look(&mut w, &[a, b], t + EVERY).is_empty(), "a look cut short did not reach it");
        let again = open(1, "10.0.0.2:50002", "203.0.113.9:443");
        assert_eq!(look(&mut w, &[again], t + EVERY), [again], "a new one on a socket used again");
        assert!(look(&mut w, &[], t + EVERY + FORGET).is_empty());
        assert_eq!(look(&mut w, &[a], t + EVERY + FORGET), [a], "forgotten");
        assert!(w.is_new(Id::Channel(a.key), t));
        w.done(Id::Channel(a.key));
        assert!(!w.is_new(Id::Channel(a.key), t));
    }

    #[test]
    fn what_is_remembered_is_bounded_and_the_rest_counted() {
        let (mut w, t) = (Watch::default(), Instant::now());
        let id = |n: u64| Id::Socket(n, 1, "203.0.113.9:443".parse().unwrap());
        let at = |n: u64| t + Duration::from_nanos(n);
        let most = MOST_SEEN as u64;
        for n in 0..most {
            assert!(w.is_new(id(n), at(n)));
            w.done(id(n));
        }
        assert_eq!(w.seen.len(), MOST_SEEN);
        assert!(w.is_new(id(most), at(most)), "a new one always has room");
        assert!(w.seen.len() <= MOST_SEEN / 2 + 1 && !w.is_new(id(most - 1), at(most)), "the older half is let go");
        assert_eq!(w.lost, 0, "each had been dealt with");
        assert!(w.new_in(&[], at(most) + FORGET, &none).is_empty());
        assert_eq!((w.seen.len(), w.lost), (0, 1), "the last never was");
        assert!(w.is_new(id(1), t));
        w.forget(id(1));
        assert!(w.is_new(id(1), t));
        // More open at once than are remembered: none is given again.
        let many: Vec<Open> = (0..most + 500).map(|n| open(n, "10.0.0.2:50000", "203.0.113.9:443")).collect();
        let mut w = Watch::default();
        assert_eq!(look(&mut w, &many, t).len(), many.len());
        let more = [many.clone(), vec![open(most + 500, "10.0.0.2:50000", "203.0.113.9:443")]].concat();
        assert_eq!((look(&mut w, &more, t + EVERY).len(), w.lost), (1, 0));
    }

    #[test]
    fn only_a_connection_made_to_another_machine_is_given() {
        let (mut w, t) = (Watch::default(), Instant::now());
        let listener = open(1, "0.0.0.0:8080", "0.0.0.0:0");
        let taken = open(2, "10.0.0.2:8080", "198.51.100.7:51515");
        let mut own: Vec<Open> = ["127.0.0.1:5432", "[::1]:5432", "[::ffff:127.0.0.1]:5432", "224.0.0.251:5353", "[ff02::fb]:5353", "255.255.255.255:67", "203.0.113.9:0"]
            .iter()
            .enumerate()
            .map(|(i, to)| open(10 + i as u64, "10.0.0.2:50000", to))
            .collect();
        own.extend([listener, taken, open(20, "10.0.0.2:50000", "10.0.0.2:5432")]);
        assert!(w.new_in(&own, t, &none).is_empty());
        assert!(w.new_in(&[taken], t, &none).is_empty(), "taken still, its listener closed");
        let near = open(30, "10.0.0.2:50002", "192.168.1.20:22");
        assert_eq!(w.new_in(&[near], t, &none), [near], "a machine on the same network is another machine");
    }

    /// A login's connection is at launchd's listener, in no session; the
    /// machine's listeners are read for it and for no ordinary connection.
    #[test]
    fn a_login_s_own_connection_is_not_one_it_made() {
        let (mut w, t) = (Watch::default(), Instant::now());
        let reads = std::cell::Cell::new(0);
        let sshd = || {
            reads.set(reads.get() + 1);
            Some(vec!["[::]:22".parse().unwrap()])
        };
        let made = open(1, "10.0.0.2:50000", "203.0.113.9:443");
        assert_eq!(w.new_in(&[made], t, &sshd), [made]);
        assert_eq!(reads.get(), 0);
        assert!(w.new_in(&[open(2, "10.0.0.2:22", "198.51.100.7:51515")], t, &sshd).is_empty());
        let bound = open(3, "10.0.0.2:4000", "198.51.100.7:8443");
        assert_eq!(w.new_in(&[bound], t, &sshd), [bound], "bound to a port nothing listens at");
        assert_eq!(reads.get(), 1, "read once a second at most");
        // Not read whole: left for a later look, and not for ever.
        let (mut w, login) = (Watch::default(), open(2, "10.0.0.2:22", "198.51.100.7:51515"));
        for _ in 2..TRIES {
            assert!(w.new_in(&[login], t, &|| None).is_empty());
        }
        assert!(w.new_in(&[login], t, &sshd).is_empty() && reads.get() == 1, "not read again within the second");
        assert!(w.new_in(&[login], t + LISTENERS_KEPT, &sshd).is_empty(), "then read");
        assert_eq!(reads.get(), 2);
        let mut w = Watch::default();
        let given = (0..TRIES).map(|_| w.new_in(&[login], t, &|| None).len()).collect::<Vec<_>>();
        assert_eq!(given.iter().sum::<usize>(), 1, "{given:?}");
    }

    /// A listener opened at a connection's own port hides it only where it
    /// could have taken it, and never one to a service's port.
    #[test]
    fn a_listener_at_the_same_port_hides_little() {
        let (mut w, t) = (Watch::default(), Instant::now());
        let (loopback, any) = (open(1, "127.0.0.1:50000", "0.0.0.0:0"), open(2, "0.0.0.0:50000", "0.0.0.0:0"));
        let high = open(3, "10.0.0.2:50000", "203.0.113.9:4444");
        assert_eq!(w.new_in(&[loopback, high], t, &none), [high]);
        let https = open(4, "10.0.0.2:50000", "203.0.113.9:443");
        assert_eq!(w.new_in(&[any, https], t, &none), [https]);
    }

    #[test]
    fn a_look_cut_short_goes_on_from_there() {
        let held: Vec<(ProcessKey, ())> = [9, 3, 7, 5].map(|pid| (ProcessKey { pid, generation: 1 }, ())).into();
        let pids = |last| from_where_it_stopped(held.clone(), last).iter().map(|(k, ())| k.pid).collect::<Vec<_>>();
        assert_eq!(pids(None), [3, 5, 7, 9]);
        assert_eq!(pids(Some(5)), [7, 9, 3, 5]);
        assert_eq!(pids(Some(6)), [7, 9, 3, 5], "the one it stopped at has ended");
        assert_eq!(pids(Some(9)), [3, 5, 7, 9]);
    }

    #[test]
    fn an_address_of_a_listed_host_is_named_once_looked_up() {
        let names = Names::default();
        let npm: IpAddr = "104.16.0.34".parse().unwrap();
        let lists = Lists::of(&[List::Npm]);
        let look = |h: &str| if h == "registry.npmjs.org" { vec![npm] } else { Vec::new() };
        let t = Instant::now();
        names.look_up(t, &look);
        assert_eq!(names.host(SocketAddr::new(npm, 443), lists, t), None, "nothing waited, so nothing was looked up");
        assert!(!names.settled(t, t));
        names.look_up(t, &look);
        assert!(names.settled(t, t));
        assert_eq!(names.host(SocketAddr::new(npm, 443), lists, t), Some("registry.npmjs.org"));
        assert_eq!(names.host("[::ffff:104.16.0.34]:443".parse().unwrap(), lists, t), Some("registry.npmjs.org"));
        assert_eq!(names.host(SocketAddr::new(npm, 443), Lists::of(&[List::Pypi]), t), None, "only a host the session's own lists name");
        assert_eq!(names.host(SocketAddr::new(npm, 22), lists, t), None, "its address at another port is not it");
        assert_eq!(names.host("203.0.113.9:443".parse().unwrap(), lists, t), None);
    }

    /// A host packages are sent to is known for the count alone: asked whether
    /// a session may reach it, by any list, it is not there.
    #[test]
    fn a_host_packages_are_sent_to_is_found_for_the_count_alone() {
        let names = Names::default();
        let (upload, t) = (SocketAddr::new("203.0.113.40".parse().unwrap(), 443), Instant::now());
        assert!(!names.settled(t, t));
        names.look_up(t, &|h| if h == "upload.pypi.org" { vec![upload.ip()] } else { Vec::new() });
        assert_eq!(names.published_to(upload, t), Some((List::Pypi, "upload.pypi.org")));
        assert_eq!(names.published_to(SocketAddr::new(upload.ip(), 22), t), None);
        assert_eq!(names.published_to("203.0.113.41:443".parse().unwrap(), t), None);
        assert_eq!(names.found(upload, Lists::of(&policy::net::LISTS), t), None);
    }

    #[test]
    fn a_package_hosts_address_names_it_at_its_port_alone() {
        let (names, t) = (Names::default(), Instant::now());
        assert!(!names.settled(t, t));
        let one: IpAddr = "104.16.0.35".parse().unwrap();
        names.look_up(t, &|h| if matches!(h, "github.com" | "nodejs.org") { vec![one] } else { Vec::new() });
        let at = |port| names.packages(SocketAddr::new(one, port), t);
        assert_eq!((at(443), at(22)), (vec!["nodejs.org", "github.com"], vec![]));
        assert!(names.packages("203.0.113.9:443".parse().unwrap(), t).is_empty());
        assert_eq!(names.host(SocketAddr::new(one, 443), Lists(u32::MAX), t), None, "on no list");
        // A listed host is known before the first of these is asked for.
        let (names, npm) = (Names::default(), SocketAddr::new(one, 443));
        assert!(!names.settled(t, t));
        names.look_up(t, &|h| {
            assert!(!policy::often::HOSTS.contains(&h) || names.host(npm, Lists::of(&[List::Npm]), t).is_some(), "{h}");
            if h == "registry.npmjs.org" { vec![one] } else { Vec::new() }
        });
    }

    #[test]
    fn a_connection_waits_for_a_look_up_and_not_for_ever() {
        let names = Names::default();
        let t = Instant::now();
        let looks = std::cell::Cell::new(0);
        let look = |_: &str| {
            looks.set(looks.get() + 1);
            Vec::new()
        };
        assert!(!names.settled(t, t));
        names.look_up(t, &look);
        let first = looks.get();
        let later = t + Duration::from_secs(1);
        assert!(!names.settled(later, later), "seen after the last look-up");
        names.look_up(later, &look);
        assert_eq!(looks.get(), first, "too soon to look again");
        assert!(names.settled(later, later + WAIT));
        names.look_up(t + LOOK_UP_GAP, &look);
        assert_eq!(looks.get(), 2 * first);
    }

    #[test]
    fn one_found_again_outlives_those_that_are_not() {
        let (mut w, start) = (Watch::default(), Instant::now());
        let id = |handle| open(handle, "10.0.0.2:50000", "203.0.113.9:443").id();
        w.is_new(id(1), start);
        w.is_new(id(2), start);
        w.still(id(1), start + FORGET);
        w.new_in(&[], start + FORGET, &|| None);
        assert!(w.seen.contains_key(&id(1)) && !w.seen.contains_key(&id(2)));
    }

    #[test]
    fn an_address_not_given_again_is_let_go() {
        let names = Names::default();
        let ip: IpAddr = "104.16.0.34".parse().unwrap();
        let lists = Lists::of(&[List::Npm]);
        let t = Instant::now();
        assert!(!names.settled(t, t));
        names.look_up(t, &|_| vec![ip]);
        let later = t + KEPT;
        assert!(!names.settled(later, later));
        names.look_up(later, &|_| Vec::new());
        assert_eq!(names.host(SocketAddr::new(ip, 443), lists, later), None);
        // Kept past its time by a connection to it that is still open.
        let names = Names::default();
        assert!(!names.settled(t, t));
        names.look_up(t, &|_| vec![ip]);
        assert!(names.host(SocketAddr::new(ip, 443), lists, later - EVERY).is_some());
        assert!(!names.settled(later, later));
        names.look_up(later, &|_| Vec::new());
        assert!(names.host(SocketAddr::new(ip, 443), lists, later).is_some());
    }
}
