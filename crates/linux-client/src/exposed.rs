//! The exposed kind on Linux, behind `--exposed-sessions`, off by
//! default: what a process listening beyond
//! loopback in this machine's own network namespace starts that is not its
//! own code is the root of an exposed session.
//!
//! A listener is marked as it listens, by the records the `exposed` BPF
//! program writes to a ring buffer of its own, which the worker reads after
//! each read of the connector and applies in the order of the time each
//! carries beside the connector's events (probe P10: both are the kernel's
//! monotonic clock, `ktime_get_ns`), so that a listener is marked before an
//! exec it makes later is judged; and by a listing of what listens, at the
//! daemon's start before anything else, at an interval and when asked, for
//! a socket handed over rather than listened. A listing only adds marks,
//! but for one given at a listen until a listing could say whether a
//! package owns its program. Which listeners mark is `policy::listen`'s
//! (`linux_marks`); how lineage holds them, `procs.rs`'s
//! (`Procs::mark_listener`).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use control::protocol::Listing;
use policy::footholds::{Setting, Switches};
use policy::listen::{LinuxMark, LinuxMarkFacts, Origin, UnitKind};

use crate::config::{Config, RootSockets};
use crate::listing::{Held, Marking};
use crate::connector::ProcEvent;
use crate::outside::listens::Listen;
use crate::procfs::Reader;
use crate::procs::{Heard, ListenerAt, Procs};

/// What the start line and `guard-setup.sh status` say where listeners are
/// marked by the listing alone, with why after it: the BPF programs do not
/// run, or the exposed program does not.
pub const LISTING_ALONE: &str = "LISTENERS ARE MARKED BY THE LISTING ALONE: no listen is recorded as it is made, so a listener's children are exposed \
     roots only once a listing has found it, at the daemon's start, every --listing-interval-s seconds and when asked, and what it starts before \
     then is in no session";

/// What the log says when the exposed program's ring buffer had no room for
/// listens, with how many after it; the daemon lists at once.
pub const LISTENS_LOST: &str = "LISTENS WERE LOST: the exposed program's ring buffer had no room for them, so the listeners they name are marked only \
     by the listing made now, and what they started meanwhile is in no session";

/// What the log says where the last listing that marks was not whole, and
/// nothing where it was.
pub fn marking_not_whole(m: &MarkingSaid) -> Option<String> {
    (!m.whole).then(|| {
        let why = if m.unjudged > 0 {
            format!("{} holders of sockets beyond loopback were left unjudged past its bound of {MAX_MARKING}, in turn from each account's", m.unjudged)
        } else {
            "its walk of every process's descriptors or its sockets were not read whole".to_owned()
        };
        format!(
            "THE LISTING THAT MARKS WAS NOT WHOLE: {why}, so a listener it should mark may not be, and what such a listener starts is in no \
             session until its own listen or a listing that is whole marks it"
        )
    })
}

/// What the start line, `guard status` and `guard coverage` say where the
/// stream program does not run, so an exposed session's connections to the
/// sockets as good as root are not refused.
pub const ROOT_SOCKETS_NOT_REFUSED: &str = "THE SOCKETS AS GOOD AS ROOT ARE NOT REFUSED to an exposed session";

/// What the log, `guard status` and `guard coverage` say where the exposed
/// kind's listing thread did not start, with why after it: listeners are
/// marked at their listen alone, and a socket handed over never.
pub const LISTING_NOT_RUNNING: &str = "THE EXPOSED KIND'S LISTING DOES NOT RUN: its thread did not start, so after the start's own listing a listener is \
     marked at its own listen alone, and a socket handed over or a listen lost never marks its holder";

/// How often a listen in another network namespace is said, at most.
const OTHER_NET_SAID: Duration = Duration::from_secs(60);

/// How often the worker reads the exposed program's count of listens lost,
/// at most: a system call each time, and a rise a listing at once, so a
/// process that keeps the ring full asks for at most one listing a second.
pub const LOST_EVERY: Duration = Duration::from_secs(1);

/// How often a rise in that count is said, at most, with how many were lost
/// since it was last said.
const LOST_SAID: Duration = Duration::from_secs(60);


/// The switches the daemon's decisions are shaped by: the remote, content
/// and exposed kinds', as given.
pub fn switches(c: &Config) -> Switches {
    Switches { remote: c.remote, content: c.content, exposed: c.exposed }
}

/// Whether the stream program is built to refuse the sockets as good as
/// root, and the container engines' sockets, to the sessions whose entry
/// says so: with a kind on whose sessions are refused them
/// (`model::Profile::root_sockets_refused`), the exposed or the content
/// kind, or with `--root-sockets scripts` or `all`, which refuse them to
/// install and build scripts' sessions and to every session; with none of
/// these, the programs are as before.
pub fn root_sockets(c: &Config) -> bool {
    c.exposed.on() || c.content.on() || c.root_sockets != RootSockets::Told
}

/// Whether the programs refuse them to every session, without reading the
/// session's entry (`--root-sockets all`).
pub fn root_all(c: &Config) -> bool {
    c.root_sockets == RootSockets::All
}

/// The start's line on `--root-sockets`, with `scripts` or `all` given:
/// which sessions are refused the sockets as good as root, or that none is,
/// since Guard's BPF programs do not run. Nothing with `told`, so the log is
/// then as before.
pub fn root_sockets_line(c: &Config, stream: bool) -> Option<String> {
    let who = match c.root_sockets {
        RootSockets::Told => return None,
        RootSockets::Scripts => "an install or build script's session, and an exposed or a content session where those kinds are on",
        RootSockets::All => "every session, a coding agent's, the probe's and a remote login's among them",
    };
    let name = c.root_sockets.name();
    Some(if stream {
        format!(
            "root-sockets={name}: a connection to a socket as good as root, or to a container engine's own socket, is refused to {who}; \
             the developer and what runs outside every session are never refused"
        )
    } else {
        format!("root-sockets={name}: {ROOT_SOCKETS_NOT_REFUSED_TO} {who}, since Guard's BPF programs do not run")
    })
}

/// What the start line says where the stream program does not run under
/// `--root-sockets`.
pub const ROOT_SOCKETS_NOT_REFUSED_TO: &str = "THE SOCKETS AS GOOD AS ROOT ARE NOT REFUSED to";

/// The start line's and every stats line's word for the switches
/// (`footholds=remote:off,content:off,exposed:told`), or nothing with all three
/// off, so that the lines then say nothing of them.
pub fn word(c: &Config) -> String {
    if !c.remote.on() && !c.content.on() && !c.exposed.on() {
        return String::new();
    }
    format!(" footholds=remote:{},content:{},exposed:{}", c.remote.name(), c.content.name(), c.exposed.name())
}

/// The start's line on the exposed kind, with its switch on: how listeners
/// are marked, at their listen and by the listing or by the listing alone
/// and why, and what told keeps refused.
pub fn start_line(c: &Config, at_listen: &Result<(), String>, stream: bool) -> Option<String> {
    if !c.exposed.on() {
        return None;
    }
    let how = match at_listen {
        Ok(()) => format!(
            "each listener marked as it listens, by Guard's BPF program exposed, and by a listing of what listens at the start, every {} s and when asked",
            c.listing_interval.as_secs()
        ),
        Err(why) => format!("{LISTING_ALONE}: {why}"),
    };
    let setting = match c.exposed {
        Setting::Told => "told: a refusal there is let through and told, but R-008's, R-013's, R-016's, R-017's, R-018's, R-027's and R-028's",
        _ => "refused: every rule refuses there as in any session",
    };
    // Said as the stream program makes it.
    let root = if stream { "the sockets as good as root are refused".to_owned() } else { format!("{ROOT_SOCKETS_NOT_REFUSED}, since Guard's BPF programs do not run") };
    Some(format!(
        "footholds=exposed:{}: what a process listening beyond loopback in this machine's own network namespace starts that is not its own code is a session of its own; {how}; never PID 1, a user manager, sshd, or a system unit's own packaged program that is not an interpreter; \
         a listener as root is marked, and its sessions are root's, which are not contained; in such a session R-022 is not applied, R-012 refuses an agent's \
         start and {root}; {setting}",
        c.exposed.name()
    ))
}

/// One step of a read, in the order it is applied ([`merge`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    Event(ProcEvent, u64),
    Listen(Listen),
}

/// A read's process events and listens in the order of the times they
/// carry, to be applied so: each listen made before an event, before it;
/// and, after the last event, each made by `upto`, the time before which
/// every process event has been applied (`outside::keep::applied_to`), the
/// rest kept in `pending` for the next read, since an event made before
/// them may not be read yet. A listen kept from before goes first. So a
/// listener's process is marked before an exec it made after its listen is
/// applied.
pub fn merge(events: Vec<(ProcEvent, u64)>, read: Vec<Listen>, pending: &mut Vec<Listen>, upto: u64) -> Vec<Step> {
    pending.extend(read);
    pending.sort_by_key(|l| l.at);
    let mut waiting = std::mem::take(pending).into_iter().peekable();
    let mut out = Vec::with_capacity(events.len());
    for (ev, ts) in events {
        // A time of 0 is an event not timed: no listen is known before it.
        while ts != 0
            && let Some(l) = waiting.next_if(|l| l.at < ts)
        {
            out.push(Step::Listen(l));
        }
        out.push(Step::Event(ev, ts));
    }
    for l in waiting {
        if l.at <= upto {
            out.push(Step::Listen(l));
        } else {
            pending.push(l);
        }
    }
    out
}

/// What the exposed kind never marks, read once at the daemon's start:
/// PID 1's program, for a user manager, which runs the same file; sshd's
/// files; and this machine's own network namespace.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Host {
    pub pid1: Option<lineage::FileId>,
    pub pid1_path: Option<String>,
    pub sshd: Vec<lineage::FileId>,
    pub net: Option<u64>,
}

impl Host {
    /// Read from `/proc` through `r`, with `net` this daemon's own network
    /// namespace's inode.
    pub fn read<R: Reader>(r: &R, net: Option<u64>) -> Host {
        Host {
            pid1: r.exe_ident(1),
            pid1_path: r.exe(1),
            sshd: lineage::SSHD_OWN_ON_LINUX.iter().filter_map(|p| r.path_ident(p)).collect(),
            net,
        }
    }
}

/// What became of one listen or listing entry, for the counts and the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Marked now; a root listener's, and one marked until a listing says.
    Marked { root: bool, provisional: bool },
    /// Marked already.
    Already,
    /// On loopback alone: the developer's, as before.
    Loopback,
    /// In another network namespace: listed, never marked.
    OtherNet,
    /// Never marked, and why (`policy::listen`).
    Never(&'static str),
    /// In a session, whose children are its.
    InSession,
    /// Ended, or not the process recorded.
    Gone,
    /// A provisional mark taken away by a listing.
    Unmarked,
    /// A system unit's program whose package the listing did not read,
    /// left unmarked by its marking pass, since only a listing that reads it
    /// could take a provisional mark away.
    Unsettled,
}

/// The worker's part: what never marks, the listens kept for the next read,
/// and the counts.
#[derive(Debug, Default)]
pub struct Worker {
    pub host: Host,
    /// Listens read but made after lineage was applied, for the next read.
    pub pending: Vec<Listen>,
    /// The program's count of listens lost, as last read.
    pub lost: u64,
    /// Listeners marked at their listen and by a listing, since the start.
    pub at_listen: u64,
    pub by_listing: u64,
    /// When a listen in another network namespace was last said, and when
    /// the count of listens lost was last read.
    other_net_said: Option<Instant>,
    lost_read: Option<Instant>,
    /// The count of listens lost when a rise was last said, and when.
    lost_said: u64,
    lost_said_at: Option<Instant>,
    /// What each process judged in this drain came to, by its pid, its
    /// start and its program's file, so a flood of one process's listens
    /// costs one judgement.
    this_drain: HashMap<(u32, u64, Option<lineage::FileId>), Outcome>,
    /// Whether the last listing's marking was whole, and how many holders
    /// it left unjudged past [`MAX_MARKING`].
    pub marking: MarkingSaid,
}

/// Whether a listing's marking was whole, and how many holders beyond
/// loopback it left unjudged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarkingSaid {
    pub whole: bool,
    pub unjudged: usize,
}

impl Default for MarkingSaid {
    fn default() -> MarkingSaid {
        MarkingSaid { whole: true, unjudged: 0 }
    }
}

/// The most holders beyond loopback a listing's marking judges past the
/// inventory's own entries, in turn from each account's: a bound on what a
/// listing costs the worker.
pub const MAX_MARKING: usize = crate::listing::MAX_HOLDERS;

impl Worker {
    pub fn new(host: Host) -> Worker {
        Worker { host, ..Worker::default() }
    }

    /// Whether the count of listens lost is to be read now, at most every
    /// [`LOST_EVERY`].
    pub fn lost_due(&mut self, now: Instant) -> bool {
        if self.lost_read.is_some_and(|t| now.duration_since(t) < LOST_EVERY) {
            return false;
        }
        self.lost_read = Some(now);
        true
    }

    /// A drain begins: what the last one judged is forgotten, so each
    /// process is judged afresh once in it.
    pub fn begin_drain(&mut self) {
        self.this_drain.clear();
    }

    /// The program's count of listens lost, `lost`, read now: kept, and how
    /// many were lost since a rise was last said, where one is to be said
    /// now, at most once a minute, as other counts are said.
    pub fn lost_rise(&mut self, lost: u64, now: Instant) -> Option<u64> {
        self.lost = self.lost.max(lost);
        if self.lost <= self.lost_said || self.lost_said_at.is_some_and(|t| now.duration_since(t) < LOST_SAID) {
            return None;
        }
        let since = self.lost - self.lost_said;
        (self.lost_said, self.lost_said_at) = (self.lost, Some(now));
        Some(since)
    }

    /// Whether a listen in another network namespace is to be said now, at
    /// most once a minute.
    pub fn say_other_net(&mut self, now: Instant) -> bool {
        if self.other_net_said.is_some_and(|t| now.duration_since(t) < OTHER_NET_SAID) {
            return false;
        }
        self.other_net_said = Some(now);
        true
    }

    /// The facts of the listener `pid` for `policy::listen::linux_marks`:
    /// its program as `/proc` names it, or as `seen` gives it, its account,
    /// its unit, and whether it runs PID 1's file, a user manager's, or one
    /// of sshd's, by the file `seen` names, else by what runs now.
    fn judge<R: Reader>(&self, r: &R, pid: u32, seen: Seen<'_>) -> LinuxMark {
        let Seen { path, euid, unit, file, packaged } = seen;
        let now = r.exe(pid);
        let path = path.map(str::to_owned).or(now).unwrap_or_default();
        let euid = euid.or_else(|| r.users(pid).map(|((_, e), _)| e)).unwrap_or(0);
        let unit = unit.or_else(|| {
            let text = r.cgroup(pid)?;
            let text = String::from_utf8_lossy(&text).into_owned();
            policy::listen::unit_of(crate::listing::unified_cgroup(&text)?).map(|(k, _)| k)
        });
        let file = file.or_else(|| r.exe_ident(pid));
        // PID 1's file as read at the start, or its path, as sshd's is
        // matched: after an upgrade a user manager runs another file there,
        // or still the one replaced, which /proc names with " (deleted)". The
        // path is root's alone.
        let at_pid1s = self.host.pid1_path.as_deref().is_some_and(|p| path.strip_suffix(" (deleted)").unwrap_or(&path) == p);
        let manager = file.is_some_and(|f| Some(f) == self.host.pid1) || at_pid1s;
        let sshd = file.is_some_and(|f| self.host.sshd.contains(&f)) || lineage::SSHD_OWN_ON_LINUX.contains(&path.as_str());
        policy::listen::linux_marks(&LinuxMarkFacts { pid, path: &path, euid, manager, sshd, unit, packaged })
    }

    /// One listen's record: passed over on loopback alone and in another
    /// network namespace; judged; and, where it marks, its process marked by
    /// the start it records, with its program's file as recorded. Its
    /// package not known yet, its mark is provisional, and the daemon lists
    /// at once.
    pub fn on_listen<R: Reader>(&mut self, procs: &mut Procs<R>, l: &Listen, ns_per_tick: u64) -> Outcome {
        if !l.exposed() {
            return Outcome::Loopback;
        }
        if l.net != 0 && self.host.net.is_some_and(|n| n != u64::from(l.net)) {
            return Outcome::OtherNet;
        }
        // A flood of one process's listens costs one judgement: one marked
        // already with this start is answered with no read of `/proc`, and one
        // judged in this drain with this start and file is answered as it was
        // then.
        let start = (ns_per_tick > 0).then(|| l.start_ns / ns_per_tick);
        if start.is_some_and(|s| procs.marked_at(l.pid, s)) {
            return Outcome::Already;
        }
        let key = (l.pid, l.start_ns, l.file);
        if let Some(out) = self.this_drain.get(&key) {
            return *out;
        }
        let out = self.judged_listen(procs, l, start);
        let again = if matches!(out, Outcome::Marked { .. }) { Outcome::Already } else { out };
        self.this_drain.insert(key, again);
        out
    }

    /// One listen's record judged, and its process marked where it marks.
    fn judged_listen<R: Reader>(&mut self, procs: &mut Procs<R>, l: &Listen, start: Option<u64>) -> Outcome {
        let mark = self.judge(procs.reader(), l.pid, Seen { file: l.file, ..Seen::default() });
        let (root, provisional) = match mark {
            LinuxMark::Never(why) => return Outcome::Never(why),
            LinuxMark::Mark { root } => (root, false),
            LinuxMark::Provisional { root } => (root, true),
        };
        let at = ListenerAt { pid: l.pid, start, generation: None, file: l.file, provisional, root };
        let out = heard(procs.mark_listener(&at), root, provisional);
        if matches!(out, Outcome::Marked { .. }) {
            self.at_listen += 1;
        }
        out
    }

    /// A listing's listeners beyond loopback in this machine's own network
    /// namespace, each judged by what the listing read of it: marked where
    /// it marks, by the generation lineage gave the listing, so only the
    /// process listed; and a provisional mark taken away where the listing
    /// finds it never marks. Gives each listener's outcome, by pid.
    pub fn on_listing<R: Reader>(&mut self, procs: &mut Procs<R>, listing: &Listing, marking: &Marking) -> Vec<(u32, Outcome)> {
        let mut out = Vec::new();
        for x in &listing.listeners {
            if !x.exposed || out.iter().any(|(p, _)| *p == x.pid) {
                continue;
            }
            if x.net_ns.is_some_and(|n| self.host.net.is_some_and(|h| h != n)) {
                out.push((x.pid, Outcome::OtherNet));
                continue;
            }
            let Some(packaged) = Origin::named(&x.origin).and_then(policy::listen::packaged_by) else { continue };
            let unit = x.unit_kind.as_deref().and_then(UnitKind::named);
            let mark = self.judge(procs.reader(), x.pid, Seen::listed(x, unit, packaged));
            let o = match mark {
                LinuxMark::Never(why) if procs.provisional(x.pid) => {
                    if procs.unmark_listener(x.pid) { Outcome::Unmarked } else { Outcome::Never(why) }
                }
                LinuxMark::Never(why) => Outcome::Never(why),
                LinuxMark::Mark { root } | LinuxMark::Provisional { root } => {
                    let provisional = matches!(mark, LinuxMark::Provisional { .. });
                    let at = ListenerAt { pid: x.pid, start: None, generation: Some(x.pidversion), file: None, provisional, root };
                    let o = heard(procs.mark_listener(&at), root, provisional);
                    if matches!(o, Outcome::Marked { .. }) {
                        self.by_listing += 1;
                    }
                    o
                }
            };
            out.push((x.pid, o));
        }
        // Then every other holder beyond loopback the listing found, past
        // the inventory's caps and reads: those lineage holds in no session and
        // unmarked, judged by what /proc says of them, a package not known, so
        // a system unit's program marked until a listing reads it.
        let rest: Vec<Held> = marking.held.iter().filter(|h| !out.iter().any(|(p, _)| *p == h.pid) && procs.outside_unmarked(h.pid)).copied().collect();
        let (rest, mut unjudged) = Self::in_turn(rest);
        for h in rest {
            let root = match self.judge(procs.reader(), h.pid, Seen::default()) {
                LinuxMark::Never(why) => {
                    out.push((h.pid, Outcome::Never(why)));
                    continue;
                }
                LinuxMark::Mark { root } => root,
                // A system unit's program whose package this pass did not
                // read: left for a listing that reads it, which alone could
                // take a provisional mark away, and counted as left
                // unjudged.
                LinuxMark::Provisional { .. } => {
                    unjudged += 1;
                    out.push((h.pid, Outcome::Unsettled));
                    continue;
                }
            };
            let at = ListenerAt { pid: h.pid, start: None, generation: None, file: None, provisional: false, root };
            let o = heard(procs.mark_listener(&at), root, false);
            if matches!(o, Outcome::Marked { .. }) {
                self.by_listing += 1;
            }
            out.push((h.pid, o));
        }
        self.marking = MarkingSaid { whole: marking.whole && unjudged == 0, unjudged };
        out
    }

    /// At most [`MAX_MARKING`] holders, in turn from each account's, so no
    /// account's many leave another's few out; and how many were left.
    fn in_turn(held: Vec<Held>) -> (Vec<Held>, usize) {
        let n = held.len();
        let kept = crate::listing::in_turn(held, MAX_MARKING, |h| h.uid, |h| h.pid);
        let left = n - kept.len();
        (kept, left)
    }

    /// A listing made before the seed, at the daemon's start: each listener
    /// that marks given to lineage's seed (`Procs::listen_at_seed`), so what
    /// it started before this daemon did is in the session it would have
    /// been seen to start. Gives each listener given, by pid.
    pub fn at_seed<R: Reader>(&mut self, procs: &mut Procs<R>, listing: &Listing, marking: &Marking) -> Vec<(u32, Outcome)> {
        let mut given = Vec::new();
        let mut judged = std::collections::BTreeSet::new();
        for x in &listing.listeners {
            // Each holder once, however many of its sockets are listed.
            if !x.exposed || x.net_ns.is_some_and(|n| self.host.net.is_some_and(|h| h != n)) || !judged.insert(x.pid) {
                continue;
            }
            let Some(packaged) = Origin::named(&x.origin).and_then(policy::listen::packaged_by) else { continue };
            let unit = x.unit_kind.as_deref().and_then(UnitKind::named);
            let (root, provisional) = match self.judge(procs.reader(), x.pid, Seen::listed(x, unit, packaged)) {
                LinuxMark::Never(_) => continue,
                LinuxMark::Mark { root } => (root, false),
                LinuxMark::Provisional { root } => (root, true),
            };
            procs.listen_at_seed(&ListenerAt { pid: x.pid, start: None, generation: Some(x.pidversion), file: None, provisional, root });
            given.push((x.pid, Outcome::Marked { root, provisional }));
        }
        // Every other holder beyond loopback, as in a listing; lineage holds no
        // session yet, so none is passed over for one, and a listing made once
        // the seed is done judges again with lineage's sessions.
        let rest: Vec<Held> = marking.held.iter().filter(|h| !judged.contains(&h.pid)).copied().collect();
        let (rest, mut unjudged) = Self::in_turn(rest);
        for h in rest {
            let root = match self.judge(procs.reader(), h.pid, Seen::default()) {
                LinuxMark::Never(_) => continue,
                LinuxMark::Mark { root } => root,
                // As a listing's marking pass.
                LinuxMark::Provisional { .. } => {
                    unjudged += 1;
                    continue;
                }
            };
            procs.listen_at_seed(&ListenerAt { pid: h.pid, start: None, generation: procs.generation_of(h.pid), file: None, provisional: false, root });
            given.push((h.pid, Outcome::Marked { root, provisional: false }));
        }
        self.marking = MarkingSaid { whole: marking.whole && unjudged == 0, unjudged };
        self.by_listing += given.len() as u64;
        given
    }
}

/// What a listen's record or a listing read of a listener, beside what
/// `/proc` says of it now.
#[derive(Clone, Copy, Debug, Default)]
struct Seen<'a> {
    path: Option<&'a str>,
    euid: Option<u32>,
    unit: Option<UnitKind>,
    file: Option<lineage::FileId>,
    packaged: Option<bool>,
}

impl<'a> Seen<'a> {
    /// As a listing read it.
    fn listed(x: &'a control::protocol::Listening, unit: Option<UnitKind>, packaged: Option<bool>) -> Seen<'a> {
        Seen { path: Some(&x.path), euid: Some(x.uid), unit, file: None, packaged }
    }
}

fn heard(h: Heard, root: bool, provisional: bool) -> Outcome {
    match h {
        Heard::Marked => Outcome::Marked { root, provisional },
        Heard::Already => Outcome::Already,
        Heard::InSession => Outcome::InSession,
        Heard::Gone => Outcome::Gone,
    }
}

/// The journal's line for a listener marked, by its listen or a listing.
pub fn marked_line(pid: u32, path: &str, how: &str, root: bool, provisional: bool) -> String {
    format!(
        "exposed: pid {pid} ({}) marked {how}: what it executes that is not its own code is a session of its own{}{}",
        crate::telling::visible(path.as_bytes()),
        if root { "; it runs as root, so those sessions are root's, which are NOT CONTAINED" } else { "" },
        if provisional { "; until a listing says whether a package owns its program, as a system unit's" } else { "" }
    )
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::net::SocketAddr;

    use super::*;
    use crate::procfs::{Alive, Image, RunsAs, Start};

    /// A stand-in `/proc` of a few processes: each one's parent, program,
    /// file, account and unified cgroup.
    type Row = (u32, String, Option<lineage::FileId>, u32, String);

    #[derive(Default)]
    struct Table(RefCell<HashMap<u32, Row>>, RefCell<HashMap<String, lineage::FileId>>, std::cell::Cell<usize>);

    impl Table {
        fn put(&self, pid: u32, ppid: u32, path: &str, file: (u64, u64), euid: u32, cgroup: &str) {
            self.0.borrow_mut().insert(pid, (ppid, path.into(), Some(file), euid, cgroup.into()));
        }

        /// How many reads of a process's program, account and cgroup were
        /// made, the reads a judgement makes.
        fn reads(&self) -> usize {
            self.2.get()
        }

        fn read(&self) {
            self.2.set(self.2.get() + 1);
        }
    }

    impl Reader for &Table {
        fn pids(&self) -> Vec<u32> {
            let mut p: Vec<u32> = self.0.borrow().keys().copied().collect();
            p.sort();
            p
        }
        fn ppid(&self, pid: u32) -> Option<u32> {
            self.0.borrow().get(&pid).map(|e| e.0)
        }
        fn image(&self, pid: u32) -> Option<Image> {
            self.read();
            self.0.borrow().get(&pid).map(|e| Image { ppid: e.0, path: e.1.clone(), ..Image::default() })
        }
        fn alive(&self, pid: u32) -> Option<Alive> {
            self.read();
            self.0.borrow().get(&pid).map(|e| Alive { ppid: e.0, start: u64::from(pid) * 10 })
        }
        fn pid_namespaces(&self, _: u32) -> Option<Vec<u64>> {
            Some(vec![1])
        }
        fn first_in_namespace(&self, _: u32) -> Option<bool> {
            Some(false)
        }
        fn cgroup(&self, pid: u32) -> Option<Vec<u8>> {
            self.read();
            self.0.borrow().get(&pid).map(|e| format!("0::{}\n", e.4).into_bytes())
        }
        fn thread_cgroup(&self, pid: u32, _: u32) -> Option<Vec<u8>> {
            self.cgroup(pid)
        }
        fn start(&self, _: u32) -> Option<Start> {
            None
        }
        fn users(&self, pid: u32) -> Option<RunsAs> {
            self.read();
            self.0.borrow().get(&pid).map(|e| ((e.3, e.3), None))
        }
        fn exe_ident(&self, pid: u32) -> Option<lineage::FileId> {
            self.read();
            self.0.borrow().get(&pid).and_then(|e| e.2)
        }
        fn path_ident(&self, path: &str) -> Option<lineage::FileId> {
            self.1.borrow().get(path).copied()
        }
    }

    const HOST_NET: u64 = 4026531840;
    const SYSTEMD: (u64, u64) = (8, 1);
    const SSHD: (u64, u64) = (8, 2);

    fn table() -> Table {
        let t = Table::default();
        t.put(1, 0, "/usr/lib/systemd/systemd", SYSTEMD, 0, "/init.scope");
        t.put(100, 1, "/usr/sbin/sshd", SSHD, 0, "/system.slice/ssh.service");
        t.put(200, 1, "/usr/lib/systemd/systemd", SYSTEMD, 1000, "/user.slice/user-1000.slice/user@1000.service/init.scope");
        t.put(300, 1, "/usr/bin/python3.12", (8, 77), 1000, "/user.slice/user-1000.slice/session-3.scope");
        t.put(400, 1, "/usr/sbin/cupsd", (8, 40), 0, "/system.slice/cups.service");
        t.put(500, 1, "/usr/local/bin/devserver", (8, 50), 0, "/user.slice/user-1000.slice/session-3.scope");
        t.1.borrow_mut().insert("/usr/sbin/sshd".into(), SSHD);
        t
    }

    fn worker(t: &Table) -> Worker {
        Worker::new(Host::read(&t, Some(HOST_NET)))
    }

    fn seeded(t: &Table) -> Procs<&Table> {
        let mut p = Procs::new(t, Vec::new());
        p.use_exposed();
        let running = p.scan();
        p.finish_seed(&running);
        p
    }

    fn listen(pid: u32, local: &str, net: u32, file: (u64, u64), at: u64) -> Listen {
        Listen { pid, tid: pid, start_ns: u64::from(pid) * 10 * 10_000_000, at, cookie: 1, net, local: local.parse::<SocketAddr>().unwrap(), file: Some(file) }
    }

    /// Off, the lines say nothing of the switches; on, each switch is said, and
    /// told keeps R-027's and R-028's refused beside the Mac's five.
    #[test]
    fn the_switches_are_said_in_full() {
        let c = |args: &[&str]| match crate::config::parse_args(args.iter().map(std::ffi::OsString::from)) {
            Ok(crate::config::Command::Run(c)) => *c,
            other => panic!("{other:?}"),
        };
        let off = c(&["--enforce", "--default-roots"]);
        assert_eq!((word(&off), start_line(&off, &Ok(()), true)), (String::new(), None));
        assert_eq!(switches(&off), Switches::OFF);
        let on = c(&["--enforce", "--default-roots", "--exposed-sessions", "told", "--listing-interval-s", "3600"]);
        assert_eq!(word(&on), " footholds=remote:off,content:off,exposed:told");
        assert_eq!(switches(&on), Switches { exposed: Setting::Told, ..Switches::OFF });
        let line = start_line(&on, &Ok(()), true).unwrap();
        assert!(line.starts_with("footholds=exposed:told:") && line.contains("every 3600 s") && line.contains("R-027's and R-028's"), "{line}");
        assert!(line.contains("the sockets as good as root are refused"), "{line}");
        let alone = start_line(&on, &Err("the exposed program does not run: refused".into()), true).unwrap();
        assert!(alone.contains(LISTING_ALONE) && alone.contains("refused"), "{alone}");
        // Where the stream program does not run, the sockets as good as root
        // are not refused, and the line says so.
        let bare = start_line(&on, &Err("Guard's BPF programs are not loaded: --outside off was given".into()), false).unwrap();
        assert!(bare.contains(ROOT_SOCKETS_NOT_REFUSED) && !bare.contains("the sockets as good as root are refused"), "{bare}");
        let remote = c(&["--enforce", "--default-roots", "--remote-sessions", "told"]);
        assert!(word(&remote).starts_with(" footholds=remote:told"), "the remote check's word kept");
        // The content switch: said, and shaping the decisions as the other two
        // do; the exposed kind's line not made.
        let content = c(&["--enforce", "--default-roots", "--content-sessions", "refused", "--handler", "b=own:/usr/bin/timeout"]);
        assert_eq!(word(&content), " footholds=remote:off,content:refused,exposed:off");
        assert_eq!(switches(&content), Switches { content: Setting::Refused, ..Switches::OFF });
        assert_eq!(start_line(&content, &Ok(()), true), None);
        // The stream program refuses the sockets as good as root, and the
        // container engines', with either kind on whose sessions are
        // refused them, and is as before with both off.
        assert_eq!([&off, &on, &content, &remote].map(root_sockets), [false, true, true, false]);
        // And with `--root-sockets scripts` or `all`, whatever the switches.
        let scripts = c(&["--enforce", "--default-roots", "--root-sockets", "scripts"]);
        let all = c(&["--enforce", "--default-roots", "--root-sockets", "all"]);
        let told = c(&["--enforce", "--default-roots", "--root-sockets", "told"]);
        assert_eq!([&told, &scripts, &all].map(root_sockets), [false, true, true]);
        assert_eq!([&off, &told, &on, &scripts, &all].map(root_all), [false, false, false, false, true]);
        assert_eq!((root_sockets_line(&off, true), root_sockets_line(&told, false)), (None, None), "told: the log as before");
        let line = root_sockets_line(&scripts, true).unwrap();
        assert!(line.starts_with("root-sockets=scripts: ") && line.contains("an install or build script's session") && !line.contains("a coding agent's"), "{line}");
        let line = root_sockets_line(&all, true).unwrap();
        assert!(line.starts_with("root-sockets=all: ") && line.contains("every session, a coding agent's") && line.contains("the developer and what runs outside every session are never refused"), "{line}");
        let bare = root_sockets_line(&scripts, false).unwrap();
        assert!(bare.contains(ROOT_SOCKETS_NOT_REFUSED_TO) && bare.contains("do not run") && !bare.contains("never refused"), "{bare}");
        for l in [root_sockets_line(&scripts, true).unwrap(), root_sockets_line(&all, true).unwrap(), bare] {
            assert!(!l.contains('\u{2014}') && !l.contains('\u{2013}') && !l.contains("  "), "{l}");
        }
        for w in [LISTING_ALONE, LISTENS_LOST] {
            assert!(!w.contains('\u{2014}') && !w.contains('\u{2013}') && !w.contains("  "), "{w}");
        }
    }

    /// Probe P10 on the host: a read's listens are applied among its
    /// process events by the times both carry, each before the first event
    /// made after it; those made after lineage is applied are kept for the
    /// next read, and go first then.
    #[test]
    fn listens_are_applied_among_the_process_events_by_their_times() {
        let words = |steps: Vec<Step>| -> Vec<String> {
            steps
                .into_iter()
                .map(|s| match s {
                    Step::Event(ev, ts) => format!("{ev:?}@{ts}"),
                    Step::Listen(l) => format!("listen {}@{}", l.pid, l.at),
                })
                .collect()
        };
        let mut pending = Vec::new();
        let events = vec![(ProcEvent::Fork { parent: 300, child: 301 }, 100), (ProcEvent::Exec { pid: 301 }, 200), (ProcEvent::Exec { pid: 302 }, 0)];
        let read = vec![listen(300, "0.0.0.0:8000", 1, (8, 77), 150), listen(400, "0.0.0.0:631", 1, (8, 40), 90), listen(500, "0.0.0.0:9", 1, (8, 50), 400)];
        assert_eq!(words(merge(events, read, &mut pending, 300)), ["listen 400@90", "Fork { parent: 300, child: 301 }@100", "listen 300@150", "Exec { pid: 301 }@200", "Exec { pid: 302 }@0"]);
        assert_eq!(pending.iter().map(|l| l.pid).collect::<Vec<_>>(), [500], "made after lineage is applied: kept");
        assert_eq!(words(merge(vec![(ProcEvent::Exec { pid: 500 }, 450)], Vec::new(), &mut pending, 450)), ["listen 500@400", "Exec { pid: 500 }@450"]);
        assert!(pending.is_empty());
    }

    /// A listen's record marks its process unless it is on loopback alone,
    /// in another network namespace, or one never marked: PID 1, a user
    /// manager, sshd, a system unit's program whose package is not known
    /// yet marked provisionally; a listener as root marked, root's.
    #[test]
    fn a_listens_record_marks_by_the_rules() {
        let t = table();
        let mut p = seeded(&t);
        let mut w = worker(&t);
        let net = HOST_NET as u32;
        assert_eq!(w.on_listen(&mut p, &listen(300, "127.0.0.1:8000", net, (8, 77), 1), 10_000_000), Outcome::Loopback);
        assert_eq!(w.on_listen(&mut p, &listen(300, "0.0.0.0:8000", 4026532999, (8, 77), 2), 10_000_000), Outcome::OtherNet);
        assert_eq!(w.on_listen(&mut p, &listen(1, "0.0.0.0:22", net, SYSTEMD, 3), 10_000_000), Outcome::Never(policy::listen::NEVER_PID_1));
        assert_eq!(w.on_listen(&mut p, &listen(200, "0.0.0.0:8080", net, SYSTEMD, 4), 10_000_000), Outcome::Never(policy::listen::NEVER_MANAGER));
        assert_eq!(w.on_listen(&mut p, &listen(100, "0.0.0.0:22", net, SSHD, 5), 10_000_000), Outcome::Never(policy::listen::NEVER_SSHD));
        assert_eq!(w.on_listen(&mut p, &listen(300, "0.0.0.0:8000", net, (8, 77), 6), 10_000_000), Outcome::Marked { root: false, provisional: false });
        assert_eq!(w.on_listen(&mut p, &listen(300, "[::]:8001", net, (8, 77), 7), 10_000_000), Outcome::Already);
        assert_eq!(w.on_listen(&mut p, &listen(400, "0.0.0.0:631", net, (8, 40), 8), 10_000_000), Outcome::Marked { root: true, provisional: true });
        assert_eq!(w.on_listen(&mut p, &listen(500, "0.0.0.0:9000", 0, (8, 50), 9), 10_000_000), Outcome::Marked { root: true, provisional: false }, "a namespace not read: the host's");
        // A user manager running PID 1's program by its path, after an upgrade
        // put another file there, or still the file an upgrade replaced: never
        // marked; a copy elsewhere is.
        t.put(201, 1, "/usr/lib/systemd/systemd", (8, 91), 1000, "/user.slice/user-1001.slice/user@1001.service/init.scope");
        t.put(202, 1, "/usr/lib/systemd/systemd (deleted)", (8, 92), 1000, "/user.slice/user-1002.slice/user@1002.service/init.scope");
        t.put(203, 1, "/tmp/systemd", (8, 93), 1000, "/user.slice/user-1000.slice/session-3.scope");
        let mut p3 = seeded(&t);
        assert_eq!(w.on_listen(&mut p3, &listen(201, "0.0.0.0:8081", net, (8, 91), 11), 10_000_000), Outcome::Never(policy::listen::NEVER_MANAGER), "upgraded");
        assert_eq!(w.on_listen(&mut p3, &listen(202, "0.0.0.0:8082", net, (8, 92), 12), 10_000_000), Outcome::Never(policy::listen::NEVER_MANAGER), "the file replaced");
        assert_eq!(w.on_listen(&mut p3, &listen(203, "0.0.0.0:8083", net, (8, 93), 13), 10_000_000), Outcome::Marked { root: false, provisional: false }, "a copy");
        // Another process with the number now: not marked.
        let mut late = listen(300, "0.0.0.0:8002", net, (8, 77), 10);
        late.start_ns += 10_000_000;
        let mut p2 = seeded(&t);
        assert_eq!(w.on_listen(&mut p2, &late, 10_000_000), Outcome::Gone);
        assert_eq!(w.at_listen, 4);
    }

    /// A process outside every session that fills the ring with listens costs
    /// the worker one judgement in a drain, not one per record: a listener
    /// marked already is answered before any read of `/proc`, and one judged in
    /// this drain is not judged again in it, unless its program's file has
    /// changed. A new drain judges anew.
    #[test]
    fn a_flood_of_one_processs_listens_is_judged_once_in_a_drain() {
        let t = table();
        let mut p = seeded(&t);
        let mut w = worker(&t);
        let net = HOST_NET as u32;
        w.begin_drain();
        assert_eq!(w.on_listen(&mut p, &listen(300, "0.0.0.0:8000", net, (8, 77), 1), 10_000_000), Outcome::Marked { root: false, provisional: false });
        let before = t.reads();
        for i in 0..819 {
            assert_eq!(w.on_listen(&mut p, &listen(300, "0.0.0.0:0", net, (8, 77), 2 + i), 10_000_000), Outcome::Already);
        }
        assert_eq!(t.reads(), before, "a marked listener: no read of /proc");
        // One never marked, sshd, many times: judged once in the drain.
        let before = t.reads();
        for i in 0..819 {
            assert_eq!(w.on_listen(&mut p, &listen(100, "0.0.0.0:0", net, SSHD, 1000 + i), 10_000_000), Outcome::Never(policy::listen::NEVER_SSHD));
        }
        let once = t.reads() - before;
        assert!(once <= 4, "one judgement's reads, {once}");
        // Its program's file changed by an exec meanwhile: judged anew.
        let before = t.reads();
        w.on_listen(&mut p, &listen(100, "0.0.0.0:0", net, (8, 99), 2000), 10_000_000);
        assert!(t.reads() > before, "another file, judged again");
        // The next drain judges anew.
        w.begin_drain();
        let before = t.reads();
        w.on_listen(&mut p, &listen(100, "0.0.0.0:0", net, SSHD, 3000), 10_000_000);
        assert!(t.reads() > before, "a new drain");
    }

    /// The program's count of listens lost is read at most once a second, so a
    /// process that keeps the ring full asks for at most one listing a second;
    /// and a rise is said at most once a minute, with how many were lost since
    /// it was last said.
    #[test]
    fn listens_lost_are_read_once_a_second_and_said_once_a_minute() {
        let t = table();
        let mut w = worker(&t);
        let t0 = Instant::now();
        assert!(w.lost_due(t0));
        assert!(!w.lost_due(t0 + Duration::from_millis(500)), "half a second on");
        assert!(w.lost_due(t0 + Duration::from_millis(1000)));
        assert_eq!(w.lost_rise(10, t0), Some(10), "said at once the first time");
        assert_eq!(w.lost_rise(25, t0 + Duration::from_secs(1)), None, "not again within the minute");
        assert_eq!(w.lost_rise(25, t0 + Duration::from_secs(2)), None, "no rise");
        assert_eq!(w.lost_rise(40, t0 + Duration::from_secs(61)), Some(30), "the minute after: every one since last said");
        assert_eq!(w.lost, 40);
    }

    fn listening(pid: u32, generation: u32, path: &str, uid: u32, origin: &str, unit: &str) -> control::protocol::Listening {
        control::protocol::Listening {
            pid,
            pidversion: generation,
            uid,
            ppid: 1,
            parent: None,
            path: path.into(),
            script: None,
            signing_id: None,
            team_id: None,
            platform: false,
            proto: "tcp".into(),
            address: "0.0.0.0".into(),
            port: 631,
            exposed: true,
            origin: origin.into(),
            origin_says: String::new(),
            service: None,
            risk: None,
            says: None,
            session: None,
            kind: None,
            unit: None,
            unit_kind: Some(unit.into()),
            inode: Some(9),
            net_ns: Some(HOST_NET),
        }
    }

    /// A listing marks what its listen did not, by the generation lineage
    /// gave it; takes a provisional mark away where it finds a system unit's
    /// packaged program; marks a system unit's unpackaged one and an
    /// interpreter; and passes over a process no longer the one listed.
    #[test]
    fn a_listing_marks_and_takes_a_provisional_mark_away() {
        let t = table();
        let mut p = seeded(&t);
        let mut w = worker(&t);
        let net = HOST_NET as u32;
        assert_eq!(w.on_listen(&mut p, &listen(400, "0.0.0.0:631", net, (8, 40), 1), 10_000_000), Outcome::Marked { root: true, provisional: true });
        let g = |pid| p.generation_of(pid).unwrap();
        let listing = Listing {
            listed_unix: 0,
            took_ms: 1,
            whose: "all".into(),
            whole: true,
            processes: 6,
            listeners: vec![
                listening(400, g(400), "/usr/sbin/cupsd", 0, "package", "system"),
                listening(300, g(300), "/usr/bin/python3.12", 1000, "package", "login"),
                listening(500, g(500) + 1, "/usr/local/bin/devserver", 0, "root_installed", "login"),
                listening(1, g(1), "/usr/lib/systemd/systemd", 0, "systemd", "init"),
            ],
            hidden: 0,
            notes: Vec::new(),
        };
        let got = w.on_listing(&mut p, &listing, &Marking::default());
        assert_eq!(
            got,
            [
                (400, Outcome::Unmarked),
                (300, Outcome::Marked { root: false, provisional: false }),
                (500, Outcome::Gone),
                (1, Outcome::Never(policy::listen::NEVER_PID_1))
            ]
        );
        assert!(!p.provisional(400));
        assert_eq!(w.by_listing, 1);
        // A listing only adds: one that no longer names a listener leaves it.
        let none = Listing { listeners: Vec::new(), ..listing };
        assert!(w.on_listing(&mut p, &none, &Marking::default()).is_empty());
        assert_eq!(p.listeners_marked(), 1);
    }

    /// A listing marks every holder of a socket beyond loopback it found, those
    /// its inventory's caps left out among them, judged by what `/proc` says, a
    /// package not known; one marked already costs no read; at most MAX_MARKING
    /// judged, in turn from each account's, and the rest said.
    #[test]
    fn a_listing_marks_the_holders_its_entries_left_out() {
        let t = table();
        let mut p = seeded(&t);
        let mut w = worker(&t);
        let empty = Listing { listed_unix: 0, took_ms: 1, whose: "all".into(), whole: false, processes: 6, listeners: Vec::new(), hidden: 0, notes: Vec::new() };
        let held = |pairs: &[(u32, u32)]| pairs.iter().map(|&(pid, uid)| Held { pid, uid }).collect::<Vec<_>>();
        let marking = Marking { held: held(&[(300, 1000), (500, 0), (1, 0), (400, 0)]), whole: true };
        let mut got = w.on_listing(&mut p, &empty, &marking);
        got.sort_by_key(|(pid, _)| *pid);
        assert_eq!(
            got,
            [
                (1, Outcome::Never(policy::listen::NEVER_PID_1)),
                (300, Outcome::Marked { root: false, provisional: false }),
                (400, Outcome::Unsettled),
                (500, Outcome::Marked { root: true, provisional: false }),
            ],
            "the server marked; cupsd, a system unit's program whose package this pass does not read, left for a listing that reads it, \
             since only such a listing could take a provisional mark away"
        );
        assert_eq!(w.marking, MarkingSaid { whole: false, unjudged: 1 }, "left unjudged, and said");
        assert!(marking_not_whole(&w.marking).is_some());
        assert!(!p.provisional(400) && p.listeners_marked() == 2);
        // Marked now: the next listing reads nothing of them.
        let before = t.reads();
        let again = w.on_listing(&mut p, &empty, &Marking { held: held(&[(300, 1000), (500, 0)]), whole: true });
        assert!(again.is_empty(), "{again:?}");
        assert_eq!(t.reads(), before, "no read of a marked holder");
        // More holders than a listing judges: in turn from each account's,
        // the developer's server among the first of its account's, the rest
        // counted and said.
        let t2 = table();
        t2.put(250, 1, "/usr/bin/node", (8, 25), 1000, "/user.slice/user-1000.slice/session-3.scope");
        let mut p2 = seeded(&t2);
        let mut w2 = worker(&t2);
        let mut many = vec![Held { pid: 250, uid: 1000 }];
        many.extend((0..MAX_MARKING as u32 + 100).map(|i| Held { pid: 10_000 + i, uid: 1000 }));
        let got = w2.on_listing(&mut p2, &empty, &Marking { held: many, whole: true });
        assert_eq!(got.len(), MAX_MARKING);
        assert!(got.contains(&(250, Outcome::Marked { root: false, provisional: false })));
        assert_eq!(w2.marking, MarkingSaid { whole: false, unjudged: 101 });
        let said = marking_not_whole(&w2.marking).expect("said");
        assert!(said.contains("101 holders of sockets beyond loopback were left unjudged"), "{said}");
    }

    /// The listing at the start marks for the seed, so what a listener
    /// started before the daemon did is in the session it would have been
    /// seen to start.
    #[test]
    fn the_starts_listing_marks_for_the_seed() {
        let t = table();
        t.put(301, 300, "/bin/sh", (8, 10), 1000, "/user.slice/user-1000.slice/session-3.scope");
        let mut p = Procs::new(&t, Vec::new());
        p.use_exposed();
        let running = p.scan();
        let mut w = worker(&t);
        let g = |pid| p.generation_of(pid).unwrap();
        let listing = Listing {
            listed_unix: 0,
            took_ms: 1,
            whose: "all".into(),
            whole: true,
            processes: 7,
            // The server's two sockets, as a listing lists a holder once for
            // each: given to the seed once, since a session may hold thousands
            // of sockets and each would be judged.
            listeners: vec![
                listening(300, g(300), "/usr/bin/python3.12", 1000, "package", "login"),
                listening(300, g(300), "/usr/bin/python3.12", 1000, "package", "login"),
                listening(400, g(400), "/usr/sbin/cupsd", 0, "package", "system"),
            ],
            hidden: 0,
            notes: Vec::new(),
        };
        assert_eq!(w.at_seed(&mut p, &listing, &Marking::default()), [(300, Outcome::Marked { root: false, provisional: false })], "cupsd never marked");
        p.finish_seed(&running);
        assert_eq!(p.tag(301).1.map(|t| t.kind), Some(model::AgentKind::Exposed));
        assert_eq!(p.listeners_marked(), 1);
    }
}
