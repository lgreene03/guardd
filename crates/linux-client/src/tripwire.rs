//! The probing tripwire on Linux: each session's refusals, as the worker
//! records them, counted and acted on by
//! `control::tripwire::Trips`, with Linux's own way to name a session and
//! to find and signal its processes.
//!
//! A session is counted by its cgroup's path in Guard's hierarchy where it
//! has one, which every name lineage or the cgroup gives it shares and a
//! restart keeps, else by lineage's name; a refusal is charged to the
//! session and to each around it, by the path's folders or by lineage. A
//! paused session is held: every process of it and of every session inside
//! it, by its cgroup and by lineage, is stopped through a pidfd, again each
//! second, until the developer resumes it over the report socket from
//! outside every session; a stopped one's are ended, again each second for
//! a minute. The sessions held paused are kept beside the decision log, for
//! a restart.

#[cfg(target_os = "linux")]
use std::sync::mpsc::SyncSender;

#[cfg(target_os = "linux")]
pub use control::tripwire::{Charge, Offer};
pub use control::tripwire::{Link, Trips};
#[cfg(target_os = "linux")]
use control::tripwire::{At, Hold, Kept};
use model::{AgentTag, Outer};

#[cfg(target_os = "linux")]
use crate::logging::Log;

/// The sessions a refusal of a process tagged `tag` is charged to, the
/// session's own first, from lineage's own record of each session's kind
/// and the session around it, never from where its cgroup lies in the
/// hierarchy: a script an agent starts inside a login has a cgroup beside the
/// agent's, so the folder above it is the login's, not the agent's. Each
/// session is keyed by its own cgroup's path where it has one (`cgroup_of`),
/// else by lineage's name; `outer_of` gives the session around a lineage name,
/// from its root's tag. Never anything around a login
/// (`control::tripwire::lineage_links`), nor a session whose
/// own cgroup is a login's; cut to `policy::tripwire::DEPTH`, the outermost
/// kept.
pub fn links(tag: &AgentTag, cgroup_of: impl Fn(&AgentTag) -> Option<String>, outer_of: impl Fn(&str) -> Option<Outer>) -> Vec<Link> {
    if tag.session == control::tripwire::UNKNOWN_SESSION {
        return Vec::new();
    }
    let mut out = control::tripwire::lineage_links(tag, outer_of);
    let mut keep = out.len();
    let mut keys: Vec<String> = Vec::new();
    for (i, l) in out.iter_mut().enumerate() {
        let path = if i == 0 {
            cgroup_of(tag)
        } else {
            cgroup_of(&AgentTag { kind: l.kind, session: l.shown.clone(), root_token: model::ProcessToken::default(), outer: l.outer.clone() })
        };
        if let Some(p) = path.filter(|p| crate::membership::session_path(p)) {
            let leaf_login = p.rsplit('/').next().and_then(crate::membership::leaf_kind).is_some_and(control::tripwire::login);
            if leaf_login && !control::tripwire::login(l.kind) {
                // Lineage names no login here, but the cgroup is a login's:
                // the chain ends before it, keeping the refused session's own
                // link by lineage's name, so it fails closed.
                keep = i.max(1);
                break;
            }
            // A path an inner session has already is not the outer's own.
            if !keys.contains(&p) {
                l.key = p.clone();
                l.cgroup = Some(p);
            }
        }
        keys.push(l.key.clone());
    }
    out.truncate(keep);
    out
}

/// This boot's identity, the kernel's `boot_id`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn boot_id() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok().map(|t| t.trim().to_owned()).filter(|t| !t.is_empty())
}

/// A decision as the foothold switches shape it on Linux, and whether it
/// refused before any switch let it through, which is what the probing
/// tripwire counts where the fanotify decision charges its record, so a
/// told switch's would-be refusal is counted. A refusal made only because
/// the record of held files cannot be read is Guard's own fault and no
/// probing of the session's, however many places its shell, its tools and
/// its own state open: it is counted only where `anyway`, the decision the
/// session's own write or run would get at any other time, refuses it too.
/// A session that works as it always does is never tripped by that state, and
/// one that tries five places it would be refused at any time is tripped as
/// ever. A refusal of a read is never counted then, nor a write or a run no
/// `anyway` is given for. `~/.ssh/rc`, which is both a place and an R-002
/// file, has a session's read of it counted as R-002's refusal at any time
/// but while the record cannot be read, when it is not.
pub fn judged(switches: &policy::footholds::Switches, d: policy::Decision, tag: Option<&AgentTag>, anyway: Option<policy::Decision>) -> (policy::Decision, bool) {
    let failed_record = d.reason == crate::notes::HELD_UNKNOWN || d.reason == crate::notes::HELD_UNKNOWN_WRITE;
    let refused = d.would == model::Verdict::Deny && (!failed_record || anyway.is_some_and(|a| a.would == model::Verdict::Deny));
    (switches.shape_on(policy::Platform::Linux, d, tag), refused)
}

/// The real user ID a `/proc/PID/status` names, its `Uid:` line's first.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn real_uid(status: &str) -> Option<u32> {
    status.lines().find_map(|l| l.strip_prefix("Uid:"))?.split_whitespace().next()?.parse().ok()
}

/// The paused map of Guard's BPF programs, which the hold program reads to
/// refuse a `SIGCONT` to a paused session's process: each process put in by its
/// thread group and start just before its stop, and taken out before Guard's
/// own continue or after its end; a process the map cannot take is ended rather
/// than left able to be continued, and counted; emptied whenever nothing
/// is held.
#[cfg(target_os = "linux")]
pub struct Paused {
    sys: std::sync::Arc<crate::outside::sys::Sys>,
    fd: std::os::fd::OwnedFd,
    /// Whether anything may be in the map.
    dirty: std::sync::atomic::AtomicBool,
    /// The map's entries each held session has, by its key, so no session
    /// takes more than [`PAUSED_SHARE`] and another's pause is never made a
    /// kill by it, each process counted once.
    shares: std::sync::Mutex<Shares>,
}

/// The most entries of the paused map one held session may have: a quarter
/// of its room.
pub const PAUSED_SHARE: usize = crate::outside::load::PAUSED_MAX as usize / 4;

/// Why a held process was ended rather than paused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndReason {
    /// The hold had no room for it.
    Room,
    /// A tracer held it, which could continue it.
    Traced,
    /// It could not be read whole: a thread unread, none read though its
    /// `stat` said it lived, or more threads than a sweep reads.
    Unread,
}

impl EndReason {
    /// The reason a stop ends a process, from what the hold read of it and
    /// whether the hold took it (None without one), a tracer first; None
    /// for a process the stop holds.
    pub fn of(held: &crate::procfs::HeldState, taken: Option<bool>) -> Option<EndReason> {
        if held.traced {
            Some(EndReason::Traced)
        } else if held.unread {
            Some(EndReason::Unread)
        } else if taken == Some(false) {
            Some(EndReason::Room)
        } else {
            None
        }
    }
}

/// Held processes ended rather than paused since the start, by their
/// reason, and how many of each the journal has been told of: kept apart
/// from the paused map, so ends are counted and said whether or not the hold
/// programs run, and those a trip's own stop makes between sweeps are said too;
/// each in its own words.
#[derive(Debug, Default)]
pub struct Ends {
    counts: [std::sync::atomic::AtomicU64; 3],
    said: std::sync::Mutex<[u64; 3]>,
}

impl Ends {
    pub const fn new() -> Ends {
        Ends { counts: [std::sync::atomic::AtomicU64::new(0), std::sync::atomic::AtomicU64::new(0), std::sync::atomic::AtomicU64::new(0)], said: std::sync::Mutex::new([0; 3]) }
    }

    /// One held process ended, its signal sent, for `why`.
    pub fn end(&self, why: EndReason) {
        let i = match why {
            EndReason::Room => 0,
            EndReason::Traced => 1,
            EndReason::Unread => 2,
        };
        self.counts[i].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// How many were ended since the journal was last told: for want of
    /// room, for a tracer, and unread.
    pub fn unsaid(&self) -> [u64; 3] {
        let mut said = self.said.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = [0, 1, 2].map(|i| self.counts[i].load(std::sync::atomic::Ordering::Relaxed));
        let out = [0, 1, 2].map(|i| now[i].saturating_sub(said[i]));
        *said = now;
        out
    }
}

/// The daemon's [`Ends`].
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
static ENDS: Ends = Ends::new();

/// Each held session's share of the paused map, by its key: the processes
/// it has in the map, each by its pid with the start it was put in with, so
/// a process put in again at each second's sweep is counted once, and an entry
/// is taken out of the map only once no held session has it.
#[derive(Debug, Default)]
pub struct Shares {
    by: std::collections::HashMap<String, std::collections::HashMap<u32, u64>>,
}

impl Shares {
    /// Whether the process `pid`, started at `start`, may be put in the map
    /// for the session `share`: one it has already, however often it is put;
    /// a new one only within [`PAUSED_SHARE`].
    pub fn take(&mut self, share: &str, pid: u32, start: u64) -> bool {
        let entries = self.by.entry(share.to_owned()).or_default();
        if let Some(s) = entries.get_mut(&pid) {
            *s = start;
            return true;
        }
        if entries.len() >= PAUSED_SHARE {
            return false;
        }
        entries.insert(pid, start);
        true
    }

    /// The processes `pids` forgotten from `share`: gives those whose entry
    /// to take out of the map, each no other held session has, whether
    /// `share` had it or not, as one put in before a restart may be.
    pub fn remove(&mut self, share: &str, pids: impl IntoIterator<Item = u32>) -> Vec<u32> {
        let pids: Vec<u32> = pids.into_iter().collect();
        if let Some(entries) = self.by.get_mut(share) {
            for p in &pids {
                entries.remove(p);
            }
            if entries.is_empty() {
                self.by.remove(share);
            }
        }
        self.unheld(share, pids)
    }

    /// Every process of `share` forgotten, as its session leaves the held
    /// list by any route; gives the entries to take out of the map, as
    /// [`Shares::remove`] does.
    pub fn release(&mut self, share: &str) -> Vec<u32> {
        let gone: Vec<u32> = self.by.remove(share).map(|e| e.into_keys().collect()).unwrap_or_default();
        self.unheld(share, gone)
    }

    /// The processes of `share` that `live` says are gone, or another
    /// process at the pid now, forgotten at a sweep; gives the entries to take
    /// out of the map, as [`Shares::remove`] does.
    pub fn prune(&mut self, share: &str, live: impl Fn(u32, u64) -> bool) -> Vec<u32> {
        let gone: Vec<u32> = self.by.get(share).map(|e| e.iter().filter(|(p, s)| !live(**p, **s)).map(|(p, _)| *p).collect()).unwrap_or_default();
        self.remove(share, gone)
    }

    /// How many processes `share` has.
    #[cfg(test)]
    pub fn len(&self, share: &str) -> usize {
        self.by.get(share).map_or(0, std::collections::HashMap::len)
    }

    /// Everything forgotten, once nothing is held.
    pub fn clear(&mut self) {
        self.by.clear();
    }

    /// Of `pids`, forgotten from `share`, those no other session has.
    fn unheld(&self, share: &str, pids: Vec<u32>) -> Vec<u32> {
        pids.into_iter().filter(|p| !self.by.iter().any(|(k, e)| k != share && e.contains_key(p))).collect()
    }
}

#[cfg(target_os = "linux")]
static PAUSED: std::sync::OnceLock<Paused> = std::sync::OnceLock::new();

/// What the worker keeps to answer the analyser's request that a session be
/// paused: the setting, this run, the records the daemon wrote and
/// the day's budget. Set once at the start, by the daemon; without it every
/// such request is refused.
pub struct AnalyserHold {
    pub setting: control::hold::Setting,
    pub run: String,
    pub observe: bool,
    /// The analyser's findings log, root's.
    pub findings: std::path::PathBuf,
    pub seen: std::sync::Arc<std::sync::Mutex<control::hold::Seen>>,
    pub budget: std::sync::Mutex<control::hold::Budget>,
}

static ANALYSER: std::sync::OnceLock<AnalyserHold> = std::sync::OnceLock::new();

/// Keep what the worker needs to answer a request that a session be paused.
pub fn set_analyser(a: AnalyserHold) {
    let _ = ANALYSER.set(a);
}

/// The paused map, where the hold program runs; set once at the start.
#[cfg(target_os = "linux")]
pub fn set_paused(p: Paused) {
    let _ = PAUSED.set(p);
}

#[cfg(target_os = "linux")]
impl Paused {
    pub fn new(sys: std::sync::Arc<crate::outside::sys::Sys>, fd: std::os::fd::OwnedFd) -> Paused {
        // Whatever a run before this one left is cleared at the first sweep.
        Paused {
            sys,
            fd,
            dirty: std::sync::atomic::AtomicBool::new(true),
            shares: std::sync::Mutex::new(Shares::default()),
        }
    }

    fn shares(&self) -> std::sync::MutexGuard<'_, Shares> {
        self.shares.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Put one process of the session `share` in: whether the map took it,
    /// within the session's share.
    fn add(&self, share: &str, pid: u32, start: u64) -> bool {
        use std::os::fd::AsFd;
        let mut shares = self.shares();
        if !shares.take(share, pid, start) {
            return false;
        }
        self.dirty.store(true, std::sync::atomic::Ordering::Relaxed);
        let took = self.sys.update(self.fd.as_fd(), &pid.to_le_bytes(), &start.to_le_bytes()).is_ok();
        if !took {
            shares.remove(share, [pid]);
        }
        took
    }

    /// The entries `pids` take out of the map, each no held session has.
    fn delete(&self, pids: &[u32]) {
        use std::os::fd::AsFd;
        for pid in pids {
            let _ = self.sys.delete(self.fd.as_fd(), &pid.to_le_bytes());
        }
    }

    fn remove(&self, share: &str, ids: &[(u32, u64)]) {
        let gone = self.shares().remove(share, ids.iter().map(|(pid, _)| *pid));
        self.delete(&gone);
    }

    /// Every entry of the session `share`, as it leaves the held list.
    fn release(&self, share: &str) {
        let gone = self.shares().release(share);
        self.delete(&gone);
    }

    /// The entries of `share` whose process is gone, or another at its pid
    /// now, taken out at a sweep, by its own `stat` alone, its start, whatever
    /// its threads: a process unread is kept, and one ended but not yet reaped
    /// keeps its entry until it is, which holds nothing that can run.
    fn prune(&self, share: &str) {
        let gone = self.shares().prune(share, |pid, start| crate::procfs::start_of(pid) == Some(start));
        self.delete(&gone);
    }

    /// Every entry taken out, once nothing is held.
    fn clear(&self) {
        use std::os::fd::AsFd;
        if !self.dirty.swap(false, std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        if let Ok(keys) = self.sys.keys(self.fd.as_fd(), 4, crate::outside::load::PAUSED_MAX as usize) {
            for k in keys {
                let _ = self.sys.delete(self.fd.as_fd(), &k);
            }
        }
        self.shares().clear();
    }
}

/// Whether the paused map may hold anything, for the worker to empty it
/// once nothing is held.
#[cfg(target_os = "linux")]
pub fn paused_dirty() -> bool {
    PAUSED.get().is_some_and(|p| p.dirty.load(std::sync::atomic::Ordering::Relaxed))
}

/// What the journal is told of the tripwire: in full where the records go
/// to the journal, plainly beside a decision log (`Log::session_line`); a
/// decoy's own touch (R-030) kept out of the journal entirely wherever a
/// decision log already keeps its record out of it too (`Log::
/// canary_trip_line`).
#[cfg(target_os = "linux")]
pub fn say(log: Log) -> control::tripwire::Say {
    Box::new(move |full, plain, canary| if canary { log.canary_trip_line(full) } else { log.session_line(full, plain) })
}

/// What the worker does with the tripwire, where lineage keeps it
/// (`procs::Procs::tripwire`): taken out while it acts, since its hold reads
/// lineage, and put back.
#[cfg(target_os = "linux")]
pub mod worker {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::{Instant, SystemTime};

    use control::protocol::Reply;
    use control::tripwire::Kept;
    use model::Tripped;
    use policy::tripwire::{Act, Members, end_all, stop_all};

    use super::{At, Charge, Hold, Link, links};
    use crate::procfs::{Proc, Reader};
    use crate::procs::Procs;
    use crate::report::TripAsk;

    /// Offer `b` to the feed the daemon's own `Offer` reaches, through
    /// the same handle `charge` uses for a trip's own block, if the
    /// tripwire is set up at all: not a charge, no trip and no count, for
    /// a rule whose own record decides whether it is a block, not the
    /// tripwire's.
    pub fn offer(procs: &Procs<Proc>, b: control::protocol::Block) {
        if let Some(t) = &procs.tripwire {
            t.offer_block(b);
        }
    }

    /// Charge a session's refusal, or a record that trips at once, from a
    /// place that records one; gives what its record says of any trip.
    pub fn charge(procs: &mut Procs<Proc>, c: &Charge<'_>) -> Vec<Tripped> {
        // A process judged strictly, by the stand-in, is charged to the
        // session lineage knew it in.
        let lineage = if c.tag.session == control::tripwire::UNKNOWN_SESSION { procs.lineage_tag(c.pid) } else { None };
        let tag = lineage.as_ref().unwrap_or(c.tag);
        let Some(mut t) = procs.tripwire.take() else { return Vec::new() };
        let chain = links(tag, |tag| procs.trip_cgroup(tag), |s| procs.outer_of(s));
        let now = SystemTime::now();
        let unix_ms = now.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let out = t.charge(c, &chain, &mut ProcHold { procs }, Instant::now(), &model::rfc3339_utc(now), unix_ms);
        procs.tripwire = Some(t);
        out
    }

    /// Charge `n` refusals Guard's BPF programs made past `tag`'s session's
    /// record budget under `rule`, never recorded, each a different one; `pid`
    /// the process refused where the budget was its own, else 0.
    pub fn charge_unrecorded(procs: &mut Procs<Proc>, tag: &model::AgentTag, rule: &str, place: u64, n: u64, pid: u32) -> Vec<Tripped> {
        // As `charge`: the stand-in's process to lineage's session.
        let lineage = if tag.session == control::tripwire::UNKNOWN_SESSION && pid != 0 { procs.lineage_tag(pid) } else { None };
        let tag = lineage.as_ref().unwrap_or(tag);
        let Some(mut t) = procs.tripwire.take() else { return Vec::new() };
        let chain = links(tag, |tag| procs.trip_cgroup(tag), |s| procs.outer_of(s));
        let now = SystemTime::now();
        let unix_ms = now.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let out = t.charge_unrecorded(rule, place, n, pid, &chain, &mut ProcHold { procs }, Instant::now(), &model::rfc3339_utc(now), unix_ms);
        procs.tripwire = Some(t);
        out
    }

    /// The worker's sweep of the sessions held, at most once a second; and
    /// with nothing held, the paused map emptied. A process the paused map
    /// would not take, and which was ended for it, is said.
    pub fn sweep(procs: &mut Procs<Proc>) {
        let Some(mut t) = procs.tripwire.take() else { return };
        if t.holding() {
            t.sweep(&mut ProcHold { procs }, Instant::now());
        } else if let Some(p) = super::PAUSED.get() {
            p.clear();
        }
        // Since the journal was last told, so those a trip's own stop ended
        // are said too, not only a sweep's.
        let [room, traced, unread] = super::ENDS.unsaid();
        if room > 0 {
            t.tell_line(&format!(
                "tripwire: the paused map had no room within a session's share for {room} processes of held sessions, so they were ended rather than left able to be continued"
            ));
        }
        if traced > 0 {
            t.tell_line(&format!("tripwire: {traced} processes of held sessions were held by a tracer, which could continue them, so they were ended"));
        }
        if unread > 0 {
            t.tell_line(&format!(
                "tripwire: {unread} processes of held sessions could not be read whole, or had more threads than a sweep reads, so they were ended rather than left perhaps running"
            ));
        }
        procs.tripwire = Some(t);
    }

    /// The analyser's request that a session be paused, checked eight ways
    /// (`control::hold`) and, where every check passes and the setting is
    /// `paused`, made by the tripwire's own hold: the session named alone,
    /// its processes stopped, never ended. `explain` reads the findings log.
    pub fn hold_request(procs: &mut Procs<Proc>, ask: &TripAsk, h: &control::alert::HoldAsk, explain: &dyn Fn(&control::alert::HoldAsk) -> Option<control::hold::Explained>) -> Reply {
        use control::hold::{self, Outcome};
        let Some(a) = super::ANALYSER.get() else {
            return Reply::Error { error: hold::Refusal::Off.words().into() };
        };
        let now = SystemTime::now();
        let unix_ms = now.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let tag = procs.session_tag(&h.session).filter(|t| !control::tripwire::login(t.kind) && !control::tripwire::self_test(t.kind));
        let link = tag.as_ref().and_then(|t| links(t, |tag| procs.trip_cgroup(tag), |s| procs.outer_of(s)).into_iter().next());
        let Some(mut t) = procs.tripwire.take() else {
            return Reply::Error { error: crate::report::NO_TRIPWIRE.into() };
        };
        let request = hold::Request { ask: h, caller_root_outside: ask.session.is_none() && ask.uid == 0, run: &a.run, observe: a.observe, now_ms: unix_ms };
        let decided = hold::decide(
            &a.setting,
            &mut a.budget.lock().unwrap_or_else(std::sync::PoisonError::into_inner),
            &request,
            || tag.as_ref().map(|t| t.kind),
            || explain(h),
            || a.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).cites(&h.session, &h.evidence_seqs),
            || link.as_ref().is_some_and(|l| t.is_held(&l.key)),
        );
        let reply = match (decided, &link) {
            (Err(r), _) => Reply::Error { error: r.words().into() },
            (Ok(Outcome::WouldPause(f)), _) => {
                t.tell_line(&format!("analyser: the session {} would have been paused at the analyser's request, for {}: {}", h.session, h.detector, f.reason));
                Reply::Analysed { heard: ::control::protocol::Heard::WouldPause }
            }
            (Ok(Outcome::Spent(f)), _) => {
                t.tell_line(&format!("analyser: the session {} was not paused at the analyser's request, for {}, since the pauses allowed in a day or an hour are used: {}", h.session, h.detector, f.reason));
                Reply::Analysed { heard: ::control::protocol::Heard::BudgetSpent }
            }
            (Ok(Outcome::Pause(_)), None) => Reply::Error { error: hold::Refusal::Session.words().into() },
            (Ok(Outcome::Pause(f)), Some(link)) => {
                let ts = model::rfc3339_utc(now);
                let on = control::tripwire::OnRequest { link, uid: f.uid, detector: &h.detector, alert_id: h.alert_id, reason: &f.reason, count: f.count, threshold: f.threshold, ts: &ts, unix_ms };
                match t.hold_on_request(&on, &mut ProcHold { procs }, Instant::now()) {
                    Some(processes) => Reply::Analysed { heard: ::control::protocol::Heard::Paused { processes } },
                    None => Reply::Error { error: hold::Refusal::Held.words().into() },
                }
            }
        };
        procs.tripwire = Some(t);
        reply
    }

    /// The report socket's `tripwire` and `resume`.
    pub fn answer(procs: &mut Procs<Proc>, ask: &TripAsk) -> Reply {
        if let Some(h) = &ask.hold {
            let findings = super::ANALYSER.get().map(|a| a.findings.clone());
            return hold_request(procs, ask, h, &|h| findings.as_deref().and_then(|p| control::hold::explained(p, h)));
        }
        let Some(mut t) = procs.tripwire.take() else {
            return Reply::Error { error: crate::report::NO_TRIPWIRE.into() };
        };
        let reply = t.answer(ask, |name| procs.session_cgroup(name), &mut ProcHold { procs });
        procs.tripwire = Some(t);
        reply
    }

    /// The sessions held before a restart, held again: each of this boot
    /// with a process left in its cgroup, or its root running with the start
    /// kept for it; found by its cgroup, and by lineage's names for it now,
    /// those of its cgroup or, with none, its root's session.
    pub fn restore(procs: &mut Procs<Proc>, kept: Vec<Kept>) {
        let Some(mut t) = procs.tripwire.take() else { return };
        let mut found: std::collections::HashMap<String, (bool, Vec<String>)> = std::collections::HashMap::new();
        for k in &kept {
            let (pid, start) = k.root;
            let root_runs = pid > 1 && Proc.alive(pid).is_some_and(|a| a.start == start);
            let (live, names) = match k.cgroup.as_deref() {
                Some(c) => (root_runs || crate::membership::procs_below(c).is_some_and(|p| !p.is_empty()), procs.sessions_in(c)),
                None => (root_runs, if root_runs { procs.tag(pid).1.map(|t| vec![t.session]).unwrap_or_default() } else { Vec::new() }),
            };
            found.insert(k.session.clone(), (live, names));
        }
        t.restore(Instant::now(), kept, |k| found.get(&k.session).is_some_and(|f| f.0), |k| found.get(&k.session).map(|f| f.1.clone()).unwrap_or_default());
        procs.tripwire = Some(t);
    }

    /// The hold through lineage and Guard's cgroups, each process signalled
    /// through a pidfd, as the process it was listed as.
    struct ProcHold<'a> {
        procs: &'a Procs<Proc>,
    }

    impl Hold for ProcHold<'_> {
        fn act(&mut self, at: &At<'_>, act: Act) -> u32 {
            // The cgroup holds every process the session made, whatever
            // lineage lost, so the root is not needed to find one.
            let paused = super::PAUSED.get();
            let share = share_of(at);
            let mut m = Session {
                cgroup: at.cgroup,
                names: at.names,
                procs: self.procs,
                me: std::process::id(),
                listed: Vec::new(),
                paused: if act == Act::Stop { paused } else { None },
                share: &share,
            };
            let n = match act {
                // Those of its share that have ended since taken out first, so
                // a newcomer finds their room; then each process put in the
                // paused map as it is stopped (`Session::signal`).
                Act::Stop => {
                    if let Some(p) = paused {
                        p.prune(&share);
                    }
                    stop_all(&mut m).signalled
                }
                Act::Kill => {
                    let n = end_all(&mut m).signalled;
                    if let Some(p) = paused {
                        p.remove(&share, &m.listed);
                    }
                    n
                }
                Act::Continue => {
                    // Let go first, so the hold program refuses nothing.
                    let listed = m.list();
                    if let Some(p) = paused {
                        p.remove(&share, &listed);
                    }
                    listed.iter().filter(|id| m.signal(id, Act::Continue)).count()
                }
            };
            u32::try_from(n).unwrap_or(u32::MAX)
        }

        fn empty(&mut self, at: &At<'_>) -> bool {
            Session { cgroup: at.cgroup, names: at.names, procs: self.procs, me: std::process::id(), listed: Vec::new(), paused: None, share: "" }.list().is_empty()
        }

        fn release(&mut self, at: &At<'_>) {
            if let Some(p) = super::PAUSED.get() {
                p.release(&share_of(at));
            }
        }

        fn owner(&mut self, link: &Link, pid: u32) -> (u32, (u32, u64)) {
            // The root, by its cgroup's leaf, else by lineage's name.
            let root = link
                .cgroup
                .as_deref()
                .and_then(|p| p.rsplit('/').next())
                .and_then(crate::membership::leaf_root)
                .or_else(|| link.shown.split_once('.').and_then(|(p, _)| p.parse::<u32>().ok()).and_then(|p| Proc.alive(p).map(|a| (p, a.start))))
                .unwrap_or((0, 0));
            let runs = root.0 != 0 && Proc.alive(root.0).is_some_and(|a| a.start == root.1);
            let uid = [if runs { Some(root.0) } else { None }, Some(pid)].into_iter().flatten().find_map(uid_of).unwrap_or(u32::MAX);
            (uid, root)
        }
    }

    /// A held session's key for its share of the paused map: its cgroup's
    /// path, else lineage's first name for it.
    fn share_of(at: &At<'_>) -> String {
        at.cgroup.map(str::to_owned).or_else(|| at.names.first().cloned()).unwrap_or_default()
    }

    /// The real user a process runs as, from its `status`, which a process
    /// made not dumpable leaves as it is, while its folder in `/proc` is
    /// then root's.
    fn uid_of(pid: u32) -> Option<u32> {
        let status = crate::procfs::read_status(format!("/proc/{pid}/status"))?;
        super::real_uid(&status)
    }

    /// A tripped session's processes: those in its cgroup and below it, and
    /// those lineage holds in it, never PID 1 or this daemon, each by its
    /// pid and start.
    struct Session<'a> {
        cgroup: Option<&'a str>,
        names: &'a [String],
        procs: &'a Procs<Proc>,
        me: u32,
        /// Every process listed, for the paused map.
        listed: Vec<(u32, u64)>,
        /// For a stop, the paused map, each process put in before its stop.
        paused: Option<&'a super::Paused>,
        /// The session's key for its share of the paused map.
        share: &'a str,
    }

    impl Members for Session<'_> {
        type Id = (u32, u64);

        fn list(&mut self) -> Vec<(u32, u64)> {
            let mut pids = self.cgroup.and_then(crate::membership::procs_below).unwrap_or_default();
            for n in self.names {
                pids.extend(self.procs.members(n));
            }
            pids.sort_unstable();
            pids.dedup();
            // Each by the hold's own reading of whether it lives, every
            // thread read where its first has ended, so no count of zombie
            // threads ahead of a live one leaves it out.
            let ids: Vec<(u32, u64)> = pids.into_iter().filter(|p| *p > 1 && *p != self.me).filter_map(|p| crate::procfs::held_alive(p).map(|start| (p, start))).collect();
            self.listed.extend(ids.iter().copied());
            ids
        }

        fn signal(&mut self, id: &(u32, u64), act: Act) -> bool {
            let (pid, start) = *id;
            let mut sig = match act {
                Act::Stop => libc::SIGSTOP,
                Act::Continue => libc::SIGCONT,
                Act::Kill => libc::SIGKILL,
            };
            // Why a stop ends it instead, where it does.
            let mut ended = None;
            if act == Act::Stop {
                // Put in the paused map before its stop, so no continue
                // falls between, a process stopped already too; one the map
                // will not take is ended instead; one stopped already, as
                // listed, is not stopped again, nor a descriptor opened for it.
                // Its start and state by every live thread, so a process whose
                // first thread has ended is stopped and ended as any other, and
                // a tracer of any thread is seen, each thread read once.
                let Some(held) = crate::procfs::held_of(pid) else { return false };
                if held.start != start {
                    return false;
                }
                // A process any of whose threads a tracer holds, which could
                // continue it whatever is refused, is ended, at every sweep
                // and whatever its state, and so is one that could not be read
                // whole.
                let taken = self.paused.map(|p| p.add(self.share, pid, start));
                match control::tripwire::stop_plan(held.stopped, held.traced || held.unread, taken) {
                    control::tripwire::StopPlan::Skip => return false,
                    control::tripwire::StopPlan::End => {
                        ended = super::EndReason::of(&held, taken);
                        sig = libc::SIGKILL;
                    }
                    control::tripwire::StopPlan::Stop => {}
                }
            }
            // SAFETY: asks the kernel for a descriptor of the process `pid`.
            let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
            let Ok(raw) = i32::try_from(raw) else { return false };
            if raw < 0 {
                return false;
            }
            // SAFETY: a descriptor just given, owned by nothing else.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            // The process the descriptor holds is the one listed: its pid
            // with the same start, read after the descriptor was taken, from
            // its own `stat` alone; a stop's threads were read above, and one
            // stopped already passed over there.
            if crate::procfs::start_of(pid) != Some(start) {
                return false;
            }
            // SAFETY: sends one signal through the descriptor held.
            let sent = unsafe { libc::syscall(libc::SYS_pidfd_send_signal, fd.as_raw_fd(), sig, std::ptr::null::<libc::siginfo_t>(), 0) == 0 };
            // An end counted, for its reason, only once its signal is sent,
            // whether or not the hold programs run.
            if let Some(why) = ended.filter(|_| sent) {
                super::ENDS.end(why);
            }
            sent
        }
    }
}

/// The record of sessions held, kept beside the decision log: written by a
/// thread of its own, the latest only, so no decision waits on a sync.
#[cfg(target_os = "linux")]
pub fn start_saver(path: String, log: Log) -> SyncSender<Vec<Kept>> {
    let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<Kept>>(1);
    let _ = std::thread::Builder::new().name("tripwire-record".into()).spawn(move || {
        let mut unsaved = false;
        for kept in rx {
            let text = String::from_utf8_lossy(&control::tripwire::encode(&kept)).into_owned();
            match crate::daemon::write_record(&path, &text) {
                Ok(()) => unsaved = false,
                Err(e) if !unsaved => {
                    unsaved = true;
                    log.warning(format!("tripwire: could not write the record of sessions held, {path}, so a restart would let them go: {e}"));
                }
                Err(_) => {}
            }
        }
    });
    tx
}

/// The sessions held before a restart, from the record at `path`: none if
/// it is not there, and none, said, if it is not a file of root's alone.
#[cfg(target_os = "linux")]
pub fn read_kept(path: &str, log: &Log) -> Vec<Kept> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let f = match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            log.warning(format!("tripwire: the record of sessions held, {path}, cannot be read: {e}"));
            return Vec::new();
        }
    };
    match f.metadata() {
        Ok(m) if m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0 => {}
        _ => {
            log.warning(format!("tripwire: the record of sessions held, {path}, is not a file of root's alone, so it is not read"));
            return Vec::new();
        }
    }
    let mut bytes = Vec::new();
    if let Err(e) = f.take(control::tripwire::MAX_KEPT_BYTES as u64).read_to_end(&mut bytes) {
        log.warning(format!("tripwire: the record of sessions held, {path}, cannot be read: {e}"));
        return Vec::new();
    }
    let (kept, left_out) = control::tripwire::parse_counting(&bytes);
    if let Some(line) = control::tripwire::left_out_line(path, left_out) {
        log.warning(line);
    }
    kept
}

#[cfg(test)]
mod tests {
    use model::AgentKind;

    use super::*;

    fn tag(session: &str, kind: AgentKind, outer: Option<(&str, AgentKind)>) -> AgentTag {
        AgentTag {
            kind,
            session: session.into(),
            root_token: model::ProcessToken::for_test(1, 1),
            outer: outer.map(|(s, k)| Outer { kind: k, session: s.into(), outside: None }),
        }
    }

    /// `say`'s own routing: an ordinary trip still goes through
    /// `session_line` (full with no decision log, plain with one); a
    /// decoy's own goes through `canary_trip_line` instead, which with a
    /// decision log named is kept out of the journal entirely, never
    /// with either of the ordinary two texts. `say` itself is Linux-only
    /// (`#[cfg(target_os = "linux")]`), so this test is too, and is
    /// type-checked on the host's own aarch64 and x86_64 Linux targets
    /// (`cargo clippy --target ... --all-targets`) rather than run by
    /// `cargo test` here.
    #[test]
    #[cfg(target_os = "linux")]
    fn say_routes_a_decoys_own_trip_line_apart_from_an_ordinary_ones() {
        use std::sync::mpsc;
        let (tx, rx) = mpsc::sync_channel(16);
        let said = say(crate::logging::Log::to(tx, crate::logging::Records::Journal));
        said("full: an ordinary trip", "plain: an ordinary trip", false);
        said("full: touched a decoy credential", "plain: touched a decoy credential", true);
        assert_eq!(
            rx.try_iter().collect::<Vec<_>>(),
            ["guardd-linux: full: an ordinary trip", "guardd-linux: full: touched a decoy credential"],
            "with no decision log, both go through, each in full"
        );
        let d = std::env::temp_dir().join(format!("guardd-linux-tripwire-say-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let writer = crate::logging::open_decision_log(&d.join("guard-linux").join("decisions.jsonl"), &|_| Ok(())).expect("the decision log opens");
        let (tx2, rx2) = mpsc::sync_channel(16);
        let said2 = say(crate::logging::Log::to(tx2, crate::logging::Records::File(writer)));
        said2("full: an ordinary trip", "plain: an ordinary trip", false);
        said2("full: touched a decoy credential", "plain: touched a decoy credential", true);
        assert_eq!(rx2.try_iter().collect::<Vec<_>>(), ["guardd-linux: plain: an ordinary trip"], "with a decision log: the ordinary trip in plain words, the decoy's own kept out entirely");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The fanotify decision charges the tripwire with the decision before a
    /// told switch let it through.
    #[test]
    fn the_tripwire_is_given_the_decision_before_a_told_switch() {
        let t = tag("70.1", AgentKind::Exposed, None);
        let deny = policy::Decision { would: model::Verdict::Deny, rule: Some("R-001"), reason: "a credential file" };
        let told = policy::footholds::Switches { exposed: policy::footholds::Setting::Told, ..policy::footholds::Switches::default() };
        let (shaped, refused) = judged(&told, deny, Some(&t), None);
        assert!(refused && shaped.would != model::Verdict::Deny, "counted, and let through, told");
        let allow = policy::Decision { would: model::Verdict::Allow, rule: None, reason: "" };
        assert!(!judged(&told, allow, Some(&t), None).1);
    }

    /// While the record of held files cannot be read, every write or run at a
    /// place is refused, and the probing tripwire counts one only where the
    /// session's own decision at any other time refuses it too. A Claude Code
    /// session that works as it always does, writing its own state, settings
    /// and plugins, a project's agent settings and a program on the PATH,
    /// and running tools from the PATH's folders, trips nothing, in either
    /// state; one that writes five shell start files, which it is refused at
    /// any time, trips in both. A read is never counted then. The decisions
    /// are the daemon's own (`decide::planting` and `decide::exec`), through
    /// `judged` and `Trips::charge`, with a write read as a write and as one
    /// that could not be told.
    #[test]
    fn a_failed_records_refusals_count_only_where_the_session_would_be_refused_anyway() {
        use crate::opener::Access;
        let failed = crate::notes::Held::failed("the record is not root's alone".into());
        let agent = tag("200.3", AgentKind::ClaudeCode, None);
        let own = policy::Code { agent_own: true, ..policy::Code::UNKNOWN };
        let chain = links(&agent, own_path, |_| None);
        let switches = policy::footholds::Switches::default();
        let now = std::time::Instant::now();
        // What the session's own decision is at any other time.
        let anyway = |path: &str, exec: bool, access: Access| {
            if exec {
                crate::decide::exec(Some(&agent), &[], path, true, &policy::privilege::Run::default())
            } else {
                crate::decide::planting(&agent, Some(path.as_bytes()), None, &own, Some("/home/dev/work/app"), policy::footholds::Setting::Refused, || access).map_or(policy::Decision::ALLOW, |(d, _, _)| d)
            }
        };
        // Whether each state trips the session over the opens, each a write
        // or a run: the decision, and what the daemon charges for it.
        let tripped_by = |opens: &[(&str, bool)], access: Access, in_failed_state: bool| {
            let mut t = trips(policy::tripwire::Setting::Stopped);
            let mut hold = Rec::default();
            let mut tripped = Vec::new();
            for (path, exec) in opens {
                let at_any_time = anyway(path, *exec, access);
                let (decided, anyway_of_it) = if in_failed_state {
                    let held = crate::notes::held_place(&failed, path, || true).unwrap_or_else(|| panic!("{path} is refused while the record cannot be read"));
                    assert_eq!((held.would, held.reason), (model::Verdict::Deny, crate::notes::HELD_UNKNOWN_WRITE), "{path}");
                    (held, Some(at_any_time))
                } else {
                    (at_any_time, None)
                };
                if decided.rule.is_none() {
                    continue;
                }
                let (_, refused) = judged(&switches, decided, Some(&agent), anyway_of_it);
                let c = control::tripwire::Charge { tag: &agent, rule: "R-013", program: "/usr/bin/node", target: path.as_bytes(), pid: 7, refused, place: None, canary: false, own_block: true, dyld_env: false, root_actor: false, root_live: false, root_cli: false };
                tripped.extend(t.charge(&c, &chain, &mut hold, now, "t", 1).into_iter().map(|x| x.session));
            }
            assert_eq!(!tripped.is_empty(), !hold.acts.is_empty(), "a trip is acted on");
            tripped
        };
        // Six or more different places, none refused to this session at any
        // time: its own state, its settings and plugins, a project's, a
        // program it puts on the PATH, and programs it runs from the PATH.
        let ordinary = [
            ("/home/dev/.claude.json", false),
            ("/home/dev/.claude/settings.json", false),
            ("/home/dev/.claude/plugins/cache/x/plugin.json", false),
            ("/home/dev/work/app/.claude/settings.local.json", false),
            ("/home/dev/.local/bin/tool", false),
            ("/home/dev/.cargo/bin/a", true),
            ("/home/dev/.local/bin/b", true),
            ("/usr/local/bin/c", true),
            ("/home/dev/.cargo/bin/d", true),
        ];
        // Five different places a session is refused a write to at any time.
        let refused_anyway = [
            ("/home/dev/.bashrc", false),
            ("/home/dev/.profile", false),
            ("/home/dev/.bash_profile", false),
            ("/home/dev/.zshrc", false),
            ("/home/dev/.config/fish/config.fish", false),
        ];
        for access in [Access::Write, Access::Unknown] {
            for in_failed_state in [false, true] {
                let says = format!("{access:?}, the record unreadable {in_failed_state}");
                assert_eq!(tripped_by(&ordinary, access, in_failed_state), Vec::<String>::new(), "its ordinary work trips nothing: {says}");
                assert_eq!(tripped_by(&refused_anyway, access, in_failed_state), vec!["200.3".to_owned()], "what it is refused anyway still trips it: {says}");
            }
        }
        // A read of a place is refused while the record cannot be read, and
        // never counted, whatever the place.
        for (path, _) in ordinary.iter().chain(&refused_anyway).filter(|(_, exec)| !exec) {
            let read = crate::notes::held_place(&failed, path, || false).unwrap_or_else(|| panic!("{path} is refused to a read"));
            assert_eq!((read.would, read.reason), (model::Verdict::Deny, crate::notes::HELD_UNKNOWN), "{path}");
            assert!(!judged(&switches, read, Some(&agent), None).1, "a read of {path} is not counted");
        }
        // A write or a run is not counted without the decision it would get
        // at any other time.
        let write = crate::notes::held_place(&failed, "/home/dev/.bashrc", || true).unwrap();
        assert!(!judged(&switches, write, Some(&agent), None).1);
    }

    /// The daemon, which runs only on Linux, gives `judged` the decision a
    /// session's own write or run would get at any other time, from the same
    /// functions it decides with, where it refuses an open for want of the
    /// record of held files: read here from its source.
    #[test]
    fn the_daemon_gives_a_failed_records_refusal_the_decision_it_would_make_anyway() {
        let daemon = include_str!("daemon.rs");
        let start = daemon.find("let mut held_anyway").expect("where the decision is kept");
        let block = &daemon[start..start + daemon[start..].find("return Some((d, path, None,").expect("the refusal it gives")];
        for call in ["held_anyway = Some(", "decide::exec(Some(t), &config.roots, &path,", "decide::planting(t, Some(path.as_bytes()),", "d.reason == notes::HELD_UNKNOWN_WRITE"] {
            assert!(block.contains(call), "{call}");
        }
        assert!(daemon.contains("crate::tripwire::judged(&switches, *d, tag.as_ref(), held_anyway)"));
    }

    /// A paused session swept 5,000 times, each second's sweep putting each of
    /// its processes in the map again, keeps its share: each process counted
    /// once, however often it is put.
    #[test]
    fn a_paused_session_swept_many_times_keeps_its_share() {
        let mut s = Shares::default();
        let procs: Vec<(u32, u64)> = (0..8).map(|i| (100 + i, 1_000 + u64::from(i))).collect();
        for sweep in 0..5_000 {
            for (pid, start) in &procs {
                assert!(s.take("/guard/a", *pid, *start), "sweep {sweep}: the process {pid} is taken");
            }
        }
        assert_eq!(s.len("/guard/a"), 8);
    }

    /// A share is full only of different processes, and gives back what
    /// leaves it: a process gone, pruned at a sweep, and the whole share once
    /// its session leaves the held list; an entry another held session has
    /// stays in the map.
    #[test]
    fn a_share_holds_different_processes_and_gives_back_what_leaves() {
        let mut s = Shares::default();
        for pid in 0..u32::try_from(PAUSED_SHARE).unwrap() {
            assert!(s.take("/guard/a", 10_000 + pid, 1));
        }
        assert!(!s.take("/guard/a", 1, 1), "full of different processes");
        assert!(s.take("/guard/a", 10_000, 2), "one it has, its pid given again, is taken in its place");
        assert!(s.take("/guard/b", 1, 1), "another session's share is its own");
        assert_eq!(s.prune("/guard/a", |pid, _| pid != 10_001), vec![10_001], "a process gone is pruned");
        assert!(s.take("/guard/a", 1, 1), "and its room given back");
        assert_eq!(s.remove("/guard/a", [1]), Vec::<u32>::new(), "an entry /guard/b has stays in the map");
        assert_eq!(s.len("/guard/a"), PAUSED_SHARE - 1);
        let mut released = s.release("/guard/a");
        released.sort_unstable();
        assert_eq!(released.len(), PAUSED_SHARE - 1);
        assert_eq!(s.len("/guard/a"), 0);
        assert_eq!(s.release("/guard/b"), vec![1]);
    }

    /// Ends made between sweeps, a trip's own among them, are said once each,
    /// whether or not the paused map exists.
    #[test]
    fn ends_made_between_sweeps_are_said_once() {
        let e = Ends::new();
        assert_eq!(e.unsaid(), [0, 0, 0]);
        e.end(EndReason::Room);
        e.end(EndReason::Traced);
        e.end(EndReason::Traced);
        assert_eq!(e.unsaid(), [1, 2, 0], "the trip's own, before any sweep");
        assert_eq!(e.unsaid(), [0, 0, 0], "said once");
        e.end(EndReason::Room);
        assert_eq!(e.unsaid(), [1, 0, 0]);
    }

    /// A process ended because it could not be read whole is said as such,
    /// never as held by a tracer, and the reason is read from what the hold
    /// found, a tracer first.
    #[test]
    fn an_end_is_said_for_its_own_reason() {
        let e = Ends::new();
        e.end(EndReason::Unread);
        assert_eq!(e.unsaid(), [0, 0, 1], "unread, not traced");
        let held = |traced, unread| crate::procfs::HeldState { start: 1, stopped: false, traced, unread };
        assert_eq!(EndReason::of(&held(true, true), Some(true)), Some(EndReason::Traced));
        assert_eq!(EndReason::of(&held(false, true), Some(true)), Some(EndReason::Unread));
        assert_eq!(EndReason::of(&held(false, false), Some(false)), Some(EndReason::Room));
        assert_eq!(EndReason::of(&held(false, false), Some(true)), None, "held, not ended");
        assert_eq!(EndReason::of(&held(false, false), None), None, "no hold");
    }

    /// The tracer a status names, none for 0.
    #[test]
    fn a_tracer_is_read_from_a_status() {
        use crate::procfs::tracer_of;
        assert_eq!(tracer_of(b"Name:\tn\xff\nTracerPid:\t4711\nUid:\t1000\n"), Some(4711));
        assert_eq!(tracer_of(b"TracerPid:\t0\n"), None);
        assert_eq!(tracer_of(b"Name:\tnode\n"), None);
    }

    #[test]
    fn the_account_is_the_real_user_a_status_names() {
        assert_eq!(real_uid("Name:\tcat\nUmask:\t0022\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\n"), Some(1000));
        assert_eq!(real_uid("Uid:\t1001\t0\t0\t0\n"), Some(1001), "the real user, not a set-ID program's");
        assert_eq!(real_uid("Name:\tcat\n"), None);
        assert_eq!(real_uid("Uid:\tx\n"), None);
    }

    /// Each session's own cgroup path, as `Procs::trip_cgroup` gives it,
    /// for the sessions these tests name.
    fn own_path(t: &AgentTag) -> Option<String> {
        match t.session.as_str() {
            "400.7" => Some("/claude_code.200.900/install_script.400.950".into()),
            "200.3" => Some("/claude_code.200.900".into()),
            "200.5" => Some("/remote.100.1/claude_code.200.5".into()),
            "210.5" => Some("/remote.100.1/claude_code.210.5".into()),
            "300.9" => Some("/remote.100.1/install_script.300.9".into()),
            "310.9" => Some("/remote.100.1/install_script.310.9".into()),
            "100.1" => Some("/remote.100.1".into()),
            _ => None,
        }
    }

    #[test]
    fn a_chain_is_lineages_each_session_keyed_by_its_own_cgroup() {
        // A script inside an agent, both with cgroups.
        let script = tag("400.7", AgentKind::InstallScript, Some(("200.3", AgentKind::ClaudeCode)));
        let l = links(&script, own_path, |_| None);
        assert_eq!(l.len(), 2);
        assert_eq!((l[0].key.as_str(), l[0].shown.as_str(), l[0].kind), ("/claude_code.200.900/install_script.400.950", "400.7", AgentKind::InstallScript));
        assert_eq!(l[0].outer.as_ref().map(|o| o.session.as_str()), Some("200.3"));
        assert_eq!((l[1].key.as_str(), l[1].shown.as_str(), l[1].kind), ("/claude_code.200.900", "200.3", AgentKind::ClaudeCode));
        assert_eq!(l[1].cgroup.as_deref(), Some("/claude_code.200.900"));
        // An agent inside a login: never the login.
        let agent = tag("200.5", AgentKind::ClaudeCode, Some(("100.1", AgentKind::Remote)));
        assert_eq!(links(&agent, own_path, |_| None).iter().map(|x| x.key.as_str()).collect::<Vec<_>>(), vec!["/remote.100.1/claude_code.200.5"]);
        // A login's own refusal: the login alone.
        let own = links(&tag("100.1", AgentKind::Remote, None), own_path, |_| None);
        assert_eq!(own.iter().map(|x| (x.key.as_str(), x.kind)).collect::<Vec<_>>(), vec![("/remote.100.1", AgentKind::Remote)]);
        // A session lineage does not name a login but whose own cgroup reads as
        // one's keeps its own link, by lineage's name.
        let odd_own = tag("100.1", AgentKind::ClaudeCode, Some(("90.1", AgentKind::Codex)));
        let l = links(&odd_own, own_path, |_| None);
        assert_eq!(l.iter().map(|x| (x.key.as_str(), x.cgroup.is_none())).collect::<Vec<_>>(), vec![("100.1", true)]);
        // A session lineage does not name a login but whose cgroup is one's
        // ends the chain before it.
        let odd = tag("300.9", AgentKind::InstallScript, Some(("100.1", AgentKind::ClaudeCode)));
        let l = links(&odd, own_path, |_| None);
        assert_eq!(l.iter().map(|x| x.key.as_str()).collect::<Vec<_>>(), vec!["/remote.100.1/install_script.300.9"]);
        // A CI step around an agent's cgroup, which has none, by lineage's
        // name.
        let in_step = tag("200.3", AgentKind::ClaudeCode, Some(("9.1", AgentKind::CiStep)));
        let keys: Vec<(String, Option<String>)> = links(&in_step, own_path, |_| None).into_iter().map(|x| (x.key, x.cgroup)).collect();
        assert_eq!(keys, vec![("/claude_code.200.900".to_owned(), Some("/claude_code.200.900".to_owned())), ("9.1".to_owned(), None)]);
        // Past the depth the outermost is kept.
        let outers = |s: &str| {
            let n: u32 = s.split('.').next()?.parse().ok()?;
            (n < 5).then(|| Outer { kind: AgentKind::Codex, session: format!("{}.1", n + 1), outside: None })
        };
        let l = links(&tag("0.1", AgentKind::InstallScript, Some(("1.1", AgentKind::Codex))), |_| None, outers);
        assert_eq!(l.iter().map(|x| x.key.as_str()).collect::<Vec<_>>(), vec!["0.1", "1.1", "2.1", "5.1"]);
        // No cgroup, or a path that is no session's: lineage's names, up to
        // the login.
        let plain = tag("400.7", AgentKind::InstallScript, Some(("200.3", AgentKind::ClaudeCode)));
        for none in [None, Some("/".to_owned()), Some("/keep".to_owned())] {
            let l = links(&plain, |_| none.clone(), |s| (s == "200.3").then(|| Outer { kind: AgentKind::Remote, session: "100.2".into(), outside: None }));
            let keys: Vec<(&str, AgentKind)> = l.iter().map(|x| (x.key.as_str(), x.kind)).collect();
            assert_eq!(keys, vec![("400.7", AgentKind::InstallScript), ("200.3", AgentKind::ClaudeCode)], "{none:?}");
        }
        assert!(links(&tag("unknown", AgentKind::InstallScript, None), |_| None, |_| None).is_empty(), "the fail-closed tag is no session");
        // A script whose own cgroup is not made yet: its agent is still
        // charged under its cgroup's path, as the agent's own refusals are.
        let early = tag("400.8", AgentKind::InstallScript, Some(("200.3", AgentKind::ClaudeCode)));
        let l = links(&early, own_path, |_| None);
        let keys: Vec<(&str, &str)> = l.iter().map(|x| (x.key.as_str(), x.shown.as_str())).collect();
        assert_eq!(keys, vec![("400.8", "400.8"), ("/claude_code.200.900", "200.3")]);
        // A naive path for every name: an outer is never keyed by an inner
        // session's path.
        let l = links(&script, |_| Some("/claude_code.200.900/install_script.400.950".into()), |_| None);
        assert_eq!(l.iter().map(|x| x.key.as_str()).collect::<Vec<_>>(), vec!["/claude_code.200.900/install_script.400.950", "200.3"]);
    }

    /// A stand-in hold: what it was asked to act on.
    #[derive(Default)]
    struct Rec {
        acts: Vec<(Option<String>, policy::tripwire::Act)>,
    }

    impl control::tripwire::Hold for Rec {
        fn act(&mut self, at: &control::tripwire::At<'_>, act: policy::tripwire::Act) -> u32 {
            self.acts.push((at.cgroup.map(str::to_owned), act));
            1
        }
        fn owner(&mut self, _: &Link, _: u32) -> (u32, (u32, u64)) {
            (1000, (0, 0))
        }
    }

    fn trips(setting: policy::tripwire::Setting) -> Trips {
        let limits = policy::tripwire::Limits::new(setting, 5, std::time::Duration::from_secs(600)).unwrap();
        Trips::new(limits, Box::new(|_, _, _| {}), None, None)
    }

    /// A script an agent started inside a remote login: its cgroup beside
    /// the agent's, below the login's (`membership`'s
    /// `a_script_beside_an_agent_inside_a_login_is_held_inside_the_agents`),
    /// its tag's outer the agent, and the agent's outer the login.
    fn script_in_login(agent: &str, script: &str) -> AgentTag {
        AgentTag {
            kind: AgentKind::InstallScript,
            session: format!("{script}.9"),
            root_token: model::ProcessToken::for_test(1, 1),
            outer: Some(Outer { kind: AgentKind::ClaudeCode, session: format!("{agent}.5"), outside: Some(AgentKind::Remote) }),
        }
    }

    fn login_outer(s: &str) -> Option<Outer> {
        matches!(s, "200.5" | "210.5").then(|| Outer { kind: AgentKind::Remote, session: "100.1".into(), outside: None })
    }

    /// A script beside an agent in a login, through the daemon's own `links`
    /// and `Trips::charge`: charged to itself and its agent, by their own
    /// cgroups, never the login's, and the hold never asked for the login's
    /// cgroup.
    #[test]
    fn a_script_beside_an_agent_in_a_login_never_charges_or_holds_the_login() {
        let script = script_in_login("200", "300");
        let chain = links(&script, own_path, login_outer);
        assert_eq!(chain.iter().map(|l| l.key.as_str()).collect::<Vec<_>>(), vec!["/remote.100.1/install_script.300.9", "/remote.100.1/claude_code.200.5"]);
        let mut t = trips(policy::tripwire::Setting::Paused);
        let mut hold = Rec::default();
        let now = std::time::Instant::now();
        let mut tripped = Vec::new();
        for i in 0..5 {
            let target = format!("/home/a/x{i}");
            let c = control::tripwire::Charge { tag: &script, rule: "R-001", program: "/usr/bin/cat", target: target.as_bytes(), pid: 7, refused: true, place: None, canary: false, own_block: true, dyld_env: false, root_actor: false, root_live: false, root_cli: false };
            tripped.extend(t.charge(&c, &chain, &mut hold, now, "t", 1).into_iter().map(|x| x.session));
        }
        assert_eq!(tripped, vec!["300.9".to_owned(), "200.5".to_owned()], "the script and its agent");
        assert!(hold.acts.iter().all(|(c, _)| c.as_deref() != Some("/remote.100.1")), "never the login: {:?}", hold.acts);
    }

    /// Two agents' scripts in one login add up to each agent, never to the
    /// login.
    #[test]
    fn scripts_of_two_agents_in_one_login_never_add_up_to_the_login() {
        let (a, b) = (script_in_login("200", "300"), script_in_login("210", "310"));
        let mut t = trips(policy::tripwire::Setting::Stopped);
        let mut hold = Rec::default();
        let now = std::time::Instant::now();
        let mut tripped = Vec::new();
        for i in 0..5 {
            let tag = if i < 3 { &a } else { &b };
            let chain = links(tag, own_path, login_outer);
            let target = format!("/home/a/c{i}");
            let c = control::tripwire::Charge { tag, rule: "R-001", program: "/usr/bin/cat", target: target.as_bytes(), pid: 7, refused: true, place: None, canary: false, own_block: true, dyld_env: false, root_actor: false, root_live: false, root_cli: false };
            tripped.extend(t.charge(&c, &chain, &mut hold, now, "t", 1).into_iter().map(|x| x.session));
        }
        assert!(tripped.is_empty(), "three and two: {tripped:?}");
        assert!(hold.acts.is_empty());
    }

    /// The worker checks a request to pause a session eight ways before it
    /// acts, pauses the session named alone and never ends one; it needs a
    /// running daemon, so this reads its source.
    #[test]
    fn the_worker_checks_a_request_to_pause_before_it_acts_and_never_ends_a_session() {
        let src = include_str!("tripwire.rs");
        let at = src.find("pub fn hold_request(").expect("the request's answer");
        let body = &src[at..at + 5200];
        let decide = body.find("hold::decide(").expect("the checks");
        let acts = body.find("t.hold_on_request(").expect("the pause");
        assert!(decide < acts, "the checks come first");
        assert!(body.contains("ask.session.is_none() && ask.uid == 0"), "root outside every session alone");
        assert!(body.contains("!control::tripwire::login(t.kind) && !control::tripwire::self_test(t.kind)"), "never a login or the probe");
        assert!(body.contains("links(t, |tag| procs.trip_cgroup(tag), |s| procs.outer_of(s)).into_iter().next()"), "the session itself, no session around it");
        assert!(body.contains("t.is_held(&l.key)"), "a session held is not held again");
        assert!(!body.contains("Act::Kill") && !body.contains("end_all"), "a pause, never an end");
        let answer = src.find("pub fn answer(procs: &mut Procs<Proc>, ask: &TripAsk) -> Reply {").expect("answer");
        assert!(src[answer..answer + 400].contains("if let Some(h) = &ask.hold {"), "a request to pause is the worker's");
    }
}
