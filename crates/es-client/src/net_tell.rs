//! The network layer's telling on macOS (R-023): a session's flow that was
//! refused, told, or let through by the developer's guard becomes a record
//! of the decision log, a block of the feed and a charge of the probing
//! tripwire, as every other rule's decision does. The filter's answer never
//! waits for any of it: the network service hands each such flow to a queue
//! of its own, read by a thread that holds the daemon's state, and a full
//! queue drops the telling, counted, never the answer.
//!
//! What a record keeps is this list and no more: the session, the
//! program's code identity, the destination's name, address and port, the
//! verdict and the rule, and the guard that shaped it; and of an amount a
//! session has sent past a limit, how much and which limit. The filter does
//! not count bytes, so an amount is told by the watch of sessions' sockets
//! alone (`crate::connections`).

use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use control::network::Destination;
use model::{AgentTag, Answer, Mode, ProcessInfo, ProcessToken, Record};
use policy::net::{Amount, Class, Guarded, Switches, Verdict};
use policy::often::{self, Often};

use crate::record::{self, SeenConnect, Stamp};

/// How many flows wait to be told; past it one is counted, not told.
pub const QUEUE: usize = 1024;

/// A session's flow to tell: refused, told, or let through by a guard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Told {
    pub tag: AgentTag,
    /// The process whose token named the session.
    pub actor: ProcessToken,
    pub destination: Option<Destination>,
    pub class: Class,
    /// `policy::net::judge`'s verdict, before any guard.
    pub judged: Verdict,
    /// With the developer's exceptions and pause laid on it.
    pub guarded: Guarded,
    /// How often it is told, let through as it is.
    pub often: Often,
    /// How much its session has sent, for a telling of that; `destination` is
    /// then where the last of it went.
    pub amount: Option<Amount>,
}

/// What the filter is answered for a flow judged `g`: a refusal dropped
/// while Guard enforces it, and let through, recorded as one it would
/// have been, while it observes or `switches` asks only to be told
/// (`policy::net::would_refuse`), as `--network told` does.
pub fn answer(g: Guarded, mode: Mode, switches: &Switches) -> control::network::Verdict {
    match g.verdict {
        Verdict::Refused if !policy::net::would_refuse(switches, mode == Mode::Observe) => control::network::Verdict::Drop,
        _ => control::network::Verdict::Allow,
    }
}

/// Whether a flow judged `judged`, then `g`, is told at all: a refusal or
/// a told destination, or one a guard let through. A destination on the
/// session's lists is not.
pub fn tells(judged: Verdict, g: Guarded) -> bool {
    judged != Verdict::Untold || g.guard.is_some()
}

impl Told {
    /// That the session `tag` has sent `amount`, the last of it by `actor` to
    /// `destination`.
    pub fn amount(tag: AgentTag, actor: ProcessToken, destination: Option<Destination>, amount: Amount) -> Told {
        Told { tag, actor, destination, class: Class::Other, judged: Verdict::Told, guarded: Guarded { verdict: Verdict::Told, guard: None }, often: Often::Session, amount: Some(amount) }
    }

    /// The destination as the record names it (`policy::net::mac_target`).
    pub fn target(&self) -> String {
        match &self.destination {
            Some(d) => match d.address.parse() {
                Ok(addr) => policy::net::mac_target(d.hostname.as_deref(), addr, d.port),
                Err(_) => policy::net::printable(&d.address),
            },
            None => "a destination Guard could not read".to_owned(),
        }
    }

    /// The destination as the tripwire tells destinations apart: its name
    /// and port where it carried a name, else its address and port, so a
    /// retried fetch to the same host counts once whichever of its
    /// addresses each try reached.
    pub fn key(&self) -> Vec<u8> {
        let Some(d) = &self.destination else { return b"(none)".to_vec() };
        // Printable, since the tripwire's own lines name it.
        let host = match d.address.parse() {
            Ok(addr) => policy::net::printable(&policy::net::mac_host(d.hostname.as_deref(), addr)),
            Err(_) => policy::net::printable(&d.address),
        };
        match d.port {
            Some(p) => format!("{host}:{p}").into_bytes(),
            None => host.into_bytes(),
        }
    }

    /// Whether the tripwire counts it as a refusal: one the policy made,
    /// whether the pause told it instead, never one an exception covered.
    pub fn counts_as_refusal(&self) -> bool {
        self.judged == Verdict::Refused && self.guarded.guard != Some(model::Guard::Exception)
    }

    /// Whether the tripwire counts it among the session's told
    /// destinations: told by the policy, with no guard.
    pub fn told_destination(&self) -> bool {
        self.judged == Verdict::Told && self.guarded.guard.is_none() && self.amount.is_none()
    }

    /// The decision as the record keeps it: what the policy would have done,
    /// and what the filter was answered, which is the flow dropped only where
    /// [`answer`] dropped it, never where observing or `--network told` let
    /// the refusal through.
    fn decided(&self, answered: control::network::Verdict) -> (model::Verdict, Answer) {
        match self.guarded.verdict {
            Verdict::Refused => (
                model::Verdict::Deny,
                match answered {
                    control::network::Verdict::Drop => Answer::Deny,
                    control::network::Verdict::Allow => Answer::Allow,
                },
            ),
            Verdict::Told => (model::Verdict::Log, Answer::Allow),
            Verdict::Untold => (model::Verdict::Allow, Answer::Allow),
        }
    }
}

/// The decision log's record of `t`, made by the program `actor`, whose flow
/// the filter was answered `answered`: a connect to the destination under
/// R-023, with the reason its class was judged so as its one argument, as
/// Linux's records carry it, and the kind of service its port makes plain; or,
/// for an amount, that much sent.
pub fn record(stamp: Stamp<'_>, actor: ProcessInfo, t: &Told, answered: control::network::Verdict) -> Record {
    let (would, sent) = t.decided(answered);
    // A refusal let through is a record of the observing shape, which is the
    // only one `Record::validate` allows a would-be refusal sent as allow;
    // `--network told` lets it through whatever mode guardd runs in, as
    // Linux's records say (`net_record_mode`).
    let stamp = if would == model::Verdict::Deny && sent == Answer::Allow { Stamp { mode: Mode::Observe, ..stamp } } else { stamp };
    let seen = SeenConnect { msg_version: 0, actor, path: t.target(), alias_of: None, parent_token: None, responsible_token: None };
    let outcome = record::Outcome { agent: Some(t.tag.clone()), would, sent, rule: Some(policy::net::RULE), guard: t.guarded.guard, latency_us: 0 };
    let mut rec = record::build_connect(stamp, seen, outcome);
    match t.amount {
        Some(a) => (rec.event, rec.args) = (model::EventKind::NotifySent, a.args()),
        None => {
            // By its port alone: no name here is one the session looked up.
            let port = t.destination.as_ref().and_then(|d| d.port).unwrap_or(0);
            rec.args = vec![policy::addressed::reason::<&str>(t.class, port, &[]).to_owned()];
        }
    }
    rec
}

/// The told destinations already offered to the feed, by session,
/// destination and the guard that shaped it, so that an agent's work on
/// the web is one block for each place, not one for each flow, and a
/// place told before an exception is granted for it is offered again
/// under the exception; every flow is still recorded. The oldest let go
/// past [`OFFERED`].
#[derive(Default)]
pub struct Offered {
    seen: HashSet<OfferKey>,
    order: VecDeque<OfferKey>,
    /// What each account was told of, of what it is told once: the daemon's
    /// own, which a container engine's use is kept in too.
    accounts: Arc<Mutex<often::Told>>,
}

/// The time of day, as [`often::Told`] takes it.
pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// A session, a destination, and its guard: none, an exception or the
/// pause.
type OfferKey = (String, Vec<u8>, u8);

/// The most session and destination pairs [`Offered`] keeps.
pub const OFFERED: usize = 4096;

impl Offered {
    pub fn new(accounts: Arc<Mutex<often::Told>>) -> Offered {
        Offered { accounts, ..Offered::default() }
    }

    /// Whether `t` is to be offered to the feed: a refusal always, as a
    /// file's is, and an amount, which is told but once itself, wherever it
    /// went; a told or guarded flow first for its session and destination, or
    /// as seldom as [`Told::often`] says.
    pub fn first(&mut self, t: &Told) -> bool {
        if t.amount.is_some() {
            return true;
        }
        match (&t.often, often::account(t.actor.users.auid, t.actor.users.euid)) {
            (Often::Account(places), Some(who)) => {
                return self.accounts.lock().unwrap_or_else(PoisonError::into_inner).first(who, places, now_ms());
            }
            (Often::Session, _) | (_, None) => {}
        }
        if t.guarded.verdict == Verdict::Refused {
            return true;
        }
        let guard = match t.guarded.guard {
            None => 0,
            Some(model::Guard::Exception) => 1,
            Some(model::Guard::Pause) => 2,
        };
        let key = (t.tag.session.clone(), t.key(), guard);
        if self.seen.contains(&key) {
            return false;
        }
        if self.order.len() >= OFFERED
            && let Some(old) = self.order.pop_front()
        {
            self.seen.remove(&old);
        }
        self.order.push_back(key.clone());
        self.seen.insert(key);
        true
    }
}

/// What `guard coverage` reads of the filter's channel: whether it is
/// served, whether it has answered the filter lately, said as one bit and
/// never a count or a time, since outside every session nothing of the
/// developer's own flows is kept, and a session's flows the queue would not
/// take. The time of the last answer is held in memory alone, to tell a
/// stale bit (`control::protocol::ANSWERED_WITHIN`), and never given out.
pub struct Counters {
    pub service: AtomicBool,
    /// Sessions' sockets are being read (`crate::connections`).
    pub watched: AtomicBool,
    /// The kernel's own feed of flows is read beside them.
    pub fed: AtomicBool,
    base: Instant,
    /// Nanoseconds after `base` of the last answer, plus one; zero for none.
    last: AtomicU64,
    not_recorded: AtomicU64,
    /// Looks at sessions' sockets that ended before all were read.
    cut_short: AtomicU64,
}

impl Default for Counters {
    fn default() -> Counters {
        Counters { service: AtomicBool::new(false), watched: AtomicBool::new(false), fed: AtomicBool::new(false), base: Instant::now(), last: AtomicU64::new(0), not_recorded: AtomicU64::new(0), cut_short: AtomicU64::new(0) }
    }
}

impl Counters {
    /// An ask answered at `at`.
    pub fn answered(&self, at: Instant) {
        let ns = u64::try_from(at.saturating_duration_since(self.base).as_nanos()).unwrap_or(u64::MAX - 1);
        self.last.fetch_max(ns + 1, Ordering::Relaxed);
    }

    /// A session's flow to tell the queue would not take.
    pub fn not_recorded(&self) {
        self.not_recorded.fetch_add(1, Ordering::Relaxed);
    }

    /// A look at sessions' sockets that did not read them all.
    pub fn cut_short(&self) {
        self.cut_short.fetch_add(1, Ordering::Relaxed);
    }

    /// Whether the filter was answered within `span` before `now`.
    pub fn answered_within(&self, now: Instant, span: std::time::Duration) -> bool {
        match self.last.load(Ordering::Relaxed) {
            0 => false,
            n => now.saturating_duration_since(self.base + std::time::Duration::from_nanos(n - 1)) <= span,
        }
    }

    /// As at `now`.
    pub fn status(&self, now: Instant) -> control::protocol::NetworkStatus {
        control::protocol::NetworkStatus {
            service: self.service.load(Ordering::Relaxed),
            answered: self.answered_within(now, control::protocol::ANSWERED_WITHIN),
            watched: self.watched.load(Ordering::Relaxed),
            each: self.fed.load(Ordering::Relaxed),
            not_recorded: self.not_recorded.load(Ordering::Relaxed),
            cut_short: self.cut_short.load(Ordering::Relaxed),
            lost_since_unix: 0,
            ..Default::default()
        }
    }
}

/// How the layer is set, in the words `guard coverage` reads: the three
/// switches of `s`, every other field left at its default.
pub fn switches_reported(s: &policy::net::Switches) -> control::protocol::NetworkStatus {
    use control::protocol::{NETWORK_OFF, NETWORK_ON, NETWORK_REFUSED, NETWORK_TOLD};
    use policy::net::Switch;
    let word = |switch: Switch, on: &'static str| match switch {
        Switch::Off => NETWORK_OFF,
        Switch::Told => NETWORK_TOLD,
        Switch::On => on,
    };
    control::protocol::NetworkStatus {
        setting: word(s.network, NETWORK_ON).to_owned(),
        agents_refused: s.agents_refused,
        remote: word(s.remote, NETWORK_REFUSED).to_owned(),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, Guard, ProcessKey, Users};

    fn tag(kind: AgentKind, session: &str) -> AgentTag {
        AgentTag { kind, session: session.into(), root_token: ProcessToken::default(), outer: None }
    }

    fn dest(name: Option<&str>, address: &str, port: Option<u16>) -> Option<Destination> {
        Some(Destination { hostname: name.map(str::to_owned), address: address.into(), port })
    }

    fn told(judged: Verdict, verdict: Verdict, guard: Option<Guard>, destination: Option<Destination>) -> Told {
        Told {
            amount: None,
            tag: tag(AgentKind::ClaudeCode, "200.3"),
            actor: ProcessToken { key: ProcessKey { pid: 4242, generation: 7 }, users: Users { euid: 501, auid: 501, ..Users::default() } },
            destination,
            class: Class::Other,
            judged,
            guarded: Guarded { verdict, guard },
            often: Often::Session,
        }
    }

    fn actor() -> ProcessInfo {
        ProcessInfo {
            pid: 4242,
            token: ProcessToken { key: ProcessKey { pid: 4242, generation: 7 }, users: Users { euid: 501, auid: 501, ..Users::default() } },
            path: "/usr/bin/curl".into(),
            signing_id: Some("com.apple.curl".into()),
            team_id: None,
            code: None,
        }
    }

    fn stamp(mode: Mode) -> Stamp<'static> {
        Stamp { run: "run-1", mode, seq: 0, ts: "2026-12-12T10:00:00Z".into(), mach_time: None }
    }

    /// A refused, a told, a paused and an excepted flow each become a
    /// record under R-023 of exactly these fields: the session, the
    /// program's code identity, the destination's name, address and port,
    /// the verdict and the rule, and the guard; and each record is one the
    /// decision log accepts.
    #[test]
    fn each_told_flow_is_a_record_of_its_fields_alone() {
        let d = dest(Some("Exfil.Example"), "203.0.113.9", Some(443));
        let cases = [
            (told(Verdict::Refused, Verdict::Refused, None, d.clone()), model::Verdict::Deny, Answer::Deny, None),
            (told(Verdict::Told, Verdict::Told, None, d.clone()), model::Verdict::Log, Answer::Allow, None),
            (told(Verdict::Refused, Verdict::Told, Some(Guard::Pause), d.clone()), model::Verdict::Log, Answer::Allow, Some(Guard::Pause)),
            (told(Verdict::Told, Verdict::Untold, Some(Guard::Exception), d.clone()), model::Verdict::Allow, Answer::Allow, Some(Guard::Exception)),
        ];
        for (t, would, sent, guard) in cases {
            let answered = answer(t.guarded, Mode::Enforce, &Switches::default());
            let r = record(stamp(Mode::Enforce), actor(), &t, answered);
            assert_eq!((r.would, r.sent, r.guard), (would, sent, guard), "{t:?}");
            assert_eq!(r.rule.as_deref(), Some(policy::net::RULE));
            assert_eq!(r.agent.as_ref().map(|a| a.session.as_str()), Some("200.3"));
            assert_eq!(r.event, model::EventKind::AuthUipcConnect);
            assert_eq!(r.target, model::Target::Socket { path: "203.0.113.9:443 (exfil.example)".into(), alias_of: None });
            assert_eq!((r.actor.path.as_str(), r.actor.signing_id.as_deref()), ("/usr/bin/curl", Some("com.apple.curl")));
            assert_eq!(r.args, vec![policy::net::reason(Class::Other).to_owned()]);
            assert!(r.parent_token.is_none() && r.responsible_token.is_none() && r.marker.is_none() && r.canary.is_none());
            assert_eq!(r.validate(), Ok(()), "{t:?}");
        }
        // Observe mode: a refusal recorded as one it would have made.
        let refused = told(Verdict::Refused, Verdict::Refused, None, d.clone());
        let r = record(stamp(Mode::Observe), actor(), &refused, answer(refused.guarded, Mode::Observe, &Switches::default()));
        assert_eq!((r.would, r.sent, r.validate()), (model::Verdict::Deny, Answer::Allow, Ok(())));
        let on = Switches::default();
        assert_eq!(answer(Guarded { verdict: Verdict::Refused, guard: None }, Mode::Observe, &on), control::network::Verdict::Allow);
        assert_eq!(answer(Guarded { verdict: Verdict::Refused, guard: None }, Mode::Enforce, &on), control::network::Verdict::Drop);
        assert_eq!(answer(Guarded { verdict: Verdict::Told, guard: Some(Guard::Pause) }, Mode::Enforce, &on), control::network::Verdict::Allow);
        // `--network told`: a refusal let through too, enforcing or not,
        // recorded as one it would have been, exactly as observe mode
        // already is.
        let told_switch = Switches { network: policy::net::Switch::Told, ..Switches::default() };
        assert_eq!(answer(Guarded { verdict: Verdict::Refused, guard: None }, Mode::Enforce, &told_switch), control::network::Verdict::Allow);
        assert_eq!(answer(Guarded { verdict: Verdict::Refused, guard: None }, Mode::Observe, &told_switch), control::network::Verdict::Allow);
        // With no destination yet.
        assert_eq!(told(Verdict::Refused, Verdict::Refused, None, None).target(), "a destination Guard could not read");
    }

    /// A refusal under `--network told` is let through while Guard enforces,
    /// and its record says so: it would have been denied, and what was sent
    /// is allow. A record that said deny for a flow let through would have
    /// `guard log` and the notifier call it refused.
    #[test]
    fn a_refusal_let_through_by_the_told_switch_is_recorded_as_sent_allow_would_deny() {
        let refused = told(Verdict::Refused, Verdict::Refused, None, dest(Some("exfil.example"), "203.0.113.10", Some(443)));
        let told_switch = Switches { network: policy::net::Switch::Told, ..Switches::default() };
        let answered = answer(refused.guarded, Mode::Enforce, &told_switch);
        assert_eq!(answered, control::network::Verdict::Allow);
        let r = record(stamp(Mode::Enforce), actor(), &refused, answered);
        assert_eq!((r.would, r.sent, r.mode, r.validate()), (model::Verdict::Deny, Answer::Allow, Mode::Observe, Ok(())));
        // The same refusal dropped, when the switch is on and Guard enforces.
        let dropped = answer(refused.guarded, Mode::Enforce, &Switches::default());
        assert_eq!(dropped, control::network::Verdict::Drop);
        let r = record(stamp(Mode::Enforce), actor(), &refused, dropped);
        assert_eq!((r.would, r.sent, r.mode, r.validate()), (model::Verdict::Deny, Answer::Deny, Mode::Enforce, Ok(())));
        // A told destination and a guarded flow are as their answer says too.
        let listed = told(Verdict::Told, Verdict::Told, None, dest(None, "203.0.113.11", Some(443)));
        let r = record(stamp(Mode::Enforce), actor(), &listed, answer(listed.guarded, Mode::Enforce, &told_switch));
        assert_eq!((r.would, r.sent, r.mode, r.validate()), (model::Verdict::Log, Answer::Allow, Mode::Enforce, Ok(())));
    }

    /// What is told: a refusal, a told destination and a guarded flow; a
    /// listed one is not.
    #[test]
    fn only_a_refused_told_or_guarded_flow_is_told() {
        assert!(tells(Verdict::Refused, Guarded { verdict: Verdict::Refused, guard: None }));
        assert!(tells(Verdict::Told, Guarded { verdict: Verdict::Told, guard: None }));
        assert!(tells(Verdict::Told, Guarded { verdict: Verdict::Untold, guard: Some(Guard::Exception) }));
        assert!(!tells(Verdict::Untold, Guarded { verdict: Verdict::Untold, guard: None }));
    }

    /// The tripwire's charge: a refusal counted whether the pause told it,
    /// never one an exception covered; a told destination counted among the
    /// told, by its name and port, so a retry to another of the host's
    /// addresses is the same.
    #[test]
    fn the_tripwire_is_charged_a_refusal_or_a_told_destination_by_host_and_port() {
        let d = dest(Some("pkg.example"), "203.0.113.9", Some(443));
        assert!(told(Verdict::Refused, Verdict::Refused, None, d.clone()).counts_as_refusal());
        assert!(told(Verdict::Refused, Verdict::Told, Some(Guard::Pause), d.clone()).counts_as_refusal());
        assert!(!told(Verdict::Refused, Verdict::Untold, Some(Guard::Exception), d.clone()).counts_as_refusal());
        assert!(!told(Verdict::Told, Verdict::Told, None, d.clone()).counts_as_refusal());
        assert!(told(Verdict::Told, Verdict::Told, None, d.clone()).told_destination());
        assert!(!told(Verdict::Told, Verdict::Untold, Some(Guard::Exception), d.clone()).told_destination());
        let a = told(Verdict::Told, Verdict::Told, None, d);
        let b = told(Verdict::Told, Verdict::Told, None, dest(Some("PKG.example."), "198.51.100.7", Some(443)));
        assert_eq!(a.key(), b"pkg.example:443".to_vec());
        assert_eq!(a.key(), b.key(), "another address of the same host");
        let c = told(Verdict::Told, Verdict::Told, None, dest(None, "198.51.100.7", Some(80)));
        assert_eq!(c.key(), b"198.51.100.7:80".to_vec());
    }

    /// A told flow is offered to the feed once for its session and
    /// destination; a refusal every time; another session afresh.
    #[test]
    fn a_told_destination_is_offered_to_the_feed_once_a_session() {
        let mut o = Offered::default();
        let d = dest(Some("docs.example"), "203.0.113.9", Some(443));
        let t = told(Verdict::Told, Verdict::Told, None, d.clone());
        assert!(o.first(&t));
        assert!(!o.first(&t), "the same session and destination");
        let other = Told { tag: tag(AgentKind::ClaudeCode, "300.1"), ..t.clone() };
        assert!(o.first(&other));
        // The same place once an exception covers it: offered afresh, so
        // History says it was let through under the exception.
        let excepted = told(Verdict::Told, Verdict::Untold, Some(Guard::Exception), d.clone());
        assert!(o.first(&excepted) && !o.first(&excepted));
        let refused = told(Verdict::Refused, Verdict::Refused, None, d);
        assert!(o.first(&refused) && o.first(&refused), "a refusal every time");
        // An amount, told but once itself, whatever was told of its place.
        let amount = |bytes| Told::amount(t.tag.clone(), t.actor, t.destination.clone(), Amount { pot: policy::net::Pot::Place, bytes });
        assert!(o.first(&amount(11_000_000)) && o.first(&amount(110_000_000)) && !o.first(&t));
        for i in 0..OFFERED + 1 {
            o.first(&told(Verdict::Told, Verdict::Told, None, dest(None, "198.51.100.7", u16::try_from(i % 65_535).ok())));
        }
        assert!(o.seen.len() <= OFFERED && o.order.len() <= OFFERED);
    }

    /// The counters say whether the channel is served and has answered
    /// lately, one bit however many asks, stale past the bound, and how many
    /// flows went untold.
    #[test]
    fn the_counters_say_what_coverage_reads_and_count_no_flow() {
        let c = Counters::default();
        let t0 = Instant::now();
        assert_eq!(c.status(t0), control::protocol::NetworkStatus::default());
        c.service.store(true, Ordering::Relaxed);
        c.answered(t0);
        c.answered(t0);
        c.not_recorded();
        assert_eq!(c.status(t0), control::protocol::NetworkStatus { service: true, answered: true, not_recorded: 1, ..Default::default() });
        let within = t0 + control::protocol::ANSWERED_WITHIN;
        assert!(c.status(within).answered, "at the bound");
        assert!(!c.status(within + std::time::Duration::from_secs(1)).answered, "stale past it");
        c.answered(within + std::time::Duration::from_secs(1));
        assert!(c.status(within + std::time::Duration::from_secs(2)).answered, "answered again");
    }

    /// The switches reach `guard coverage` in their words, one for each
    /// setting, and the counters' own fields are left alone.
    #[test]
    fn the_switches_are_reported_in_the_words_coverage_reads() {
        use control::protocol::{NetworkStatus, NETWORK_OFF, NETWORK_ON, NETWORK_REFUSED, NETWORK_TOLD};
        use policy::net::{Switch, Switches};
        let say = |network, agents_refused, remote| switches_reported(&Switches { network, agents_refused, remote });
        let full = say(Switch::On, true, Switch::On);
        assert_eq!((full.setting.as_str(), full.agents_refused, full.remote.as_str()), (NETWORK_ON, true, NETWORK_REFUSED));
        let told = say(Switch::Told, false, Switch::Told);
        assert_eq!((told.setting.as_str(), told.agents_refused, told.remote.as_str()), (NETWORK_TOLD, false, NETWORK_TOLD));
        let off = say(Switch::Off, false, Switch::Off);
        assert_eq!((off.setting.as_str(), off.agents_refused, off.remote.as_str()), (NETWORK_OFF, false, NETWORK_OFF));
        assert_eq!(NetworkStatus { setting: String::new(), agents_refused: false, remote: String::new(), ..full }, NetworkStatus::default());
        let d = Switches::default();
        assert_eq!(switches_reported(&d).setting, NETWORK_ON, "the default");
    }
}
