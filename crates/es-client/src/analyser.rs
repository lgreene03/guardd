//! A request to pause a session at the analyser's word, as `guardd` answers
//! it: the checks of `control::hold`, in their order, with what only this
//! daemon knows (lineage, the findings log, the records it wrote), and the
//! probing tripwire's own hold for the pause.
//!
//! The analyser asks and `guardd` decides. The pause is the tripwire's:
//! every process of the session and of the sessions inside it stopped,
//! `SIGCONT` from anyone but Guard refused, resumed by root alone, kept
//! across a restart. Never a kill, and never a session that is a login or
//! Guard's own probe, nor one the daemon does not know.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Instant, SystemTime};

use control::alert::HoldAsk;
use control::hold::{self, Budget, Outcome, Seen, Setting};
use control::protocol::{Heard, Reply};
use control::tripwire::{Link, OnRequest, Trips};
use lineage::Tracker;

use crate::tripwire::HeldProcs;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How an alert is read from the findings log.
type Explain = Box<dyn Fn(&HoldAsk) -> Option<hold::Explained> + Send + Sync>;

/// What `guardd` keeps to answer a request to pause a session.
pub struct Hold {
    /// The owner's setting: off unless the configuration says otherwise.
    pub setting: Setting,
    /// This run of `guardd`.
    pub run: String,
    /// Whether `guardd` observes: a pause is then told, never made.
    pub observe: bool,
    /// What the analyser's findings log says of an alert: read from the
    /// log, which only root may have written.
    explain: Explain,
    pub budget: Mutex<Budget>,
    /// The records `guardd` wrote, by place and session.
    pub seen: Arc<Mutex<Seen>>,
    pub tracker: Arc<Mutex<Tracker>>,
    pub held: Arc<HeldProcs>,
    pub trips: Arc<Mutex<Trips>>,
}

impl Hold {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        setting: Setting,
        run: String,
        observe: bool,
        findings: PathBuf,
        seen: Arc<Mutex<Seen>>,
        tracker: Arc<Mutex<Tracker>>,
        held: Arc<HeldProcs>,
        trips: Arc<Mutex<Trips>>,
    ) -> Hold {
        let budget = Mutex::new(Budget::new(setting.per_day));
        let explain = Box::new(move |ask: &HoldAsk| hold::explained(&findings, ask));
        Hold { setting, run, observe, explain, budget, seen, tracker, held, trips }
    }

    /// This hold reading alerts from `explain`, for a test: the real one
    /// reads a file only root's may be.
    #[cfg(test)]
    pub fn explaining(mut self, explain: impl Fn(&HoldAsk) -> Option<hold::Explained> + Send + Sync + 'static) -> Hold {
        self.explain = Box::new(explain);
        self
    }

    /// The kind lineage holds the session `name` as now, if it may be paused:
    /// not a login, which holds the developer's own shell, nor Guard's own
    /// probe.
    fn known(&self, name: &str) -> Option<model::AgentKind> {
        let kind = lock(&self.tracker).session_tag(name)?.kind;
        (!control::tripwire::login(kind) && !control::tripwire::self_test(kind)).then_some(kind)
    }

    /// The answer to a request to pause `ask`'s session, from a caller that
    /// is or is not root outside every session, and what became of it for
    /// the counts: `held`, `would`, `spent`.
    pub fn answer(&self, ask: &HoldAsk, caller_root_outside: bool, intake: &control::intake::Intake) -> Reply {
        let now = SystemTime::now();
        let unix_ms = now.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let request = hold::Request { ask, caller_root_outside, run: &self.run, observe: self.observe, now_ms: unix_ms };
        let decided = hold::decide(
            &self.setting,
            &mut lock(&self.budget),
            &request,
            || self.known(&ask.session),
            || (self.explain)(ask),
            || lock(&self.seen).cites(&ask.session, &ask.evidence_seqs),
            || lock(&self.trips).is_held(&ask.session),
        );
        match decided {
            Err(refusal) => {
                intake.refuse();
                Reply::Error { error: refusal.words().to_owned() }
            }
            Ok(Outcome::WouldPause(found)) => {
                intake.would_hold();
                self.say(&format!("analyser: the session {} would have been paused at the analyser's request, for {}: {}", ask.session, ask.detector, found.reason));
                Reply::Analysed { heard: Heard::WouldPause }
            }
            Ok(Outcome::Spent(found)) => {
                intake.spent();
                self.say(&format!("analyser: the session {} was not paused at the analyser's request, for {}, since the pauses allowed in a day or an hour are used: {}", ask.session, ask.detector, found.reason));
                Reply::Analysed { heard: Heard::BudgetSpent }
            }
            Ok(Outcome::Pause(found)) => {
                let outer = lock(&self.tracker).outer_of(&ask.session);
                let link = Link { key: ask.session.clone(), shown: ask.session.clone(), kind: found.kind, outer, cgroup: None };
                let ts = model::rfc3339_utc(now);
                let on = OnRequest { link: &link, uid: found.uid, detector: &ask.detector, alert_id: ask.alert_id, reason: &found.reason, count: found.count, threshold: found.threshold, ts: &ts, unix_ms };
                let mut hold = crate::tripwire::hold_for(&self.tracker, &self.held, found.uid);
                match lock(&self.trips).hold_on_request(&on, &mut hold, Instant::now()) {
                    Some(processes) => {
                        intake.held();
                        Reply::Analysed { heard: Heard::Paused { processes } }
                    }
                    None => {
                        intake.refuse();
                        Reply::Error { error: hold::Refusal::Held.words().to_owned() }
                    }
                }
            }
        }
    }

    fn say(&self, line: &str) {
        model::stderr_line!("guardd: {line}");
    }
}
