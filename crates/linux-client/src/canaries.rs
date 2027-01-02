//! Decoy credentials in `guardd-linux` (R-030): the register named by
//! `--canaries-register`, read at start and again whenever it changes, on
//! a thread of its own and never on the fanotify path; its decoys joined
//! to the shared `policy::Index`, which every open already reaches;
//! and, after each answer,
//! what a touch of one comes to: its record marked, and told within the
//! notification limits. Plain Rust, built and tested on any host, and
//! shared with no change by `crates/es-client/src/canaries.rs`'s own
//! copy, which this module's `touched` mirrors rather than calls: both
//! are platform-agnostic already, and could move into a crate the two share.
//!
//! What Linux cannot do that macOS does:
//! a decoy's own digest is never a real SHA-256, since only
//! `guard` on macOS makes one; a creation time cannot be set from user
//! space; and a rename, link or deletion of a decoy opens nothing, so
//! none is seen. Known readers are not matched here either: no part of
//! `guardd-linux` reads an outside-session opener's code identity today
//! (every such open is judged under `policy::Code::UNKNOWN`), so a known
//! reader named in the register is never recognised and every outside
//! session touch is told rather than silently recorded for one. Each is a
//! stated limit, not something this module tries to close.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use control::protocol::{CanaryStatus, Touch};
use control::trust;
use model::{AgentTag, Record, Target};
use policy::canary::{self, Register, Who};

/// The touches outside every session that were told, kept for `guard
/// status`.
pub const RECENT: usize = 16;
/// How often the register's file is looked at for a change.
const POLL: Duration = Duration::from_secs(1);

/// The canaries as `guardd-linux` holds them.
#[derive(Debug, Default)]
pub struct State {
    /// Whether a register was read with canaries on, and in words what was
    /// read or why not.
    pub on: bool,
    /// Whether a register is present, on or off: Guard's logs may then
    /// name a decoy, and a session may not read them.
    pub register: bool,
    pub note: String,
    pub watched: usize,
    pub readers: Vec<policy::Identity>,
    pub told: canary::Told,
    /// The latest touches outside every session that were told, newest last.
    pub recent: VecDeque<Touch>,
    /// The fingerprint of the register this thread last loaded
    /// (`CanaryStatus::loaded`), taken before the load; empty with no
    /// register read yet.
    pub loaded: Vec<u64>,
}

impl State {
    /// For `guard status`: counts, and the touches told that `uid` may see,
    /// root every one. None for a caller in a session, which is never told
    /// anything of the decoys.
    pub fn status(&self, uid: u32, in_session: bool) -> Option<CanaryStatus> {
        if in_session {
            return None;
        }
        let c = self.told.counts;
        Some(CanaryStatus {
            on: self.on,
            note: self.note.clone(),
            watched: self.watched,
            known_readers: self.readers.len(),
            sessions: c.sessions,
            sessions_told: c.sessions_told,
            outside: c.outside,
            outside_told: c.outside_told,
            known: c.known,
            markers: c.markers,
            told: self.recent.iter().filter(|t| uid == 0 || t.auid == uid || t.euid == uid).cloned().collect(),
            loaded: if uid == 0 { self.loaded.clone() } else { Vec::new() },
        })
    }
}

/// Read the register at `path` as root alone could have written it
/// (`trust::read_trusted`), checked (`canary::Register::parse`).
pub fn load(path: &Path) -> Result<Register, String> {
    Register::parse(&trust::read_trusted(path, canary::MAX_REGISTER as u64)?)
}

/// What a load of `path` puts in force: the decoys to watch, the known
/// readers, and the state's words. A missing register is canaries off; a
/// refused one is off too, and said so.
pub fn loaded(path: &Path, result: Result<Register, String>) -> (Vec<canary::Watched>, Vec<policy::Identity>, bool, String) {
    match result {
        Ok(r) if r.on => {
            let watched = r.watched();
            let decoys = watched.iter().filter(|w| w.kind.is_decoy()).count();
            let note = format!(
                "canaries on: {decoys} decoys and {} ignore files watched for {}, {} known readers",
                watched.len() - decoys,
                r.user,
                r.known_readers.len()
            );
            (watched, r.readers(), true, note)
        }
        Ok(r) => (Vec::new(), Vec::new(), false, format!("canaries off for {}", r.user)),
        Err(e) => {
            let missing = std::fs::symlink_metadata(path).is_err_and(|m| m.kind() == std::io::ErrorKind::NotFound);
            let note = if missing { "canaries off: no register".to_owned() } else { format!("canaries off: register {} refused: {e}", path.display()) };
            (Vec::new(), Vec::new(), false, note)
        }
    }
}

/// Load the register now, then again whenever it or a folder above it
/// changes, on a thread of its own that runs until the process ends: as
/// every other background thread here, nothing joins it at a stop
/// (`std::process::exit` on SIGTERM and SIGINT ends the process outright).
pub fn spawn(path: std::path::PathBuf, state: Arc<Mutex<State>>, index: Arc<Mutex<policy::Index>>) -> std::io::Result<()> {
    thread::Builder::new().name("canaries".into()).spawn(move || {
        let mut last = None;
        loop {
            let now = trust::fingerprint(&path);
            if last.as_ref() != Some(&now) {
                let (watched, readers, on, note) = loaded(&path, load(&path));
                model::stderr_line!("guardd-linux: {note}");
                let n = watched.len();
                index.lock().unwrap_or_else(PoisonError::into_inner).set_canaries(watched);
                let mut s = state.lock().unwrap_or_else(PoisonError::into_inner);
                s.on = on;
                s.register = std::fs::symlink_metadata(&path).is_ok();
                s.note = note;
                s.watched = n;
                s.readers = readers;
                s.loaded = now.clone().unwrap_or_default();
                last = Some(now);
            }
            thread::sleep(POLL);
        }
    })?;
    Ok(())
}

/// What one touch of a decoy comes to, decided after the answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Told {
    /// The record, marked: its decoy, and R-030's decision where no other
    /// rule decided.
    pub record: Record,
    /// Offer it to the feed: a native decoy's first touch this session,
    /// or, for a decoy another rule protects, exactly that rule's own
    /// gate (`base_told`, not told late), never the session's first-ever
    /// decoy touch: a protected decoy's own block must appear to a
    /// session exactly when a real file under that rule would, not more
    /// often.
    pub offer: bool,
    /// Tell it as a touch outside every session.
    pub touch: Option<Touch>,
    /// It trips the probing tripwire.
    pub trip: bool,
}

/// A touch of the decoy `decoy` that `rec` records, the record already
/// built as the other rules decided it; `base_told` is whether those rules
/// would tell it, `known` whether its process is a known reader, `parent`
/// and `responsible` their programs where read, and `now_ms` the time.
///
/// Identical in logic to `es_client::canaries::touched`: a decoy another rule
/// refuses keeps that rule's own gate, and a native decoy's own session
/// latch is spent only by a native decoy's own first touch.
pub fn touched(
    state: &mut State,
    rec: Record,
    decoy: &canary::Watched,
    base_told: bool,
    known: bool,
    (parent, responsible): (Option<String>, Option<String>),
    now_ms: u64,
) -> Told {
    let day = canary::day_of(now_ms / 1000);
    let decided = decision_of(&rec);
    let t = {
        let who = match session_of(&rec) {
            Some(tag) => Who::Session(tag),
            None => Who::Outside { program: &rec.actor.path, known },
        };
        match decoy.kind.is_marker() {
            true => state.told.marker(decided, who),
            false => state.told.touch(decided, who, day),
        }
    };
    let mut record = rec;
    record.canary = Some(decoy.id.clone());
    if record.rule.is_none() {
        record.rule = t.decision.rule.map(str::to_owned);
        record.would = t.decision.would;
    }
    let in_session = record.agent.is_some();
    let offer = in_session && if decided.rule.is_some() { base_told && !record.late } else { t.tell };
    let touch = (!in_session && t.tell).then(|| Touch {
        ts: record.ts.clone(),
        unix_ms: now_ms,
        canary: decoy.id.clone(),
        what: decoy.kind.what().to_owned(),
        file: file_of(&record),
        event: event_word(&record).to_owned(),
        process: record.actor.path.clone(),
        pid: record.actor.pid,
        auid: record.actor.token.users.auid,
        euid: record.actor.token.users.euid,
        signing_id: None,
        team_id: None,
        parent,
        responsible,
        session: None,
        outer: None,
        last_today: t.last_today,
    });
    if let Some(t) = &touch {
        if state.recent.len() >= RECENT {
            state.recent.pop_front();
        }
        state.recent.push_back(t.clone());
    }
    Told { record, offer, touch, trip: t.trip }
}

/// The decision a record carries, as far as R-030 asks: what was decided,
/// and whether a rule decided it. R-030 never changes another rule's
/// decision, so which rule it was is kept on the record, read again here
/// since `touched` marks `record.rule` itself on its way out.
fn decision_of(rec: &Record) -> policy::Decision {
    policy::Decision { would: rec.would, rule: rec.rule.as_ref().map(|_| "another rule"), reason: "decided by another rule" }
}

/// The verb a touch is told with: on Linux only an open ever reaches a
/// canary, so every other kind
/// is unreached, kept only so a record built with one still has words.
fn event_word(rec: &Record) -> &'static str {
    match rec.event {
        model::EventKind::AuthOpen => "open",
        _ => "change",
    }
}

/// The path a touch's record names.
fn file_of(rec: &Record) -> String {
    match &rec.target {
        Target::File { path, .. } | Target::Socket { path, .. } => path.clone(),
        Target::Move { source, .. } => source.clone(),
        Target::Process(p) | Target::Signal { process: p, .. } => p.path.clone(),
        Target::Login { .. } | Target::Service { .. } | Target::LaunchItem { .. } | Target::WinRegistry { .. } | Target::WinService { .. } | Target::GuardChange { .. } => String::new(),
    }
}

/// Whether `rec` is a session's.
fn session_of(rec: &Record) -> Option<&AgentTag> {
    rec.agent.as_ref()
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, Answer, EventKind, Mode, ProcessInfo, ProcessToken, Verdict};

    fn actor(path: &str) -> ProcessInfo {
        ProcessInfo { pid: 77, token: ProcessToken::for_test(77, 1), path: path.into(), signing_id: None, team_id: None, code: None }
    }

    fn open(path: &str, agent: Option<AgentTag>, would: Verdict, rule: Option<&str>) -> Record {
        let sent = would.answer(Mode::Enforce);
        Record {
            late: false,
            mach_time: None,
            project: None,
            claimed_package: None,
            wrote: false,
            trunc: false,
            schema: model::SCHEMA,
            ts: "2026-12-07T10:00:00.000000Z".into(),
            run: "r".into(),
            seq: 1,
            mode: Mode::Enforce,
            event: EventKind::AuthOpen,
            msg_version: 0,
            actor: actor("/usr/bin/cat"),
            target: Target::File { path: path.into(), alias_of: None },
            parent_token: None,
            responsible_token: None,
            agent,
            marker: None,
            would,
            sent,
            cache: false,
            rule: rule.map(str::to_owned),
            latency_us: 5,
            case: None,
            guard: None,
            credential_env: Vec::new(),
            npm_lifecycle_event: None,
            build_env: None,
            args: Vec::new(),
            canary: None,
            tripwire: Vec::new(),
        }
    }

    fn tag(session: &str) -> AgentTag {
        AgentTag { kind: AgentKind::ClaudeCode, session: session.into(), root_token: ProcessToken::for_test(10, 1), outer: None }
    }

    fn decoy(path: &str) -> canary::Watched {
        canary::Watched { id: "0123456789abcdef".into(), kind: canary::Kind::Env, path: path.into(), dev: 1, ino: 2, digest: None }
    }

    const ENV: &str = "/home/dev/.config/velmora/.env";
    const AWS: &str = "/home/dev/.aws/credentials.bak";
    const NOW: u64 = 1_796_000_000_000;

    #[test]
    fn a_sessions_read_no_rule_refuses_is_recorded_under_r030_offered_once_and_trips() {
        let mut s = State::default();
        let rec = open(ENV, Some(tag("100.1")), Verdict::Allow, None);
        let first = touched(&mut s, rec.clone(), &decoy(ENV), true, false, (None, None), NOW);
        assert_eq!(first.record.rule.as_deref(), Some(canary::RULE));
        assert_eq!(first.record.canary.as_deref(), Some("0123456789abcdef"));
        assert_eq!(first.record.would, Verdict::Log, "let through and worth telling");
        assert_eq!(first.record.sent, Answer::Allow, "the answer stands: R-030 refuses nothing");
        assert_eq!(first.record.validate(), Ok(()));
        assert!(first.offer && first.trip && first.touch.is_none());
        let again = touched(&mut s, rec, &decoy(ENV), true, false, (None, None), NOW);
        assert!(!again.offer, "one notification per session");
        assert_eq!(again.record.rule.as_deref(), Some(canary::RULE), "every touch is recorded");
    }

    #[test]
    fn a_touch_another_rule_refused_keeps_that_rule_and_is_told_as_it_tells() {
        let mut s = State::default();
        let rec = open(AWS, Some(tag("100.1")), Verdict::Deny, Some("R-001"));
        for _ in 0..2 {
            let t = touched(&mut s, rec.clone(), &decoy(AWS), true, false, (None, None), NOW);
            assert_eq!((t.record.rule.as_deref(), t.record.would, t.record.sent), (Some("R-001"), Verdict::Deny, Answer::Deny));
            assert_eq!(t.record.canary.as_deref(), Some("0123456789abcdef"));
            assert!(t.offer, "told as R-001 tells it, every time it does");
            assert!(t.trip);
        }
        let quiet = touched(&mut s, rec, &decoy(AWS), false, false, (None, None), NOW);
        assert!(!quiet.offer, "where R-001 would not tell, neither does the decoy, after its first");
    }

    #[test]
    fn outside_every_session_a_program_is_told_as_a_touch_once_a_day_and_a_known_reader_never() {
        let mut s = State::default();
        let rec = open(ENV, None, Verdict::Allow, None);
        let t = touched(&mut s, rec.clone(), &decoy(ENV), true, false, (Some("/bin/bash".into()), Some("/usr/bin/gnome-terminal".into())), NOW);
        assert_eq!((t.record.rule.as_deref(), t.record.would), (Some(canary::RULE), Verdict::Allow));
        assert!(!t.offer, "a block is a session's");
        assert!(!t.trip);
        let touch = t.touch.expect("told");
        assert_eq!((touch.canary.as_str(), touch.file.as_str(), touch.event.as_str(), touch.process.as_str()), ("0123456789abcdef", ENV, "open", "/usr/bin/cat"));
        assert_eq!(touch.parent.as_deref(), Some("/bin/bash"));
        assert_eq!(touch.what, canary::Kind::Env.what());
        assert!(touched(&mut s, rec.clone(), &decoy(ENV), true, false, (None, None), NOW).touch.is_none(), "once per program and day");
        assert!(touched(&mut s, rec.clone(), &decoy(ENV), true, false, (None, None), NOW + 86_400_000).touch.is_some(), "and again the next day");
        let known = touched(&mut s, rec, &decoy(ENV), true, true, (None, None), NOW + 86_400_000);
        assert!(known.touch.is_none() && !known.offer);
        assert_eq!(known.record.rule.as_deref(), Some(canary::RULE), "a known reader's touch is recorded");
        assert_eq!(s.recent.len(), 2);
        assert_eq!((s.told.counts.outside, s.told.counts.outside_told, s.told.counts.known), (3, 2, 1));
    }

    #[test]
    fn the_status_counts_and_shows_each_account_only_its_own_touches_and_a_session_nothing() {
        let mut s = State { on: true, note: "canaries on".into(), watched: 4, ..State::default() };
        let mut rec = open(ENV, None, Verdict::Allow, None);
        rec.actor.token = ProcessToken::for_test(77, 1);
        touched(&mut s, rec, &decoy(ENV), true, false, (None, None), NOW);
        let auid = s.recent[0].auid;
        let mine = s.status(auid, false).expect("outside a session");
        assert_eq!((mine.on, mine.watched, mine.outside, mine.outside_told, mine.told.len()), (true, 4, 1, 1, 1));
        assert_eq!(s.status(0, false).expect("root").told.len(), 1);
        assert!(s.status(auid.wrapping_add(1), false).expect("another account").told.is_empty(), "another account's touches are not shown");
        assert_eq!(s.status(auid, true), None, "nothing of the decoys to a session");
    }

    /// The planting window: the register's own fingerprint this thread last
    /// loaded is given to root alone, empty for every other caller, so root's
    /// own orchestration can confirm guardd-linux is watching the exact
    /// register it just wrote.
    #[test]
    fn the_loaded_fingerprint_is_given_to_root_alone() {
        let s = State { loaded: vec![1, 2, 3], ..State::default() };
        assert_eq!(s.status(0, false).expect("root").loaded, vec![1, 2, 3]);
        assert!(s.status(501, false).expect("not root").loaded.is_empty());
        assert_eq!(s.status(501, true), None, "nothing of the decoys to a session");
    }

    #[test]
    fn spawn_sets_the_loaded_fingerprint_once_it_reads_the_register() {
        let dir = std::env::temp_dir().join(format!("linux-canaries-loaded-fp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("canaries");
        std::fs::write(&path, Register::new("e2", 1001, "/home/e2").render()).unwrap();
        let state = Arc::new(Mutex::new(State::default()));
        let index = Arc::new(Mutex::new(policy::Index::default()));
        let locked = || state.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(locked().loaded, Vec::<u64>::new(), "nothing read yet");
        let expected = loop {
            if let Some(fp) = trust::fingerprint(&path) {
                break fp;
            }
            thread::sleep(Duration::from_millis(5));
        };
        spawn(path, Arc::clone(&state), Arc::clone(&index)).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while locked().loaded.is_empty() && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(locked().loaded, expected, "the fingerprint is set once the thread has read the register");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An ignore file's read is recorded under R-030, never offered, told
    /// or tripping, in a session or outside every one.
    #[test]
    fn an_ignore_files_read_is_recorded_and_never_told() {
        let mut s = State::default();
        let marker = canary::Watched { kind: canary::Kind::Ignore, ..decoy("/home/dev/.config/velmora/.ignore") };
        for agent in [Some(tag("100.1")), None] {
            let t = touched(&mut s, open(&marker.path, agent.clone(), Verdict::Allow, None), &marker, true, false, (None, None), NOW);
            assert_eq!((t.record.rule.as_deref(), t.record.would), (Some(canary::RULE), Verdict::Allow), "{agent:?}");
            assert!(!t.offer && t.touch.is_none() && !t.trip, "{agent:?}");
        }
        assert_eq!(s.told.counts.markers, 2);
        let first = touched(&mut s, open(ENV, Some(tag("100.1")), Verdict::Allow, None), &decoy(ENV), true, false, (None, None), NOW);
        assert!(first.offer, "the session's first decoy touch is still told");
    }

    #[test]
    fn the_told_touches_kept_stay_bounded() {
        let mut s = State::default();
        const _: () = assert!(RECENT + 2 <= canary::OUTSIDE_PER_DAY);
        for i in 0..RECENT + 2 {
            let mut rec = open(ENV, None, Verdict::Allow, None);
            rec.actor.path = format!("/tmp/p{i}");
            touched(&mut s, rec, &decoy(ENV), true, false, (None, None), NOW);
        }
        assert_eq!(s.recent.len(), RECENT);
        assert_eq!(s.recent.back().map(|t| t.process.as_str()), Some(format!("/tmp/p{}", RECENT + 1).as_str()));
    }

    #[test]
    fn a_missing_register_loads_as_off_and_an_off_one_stays_off() {
        let (watched, readers, on, note) = loaded(Path::new("/nonexistent/canaries"), Err("gone".into()));
        assert!(watched.is_empty() && readers.is_empty() && !on);
        assert_eq!(note, "canaries off: no register");
        let mut r = Register::new("dev", 1000, "/home/dev");
        let (_, _, on, note) = loaded(Path::new("/x"), Ok(r.clone()));
        assert!(!on && note.contains("off"));
        r.on = true;
        let (_, _, on, _) = loaded(Path::new("/x"), Ok(r));
        assert!(on);
    }
}
