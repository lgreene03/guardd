//! The observer: reads what the sensor tells, places each process in its
//! session, judges each act of a session and says what came of it.
//!
//! It records and tells for every session wherever it came from, and the one
//! refusal it can say is a refusal Windows itself made, in a session Guard
//! started. It answers no event, so it cannot refuse a process in a session it
//! did not start, and no text it makes says it did. A process outside every
//! session is never told, recorded or acted on; reading is all Guard asks of
//! Windows for it.

use std::collections::{HashMap, HashSet, VecDeque};

use model::{AgentTag, EventKind, Target, TripAction, Tripped, Verdict};
use policy::win::places::Machine;
use policy::win::ports::This;
use policy::win::profile::Profiles;
use policy::win::reach::Whose;
use policy::tripwire::{self, Act, Held, Members};
use policy::win::tools::Told as ToolsTold;

use crate::claim::{AuditState, Basis, Claim, Integ, Outcome, Told, claim, outcome};
use crate::config::Config;
use crate::cover;
use crate::judge::{self, Ctx, Judged, WordsKey};
use crate::os::{
    Connection, Event, FileOp, FileTouch, HandleOpen, ImageFacts, LaunchSpec, LogonId, LogonKind, Next, Os, OsError, PipeTouch, ProcId, ProcRow, RegOp, RegTouch, Reported, ServiceChange, ServiceKind,
    Start,
};
use crate::records::{self, Log, Parts, field, info};
use crate::sessions::{self, Contained, How, MAX_LOGONS, MAX_PROCESSES, Origin, Placed, Sessions, StartIn};
use crate::standing::Standing;

/// The most names of its own, volumes, addresses and distributions the machine's
/// facts are read to.
pub const MAX_MACHINE_NAMES: usize = 1_024;

/// Why the observer did not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartError {
    /// The processes already running could not be read: nothing can be tracked
    /// without them.
    Processes(OsError),
}

/// Why a program was not started in a session of Guard's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaunchError {
    NotStarted,
    /// Windows could not start it.
    Os(OsError),
    /// It was started and could not be opened as a session, so it was ended.
    NotOpened(sessions::Refused),
}

/// A session of Guard's own, opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    pub id: ProcId,
    pub session: String,
    /// What may be said of it, from what was read back.
    pub claim: Claim,
}

/// What one pass over the sensor did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pumped {
    pub events: usize,
    /// The sensor had nothing more for now.
    pub drained: bool,
    /// The sensor has stopped for good.
    pub ended: bool,
    /// The observer was not started, so nothing was read.
    pub not_started: bool,
}

/// The events a listing of a session reads first, a pass at a time, so that a process
/// forked since the last listing is in it.
pub const HOLD_PASS: usize = 128;

/// The most passes one listing reads.
pub const HOLD_PASSES: usize = 8;

/// The most decoys watched.
pub const MAX_DECOYS: usize = 64;

#[derive(Clone, Copy, Debug, Default)]
struct Tally {
    trips: u64,
    told: u64,
    refused: u64,
    holes: u64,
    unjudged: u64,
    unreadable: u64,
    records_lost: u64,
}

pub struct Observer<O: Os, L: Log> {
    os: O,
    log: L,
    config: Config,
    sessions: Sessions,
    machine: Machine,
    machine_known: bool,
    this: This,
    sid: Option<String>,
    told: ToolsTold,
    started: bool,
    ended: bool,
    audit: AuditState,
    lost_events: u64,
    lost_seen: u64,
    blind_loss: bool,
    seq: u64,
    tally: Tally,
    guards: HashSet<ProcId>,
    logon_kinds: HashMap<LogonId, LogonKind>,
    logon_order: VecDeque<LogonId>,
    decoys: Vec<String>,
    holding: bool,
}

/// A session's processes as the tripwire holds them: listed from what the observer
/// knows after it has read what the sensor has, and signalled, by number and start
/// time, only while each is still that process and in the session.
pub struct Hold<'a, O: Os, L: Log> {
    obs: &'a mut Observer<O, L>,
    session: String,
}

impl<O: Os, L: Log> Members for Hold<'_, O, L> {
    type Id = ProcId;

    fn list(&mut self) -> Vec<ProcId> {
        for _ in 0..HOLD_PASSES {
            if self.obs.pump(HOLD_PASS).drained {
                break;
            }
        }
        self.obs.sessions.members(&self.session)
    }

    /// `Os` has no resume, so a resume is not sent.
    fn signal(&mut self, id: &ProcId, act: Act) -> bool {
        if !self.obs.sessions.in_session(*id, &self.session) {
            return false;
        }
        match act {
            Act::Stop => self.obs.os.suspend(*id).is_ok(),
            Act::Kill => self.obs.os.terminate(*id).is_ok(),
            Act::Continue => false,
        }
    }
}

impl<O: Os, L: Log> Observer<O, L> {
    pub fn new(os: O, log: L, config: Config) -> Observer<O, L> {
        Observer {
            os,
            log,
            config,
            sessions: Sessions::new(),
            machine: Machine::new(policy::win::path::Facts::default(), Profiles::default()),
            machine_known: false,
            this: This::default(),
            sid: None,
            told: ToolsTold::default(),
            started: false,
            ended: false,
            audit: AuditState::Unreadable,
            lost_events: 0,
            lost_seen: 0,
            blind_loss: false,
            seq: 0,
            tally: Tally::default(),
            guards: HashSet::new(),
            logon_kinds: HashMap::new(),
            logon_order: VecDeque::new(),
            decoys: Vec::new(),
            holding: false,
        }
    }

    pub fn os(&self) -> &O {
        &self.os
    }

    pub fn os_mut(&mut self) -> &mut O {
        &mut self.os
    }

    pub fn log(&self) -> &L {
        &self.log
    }

    pub fn sessions(&self) -> &Sessions {
        &self.sessions
    }

    /// The processes of a session, to be stopped or ended through the tripwire's own functions.
    pub fn hold_of(&mut self, session: &str) -> Hold<'_, O, L> {
        Hold { obs: self, session: session.to_owned() }
    }

    /// Suspends every process of the session and of each inside it, listing again until none
    /// is left that was not suspended.
    pub fn stop_session(&mut self, session: &str) -> Held {
        let was = std::mem::replace(&mut self.holding, true);
        let held = tripwire::stop_all(&mut self.hold_of(session));
        self.holding = was;
        held
    }

    /// Ends every process of the session and of each inside it, after stopping them all.
    pub fn end_session(&mut self, session: &str) -> Held {
        let was = std::mem::replace(&mut self.holding, true);
        let held = tripwire::end_all(&mut self.hold_of(session));
        self.holding = was;
        held
    }

    /// Puts a decoy at `place`: an audit entry on it, so that a touch is an event. A session
    /// that touches it is stopped after that first act; the developer's touch is no one's.
    /// Where decoys are made is not decided here.
    pub fn watch_decoy(&mut self, place: &str) -> Result<(), OsError> {
        if self.decoys.len() >= MAX_DECOYS {
            return Err(OsError::Failed(0));
        }
        self.os.place_audit(place)?;
        self.decoys.push(crate::text::cut(place).to_owned());
        Ok(())
    }

    fn touches_decoy(&self, f: &FileTouch) -> bool {
        !self.decoys.is_empty() && (cover::files(&self.machine.facts, &self.decoys, &f.names) || cover::files(&self.machine.facts, &self.decoys, &f.to))
    }

    /// A session touched a decoy: every process of it is suspended, and the touch is told
    /// as R-030's, with what was done.
    fn trip(&mut self, tag: &AgentTag, f: &FileTouch) {
        let held = self.stop_session(&tag.session);
        self.tally.trips += 1;
        let decision = policy::Decision { would: Verdict::Log, rule: Some(policy::canary::RULE), reason: "a decoy credential was touched from a session" };
        let j = Judged { decision, tool: None, rule: decision.rule, words_key: WordsKey { event: "decoy", detail: None }, repeat: false, unjudged: false };
        let shown = f.to.first().or(f.names.first()).map_or_else(String::new, |n| field(n));
        let parts = Parts { event: EventKind::NotifyWinFile, actor: self.actor(f.actor), target: Target::File { path: shown, alias_of: None }, parent: None };
        let (ts, seq) = (self.os.now(), self.seq);
        self.seq += 1;
        let Some(mut r) = records::make(&self.config.run, seq, ts, Outcome::Told(Told::Log), &j, tag, parts) else { return };
        r.canary = Some("decoy".to_owned());
        r.tripwire = vec![Tripped {
            session: tag.session.clone(),
            kind: tag.kind,
            action: TripAction::Paused,
            count: 1,
            threshold: 1,
            window_s: 0,
            processes: u32::try_from(held.signalled).unwrap_or(u32::MAX),
            from_canary: true,
            by: None,
        }];
        if r.validate().is_err() || self.log.write(r).is_err() {
            self.tally.records_lost += 1;
        } else {
            self.tally.told += 1;
        }
    }

    /// How many sessions and tools are remembered as told.
    pub fn told_len(&self) -> usize {
        self.told.len()
    }

    /// Makes a process one of Guard's own, which no session may take a handle to.
    pub fn guard_process(&mut self, id: ProcId) {
        if self.guards.len() < 64 {
            self.guards.insert(id);
        }
    }

    /// Reads the machine and the processes already running, seeds the sessions
    /// from them and reads the audit policy back. Before this nothing is read.
    pub fn start(&mut self) -> Result<(), StartError> {
        if self.started {
            return Ok(());
        }
        match self.os.machine() {
            Ok(mut m) => {
                // What a machine names itself by, and where its distributions are, is read to a count.
                m.facts.machine.truncate(MAX_MACHINE_NAMES);
                m.facts.volumes.truncate(MAX_MACHINE_NAMES);
                m.distributions.truncate(MAX_MACHINE_NAMES);
                m.this.addresses.truncate(MAX_MACHINE_NAMES);
                m.this.names.truncate(MAX_MACHINE_NAMES);
                m.this.moved.truncate(MAX_MACHINE_NAMES);
                self.machine = Machine::new(m.facts, m.profiles).with_distributions(m.distributions);
                self.this = m.this;
                self.sid = m.sid;
                self.machine_known = true;
            }
            Err(_) => self.machine_known = false,
        }
        let mut rows = self.os.processes().map_err(StartError::Processes)?;
        let too_many = rows.len().saturating_sub(MAX_PROCESSES.saturating_add(1_024));
        rows.truncate(MAX_PROCESSES.saturating_add(1_024));
        let rows: Vec<(ProcRow, Option<ImageFacts>)> = rows
            .into_iter()
            .enumerate()
            .map(|(i, row)| {
                let facts = if i < MAX_PROCESSES { self.os.image(&row.image).ok() } else { None };
                (row, facts)
            })
            .collect();
        self.sessions.left_out_of_the_seed(too_many);
        self.sessions.seed(rows);
        self.read_audit();
        match self.os.lost() {
            Ok(n) => self.lost_seen = n,
            Err(_) => self.blind_loss = true,
        }
        self.started = true;
        Ok(())
    }

    fn read_audit(&mut self) {
        self.audit = match self.os.audit_policy() {
            Ok(p) if p.on() => AuditState::On,
            Ok(_) => AuditState::Off,
            Err(_) => AuditState::Unreadable,
        };
    }

    /// Whether Guard cannot vouch for what it did not see: events were lost and
    /// not read past, the sensor has ended, a table is full, or the audit policy
    /// reads back off.
    pub fn blind(&self) -> bool {
        let c = self.sessions.counts();
        self.blind_loss || self.ended || self.audit == AuditState::Off || c.overflowed > 0 || c.seed_skipped > 0
    }

    /// Reads at most `budget` events and acts on each. The count of events lost
    /// and the audit policy are read first, and a pass that ends with the sensor
    /// drained and no new loss is the one that ends a loss's blindness.
    pub fn pump(&mut self, budget: usize) -> Pumped {
        if !self.started {
            return Pumped { not_started: true, ..Pumped::default() };
        }
        let mut out = Pumped::default();
        let mut lost_now = false;
        match self.os.lost() {
            Ok(n) if n > self.lost_seen => {
                self.lost_events += n - self.lost_seen;
                self.lost_seen = n;
                lost_now = true;
            }
            Ok(_) => {}
            Err(_) => lost_now = true,
        }
        self.read_audit();
        if lost_now {
            self.blind_loss = true;
        }
        while out.events < budget {
            match self.os.next() {
                Ok(Next::Event(e)) => {
                    out.events += 1;
                    if let Event::Loss { events } = &e {
                        self.lost_events = self.lost_events.saturating_add(*events);
                        self.blind_loss = true;
                        lost_now = true;
                    }
                    self.on_event(e);
                }
                Ok(Next::Idle) => {
                    out.drained = true;
                    break;
                }
                Ok(Next::Ended) => {
                    out.drained = true;
                    out.ended = true;
                    self.ended = true;
                    break;
                }
                Err(_) => {
                    self.blind_loss = true;
                    lost_now = true;
                    break;
                }
            }
        }
        if out.drained && !lost_now {
            self.blind_loss = false;
        }
        out
    }

    fn on_event(&mut self, e: Event) {
        match e {
            Event::Start(s) => self.on_start(s),
            Event::Exit { id } => {
                self.sessions.exit(id);
            }
            Event::File(f) => self.on_file(f),
            Event::Registry(r) => self.on_registry(r),
            Event::Pipe(p) => self.on_pipe(p),
            Event::Service(s) => self.on_service(s),
            Event::Handle(h) => self.on_handle(h),
            Event::Connect(c) => self.on_connect(c),
            Event::JobEscape { id } => {
                self.sessions.escaped(id);
            }
            Event::Loss { .. } => {}
            Event::Logon { id, kind } => self.note_logon(id, kind),
        }
    }

    fn note_logon(&mut self, id: LogonId, kind: LogonKind) {
        if self.logon_kinds.insert(id, kind).is_none() {
            self.logon_order.push_back(id);
            if self.logon_order.len() > MAX_LOGONS
                && let Some(old) = self.logon_order.pop_front()
            {
                self.logon_kinds.remove(&old);
            }
        }
    }

    fn remote_root(&mut self, s: &Start) -> bool {
        if !self.config.remote_logons {
            return false;
        }
        let Some(logon) = s.logon.or_else(|| self.os.logon(s.id).ok()) else { return false };
        if !self.sessions.first_of_logon(logon) {
            return false;
        }
        let kind = self.logon_kinds.get(&logon).copied().or_else(|| self.os.logon_kind(logon).ok());
        kind == Some(LogonKind::Remote)
    }

    fn on_start(&mut self, mut s: Start) {
        if s.integrity.is_none() {
            s.integrity = self.os.integrity(s.id).ok();
        }
        let image = self.os.image(&s.image).ok();
        let remote_root = self.remote_root(&s);
        for placed in self.sessions.start(StartIn { start: s, image, remote_root }) {
            self.after_start(placed);
        }
    }

    fn after_start(&mut self, p: Placed) {
        if !matches!(p.how, How::Tracked { .. } | How::Unplaced) {
            return;
        }
        let Some(tag) = p.tag else { return };
        let id = p.input.start.id;
        if p.input.image.is_none() {
            self.tally.unreadable += 1;
        }
        self.check_job(&tag, id);
        let j = judge::start(Some(&tag), &p.input.start, p.input.image.as_ref(), &mut self.told);
        let o = self.settle(&tag, &j, Reported::Done, |_, _, _| false);
        let creator = p.input.start.creator;
        let token = self.sessions.token_of(id).unwrap_or_default();
        let (signing_id, team_id) = match &p.input.image {
            Some(i) => (i.original_name.as_deref(), i.signer.as_deref()),
            None => (None, None),
        };
        let parts = Parts {
            event: EventKind::NotifyExec,
            actor: self.actor(creator),
            target: Target::Process(info(id.pid, token, &p.input.start.image, signing_id, team_id)),
            parent: self.sessions.token_of(creator),
        };
        self.record(&tag, &j, o, parts);
    }

    /// A process of a session Guard started that is not in its job is found
    /// outside it, for the life of the session; one whose membership could not be
    /// read is taken to be.
    fn check_job(&mut self, tag: &AgentTag, id: ProcId) {
        let job = match self.sessions.facts_of(tag) {
            Some(f) if f.origin == Origin::GuardLaunched => f.contained.as_ref().and_then(|c| c.job),
            _ => None,
        };
        if let Some(job) = job
            && !matches!(self.os.in_job(id, job), Ok(true))
        {
            self.sessions.escaped(id);
        }
    }

    fn actor(&self, id: ProcId) -> model::ProcessInfo {
        let token = self.sessions.token_of(id).unwrap_or_default();
        info(id.pid, token, self.sessions.image_of(id).unwrap_or(""), None, None)
    }

    fn ctx(&self) -> Ctx<'_> {
        Ctx { machine: &self.machine, this: &self.this, sid: self.sid.as_deref() }
    }

    fn on_file(&mut self, f: FileTouch) {
        let Some(tag) = self.sessions.tag_of(f.actor) else { return };
        let project = if matches!(f.op, FileOp::Write | FileOp::Create | FileOp::Rename) { self.os.working_folder(f.actor).ok() } else { None };
        let j = judge::file(&self.ctx(), Some(&tag), &f, project.as_deref());
        let o = self.settle(&tag, &j, f.result, |c, m, _| cover::files(&m.facts, &c.files, &f.names) || cover::files(&m.facts, &c.files, &f.to));
        let shown = f.to.first().or(f.names.first()).map_or_else(String::new, |n| field(n));
        let parts = Parts { event: EventKind::NotifyWinFile, actor: self.actor(f.actor), target: Target::File { path: shown, alias_of: None }, parent: None };
        self.record(&tag, &j, o, parts);
        if !self.holding && self.touches_decoy(&f) {
            self.trip(&tag, &f);
        }
    }

    fn on_registry(&mut self, r: RegTouch) {
        let Some(tag) = self.sessions.tag_of(r.actor) else { return };
        let j = judge::registry(&self.ctx(), Some(&tag), &r);
        let o = self.settle(&tag, &j, r.result, |c, _, sid| cover::keys(sid, &c.keys, &r.key, r.link));
        let operation = match &r.op {
            RegOp::Read => "read",
            RegOp::Set => "set",
            RegOp::Create => "create",
            RegOp::Delete => "delete",
            RegOp::RenameKey(_) => "rename_key",
            RegOp::RenameValue(_) => "rename_value",
        };
        let target = Target::WinRegistry { key: field(&r.key), value: r.value.as_deref().map(field), operation: operation.to_owned() };
        let parts = Parts { event: EventKind::NotifyWinRegistry, actor: self.actor(r.actor), target, parent: None };
        self.record(&tag, &j, o, parts);
    }

    fn on_pipe(&mut self, p: PipeTouch) {
        let Some(tag) = self.sessions.tag_of(p.actor) else { return };
        let j = judge::pipe(&self.ctx(), Some(&tag), &p);
        let o = self.settle(&tag, &j, p.result, |_, _, _| false);
        let parts = Parts { event: EventKind::NotifyWinPipe, actor: self.actor(p.actor), target: Target::Socket { path: field(&p.name), alias_of: None }, parent: None };
        self.record(&tag, &j, o, parts);
    }

    fn on_service(&mut self, s: ServiceChange) {
        let Some(tag) = self.sessions.tag_of(s.actor) else { return };
        let j = judge::service(&self.ctx(), Some(&tag), &s);
        if j.unjudged {
            self.tally.unjudged += 1;
        }
        let o = self.settle(&tag, &j, Reported::Done, |_, _, _| false);
        let kind = match s.kind {
            ServiceKind::Service => "service",
            ServiceKind::Task => "task",
        };
        let target = Target::WinService { kind: kind.to_owned(), name: field(&s.name), image: field(&s.image) };
        let parts = Parts { event: EventKind::NotifyWinService, actor: self.actor(s.actor), target, parent: None };
        self.record(&tag, &j, o, parts);
    }

    fn on_handle(&mut self, h: HandleOpen) {
        let Some(tag) = self.sessions.tag_of(h.actor) else { return };
        let target_tag = self.sessions.tag_of(h.target);
        let whose = if self.guards.contains(&h.target) { Whose::Guard } else { Whose::Session(target_tag.as_ref()) };
        let j = judge::handle(Some(&tag), whose, &h);
        let o = self.settle(&tag, &j, h.result, |_, _, _| false);
        let token = self.sessions.token_of(h.target).unwrap_or_default();
        let process = info(h.target.pid, token, self.sessions.image_of(h.target).unwrap_or(""), None, None);
        let parts = Parts { event: EventKind::NotifyWinHandle, actor: self.actor(h.actor), target: Target::Signal { process, signal: 0 }, parent: None };
        self.record(&tag, &j, o, parts);
    }

    fn on_connect(&mut self, c: Connection) {
        let Some(tag) = self.sessions.tag_of(c.actor) else { return };
        let j = judge::connect(&self.ctx(), Some(&tag), &c);
        let o = self.settle(&tag, &j, Reported::Done, |_, _, _| false);
        let shown = field(&format!("{}:{}", c.dest.chars().take(256).collect::<String>(), c.port));
        let parts = Parts { event: EventKind::NotifyWinConnect, actor: self.actor(c.actor), target: Target::Socket { path: shown, alias_of: None }, parent: None };
        self.record(&tag, &j, o, parts);
    }

    /// What may be claimed of a session now.
    fn claim_for(&self, tag: &AgentTag) -> Claim {
        let f = self.sessions.facts_of(tag);
        let basis = Basis {
            origin: f.map(|f| f.origin),
            contained: f.and_then(|f| f.contained.as_ref().map(|c| c.verified)),
            escaped: f.is_some_and(|f| f.escaped),
            integrity: match f {
                Some(f) if f.elevated => Integ::Elevated,
                Some(f) if !f.integrity_unknown => Integ::Below,
                _ => Integ::Unknown,
            },
            audit: self.audit,
            blind: self.blind(),
            machine_known: self.machine_known,
        };
        claim(&basis)
    }

    /// What an act of a session comes to, with the place asked about only where it
    /// can matter.
    fn settle(&mut self, tag: &AgentTag, j: &Judged, reported: Reported, covers: impl FnOnce(&Contained, &Machine, Option<&str>) -> bool) -> Outcome {
        if !j.matters() {
            return Outcome::Nothing;
        }
        let claim = self.claim_for(tag);
        let contained = self.sessions.facts_of(tag).and_then(|f| f.contained.as_ref());
        let (machine, sid) = (&self.machine, self.sid.as_deref());
        outcome(claim, j.decision.would, reported, || contained.is_some_and(|c| covers(c, machine, sid)))
    }

    fn record(&mut self, tag: &AgentTag, j: &Judged, o: Outcome, parts: Parts) {
        if o == Outcome::Nothing {
            return;
        }
        let ts = self.os.now();
        let seq = self.seq;
        self.seq += 1;
        let Some(r) = records::make(&self.config.run, seq, ts, o, j, tag, parts) else { return };
        if r.validate().is_err() {
            self.tally.records_lost += 1;
            return;
        }
        match o {
            Outcome::Refused => self.tally.refused += 1,
            Outcome::Told(t) => {
                self.tally.told += 1;
                self.tally.holes += u64::from(t == Told::Hole);
            }
            Outcome::Nothing => {}
        }
        if self.log.write(r).is_err() {
            self.tally.records_lost += 1;
        }
    }

    /// Starts a program in a session of Guard's own, reads back what holds it
    /// and opens the session. A program that could not be opened as a session is
    /// ended: it was Guard's to start and is Guard's to take back.
    pub fn launch(&mut self, spec: LaunchSpec) -> Result<Opened, LaunchError> {
        if !self.started {
            return Err(LaunchError::NotStarted);
        }
        let launched = self.os.launch(&spec).map_err(LaunchError::Os)?;
        let image = self.os.image(&spec.image).ok();
        let contained = match self.os.containment(launched.id) {
            Ok(c) => {
                let mut read = Contained::read(&c);
                if let Some(j) = c.job
                    && !matches!(self.os.in_job(launched.id, j.id), Ok(true))
                {
                    read.verified = false;
                }
                Some(read)
            }
            Err(_) => None,
        };
        let integrity = self.os.integrity(launched.id).ok();
        match self.sessions.open_launched(&launched, &spec, &image, contained, integrity) {
            Ok(tag) => Ok(Opened { id: launched.id, claim: self.claim_for(&tag), session: tag.session }),
            Err(e) => {
                let _ = self.os.terminate(launched.id);
                Err(LaunchError::NotOpened(e))
            }
        }
    }

    /// The claim for the session a process is in, if it is in one.
    pub fn claim_of(&self, id: ProcId) -> Option<Claim> {
        self.sessions.tag_of(id).map(|t| self.claim_for(&t))
    }

    /// The observer as it stands: what it may claim and what it has told.
    pub fn standing(&self) -> Standing {
        let (mut refuses, mut tells, mut ends, mut launched, mut elevated) = (0, 0, 0, 0, 0);
        let blind = self.blind();
        for (_, f) in self.sessions.sessions() {
            let basis = Basis {
                origin: Some(f.origin),
                contained: f.contained.as_ref().map(|c| c.verified),
                escaped: f.escaped,
                integrity: if f.elevated {
                    Integ::Elevated
                } else if f.integrity_unknown {
                    Integ::Unknown
                } else {
                    Integ::Below
                },
                audit: self.audit,
                blind,
                machine_known: self.machine_known,
            };
            match claim(&basis) {
                Claim::Refuses => refuses += 1,
                Claim::Tells => tells += 1,
                Claim::Ends => ends += 1,
            }
            launched += u64::from(f.origin == Origin::GuardLaunched);
            elevated += u64::from(f.elevated);
        }
        let c = self.sessions.counts();
        Standing {
            running: self.started && !self.ended,
            refuses,
            tells,
            ends,
            launched,
            told: self.tally.told,
            refused: self.tally.refused,
            holes: self.tally.holes,
            lost_events: self.lost_events,
            unjudged: self.tally.unjudged,
            doubt: self.tally.unreadable + c.unplaced + c.unrecorded + u64::from(!self.machine_known),
            audit: self.audit,
            elevated,
            blind,
            records_lost: self.tally.records_lost,
            overflowed: c.overflowed + c.seed_skipped,
            machine_known: self.machine_known,
            trips: self.tally.trips,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{Act, Call, FakeOs, Flaw};
    use crate::os::{AuditPolicy, Integrity};
    use crate::records::MemoryLog;
    use model::{Answer, AgentKind, Mode, Record, Verdict};
    use policy::tripwire::Act as Signal;
    use policy::win::rules;

    const CLAUDE: &str = r"C:\Users\dev\.local\bin\claude.exe";
    const SCHTASKS: &str = r"C:\Windows\System32\schtasks.exe";
    const AWS: &str = r"C:\Users\dev\.aws\credentials";
    const SSH: &str = r"C:\Users\dev\.ssh\id_ed25519";

    fn id(pid: u32) -> ProcId {
        ProcId { pid, start: 1_000 + u64::from(pid) }
    }

    fn row(pid: u32, ppid: u32, image: &str) -> ProcRow {
        ProcRow { id: id(pid), ppid, image: image.into(), command_line: String::new(), read_whole: true, integrity: Some(Integrity::Medium), logon: Some(LogonId(7)) }
    }

    fn start_ev(pid: u32, creator: u32, image: &str, line: &str) -> Event {
        start_from(pid, id(creator), image, line)
    }

    fn start_from(pid: u32, creator: ProcId, image: &str, line: &str) -> Event {
        Event::Start(Start {
            id: id(pid),
            creator,
            named_parent: Some(creator),
            image: image.into(),
            command_line: line.into(),
            read_whole: true,
            integrity: Some(Integrity::Medium),
            logon: Some(LogonId(7)),
        })
    }

    fn open_ev(actor: ProcId, name: &str, result: Reported) -> Event {
        Event::File(FileTouch { actor, op: FileOp::Open, names: vec![name.into()], to: Vec::new(), result })
    }

    fn rig() -> Observer<FakeOs, MemoryLog> {
        let mut os = FakeOs::new();
        os.set_table(vec![row(100, 4, r"C:\Windows\explorer.exe"), row(101, 100, r"C:\Windows\System32\cmd.exe")]);
        os.set_image(CLAUDE, ImageFacts::signed("Anthropic, PBC", "claude.exe"));
        os.set_image(SCHTASKS, ImageFacts::microsoft("schtasks.exe"));
        let mut o = Observer::new(os, MemoryLog::with_cap(10_000), Config::default());
        o.start().expect("starts");
        o
    }

    fn spec() -> LaunchSpec {
        LaunchSpec { image: r"C:\agent\runner.exe".into(), command_line: "runner".into(), kind: AgentKind::SelfTest, covered_files: vec![r"C:\Users\dev\.aws".into()], covered_keys: vec![r"HKLM\SAM".into()] }
    }

    fn feed(o: &mut Observer<FakeOs, MemoryLog>, events: Vec<Event>) -> Vec<Record> {
        let before = o.log().records().len();
        for e in events {
            o.os_mut().push(e).expect("fits");
        }
        while !o.pump(64).drained {}
        o.log().records()[before..].to_vec()
    }

    /// A session Guard started and read the containment back of, with the audit
    /// policy on and no one outside its job.
    fn launched(o: &mut Observer<FakeOs, MemoryLog>) -> Opened {
        let opened = o.launch(spec()).expect("launches");
        feed(o, vec![]);
        opened
    }

    fn args_of(r: &Record) -> Vec<&str> {
        r.args.iter().map(String::as_str).collect()
    }

    /// Before it is started nothing is read, and it cannot be started without the
    /// processes already running; after, it reads them and the audit policy back.
    #[test]
    fn it_reads_nothing_before_it_starts_and_cannot_start_without_the_table() {
        let mut os = FakeOs::new();
        os.fail_always(Call::Processes, OsError::Denied);
        let mut o = Observer::new(os, MemoryLog::with_cap(10), Config::default());
        assert_eq!(o.pump(10), Pumped { not_started: true, ..Pumped::default() });
        assert_eq!(o.os().calls(Call::Next), 0);
        assert_eq!(o.start(), Err(StartError::Processes(OsError::Denied)));
        assert!(!o.standing().running && o.pump(10).not_started);
        assert_eq!(o.launch(spec()), Err(LaunchError::NotStarted));
        o.os_mut().heal(Call::Processes);
        assert_eq!(o.start(), Ok(()));
        let s = o.standing();
        assert!(s.running && s.audit == AuditState::On && s.machine_known && !s.blind);
        assert_eq!(o.os().calls(Call::Processes), 2);
        assert_eq!(o.start(), Ok(()));
        assert_eq!(o.os().calls(Call::Processes), 2, "started once");
    }

    /// A pass reads at most its budget of events.
    #[test]
    fn a_pass_reads_at_most_its_budget() {
        let mut o = rig();
        for n in 0..10 {
            o.os_mut().push(Event::Exit { id: id(500 + n) }).expect("fits");
        }
        let p = o.pump(3);
        assert_eq!((p.events, p.drained), (3, false));
        let p = o.pump(100);
        assert_eq!((p.events, p.drained, p.ended), (7, true, false));
        o.os_mut().ends_when_drained(true);
        assert!(o.pump(1).ended && o.standing().blind && !o.standing().running);
    }

    /// In a session Guard did not start, an act that would be refused is told as
    /// would have been refused, whatever Windows says of it; nothing is refused.
    #[test]
    fn in_a_session_guard_did_not_start_nothing_is_refused() {
        let mut o = rig();
        let rs = feed(&mut o, vec![start_ev(200, 101, CLAUDE, "claude"), start_ev(201, 200, SCHTASKS, "schtasks /create /tn x /tr y")]);
        assert_eq!(rs.len(), 1);
        let r = &rs[0];
        assert_eq!((r.event, r.mode, r.would, r.sent, r.rule.as_deref()), (EventKind::NotifyExec, Mode::Observe, Verdict::Deny, Answer::Allow, Some(rules::JOBS)));
        assert_eq!(args_of(r), ["event=schtasks", "detail=local"]);
        assert!(matches!(&r.target, Target::Process(p) if p.pid == 201 && p.path == SCHTASKS));
        assert_eq!(r.actor.pid, 200);
        for result in [Reported::Denied, Reported::Done, Reported::Unknown] {
            let rs = feed(&mut o, vec![open_ev(id(200), AWS, result)]);
            assert_eq!(rs.len(), 1, "{result:?}");
            assert_eq!((rs[0].event, rs[0].would, rs[0].sent, rs[0].mode), (EventKind::NotifyWinFile, Verdict::Deny, Answer::Allow, Mode::Observe), "{result:?}");
            assert!(!args_of(&rs[0]).contains(&"hole"));
        }
        let s = o.standing();
        assert_eq!((s.refused, s.holes, s.told, s.launched, s.tells, s.refuses), (0, 0, 4, 0, 1, 0));
        assert_eq!(o.claim_of(id(200)), Some(Claim::Tells));
        assert!(o.os().only_read());
    }

    /// In a session Guard started and read the containment back of, what Windows
    /// refused at a covered place is a refusal; the same done is a hole; a place not
    /// covered is told as would have been refused.
    #[test]
    fn in_a_launched_verified_session_only_the_systems_own_refusal_is_a_refusal() {
        let mut o = rig();
        let opened = launched(&mut o);
        assert_eq!(opened.claim, Claim::Refuses);
        assert_eq!(o.standing().refuses, 1);
        let a = opened.id;
        let rs = feed(&mut o, vec![open_ev(a, AWS, Reported::Denied)]);
        assert_eq!(rs.len(), 1);
        let r = &rs[0];
        assert_eq!((r.event, r.mode, r.would, r.sent, r.rule.as_deref()), (EventKind::AuthWinAccess, Mode::Enforce, Verdict::Deny, Answer::Deny, Some("R-001")));
        assert!(r.event.is_auth() && r.validate().is_ok());
        let rs = feed(&mut o, vec![open_ev(a, AWS, Reported::Done), open_ev(a, AWS, Reported::Unknown)]);
        assert_eq!(rs.len(), 2);
        for r in &rs {
            assert_eq!((r.event, r.mode, r.would, r.sent), (EventKind::NotifyWinFile, Mode::Observe, Verdict::Deny, Answer::Allow));
            assert_eq!(args_of(r), ["event=file", "hole"]);
        }
        let rs = feed(&mut o, vec![open_ev(a, SSH, Reported::Denied), open_ev(a, SSH, Reported::Done)]);
        assert_eq!(rs.len(), 2);
        assert!(rs.iter().all(|r| r.event == EventKind::NotifyWinFile && r.would == Verdict::Deny && !args_of(r).contains(&"hole")), "{rs:?}");
        let s = o.standing();
        assert_eq!((s.refused, s.holes, s.told), (1, 2, 4));
        // A key it covers, and one it does not.
        let key = |k: &str, result| Event::Registry(RegTouch { actor: a, op: RegOp::Read, key: k.into(), value: None, link: false, result });
        let rs = feed(&mut o, vec![key(r"HKLM\SAM\SAM\Domains", Reported::Denied), key(r"HKLM\SECURITY\Policy", Reported::Denied), key(r"HKLM\SAM\SAM\Domains", Reported::Done)]);
        let seen: Vec<(EventKind, Verdict, Answer, bool)> = rs.iter().map(|r| (r.event, r.would, r.sent, args_of(r).contains(&"hole"))).collect();
        assert_eq!(
            seen,
            [
                (EventKind::AuthWinAccess, Verdict::Deny, Answer::Deny, false),
                (EventKind::NotifyWinRegistry, Verdict::Deny, Answer::Allow, false),
                (EventKind::NotifyWinRegistry, Verdict::Deny, Answer::Allow, true),
            ]
        );
        assert!(matches!(&rs[0].target, Target::WinRegistry { operation, .. } if operation == "read"));
        assert!(o.os().acts().iter().all(|a| matches!(a, Act::Launch(_))), "Guard asked Windows for the launch and nothing else");
        assert_eq!(o.standing().refused, 2);
    }

    /// The claim of the session a launched program is in, for a covered open that
    /// Windows refused.
    fn covered_open_is(o: &mut Observer<FakeOs, MemoryLog>, who: ProcId) -> Vec<(EventKind, Verdict, bool)> {
        feed(o, vec![open_ev(who, AWS, Reported::Denied)]).iter().map(|r| (r.event, r.would, args_of(r).contains(&"hole"))).collect()
    }

    const TOLD: (EventKind, Verdict, bool) = (EventKind::NotifyWinFile, Verdict::Deny, false);
    const REFUSED: (EventKind, Verdict, bool) = (EventKind::AuthWinAccess, Verdict::Deny, false);

    /// Whatever cannot be read demotes a claim to telling: the containment, a
    /// token's integrity, the audit policy, the machine; a containment that does
    /// not hold, from a flaw in each part of it, and a process outside the job.
    #[test]
    fn what_cannot_be_read_or_does_not_hold_demotes_the_claim() {
        let mut o = rig();
        assert_eq!(launched(&mut o).claim, Claim::Refuses);
        for flaw in [Flaw::NoJob, Flaw::KeepsRunning, Flaw::Breakaway, Flaw::NoRestrictedToken, Flaw::NothingCovered] {
            let mut o = rig();
            o.os_mut().set_flaw(Some(flaw));
            let opened = launched(&mut o);
            assert_eq!(opened.claim, Claim::Tells, "{flaw:?}");
            assert_eq!(covered_open_is(&mut o, opened.id), [TOLD], "{flaw:?}");
        }
        let mut o = rig();
        o.os_mut().fail_next(Call::Containment, OsError::Unreadable);
        let opened = launched(&mut o);
        assert_eq!(opened.claim, Claim::Tells);
        assert_eq!(covered_open_is(&mut o, opened.id), [TOLD]);
        let mut o = rig();
        o.os_mut().fail_next(Call::Integrity, OsError::Unreadable);
        let opened = launched(&mut o);
        assert_eq!(opened.claim, Claim::Tells);
        assert_eq!(covered_open_is(&mut o, opened.id), [TOLD]);
        let mut o = rig();
        o.os_mut().fail_next(Call::InJob, OsError::Unreadable);
        assert_eq!(launched(&mut o).claim, Claim::Tells, "membership of the job unread");
        let mut os = FakeOs::new();
        os.fail_always(Call::AuditPolicy, OsError::Unreadable);
        let mut o = Observer::new(os, MemoryLog::with_cap(100), Config::default());
        o.start().expect("starts");
        let opened = launched(&mut o);
        assert_eq!((opened.claim, o.standing().audit), (Claim::Tells, AuditState::Unreadable));
        assert_eq!(covered_open_is(&mut o, opened.id), [TOLD]);
        let mut os = FakeOs::new();
        os.fail_always(Call::Machine, OsError::Unreadable);
        let mut o = Observer::new(os, MemoryLog::with_cap(100), Config::default());
        o.start().expect("starts");
        let opened = launched(&mut o);
        assert_eq!(opened.claim, Claim::Tells);
        assert!(!o.standing().machine_known && o.standing().doubt >= 1);
    }

    /// A process of the session found outside its job ends the claim to refuse
    /// for the life of the session, whether it was reported or its membership read.
    #[test]
    fn a_process_outside_the_job_ends_the_claim_to_refuse_for_life() {
        let mut o = rig();
        let opened = launched(&mut o);
        feed(&mut o, vec![start_from(5_000, opened.id, r"C:\Windows\System32\cmd.exe", "cmd.exe")]);
        assert_eq!(o.claim_of(id(5_000)), Some(Claim::Refuses), "in the job");
        o.os_mut().breaks_away(id(5_001));
        let mut child = start_from(5_001, opened.id, r"C:\Windows\System32\cmd.exe", "cmd.exe");
        if let Event::Start(s) = &mut child {
            s.id = id(5_001);
        }
        feed(&mut o, vec![child]);
        assert_eq!(o.claim_of(opened.id), Some(Claim::Tells), "a child that is not in the job");
        assert_eq!(covered_open_is(&mut o, opened.id), [TOLD]);
        assert_eq!(feed(&mut o, vec![Event::Exit { id: id(5_001) }]).len(), 0);
        assert_eq!(o.claim_of(opened.id), Some(Claim::Tells), "for life");
        let mut o = rig();
        let opened = launched(&mut o);
        feed(&mut o, vec![Event::JobEscape { id: opened.id }]);
        assert_eq!(o.claim_of(opened.id), Some(Claim::Tells), "reported");
    }

    /// A token of High or System integrity in the session ends every claim for it.
    #[test]
    fn an_elevated_token_ends_the_claim_and_is_counted() {
        for level in [Integrity::High, Integrity::System] {
            let mut o = rig();
            let opened = launched(&mut o);
            let mut ev = start_from(5_000, opened.id, r"C:\Windows\System32\cmd.exe", "cmd.exe");
            if let Event::Start(s) = &mut ev {
                s.integrity = Some(level);
            }
            o.os_mut().set_integrity(id(5_000), level);
            feed(&mut o, vec![ev]);
            assert_eq!(o.claim_of(opened.id), Some(Claim::Ends), "{level:?}");
            assert_eq!(covered_open_is(&mut o, opened.id), [TOLD]);
            let s = o.standing();
            assert_eq!((s.elevated, s.ends, s.refuses), (1, 1, 0));
        }
    }

    /// A loss of events turns the observer blind and ends every claim until events
    /// are read again with none lost; what is read meanwhile is told, not refused.
    #[test]
    fn a_loss_ends_every_claim_until_events_are_read_again() {
        let mut o = rig();
        let opened = launched(&mut o);
        let agent = feed(&mut o, vec![start_ev(200, 101, CLAUDE, "claude")]);
        assert!(agent.is_empty());
        assert_eq!((o.claim_of(opened.id), o.claim_of(id(200))), (Some(Claim::Refuses), Some(Claim::Tells)));
        o.os_mut().set_lost(7);
        o.os_mut().push(open_ev(opened.id, AWS, Reported::Denied)).expect("fits");
        let p = o.pump(10);
        assert!(p.drained);
        let s = o.standing();
        assert!(s.blind && s.lost_events == 7 && s.ends == 2 && s.refuses == 0 && s.tells == 0);
        assert_eq!(o.log().records().last().map(|r| (r.event, r.would)), Some((EventKind::NotifyWinFile, Verdict::Deny)), "told, not refused, in the pass that found the loss");
        assert_eq!(o.claim_of(id(200)), Some(Claim::Ends));
        // The next pass, with none lost and the sensor drained, reads again.
        assert!(o.pump(10).drained);
        let s = o.standing();
        assert!(!s.blind && s.refuses == 1 && s.ends == 0, "{s:?}");
        assert_eq!(covered_open_is(&mut o, opened.id), [REFUSED]);
        assert_eq!(o.standing().lost_events, 7, "counted once");
        // A loss the stream itself reports.
        feed(&mut o, vec![Event::Loss { events: 3 }]);
        assert_eq!((o.standing().blind, o.standing().lost_events), (true, 10));
        assert!(o.pump(10).drained && !o.standing().blind);
        // A sensor that cannot be read is blind, and a budget that runs out before the stream
        // is drained does not clear it.
        o.os_mut().fail_next(Call::Lost, OsError::Failed(1));
        o.pump(1);
        assert!(o.standing().blind);
        for _ in 0..3 {
            o.os_mut().push(Event::Exit { id: id(9_000) }).expect("fits");
        }
        o.pump(1);
        assert!(o.standing().blind, "not yet read past");
        assert!(o.pump(10).drained && !o.standing().blind);
        o.os_mut().fail_next(Call::Next, OsError::Failed(2));
        o.pump(10);
        assert!(o.standing().blind, "a sensor that fails");
    }

    /// The audit policy read back off blinds the observer; back on, it sees again.
    #[test]
    fn the_audit_policy_read_back_off_ends_every_claim() {
        let mut o = rig();
        let opened = launched(&mut o);
        assert_eq!(o.claim_of(opened.id), Some(Claim::Refuses));
        o.os_mut().set_audit(AuditPolicy { file_system: false, ..AuditPolicy::ALL_ON });
        o.pump(1);
        let s = o.standing();
        assert!(s.blind && s.audit == AuditState::Off);
        assert_eq!(o.claim_of(opened.id), Some(Claim::Ends));
        o.os_mut().set_audit(AuditPolicy::ALL_ON);
        o.pump(1);
        assert_eq!(o.claim_of(opened.id), Some(Claim::Refuses));
    }

    /// A process outside every session is never told, recorded or acted on: Windows is only
    /// read for it, whatever it does, and the records of the session beside it are its own.
    #[test]
    fn a_process_outside_every_session_is_never_told_and_nothing_is_done_for_it() {
        let mut o = rig();
        let me = id(101);
        let rs = feed(
            &mut o,
            vec![
                start_ev(300, 101, SCHTASKS, "schtasks /create /tn x /tr y"),
                open_ev(me, AWS, Reported::Denied),
                open_ev(me, AWS, Reported::Done),
                Event::Registry(RegTouch { actor: me, op: RegOp::Set, key: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(), value: Some("x".into()), link: false, result: Reported::Done }),
                Event::Pipe(PipeTouch { actor: me, name: r"\\.\pipe\openssh-ssh-agent".into(), result: Reported::Done }),
                Event::Service(ServiceChange { actor: me, kind: ServiceKind::Service, name: "x".into(), image: "y".into() }),
                Event::Handle(HandleOpen { actor: me, target: id(100), thread: false, rights: u32::MAX, result: Reported::Done }),
                Event::Connect(Connection { actor: me, dest: "127.0.0.1".into(), port: 3389, tcp: true }),
                Event::JobEscape { id: me },
                Event::Exit { id: id(300) },
            ],
        );
        assert!(rs.is_empty());
        let s = o.standing();
        assert_eq!((s.told, s.refused, s.holes, s.unjudged, s.doubt), (0, 0, 0, 0, 0));
        assert!(o.os().only_read());
        assert_eq!(o.claim_of(me), None);
    }

    /// A session of another origin is judged and told as any session is, and a
    /// remote logon's first process is a session only where the setting says.
    #[test]
    fn a_remote_logon_is_a_session_only_where_the_setting_says() {
        for on in [false, true] {
            let mut os = FakeOs::new();
            os.set_table(vec![row(100, 4, r"C:\Windows\explorer.exe")]);
            os.set_logon_kind(LogonId(42), LogonKind::Remote);
            os.set_image(SCHTASKS, ImageFacts::microsoft("schtasks.exe"));
            let mut o = Observer::new(os, MemoryLog::with_cap(100), Config { remote_logons: on, ..Config::default() });
            o.start().expect("starts");
            let mut first = start_ev(600, 100, r"C:\Windows\System32\sshd.exe", "sshd");
            if let Event::Start(s) = &mut first {
                s.logon = Some(LogonId(42));
            }
            let rs = feed(&mut o, vec![first, start_ev(601, 600, SCHTASKS, "schtasks /create /tn x /tr y")]);
            assert_eq!(rs.len(), usize::from(on), "{on}");
            assert_eq!(o.claim_of(id(600)).is_some(), on);
            assert_eq!(o.standing().tells, u64::from(on));
            // A logon of another kind, or one whose kind is not read, is no remote one.
            let mut other = start_ev(610, 100, r"C:\Windows\System32\cmd.exe", "cmd");
            if let Event::Start(s) = &mut other {
                s.logon = Some(LogonId(43));
            }
            feed(&mut o, vec![other]);
            assert_eq!(o.claim_of(id(610)), None);
        }
    }

    /// A program that could not be opened as a session is ended, and the failure is
    /// not hidden; one Windows cannot start leaves nothing behind.
    #[test]
    fn a_launch_that_cannot_be_opened_is_ended_and_one_that_fails_leaves_nothing() {
        let mut os = FakeOs::new();
        os.set_table(vec![row(100, 4, r"C:\Windows\explorer.exe"), ProcRow { id: ProcId { pid: 4_000, start: 1_800_000_000 }, ..row(4_000, 100, r"C:\x\a.exe") }]);
        let mut o = Observer::new(os, MemoryLog::with_cap(100), Config::default());
        o.start().expect("starts");
        let e = o.launch(spec());
        assert_eq!(e, Err(LaunchError::NotOpened(sessions::Refused::Known)));
        let acts = o.os().acts();
        assert!(matches!(acts, [Act::Launch(_), Act::Terminate(t)] if t.pid == 4_000), "{acts:?}");
        let mut o = rig();
        o.os_mut().fail_next(Call::Launch, OsError::Denied);
        assert_eq!(o.launch(spec()), Err(LaunchError::Os(OsError::Denied)));
        assert_eq!(o.standing().launched, 0);
        assert_eq!(o.os().acts().len(), 1, "no termination of what never started");
    }

    /// A handle to one of Guard's own processes is judged as Guard's, and one to another session's as
    /// that session's.
    #[test]
    fn a_handle_to_a_process_of_guard_is_judged_as_guards() {
        let mut o = rig();
        o.guard_process(id(100));
        let rs = feed(
            &mut o,
            vec![
                start_ev(200, 101, CLAUDE, "claude"),
                Event::Handle(HandleOpen { actor: id(200), target: id(100), thread: false, rights: 0x0001, result: Reported::Done }),
                Event::Handle(HandleOpen { actor: id(200), target: id(101), thread: false, rights: 0x0020, result: Reported::Done }),
            ],
        );
        let seen: Vec<Option<&str>> = rs.iter().map(|r| r.rule.as_deref()).collect();
        assert_eq!(seen, [Some(rules::GUARD_ITSELF), Some(rules::OTHER_PROCESS)]);
        assert!(rs.iter().all(|r| matches!(r.target, Target::Signal { signal: 0, .. })));
    }

    /// A service made through the registry's own key, and one no key names, are counted.
    #[test]
    fn a_service_no_table_names_is_counted_in_the_standing() {
        let mut o = rig();
        let rs = feed(
            &mut o,
            vec![
                start_ev(200, 101, CLAUDE, "claude"),
                Event::Service(ServiceChange { actor: id(200), kind: ServiceKind::Service, name: "Updater".into(), image: r"C:\u.exe".into() }),
                Event::Service(ServiceChange { actor: id(200), kind: ServiceKind::Service, name: r"a\b".into(), image: r"C:\u.exe".into() }),
            ],
        );
        assert_eq!(rs.len(), 1);
        assert!(matches!(&rs[0].target, Target::WinService { kind, name, .. } if kind == "service" && name == "Updater"));
        assert_eq!(rs[0].event, EventKind::NotifyWinService);
        assert_eq!(o.standing().unjudged, 1);
    }

    /// A record that cannot be written is counted, and a program in a session whose image
    /// cannot be read is counted as doubt.
    #[test]
    fn a_record_that_cannot_be_written_and_an_unread_image_are_counted() {
        let mut o = Observer::new(
            {
                let mut os = FakeOs::new();
                os.set_table(vec![row(100, 4, r"C:\Windows\explorer.exe")]);
                os.set_image(CLAUDE, ImageFacts::signed("Anthropic, PBC", "claude.exe"));
                os
            },
            MemoryLog::with_cap(0),
            Config::default(),
        );
        o.start().expect("starts");
        o.os_mut().unreadable_image(SCHTASKS);
        feed(&mut o, vec![start_ev(200, 100, CLAUDE, "claude"), start_ev(201, 200, SCHTASKS, "schtasks /create /tn x")]);
        let s = o.standing();
        assert_eq!((s.records_lost, s.told, s.doubt), (1, 1, 1));
        assert!(o.log().records().is_empty());
    }

    /// Every record the observer makes passes the log's own checks, whatever the act.
    #[test]
    fn every_record_the_observer_makes_passes_validate() {
        let mut o = rig();
        let opened = launched(&mut o);
        let a = opened.id;
        let mut events = vec![start_ev(200, 101, CLAUDE, "claude")];
        for who in [a, id(200)] {
            events.push(start_from(300 + who.pid, who, SCHTASKS, "schtasks /create /tn x"));
            events.push(start_from(400 + who.pid, who, r"C:\Windows\System32\mshta.exe", "mshta https://example.test/x"));
            for result in [Reported::Done, Reported::Denied, Reported::Unknown] {
                events.push(open_ev(who, AWS, result));
                events.push(Event::File(FileTouch { actor: who, op: FileOp::Rename, names: vec![r"C:\p\a".into()], to: vec![r"C:\Users\dev\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a".into()], result }));
                events.push(Event::Registry(RegTouch { actor: who, op: RegOp::Set, key: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(), value: Some("x".into()), link: false, result }));
                events.push(Event::Registry(RegTouch { actor: who, op: RegOp::Read, key: r"HKLM\SAM\SAM".into(), value: None, link: false, result }));
                events.push(Event::Pipe(PipeTouch { actor: who, name: r"\\.\pipe\openssh-ssh-agent".into(), result }));
                events.push(Event::Handle(HandleOpen { actor: who, target: id(100), thread: true, rights: 0x0010, result }));
            }
            events.push(Event::Service(ServiceChange { actor: who, kind: ServiceKind::Task, name: r"\x".into(), image: "y".into() }));
            events.push(Event::Connect(Connection { actor: who, dest: "192.0.2.10".into(), port: 3389, tcp: true }));
        }
        let rs = feed(&mut o, events);
        assert!(rs.len() > 30, "{}", rs.len());
        for r in &rs {
            r.validate().unwrap_or_else(|e| panic!("{:?} {:?}: {e}", r.event, r.target));
            assert!(r.agent.is_some() && r.rule.is_some());
        }
        let kinds: Vec<EventKind> = rs.iter().map(|r| r.event).collect();
        for k in [EventKind::NotifyExec, EventKind::NotifyWinFile, EventKind::NotifyWinRegistry, EventKind::NotifyWinPipe, EventKind::NotifyWinService, EventKind::NotifyWinHandle, EventKind::NotifyWinConnect, EventKind::AuthWinAccess] {
            assert!(kinds.contains(&k), "{k:?}");
        }
        assert_eq!(o.standing().records_lost, 0);
        let seqs: Vec<u64> = rs.iter().map(|r| r.seq).collect();
        assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1), "numbered in order");
    }

    // The tripwire's hold on a session.

    const DECOY: &str = r"C:\Users\dev\.aws\credentials.bak";

    /// An agent session with a root and two children, and a decoy placed; the developer's own
    /// shell beside it.
    fn watched() -> (Observer<FakeOs, MemoryLog>, [ProcId; 3]) {
        let mut o = rig();
        feed(&mut o, vec![start_ev(200, 101, CLAUDE, "claude"), start_ev(201, 200, r"C:\Windows\System32\cmd.exe", "cmd.exe"), start_ev(202, 200, r"C:\Windows\System32\cmd.exe", "cmd.exe")]);
        assert_eq!(o.claim_of(id(202)), Some(Claim::Tells));
        o.watch_decoy(DECOY).expect("a decoy");
        (o, [id(200), id(201), id(202)])
    }

    fn suspended(o: &Observer<FakeOs, MemoryLog>) -> Vec<ProcId> {
        o.os().acts().iter().filter_map(|a| if let Act::Suspend(p) = a { Some(*p) } else { None }).collect()
    }

    /// A session that touches a decoy is stopped after that first act: every process of it is
    /// suspended by its number and start time, none outside it, and the touch is told with
    /// what was done; the developer's touch is no one's.
    #[test]
    fn a_session_that_touches_a_decoy_is_stopped_after_its_first_act() {
        let (mut o, members) = watched();
        assert_eq!(o.os().acts(), &[Act::PlaceAudit(DECOY.into())]);
        let rs = feed(&mut o, vec![open_ev(id(201), DECOY, Reported::Done)]);
        assert_eq!(rs.len(), 2, "told as a credential, and as a decoy: {rs:?}");
        assert_eq!((rs[0].rule.as_deref(), rs[0].canary.clone()), (Some("R-001"), None));
        let t = &rs[1];
        assert_eq!((t.rule.as_deref(), t.canary.as_deref(), t.event, t.would, t.sent), (Some("R-030"), Some("decoy"), EventKind::NotifyWinFile, Verdict::Log, Answer::Allow));
        assert!(t.validate().is_ok() && t.tripwire.len() == 1);
        let trip = &t.tripwire[0];
        assert_eq!((trip.action, trip.processes, trip.count, trip.from_canary, trip.kind), (model::TripAction::Paused, 3, 1, true, AgentKind::ClaudeCode));
        let mut stopped = suspended(&o);
        stopped.sort();
        let mut want = members.to_vec();
        want.sort();
        assert_eq!(stopped, want, "each member once, by its number and start time");
        assert!(!stopped.contains(&id(101)));
        assert_eq!(o.standing().trips, 1);
        // The developer's touch of the same decoy.
        let before = o.os().acts().len();
        let rs = feed(&mut o, vec![open_ev(id(101), DECOY, Reported::Done)]);
        assert!(rs.is_empty());
        assert_eq!(o.os().acts().len(), before, "nothing is sent to Windows for it");
        assert_eq!(o.standing().trips, 1);
    }

    /// A number a later process reuses is never signalled: the process listed is gone, and
    /// the one that has its number is the developer's.
    #[test]
    fn a_reused_number_is_never_suspended() {
        let (mut o, members) = watched();
        let session = o.sessions().tag_of(members[0]).expect("a session").session;
        let listed = o.hold_of(&session).list();
        assert_eq!(listed.len(), 3);
        // 202 exits, and its number is made again by the developer's shell.
        let reborn = ProcId { pid: 202, start: 99_999 };
        let mut ev = start_ev(202, 101, r"C:\Windows\System32\notepad.exe", "notepad");
        if let Event::Start(s) = &mut ev {
            s.id = reborn;
        }
        feed(&mut o, vec![Event::Exit { id: members[2] }, ev]);
        assert_eq!(o.claim_of(reborn), None);
        let mut hold = o.hold_of(&session);
        assert!(!hold.signal(&members[2], Signal::Stop), "the process that had the number is gone");
        assert!(!hold.signal(&reborn, Signal::Stop), "the one that has it is not in the session");
        assert!(hold.signal(&members[1], Signal::Stop));
        assert!(!hold.signal(&members[1], Signal::Continue), "Os has no resume");
        assert_eq!(suspended(&o), [members[1]]);
    }

    /// A process that forks as the others are stopped is stopped too, in a later pass, and
    /// none is stopped twice.
    #[test]
    fn a_process_forked_between_passes_is_stopped_too() {
        let (mut o, members) = watched();
        o.os_mut().fork_on_suspend(start_from(203, members[0], r"C:\Windows\System32\cmd.exe", "cmd.exe"));
        let rs = feed(&mut o, vec![open_ev(members[1], DECOY, Reported::Done)]);
        assert_eq!(rs.len(), 2);
        let mut stopped = suspended(&o);
        stopped.sort();
        let mut want = vec![members[0], members[1], members[2], id(203)];
        want.sort();
        assert_eq!(stopped, want);
        assert_eq!(rs[1].tripwire[0].processes, 4, "the fork is counted: it came after the first listing and was stopped in the second");
        assert_eq!(o.claim_of(id(203)), Some(Claim::Tells));
    }

    /// Ending a session stops each process first, then ends each, listed again until none is
    /// left.
    #[test]
    fn a_session_is_ended_after_every_process_is_stopped() {
        let (mut o, members) = watched();
        let session = o.sessions().tag_of(members[0]).expect("a session").session;
        let held = o.end_session(&session);
        assert_eq!((held.signalled, held.settled), (3, true));
        let acts = o.os().acts();
        let stops = acts.iter().filter(|a| matches!(a, Act::Suspend(_))).count();
        let kills: Vec<ProcId> = acts.iter().filter_map(|a| if let Act::Terminate(p) = a { Some(*p) } else { None }).collect();
        assert_eq!((stops, kills.len()), (3, 3));
        let first_kill = acts.iter().position(|a| matches!(a, Act::Terminate(_))).expect("a kill");
        assert!(acts[..first_kill].iter().filter(|a| matches!(a, Act::Suspend(_))).count() == 3, "every process stopped before the first is ended");
        while !o.pump(64).drained {}
        assert!(o.sessions().members(&session).is_empty());
        assert_eq!(o.claim_of(id(101)), None);
    }

    /// Only so many decoys are watched, and one that cannot be given an audit entry is not.
    #[test]
    fn only_so_many_decoys_are_watched() {
        let mut o = rig();
        for n in 0..MAX_DECOYS {
            o.watch_decoy(&format!(r"C:\decoys\{n}")).expect("a decoy");
        }
        assert_eq!(o.watch_decoy(r"C:\decoys\more"), Err(OsError::Failed(0)));
        assert_eq!(o.os().acts().len(), MAX_DECOYS);
        let mut o = rig();
        o.os_mut().fail_next(Call::PlaceAudit, OsError::Denied);
        assert_eq!(o.watch_decoy(DECOY), Err(OsError::Denied));
        let rs = feed(&mut o, vec![start_ev(200, 101, CLAUDE, "claude"), open_ev(id(200), DECOY, Reported::Done)]);
        assert_eq!(rs.len(), 1, "a decoy that was not placed is no decoy: told as a credential only");
        assert_eq!(o.standing().trips, 0);
    }
}
