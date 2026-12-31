//! A deterministic fake of Windows: scripted events, a clock that only moves
//! when asked, a log of every call that acts, and a failure for any call on
//! demand. Nothing here is real: what a real machine reports is for the probes.

use std::collections::{HashMap, HashSet, VecDeque};

use policy::win::path::Facts;
use policy::win::ports::This;
use policy::win::profile::{Account, Profiles};

use crate::os::{
    AuditPolicy, Containment, Event, ImageFacts, Integrity, Job, LaunchSpec, Launched, LogonId, LogonKind, MachineFacts, Next, Os, OsError, ProcId, ProcRow, Start,
};

/// The most events the script holds. A longer stream comes through
/// [`FakeOs::feed`], which holds none.
pub const MAX_SCRIPT: usize = 1 << 20;

/// Each call of [`Os`], to name which one fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Call {
    Next,
    Lost,
    Processes,
    Image,
    Machine,
    Integrity,
    Logon,
    LogonKind,
    WorkingFolder,
    AuditPolicy,
    PlaceAudit,
    RemoveAudit,
    Suspend,
    Terminate,
    Launch,
    Containment,
    InJob,
}

/// A call that acts, as it was made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Act {
    PlaceAudit(String),
    RemoveAudit(String),
    Suspend(ProcId),
    Terminate(ProcId),
    Launch(LaunchSpec),
}

/// What is wrong with the containment a launch gives back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flaw {
    NoJob,
    KeepsRunning,
    Breakaway,
    NoRestrictedToken,
    NothingCovered,
}

/// The machine the fake reports.
#[derive(Clone, Debug)]
pub struct MachineSpec {
    pub users: String,
    pub program_data: String,
    pub system_profile: String,
    pub accounts: Vec<Account>,
    pub facts: Facts,
    pub distributions: Vec<String>,
    pub this: This,
    pub sid: Option<String>,
}

/// The account the standard machine has.
pub const SID: &str = "S-1-5-21-1000-2000-3000-1001";

impl Default for MachineSpec {
    fn default() -> MachineSpec {
        MachineSpec {
            users: r"C:\Users".into(),
            program_data: r"C:\ProgramData".into(),
            system_profile: r"C:\Windows\System32\config\systemprofile".into(),
            accounts: vec![Account { sid: SID.into(), name: "dev".into(), profile: r"C:\Users\dev".into(), redirected: Vec::new() }],
            facts: Facts { volumes: vec![("harddiskvolume3".into(), 'c')], machine: vec!["devbox".into()] },
            distributions: Vec::new(),
            this: This { addresses: vec!["192.0.2.10".parse().expect("an address")], names: vec!["devbox".into()], moved: Vec::new() },
            sid: Some(SID.into()),
        }
    }
}

/// Windows as a script says it is.
pub struct FakeOs {
    script: VecDeque<Event>,
    cap: usize,
    feed: Option<Box<dyn Iterator<Item = Event>>>,
    ends: bool,
    lost: u64,
    table: Vec<ProcRow>,
    images: HashMap<String, ImageFacts>,
    unreadable_images: HashSet<String>,
    machine: MachineSpec,
    integrity: HashMap<ProcId, Integrity>,
    logons: HashMap<ProcId, LogonId>,
    logon_kinds: HashMap<LogonId, LogonKind>,
    folders: HashMap<ProcId, String>,
    audit: AuditPolicy,
    clock: u64,
    tick: u64,
    acts: Vec<Act>,
    counts: HashMap<Call, u64>,
    once: HashMap<Call, VecDeque<OsError>>,
    always: HashMap<Call, OsError>,
    containments: HashMap<ProcId, Containment>,
    jobs: HashSet<(ProcId, u64)>,
    next_pid: u32,
    flaw: Option<Flaw>,
    guard: ProcId,
    echo_launch: bool,
    breakaways: HashSet<ProcId>,
    forks_on_suspend: VecDeque<Event>,
}

/// A script that was refused for being over its cap.
#[derive(Debug, PartialEq, Eq)]
pub struct ScriptFull;

impl Default for FakeOs {
    fn default() -> FakeOs {
        FakeOs::new()
    }
}

impl FakeOs {
    /// A fake whose clock starts at a fixed time and moves one second a read.
    pub fn new() -> FakeOs {
        FakeOs {
            script: VecDeque::new(),
            cap: MAX_SCRIPT,
            feed: None,
            ends: false,
            lost: 0,
            table: Vec::new(),
            images: HashMap::new(),
            unreadable_images: HashSet::new(),
            machine: MachineSpec::default(),
            integrity: HashMap::new(),
            logons: HashMap::new(),
            logon_kinds: HashMap::new(),
            folders: HashMap::new(),
            audit: AuditPolicy::ALL_ON,
            clock: 1_800_000_000,
            tick: 1,
            acts: Vec::new(),
            counts: HashMap::new(),
            once: HashMap::new(),
            always: HashMap::new(),
            containments: HashMap::new(),
            jobs: HashSet::new(),
            next_pid: 4000,
            flaw: None,
            guard: ProcId { pid: 900, start: 1 },
            echo_launch: true,
            breakaways: HashSet::new(),
            forks_on_suspend: VecDeque::new(),
        }
    }

    /// The script held no more than `cap` events.
    pub fn with_cap(mut self, cap: usize) -> FakeOs {
        self.cap = cap;
        self
    }

    /// Adds an event to the script.
    pub fn push(&mut self, e: Event) -> Result<(), ScriptFull> {
        if self.script.len() >= self.cap {
            return Err(ScriptFull);
        }
        self.script.push_back(e);
        Ok(())
    }

    /// Adds events to the script, until it is full.
    pub fn script(&mut self, events: impl IntoIterator<Item = Event>) -> Result<(), ScriptFull> {
        events.into_iter().try_for_each(|e| self.push(e))
    }

    /// Events that follow the script, made as they are asked for.
    pub fn feed(&mut self, events: impl Iterator<Item = Event> + 'static) {
        self.feed = Some(Box::new(events));
    }

    /// Whether the sensor says it has ended once nothing is left, not idle.
    pub fn ends_when_drained(&mut self, ends: bool) {
        self.ends = ends;
    }

    pub fn set_lost(&mut self, n: u64) {
        self.lost = n;
    }

    pub fn set_table(&mut self, rows: Vec<ProcRow>) {
        self.table = rows;
    }

    /// What `path` is, as `image` reports it.
    pub fn set_image(&mut self, path: &str, facts: ImageFacts) {
        self.unreadable_images.remove(&lineage::win::image(path));
        self.images.insert(lineage::win::image(path), facts);
    }

    /// `image` fails for `path`.
    pub fn unreadable_image(&mut self, path: &str) {
        self.unreadable_images.insert(lineage::win::image(path));
    }

    pub fn set_machine(&mut self, m: MachineSpec) {
        self.machine = m;
    }

    pub fn set_integrity(&mut self, id: ProcId, level: Integrity) {
        self.integrity.insert(id, level);
    }

    pub fn set_logon(&mut self, id: ProcId, logon: LogonId) {
        self.logons.insert(id, logon);
    }

    pub fn set_logon_kind(&mut self, logon: LogonId, kind: LogonKind) {
        self.logon_kinds.insert(logon, kind);
    }

    pub fn set_working_folder(&mut self, id: ProcId, folder: &str) {
        self.folders.insert(id, folder.to_owned());
    }

    pub fn set_audit(&mut self, policy: AuditPolicy) {
        self.audit = policy;
    }

    /// A launch gives back a containment with this flaw.
    pub fn set_flaw(&mut self, flaw: Option<Flaw>) {
        self.flaw = flaw;
    }

    /// Whether a launch adds the start event of what it started to the script.
    pub fn echo_launch_start(&mut self, echo: bool) {
        self.echo_launch = echo;
    }

    /// The next suspend of a process is followed by this event: a process that forks as
    /// the others are stopped, which the sensor tells after it.
    pub fn fork_on_suspend(&mut self, e: Event) {
        self.forks_on_suspend.push_back(e);
    }

    /// A process that is started later does not join the job its creator is in.
    pub fn breaks_away(&mut self, id: ProcId) {
        self.breakaways.insert(id);
    }

    /// Takes a process out of the job it was put in.
    pub fn leave_job(&mut self, id: ProcId) {
        self.jobs.retain(|(p, _)| *p != id);
    }

    /// Sets what `containment` gives for a process.
    pub fn set_containment(&mut self, id: ProcId, c: Containment) {
        self.containments.insert(id, c);
    }

    /// The next call of `call` fails with `err`; after that it works again.
    pub fn fail_next(&mut self, call: Call, err: OsError) {
        self.once.entry(call).or_default().push_back(err);
    }

    /// Every call of `call` fails with `err`.
    pub fn fail_always(&mut self, call: Call, err: OsError) {
        self.always.insert(call, err);
    }

    /// Calls of `call` work again.
    pub fn heal(&mut self, call: Call) {
        self.always.remove(&call);
        self.once.remove(&call);
    }

    /// Every call that acted, in order, those that failed too.
    pub fn acts(&self) -> &[Act] {
        &self.acts
    }

    /// Whether nothing but reads was asked of it.
    pub fn only_read(&self) -> bool {
        self.acts.is_empty()
    }

    /// How often `call` was made.
    pub fn calls(&self, call: Call) -> u64 {
        self.counts.get(&call).copied().unwrap_or(0)
    }

    /// The process the fake says Guard is, which a started program names as its
    /// parent.
    pub fn guard(&self) -> ProcId {
        self.guard
    }

    fn check(&mut self, call: Call) -> Result<(), OsError> {
        *self.counts.entry(call).or_default() += 1;
        if let Some(e) = self.once.get_mut(&call).and_then(VecDeque::pop_front) {
            return Err(e);
        }
        match self.always.get(&call) {
            Some(e) => Err(*e),
            None => Ok(()),
        }
    }

    /// A process joins the jobs its creator is in, as a child does, unless it breaks away.
    fn inherit_job(&mut self, e: &Event) {
        if let Event::Start(s) = e
            && !self.breakaways.contains(&s.id)
        {
            let jobs: Vec<u64> = self.jobs.iter().filter(|(p, _)| *p == s.creator).map(|(_, j)| *j).collect();
            self.jobs.extend(jobs.into_iter().map(|j| (s.id, j)));
        }
    }

    fn act(&mut self, call: Call, act: Act) -> Result<(), OsError> {
        self.acts.push(act);
        self.check(call)
    }
}

impl Os for FakeOs {
    fn next(&mut self) -> Result<Next, OsError> {
        self.check(Call::Next)?;
        let event = self.script.pop_front().or_else(|| self.feed.as_mut().and_then(Iterator::next));
        match event {
            Some(e) => {
                self.inherit_job(&e);
                Ok(Next::Event(e))
            }
            None => Ok(if self.ends { Next::Ended } else { Next::Idle }),
        }
    }

    fn lost(&mut self) -> Result<u64, OsError> {
        self.check(Call::Lost)?;
        Ok(self.lost)
    }

    fn processes(&mut self) -> Result<Vec<ProcRow>, OsError> {
        self.check(Call::Processes)?;
        Ok(self.table.clone())
    }

    fn image(&mut self, path: &str) -> Result<ImageFacts, OsError> {
        self.check(Call::Image)?;
        let key = lineage::win::image(path);
        if self.unreadable_images.contains(&key) {
            return Err(OsError::Unreadable);
        }
        Ok(self.images.get(&key).cloned().unwrap_or_else(ImageFacts::unsigned))
    }

    fn machine(&mut self) -> Result<MachineFacts, OsError> {
        self.check(Call::Machine)?;
        let m = &self.machine;
        Ok(MachineFacts {
            facts: m.facts.clone(),
            profiles: Profiles::new(&m.users, &m.program_data, &m.system_profile, m.accounts.clone()),
            distributions: m.distributions.clone(),
            this: m.this.clone(),
            sid: m.sid.clone(),
        })
    }

    fn integrity(&mut self, id: ProcId) -> Result<Integrity, OsError> {
        self.check(Call::Integrity)?;
        self.integrity.get(&id).copied().ok_or(OsError::Unreadable)
    }

    fn logon(&mut self, id: ProcId) -> Result<LogonId, OsError> {
        self.check(Call::Logon)?;
        self.logons.get(&id).copied().ok_or(OsError::Unreadable)
    }

    fn logon_kind(&mut self, id: LogonId) -> Result<LogonKind, OsError> {
        self.check(Call::LogonKind)?;
        self.logon_kinds.get(&id).copied().ok_or(OsError::Unreadable)
    }

    fn working_folder(&mut self, id: ProcId) -> Result<String, OsError> {
        self.check(Call::WorkingFolder)?;
        self.folders.get(&id).cloned().ok_or(OsError::Unreadable)
    }

    fn audit_policy(&mut self) -> Result<AuditPolicy, OsError> {
        self.check(Call::AuditPolicy)?;
        Ok(self.audit)
    }

    fn now(&mut self) -> u64 {
        let t = self.clock;
        self.clock += self.tick;
        t
    }

    fn place_audit(&mut self, place: &str) -> Result<(), OsError> {
        self.act(Call::PlaceAudit, Act::PlaceAudit(place.to_owned()))
    }

    fn remove_audit(&mut self, place: &str) -> Result<(), OsError> {
        self.act(Call::RemoveAudit, Act::RemoveAudit(place.to_owned()))
    }

    fn suspend(&mut self, id: ProcId) -> Result<(), OsError> {
        let done = self.act(Call::Suspend, Act::Suspend(id));
        if let Some(e) = self.forks_on_suspend.pop_front() {
            self.script.push_back(e);
        }
        done
    }

    fn terminate(&mut self, id: ProcId) -> Result<(), OsError> {
        let done = self.act(Call::Terminate, Act::Terminate(id));
        if done.is_ok() {
            self.script.push_back(Event::Exit { id });
        }
        done
    }

    fn launch(&mut self, spec: &LaunchSpec) -> Result<Launched, OsError> {
        self.act(Call::Launch, Act::Launch(spec.clone()))?;
        let id = ProcId { pid: self.next_pid, start: self.clock };
        self.next_pid += 4;
        let logon = LogonId(0x3e7_0001);
        let job = Job { id: u64::from(id.pid), kill_on_close: self.flaw != Some(Flaw::KeepsRunning), no_breakaway: self.flaw != Some(Flaw::Breakaway) };
        let no_job = self.flaw == Some(Flaw::NoJob);
        let covered = self.flaw == Some(Flaw::NothingCovered);
        self.containments.insert(
            id,
            Containment {
                job: (!no_job).then_some(job),
                restricted_token: self.flaw != Some(Flaw::NoRestrictedToken),
                covered_files: if covered { Vec::new() } else { spec.covered_files.clone() },
                covered_keys: if covered { Vec::new() } else { spec.covered_keys.clone() },
            },
        );
        if !no_job {
            self.jobs.insert((id, job.id));
        }
        self.integrity.insert(id, Integrity::Medium);
        self.logons.insert(id, logon);
        if self.echo_launch {
            let start = Start {
                id,
                creator: self.guard,
                named_parent: Some(self.guard),
                image: spec.image.clone(),
                command_line: spec.command_line.clone(),
                read_whole: true,
                integrity: Some(Integrity::Medium),
                logon: Some(logon),
            };
            self.script.push_back(Event::Start(start));
        }
        Ok(Launched { id, logon: Some(logon) })
    }

    fn containment(&mut self, id: ProcId) -> Result<Containment, OsError> {
        self.check(Call::Containment)?;
        self.containments.get(&id).cloned().ok_or(OsError::Gone)
    }

    fn in_job(&mut self, id: ProcId, job: u64) -> Result<bool, OsError> {
        self.check(Call::InJob)?;
        Ok(self.jobs.contains(&(id, job)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os::{FileOp, FileTouch, Reported};
    use model::AgentKind;

    fn p(pid: u32) -> ProcId {
        ProcId { pid, start: u64::from(pid) * 10 }
    }

    fn start(pid: u32) -> Event {
        Event::Start(Start {
            id: p(pid),
            creator: p(1),
            named_parent: None,
            image: format!(r"C:\x\{pid}.exe"),
            command_line: String::new(),
            read_whole: true,
            integrity: Some(Integrity::Medium),
            logon: None,
        })
    }

    fn touch(pid: u32) -> Event {
        Event::File(FileTouch { actor: p(pid), op: FileOp::Open, names: vec![r"C:\a".into()], to: Vec::new(), result: Reported::Done })
    }

    fn drain(os: &mut FakeOs) -> Vec<Next> {
        let mut out = Vec::new();
        loop {
            let n = os.next().expect("next");
            let stop = matches!(n, Next::Idle | Next::Ended);
            out.push(n);
            if stop {
                return out;
            }
        }
    }

    fn spec() -> LaunchSpec {
        LaunchSpec { image: r"C:\agent\claude.exe".into(), command_line: "claude".into(), kind: AgentKind::ClaudeCode, covered_files: vec![r"C:\Users\dev\.aws".into()], covered_keys: Vec::new() }
    }

    /// The same script gives the same events, the same clock and the same
    /// calls that acted, twice over.
    #[test]
    fn the_same_script_replays_to_the_same_output() {
        let run = || {
            let mut os = FakeOs::new();
            os.script([start(10), touch(10), start(11)]).expect("fits");
            os.set_lost(3);
            let seen = drain(&mut os);
            let t = (os.now(), os.now());
            os.suspend(p(10)).expect("suspend");
            os.place_audit(r"C:\a").expect("audit");
            (seen, os.lost().expect("lost"), t, os.acts().to_vec())
        };
        let first = run();
        assert_eq!(first, run());
        assert_eq!(first.0.len(), 4, "three events, then idle");
        assert_eq!(first.1, 3, "the loss the script set");
        assert_eq!(first.2, (1_800_000_000, 1_800_000_001));
    }

    /// A process that leaves its job is no longer in it, and one that never
    /// was in it is not.
    #[test]
    fn a_process_that_leaves_its_job_is_not_in_it() {
        let mut os = FakeOs::new();
        let l = os.launch(&spec()).expect("launch");
        let job = os.containment(l.id).expect("containment").job.expect("a job").id;
        assert_eq!(os.in_job(l.id, job), Ok(true));
        assert_eq!(os.in_job(p(77), job), Ok(false));
        os.leave_job(l.id);
        assert_eq!(os.in_job(l.id, job), Ok(false));
    }

    /// A process a job's member starts is in the job, unless it breaks away.
    #[test]
    fn a_child_of_a_member_is_in_the_job_unless_it_breaks_away() {
        let mut os = FakeOs::new();
        let l = os.launch(&spec()).expect("launch");
        let job = os.containment(l.id).expect("containment").job.expect("a job").id;
        os.set_logon_kind(LogonId(1), LogonKind::Interactive);
        let child = |pid, creator| Event::Start(Start { id: p(pid), creator, named_parent: None, image: r"C:.exe".into(), command_line: String::new(), read_whole: true, integrity: None, logon: None });
        os.breaks_away(p(31));
        os.script([child(30, l.id), child(31, l.id), child(32, p(30)), child(33, p(1))]).expect("fits");
        while !matches!(os.next(), Ok(Next::Idle)) {}
        let held: Vec<bool> = [l.id, p(30), p(31), p(32), p(33)].iter().map(|id| os.in_job(*id, job).expect("read")).collect();
        assert_eq!(held, [true, true, false, true, false]);
    }

    /// An administrator's token and the system's are elevated, and no lesser one.
    #[test]
    fn only_high_and_system_integrity_are_elevated() {
        let elevated: Vec<bool> = [Integrity::Untrusted, Integrity::Low, Integrity::Medium, Integrity::High, Integrity::System].iter().map(|i| i.elevated()).collect();
        assert_eq!(elevated, [false, false, false, true, true]);
    }

    /// A call that was made to fail is logged if it acts, and the error comes
    /// back; the next call works.
    #[test]
    fn a_failed_call_is_logged_and_returned() {
        let mut os = FakeOs::new();
        os.fail_next(Call::Suspend, OsError::Denied);
        assert_eq!(os.suspend(p(9)), Err(OsError::Denied));
        assert_eq!(os.suspend(p(9)), Ok(()));
        assert_eq!(os.acts(), &[Act::Suspend(p(9)), Act::Suspend(p(9))]);
        os.fail_always(Call::Lost, OsError::Failed(5));
        assert_eq!(os.lost(), Err(OsError::Failed(5)));
        assert_eq!(os.lost(), Err(OsError::Failed(5)));
        os.heal(Call::Lost);
        assert_eq!(os.lost(), Ok(0));
        assert_eq!(os.calls(Call::Lost), 3);
        os.fail_next(Call::Image, OsError::Unreadable);
        assert_eq!(os.image(r"C:\a.exe"), Err(OsError::Unreadable));
        assert!(os.image(r"C:\a.exe").is_ok());
    }

    /// A script over its cap is refused, and what fitted stays.
    #[test]
    fn a_script_over_its_cap_is_refused() {
        let mut os = FakeOs::new().with_cap(2);
        assert_eq!(os.script([start(1), start(2), start(3)]), Err(ScriptFull));
        assert_eq!(drain(&mut os).len(), 3, "two events and idle");
    }

    /// A launch is logged, gives back a process whose containment reads back as
    /// asked, and a flaw shows in what is read back.
    #[test]
    fn a_launch_reads_back_what_it_was_asked_and_a_flaw_shows() {
        let mut os = FakeOs::new();
        let l = os.launch(&spec()).expect("launch");
        let c = os.containment(l.id).expect("containment");
        assert!(c.verified());
        assert_eq!(os.in_job(l.id, c.job.expect("a job").id), Ok(true));
        assert!(matches!(os.next(), Ok(Next::Event(Event::Start(s))) if s.id == l.id && s.creator == os.guard()));
        for flaw in [Flaw::NoJob, Flaw::KeepsRunning, Flaw::Breakaway, Flaw::NoRestrictedToken, Flaw::NothingCovered] {
            let mut os = FakeOs::new();
            os.set_flaw(Some(flaw));
            let l = os.launch(&spec()).expect("launch");
            assert!(!os.containment(l.id).expect("containment").verified(), "{flaw:?}");
        }
        assert_eq!(os.containment(p(77)), Err(OsError::Gone));
    }

    /// A stream longer than the script can hold is made as it is asked for.
    #[test]
    fn a_fed_stream_follows_the_script() {
        let mut os = FakeOs::new();
        os.push(start(1)).expect("fits");
        os.feed((2..5).map(start));
        os.ends_when_drained(true);
        let seen = drain(&mut os);
        assert_eq!(seen.len(), 5);
        assert_eq!(seen[4], Next::Ended);
    }
}
