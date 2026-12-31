//! Which session each process is in, over lineage's tracker.
//!
//! A session has an origin, and the origin is the core's own fact kept beside
//! lineage's tag, never read back from it: a program Guard started and read
//! back a containment for, an install script found by the chain a package
//! manager makes, a coding agent found by its publisher and file name, or the
//! first process of a logon session made from another machine, where the
//! setting says so. A process is known by its number and the time it started,
//! so a number a later process reuses is another process with a generation of
//! its own.
//!
//! The tables are bounded. Past [`MAX_PROCESSES`] a process is not tracked and
//! is counted, which the observer takes as being blind; past [`MAX_SESSIONS`] a
//! session has no facts and is judged as the least known kind.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use lineage::win::{self as lwin, Proc};
use lineage::{Exec, OpenRefused, Running, Seeded, Tracker};
use model::{AgentKind, AgentTag, Outer, ProcessKey, ProcessToken, Users};
use policy::win::cmdline::Line;

use crate::os::{Containment, ImageFacts, Integrity, LaunchSpec, Launched, LogonId, ProcId, ProcRow, Start};

/// The most live processes tracked. A busy server holds some thousands; past
/// this a start is counted, not tracked, and the observer is blind.
pub const MAX_PROCESSES: usize = 65_536;

/// The most numbers whose generation is kept. A number no process holds is
/// forgotten when the table is full, and then starts again from one.
pub const MAX_PIDS: usize = 2 * MAX_PROCESSES;

/// The most sessions given facts, which is the most the tripwire holds.
pub const MAX_SESSIONS: usize = policy::tripwire::SESSIONS;

/// The most package managers' own processes remembered.
pub const MAX_INSTALLERS: usize = 1_024;

/// The most logon sessions remembered as seen.
pub const MAX_LOGONS: usize = 4_096;

/// The most starts held back for want of their creator.
pub const MAX_DEFERRED: usize = 64;

/// How many starts later a start held back for want of its creator is placed
/// without it.
pub const DEFER_STARTS: u64 = 256;

/// The most places a launched session's containment is kept for.
pub const MAX_COVERED: usize = 64;

/// The most arguments of a package manager's line kept, and the most of each.
const KEPT_ARGS: usize = 32;
const KEPT_ARG: usize = 1_024;

/// How a session began.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Origin {
    /// Guard started it, and read back the containment it gave it.
    GuardLaunched,
    /// A package manager's install script, by the chain the manager makes.
    InstallScript,
    /// A coding agent, by its publisher and file name.
    Agent,
    /// The first process of a logon session made from another machine.
    RemoteLogon,
}

/// What the system said holds a session Guard started, as read back, with its
/// lists cut to what is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contained {
    pub verified: bool,
    pub job: Option<u64>,
    pub files: Vec<String>,
    pub keys: Vec<String>,
}

fn cut_list(list: &[String]) -> Vec<String> {
    list.iter().take(MAX_COVERED).map(|s| crate::text::cut(s).to_owned()).collect()
}

impl Contained {
    pub fn read(c: &Containment) -> Contained {
        Contained { verified: c.verified(), job: c.job.map(|j| j.id), files: cut_list(&c.covered_files), keys: cut_list(&c.covered_keys) }
    }
}

/// What the core knows of a session apart from lineage's tag.
#[derive(Clone, Debug)]
pub struct SessionFacts {
    pub origin: Origin,
    /// What was read back of a session Guard started: none where it could not
    /// be read.
    pub contained: Option<Contained>,
    /// A process of the session was found outside its job. For life.
    pub escaped: bool,
    /// A token of the session has an integrity level of High or System.
    pub elevated: bool,
    /// A process's integrity level could not be read.
    pub integrity_unknown: bool,
    members: u32,
}

impl SessionFacts {
    fn new(origin: Origin, contained: Option<Contained>) -> SessionFacts {
        SessionFacts { origin, contained, escaped: false, elevated: false, integrity_unknown: false, members: 0 }
    }
}

/// A process start with what the observer read of its image, and whether its
/// logon makes it the root of a remote session.
#[derive(Clone, Debug)]
pub struct StartIn {
    pub start: Start,
    /// None where the image could not be read.
    pub image: Option<ImageFacts>,
    pub remote_root: bool,
}

/// What became of a start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// Tracked; and the origin of the session it is the root of, if it is.
    Tracked { opened: Option<Origin> },
    /// A start already known, which changes nothing.
    Duplicate,
    /// Not tracked: the table is full. The observer is blind to it.
    Overflow,
    /// Not tracked: no seed yet.
    NotSeeded,
    /// Tracked, though neither its creator nor its named parent is known.
    Unplaced,
}

/// A start as it was placed, with the tag it has.
#[derive(Clone, Debug)]
pub struct Placed {
    pub input: StartIn,
    pub how: How,
    pub tag: Option<AgentTag>,
}

/// What the tables have counted that the observer says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub duplicates: u64,
    pub pid_reused: u64,
    pub overflowed: u64,
    pub unplaced: u64,
    pub unrecorded: u64,
    pub seed_skipped: u64,
}

#[derive(Debug)]
struct Live {
    start: u64,
    generation: u32,
    logon: u32,
    session: Option<Arc<str>>,
    /// The image's path, kept for a process in a session alone, cut.
    image: Option<Arc<str>>,
}

struct Installer {
    image: String,
    args: Vec<String>,
}

/// Why a session could not be opened at a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The processes already running are not known yet.
    NotSeeded,
    /// The table of processes is full.
    Full,
    /// The process is known already, or is in a session.
    Known,
}

pub struct Sessions {
    tracker: Tracker,
    seeded: bool,
    live: HashMap<u32, Live>,
    generations: HashMap<u32, u32>,
    facts: HashMap<String, SessionFacts>,
    installers: HashMap<ProcessKey, Installer>,
    logons: HashSet<LogonId>,
    logon_order: VecDeque<LogonId>,
    deferred: VecDeque<(u64, StartIn)>,
    starts: u64,
    counts: Counts,
    max_processes: usize,
    max_pids: usize,
}

/// The program a package manager's script shell would be, for finding the
/// manager: `cmd.exe /d /s /c`, as Node.js runs a script.
fn shell_probe() -> (String, Vec<String>) {
    (r"C:\Windows\System32\cmd.exe".to_owned(), ["cmd.exe", "/d", "/s", "/c", "x"].iter().map(|s| (*s).to_owned()).collect())
}

/// Whether the arguments of an image's line are read at all: only Node.js and
/// the other interpreters and `cmd.exe` have chains to find.
fn wants_args(image: &str) -> bool {
    lwin::is_interpreter_win(image) || lwin::file_name_is(image, "cmd.exe")
}

fn names_of(image: &Option<ImageFacts>) -> (Option<String>, Option<String>) {
    match image {
        Some(i) => (i.original_name.as_deref().map(model::name::fold), i.signer.clone()),
        None => (None, None),
    }
}

impl Default for Sessions {
    fn default() -> Sessions {
        Sessions::new()
    }
}

impl Sessions {
    pub fn new() -> Sessions {
        Sessions {
            tracker: Tracker::new(lwin::claude_code_rules()),
            seeded: false,
            live: HashMap::new(),
            generations: HashMap::new(),
            facts: HashMap::new(),
            installers: HashMap::new(),
            logons: HashSet::new(),
            logon_order: VecDeque::new(),
            deferred: VecDeque::new(),
            starts: 0,
            counts: Counts::default(),
            max_processes: MAX_PROCESSES,
            max_pids: MAX_PIDS,
        }
    }

    pub fn is_seeded(&self) -> bool {
        self.seeded
    }

    /// Counts rows of the process table that were not given to the seed at all,
    /// for there were too many.
    pub fn left_out_of_the_seed(&mut self, rows: usize) {
        self.counts.seed_skipped += rows as u64;
    }

    pub fn counts(&self) -> Counts {
        self.counts
    }

    /// Live processes tracked.
    pub fn processes(&self) -> usize {
        self.live.len()
    }

    /// What lineage's tracker holds.
    pub fn tracked(&self) -> usize {
        self.tracker.len()
    }

    /// Starts held back for want of their creator.
    pub fn deferred(&self) -> usize {
        self.deferred.len()
    }

    /// The sessions that have facts, with them.
    pub fn sessions(&self) -> impl Iterator<Item = (&String, &SessionFacts)> {
        self.facts.iter()
    }

    pub fn facts_of(&self, tag: &AgentTag) -> Option<&SessionFacts> {
        self.facts.get(&tag.session)
    }

    /// The process's token, if it is live and is the one that started at this
    /// time.
    pub fn token_of(&self, id: ProcId) -> Option<ProcessToken> {
        let l = self.live.get(&id.pid).filter(|l| l.start == id.start)?;
        Some(ProcessToken { key: ProcessKey { pid: id.pid, generation: l.generation }, users: Users { asid: l.logon, ..Users::default() } })
    }

    /// How many arguments, and how long the longest, of a package manager's line are kept.
    #[cfg(test)]
    fn installer_shape(&self, id: ProcId) -> Option<(usize, usize)> {
        let key = self.token_of(id)?.key;
        self.installers.get(&key).map(|i| (i.args.len(), i.args.iter().map(|a| a.chars().count()).max().unwrap_or(0)))
    }

    /// The processes of a session now, and of every session inside it, each by its number
    /// and the time it started.
    pub fn members(&self, session: &str) -> Vec<ProcId> {
        self.tracker
            .members(session)
            .into_iter()
            .filter_map(|k| {
                let l = self.live.get(&k.pid).filter(|l| l.generation == k.generation)?;
                Some(ProcId { pid: k.pid, start: l.start })
            })
            .collect()
    }

    /// Whether `id` is live, is that very process and not another that has its number, and
    /// is in the session or in one inside it.
    pub fn in_session(&self, id: ProcId, session: &str) -> bool {
        let Some(tag) = self.tag_of(id) else { return false };
        let (mut current, mut outer) = (tag.session, tag.outer);
        for _ in 0..4 {
            if current == session {
                return true;
            }
            let Some(o) = outer else { return false };
            outer = self.tracker.outer_of(&o.session);
            current = o.session;
        }
        current == session
    }

    /// The image of a live process in a session, as a record holds it.
    pub fn image_of(&self, id: ProcId) -> Option<&str> {
        self.live.get(&id.pid).filter(|l| l.start == id.start).and_then(|l| l.image.as_deref())
    }

    fn note_image(&mut self, pid: u32, image: &str) {
        if let Some(l) = self.live.get_mut(&pid) {
            l.image = Some(Arc::from(crate::records::clip(image)));
        }
    }

    /// The session a live process is in, if any.
    pub fn tag_of(&self, id: ProcId) -> Option<AgentTag> {
        self.token_of(id).and_then(|t| self.tracker.attribute(t, None))
    }

    fn bump(&mut self, pid: u32) -> Option<u32> {
        if let Some(g) = self.generations.get_mut(&pid) {
            *g = g.checked_add(1)?;
            return Some(*g);
        }
        if self.generations.len() >= self.max_pids {
            let live = &self.live;
            self.generations.retain(|p, _| live.contains_key(p));
            if self.generations.len() >= self.max_pids {
                return None;
            }
        }
        self.generations.insert(pid, 1);
        Some(1)
    }

    /// The processes already running: tracked, in the sessions their ancestry
    /// puts them in. Rows past the cap, and a number given twice, are counted
    /// and left out. The core seeds before it reads a single event.
    pub fn seed(&mut self, rows: Vec<(ProcRow, Option<ImageFacts>)>) -> Seeded {
        let mut running = Vec::new();
        let mut taken = Vec::new();
        for (row, image) in rows {
            if running.len() >= self.max_processes || self.live.contains_key(&row.id.pid) {
                self.counts.seed_skipped += 1;
                continue;
            }
            let Some(generation) = self.bump(row.id.pid) else {
                self.counts.seed_skipped += 1;
                continue;
            };
            let logon = row.logon.map_or(0, LogonId::low);
            let token = ProcessToken { key: ProcessKey { pid: row.id.pid, generation }, users: Users { asid: logon, ..Users::default() } };
            let (signing_id, team_id) = names_of(&image);
            running.push(Running {
                token,
                ppid: row.ppid,
                exec: true,
                path: lwin::image(&row.image),
                signing_id,
                team_id,
                npm_lifecycle_event: None,
                build_env: None,
                script: None,
                real_script: None,
                dyld_env: false,
                platform: false,
                account: None,
                file: None,
            });
            self.live.insert(row.id.pid, Live { start: row.id.start, generation, logon, session: None, image: None });
            taken.push((row, token));
        }
        let seeded = self.tracker.seed(&running);
        self.seeded = true;
        let mut joining = Vec::new();
        for (row, token) in taken {
            if wants_args(&row.image) {
                let line = Line::parse(&row.command_line, row.read_whole);
                self.remember_installer(token.key, &row.image, &line);
            }
            if let Some(tag) = self.tracker.attribute(token, None) {
                let root = tag.root_token.key == token.key;
                joining.push((root, row.id.pid, tag, row.integrity, row.image.clone()));
            }
        }
        // A session's root first, so that its facts are there for the rest.
        joining.sort_by_key(|(root, ..)| !*root);
        for (root, pid, tag, integrity, image) in joining {
            self.join(pid, &tag, root.then_some(Origin::Agent), None, integrity);
            self.note_image(pid, &image);
        }
        seeded
    }

    fn remember_installer(&mut self, key: ProcessKey, image: &str, line: &Line) {
        if self.installers.len() >= MAX_INSTALLERS {
            return;
        }
        let (probe_image, probe_args) = shell_probe();
        let me = Proc { path: image, args: &line.args };
        if lwin::chain_root(&me, &Proc { path: &probe_image, args: &probe_args }).is_some() {
            let args = line.args.iter().take(KEPT_ARGS).map(|a| a.chars().take(KEPT_ARG).collect()).collect();
            self.installers.insert(key, Installer { image: image.to_owned(), args });
        }
    }

    /// Whether any of the parents' package managers made this process by the
    /// chain an install script is run through.
    fn by_install_chain(&self, parents: [Option<ProcessToken>; 2], image: &str, line: &Line) -> bool {
        if !wants_args(image) {
            return false;
        }
        parents.iter().flatten().any(|p| {
            self.installers.get(&p.key).is_some_and(|i| lwin::chain_root(&Proc { path: &i.image, args: &i.args }, &Proc { path: image, args: &line.args }).is_some())
        })
    }

    /// A process joins the session `tag` names: counted among its members and
    /// its integrity noted, and the session's facts made if it is the root
    /// of it and has none.
    fn join(&mut self, pid: u32, tag: &AgentTag, origin: Option<Origin>, contained: Option<Contained>, integrity: Option<Integrity>) {
        if !self.facts.contains_key(&tag.session) {
            match origin {
                Some(o) if self.facts.len() < MAX_SESSIONS => {
                    self.facts.insert(tag.session.clone(), SessionFacts::new(o, contained));
                }
                _ => {
                    self.counts.unrecorded += 1;
                    return;
                }
            }
        }
        let Some(f) = self.facts.get_mut(&tag.session) else { return };
        f.members += 1;
        match integrity {
            Some(i) => f.elevated |= i.elevated(),
            None => f.integrity_unknown = true,
        }
        if let Some(l) = self.live.get_mut(&pid) {
            l.session = Some(Arc::from(tag.session.as_str()));
        }
    }

    /// Notes that a process of the session was found outside its job. True
    /// where the process was in a session that has facts.
    pub fn escaped(&mut self, id: ProcId) -> bool {
        let Some(tag) = self.tag_of(id) else { return false };
        match self.facts.get_mut(&tag.session) {
            Some(f) => {
                f.escaped = true;
                true
            }
            None => false,
        }
    }

    /// Notes that a process's integrity level is now known.
    pub fn integrity(&mut self, id: ProcId, level: Integrity) {
        if let Some(tag) = self.tag_of(id)
            && let Some(f) = self.facts.get_mut(&tag.session)
        {
            f.elevated |= level.elevated();
        }
    }

    /// Whether a logon session has not been seen before; it is seen from now.
    pub fn first_of_logon(&mut self, logon: LogonId) -> bool {
        if self.logons.contains(&logon) {
            return false;
        }
        if self.logon_order.len() >= MAX_LOGONS
            && let Some(old) = self.logon_order.pop_front()
        {
            self.logons.remove(&old);
        }
        self.logons.insert(logon);
        self.logon_order.push_back(logon);
        true
    }

    /// Places a start in its session, and any start held back for want of
    /// it. A start whose creator and named parent are both unknown waits for
    /// the creator's start for [`DEFER_STARTS`] starts, then is placed with no
    /// parent, as unplaced.
    pub fn start(&mut self, input: StartIn) -> Vec<Placed> {
        let mut out = Vec::new();
        if !self.seeded {
            out.push(Placed { input, how: How::NotSeeded, tag: None });
            return out;
        }
        self.starts += 1;
        while self.deferred.front().is_some_and(|(at, _)| self.starts - at > DEFER_STARTS) {
            if let Some((_, d)) = self.deferred.pop_front() {
                out.push(self.place(d));
            }
        }
        let creator = self.token_of(input.start.creator);
        let named = input.start.named_parent.and_then(|p| self.token_of(p));
        let known = self.token_of(input.start.id).is_some();
        if creator.is_none() && named.is_none() && !known {
            if self.deferred.len() >= MAX_DEFERRED
                && let Some((_, d)) = self.deferred.pop_front()
            {
                out.push(self.place(d));
            }
            self.deferred.push_back((self.starts, input));
            return out;
        }
        let id = input.start.id;
        let placed = self.place(input);
        let tracked = matches!(placed.how, How::Tracked { .. });
        out.push(placed);
        if tracked {
            self.release(id, &mut out);
        }
        out
    }

    /// Places the starts held back for the creator `id`, and those that wait
    /// on them in turn.
    fn release(&mut self, id: ProcId, out: &mut Vec<Placed>) {
        let mut waiting = vec![id];
        while let Some(parent) = waiting.pop() {
            let mut i = 0;
            while i < self.deferred.len() {
                if self.deferred[i].1.start.creator == parent || self.deferred[i].1.start.named_parent == Some(parent) {
                    let Some((_, d)) = self.deferred.remove(i) else { break };
                    let child = d.start.id;
                    let placed = self.place(d);
                    if matches!(placed.how, How::Tracked { .. }) {
                        waiting.push(child);
                    }
                    out.push(placed);
                } else {
                    i += 1;
                }
            }
        }
    }

    fn place(&mut self, input: StartIn) -> Placed {
        let id = input.start.id;
        if let Some(l) = self.live.get(&id.pid) {
            if l.start == id.start {
                self.counts.duplicates += 1;
                return Placed { input, how: How::Duplicate, tag: self.tag_of(id) };
            }
            self.counts.pid_reused += 1;
            self.drop_live(id.pid);
        }
        if self.live.len() >= self.max_processes {
            self.counts.overflowed += 1;
            return Placed { input, how: How::Overflow, tag: None };
        }
        let Some(generation) = self.bump(id.pid) else {
            self.counts.overflowed += 1;
            return Placed { input, how: How::Overflow, tag: None };
        };
        let logon = input.start.logon.map_or(0, LogonId::low);
        let child = ProcessToken { key: ProcessKey { pid: id.pid, generation }, users: Users { asid: logon, ..Users::default() } };
        let creator = self.token_of(input.start.creator);
        let named = input.start.named_parent.and_then(|p| self.token_of(p));
        let unplaced = creator.is_none() && named.is_none();
        let parent = match creator {
            Some(c) => lwin::fork_parent(&self.tracker, c, named),
            None => named.unwrap_or_default(),
        };
        self.live.insert(id.pid, Live { start: id.start, generation, logon, session: None, image: None });
        self.tracker.on_fork(child, parent);
        let path = lwin::image(&input.start.image);
        let (signing_id, team_id) = names_of(&input.image);
        let exec = Exec {
            token: child,
            prior_token: None,
            parent_token: Some(parent),
            path: &path,
            signing_id: signing_id.as_deref(),
            team_id: team_id.as_deref(),
            npm_lifecycle_event: None,
            build_env: None,
            script: None,
            real_script: None,
            dyld_env: false,
            platform: false,
            file: None,
        };
        let mut tag = self.tracker.on_exec(&exec);
        let mut opened = tag.as_ref().filter(|t| t.root_token.key == child.key).map(|_| Origin::Agent);
        let line = if wants_args(&input.start.image) { Line::parse(&input.start.command_line, input.start.read_whole) } else { Line::parse("", true) };
        if self.by_install_chain([creator, named], &input.start.image, &line) {
            let name = format!("{}.{}", child.key.pid, child.key.generation);
            match &tag {
                None => {
                    if let Ok(t) = self.tracker.open(child, AgentKind::InstallScript, name, &[]) {
                        tag = Some(t);
                        opened = Some(Origin::InstallScript);
                    }
                }
                Some(agent) if !agent.kind.profile().nests => {
                    let script = AgentTag {
                        kind: AgentKind::InstallScript,
                        session: name,
                        root_token: child,
                        outer: Some(Outer { kind: agent.kind, session: agent.session.clone(), outside: agent.outside_above() }),
                    };
                    if self.tracker.retag(child.key, Some(script.clone())) {
                        tag = Some(script);
                        opened = Some(Origin::InstallScript);
                    }
                }
                Some(_) => {}
            }
        } else if input.remote_root && tag.is_none() {
            let name = format!("{}.{}", child.key.pid, child.key.generation);
            if let Ok(t) = self.tracker.open(child, AgentKind::Remote, name, &[]) {
                tag = Some(t);
                opened = Some(Origin::RemoteLogon);
            }
        }
        if wants_args(&input.start.image) {
            self.remember_installer(child.key, &input.start.image, &line);
        }
        if let Some(t) = &tag {
            self.join(id.pid, t, opened, None, input.start.integrity);
            self.note_image(id.pid, &input.start.image);
        }
        let how = if unplaced {
            self.counts.unplaced += 1;
            How::Unplaced
        } else {
            How::Tracked { opened }
        };
        Placed { input, how, tag }
    }

    /// Opens the session of a program Guard started, once the containment it
    /// was given has been read back. The program is recorded as a start the
    /// core made itself, so the start the system reports for it later is a
    /// start already known.
    pub fn open_launched(&mut self, launched: &Launched, spec: &LaunchSpec, image: &Option<ImageFacts>, contained: Option<Contained>, integrity: Option<Integrity>) -> Result<AgentTag, Refused> {
        if !self.seeded {
            return Err(Refused::NotSeeded);
        }
        let id = launched.id;
        if self.live.get(&id.pid).is_some_and(|l| l.start == id.start) {
            return Err(Refused::Known);
        }
        if self.live.contains_key(&id.pid) {
            self.counts.pid_reused += 1;
            self.drop_live(id.pid);
        }
        if self.live.len() >= self.max_processes {
            self.counts.overflowed += 1;
            return Err(Refused::Full);
        }
        let Some(generation) = self.bump(id.pid) else { return Err(Refused::Full) };
        let logon = launched.logon.map_or(0, LogonId::low);
        let child = ProcessToken { key: ProcessKey { pid: id.pid, generation }, users: Users { asid: logon, ..Users::default() } };
        self.live.insert(id.pid, Live { start: id.start, generation, logon, session: None, image: None });
        self.tracker.on_fork(child, ProcessToken::default());
        let path = lwin::image(&spec.image);
        let (signing_id, team_id) = names_of(image);
        let exec = Exec {
            token: child,
            prior_token: None,
            parent_token: None,
            path: &path,
            signing_id: signing_id.as_deref(),
            team_id: team_id.as_deref(),
            npm_lifecycle_event: None,
            build_env: None,
            script: None,
            real_script: None,
            dyld_env: false,
            platform: false,
            file: None,
        };
        let by_rule = self.tracker.on_exec(&exec);
        let name = format!("{}.{}", child.key.pid, child.key.generation);
        let tag = match by_rule {
            Some(t) if t.root_token.key == child.key => t,
            Some(_) => {
                self.drop_live(id.pid);
                return Err(Refused::Known);
            }
            None => match self.tracker.open(child, spec.kind, name, &[]) {
                Ok(t) => t,
                Err(e) => {
                    self.drop_live(id.pid);
                    return Err(match e {
                        OpenRefused::NotSeeded => Refused::NotSeeded,
                        _ => Refused::Known,
                    });
                }
            },
        };
        self.join(id.pid, &tag, Some(Origin::GuardLaunched), contained, integrity);
        self.note_image(id.pid, &spec.image);
        Ok(tag)
    }

    /// A process ended. True where it was a process this knew.
    pub fn exit(&mut self, id: ProcId) -> bool {
        if !self.deferred.is_empty()
            && let Some(i) = self.deferred.iter().position(|(_, d)| d.start.id == id)
        {
            self.deferred.remove(i);
            self.counts.unplaced += 1;
            return false;
        }
        if self.live.get(&id.pid).is_none_or(|l| l.start != id.start) {
            return false;
        }
        self.drop_live(id.pid);
        true
    }

    fn drop_live(&mut self, pid: u32) {
        let Some(l) = self.live.remove(&pid) else { return };
        let key = ProcessKey { pid, generation: l.generation };
        if let Some(session) = l.session
            && let Some(f) = self.facts.get_mut(&*session)
        {
            f.members = f.members.saturating_sub(1);
            if f.members == 0 {
                self.facts.remove(&*session);
            }
        }
        self.installers.remove(&key);
        self.tracker.on_exit(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os::LaunchSpec;

    const NODE: &str = r"C:\Program Files\nodejs\node.exe";
    const SHIM: &str = r"C:\Program Files\nodejs\node_modules\npm\bin\npm-shim.js";
    const CMD: &str = r"C:\Windows\System32\cmd.exe";
    const CLAUDE: &str = r"C:\Users\dev\.local\bin\claude.exe";

    fn id(pid: u32) -> ProcId {
        ProcId { pid, start: 1_000 + u64::from(pid) }
    }

    fn row(pid: u32, ppid: u32, image: &str, line: &str) -> (ProcRow, Option<ImageFacts>) {
        (ProcRow { id: id(pid), ppid, image: image.into(), command_line: line.into(), read_whole: true, integrity: Some(Integrity::Medium), logon: Some(LogonId(7)) }, None)
    }

    fn start_in(pid: u32, creator: u32, image: &str, line: &str, facts: Option<ImageFacts>) -> StartIn {
        StartIn {
            start: Start {
                id: id(pid),
                creator: id(creator),
                named_parent: Some(id(creator)),
                image: image.into(),
                command_line: line.into(),
                read_whole: true,
                integrity: Some(Integrity::Medium),
                logon: Some(LogonId(7)),
            },
            image: facts,
            remote_root: false,
        }
    }

    /// A seeded table with the developer's explorer, number 100, and a shell
    /// of theirs, number 101.
    fn seeded() -> Sessions {
        let mut s = Sessions::new();
        s.seed(vec![row(100, 4, r"C:\Windows\explorer.exe", ""), row(101, 100, CMD, "cmd.exe")]);
        s
    }

    fn claude() -> Option<ImageFacts> {
        Some(ImageFacts::signed("Anthropic, PBC", "claude.exe"))
    }

    fn one(mut v: Vec<Placed>) -> Placed {
        assert_eq!(v.len(), 1, "{v:?}");
        v.remove(0)
    }

    fn agent(s: &mut Sessions, pid: u32) -> AgentTag {
        one(s.start(start_in(pid, 101, CLAUDE, "claude", claude()))).tag.expect("a session")
    }

    /// A coding agent's root, by its publisher and file name, makes a session
    /// of its own kind, with the origin of an agent.
    #[test]
    fn an_agent_root_makes_a_session_of_its_kind_and_origin() {
        let mut s = seeded();
        let p = one(s.start(start_in(200, 101, CLAUDE, "claude", claude())));
        assert_eq!(p.how, How::Tracked { opened: Some(Origin::Agent) });
        let tag = p.tag.expect("in a session");
        assert_eq!(tag.kind, AgentKind::ClaudeCode);
        assert_eq!(tag.root_token.key.pid, 200);
        assert_eq!(s.facts_of(&tag).expect("facts").origin, Origin::Agent);
        // The publisher alone does not make a session: another file name by it is not Claude Code,
        // and the file name alone does, since a false match only puts a program under the boundary.
        let other = one(s.start(start_in(201, 101, r"C:\x\other.exe", "x", Some(ImageFacts::signed("Anthropic, PBC", "other.exe")))));
        assert!(other.tag.is_none());
        let named = one(s.start(start_in(202, 101, r"C:\x\claude.exe", "x", None)));
        assert_eq!(named.tag.map(|t| t.kind), Some(AgentKind::ClaudeCode));
    }

    /// What the developer runs is in no session, and a child of a session, and its
    /// child, are in it.
    #[test]
    fn a_child_of_a_session_is_in_it_and_the_developers_program_is_not() {
        let mut s = seeded();
        let root = agent(&mut s, 200);
        let child = one(s.start(start_in(201, 200, CMD, "cmd.exe /c x", None)));
        assert_eq!(child.tag.as_ref().map(|t| &t.session), Some(&root.session));
        let grand = one(s.start(start_in(202, 201, r"C:\Windows\System32\mshta.exe", "mshta x", None)));
        assert_eq!(grand.tag.as_ref().map(|t| &t.session), Some(&root.session));
        let mine = one(s.start(start_in(300, 101, r"C:\Windows\System32\notepad.exe", "notepad", None)));
        assert_eq!((mine.how, mine.tag), (How::Tracked { opened: None }, None));
        assert!(s.tag_of(id(101)).is_none() && s.tag_of(id(300)).is_none());
        assert_eq!(s.tag_of(id(202)).map(|t| t.session), Some(root.session));
    }

    /// npm's own process starting `cmd.exe /d /s /c` for an install makes the
    /// root of an install script's session, whose origin says so; a script the
    /// developer asks for by name, `npm run`, makes none; and the manager's own
    /// process is in no session.
    #[test]
    fn an_install_script_is_the_root_of_a_session_of_its_own() {
        let mut s = seeded();
        let line = format!("\"{NODE}\" \"{SHIM}\" npm install");
        assert!(one(s.start(start_in(300, 101, NODE, &line, None))).tag.is_none());
        let script = one(s.start(start_in(301, 300, CMD, "\"C:\\Windows\\System32\\cmd.exe\" /d /s /c \"node postinstall.js\"", None)));
        assert_eq!(script.how, How::Tracked { opened: Some(Origin::InstallScript) });
        let tag = script.tag.expect("a session");
        assert_eq!(tag.kind, AgentKind::InstallScript);
        assert_eq!(s.facts_of(&tag).expect("facts").origin, Origin::InstallScript);
        let below = one(s.start(start_in(302, 301, NODE, "node postinstall.js", None)));
        assert_eq!(below.tag.map(|t| t.session), Some(tag.session));
        // The developer's own script, and a shell that is not the one npm runs a script in, are no root.
        let run = format!("\"{NODE}\" \"{SHIM}\" npm run build");
        one(s.start(start_in(310, 101, NODE, &run, None)));
        assert!(one(s.start(start_in(311, 310, CMD, "cmd.exe /d /s /c \"node build.js\"", None))).tag.is_none());
        one(s.start(start_in(320, 101, NODE, &line, None)));
        assert!(one(s.start(start_in(321, 320, CMD, "cmd.exe /c \"node x.js\"", None))).tag.is_none());
    }

    /// An install run from an agent's session is a session of its own, which keeps the agent's as its outer one.
    #[test]
    fn an_install_run_by_an_agent_keeps_the_agents_session_around_it() {
        let mut s = seeded();
        let root = agent(&mut s, 200);
        let line = format!("\"{NODE}\" \"{SHIM}\" npm install");
        let manager = one(s.start(start_in(300, 200, NODE, &line, None)));
        assert_eq!(manager.tag.as_ref().map(|t| &t.session), Some(&root.session));
        let script = one(s.start(start_in(301, 300, CMD, "cmd.exe /d /s /c \"node x.js\"", None)));
        let tag = script.tag.expect("a session");
        assert_eq!(tag.kind, AgentKind::InstallScript);
        assert_ne!(tag.session, root.session);
        assert_eq!(tag.outer.as_ref().map(|o| (o.kind, o.session.clone())), Some((AgentKind::ClaudeCode, root.session.clone())));
        assert_eq!(script.how, How::Tracked { opened: Some(Origin::InstallScript) });
    }

    fn spec(kind: AgentKind) -> LaunchSpec {
        LaunchSpec { image: r"C:\agent\runner.exe".into(), command_line: "runner".into(), kind, covered_files: vec![r"C:\Users\dev\.aws".into()], covered_keys: Vec::new() }
    }

    fn launched(pid: u32) -> Launched {
        Launched { id: id(pid), logon: Some(LogonId(9)) }
    }

    fn contained() -> Contained {
        Contained { verified: true, job: Some(1), files: vec![r"C:\Users\dev\.aws".into()], keys: Vec::new() }
    }

    /// A session cannot be opened before the processes running are known, and
    /// is opened at a program Guard started, of the kind it asked for, with
    /// the containment that was read back; the start the system then reports
    /// for it is a start already known.
    #[test]
    fn a_launched_session_is_opened_after_the_seed_and_never_before() {
        let mut s = Sessions::new();
        assert_eq!(s.open_launched(&launched(500), &spec(AgentKind::SelfTest), &None, Some(contained()), Some(Integrity::Medium)), Err(Refused::NotSeeded));
        assert!(!s.is_seeded() && s.processes() == 0, "nothing was recorded");
        let early = one(s.start(start_in(501, 100, CMD, "cmd.exe", None)));
        assert_eq!((early.how, early.tag), (How::NotSeeded, None));
        s.seed(vec![row(100, 4, r"C:\Windows\explorer.exe", "")]);
        let tag = s.open_launched(&launched(500), &spec(AgentKind::SelfTest), &None, Some(contained()), Some(Integrity::Medium)).expect("opens");
        assert_eq!((tag.kind, tag.root_token.key.pid), (AgentKind::SelfTest, 500));
        let f = s.facts_of(&tag).expect("facts");
        assert_eq!(f.origin, Origin::GuardLaunched);
        assert!(f.contained.as_ref().is_some_and(|c| c.verified) && !f.elevated && !f.integrity_unknown && !f.escaped);
        let again = one(s.start(start_in(500, 4, r"C:\agent\runner.exe", "runner", None)));
        assert_eq!(again.how, How::Duplicate);
        assert_eq!(again.tag.map(|t| t.session), Some(tag.session.clone()));
        assert_eq!(s.open_launched(&launched(500), &spec(AgentKind::SelfTest), &None, None, None), Err(Refused::Known));
        let child = one(s.start(start_in(502, 500, CMD, "cmd.exe", None)));
        assert_eq!(child.tag.map(|t| t.session), Some(tag.session));
    }

    /// A launched program whose image is an agent's root has that session, with
    /// Guard's origin.
    #[test]
    fn a_launched_agent_has_guards_origin_whatever_rule_named_its_root() {
        let mut s = seeded();
        let mut sp = spec(AgentKind::ClaudeCode);
        sp.image = CLAUDE.into();
        let tag = s.open_launched(&launched(500), &sp, &claude(), Some(contained()), Some(Integrity::Medium)).expect("opens");
        assert_eq!(tag.kind, AgentKind::ClaudeCode);
        assert_eq!(s.facts_of(&tag).expect("facts").origin, Origin::GuardLaunched);
    }

    /// The first process of a logon made from elsewhere is the root of a session
    /// only where it is told to be; a logon seen once is not first again.
    #[test]
    fn a_remote_logons_first_process_is_a_root_only_where_told() {
        let mut s = seeded();
        assert!(s.first_of_logon(LogonId(42)));
        assert!(!s.first_of_logon(LogonId(42)));
        let mut input = start_in(600, 100, r"C:\Windows\System32\sshd.exe", "sshd", None);
        let off = one(s.start(input.clone()));
        assert!(off.tag.is_none());
        input.start.id = id(601);
        input.remote_root = true;
        let on = one(s.start(input));
        assert_eq!(on.how, How::Tracked { opened: Some(Origin::RemoteLogon) });
        let tag = on.tag.expect("a session");
        assert_eq!(tag.kind, AgentKind::Remote);
        assert_eq!(s.facts_of(&tag).expect("facts").origin, Origin::RemoteLogon);
        // What it runs is in the login's session.
        assert_eq!(one(s.start(start_in(602, 601, CMD, "cmd.exe", None))).tag.map(|t| t.session), Some(tag.session));
    }

    /// A number a later process reuses is another process, with a generation of
    /// its own, whether or not the exit of the first was seen, and is not in the
    /// session the first was in.
    #[test]
    fn a_reused_number_is_a_new_process_outside_the_old_ones_session() {
        let mut s = seeded();
        let root = agent(&mut s, 200);
        let first = one(s.start(start_in(210, 200, CMD, "cmd.exe", None)));
        assert!(first.tag.is_some());
        let old = s.token_of(id(210)).expect("live");
        // Without an exit seen: the number starts again, with a new start time, made by the developer's shell.
        let mut again = start_in(210, 101, r"C:\Windows\System32\notepad.exe", "notepad", None);
        again.start.id = ProcId { pid: 210, start: 9_999 };
        let p = one(s.start(again));
        assert!(p.tag.is_none(), "not in the session of the process that had the number");
        let new = s.token_of(ProcId { pid: 210, start: 9_999 }).expect("live");
        assert_ne!(old.key, new.key);
        assert_eq!(new.key.generation, old.key.generation + 1);
        assert_eq!(s.counts().pid_reused, 1);
        assert!(s.token_of(id(210)).is_none(), "the old start no longer names it");
        // The same number after a seen exit gets a generation of its own again.
        assert!(s.exit(ProcId { pid: 210, start: 9_999 }));
        let mut third = start_in(210, 200, CMD, "cmd.exe", None);
        third.start.id = ProcId { pid: 210, start: 20_000 };
        assert_eq!(one(s.start(third)).tag.map(|t| t.session), Some(root.session));
        assert_eq!(s.token_of(ProcId { pid: 210, start: 20_000 }).map(|t| t.key.generation), Some(new.key.generation + 1));
    }

    /// A start that comes before its creator's is held, and placed through the
    /// creator when its start comes, as a start in order is.
    #[test]
    fn a_start_before_its_creators_is_placed_through_the_creator() {
        let mut s = seeded();
        let root = agent(&mut s, 200);
        let child = start_in(211, 210, CMD, "cmd.exe", None);
        let grand = start_in(212, 211, CMD, "cmd.exe", None);
        assert!(s.start(grand).is_empty(), "held");
        assert!(s.start(child).is_empty(), "held");
        assert_eq!(s.deferred(), 2);
        let placed = s.start(start_in(210, 200, CMD, "cmd.exe", None));
        assert_eq!(placed.len(), 3, "the creator, and the two that waited on it");
        for p in &placed {
            assert_eq!(p.tag.as_ref().map(|t| &t.session), Some(&root.session), "{:?}", p.input.start.id);
        }
        assert_eq!(s.deferred(), 0);
        assert_eq!(s.counts().unplaced, 0);
        assert_eq!(s.tag_of(id(212)).map(|t| t.session), Some(root.session));
    }

    /// A start whose creator never comes is placed after a while, counted as
    /// unplaced and tracked, not dropped; so is one held when the hold is full.
    #[test]
    fn a_start_with_no_creator_is_counted_and_tracked_never_dropped() {
        let mut s = seeded();
        assert!(s.start(start_in(700, 699, CMD, "cmd.exe", None)).is_empty());
        let mut placed = Vec::new();
        for n in 0..=DEFER_STARTS as u32 {
            placed.extend(s.start(start_in(800 + n, 101, r"C:\Windows\System32\notepad.exe", "notepad", None)));
        }
        let lost: Vec<&Placed> = placed.iter().filter(|p| p.input.start.id == id(700)).collect();
        assert_eq!(lost.len(), 1);
        assert_eq!(lost[0].how, How::Unplaced);
        assert!(s.token_of(id(700)).is_some());
        assert_eq!(s.counts().unplaced, 1);
        // The hold is bounded: more than it holds are placed at once, oldest first.
        let mut out = Vec::new();
        for n in 0..(MAX_DEFERRED as u32 + 5) {
            out.extend(s.start(start_in(2_000 + n, 1_999, CMD, "cmd.exe", None)));
        }
        assert_eq!(out.len(), 5);
        assert!(out.iter().all(|p| p.how == How::Unplaced) && s.deferred() == MAX_DEFERRED);
        // A start that ends while held is counted too.
        assert!(!s.exit(id(2_000 + 6)));
        assert_eq!(s.counts().unplaced, 1 + 5 + 1);
    }

    /// A process that names a parent other than its creator is held by the
    /// stricter of the two sessions, as lineage does, and never by the one it names
    /// when the creator is stricter.
    #[test]
    fn a_named_parent_cannot_loosen_what_the_creator_is_held_to() {
        let mut s = seeded();
        let root = agent(&mut s, 200);
        // Made by the session's process, naming the developer's shell as its parent: still in the session.
        let mut spoof = start_in(220, 200, CMD, "cmd.exe", None);
        spoof.start.named_parent = Some(id(101));
        assert_eq!(one(s.start(spoof)).tag.map(|t| t.session), Some(root.session.clone()));
        // Made by the developer's shell, naming the session's process: the session's.
        let mut named = start_in(221, 101, CMD, "cmd.exe", None);
        named.start.named_parent = Some(id(200));
        assert_eq!(one(s.start(named)).tag.map(|t| t.session), Some(root.session));
        // Naming itself or nothing changes nothing.
        let mut none = start_in(222, 101, CMD, "cmd.exe", None);
        none.start.named_parent = None;
        assert!(one(s.start(none)).tag.is_none());
    }

    /// An exit forgets the process, and a session's facts go with its last
    /// process.
    #[test]
    fn an_exit_forgets_the_process_and_the_last_one_takes_the_sessions_facts() {
        let mut s = seeded();
        let root = agent(&mut s, 200);
        one(s.start(start_in(201, 200, CMD, "cmd.exe", None)));
        assert!(s.facts_of(&root).is_some());
        let before = s.tracked();
        assert!(s.exit(id(201)));
        assert_eq!(s.tracked(), before - 1, "lineage forgets it too");
        assert!(!s.exit(id(201)), "known once");
        assert!(s.token_of(id(201)).is_none() && s.facts_of(&root).is_some());
        assert!(s.exit(id(200)));
        assert!(s.facts_of(&root).is_none());
        assert_eq!(s.sessions().count(), 0);
        assert!(!s.exit(id(9_999)), "an exit of a process never seen");
    }

    /// Sessions given facts are at most the tripwire's, and the rest are
    /// counted; the tables of processes hold only what is live.
    #[test]
    fn the_sessions_given_facts_are_bounded() {
        let mut s = seeded();
        for n in 0..(MAX_SESSIONS as u32 + 3) {
            let p = one(s.start(start_in(10_000 + n, 101, CLAUDE, "claude", claude())));
            assert!(p.tag.is_some(), "a session whether or not it has facts");
        }
        assert_eq!(s.sessions().count(), MAX_SESSIONS);
        assert_eq!(s.counts().unrecorded, 3);
        let late = s.tag_of(id(10_000 + MAX_SESSIONS as u32 + 1)).expect("a session");
        assert!(s.facts_of(&late).is_none());
        assert_eq!(s.processes(), 2 + MAX_SESSIONS + 3);
    }

    /// Past the room for processes a start is counted, not tracked, a seed takes no more
    /// rows, and a session cannot be opened at a program Guard started.
    #[test]
    fn past_the_room_for_processes_a_start_is_counted_and_not_tracked() {
        let mut s = Sessions::new();
        s.max_processes = 10;
        let rows: Vec<_> = (0..14).map(|n| row(100 + n, 4, r"C:\x\a.exe", "")).collect();
        s.seed(rows);
        assert_eq!((s.processes(), s.counts().seed_skipped), (10, 4));
        let mut s = seeded();
        s.max_processes = 12;
        let mut overflowed = 0;
        for n in 0..20 {
            let p = one(s.start(start_in(500 + n, 101, CMD, "cmd.exe", None)));
            overflowed += usize::from(p.how == How::Overflow);
            assert_eq!(p.tag, None);
        }
        assert_eq!((s.processes(), overflowed, s.counts().overflowed), (12, 10, 10));
        assert!(s.token_of(id(519)).is_none() && s.token_of(id(501)).is_some());
        assert_eq!(s.open_launched(&launched(900), &spec(AgentKind::SelfTest), &None, None, None), Err(Refused::Full));
        assert_eq!(s.processes(), 12);
        // An exit makes room again.
        assert!(s.exit(id(501)));
        assert_eq!(one(s.start(start_in(600, 101, CMD, "cmd.exe", None))).how, How::Tracked { opened: None });
    }

    /// A number no process holds is forgotten once the table of generations is
    /// full, and a number a live process holds is not.
    #[test]
    fn the_generations_of_numbers_no_process_holds_are_forgotten_when_the_table_is_full() {
        let mut s = seeded();
        s.max_pids = 64;
        for n in 0..200 {
            let pid = 100_000 + n;
            one(s.start(start_in(pid, 101, CMD, "cmd.exe", None)));
            if n % 4 != 0 {
                assert!(s.exit(id(pid)));
            }
        }
        assert!(s.processes() >= 50, "{}", s.processes());
        assert!(s.generations.len() <= 64);
        // Beyond the table: more numbers, which are not refused for want of room.
        let more = one(s.start(start_in(900_000, 101, CMD, "cmd.exe", None)));
        assert_eq!(more.how, How::Tracked { opened: None });
        assert_eq!(s.counts().overflowed, 0);
        // A number held keeps its generation: its start still names it.
        assert!(s.token_of(id(100_000)).is_some());
    }

    /// A package manager's line is kept to a count of arguments, each cut, and is still
    /// the manager's.
    #[test]
    fn a_package_managers_line_is_kept_to_a_count_of_arguments_each_cut() {
        let mut s = seeded();
        let line = format!("\"{NODE}\" \"{SHIM}\" npm install --{} {}", "o".repeat(2_000), "--o ".repeat(100));
        one(s.start(start_in(300, 101, NODE, &line, None)));
        let (args, longest) = s.installer_shape(id(300)).expect("remembered as a package manager");
        assert_eq!((args, longest), (KEPT_ARGS, KEPT_ARG));
        let script = one(s.start(start_in(301, 300, CMD, "cmd.exe /d /s /c \"node x.js\"", None)));
        assert_eq!(script.how, How::Tracked { opened: Some(Origin::InstallScript) });
        // A line that is no manager's is not kept, and the table of them is bounded.
        one(s.start(start_in(310, 101, NODE, "node build.js", None)));
        assert_eq!(s.installer_shape(id(310)), None);
    }

    /// A session's members are listed with the time each started, a process in a session inside
    /// it is a member, a process outside it is not, and a number made again is not the one listed.
    #[test]
    fn a_sessions_members_are_listed_by_number_and_start_time() {
        let mut s = seeded();
        let root = agent(&mut s, 200);
        one(s.start(start_in(201, 200, CMD, "cmd.exe", None)));
        let line = format!("\"{NODE}\" \"{SHIM}\" npm install");
        one(s.start(start_in(300, 200, NODE, &line, None)));
        let script = one(s.start(start_in(301, 300, CMD, "cmd.exe /d /s /c \"node x.js\"", None))).tag.expect("a session of its own");
        one(s.start(start_in(400, 101, CMD, "cmd.exe", None)));
        let mut members = s.members(&root.session);
        members.sort();
        assert_eq!(members, [id(200), id(201), id(300), id(301)], "the script's session is inside the agent's");
        assert_eq!(s.members(&script.session), [id(301)]);
        assert!(s.in_session(id(301), &root.session) && s.in_session(id(301), &script.session));
        assert!(!s.in_session(id(300), &script.session) && s.in_session(id(300), &root.session));
        assert!(!s.in_session(id(400), &root.session) && !s.in_session(id(9_999), &root.session));
        let reborn = ProcId { pid: 201, start: 77 };
        assert!(s.exit(id(201)));
        let mut again = start_in(201, 101, CMD, "cmd.exe", None);
        again.start.id = reborn;
        one(s.start(again));
        assert!(!s.in_session(id(201), &root.session) && !s.in_session(reborn, &root.session));
        assert!(!s.members(&root.session).contains(&reborn));
    }

    /// What is read back of a containment is kept to a count of places, each cut.
    #[test]
    fn a_containment_is_kept_to_a_count_of_places_each_cut() {
        use crate::os::{Containment, Job};
        let c = Containment {
            job: Some(Job { id: 5, kill_on_close: true, no_breakaway: true }),
            restricted_token: true,
            covered_files: (0..MAX_COVERED + 30).map(|n| format!(r"C:\d{n}")).collect(),
            covered_keys: vec!["k".repeat(1 << 20)],
        };
        let read = Contained::read(&c);
        assert!(read.verified && read.job == Some(5));
        assert_eq!(read.files.len(), MAX_COVERED);
        assert_eq!(read.files[MAX_COVERED - 1], format!(r"C:\d{}", MAX_COVERED - 1));
        assert!(read.keys[0].len() > policy::win::path::MAX_INPUT && read.keys[0].len() <= policy::win::path::MAX_INPUT + 8);
    }

    /// Integrity and a process outside the job are noted against the session.
    #[test]
    fn integrity_and_escape_are_noted_against_the_session() {
        let mut s = seeded();
        let tag = s.open_launched(&launched(500), &spec(AgentKind::SelfTest), &None, Some(contained()), None).expect("opens");
        assert!(s.facts_of(&tag).expect("facts").integrity_unknown);
        let mut high = start_in(501, 500, CMD, "cmd.exe", None);
        high.start.integrity = Some(Integrity::High);
        one(s.start(high));
        assert!(s.facts_of(&tag).expect("facts").elevated);
        assert!(!s.escaped(id(502)) && s.escaped(id(500)));
        assert!(s.facts_of(&tag).expect("facts").escaped);
        // Another process's number says nothing of a session.
        assert!(!s.escaped(id(101)));
        s.integrity(id(500), Integrity::System);
        assert!(s.facts_of(&tag).expect("facts").elevated);
    }

    /// The seed puts each process in the session its ancestry gives, roots
    /// first, and a number given twice is counted.
    #[test]
    fn the_seed_places_a_running_session_and_counts_what_it_skips() {
        let mut s = Sessions::new();
        let mut rows = vec![row(305, 300, CMD, "cmd.exe"), row(300, 100, CLAUDE, "claude"), row(100, 4, r"C:\Windows\explorer.exe", ""), row(300, 100, CLAUDE, "claude")];
        rows[1].1 = claude();
        s.seed(rows);
        let tag = s.tag_of(id(300)).expect("the root is in its session");
        assert_eq!(s.tag_of(id(305)).map(|t| t.session), Some(tag.session.clone()));
        assert!(s.tag_of(id(100)).is_none());
        assert_eq!(s.facts_of(&tag).map(|f| f.origin), Some(Origin::Agent));
        assert_eq!(s.counts().seed_skipped, 1);
        assert_eq!(s.counts().unrecorded, 0);
    }
}
