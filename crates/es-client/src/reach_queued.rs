//! The late judge's reading of the forks and execs the handler has queued, held
//! against the real lineage tracker: over generated sequences of forks, execs
//! and exits, over every order of the handler's, the worker's and the judge's
//! steps for two forks and a message, and for the developer's own processes
//! whatever the table holds.

use lineage::{Exec, Matcher, RootRule, Tracker};
use model::{AgentKind, AgentTag, Answer, Mode, Outer, ProcessKey, ProcessToken, Verdict};
use policy::footholds::{Setting, Switches};
use policy::reach::Route;

use super::{Facts, Late, Lineage, Proc, edges, late_verdict, verdict};
use crate::cli::OtherProcess;

const ENFORCE: OtherProcess = OtherProcess { setting: Setting::Refused, read_port: Setting::Refused };
const FACTS: Facts = Facts { self_protection: true, after_loss: false };

fn token(pid: u32, version: u32) -> ProcessToken {
    ProcessToken::from_fields([501, 501, 20, 501, 20, pid, 100_000, version])
}

fn tracker() -> Tracker {
    Tracker::new(vec![
        RootRule { kind: AgentKind::ClaudeCode, matcher: Matcher::FileName("claude".into()) },
        RootRule { kind: AgentKind::Codex, matcher: Matcher::FileName("codex".into()) },
        RootRule { kind: AgentKind::InstallScript, matcher: Matcher::FileName("installer".into()) },
    ])
}

fn exec_event(image: ProcessToken, prior: ProcessToken, parent: Option<ProcessToken>, path: &'static str) -> Exec<'static> {
    Exec {
        token: image,
        prior_token: Some(prior),
        parent_token: parent,
        path,
        signing_id: None,
        team_id: None,
        npm_lifecycle_event: None,
        build_env: None,
        script: None,
        real_script: None,
        dyld_env: false,
        platform: false,
        file: None,
    }
}

/// A session rooted at 700, another agent's at 800, the developer's shell 650
/// under launchd: what the worker holds before anything is queued.
fn base() -> Tracker {
    let mut tr = tracker();
    tr.on_fork(token(650, 1), token(1, 1));
    tr.on_fork(token(700, 1), token(650, 1));
    tr.on_exec(&exec_event(token(700, 2), token(700, 1), Some(token(650, 1)), "/usr/local/bin/claude"));
    tr.on_fork(token(800, 1), token(650, 1));
    tr.on_exec(&exec_event(token(800, 2), token(800, 1), Some(token(650, 1)), "/usr/local/bin/codex"));
    tr
}

/// One message of the main lane that changes lineage.
#[derive(Clone, Copy, Debug)]
enum Ev {
    Fork { child: ProcessToken, parent: ProcessToken },
    Exec { auth: bool, image: ProcessToken, prior: ProcessToken, parent: Option<ProcessToken>, path: &'static str },
    Exit(ProcessKey),
}

impl Ev {
    /// What the worker does with it.
    fn apply(&self, tr: &mut Tracker) {
        match *self {
            Ev::Fork { child, parent } => {
                tr.on_fork(child, parent);
            }
            Ev::Exec { auth, image, prior, parent, path } => {
                let e = exec_event(image, prior, parent, path);
                if auth {
                    tr.on_auth_exec(&e);
                } else {
                    tr.on_exec(&e);
                }
            }
            Ev::Exit(key) => {
                tr.on_exit(key);
            }
        }
    }

    /// What the handler publishes of it.
    fn edge(&self) -> Option<edges::Edge> {
        match *self {
            Ev::Fork { child, parent } => Some(edges::Edge::Fork { child: child.key, forker: parent.key }),
            Ev::Exec { image, prior, parent, .. } => Some(edges::Edge::Exec { image: image.key, prior: prior.key, parent: parent.map(|p| p.key) }),
            Ev::Exit(_) => None,
        }
    }
}

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_add(1).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() >> 33) as usize % n
    }
}

#[derive(Clone, Copy, Debug)]
struct Live {
    token: ProcessToken,
    forker: ProcessKey,
    parent: Option<ProcessToken>,
}

/// The processes that run, as the kernel has them, and the events that made
/// them, drawn from a seed.
struct World {
    rng: Rng,
    next_gen: u32,
    forks_made: u32,
    forks_only: bool,
    live: Vec<Live>,
}

const PATHS: [&str; 4] = ["/bin/sh", "/usr/local/bin/claude", "/usr/local/bin/codex", "/usr/local/bin/installer"];

impl World {
    fn new(seed: u64, forks_only: bool) -> World {
        let (shell, root, other) = (token(650, 1), token(700, 2), token(800, 2));
        World {
            rng: Rng::new(seed),
            next_gen: 10,
            forks_made: 0,
            forks_only,
            live: vec![
                Live { token: shell, forker: token(1, 1).key, parent: Some(token(1, 1)) },
                Live { token: root, forker: shell.key, parent: Some(shell) },
                Live { token: other, forker: shell.key, parent: Some(shell) },
            ],
        }
    }

    fn events(&mut self) -> Vec<Ev> {
        match if self.forks_only { 0 } else { self.rng.below(10) } {
            0..=4 => self.fork(),
            5..=7 => self.exec(),
            8 => self.exit(),
            _ => {
                self.attach();
                Vec::new()
            }
        }
    }

    fn fork(&mut self) -> Vec<Ev> {
        let p = self.live[self.rng.below(self.live.len())];
        let pid = if self.forks_only { 101 + self.forks_made } else { 101 + self.rng.below(24) as u32 };
        if self.live.iter().any(|l| l.token.key.pid == pid) {
            return Vec::new();
        }
        self.forks_made += 1;
        self.next_gen += 1;
        let child = token(pid, self.next_gen);
        self.live.push(Live { token: child, forker: p.token.key, parent: Some(p.token) });
        vec![Ev::Fork { child, parent: p.token }]
    }

    fn exec(&mut self) -> Vec<Ev> {
        let i = self.rng.below(self.live.len());
        let x = self.live[i];
        self.next_gen += 1;
        let image = token(x.token.key.pid, self.next_gen);
        let path = PATHS[self.rng.below(PATHS.len())];
        self.live[i].token = image;
        for l in &mut self.live {
            if l.parent.is_some_and(|p| p.key == x.token.key) {
                l.parent = Some(image);
            }
        }
        let ev = |auth| Ev::Exec { auth, image, prior: x.token, parent: x.parent, path };
        if self.rng.below(2) == 0 { vec![ev(true), ev(false)] } else { vec![ev(false)] }
    }

    fn exit(&mut self) -> Vec<Ev> {
        if self.live.len() <= 3 {
            return Vec::new();
        }
        let x = self.live.remove(3 + self.rng.below(self.live.len() - 3));
        for l in &mut self.live {
            if l.parent.is_some_and(|p| p.key == x.token.key) {
                l.parent = Some(token(1, 1));
            }
        }
        vec![Ev::Exit(x.token.key)]
    }

    /// A trace attach: another process becomes a process's parent.
    fn attach(&mut self) {
        let (i, j) = (self.rng.below(self.live.len()), self.rng.below(self.live.len()));
        if i != j {
            self.live[i].parent = Some(self.live[j].token);
        }
    }

    /// Whether the parent a process names is the process that forked it, and
    /// still the image that did.
    fn forked(&self, x: &Live) -> bool {
        x.parent.is_some_and(|p| p.key == x.forker) && self.live.iter().any(|l| l.token.key == x.forker)
    }

    fn proc(&self, x: &Live) -> Proc {
        Proc { token: x.token, parent: x.parent, forked: self.forked(x) }
    }
}

/// What the generated runs showed, so that a test that finds nothing to check
/// is no test.
#[derive(Default, Debug)]
struct Seen {
    callers: usize,
    unrecorded: usize,
    placed: usize,
    exact: usize,
    enclosing: usize,
    closed: usize,
    refused: usize,
    /// Refused where the worker allows, for a target lineage has no record of.
    doubted: usize,
}

fn lineage<'a>(tr: &'a Tracker, table: &'a edges::Edges, floor: u64) -> Lineage<'a> {
    Lineage { tracker: Some(tr), sound: false, after_seed: true, edges: Some(edges::View::new(table, floor)) }
}

fn late_of(lineage: Lineage<'_>, route: Route, caller: Proc, target: Proc) -> Late {
    late_verdict(lineage, (ENFORCE, FACTS), &Switches::OFF, Mode::Enforce, route, caller, (target, || "/bin/cat".to_owned()))
}

fn worker_answer(truth: &Tracker, route: Route, caller: Proc, target: Proc) -> Answer {
    verdict(truth, (ENFORCE, FACTS), &Switches::OFF, Mode::Enforce, route, caller, (target, || "/bin/cat".to_owned())).sent
}

/// Every live process asks, at the point the worker has reached: where the
/// table places one lineage has not recorded, it is where the worker puts it
/// once it has applied everything published, or in a session around that one;
/// and a late answer is a refusal where the worker allows only for a session's
/// request for a process lineage has no record of, itself apart, which is
/// outside as far as anything shows.
fn judge(world: &World, (worker, truth): (&Tracker, &Tracker), (table, floor): (&edges::Edges, u64), seen: &mut Seen, context: &dyn Fn() -> String) {
    let targets: Vec<Live> = [0usize, 1, 2].iter().map(|&i| world.live[i]).collect();
    for x in &world.live {
        let key = x.token.key;
        seen.callers += 1;
        let recorded = worker.placed(key).is_some();
        let walked = if recorded { None } else { table.place(floor, key, |k| worker.placed(k)) };
        if !recorded {
            seen.unrecorded += 1;
        }
        if let Some(w) = &walked {
            seen.placed += 1;
            let t = truth.placed(key).flatten().unwrap_or_else(|| panic!("{}: {key:?} placed in {w:?} where the worker puts it in no session", context()));
            assert!(t.in_session(&w.session), "{}: {key:?} placed in {w:?}, the worker puts it in {t:?}", context());
            if t == *w {
                seen.exact += 1;
            } else {
                seen.enclosing += 1;
            }
        }
        // The table is read for a caller lineage has not recorded; of the rest, one in eight is asked.
        if recorded && !seen.callers.is_multiple_of(8) {
            continue;
        }
        let caller = world.proc(x);
        for target in targets.iter().chain([&world.live[world.live.len() - 1]]) {
            let target = world.proc(target);
            let late = late_of(lineage(worker, table, floor), Route::TaskPort, caller, target);
            if late == Late::Refused {
                seen.refused += 1;
                assert_ne!(target.token.key, key, "{}: {key:?} refused for itself", context());
                let worker_denies = worker_answer(truth, Route::TaskPort, caller, target) == Answer::Deny;
                let doubted = worker.placed(target.token.key).is_none();
                seen.doubted += usize::from(!worker_denies);
                assert!(worker_denies || doubted, "{}: {key:?} refused for {:?} where the worker allows, a target lineage has a record of", context(), target.token.key);
                let without = late_of(Lineage { edges: None, ..lineage(worker, table, floor) }, Route::TaskPort, caller, target);
                if without != Late::Refused {
                    seen.closed += 1;
                }
            }
        }
    }
}

/// Run `events` as a handler and a worker would, the worker applying them a
/// few at a time behind the handler and the count of what it has finished
/// lagging by one while it is between applying a message and counting it,
/// and ask at points along the way.
fn run(seed: u64, forks_only: bool, seen: &mut Seen) {
    let mut world = World::new(seed, forks_only);
    let (mut worker, mut truth) = (base(), base());
    let table = edges::Edges::small(1_024);
    let (mut applied, mut finished) = (0usize, 0u64);
    let mut all: Vec<Ev> = Vec::new();
    let steps = 4 + world.rng.below(10);
    let ask_at = [steps / 2, steps - 1];
    for step in 0..steps {
        for ev in world.events() {
            for _ in 0..world.rng.below(3) {
                if applied < all.len() {
                    all[applied].apply(&mut worker);
                    applied += 1;
                }
            }
            finished = finished.max(applied as u64 - u64::from(applied > 0 && world.rng.below(2) == 0));
            let seq = all.len() as u64;
            all.push(ev);
            ev.apply(&mut truth);
            if let Some(edge) = ev.edge() {
                table.publish(seq, finished, edge);
            }
        }
        if ask_at.contains(&step) {
            for _ in 0..world.rng.below(3) {
                if applied < all.len() {
                    all[applied].apply(&mut worker);
                    applied += 1;
                }
            }
            finished = finished.max(applied as u64 - u64::from(applied > 0 && world.rng.below(2) == 0));
            let context = || format!("seed {seed} forks_only {forks_only} applied {applied} finished {finished} events {all:?}");
            judge(&world, (&worker, &truth), (&table, finished), seen, &context);
            if forks_only {
                for x in &world.live {
                    if let (false, Some(Some(t))) = (worker.placed(x.token.key).is_some(), truth.placed(x.token.key)) {
                        assert_eq!(table.place(finished, x.token.key, |k| worker.placed(k)), Some(t), "{}: {:?} not placed where every fork is published", context(), x.token.key);
                    }
                }
            }
        }
    }
}

/// Over ten thousand generated sequences of forks, execs (as the request and
/// as the notice), exits, trace attaches and pids used again, each applied to
/// a real tracker with the worker some messages behind, the table places a
/// caller the worker has not recorded only where the worker puts it, or in a
/// session around that one, and a late answer refuses nothing the worker
/// allows but a session's request for a process lineage has no record of,
/// itself apart. Where every message is a fork the table places every caller the
/// worker will put in a session. A session is refused what it asks of a process
/// lineage has no record of, itself apart, as it is by the worker, though the
/// worker may place it later.
#[test]
fn over_generated_sequences_the_table_places_a_caller_as_the_worker_will_or_not_at_all() {
    let mut seen = Seen::default();
    for seed in 0..10_000 {
        run(seed, false, &mut seen);
    }
    let mut forks = Seen::default();
    for seed in 0..2_000 {
        run(seed, true, &mut forks);
    }
    println!("generated: {seen:?}, forks only: {forks:?}");
    assert!(seen.callers > 100_000 && seen.refused > 10_000 && seen.unrecorded > 10_000 && seen.placed > 8_000, "{seen:?}: too little was checked");
    assert!(seen.exact > 8_000 && seen.enclosing > 100, "{seen:?}: the table places no one exactly, or never inside a session around the worker's");
    assert!(seen.closed > 5_000, "{seen:?}: the table closed none of what a late answer let through");
    assert!(seen.doubted > 0, "{seen:?}: no session was refused for a target nothing places");
    assert!(forks.placed > 2_000 && forks.exact == forks.placed, "{forks:?}");
}

/// Every table lies the same way to a request from outside every session: a
/// caller whose true forker, or whose image's predecessor and parent, are
/// outside every session is never refused, whatever the table holds and
/// however it is read: in step with the worker or behind it, torn, full, or
/// holding another process's edge at its process id.
#[test]
fn the_developer_is_never_refused_by_a_late_answer_with_the_table_whatever_it_holds() {
    let shell = token(650, 1);
    let session = token(700, 2);
    let launchd = token(1, 1);
    let tracer = token(960, 7);
    let fork = |child: ProcessToken, forker: ProcessToken| edges::Edge::Fork { child: child.key, forker: forker.key };
    let exec = |image: ProcessToken, prior: ProcessToken, parent: Option<ProcessToken>| edges::Edge::Exec { image: image.key, prior: prior.key, parent: parent.map(|p| p.key) };
    // (the caller as the message names it, the table the handler left)
    let developers: Vec<(Proc, Vec<edges::Edge>)> = vec![
        // A fresh fork of the shell, and its child, both queued.
        (Proc { token: token(914, 1), parent: Some(shell), forked: true }, vec![fork(token(914, 1), shell)]),
        (Proc { token: token(915, 1), parent: Some(token(914, 1)), forked: true }, vec![fork(token(914, 1), shell), fork(token(915, 1), token(914, 1))]),
        // A trace attach: the message names a session's process, the edge the real forker.
        (Proc { token: token(916, 1), parent: Some(session), forked: false }, vec![fork(token(916, 1), shell)]),
        // A pid-reusing tracer named as the parent.
        (Proc { token: token(917, 1), parent: Some(tracer), forked: false }, vec![fork(token(917, 1), shell)]),
        // An orphan, the message naming launchd, and a process with no parent named.
        (Proc { token: token(918, 1), parent: Some(launchd), forked: false }, vec![fork(token(918, 1), shell)]),
        (Proc { token: token(919, 1), parent: None, forked: false }, vec![fork(token(919, 1), shell)]),
        // The shell's own new image, run by launchd or by no one.
        (Proc { token: token(650, 2), parent: Some(launchd), forked: true }, vec![exec(token(650, 2), shell, Some(launchd))]),
        (Proc { token: token(650, 3), parent: None, forked: false }, vec![exec(token(650, 3), shell, None)]),
        // A fork of that new image, and a fork of a fork of an exec'd image.
        (Proc { token: token(920, 1), parent: Some(token(650, 2)), forked: true }, vec![exec(token(650, 2), shell, Some(launchd)), fork(token(920, 1), token(650, 2))]),
        (Proc { token: token(921, 1), parent: Some(token(920, 1)), forked: true }, vec![exec(token(650, 2), shell, Some(launchd)), fork(token(920, 1), token(650, 2)), fork(token(921, 1), token(920, 1))]),
        // The developer's child that forked and then exec'd while its child waits.
        (Proc { token: token(922, 1), parent: Some(token(651, 2)), forked: true }, vec![fork(token(651, 1), shell), exec(token(651, 2), token(651, 1), Some(shell)), fork(token(922, 1), token(651, 1))]),
    ];
    let told = OtherProcess { setting: Setting::Told, read_port: Setting::Told };
    let mut asked = 0;
    // The worker has applied nothing the table holds; some of it; and has finished more
    // than the table's messages (every edge below the floor).
    for (caller, edges_of) in &developers {
        for floor in [0u64, 1, 2, 100] {
            for lie in ["none", "torn", "reused", "full"] {
                let table = edges::Edges::small(2_048);
                for (seq, e) in edges_of.iter().enumerate() {
                    table.publish(seq as u64, 0, *e);
                }
                match lie {
                    "torn" => table.tear_fork(caller.token.key.pid),
                    // Another process, a session's, takes the caller's process id.
                    "reused" => {
                        let (pid, next) = (caller.token.key.pid, caller.token.key.generation + 1_000);
                        table.publish(50, 0, fork(token(pid, next), session));
                        table.publish(51, 0, exec(token(pid, next + 1), token(pid, next), Some(session)));
                    }
                    "full" => (0..2_048u32).for_each(|pid| table.publish(60 + u64::from(pid), 0, fork(token(pid, 99), session))),
                    _ => {}
                }
                let tr = base();
                for route in [Route::TaskPort, Route::ReadPort, Route::Suspend] {
                    for mode in [Mode::Enforce, Mode::Observe] {
                        for settings in [ENFORCE, told, OtherProcess::default()] {
                            for target in [token(700, 2), token(710, 1), token(650, 1), token(800, 2), token(912, 1)] {
                                let target = Proc { token: target, parent: None, forked: false };
                                for after_seed in [true, false] {
                                    let l = Lineage { tracker: Some(&tr), sound: false, after_seed, edges: Some(edges::View::new(&table, floor)) };
                                    let late = late_verdict(l, (settings, FACTS), &Switches::OFF, mode, route, *caller, (target, || "/bin/cat".to_owned()));
                                    assert_ne!(late, Late::Refused, "{caller:?} {route:?} {mode:?} {target:?} floor {floor} table {lie}: the developer refused");
                                    let without = late_verdict(Lineage { edges: None, ..l }, (settings, FACTS), &Switches::OFF, mode, route, *caller, (target, || "/bin/cat".to_owned()));
                                    assert_eq!(late, without, "{caller:?} {route:?} {target:?} floor {floor} table {lie}: the table changed a developer's answer");
                                    asked += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(asked, developers.len() * 4 * 4 * 3 * 2 * 3 * 5 * 2);
}

/// Where lineage records a session around the one the worker will put a
/// caller in, as the table places it, no request is refused that the
/// worker's own allows, so long as the session around is not one that starts
/// others inside it (a remote login's, which the table does not give through
/// an exec).
#[test]
fn a_session_around_the_workers_own_permits_every_request_the_inner_one_does() {
    let tag = |kind, session: &str, outer: Option<(&str, AgentKind)>, outside: Option<AgentKind>| AgentTag {
        kind,
        session: session.to_owned(),
        root_token: token(1, 1),
        outer: outer.map(|(s, kind)| Outer { kind, session: s.to_owned(), outside }),
    };
    let agent = tag(AgentKind::ClaudeCode, "700.2", None, None);
    let script = tag(AgentKind::InstallScript, "720.2", Some(("700.2", AgentKind::ClaudeCode)), None);
    let other = tag(AgentKind::Codex, "800.2", None, None);
    let other_script = tag(AgentKind::BuildScript, "820.2", Some(("800.2", AgentKind::Codex)), None);
    let login = tag(AgentKind::Remote, "600.2", None, None);
    let in_login = tag(AgentKind::ClaudeCode, "610.2", Some(("600.2", AgentKind::Remote)), None);
    let script_in_login = tag(AgentKind::InstallScript, "620.2", Some(("610.2", AgentKind::ClaudeCode)), Some(AgentKind::Remote));
    let population = [None, Some(agent.clone()), Some(script.clone()), Some(other.clone()), Some(other_script.clone()), Some(login.clone()), Some(in_login.clone()), Some(script_in_login.clone())];
    let refused = |caller: &AgentTag, target: &Option<AgentTag>| {
        [Route::TaskPort, Route::ReadPort, Route::Suspend].into_iter().any(|r| policy::reach::decide(Some(caller), target.as_ref(), r).would == Verdict::Deny)
    };
    // The table gives the session a fork or an exec inherits, which is the
    // session around the one a root rule starts inside it.
    for (inner, around) in [(&script, &agent), (&other_script, &other), (&script_in_login, &in_login)] {
        for target in &population {
            if !refused(inner, target) {
                assert!(!refused(around, target), "{inner:?} may ask for {target:?} and the session around it, {around:?}, may not");
            }
        }
    }
    // A login is the one around which that fails: an agent started inside it
    // may ask for its own scripts, and the login may not.
    assert!(!refused(&in_login, &Some(script_in_login.clone())) && refused(&login, &Some(script_in_login)), "the pair the table does not give through an exec");
    assert!(login.kind.profile().roots_start_sessions && !agent.kind.profile().roots_start_sessions && !other.kind.profile().roots_start_sessions);
}

/// A step of the handler, of the worker or of the judge in the model of two
/// forks and a message: message 0 is a fork of 930 by the root, 1 a fork of
/// 931 by 930 (which then asks), 2 the request itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Step {
    /// The handler gives the message its number.
    Take(usize),
    /// The handler hands it to the queue.
    Offer(usize),
    /// The handler publishes its fork.
    Publish(usize),
    /// The worker applies it to lineage.
    Apply(usize),
    /// The worker counts it finished.
    Count(usize),
    /// The judge holds lineage and reads the count.
    Read,
    /// The judge walks, answering.
    Walk,
}

/// Every order of `actors`' steps, each actor's in its own order, that
/// `allowed` lets stand, up to the judge's walk: each is given to `visit`.
fn orders(actors: &[&[Step]], allowed: &dyn Fn(&[Step], Step) -> bool, visit: &mut dyn FnMut(&[Step])) {
    fn go(actors: &[&[Step]], at: &mut Vec<usize>, prefix: &mut Vec<Step>, allowed: &dyn Fn(&[Step], Step) -> bool, visit: &mut dyn FnMut(&[Step])) {
        for a in 0..actors.len() {
            let Some(&step) = actors[a].get(at[a]) else { continue };
            if !allowed(prefix, step) {
                continue;
            }
            prefix.push(step);
            at[a] += 1;
            if step == Step::Walk {
                visit(prefix);
            } else {
                go(actors, at, prefix, allowed, visit);
            }
            at[a] -= 1;
            prefix.pop();
        }
    }
    go(actors, &mut vec![0; actors.len()], &mut Vec::new(), allowed, visit);
}

/// What the run of one order left: the late answer, and what each message
/// had come to when the judge walked.
struct Outcome {
    late: Late,
    /// The same asked with the count as many as the worker had applied.
    exact: Late,
    /// The same asked of lineage alone, with no table.
    without: Late,
    applied: [bool; 2],
    published: [bool; 2],
    floor_at_publish: [u64; 2],
    /// Whether the first fork's entry was in the table when the second was published.
    first_there_for_second: bool,
}

/// Run `prefix` through the real tracker, the real table and the real judge,
/// with the first fork made by `root`. The count is of messages finished,
/// the message request's number is 2.
fn replay(prefix: &[Step], root: ProcessToken) -> Outcome {
    let (a, b) = (token(930, 1), token(931, 1));
    let events = [Ev::Fork { child: a, parent: root }, Ev::Fork { child: b, parent: a }];
    let mut tr = base();
    let table = edges::Edges::small(1_024);
    let (mut seq, mut taken, mut counted) = ([0u64; 3], 0u64, 0u64);
    let (mut applied, mut published, mut floor_at_publish) = ([false; 2], [false; 2], [0u64; 2]);
    let mut read = None;
    let mut out = None;
    let mut first_there_for_second = false;
    for step in prefix {
        match *step {
            Step::Take(i) => {
                seq[i] = taken;
                taken += 1;
            }
            Step::Offer(_) => {}
            Step::Publish(i) => {
                table.publish(seq[i], counted, events[i].edge().expect("a fork"));
                (published[i], floor_at_publish[i]) = (true, counted);
                if i == 1 {
                    first_there_for_second = published[0];
                }
            }
            Step::Apply(i) => {
                events[i].apply(&mut tr);
                applied[i] = true;
            }
            Step::Count(i) => counted = counted.max(seq[i] + 1),
            Step::Read => read = Some(counted),
            Step::Walk => {
                let floor = read.expect("read before the walk");
                let exact = applied.iter().filter(|a| **a).count() as u64;
                let caller = Proc { token: b, parent: Some(a), forked: true };
                let target = Proc { token: token(650, 1), parent: Some(token(1, 1)), forked: false };
                let ask = |floor: u64, with: bool| {
                    // The request is message 2: current once the count has reached it.
                    let l = Lineage { tracker: Some(&tr), sound: floor >= 2, after_seed: true, edges: with.then(|| edges::View::new(&table, floor)) };
                    late_of(l, Route::TaskPort, caller, target)
                };
                out = Some((ask(floor, true), ask(exact.max(floor), true), ask(floor, false)));
            }
        }
    }
    let (late, exact, without) = out.expect("walked");
    Outcome { late, exact, without, applied, published, floor_at_publish, first_there_for_second }
}

/// The order of the worker's steps the model gives: each message applied, then counted.
const WORKER: [Step; 4] = [Step::Apply(0), Step::Count(0), Step::Apply(1), Step::Count(1)];
const JUDGE: [Step; 2] = [Step::Read, Step::Walk];

/// What the judge refuses and what it does not, over every order of the
/// steps of the handler, the worker and the judge, for a session whose first
/// fork is made by a root in a session, and for one made by the developer's
/// shell. The judge refuses where each link of the chain is applied or
/// published; where neither it gives the answer it gives without the table;
/// it refuses nothing where the worker allows; and the count of finished
/// messages lagging the worker by one changes no answer.
fn check(multi: bool, seen: &mut (usize, usize, usize)) {
    let (handler, a_alone, b_alone): (Vec<Step>, Vec<Step>, Vec<Step>) = (
        vec![Step::Take(0), Step::Offer(0), Step::Publish(0), Step::Take(1), Step::Offer(1), Step::Publish(1), Step::Take(2), Step::Offer(2)],
        vec![Step::Take(0), Step::Offer(0), Step::Publish(0)],
        vec![Step::Take(1), Step::Offer(1), Step::Publish(1)],
    );
    let allowed = |prefix: &[Step], step: Step| {
        let has = |s: Step| prefix.contains(&s);
        match step {
            Step::Apply(i) => has(Step::Offer(i)) && !has(Step::Read),
            Step::Read => multi || has(Step::Offer(2)),
            Step::Take(1) => has(Step::Take(0)),
            _ => true,
        }
    };
    let actors: Vec<&[Step]> = if multi { vec![&a_alone, &b_alone, &WORKER, &JUDGE] } else { vec![&handler, &WORKER, &JUDGE] };
    for root in [token(700, 2), token(650, 1)] {
        let session = root == token(700, 2);
        orders(&actors, &allowed, &mut |prefix| {
            let o = replay(prefix, root);
            seen.0 += 1;
            assert_eq!(o.late, o.exact, "{prefix:?}: the count lagging by one changed the answer");
            if session {
                let by_table = o.published[1] && (o.applied[0] || (o.first_there_for_second && o.floor_at_publish[1] == 0));
                let expected = if o.applied[1] || o.applied[0] || by_table { Late::Refused } else { Late::Unjudged };
                assert_eq!(o.late, expected, "{prefix:?}: the second fork {:?}, the first {:?}", (o.applied[1], o.published[1]), (o.applied[0], o.published[0]));
                assert_eq!(o.without, if o.applied[1] || o.applied[0] { Late::Refused } else { Late::Unjudged }, "{prefix:?}: without the table, as lineage alone has it");
                seen.1 += usize::from(o.late == Late::Refused && o.without != Late::Refused);
            } else {
                assert_ne!(o.late, Late::Refused, "{prefix:?}: the developer's was refused");
                assert_eq!(o.late, o.without, "{prefix:?}: the table changed the developer's answer");
                seen.2 += 1;
            }
        });
    }
}

/// With one handler, whose steps for a message come one after another, and
/// with a handler for each message, which Endpoint Security may call from
/// several threads at once (unverified), every order of the steps gives the
/// answers claimed here.
#[test]
fn every_order_of_the_handlers_the_workers_and_the_judges_steps_gives_the_same_answer() {
    let (mut one, mut many) = ((0, 0, 0), (0, 0, 0));
    check(false, &mut one);
    check(true, &mut many);
    println!("one handler: {one:?}, a handler for each message: {many:?}");
    // A single handler publishes both forks before the request is queued, so
    // the table decides only where the worker has applied nothing: the held worker.
    assert_eq!(one, (692, 1, 346), "the orders run, those the table decided, and the developer's");
    assert_eq!(many, (5_394, 42, 2_697));
}
