//! Other volumes (R-036) on the open, change and move paths, asked after
//! every other rule has decided (the agent test, R-013 and R-014 among
//! them): a session's open of a file on a removable or shared volume, a
//! create, truncate or copy there, or a rename, link or clone that puts a file
//! there, outside its project and not on a volume the developer named as
//! their own, is told once per session and volume, and refused, with the
//! setting `refused`, for a write by code from outside. The volume that holds
//! a session's project is its own for that session. Only the first event of a
//! session on a volume is a decision with a rule, so a busy build on an
//! external disk does not fill the decision log, and it is counted as told
//! only once its answer has gone, so a late answer, which leaves no record,
//! does not spend it; a refusal is every time. Which volume a file is on is
//! the copies' table ([`Copies::other`]), which takes no lock where none is
//! mounted. A held message, which the late path answers, is let through: it
//! knows no volume kind.

use std::cell::RefCell;
use std::sync::Mutex;

use model::{AgentTag, EventKind, Record};
use policy::footholds::Setting;
use policy::volume::{self, Access};
use policy::Decision;

use super::copies::{Copies, Other};
use super::{lock, Ctx, Layers};

/// What the developer set: whether R-036 is off, told or refused, and the
/// volumes, by mount point, that are the developer's own.
pub(super) use crate::cli::Volumes as Settings;

/// The setting, and the one telling the layer has decided but not yet counted.
#[derive(Default)]
pub(super) struct State {
    settings: Settings,
    /// The session and the volume a told decision was made for, kept until
    /// the answer has gone ([`answered`]) and so counted as told.
    latch: Mutex<Option<(String, String)>>,
}

impl State {
    pub(super) fn new(settings: Settings) -> State {
        State { settings, latch: Mutex::new(None) }
    }
}

/// The start-up line on R-036: its setting, the volumes named as the
/// developer's own, and how many removable or shared volumes are mounted, if
/// the mount table could be read.
pub(super) fn line(settings: &Settings, mounted: Option<usize>) -> String {
    let own = settings.own.len();
    let now = mounted.map_or_else(|| "none known, the mount table could not be read".to_owned(), |n| n.to_string());
    match settings.setting {
        Setting::Off => "guardd: other volumes (R-036): off, so no access to a removable or shared volume is judged.".to_owned(),
        Setting::Told => format!(
            "guardd: other volumes (R-036): told once per session and volume, outside a session's project and the volume that holds it; {own} named as the developer's own; mounted now: {now}."
        ),
        Setting::Refused => format!(
            "guardd: other volumes (R-036): a write by code from outside refused, every other access told once per session and volume, outside a session's project and the volume that holds it; {own} named as the developer's own; mounted now: {now}."
        ),
    }
}

/// The decision `earlier`, with R-036's laid on top where no rule has made
/// one, for `agent`'s access to a file at `path`, a refusal also over the
/// telling of a slow bulk change (R-014): `other` finds the volume
/// the file is on, if it is a removable or shared one, `inside` whether the
/// path is in the session's project, or the volume holds it, and `told`
/// whether the session has been told of that volume already, given the
/// session and the volume's key. A told decision is returned for the first
/// event alone; the rest are as they were. Each is asked only when it can
/// matter.
pub(super) fn layer(
    earlier: (Decision, bool),
    agent: Option<&AgentTag>,
    access: Access,
    settings: &Settings,
    other: impl FnOnce() -> Option<Other>,
    inside: impl FnOnce(&AgentTag, &Other) -> bool,
    told: impl FnOnce(&str, &str) -> bool,
) -> (Decision, bool) {
    let slow = earlier.0 == policy::bulk::SLOWLY;
    let Some(tag) = agent.filter(|_| (earlier.0.rule.is_none() || slow) && settings.setting.on()) else {
        return earlier;
    };
    let Some(other) = other() else {
        return earlier;
    };
    if settings.own.iter().any(|m| policy::same_path(m, &other.point)) {
        return earlier;
    }
    let d = volume::decide(other.kind, access, inside(tag, &other), false, settings.setting, agent);
    match d.rule {
        None => earlier,
        Some(_) if d.would == model::Verdict::Deny => (d, true),
        Some(_) if slow => earlier,
        Some(_) if !told(&tag.session, &format!("volume:{}", other.point)) => (d, true),
        Some(_) => earlier,
    }
}

/// The project of `tag`'s session, or, for a session that runs inside
/// another, a script inside an agent or a CI step, the project of the session
/// it runs inside and never the folder the session itself was started in,
/// which the outer one chose: a CI step could otherwise start a script on a
/// removable disk and so make the disk the script's own.
fn project_paths(projects: &policy::persist::Projects, tag: &AgentTag) -> Vec<String> {
    let session = tag.outer.as_ref().map_or(tag.session.as_str(), |o| o.session.as_str());
    projects.of(session).map(str::to_owned).into_iter().collect()
}

/// Whether `path` is inside one of `projects`.
fn within(projects: &[String], path: &str) -> bool {
    projects.iter().any(|p| policy::same_path(p, path) || policy::is_within(p, path))
}

/// Whether one of `projects` is on the volume `other`, `volume_of` saying
/// which volume holds a folder: a local volume that holds the session's
/// project is the session's own. A shared one, a team's share, is not: only
/// the project's own folder on it is. Only the deepest volume that holds the
/// project counts, never one around it.
fn holds(projects: &[String], other: &Other, volume_of: impl Fn(&str) -> Option<Other>) -> bool {
    other.kind == volume::Kind::Removable && projects.iter().any(|p| volume_of(p).is_some_and(|v| policy::same_path(&v.point, &other.point)))
}

/// [`layer`] for a session's access to the file at `path` on the device
/// `dev`, as the handlers have it.
fn on_top(ctx: &Ctx, earlier: (Decision, bool), agent: Option<&AgentTag>, access: Access, dev: u64, path: &str) -> (Decision, bool) {
    layered(&ctx.layers, &ctx.copies, earlier, agent, access, dev, path)
}

/// [`layer`] with the daemon's own state: the volumes the copies' table knows,
/// the sessions' projects, and what each session has been told.
fn layered(layers: &Layers, copies: &Copies, earlier: (Decision, bool), agent: Option<&AgentTag>, access: Access, dev: u64, path: &str) -> (Decision, bool) {
    let state = &layers.volumes;
    let pending = RefCell::new(None);
    let out = layer(
        earlier,
        agent,
        access,
        &state.settings,
        // A synced folder's files are the developer's own to read.
        || copies.other(dev).or_else(|| volume::synced(path).filter(|_| access == Access::Write).map(|point| Other { kind: volume::Kind::Synced, point })),
        |tag, other| {
            let projects = project_paths(&lock(&layers.projects), tag);
            within(&projects, path) || holds(&projects, other, |p| copies.volume_of(p))
        },
        |session, volume| {
            let seen = lock(&layers.told).seen(session, volume);
            if !seen {
                *pending.borrow_mut() = Some((session.to_owned(), volume.to_owned()));
            }
            seen
        },
    );
    *lock(&state.latch) = pending.into_inner();
    out
}

/// Gives the answer to the event just decided, by `reply`, which says whether
/// it went in time, and settles the decision: returns whether the answer was
/// late. A told decision made for the event is counted, so that the session is
/// told of the volume once, only if the answer went in time; one that came late
/// leaves no record, so the session is told at its next event. Either way
/// nothing is left pending for the next event to count.
pub(super) fn answer(ctx: &Ctx, reply: impl FnOnce() -> bool) -> bool {
    answer_in(&ctx.layers, reply)
}

fn answer_in(layers: &Layers, reply: impl FnOnce() -> bool) -> bool {
    let late = !reply();
    settle(layers, late);
    late
}

fn settle(layers: &Layers, late: bool) {
    let pending = lock(&layers.volumes.latch).take();
    if let (false, Some((session, volume))) = (late, pending) {
        lock(&layers.told).first(&session, &volume);
    }
}

/// An open of the file at `path` on `dev`, for writing or reading.
pub(super) fn opened(ctx: &Ctx, earlier: (Decision, bool), agent: Option<&AgentTag>, dev: u64, path: &str, writes: bool) -> (Decision, bool) {
    on_top(ctx, earlier, agent, if writes { Access::Write } else { Access::Read }, dev, path)
}

/// What a change `event` does to a volume: a create, a truncate or a copy is a
/// write; a delete or a creation date set is not judged.
fn change_access(event: EventKind) -> Option<Access> {
    matches!(event, EventKind::AuthCreate | EventKind::AuthTruncate | EventKind::AuthCopyfile).then_some(Access::Write)
}

/// A change `event` at `path`, in a folder on `dev`.
pub(super) fn changed(ctx: &Ctx, earlier: (Decision, bool), agent: Option<&AgentTag>, event: EventKind, dev: u64, path: &str) -> (Decision, bool) {
    changed_in(&ctx.layers, &ctx.copies, earlier, agent, event, dev, path)
}

/// [`changed`] with the daemon's own state. An event that is not judged
/// decides nothing, so it leaves nothing pending, whatever an earlier event
/// left.
fn changed_in(layers: &Layers, copies: &Copies, earlier: (Decision, bool), agent: Option<&AgentTag>, event: EventKind, dev: u64, path: &str) -> (Decision, bool) {
    match change_access(event) {
        Some(access) => layered(layers, copies, earlier, agent, access, dev, path),
        None => {
            lock(&layers.volumes.latch).take();
            earlier
        }
    }
}

/// A rename, link, clone or exchange giving a file on `dev` the name
/// `destination`, which cannot leave its volume.
pub(super) fn moved(ctx: &Ctx, earlier: (Decision, bool), agent: Option<&AgentTag>, dev: u64, destination: &str) -> (Decision, bool) {
    on_top(ctx, earlier, agent, Access::Write, dev, destination)
}

/// An open's record, marked as one for writing where R-036 decided it.
pub(super) fn mark(rec: &mut Record, writes: bool) {
    if writes && rec.rule.as_deref() == Some(volume::RULE) {
        rec.args = vec![crate::record::WRITE.to_owned()];
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::cli::Volumes;
    use model::{AgentKind, ProcessToken, Verdict};

    const EVERY_KIND: [AgentKind; 17] = [
        AgentKind::ClaudeCode,
        AgentKind::Codex,
        AgentKind::GeminiCli,
        AgentKind::CopilotCli,
        AgentKind::OpenCode,
        AgentKind::CursorAgent,
        AgentKind::Aider,
        AgentKind::KiroCli,
        AgentKind::Cline,
        AgentKind::OpenClaw,
        AgentKind::InstallScript,
        AgentKind::BuildScript,
        AgentKind::SelfTest,
        AgentKind::CiStep,
        AgentKind::Remote,
        AgentKind::Content,
        AgentKind::Exposed,
    ];

    fn tag(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "800.2".into(), root_token: ProcessToken::for_test(800, 2), outer: None }
    }

    fn backup() -> Other {
        Other { kind: volume::Kind::Removable, point: "/Volumes/Backup".into() }
    }

    fn untold() -> (Decision, bool) {
        (Decision::ALLOW, true)
    }

    fn told(setting: Setting) -> Settings {
        Settings { setting, own: Vec::new() }
    }

    /// A first access to a removable or shared volume outside the project is
    /// told once per session and volume, for every class; the rest of the
    /// session's are as they were, so that nothing fills the decision log.
    #[test]
    fn a_session_is_told_once_per_volume_and_the_rest_are_as_they_were() {
        for kind in EVERY_KIND {
            let a = tag(kind);
            for access in [Access::Write, Access::Read] {
                for volume in [backup(), Other { kind: volume::Kind::Shared, point: "/Volumes/team".into() }] {
                    let asked: RefCell<Vec<(String, String)>> = RefCell::new(Vec::new());
                    let told = |s: &str, v: &str| {
                        let before = asked.borrow().iter().any(|(a, b)| a == s && b == v);
                        asked.borrow_mut().push((s.to_owned(), v.to_owned()));
                        before
                    };
                    let run = || layer(untold(), Some(&a), access, &Settings::default(), || Some(volume.clone()), |_, _| false, told);
                    let (d, tell) = run();
                    assert_eq!((d.would, d.rule, tell), (Verdict::Log, Some("R-036"), true), "{kind:?} {access:?}");
                    for _ in 0..3 {
                        assert_eq!(run(), untold(), "{kind:?}: after the first");
                    }
                    let seen = asked.borrow();
                    assert!(seen.iter().all(|(s, v)| s == "800.2" && v == &format!("volume:{}", volume.point)), "{seen:?}");
                }
            }
        }
    }

    /// Another volume is another telling; another session is too.
    #[test]
    fn each_session_and_each_volume_is_told_of_once() {
        let mut told_of: Vec<(String, String)> = Vec::new();
        let mut ask = |session: &str, point: &str| {
            let mut a = tag(AgentKind::ClaudeCode);
            a.session = session.into();
            let other = Other { kind: volume::Kind::Removable, point: point.into() };
            layer(
                untold(),
                Some(&a),
                Access::Write,
                &Settings::default(),
                || Some(other),
                |_, _| false,
                |s, v| {
                    let key = (s.to_owned(), v.to_owned());
                    let before = told_of.contains(&key);
                    told_of.push(key);
                    before
                },
            )
            .0
            .rule
            .is_some()
        };
        assert!(ask("1.1", "/Volumes/A") && !ask("1.1", "/Volumes/A"));
        assert!(ask("1.1", "/Volumes/B"), "another volume");
        assert!(ask("2.1", "/Volumes/A"), "another session");
    }

    /// The project's own files, an own volume, the setting off, and a volume
    /// that is none of these, are nothing; so is no session; and no question
    /// is asked where its answer cannot matter.
    #[test]
    fn nothing_is_told_inside_the_project_on_an_own_volume_or_with_the_setting_off() {
        let a = tag(AgentKind::ClaudeCode);
        let never = |_: &str, _: &str| -> bool { panic!("told of nothing") };
        assert_eq!(layer(untold(), Some(&a), Access::Write, &Settings::default(), || Some(backup()), |_, _| true, never), untold(), "in the project, or on the volume that holds it");
        let own = Settings { setting: Setting::Told, own: vec!["/volumes/BACKUP/".into()] };
        assert_eq!(layer(untold(), Some(&a), Access::Write, &own, || Some(backup()), |_, _| false, never), untold(), "an own volume");
        for setting in [Setting::Told, Setting::Refused] {
            assert_eq!(layer(untold(), Some(&a), Access::Write, &Settings { setting, own: vec!["/Volumes/Backup".into()] }, || Some(backup()), |_, _| false, never), untold());
        }
        assert_eq!(layer(untold(), Some(&a), Access::Write, &told(Setting::Off), || Some(backup()), |_, _| false, never), untold(), "off");
        assert_eq!(layer(untold(), Some(&a), Access::Write, &Settings::default(), || None, |_, _| false, never), untold(), "no such volume");
        for kind in [volume::Kind::Internal, volume::Kind::Image, volume::Kind::Pseudo] {
            let other = Other { kind, point: "/x".into() };
            assert_eq!(layer(untold(), Some(&a), Access::Write, &Settings::default(), || Some(other), |_, _| false, never), untold(), "{kind:?}");
        }
        // The developer: no volume is looked up, nothing asked.
        let nothing = || -> Option<Other> { panic!("a volume looked up for the developer") };
        assert_eq!(layer(untold(), None, Access::Write, &Settings::default(), nothing, |_, _| panic!(), never), untold());
        // Another rule's decision stands, and nothing is looked up for it.
        for earlier in [
            (Decision { would: Verdict::Deny, rule: Some("R-013"), reason: "x" }, true),
            (Decision { would: Verdict::Log, rule: Some("R-014"), reason: "x" }, false),
        ] {
            assert_eq!(layer(earlier, Some(&a), Access::Write, &Settings::default(), nothing, |_, _| panic!(), never), earlier);
        }
    }

    /// With the setting `refused` a write by code from outside is refused
    /// every time, and no one else's, nor a read: those are told once. Told
    /// is the default, and never refuses.
    #[test]
    fn refused_refuses_a_scripts_write_every_time() {
        let refused = told(Setting::Refused);
        for kind in EVERY_KIND {
            let a = tag(kind);
            let script = a.profile().volume_refused;
            for _ in 0..3 {
                let (d, tell) = layer(untold(), Some(&a), Access::Write, &refused, || Some(backup()), |_, _| false, |_, _| true);
                if script {
                    assert_eq!((d.would, d.rule, tell), (Verdict::Deny, Some("R-036"), true), "{kind:?}");
                } else {
                    assert_eq!(d, Decision::ALLOW, "{kind:?}: told once, so nothing now");
                }
            }
            let (read, _) = layer(untold(), Some(&a), Access::Read, &refused, || Some(backup()), |_, _| false, |_, _| false);
            assert_eq!(read.would, Verdict::Log, "{kind:?}: a read is only told");
            let (d, _) = layer(untold(), Some(&a), Access::Write, &Settings::default(), || Some(backup()), |_, _| false, |_, _| false);
            assert_eq!(d.would, Verdict::Log, "{kind:?}: told by default");
        }
    }

    /// No decision is less strict than the one before it, for any class,
    /// access and setting, and the developer's is what it was.
    #[test]
    fn it_never_softens_a_decision() {
        let rank = |v: Verdict| match v {
            Verdict::Allow => 0,
            Verdict::Log => 1,
            Verdict::Deny => 2,
        };
        let earlier = [
            Decision::ALLOW,
            Decision { would: Verdict::Log, rule: None, reason: "exec inside an agent session" },
            Decision { would: Verdict::Deny, rule: Some("R-013"), reason: "x" },
        ];
        for kind in EVERY_KIND {
            for setting in [Setting::Off, Setting::Told, Setting::Refused] {
                for access in [Access::Read, Access::Write] {
                    for e in earlier {
                        let got = layer((e, true), Some(&tag(kind)), access, &told(setting), || Some(backup()), |_, _| false, |_, _| false);
                        assert!(rank(got.0.would) >= rank(e.would), "{kind:?} {setting:?} {access:?} {e:?}");
                        assert_eq!(layer((e, true), None, access, &told(setting), || Some(backup()), |_, _| false, |_, _| false), (e, true));
                    }
                }
            }
        }
    }

    /// The start-up line says the setting, how many volumes are the
    /// developer's own, and how many are mounted.
    #[test]
    fn the_start_up_line_says_the_setting_and_the_volumes() {
        let own = |setting, n: usize| Volumes { setting, own: (0..n).map(|i| format!("/Volumes/v{i}")).collect() };
        let told = line(&own(Setting::Told, 2), Some(3));
        assert!(told.contains("told once per session and volume") && told.contains("2 named") && told.contains("mounted now: 3"), "{told}");
        let refused = line(&own(Setting::Refused, 0), Some(0));
        assert!(refused.contains("code from outside refused") && refused.contains("0 named") && refused.contains("mounted now: 0"), "{refused}");
        assert!(line(&own(Setting::Off, 5), Some(1)).contains("off, so no access"));
        assert!(line(&Settings::default(), None).contains("could not be read"));
        assert_eq!(Settings::default().setting, Setting::Told);
    }

    /// A create, a truncate and a copy write to a volume; a delete, a creation
    /// date set, an open and a move are not changes of this kind.
    #[test]
    fn only_a_create_a_truncate_or_a_copy_is_a_write_by_a_change() {
        for (event, want) in [
            (EventKind::AuthCreate, Some(Access::Write)),
            (EventKind::AuthTruncate, Some(Access::Write)),
            (EventKind::AuthCopyfile, Some(Access::Write)),
            (EventKind::AuthUnlink, None),
            (EventKind::AuthSetattrlist, None),
            (EventKind::AuthOpen, None),
            (EventKind::AuthRename, None),
            (EventKind::AuthLink, None),
        ] {
            assert_eq!(change_access(event), want, "{event:?}");
        }
    }

    /// The answer is given first and settled after, and what settling does
    /// turns on whether the reply was late: a reply that went counts a told
    /// decision, once; one that came late counts nothing and leaves nothing
    /// pending; and what the handler is told is the answer's own.
    #[test]
    fn an_answer_is_settled_by_whether_its_reply_went_in_time() {
        let (layers, copies, agent) = shared();
        let read = || layered(&layers, &copies, untold(), Some(&agent), Access::Read, 11, "/Volumes/team/x");
        let order = RefCell::new(Vec::new());
        // A late reply: the watchdog had answered, so the reply returns false.
        assert_eq!(read().0.rule, Some("R-036"));
        let late = answer_in(&layers, || {
            order.borrow_mut().push("reply");
            assert!(lock(&layers.volumes.latch).is_some(), "settled after the reply, not before");
            false
        });
        assert!(late && lock(&layers.volumes.latch).is_none());
        assert_eq!(read().0.rule, Some("R-036"), "a late answer counted nothing");
        // A reply that went in time counts it, and the handler is told it was not late.
        let late = answer_in(&layers, || true);
        assert!(!late);
        assert_eq!(read(), untold(), "counted once the answer went");
        assert_eq!(order.into_inner(), ["reply"]);
    }

    /// A write into a folder a service copies off the Mac, from its own disk,
    /// is told once for the folder; a read, the project's own files there and
    /// one the developer named as their own are not.
    #[test]
    fn a_write_into_a_synced_folder_is_told_once() {
        use super::super::copies::tests_support::{mount_at, source, INTERNAL};
        let layers_for = |volumes: &str| {
            Layers::new(&crate::cli::from_json(&format!(r#"{{"version": 1, "mode": "enforce", "log": "/Library/Logs/Guard/decisions.jsonl", "roots": ["install_script:npm"], "quiet": true, "volumes": {volumes}}}"#)).unwrap())
        };
        let copies = Copies::from_table(Some(&[(mount_at("/", 1, true), source("apfs", INTERNAL))]));
        let agent = tag(AgentKind::ClaudeCode);
        let ask = |layers: &Layers, agent: Option<&AgentTag>, access, path: &str| {
            let out = layered(layers, &copies, untold(), agent, access, 1, path);
            settle(layers, false);
            out
        };
        let told = layers_for(r#"{"setting": "told"}"#);
        lock(&told.projects).note(&agent.session, "/Users/e2/Dropbox/app", std::time::SystemTime::now());
        assert_eq!(ask(&told, Some(&agent), Access::Read, "/Users/e2/Dropbox/x"), untold(), "a read");
        assert_eq!(ask(&told, Some(&agent), Access::Write, "/Users/e2/Dropbox/app/x"), untold(), "the project");
        assert_eq!(ask(&told, None, Access::Write, "/Users/e2/Dropbox/x"), untold(), "the developer's");
        let (d, tell) = ask(&told, Some(&agent), Access::Write, "/Users/e2/Dropbox/x");
        assert_eq!((d.would, d.rule, tell), (Verdict::Log, Some("R-036"), true));
        assert_eq!(ask(&told, Some(&agent), Access::Write, "/Users/e2/dropbox/y"), untold(), "told already");
        assert!(ask(&told, Some(&agent), Access::Write, "/Users/e2/Library/Mobile Documents/com~apple~CloudDocs/x").1, "another folder");
        let script = tag(AgentKind::InstallScript);
        let refused = layers_for(r#"{"setting": "refused"}"#);
        assert_eq!(ask(&refused, Some(&script), Access::Write, "/Users/e2/Dropbox/x").0.would, Verdict::Deny);
        let own = layers_for(r#"{"setting": "refused", "own": ["/Users/e2/Dropbox"]}"#);
        assert_eq!(ask(&own, Some(&script), Access::Write, "/Users/e2/Dropbox/x"), untold());
    }

    /// The nested session's project is its outer's: a script started on a
    /// removable disk by a CI step or an agent does not make the disk, or the
    /// folder it started in, its own; and a session that is no one's inner has
    /// its own project.
    #[test]
    fn a_nested_sessions_project_is_the_outer_sessions_and_never_its_own() {
        use super::super::copies::tests_support::{mount_at, source, EXTERNAL, INTERNAL};
        let config = crate::cli::from_json(r#"{"version": 1, "mode": "enforce", "log": "/Library/Logs/Guard/decisions.jsonl", "roots": ["install_script:npm"], "quiet": true, "volumes": {"setting": "refused"}}"#).unwrap();
        let layers = Layers::new(&config);
        let copies = Copies::from_table(Some(&[(mount_at("/", 1, true), source("apfs", INTERNAL)), (mount_at("/Volumes/USB", 10, true), source("apfs", EXTERNAL))]));
        let now = std::time::SystemTime::now();
        lock(&layers.projects).note("700.2", "/Users/e2/work", now);
        lock(&layers.projects).note("900.5", "/Volumes/USB/x", now);
        let outer = model::Outer { kind: AgentKind::CiStep, session: "700.2".into(), outside: None };
        let nested = AgentTag { kind: AgentKind::BuildScript, session: "900.5".into(), outer: Some(outer), ..tag(AgentKind::BuildScript) };
        let write = |agent: &AgentTag, path: &str| layered(&layers, &copies, untold(), Some(agent), Access::Write, 10, path);
        assert_eq!(project_paths(&lock(&layers.projects), &nested), ["/Users/e2/work"], "the outer session's, and none of its own");
        for path in ["/Volumes/USB/y", "/Volumes/USB/x/target/z"] {
            let (d, _) = write(&nested, path);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-036")), "{path}: a script the outer session started on a disk owns neither it nor the folder");
        }
        // The same session, as the root of its own, owns the folder and the disk.
        let root = AgentTag { outer: None, ..nested.clone() };
        assert_eq!(write(&root, "/Volumes/USB/y"), untold());
        assert_eq!(project_paths(&lock(&layers.projects), &root), ["/Volumes/USB/x"]);
    }

    /// Where the outer session's project is not known to Guard, an agent
    /// started in the home folder, which is no project, before a restart of the
    /// daemon, or after the project was evicted, no volume is its nested
    /// script's own, and the script's own folder is no project: its write to the
    /// volume that folder is on is refused under `refused` and told under
    /// `told`, and naming the volume as the developer's own clears it. The
    /// developer's own writes are nothing either way.
    #[test]
    fn a_nested_script_whose_outer_project_is_unknown_owns_no_volume() {
        use super::super::copies::tests_support::{mount_at, source, EXTERNAL, INTERNAL};
        let layers_for = |volumes: &str| {
            let config = crate::cli::from_json(&format!(r#"{{"version": 1, "mode": "enforce", "log": "/Library/Logs/Guard/decisions.jsonl", "roots": ["install_script:npm"], "quiet": true, "volumes": {volumes}}}"#)).unwrap();
            let layers = Layers::new(&config);
            lock(&layers.projects).note("900.5", "/Volumes/USB/proj", std::time::SystemTime::now());
            layers
        };
        let copies = Copies::from_table(Some(&[(mount_at("/", 1, true), source("apfs", INTERNAL)), (mount_at("/Volumes/USB", 10, true), source("apfs", EXTERNAL))]));
        let outer = model::Outer { kind: AgentKind::ClaudeCode, session: "700.2".into(), outside: None };
        let script = AgentTag { kind: AgentKind::BuildScript, session: "900.5".into(), outer: Some(outer), ..tag(AgentKind::BuildScript) };
        let write = |layers: &Layers, agent: Option<&AgentTag>| layered(layers, &copies, untold(), agent, Access::Write, 10, "/Volumes/USB/proj/target/x");
        let refused = layers_for(r#"{"setting": "refused"}"#);
        let (d, tell) = write(&refused, Some(&script));
        assert_eq!((d.would, d.rule, tell), (Verdict::Deny, Some("R-036"), true), "refused under the setting that refuses a script's write");
        let told = layers_for(r#"{"setting": "told"}"#);
        let (d, tell) = write(&told, Some(&script));
        assert_eq!((d.would, d.rule, tell), (Verdict::Log, Some("R-036"), true), "told under the default");
        let named = layers_for(r#"{"setting": "refused", "own": ["/Volumes/USB"]}"#);
        assert_eq!(write(&named, Some(&script)), untold(), "the volume named as the developer's own");
        assert_eq!(write(&refused, None), untold(), "the developer's own write");
        // Once the outer session's project is known, the script's write inside it is nothing.
        lock(&refused.projects).note("700.2", "/Volumes/USB/proj", std::time::SystemTime::now());
        assert_eq!(write(&refused, Some(&script)), untold(), "the outer session's project, on its volume");
    }

    /// A project is the folder its session started in, and a script inside an
    /// agent's session works in the agent's too.
    #[test]
    fn the_project_of_the_session_or_of_the_one_it_runs_inside_is_inside() {
        let mut projects = policy::persist::Projects::default();
        let now = std::time::SystemTime::now();
        projects.note("800.2", "/Volumes/Backup/work/app", now);
        projects.note("700.2", "/Volumes/Backup/work/other", now);
        let inside = |tag: &AgentTag, path: &str| within(&project_paths(&projects, tag), path);
        let agent = tag(AgentKind::ClaudeCode);
        assert!(inside(&agent, "/Volumes/Backup/work/app/src/main.rs"));
        assert!(inside(&agent, "/volumes/backup/WORK/app"));
        assert!(!inside(&agent, "/Volumes/Backup/work/other/x"));
        assert!(!inside(&agent, "/Volumes/Backup/work/application/x"));
        let script = AgentTag {
            kind: AgentKind::InstallScript,
            session: "900.2".into(),
            outer: Some(model::Outer { kind: AgentKind::ClaudeCode, session: "700.2".into(), outside: None }),
            ..tag(AgentKind::InstallScript)
        };
        assert_eq!(project_paths(&projects, &script), ["/Volumes/Backup/work/other"], "the session it runs inside, and none of its own");
        assert!(inside(&script, "/Volumes/Backup/work/other/x"), "the session it runs inside");
        assert!(!inside(&script, "/Volumes/Backup/work/app/x"));
        assert!(project_paths(&projects, &tag(AgentKind::Codex)).len() == 1 && project_paths(&projects, &AgentTag { session: "1.1".into(), ..tag(AgentKind::Codex) }).is_empty());
    }

    /// A local volume that holds the session's project is its own for that
    /// session: a build script's write to a target folder on the project's
    /// volume is nothing, and to another removable volume it is told, or
    /// refused. A share that holds it is not: only the project's folder is.
    #[test]
    fn the_volume_that_holds_the_project_is_the_sessions_own() {
        let ssd = Other { kind: volume::Kind::Removable, point: "/Volumes/My Disk".into() };
        let team = Other { kind: volume::Kind::Shared, point: "/Volumes/team".into() };
        let volume_of = |p: &str| [ssd.clone(), team.clone()].into_iter().find(|o| policy::is_within(&o.point, p) || policy::same_path(&o.point, p));
        let on_ssd = vec!["/Volumes/My Disk/work/app".to_owned()];
        assert!(holds(&on_ssd, &ssd, volume_of) && !holds(&on_ssd, &team, volume_of));
        let on_team = vec!["/Volumes/team/project".to_owned()];
        assert!(!holds(&on_team, &team, volume_of), "a share is not the project's own, only its folder is");
        assert!(!holds(&["/Users/e2/work".to_owned()], &ssd, volume_of), "a project on the internal disk holds no other volume");
        assert!(!holds(&[], &ssd, volume_of));
        assert!(holds(&["/Users/e2/work".to_owned(), "/volumes/MY DISK/x".to_owned()], &ssd, volume_of), "either session's project");
        // Through the layer, for each class and each setting.
        for kind in EVERY_KIND {
            let a = tag(kind);
            for setting in [Setting::Told, Setting::Refused] {
                for access in [Access::Write, Access::Read] {
                    let there = layer(untold(), Some(&a), access, &told(setting), || Some(ssd.clone()), |_, other| holds(&on_ssd, other, volume_of), |_, _| panic!("nothing told"));
                    assert_eq!(there, untold(), "{kind:?} {setting:?} {access:?}: the project's own volume");
                    let elsewhere = layer(untold(), Some(&a), access, &told(setting), || Some(team.clone()), |_, other| holds(&on_ssd, other, volume_of), |_, _| false);
                    assert_eq!(elsewhere.0.rule, Some("R-036"), "{kind:?} {setting:?} {access:?}: another volume");
                    let refused = setting == Setting::Refused && access == Access::Write && a.profile().volume_refused;
                    assert_eq!(elsewhere.0.would == Verdict::Deny, refused, "{kind:?} {setting:?} {access:?}");
                }
            }
        }
    }

    /// An open's record says it was for writing only where R-036 decided it.
    #[test]
    fn an_open_is_marked_a_write_only_where_this_rule_decided_it() {
        let base = || {
            let mut r = test_record();
            r.rule = Some("R-036".into());
            r
        };
        let mut r = base();
        mark(&mut r, true);
        assert_eq!(r.args, [crate::record::WRITE]);
        let mut r = base();
        mark(&mut r, false);
        assert!(r.args.is_empty());
        let mut r = base();
        r.rule = Some("R-013".into());
        mark(&mut r, true);
        assert!(r.args.is_empty());
        let mut r = base();
        r.rule = None;
        mark(&mut r, true);
        assert!(r.args.is_empty());
    }

    fn test_record() -> Record {
        let seen = crate::record::SeenOpen {
            msg_version: 8,
            actor: crate::record::process_info(ProcessToken::for_test(500, 1), "/bin/cat".into(), None, None),
            path: "/Volumes/Backup/x".into(),
            alias_of: None,
            parent_token: None,
            responsible_token: None,
        };
        let outcome = crate::record::Outcome { agent: None, would: Verdict::Allow, sent: model::Answer::Allow, rule: None, guard: None, latency_us: 1 };
        let stamp = crate::record::Stamp { run: "r", mode: model::Mode::Enforce, seq: 1, ts: "2026-01-01T00:00:00Z".into(), mach_time: None };
        crate::record::build_open(stamp, seen, outcome)
    }

    /// The layer is asked where each access is decided, after the rules that
    /// decide before it, with the arguments it needs, counted as told once the
    /// answer has gone, and never on the late path, which knows no volume.
    /// Each handler needs Endpoint Security, so this reads the code, and fails
    /// if a function it names is not there.
    #[test]
    fn the_layer_is_asked_after_the_other_rules_and_not_on_the_late_path() {
        let es = include_str!("es.rs");
        let body = |source: &'static str, head: &str| -> &'static str {
            let start = source.find(head).unwrap_or_else(|| panic!("no {head}"));
            &source[start..start + source[start..].find("\n}\n").unwrap_or_else(|| panic!("no end of {head}"))]
        };
        let open = body(es, "fn on_open(");
        assert!(open.find("others::opened(ctx, (decision, tell), agent.as_ref(), dev, &path, writes)").expect("on_open asks") > open.find("bulk(&ctx.layers").expect("bulk"), "after R-013 and R-014");
        assert!(open.contains("others::mark(&mut rec, writes);"));
        assert!(open.contains("let late = others::answer(ctx, || reply_open(ctx, client, msg, sent));"), "on_open gives its answer through the layer, which says whether it was late");
        let change = body(es, "fn on_change(");
        assert!(change.find("others::changed(ctx, counted, Some(tag), event, volume, &path)").expect("on_change asks") > change.find("marker_bulk(").expect("marker_bulk"), "after R-014");
        assert!(change.contains("let late = others::answer(ctx, || reply_auth(ctx, client, msg, sent));"), "on_change likewise");
        let moves = body(es, "fn on_move(");
        assert!(moves.find("others::moved(ctx, (decision, tell), agent.as_ref(), dev, &destination)").expect("on_move asks") > moves.find("marker_bulk(").expect("marker_bulk"), "after R-014");
        assert!(moves.contains("let late = others::answer(ctx, || reply_auth(ctx, client, msg, sent));"), "on_move likewise");
        // The late path's own functions, each of which must exist.
        let tamper = include_str!("tamper.rs");
        for (source, head) in [
            (es, "fn late_exec_refused("),
            (es, "fn late_refused("),
            (es, "fn late_verdict("),
            (es, "fn late_file_refused("),
            (es, "fn late_move_refused("),
            (tamper, "pub(super) fn late_refused("),
            (tamper, "fn late_verdict<"),
            (tamper, "fn late_decision<"),
        ] {
            assert!(!body(source, head).contains("others::"), "{head}");
        }
        assert!(!tamper.contains("others::"), "the self-protection client never asks");
    }

    /// A told decision is counted once its answer has gone, not before: an
    /// answer that came late is not counted, so the session is told of the
    /// volume at its next event, and one that went is counted once.
    #[test]
    fn a_told_decision_is_counted_only_after_its_answer_has_gone() {
        let mut told = policy::persist::Told::default();
        let a = tag(AgentKind::ClaudeCode);
        let latch: RefCell<Option<(String, String)>> = RefCell::new(None);
        let event = |told: &Told| {
            *latch.borrow_mut() = None;
            let out = layer(untold(), Some(&a), Access::Write, &Settings::default(), || Some(backup()), |_, _| false, |s, v| {
                let seen = told.seen(s, v);
                if !seen {
                    *latch.borrow_mut() = Some((s.to_owned(), v.to_owned()));
                }
                seen
            });
            out.0.rule.is_some()
        };
        use policy::persist::Told;
        // The answer was late: nothing counted, and the next event is told.
        assert!(event(&told));
        assert!(event(&told), "the first was not counted");
        // The answer went: counted, and the rest are as they were.
        assert!(event(&told));
        let (s, v) = latch.borrow_mut().take().expect("the key");
        assert!(told.first(&s, &v));
        assert!(!event(&told) && latch.borrow().is_none());
        assert!(!told.seen("other", &v) && told.seen(&s, &v));
    }

    /// The daemon's own state, with a share mounted and a session that has not
    /// been told of it: the layers, the table and the session's tag.
    fn shared() -> (Layers, Copies, AgentTag) {
        use super::super::copies::tests_support::{mount_at, source, INTERNAL};
        let config = crate::cli::from_json(r#"{"version": 1, "mode": "enforce", "log": "/Library/Logs/Guard/decisions.jsonl", "roots": ["install_script:npm"], "quiet": true, "volumes": {"setting": "told"}}"#).unwrap();
        let copies = Copies::from_table(Some(&[(mount_at("/", 1, true), source("apfs", INTERNAL)), (mount_at("/Volumes/team", 11, false), source("smbfs", 0))]));
        (Layers::new(&config), copies, tag(AgentKind::ClaudeCode))
    }

    /// An answer that came late counts nothing, and leaves nothing pending: an
    /// event of another kind, answered in time, does not count the volume the
    /// late one was told of, so the session is told at its next event; and one
    /// that went in time is counted, once.
    #[test]
    fn a_late_answer_leaves_nothing_pending_for_a_later_event_to_count() {
        let (layers, copies, agent) = shared();
        let read = || layered(&layers, &copies, untold(), Some(&agent), Access::Read, 11, "/Volumes/team/x");
        let unlink = || changed_in(&layers, &copies, untold(), Some(&agent), EventKind::AuthUnlink, 11, "/Volumes/team/x");
        assert_eq!(read().0.rule, Some("R-036"), "told");
        settle(&layers, true);
        assert!(lock(&layers.volumes.latch).is_none(), "a late answer leaves nothing pending");
        assert_eq!(unlink(), untold(), "an unlink is not judged");
        settle(&layers, false);
        assert_eq!(read().0.rule, Some("R-036"), "the late answer counted nothing, so the session is told again");
        settle(&layers, false);
        assert_eq!(read(), untold(), "an answer in time counts it");
        settle(&layers, false);
        assert_eq!(read(), untold(), "and nothing more is counted");
    }

    /// The one change that tells of a slow bulk change is still refused where
    /// this rule refuses it, and where it only tells, stays R-014's and
    /// leaves the volume untold.
    #[test]
    fn a_slow_bulk_changes_telling_never_lets_a_refused_write_through() {
        let stick = || Some(Other { kind: volume::Kind::Removable, point: "/Volumes/STICK".into() });
        let slow = (policy::bulk::SLOWLY, true);
        let refused = Settings { setting: Setting::Refused, ..Settings::default() };
        let d = layer(slow, Some(&tag(AgentKind::InstallScript)), Access::Write, &refused, stick, |_, _| false, |_, _| panic!()).0;
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some(volume::RULE)));
        let told = layer(slow, Some(&tag(AgentKind::ClaudeCode)), Access::Write, &Settings::default(), stick, |_, _| false, |_, _| panic!());
        assert_eq!(told, slow);
    }

    /// An event that is not judged leaves nothing pending whatever an earlier
    /// event left, in case it never settled.
    #[test]
    fn an_event_that_is_not_judged_leaves_nothing_pending() {
        let (layers, copies, agent) = shared();
        let read = || layered(&layers, &copies, untold(), Some(&agent), Access::Read, 11, "/Volumes/team/x");
        for event in [EventKind::AuthUnlink, EventKind::AuthSetattrlist] {
            assert_eq!(read().0.rule, Some("R-036"));
            assert!(lock(&layers.volumes.latch).is_some(), "pending");
            assert_eq!(changed_in(&layers, &copies, untold(), Some(&agent), event, 11, "/Volumes/team/x"), untold(), "{event:?}");
            assert!(lock(&layers.volumes.latch).is_none(), "{event:?}: not judged, so none pending");
            settle(&layers, false);
            assert_eq!(read().0.rule, Some("R-036"), "{event:?}: nothing was counted");
        }
        // A write is judged, and told as a read is.
        let write = changed_in(&layers, &copies, untold(), Some(&agent), EventKind::AuthCreate, 11, "/Volumes/team/y");
        assert_eq!(write.0.rule, Some("R-036"));
        settle(&layers, false);
        assert_eq!(changed_in(&layers, &copies, untold(), Some(&agent), EventKind::AuthCreate, 11, "/Volumes/team/z"), untold(), "told once for the volume");
    }

    /// R-037's refusal of a write at the machine's places is made by the real
    /// `planting`, for every class and wherever a session's write falls, and
    /// not for the developer, nor for a place beside them. (It lives here
    /// because `planting` is private to the module this one is part of.)
    #[test]
    fn the_real_planting_function_refuses_a_write_at_the_machines_places() {
        use crate::es::{planting, Layers};
        let config = crate::cli::from_json(r#"{"version": 1, "mode": "enforce", "log": "/Library/Logs/Guard/decisions.jsonl", "roots": ["install_script:npm"], "quiet": true}"#).unwrap();
        let layers = Layers::new(&config);
        for kind in EVERY_KIND {
            let a = tag(kind);
            for (path, folder) in [
                ("/Library/Preferences/com.apple.alf.plist", false),
                ("/Library/Security/Trust Settings/Admin.plist", false),
                ("/private/var/log/system.log", false),
                ("/private/var/db/diagnostics/Persist/x", false),
                ("/Library/Preferences/Logging/Subsystems/com.example.plist", false),
                ("/Library/Security", true),
            ] {
                let (d, tell) = planting(&layers, Decision::ALLOW, path, folder, Some(&a), &policy::Code::UNKNOWN);
                assert_eq!((d.would, d.rule, tell), (Verdict::Deny, Some("R-037"), true), "{kind:?} {path}");
            }
            for path in ["/Library/Preferences/com.apple.dock.plist", "/private/var/logs/x", "/Users/e2/work/log/x"] {
                let (d, _) = planting(&layers, Decision::ALLOW, path, false, Some(&a), &policy::Code::UNKNOWN);
                assert_ne!(d.rule, Some("R-037"), "{kind:?} {path}");
            }
        }
        let (d, _) = planting(&layers, Decision::ALLOW, "/private/var/log/system.log", false, None, &policy::Code::UNKNOWN);
        assert_eq!(d, Decision::ALLOW, "the developer's own");
        let earlier = Decision { would: Verdict::Deny, rule: Some("R-008"), reason: "x" };
        let (d, _) = planting(&layers, earlier, "/private/var/log/system.log", false, Some(&tag(AgentKind::ClaudeCode)), &policy::Code::UNKNOWN);
        assert_eq!(d, earlier, "another rule's refusal stands");
    }

    /// The daemon's own layer, with its volumes, projects and told sessions: a
    /// build script's write to a folder on the volume that holds its project
    /// is nothing, to another volume it is refused, a read of that told once,
    /// counted only once the answer has gone.
    #[test]
    fn the_layer_with_the_daemons_state_judges_the_projects_volume_and_counts_once_answered() {
        use super::super::copies::tests_support::{mount_at, source, EXTERNAL, INTERNAL};
        let config = crate::cli::from_json(r#"{"version": 1, "mode": "enforce", "log": "/Library/Logs/Guard/decisions.jsonl", "roots": ["install_script:npm"], "quiet": true, "volumes": {"setting": "refused"}}"#).unwrap();
        let layers = Layers::new(&config);
        let copies = Copies::from_table(Some(&[
            (mount_at("/", 1, true), source("apfs", INTERNAL)),
            (mount_at("/Volumes/My Disk", 10, true), source("apfs", EXTERNAL)),
            (mount_at("/Volumes/team", 11, false), source("smbfs", 0)),
            (mount_at("/Volumes/My Disk/image", 12, true), source("apfs", INTERNAL)),
        ]));
        lock(&layers.projects).note("800.2", "/Volumes/My Disk/work/app", std::time::SystemTime::now());
        lock(&layers.projects).note("900.2", "/Volumes/team/project", std::time::SystemTime::now());
        lock(&layers.projects).note("900.3", "/Volumes/My Disk/image/work", std::time::SystemTime::now());
        let script = tag(AgentKind::BuildScript);
        let ask = |access, dev, path: &str| layered(&layers, &copies, untold(), Some(&script), access, dev, path);
        assert_eq!(ask(Access::Write, 10, "/Volumes/My Disk/target/debug/build/x"), untold(), "the project's own volume");
        assert_eq!(ask(Access::Read, 10, "/Volumes/My Disk/target/y"), untold());
        for _ in 0..2 {
            let (d, tell) = ask(Access::Write, 11, "/Volumes/team/x");
            assert_eq!((d.would, d.rule, tell), (Verdict::Deny, Some("R-036"), true), "another volume, refused every time");
        }
        // A project on a share owns its folder and not the share; one on an image
        // inside a disk owns neither the disk nor, the image being no judged volume, anything.
        let on_share = AgentTag { session: "900.2".into(), ..script.clone() };
        let share = |path: &str| layered(&layers, &copies, untold(), Some(&on_share), Access::Write, 11, path);
        assert_eq!(share("/Volumes/team/project/target/x"), untold(), "the project's own folder");
        assert_eq!(share("/Volumes/team/other/x").0.rule, Some("R-036"), "the rest of the share is not its own");
        let in_image = AgentTag { session: "900.3".into(), ..script.clone() };
        let disk = |path: &str| layered(&layers, &copies, untold(), Some(&in_image), Access::Write, 10, path);
        assert_eq!(disk("/Volumes/My Disk/image/work/x"), untold(), "the project's folder, on the image's own volume");
        assert_eq!(disk("/Volumes/My Disk/other/x").0.rule, Some("R-036"), "the disk around the image is not its own");
        // A read there is told, and counted only after the answer.
        let (d, tell) = ask(Access::Read, 11, "/Volumes/team/x");
        assert_eq!((d.would, d.rule, tell), (Verdict::Log, Some("R-036"), true));
        let (d, _) = ask(Access::Read, 11, "/Volumes/team/y");
        assert_eq!(d.rule, Some("R-036"), "the answer was late, so it was not counted");
        settle(&layers, false);
        assert_eq!(ask(Access::Read, 11, "/Volumes/team/z"), untold(), "counted once its answer went");
        settle(&layers, false);
        assert_eq!(ask(Access::Read, 11, "/Volumes/team/z"), untold(), "and nothing more to count");
        assert!(lock(&layers.volumes.latch).is_none());
        // The developer is nothing, and the internal disk is none of it.
        assert_eq!(layered(&layers, &copies, untold(), None, Access::Write, 11, "/Volumes/team/x"), untold());
        assert_eq!(ask(Access::Write, 1, "/Users/e2/x"), untold());
    }

    /// What the developer set reaches the layer, and the start says it. It
    /// needs Endpoint Security, so this reads the code.
    #[test]
    fn the_setting_reaches_the_layer_and_the_start_says_it() {
        let es = include_str!("es.rs");
        let new = &es[es.find("fn new(config: &Config) -> Layers {").expect("Layers::new")..];
        let new = &new[..new.find("\n    }\n").expect("its end")];
        assert!(new.contains("volumes: others::State::new(config.volumes.clone()),"), "{new}");
        let run = &es[es.find("pub fn run(config: Config)").expect("run")..];
        let run = &run[..run.find("\n}\n").expect("its end")];
        assert!(run.contains("others::line(&config.volumes, copies.count_others())"));
    }
}
