//! A session's changes to installed applications (R-013,
//! `policy::bundles`), asked after the rule's other places on the open, change
//! and move paths. A refusal is told each time; an agent's change once per
//! session and application, and no more recorded after that: an update writes
//! every file of one, which would push older entries out of the decision log.
//!
//! An application kept anywhere else is judged the same, unless it is the
//! session's own: in its project, or in a folder it made. A folder that holds
//! one is looked in as it is moved, since a new name for it could make of the
//! application what a build or the session itself put there.
//!
//! On the late path a change is refused only where lineage shows the requester
//! to be in a session that is refused it. Many applications update themselves
//! through helpers launchd starts, outside every session, which lineage may not
//! have placed: those are never refused.

use std::path::Path;
use std::time::Instant;

use endpoint_sec::{Event, EventCreateDestinationFile, Message};
use model::{AgentTag, EventKind, Verdict};
use policy::persist::{Own, Told, Trees};
use policy::{Decision, bundles};

use super::{Ctx, Ends, Layers, copy_destination, create_target, file_id, join, lock, lock_until, makes_folder, record, rename_destination, volumes};
use crate::elevate::Asker;

/// What a change does at a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum How {
    /// Puts a folder where nothing was.
    Makes,
    /// The same, with all it holds, from outside the applications' folders.
    Brings,
    /// Writes, replaces, links or takes away what is there, or puts there
    /// something that is no folder: Endpoint Security asks of a link, a
    /// symbolic link or a plain file before the system finds the name taken,
    /// and so says nothing of what is there.
    Changes,
    /// Takes a folder away, with all it holds.
    MovesFolder,
}

/// A change at a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Change<'a> {
    path: &'a str,
    how: How,
}

/// A write to the file at `path`.
pub(super) fn write(path: &str) -> [Option<Change<'_>>; 2] {
    [Some(Change { path, how: How::Changes }), None]
}

/// The change `event` makes at `path`, with whether something was `there` and
/// whether what it makes is a `folder`.
pub(super) fn change(event: EventKind, path: &str, there: bool, folder: bool) -> [Option<Change<'_>>; 2] {
    let how = match event {
        EventKind::AuthSetattrlist => return [None; 2],
        EventKind::AuthCreate if folder && !there => How::Makes,
        _ => How::Changes,
    };
    [Some(Change { path, how }), None]
}

/// The changes a link, rename, clone or exchange makes at its two ends, with
/// whether something was `there` at its destination.
pub(super) fn ends<'a>(e: &Ends<'a>, there: bool) -> [Option<Change<'a>>; 2] {
    let how = match e.folder && !there && e.event != EventKind::AuthLink {
        true if bundles::of(e.source).is_some() || bundles::holds(e.source) => How::Makes,
        true => How::Brings,
        false => How::Changes,
    };
    let to = Change { path: e.destination, how };
    let from = e.source_written().map(|folder| Change { path: e.source, how: if folder { How::MovesFolder } else { How::Changes } });
    [Some(to), from]
}

/// Whether a folder's move that is judged as a change to an installed
/// application is so for what the folder holds, and not for where it goes: it
/// is put in no application, and over none.
pub(super) fn by_source(e: &Ends<'_>, there: bool) -> bool {
    let into = bundles::of(e.destination).or_else(|| bundles::elsewhere(e.destination));
    e.folder && into.is_none_or(|b| !there && is_whole(b, e.destination))
}

/// Whether a create was reported as of a file already there.
pub(super) fn exists(msg: &Message) -> bool {
    matches!(msg.event(), Some(Event::AuthCreate(c)) if matches!(c.destination(), Some(EventCreateDestinationFile::ExistingFile { .. })))
}

/// What of an installed application a change reaches.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Reached {
    /// A whole one, or a folder that may hold some, put where none was.
    New(String),
    /// One installed, or a folder that holds some.
    Installed(String),
}

impl Reached {
    fn installed(&self) -> Option<&str> {
        match self {
            Reached::Installed(b) => Some(b),
            Reached::New(_) => None,
        }
    }

    fn of(c: Change<'_>) -> Option<Reached> {
        match bundles::of(c.path).or_else(|| bundles::elsewhere(c.path)) {
            Some(b) if matches!(c.how, How::Makes | How::Brings) && is_whole(b, c.path) => Some(Reached::New(b.to_owned())),
            Some(b) => Some(Reached::Installed(b.to_owned())),
            None if c.how == How::MovesFolder && (bundles::holds(c.path) || bundles::may_hold(c.path)) => Some(Reached::Installed(c.path.to_owned())),
            None if c.how == How::Brings && above(c.path).is_some() => Some(Reached::New(c.path.trim_end_matches('/').to_owned())),
            None => None,
        }
    }
}

/// Whether `path` is the application `bundle` itself.
fn is_whole(bundle: &str, path: &str) -> bool {
    bundle.len() == path.trim_end_matches('/').len()
}

/// Whether the change `c`, where it is to what is kept in no folder of installed
/// applications, is to an application that is not the session's own, which
/// `ours` says. Where the whole may be a folder only named like one, it is
/// judged when it is moved and `holds` an application's contents. Another
/// folder is, when it is moved, if it holds an application; with no answer, if
/// the session would be `refused` it.
fn judged(c: &Change<'_>, refused: bool, ours: &dyn Fn(&str) -> bool, holds: &dyn Fn(&str) -> Option<bool>) -> bool {
    if bundles::of(c.path).is_some() {
        return true;
    }
    let Some(b) = bundles::elsewhere(c.path) else {
        return c.how != How::MovesFolder || !bundles::may_hold(c.path) || (!ours(c.path) && holds(c.path).unwrap_or(refused));
    };
    let whole = is_whole(b, c.path);
    !ours(c.path) && (!whole || c.how != How::Changes) && (!whole || c.how != How::MovesFolder || holds(c.path).unwrap_or(true))
}

/// Whether `path` lies in `own`, the project `tag`'s changes are not counted in
/// (`policy::bulk::excluded_session`), or in a folder its session made.
fn is_ours(own: &Own, trees: &Trees, tag: &AgentTag, path: &str) -> bool {
    own.whole().is_some_and(|p| policy::is_within(p, path) || policy::same_path(p, path)) || trees.made_by(tag, path)
}

/// The folder `path` is in, where that is one applications are kept in.
fn above(path: &str) -> Option<&str> {
    path.trim_end_matches('/').rsplit_once('/').map(|(up, _)| up).filter(|up| bundles::holds(up))
}

/// The key a session's own new application is remembered by, among the places
/// it has been told of.
fn own(bundle: &str) -> String {
    format!("new application {bundle}")
}

/// Whether a session put the application at `path` there, or a folder it is
/// in, by the keys it is remembered by, which `seen` knows.
fn theirs(path: &str, seen: &dyn Fn(&str) -> bool) -> bool {
    std::iter::successors(Some(path.trim_end_matches('/')), |p| above(p)).any(|p| seen(&own(p)))
}

/// Remember what of `reached` is new as `session`'s own.
fn remember(told: &mut Told, session: &str, reached: &[Option<Reached>; 2]) {
    for r in reached.iter().flatten() {
        if let Reached::New(b) = r {
            told.first(session, &own(b));
        }
    }
}

/// The decision `earlier` on `agent`'s `changes`, with this one on top where
/// it is stricter, and whether to tell it. `holds` says a folder has an
/// application in it, or nothing where it could not be looked in.
pub(super) fn layer(layers: &Layers, earlier: (Decision, bool), agent: Option<&AgentTag>, changes: [Option<Change<'_>>; 2], holds: &dyn Fn(&str) -> Option<bool>) -> (Decision, bool) {
    let Some(tag) = agent.filter(|_| earlier.0.would != Verdict::Deny) else {
        return earlier;
    };
    let ours = |path: &str| {
        let own = lock(&layers.projects).own(policy::bulk::excluded_session(tag));
        is_ours(&own, &lock(&layers.trees), tag, path)
    };
    let d = bundles::decide(agent);
    let refused = d.would == Verdict::Deny;
    let reached = changes.map(|c| c.filter(|c| judged(c, refused, &ours, holds)).and_then(Reached::of));
    if reached == [None, None] {
        return earlier;
    }
    // An agent may move a folder of installed ones, and anyone one with none in
    // it.
    let reached = reached.map(|r| {
        r.filter(|r| match r {
            Reached::Installed(p) if bundles::holds(p) => refused && holds(p).unwrap_or(true),
            _ => true,
        })
    });
    let mut told = lock(&layers.told);
    let installed: Vec<&str> = reached.iter().flatten().filter_map(Reached::installed).filter(|b| !theirs(b, &|key| told.seen(&tag.session, key))).collect();
    // One moved to another name is no new one.
    if installed.is_empty() {
        remember(&mut told, &tag.session, &reached);
        return earlier;
    }
    let tell = refused || (earlier.0.rule.is_none() && installed.iter().any(|b| told.first(&tag.session, &format!("application {b}"))));
    if tell { (d, true) } else { earlier }
}

/// How many entries are read in the search for an application in a folder;
/// past that it is taken as holding none, since a folder of applications is
/// smaller and a project's packages are not.
const LOOK: usize = 4096;

/// Whether the folder `dir` has an application in it, or in a folder in it, or
/// is one by its contents; None where one of them cannot be read. One kept
/// `elsewhere` than the folders of installed ones is known by its contents, and
/// is none in a folder of builds or a cache. What is mounted at one of `remote`
/// is not looked in, since a server can hold a call there, and so is as one
/// that cannot be read.
pub(super) fn has_application(dir: &Path, elsewhere: bool, remote: &[String]) -> Option<bool> {
    if dir.file_name().and_then(|n| n.to_str()).is_some_and(bundles::is_bundle) {
        return Some(dir.join("Contents").is_dir());
    }
    fn look(dir: &Path, elsewhere: bool, remote: &[String], down: usize, left: &mut usize) -> Option<bool> {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) => return (e.kind() == std::io::ErrorKind::NotFound).then_some(false),
        };
        let mut found = Some(false);
        for e in entries.flatten() {
            if *left == 0 {
                break;
            }
            *left -= 1;
            if !e.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let (path, name) = (e.path(), e.file_name());
            if !remote.is_empty() && volumes::under(remote, &path.to_string_lossy()) {
                found = None;
                continue;
            }
            let named = |is: fn(&str) -> bool| name.to_str().is_some_and(is);
            if named(bundles::is_bundle) && (!elsewhere || path.join("Contents").is_dir()) {
                return Some(true);
            }
            if down > 0 && !(elsewhere && named(bundles::is_made)) {
                match look(&path, elsewhere, remote, down - 1, left) {
                    Some(false) => {}
                    Some(true) => return Some(true),
                    None => found = None,
                }
            }
        }
        found
    }
    look(dir, elsewhere, remote, 1, &mut { LOOK })
}

/// Whether the late path must refuse the message for what it changes in an
/// installed application, by lineage if it can be had by `until`.
pub(super) fn late(ctx: &Ctx, msg: &Message, until: Instant, current: bool) -> bool {
    // Whose a place is is asked below, once the requester is known, and no folder
    // kept elsewhere is looked in, so the move of one is let be.
    let keep = |c: [Option<Change<'_>>; 2]| c.map(|c| c.filter(|c| judged(c, false, &|_| false, &|_| Some(false))).and_then(|c| Some((Reached::of(c)?, c.path.to_owned()))));
    let of = |event, from: &str, to: &str, there: bool, f: &endpoint_sec::File<'_>| keep(ends(&Ends::of(event, from, to, f), there));
    let one = keep;
    let reached = match msg.event() {
        Some(Event::AuthOpen(o)) if policy::open_writes(o.fflag()) => one(write(&record::lossy(o.file().path()))),
        Some(Event::AuthTruncate(t)) => one(write(&record::lossy(t.target().path()))),
        Some(Event::AuthUnlink(u)) => one(write(&record::lossy(u.target().path()))),
        Some(Event::AuthCreate(c)) => match create_target(&c).0 {
            Some(p) => one(change(EventKind::AuthCreate, &p, exists(msg), makes_folder(&c))),
            None => return false,
        },
        Some(Event::AuthCopyFile(c)) => one(change(EventKind::AuthCopyfile, &copy_destination(&c), c.target_file().is_some(), false)),
        Some(Event::AuthLink(l)) => {
            let s = l.source();
            of(EventKind::AuthLink, &record::lossy(s.path()), &join(&l.target_dir(), l.target_filename()), false, &s)
        }
        Some(Event::AuthRename(r)) => {
            let (s, (to, there)) = (r.source(), rename_destination(&r));
            of(EventKind::AuthRename, &record::lossy(s.path()), &to, there.is_some_and(|id| id != file_id(&s)), &s)
        }
        Some(Event::AuthClone(c)) => {
            let s = c.source();
            of(EventKind::AuthClone, &record::lossy(s.path()), &join(&c.target_dir(), c.target_name()), false, &s)
        }
        Some(Event::AuthExchangeData(x)) => {
            let s = x.file1();
            of(EventKind::AuthExchangedata, &record::lossy(s.path()), &record::lossy(x.file2().path()), true, &s)
        }
        _ => return false,
    };
    if reached == [None, None] {
        return false;
    }
    let Some(Asker::Session(tag)) = super::requester_asker(ctx, msg, until, current) else {
        return false;
    };
    let reached = {
        let own = lock_until(&ctx.layers.projects, until).map(|p| p.own(policy::bulk::excluded_session(&tag)));
        let trees = lock_until(&ctx.layers.trees, until);
        let ours = |path: &str| bundles::elsewhere(path).is_some() && own.as_ref().zip(trees.as_deref()).is_none_or(|(own, trees)| is_ours(own, trees, &tag, path));
        reached.map(|r| r.filter(|(_, path)| !ours(path)).map(|(r, _)| r))
    };
    let mut told = lock_until(&ctx.layers.told, until);
    judged_late(told.as_deref_mut(), &tag, &reached)
}

/// Whether `tag`'s session is refused late what it `reached`; a new application
/// is remembered as its own, as the usual path remembers it.
fn judged_late(told: Option<&mut Told>, tag: &AgentTag, reached: &[Option<Reached>; 2]) -> bool {
    let refused = late_refused(tag, reached.iter().flatten().filter_map(Reached::installed), &|key| told.as_ref().is_some_and(|t| t.seen(&tag.session, key)));
    if let Some(told) = told.filter(|_| !refused) {
        remember(told, &tag.session, reached);
    }
    refused
}

/// Whether `tag`'s session is refused late a change to one of `installed`:
/// one it did not put there itself, which `seen` says.
fn late_refused<'a>(tag: &AgentTag, installed: impl Iterator<Item = &'a str>, seen: &dyn Fn(&str) -> bool) -> bool {
    bundles::decide(Some(tag)).would == Verdict::Deny && installed.into_iter().any(|b| !theirs(b, seen))
}

#[cfg(test)]
mod tests {
    use model::{AgentKind, ProcessToken};

    use super::*;

    const APP: &str = "/Applications/Chat.app";
    const ASAR: &str = "/Applications/Chat.app/Contents/Resources/app.asar";
    const DENY: (Verdict, Option<&str>, bool) = (Verdict::Deny, Some("R-013"), true);
    const TOLD: (Verdict, Option<&str>, bool) = (Verdict::Log, Some("R-013"), true);
    const LEFT: (Verdict, Option<&str>, bool) = (Verdict::Allow, None, true);

    fn layers() -> Layers {
        let config = r#"{"version": 1, "mode": "enforce", "log": "/Library/Logs/Guard/decisions.jsonl", "roots": ["install_script:npm"], "quiet": true}"#;
        Layers::new(&crate::cli::from_json(config).unwrap())
    }

    fn tag(kind: AgentKind, session: &str) -> AgentTag {
        AgentTag { kind, session: session.into(), root_token: ProcessToken::for_test(9, 1), outer: None }
    }

    fn judge(l: &Layers, t: Option<&AgentTag>, c: [Option<Change<'_>>; 2]) -> (Verdict, Option<&'static str>, bool) {
        let (d, tell) = layer(l, (Decision::ALLOW, true), t, c, &|_| Some(true));
        (d.would, d.rule, tell)
    }

    fn moved<'a>(event: EventKind, source: &'a str, destination: &'a str, folder: bool) -> Ends<'a> {
        Ends { event, source, destination, folder, symlink: false, other_names: false }
    }

    /// A file moved from one installed application into another changes both,
    /// and the one not told of yet is told.
    #[test]
    fn a_move_between_two_applications_is_told_for_the_one_not_told_yet() {
        let l = layers();
        let t = tag(AgentKind::ClaudeCode, "s");
        let across = ends(&moved(EventKind::AuthRename, "/Applications/Notes.app/Contents/a", ASAR, false), true);
        assert_eq!(judge(&l, Some(&t), write(ASAR)), TOLD);
        assert_eq!(judge(&l, Some(&t), across), TOLD);
        assert_eq!(judge(&l, Some(&t), across), LEFT, "both told");
    }

    /// An application kept in no folder of installed ones, by the same ways.
    #[test]
    fn a_change_to_an_application_kept_elsewhere_is_judged_as_an_installed_ones() {
        use EventKind::{AuthCreate, AuthExchangedata, AuthLink, AuthRename, AuthUnlink};
        let (app, program, out) = ("/Users/e2/Downloads/Chat.app", "/Users/e2/Downloads/Chat.app/Contents/MacOS/Chat", "/Users/e2/work/app/x");
        for c in [
            write(program),
            write("/Volumes/Disk/Apps/Chat.app/Contents/Info.plist"),
            change(AuthUnlink, program, true, false),
            change(AuthCreate, "/Users/e2/Downloads/Chat.app/Contents/Frameworks/evil.dylib", false, false),
            ends(&moved(AuthRename, out, program, false), true),
            ends(&moved(AuthLink, program, out, false), false),
            ends(&moved(AuthRename, app, "/private/tmp/Chat.app", true), false),
            ends(&moved(AuthExchangedata, out, program, false), true),
        ] {
            let l = layers();
            let t = tag(AgentKind::InstallScript, "1.1");
            assert_eq!((judge(&l, Some(&t), c), judge(&l, Some(&t), c)), (DENY, DENY), "{c:?}");
            let agent = tag(AgentKind::ClaudeCode, "2.2");
            assert_eq!((judge(&l, Some(&agent), c), judge(&l, Some(&agent), c)), (TOLD, LEFT), "{c:?}");
            assert_eq!(judge(&l, None, c), LEFT, "the developer: {c:?}");
        }
        // A folder named like one, with no application's contents, is moved.
        let l = layers();
        let site = ends(&moved(AuthRename, "/Users/e2/sites/example.app", "/Users/e2/sites/old", true), false);
        assert_eq!(layer(&l, (Decision::ALLOW, true), Some(&tag(AgentKind::ClaudeCode, "2.2")), site, &|_| Some(false)), (Decision::ALLOW, true));
        assert_eq!(judge(&l, Some(&tag(AgentKind::ClaudeCode, "2.2")), change(AuthUnlink, "/Users/e2/sites/example.app", true, true)), LEFT);
    }

    /// Ordinary work on an application kept elsewhere: one downloaded and
    /// unpacked, one built, one in the session's own project and one in a folder
    /// the session made.
    #[test]
    fn an_application_downloaded_built_or_in_the_sessions_project_goes_on_without_a_word() {
        use EventKind::{AuthCreate, AuthRename, AuthUnlink};
        let new = "/Users/e2/Downloads/Chat.app";
        for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript] {
            let l = layers();
            let t = tag(kind, "1.1");
            for c in [
                change(AuthCreate, new, false, true),
                change(AuthCreate, "/Users/e2/Downloads/Chat.app/Contents", false, true),
                write("/Users/e2/Downloads/Chat.app/Contents/MacOS/Chat"),
                change(AuthUnlink, "/Users/e2/Downloads/Chat.app/Contents/x", true, false),
                write("/Users/e2/other/build/My.app/Contents/MacOS/My"),
                write("/Users/e2/work/app/node_modules/electron/dist/Electron.app/Contents/Info.plist"),
                ends(&moved(AuthRename, "/private/tmp/dmg/Draw.app", "/Users/e2/Desktop/Draw.app", true), false),
                write("/Users/e2/Desktop/Draw.app/Contents/Info.plist"),
            ] {
                assert_eq!(judge(&l, Some(&t), c), LEFT, "{kind:?} {c:?}");
            }
            // In its own project, or a folder it made.
            lock(&l.projects).note("1.1", "/Users/e2/work/app", std::time::SystemTime::now());
            let inside = write("/Users/e2/work/app/Fixtures/My.app/Contents/Info.plist");
            assert_eq!(judge(&l, Some(&t), inside), LEFT, "{kind:?}");
            assert_ne!(judge(&l, Some(&tag(kind, "4.4")), inside), LEFT, "another session's");
            lock(&l.trees).started(&t, None);
            lock(&l.trees).made(Some(&t), "/Users/e2/tools/kit", None);
            assert_eq!(judge(&l, Some(&t), write("/Users/e2/tools/kit/Kit.app/Contents/Info.plist")), LEFT, "{kind:?}");
            assert_ne!(judge(&l, Some(&t), write("/Users/e2/tools/other/Kit.app/Contents/Info.plist")), LEFT, "{kind:?}");
        }
        // A script in an agent's session chose its own folder, so the agent's
        // project is what counts.
        let l = layers();
        let script = AgentTag { outer: Some(model::Outer { kind: AgentKind::ClaudeCode, session: "1.1".into(), outside: None }), ..tag(AgentKind::InstallScript, "9.9") };
        lock(&l.projects).note("9.9", "/Users/e2/Downloads", std::time::SystemTime::now());
        assert_eq!(judge(&l, Some(&script), write("/Users/e2/Downloads/Chat.app/Contents/x")), DENY);
        lock(&l.projects).note("1.1", "/Users/e2/Downloads", std::time::SystemTime::now());
        assert_eq!(judge(&l, Some(&script), write("/Users/e2/Downloads/Chat.app/Contents/x")), LEFT);
    }

    /// Every way to change what is in an installed application, or to take or
    /// replace the whole.
    #[test]
    fn a_change_to_an_installed_application_is_refused_to_a_script_and_told_once_to_an_agent() {
        use EventKind::{AuthClone, AuthCopyfile, AuthCreate, AuthExchangedata, AuthLink, AuthRename, AuthTruncate, AuthUnlink};
        let out = "/Users/e2/work/app/x";
        let all = [
            write(ASAR),
            write("/System/Volumes/Data/Applications/Chat.app/Contents/Info.plist"),
            write("/applications/CHAT.APP/Contents/Info.plist"),
            write("/Users/e2/Applications/Wallet.app/Contents/MacOS/Wallet"),
            change(AuthTruncate, ASAR, true, false),
            change(AuthUnlink, ASAR, true, false),
            change(AuthUnlink, APP, true, true),
            change(AuthCopyfile, ASAR, true, false),
            change(AuthCreate, "/Applications/Chat.app/Contents/Frameworks/evil.dylib", false, false),
            change(AuthCreate, APP, true, true),
            ends(&moved(AuthRename, out, ASAR, false), true),
            ends(&moved(AuthRename, out, "/Applications/Chat.app/Contents/Frameworks/evil.dylib", false), false),
            ends(&moved(AuthClone, out, "/Applications/Chat.app/Contents/Frameworks/evil.dylib", false), false),
            ends(&moved(AuthLink, out, "/Applications/Chat.app/Contents/Frameworks/evil.dylib", false), false),
            // Another name to write it by, and the file or the whole taken away.
            ends(&moved(AuthLink, ASAR, out, false), false),
            ends(&moved(AuthRename, ASAR, out, false), false),
            ends(&moved(AuthRename, APP, "/private/tmp/Chat.app", true), false),
            ends(&moved(AuthRename, "/private/tmp/Chat.app", APP, true), true),
            ends(&moved(AuthExchangedata, out, ASAR, false), true),
            ends(&moved(AuthExchangedata, ASAR, out, false), true),
        ];
        for (n, c) in all.into_iter().enumerate() {
            let l = layers();
            for (i, kind) in [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::CiStep, AgentKind::SelfTest].into_iter().enumerate() {
                let t = tag(kind, &format!("1.{i}"));
                assert_eq!(judge(&l, Some(&t), c), DENY, "{kind:?} {c:?}");
                assert_eq!(judge(&l, Some(&t), c), DENY, "each time: {c:?}");
            }
            let agent = tag(AgentKind::ClaudeCode, "2.2");
            assert_eq!(judge(&l, Some(&agent), c), TOLD, "{n} {c:?}");
            assert_eq!(judge(&l, Some(&agent), c), LEFT, "{n} {c:?}");
            assert_eq!(judge(&l, Some(&tag(AgentKind::Codex, "3.3")), c), TOLD, "another session: {c:?}");
            assert_eq!(judge(&l, None, c), LEFT, "the developer: {c:?}");
        }
    }

    /// `cp -R build/My.app /Applications`, `brew install --cask` and a move
    /// into place, then the signing, `xattr` or edits that follow, all of an
    /// application that was not there.
    #[test]
    fn a_new_application_put_in_place_is_the_sessions_own() {
        use EventKind::{AuthClone, AuthCreate, AuthRename, AuthUnlink};
        let new = "/Applications/My.app";
        for put in [
            change(AuthCreate, new, false, true),
            ends(&moved(AuthRename, "/opt/homebrew/Caskroom/my/1.0/My.app", new, true), false),
            ends(&moved(AuthClone, "/Users/e2/work/app/dist/My.app", new, true), false),
        ] {
            for kind in [AgentKind::InstallScript, AgentKind::ClaudeCode] {
                let l = layers();
                let t = tag(kind, "1.1");
                assert_eq!(judge(&l, Some(&t), put), LEFT, "{kind:?} {put:?}");
                for c in [
                    change(AuthCreate, "/Applications/My.app/Contents", false, true),
                    write("/Applications/My.app/Contents/MacOS/My"),
                    change(AuthUnlink, "/Applications/My.app/Contents/x", true, false),
                    change(AuthUnlink, new, true, true),
                ] {
                    assert_eq!(judge(&l, Some(&t), c), LEFT, "{kind:?} {c:?}");
                }
                // No other session's, and no other application.
                assert_ne!(judge(&l, Some(&tag(kind, "4.4")), write("/Applications/My.app/Contents/MacOS/My")), LEFT, "{kind:?}");
                assert_ne!(judge(&l, Some(&t), write(ASAR)), LEFT, "{kind:?}");
            }
        }
    }

    /// Endpoint Security asks about a link, a symbolic link or a plain file at
    /// a name that is taken, though the call then fails, so none of them makes
    /// the application there the session's own.
    #[test]
    fn what_is_no_folder_put_at_an_applications_name_never_makes_it_the_sessions_own() {
        use EventKind::{AuthClone, AuthCopyfile, AuthCreate, AuthLink, AuthRename};
        let out = "/Users/e2/work/app/x";
        for put in [
            ends(&moved(AuthLink, out, APP, false), false),
            // A symbolic link or a plain file made there.
            change(AuthCreate, APP, false, false),
            change(AuthCopyfile, APP, false, false),
            ends(&moved(AuthRename, out, APP, false), false),
            ends(&moved(AuthClone, out, APP, false), false),
        ] {
            let l = layers();
            let script = tag(AgentKind::InstallScript, "1.1");
            assert_eq!(judge(&l, Some(&script), put), DENY, "{put:?}");
            assert_eq!(judge(&l, Some(&script), write(ASAR)), DENY, "after {put:?}");
            let agent = tag(AgentKind::ClaudeCode, "2.2");
            assert_eq!(judge(&l, Some(&agent), put), TOLD, "{put:?}");
            assert!(!lock(&l.told).seen("2.2", &own(APP)), "after {put:?}");
            assert_eq!(judge(&l, None, put), LEFT, "the developer: {put:?}");
        }
        // Nor does an application moved to another name.
        let l = layers();
        let agent = tag(AgentKind::ClaudeCode, "2.2");
        let other = "/Applications/Chat 2.app";
        assert_eq!(judge(&l, Some(&agent), ends(&moved(AuthRename, APP, other, true), false)), TOLD);
        assert!(!lock(&l.told).seen("2.2", &own(other)));
    }

    /// `brew upgrade`, an application's own update started by an agent, and a
    /// copy over what is there: each goes on, told once.
    #[test]
    fn an_agents_update_of_an_application_goes_on_told_once() {
        use EventKind::{AuthCreate, AuthRename, AuthUnlink};
        let l = layers();
        let agent = tag(AgentKind::ClaudeCode, "2.2");
        assert_eq!(judge(&l, Some(&agent), change(AuthUnlink, ASAR, true, false)), TOLD);
        for c in [
            change(AuthUnlink, "/Applications/Chat.app/Contents", true, true),
            ends(&moved(AuthRename, "/opt/homebrew/Caskroom/chat/2.0/Chat.app/Contents", "/Applications/Chat.app/Contents", true), false),
            change(AuthCreate, ASAR, false, false),
            write(ASAR),
        ] {
            assert_eq!(judge(&l, Some(&agent), c), LEFT, "{c:?}");
        }
    }

    /// An application that listens beyond this machine, or that opens files,
    /// replaces its own bundle through `ditto`, `mv` or a shell.
    #[test]
    fn an_applications_update_through_what_it_starts_goes_on_told_once() {
        use EventKind::{AuthCreate, AuthRename, AuthUnlink};
        for kind in [AgentKind::Exposed, AgentKind::Content] {
            let l = layers();
            let t = tag(kind, "5.1");
            assert_eq!(judge(&l, Some(&t), ends(&moved(AuthRename, APP, "/private/tmp/old.app", true), false)), TOLD, "{kind:?}");
            for c in [change(AuthCreate, APP, false, true), write(ASAR), change(AuthUnlink, ASAR, true, false)] {
                assert_ne!(judge(&l, Some(&t), c).0, Verdict::Deny, "{kind:?} {c:?}");
            }
            assert!(!late_refused(&t, [APP].into_iter(), &|_| false), "{kind:?}");
        }
    }

    #[test]
    fn a_bundle_built_in_a_project_and_a_copy_taken_of_an_installed_one_are_left_alone() {
        use EventKind::{AuthClone, AuthCreate, AuthRename, AuthUnlink};
        let l = layers();
        for t in [tag(AgentKind::BuildScript, "1.1"), tag(AgentKind::ClaudeCode, "2.2")] {
            for c in [
                write("/Users/e2/work/app/dist/My.app/Contents/MacOS/My"),
                change(AuthUnlink, "/Users/e2/work/app/target/bundle/My.app", true, true),
                change(AuthCreate, "/Users/e2/Library/Developer/Xcode/DerivedData/My/My.app", false, true),
                ends(&moved(AuthRename, "/Users/e2/work/app/dist/tmp.app", "/Users/e2/work/app/dist/My.app", true), true),
                ends(&moved(AuthClone, APP, "/private/tmp/Chat.app", true), false),
                ends(&moved(AuthClone, ASAR, "/private/tmp/app.asar", false), false),
                change(EventKind::AuthSetattrlist, ASAR, true, false),
            ] {
                assert_eq!(judge(&l, Some(&t), c), LEFT, "{:?} {c:?}", t.kind);
            }
        }
    }

    /// A folder of applications moved away takes them along: refused to a
    /// script. An agent moves other folders kept there.
    #[test]
    fn a_folder_that_holds_applications_is_not_moved_away_by_a_script() {
        let l = layers();
        let away = moved(EventKind::AuthRename, "/Applications/Python 3.13", "/private/tmp/p", true);
        assert_eq!(judge(&l, Some(&tag(AgentKind::InstallScript, "1.1")), ends(&away, false)), DENY);
        assert_eq!(judge(&l, Some(&tag(AgentKind::ClaudeCode, "2.2")), ends(&away, false)), LEFT);
        assert_eq!(judge(&l, None, ends(&away, false)), LEFT);
    }

    /// T1554: a folder that holds an application kept elsewhere, moved aside,
    /// given a build folder's name, or moved into the session's own project,
    /// each of which would make the application nobody's or the session's own.
    #[test]
    fn a_folder_that_holds_an_application_kept_elsewhere_is_refused_to_a_script_and_told_for_an_agent() {
        for (from, to) in [
            ("/Users/e2/Tools", "/Users/e2/Tools.old"),
            ("/Users/e2/Tools", "/Users/e2/build"),
            ("/Users/e2/Tools", "/Users/e2/work/app/Tools"),
            ("/Users/Shared/Apps", "/private/tmp/Apps"),
            ("/Volumes/Disk/Apps", "/Volumes/Disk/Caches"),
        ] {
            let l = layers();
            let (script, agent) = (tag(AgentKind::InstallScript, "1.1"), tag(AgentKind::ClaudeCode, "2.2"));
            for s in ["1.1", "2.2"] {
                lock(&l.projects).note(s, "/Users/e2/work/app", std::time::SystemTime::now());
            }
            let c = ends(&moved(EventKind::AuthRename, from, to, true), false);
            let asked = std::cell::RefCell::new(Vec::new());
            let judge_by = |t: Option<&AgentTag>, answer: Option<bool>| {
                let (d, tell) = layer(&l, (Decision::ALLOW, true), t, c, &|p| {
                    asked.borrow_mut().push(p.to_owned());
                    answer
                });
                (d.would, d.rule, tell)
            };
            assert_eq!(judge_by(Some(&script), Some(true)), DENY, "{from} {to}");
            assert_eq!(judge_by(Some(&script), None), DENY, "not looked in, in time: {from} {to}");
            assert_eq!(judge_by(Some(&script), Some(false)), LEFT, "none in it: {from} {to}");
            assert_eq!(judge_by(Some(&agent), None), LEFT, "{from} {to}");
            assert_eq!(judge_by(Some(&agent), Some(false)), LEFT, "{from} {to}");
            assert_eq!(judge_by(Some(&agent), Some(true)), TOLD, "{from} {to}");
            assert_eq!(judge_by(Some(&agent), Some(true)), LEFT, "told once: {from} {to}");
            assert_eq!(*asked.borrow(), [from; 7]);
            assert_eq!(judge_by(None, Some(true)), LEFT, "the developer");
            assert_eq!(asked.borrow().len(), 7, "looked in for a session alone");
        }
    }

    /// Ordinary moves of folders, none of which is looked in: in the session's
    /// project, a temporary or a build's folder, a package manager's, a cache,
    /// and one the session made.
    #[test]
    fn a_folder_of_the_sessions_own_or_of_a_build_is_moved_and_never_looked_in() {
        let l = layers();
        let never = |p: &str| -> Option<bool> { panic!("looked in {p}") };
        for kind in [AgentKind::InstallScript, AgentKind::ClaudeCode] {
            let t = tag(kind, "1.1");
            lock(&l.projects).note("1.1", "/Users/e2/work/app", std::time::SystemTime::now());
            lock(&l.trees).started(&t, None);
            lock(&l.trees).made(Some(&t), "/Users/e2/tools/kit", None);
            for (from, to) in [
                ("/Users/e2/work/app/lib.tmp", "/Users/e2/work/app/lib"),
                ("/private/tmp/unpacked", "/Users/e2/Tools"),
                ("/private/var/folders/ab/cd/T/x", "/Users/e2/Tools"),
                ("/Users/e2/other/node_modules/.x-1", "/Users/e2/other/node_modules/x"),
                ("/Users/e2/Library/Caches/ms-playwright/a", "/Users/e2/Library/Caches/ms-playwright/b"),
                ("/opt/homebrew/Cellar/python@3.13/3.13.1", "/opt/homebrew/Cellar/python@3.13/old"),
                ("/Users/e2/tools/kit", "/Users/e2/tools/kit-1"),
            ] {
                let c = ends(&moved(EventKind::AuthRename, from, to, true), false);
                assert_eq!(layer(&l, (Decision::ALLOW, true), Some(&t), c, &never), (Decision::ALLOW, true), "{kind:?} {from}");
            }
            // A copy, a file and what is no move take nothing away.
            for c in [
                ends(&moved(EventKind::AuthClone, "/Users/e2/Tools", "/Users/e2/Tools 2", true), false),
                ends(&moved(EventKind::AuthRename, "/Users/e2/notes", "/Users/e2/notes.old", false), false),
                change(EventKind::AuthUnlink, "/Users/e2/Tools", true, true),
            ] {
                assert_eq!(layer(&l, (Decision::ALLOW, true), Some(&t), c, &never), (Decision::ALLOW, true), "{kind:?} {c:?}");
            }
        }
    }

    /// A block names the folder that holds an application as it is moved, and
    /// the place in one that a folder is put in.
    #[test]
    fn a_folder_put_into_an_application_is_not_named_as_one() {
        for (from, to, folder, there, source) in [
            ("/Users/e2/Tools", "/Users/e2/build", true, false, true),
            ("/Users/e2/Tools", "/Users/e2/Downloads/Other.app", true, false, true),
            ("/private/tmp/x.framework", "/Applications/Chat.app/Contents/Frameworks/x.framework", true, false, false),
            ("/Users/e2/work/app/Contents", "/Users/e2/Downloads/Chat.app/Contents", true, true, false),
            ("/private/tmp/Chat.app", APP, true, true, false),
            ("/private/tmp/x", ASAR, false, true, false),
        ] {
            assert_eq!(by_source(&moved(EventKind::AuthRename, from, to, folder), there), source, "{from} {to}");
        }
    }

    /// A project kept in a folder there is no application.
    #[test]
    fn a_folder_there_with_no_application_in_it_is_moved_by_a_script() {
        let l = layers();
        let away = moved(EventKind::AuthRename, "/Applications/Serve/htdocs/site/build.tmp", "/Applications/Serve/htdocs/site/build", true);
        let t = tag(AgentKind::InstallScript, "1.1");
        let asked = std::cell::RefCell::new(Vec::new());
        let none = |p: &str| {
            asked.borrow_mut().push(p.to_owned());
            Some(false)
        };
        assert_eq!(layer(&l, (Decision::ALLOW, true), Some(&t), ends(&away, false), &none), (Decision::ALLOW, true));
        assert_eq!(*asked.borrow(), ["/Applications/Serve/htdocs/site/build.tmp"], "that folder is looked in, once");
        // No other change looks in a folder.
        layer(&l, (Decision::ALLOW, true), Some(&t), write(ASAR), &none);
        layer(&l, (Decision::ALLOW, true), Some(&tag(AgentKind::ClaudeCode, "2.2")), ends(&away, false), &none);
        assert_eq!(asked.borrow().len(), 1);
    }

    #[test]
    fn an_application_is_looked_for_in_a_folder_and_one_level_down() {
        let dir = std::env::temp_dir().join(format!("bundles-test-{}", std::process::id()));
        let make = |p: &str| std::fs::create_dir_all(dir.join(p)).unwrap();
        for p in ["direct/Chat.app", "below/2024/Suite.APP", "deep/a/b/Far.app", "none/node_modules/x", "whole/Chat.app/Contents", "site/example.app/src"] {
            make(p);
        }
        std::fs::write(dir.join("none/notes.app"), "x").unwrap();
        let found = |p: &str| has_application(&dir.join(p), false, &[]);
        let got = [found("direct"), found("below"), found("deep"), found("none"), found("gone")];
        let whole = [found("whole/Chat.app"), found("site/example.app")];
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!((got, whole), ([true, true, false, false, false].map(Some), [true, false].map(Some)));
    }

    /// Outside the folders of installed ones a folder's name alone is not
    /// enough, and a project with a build in it holds no application.
    #[test]
    fn an_application_kept_elsewhere_is_looked_for_by_its_contents_and_not_among_builds() {
        let dir = std::env::temp_dir().join(format!("bundles-elsewhere-{}", std::process::id()));
        let make = |p: &str| std::fs::create_dir_all(dir.join(p)).unwrap();
        for p in ["direct/Chat.app/Contents", "below/2024/Suite.APP/Contents", "sites/example.app/src", "project/Build/My.app/Contents", "env/site-packages/X.app/Contents", "deep/a/b/Far.app/Contents"] {
            make(p);
        }
        let got = ["direct", "below", "sites", "project", "env", "deep", "gone"].map(|p| has_application(&dir.join(p), true, &[]));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(got, [true, true, false, false, false, false, false].map(Some));
        // One that is no folder, and so cannot be read as one.
        assert_eq!(has_application(Path::new("/dev/null"), true, &[]), None);
    }

    /// A network disk mounted in the folder, or in one in it, is not looked in.
    #[test]
    fn what_is_mounted_from_elsewhere_in_a_folder_is_not_looked_in() {
        let dir = std::env::temp_dir().join(format!("bundles-mounts-{}", std::process::id()));
        let make = |p: &str| std::fs::create_dir_all(dir.join(p)).unwrap();
        for p in ["direct/Share.app/Contents", "below/2024/share/x", "below/2024/Share.app/Contents", "both/share", "both/Chat.app/Contents", "beside/a"] {
            make(p);
        }
        let remote = ["direct/Share.app", "below/2024/Share.app", "both/share", "share"].map(|p| dir.join(p).to_string_lossy().into_owned());
        let got = ["direct", "below", "both", "beside"].map(|p| has_application(&dir.join(p), true, &remote));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(got, [None, None, Some(true), Some(false)]);
    }

    #[test]
    fn a_refusal_stands_and_a_telling_by_another_rule_keeps_its_name() {
        let l = layers();
        let other = |would| (Decision { would, rule: Some("R-036"), reason: "x" }, true);
        for t in [tag(AgentKind::InstallScript, "1.1"), tag(AgentKind::ClaudeCode, "2.2")] {
            assert_eq!(layer(&l, other(Verdict::Deny), Some(&t), write(ASAR), &|_| Some(true)), other(Verdict::Deny));
        }
        assert_eq!(layer(&l, other(Verdict::Log), Some(&tag(AgentKind::ClaudeCode, "2.2")), write(ASAR), &|_| Some(true)), other(Verdict::Log));
        assert_eq!(layer(&l, other(Verdict::Log), Some(&tag(AgentKind::InstallScript, "1.1")), write(ASAR), &|_| Some(true)).0.would, Verdict::Deny);
    }

    /// Late, only a session shown to be refused it is: an agent's update and
    /// the developer's go on.
    #[test]
    fn a_late_change_is_refused_to_a_script_alone() {
        let own_one = |key: &str| key == "new application /Applications/My.app";
        for (kind, refused) in [(AgentKind::InstallScript, true), (AgentKind::CiStep, true), (AgentKind::ClaudeCode, false), (AgentKind::Remote, false)] {
            assert_eq!(late_refused(&tag(kind, "1.1"), [APP].into_iter(), &own_one), refused, "{kind:?}");
            assert!(!late_refused(&tag(kind, "1.1"), ["/Applications/My.app"].into_iter(), &own_one), "{kind:?}");
        }
        assert_eq!(write(ASAR).map(|c| c.and_then(Reached::of)), [Some(Reached::Installed(APP.to_owned())), None]);
    }

    /// An installation Guard answers late goes on: the application is the
    /// session's own from then on, late or not.
    #[test]
    fn a_new_application_made_while_guard_is_behind_is_the_sessions_own() {
        let l = layers();
        let t = tag(AgentKind::InstallScript, "1.1");
        let reached = |c: [Option<Change<'_>>; 2]| c.map(|c| c.and_then(Reached::of));
        let new = reached(change(EventKind::AuthCreate, "/Applications/My.app", false, true));
        let inside = write("/Applications/My.app/Contents/MacOS/My");
        assert!(judged_late(Some(&mut lock(&l.told)), &t, &reached(inside)), "not its own yet");
        assert!(!judged_late(Some(&mut lock(&l.told)), &t, &new));
        assert!(!judged_late(Some(&mut lock(&l.told)), &t, &reached(inside)));
        assert_eq!(judge(&l, Some(&t), inside), LEFT);
        assert!(judged_late(Some(&mut lock(&l.told)), &t, &reached(write(ASAR))));
        assert!(judged_late(None, &t, &reached(write(ASAR))));
    }

    /// A folder with an application in it, unpacked elsewhere and moved or
    /// copied into place, then signed there.
    #[test]
    fn an_application_in_a_folder_put_in_place_is_the_sessions_own() {
        use EventKind::{AuthClone, AuthRename};
        let suite = "/Applications/Suite 2024";
        let inside = write("/Applications/Suite 2024/Draw.app/Contents/Info.plist");
        for event in [AuthRename, AuthClone] {
            let l = layers();
            let t = tag(AgentKind::InstallScript, "1.1");
            assert_eq!(judge(&l, Some(&t), inside), DENY);
            assert_eq!(judge(&l, Some(&t), ends(&moved(event, "/private/tmp/Suite 2024", suite, true), false)), LEFT);
            assert_eq!(judge(&l, Some(&t), inside), LEFT, "{event:?}");
            assert_eq!(judge(&l, Some(&t), write("/Applications/Suite 2023/Draw.app/x")), DENY);
            assert_eq!(judge(&l, Some(&t), write(ASAR)), DENY);
        }
        // Not where something was there, nor what lay beside the applications.
        for (from, there) in [("/private/tmp/Suite 2024", true), ("/Applications/Suite", false)] {
            let l = layers();
            let t = tag(AgentKind::ClaudeCode, "2.2");
            judge(&l, Some(&t), ends(&moved(AuthRename, from, suite, true), there));
            assert_eq!(judge(&l, Some(&t), inside), TOLD, "{from}");
        }
        // Nor the folder of applications as a whole.
        let l = layers();
        let t = tag(AgentKind::InstallScript, "1.1");
        judge(&l, Some(&t), ends(&moved(AuthRename, "/private/tmp/a", "/Users/e2/Applications", true), false));
        assert_eq!(judge(&l, Some(&t), write("/Users/e2/Applications/Wallet.app/x")), DENY);
    }

    /// The handlers need Endpoint Security, so this reads where each asks.
    #[test]
    fn each_path_that_changes_a_file_asks_and_both_late_paths_do() {
        let es = include_str!("es.rs");
        for (head, call) in [
            ("fn on_open(", "bundles::layer(&ctx.layers, planted, agent.as_ref(), bundles::write(&path), &|_| Some(false))"),
            ("fn on_change(", "bundles::layer(&ctx.layers, layered, Some(tag), bundles::change(event, &path, file.is_some() || bundles::exists(msg), folder), &|_| Some(false))"),
            ("fn defaults_decision(", "bundles::layer(&ctx.layers, (d, true), Some(tag), written, &|_| Some(false))"),
            ("fn on_move(", "bundles::layer(&ctx.layers, (decision, tell), agent.as_ref(), bundles::ends(&ends, far.there == policy::persist::There::Something), &|f| ctx.fs().holds_application(dev, f))"),
            ("fn on_move(", "let of_application = by_source && decision.rule.is_some() && decision == policy::bundles::decide(agent.as_ref());"),
            ("fn on_move(", "if of_application {\n        rec.args = vec![policy::bundles::APPLICATION.what.to_owned()];"),
            ("fn fail_closed(", "bundles::late(ctx, msg, Instant::now(), current)"),
            ("fn late_refused(", "bundles::late(ctx, msg, until, current)"),
        ] {
            let start = es.find(head).unwrap_or_else(|| panic!("no {head}"));
            let body = &es[start..start + es[start..].find("\n}\n").expect("an end")];
            assert!(body.contains(call), "{head} no longer asks");
        }
    }
}
