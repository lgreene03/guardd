//! A session's changes to installed applications (R-013,
//! `policy::bundles`), asked after the rule's other places on the open, change
//! and move paths. A refusal is told each time; an agent's change once per
//! session and application, and no more recorded after that: an update writes
//! every file of one, which would push older entries out of the decision log.
//!
//! On the late path a change is refused only where lineage shows the requester
//! to be in a session that is refused it. Many applications update themselves
//! through helpers launchd starts, outside every session, which lineage may not
//! have placed: those are never refused.

use std::path::Path;
use std::time::Instant;

use endpoint_sec::{Event, EventCreateDestinationFile, Message};
use model::{AgentTag, EventKind, Verdict};
use policy::{Decision, bundles, persist::Told};

use super::{Ctx, Ends, Layers, copy_destination, create_target, file_id, join, lock, lock_until, makes_folder, record, rename_destination};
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
        match bundles::of(c.path) {
            Some(b) if matches!(c.how, How::Makes | How::Brings) && b.len() == c.path.trim_end_matches('/').len() => Some(Reached::New(b.to_owned())),
            Some(b) => Some(Reached::Installed(b.to_owned())),
            None if c.how == How::MovesFolder && bundles::holds(c.path) => Some(Reached::Installed(c.path.to_owned())),
            None if c.how == How::Brings && above(c.path).is_some() => Some(Reached::New(c.path.trim_end_matches('/').to_owned())),
            None => None,
        }
    }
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
/// application in it.
pub(super) fn layer(layers: &Layers, earlier: (Decision, bool), agent: Option<&AgentTag>, changes: [Option<Change<'_>>; 2], holds: &dyn Fn(&str) -> bool) -> (Decision, bool) {
    let Some(tag) = agent.filter(|_| earlier.0.would != Verdict::Deny) else {
        return earlier;
    };
    let reached = changes.map(|c| c.and_then(Reached::of));
    if reached == [None, None] {
        return earlier;
    }
    let d = bundles::decide(agent);
    // An agent may move a folder of them, and anyone one with none in it.
    let reached = reached.map(|r| {
        r.filter(|r| match r {
            Reached::Installed(p) if bundles::of(p).is_none() => d.would == Verdict::Deny && holds(p),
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
    let tell = d.would == Verdict::Deny || (earlier.0.rule.is_none() && installed.iter().any(|b| told.first(&tag.session, &format!("application {b}"))));
    if tell { (d, true) } else { earlier }
}

/// How many entries are read in the search for an application in a folder;
/// past that it is taken as holding none, since a folder of applications is
/// smaller and a project's packages are not.
const LOOK: usize = 4096;

/// Whether the folder `dir` has an application in it, or in a folder in it. One
/// that cannot be read is taken to.
pub(super) fn has_application(dir: &Path) -> bool {
    fn look(dir: &Path, down: usize, left: &mut usize) -> bool {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) => return e.kind() != std::io::ErrorKind::NotFound,
        };
        for e in entries.flatten() {
            if *left == 0 {
                return false;
            }
            *left -= 1;
            if e.file_type().is_ok_and(|t| t.is_dir()) && (e.file_name().to_str().is_some_and(bundles::is_bundle) || (down > 0 && look(&e.path(), down - 1, left))) {
                return true;
            }
        }
        false
    }
    look(dir, 1, &mut { LOOK })
}

/// Whether the late path must refuse the message for what it changes in an
/// installed application, by lineage if it can be had by `until`.
pub(super) fn late(ctx: &Ctx, msg: &Message, until: Instant, current: bool) -> bool {
    let of = |event, from: &str, to: &str, there: bool, f: &endpoint_sec::File<'_>| ends(&Ends::of(event, from, to, f), there).map(|c| c.and_then(Reached::of));
    let one = |c: [Option<Change<'_>>; 2]| c.map(|c| c.and_then(Reached::of));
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
        let (d, tell) = layer(l, (Decision::ALLOW, true), t, c, &|_| true);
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

    /// A project kept in a folder there is no application.
    #[test]
    fn a_folder_there_with_no_application_in_it_is_moved_by_a_script() {
        let l = layers();
        let away = moved(EventKind::AuthRename, "/Applications/Serve/htdocs/site/build.tmp", "/Applications/Serve/htdocs/site/build", true);
        let t = tag(AgentKind::InstallScript, "1.1");
        let asked = std::cell::RefCell::new(Vec::new());
        let none = |p: &str| {
            asked.borrow_mut().push(p.to_owned());
            false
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
        for p in ["direct/Chat.app", "below/2024/Suite.APP", "deep/a/b/Far.app", "none/node_modules/x"] {
            make(p);
        }
        std::fs::write(dir.join("none/notes.app"), "x").unwrap();
        let found = |p: &str| has_application(&dir.join(p));
        let got = [found("direct"), found("below"), found("deep"), found("none"), found("gone")];
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(got, [true, true, false, false, false]);
    }

    #[test]
    fn a_refusal_stands_and_a_telling_by_another_rule_keeps_its_name() {
        let l = layers();
        let other = |would| (Decision { would, rule: Some("R-036"), reason: "x" }, true);
        for t in [tag(AgentKind::InstallScript, "1.1"), tag(AgentKind::ClaudeCode, "2.2")] {
            assert_eq!(layer(&l, other(Verdict::Deny), Some(&t), write(ASAR), &|_| true), other(Verdict::Deny));
        }
        assert_eq!(layer(&l, other(Verdict::Log), Some(&tag(AgentKind::ClaudeCode, "2.2")), write(ASAR), &|_| true), other(Verdict::Log));
        assert_eq!(layer(&l, other(Verdict::Log), Some(&tag(AgentKind::InstallScript, "1.1")), write(ASAR), &|_| true).0.would, Verdict::Deny);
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
            ("fn on_open(", "bundles::layer(&ctx.layers, planted, agent.as_ref(), bundles::write(&path), &|_| false)"),
            ("fn on_change(", "bundles::layer(&ctx.layers, layered, Some(tag), bundles::change(event, &path, file.is_some() || bundles::exists(msg), folder), &|_| false)"),
            ("fn on_move(", "bundles::layer(&ctx.layers, (decision, tell), agent.as_ref(), bundles::ends(&ends, far.there == policy::persist::There::Something), &|f| ctx.fs().holds_application(dev, f))"),
            ("fn fail_closed(", "bundles::late(ctx, msg, Instant::now(), current)"),
            ("fn late_refused(", "bundles::late(ctx, msg, until, current)"),
        ] {
            let start = es.find(head).unwrap_or_else(|| panic!("no {head}"));
            let body = &es[start..start + es[start..].find("\n}\n").expect("an end")];
            assert!(body.contains(call), "{head} no longer asks");
        }
    }
}
