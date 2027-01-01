//! R-014 for a session that gives many files one new ending, as ransomware does
//! (`policy::bulk::Renames`): told once in the session and never refused. Guard's
//! BPF programs count a rename and keep no name of it, so this is read from
//! fanotify's notes (`notes.rs`), which come after the rename: one of the old
//! name and then one of the new, each with the folder's handle and the file's.

use std::collections::VecDeque;

use model::AgentTag;
use policy::Platform;
use policy::persist::{Project, Projects};

use crate::notes::{FAN_MOVED_FROM, FAN_MOVED_TO, FAN_ONDIR, Fid, Note};

/// How many old names wait for their new ones. The kernel gives the two one
/// after the other, so only renames made at the same moment come between.
const WAITING: usize = 64;

/// An old name whose new one is not read yet.
struct Left {
    pid: i32,
    dir: Fid,
    child: Fid,
    name: Vec<u8>,
}

#[derive(Default)]
pub struct Renames {
    left: VecDeque<Left>,
    given: policy::bulk::Renames,
}

impl Renames {
    /// The old name of the file `note` gives a new one, where that is the old
    /// one with a dot and more after it, in the same folder. One note can be of
    /// both, a file put at a name and then taken from it.
    pub fn old_name(&mut self, note: &Note) -> Option<String> {
        let (Some(dir), Some(child), Some(name)) = (&note.dir, &note.child, &note.name) else { return None };
        if note.mask & FAN_ONDIR != 0 {
            return None;
        }
        let mut old = None;
        if note.mask & FAN_MOVED_TO != 0
            && let Some(at) = self.left.iter().rposition(|l| l.pid == note.pid && l.child == *child)
            && let Some(l) = self.left.remove(at)
        {
            let added = name.strip_prefix(l.name.as_slice()).is_some_and(|more| more.starts_with(b"."));
            old = (added && l.dir == *dir).then(|| String::from_utf8(l.name).ok()).flatten();
        }
        if note.mask & FAN_MOVED_FROM != 0 {
            if self.left.len() >= WAITING {
                self.left.pop_front();
            }
            self.left.push_back(Left { pid: note.pid, dir: dir.clone(), child: child.clone(), name: name.clone() });
        }
        old
    }

    /// What to tell of `tag`'s rename of the file `from` to `to`, if anything.
    pub fn renamed(&mut self, projects: &Projects, tag: &AgentTag, from: &str, to: &str) -> Option<policy::bulk::Renamed> {
        let session = policy::bulk::excluded_session(tag);
        let project = match projects.counted_as(session, tag.outer.as_ref().map_or(tag.kind, |o| o.kind)) {
            Project::Known { project, .. } => Some(project),
            _ => None,
        };
        let ending = policy::bulk::added_ending(Platform::Linux, from, to, project)?;
        self.given.renamed(session, from, ending, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notes::FAN_CREATE;
    use model::{AgentKind, Outer, ProcessToken};
    use policy::bulk::{RENAMES, Renamed};
    use std::time::SystemTime;

    fn fid(n: u8) -> Fid {
        Fid { fsid: [1; 8], kind: 1, handle: vec![n; 8] }
    }

    fn note(mask: u64, pid: i32, dir: u8, child: u8, name: &str) -> Note {
        Note { mask, pid, dir: Some(fid(dir)), name: Some(name.into()), child: Some(fid(child)) }
    }

    fn tag(kind: AgentKind, session: &str, outer: Option<&str>) -> AgentTag {
        let outer = outer.map(|s| Outer { kind: AgentKind::ClaudeCode, session: s.into(), outside: None });
        AgentTag { kind, session: session.into(), root_token: ProcessToken::for_test(700, 1), outer }
    }

    /// The two notes of a rename are put together by the file, its folder and
    /// the process, whatever other renames come between them.
    #[test]
    fn a_renames_two_notes_are_put_together() {
        let mut r = Renames::default();
        assert_eq!(r.old_name(&note(FAN_CREATE | FAN_MOVED_FROM, 7, 1, 1, "a.rs")), None, "made and renamed at once");
        assert_eq!(r.old_name(&note(FAN_MOVED_FROM, 8, 1, 2, "b.rs")), None);
        assert_eq!(r.old_name(&note(FAN_MOVED_TO, 7, 1, 1, "a.rs.locked")).as_deref(), Some("a.rs"));
        assert_eq!(r.old_name(&note(FAN_MOVED_TO, 8, 1, 2, "b.ts")), None, "another ending in its place");
        assert!(r.left.is_empty(), "each once");
        for (from, to) in [
            (note(FAN_MOVED_FROM, 7, 1, 1, "a.rs"), note(FAN_MOVED_TO, 7, 2, 1, "a.rs.locked")),
            (note(FAN_MOVED_FROM, 7, 1, 1, "a.rs"), note(FAN_MOVED_TO, 8, 1, 1, "a.rs.locked")),
            (note(FAN_MOVED_FROM, 7, 1, 1, "a.rs"), note(FAN_MOVED_TO, 7, 1, 3, "a.rs.locked")),
            (note(FAN_MOVED_FROM | FAN_ONDIR, 7, 1, 1, "a.rs"), note(FAN_MOVED_TO | FAN_ONDIR, 7, 1, 1, "a.rs.locked")),
            (note(FAN_MOVED_FROM, 7, 1, 1, "a.rs"), note(FAN_MOVED_TO, 7, 1, 1, "a.rsx.locked")),
        ] {
            let mut r = Renames::default();
            assert_eq!((r.old_name(&from), r.old_name(&to)), (None, None), "{to:?}");
        }
        // A name taken and left again, in one note.
        let mut r = Renames::default();
        r.old_name(&note(FAN_MOVED_FROM, 7, 1, 1, "a.rs"));
        assert_eq!(r.old_name(&note(FAN_MOVED_TO | FAN_MOVED_FROM, 7, 1, 1, "a.rs.x")).as_deref(), Some("a.rs"));
        assert_eq!(r.old_name(&note(FAN_MOVED_TO, 7, 1, 1, "a.rs.x.y")).as_deref(), Some("a.rs.x"));
        for n in 0..200 {
            r.old_name(&note(FAN_MOVED_FROM, 7, 1, n, "a"));
        }
        assert_eq!(r.left.len(), WAITING);
    }

    /// Many of a project's files given one new ending are told of once in the
    /// agent's session, its scripts' with its own; a move from one language to
    /// another, copies set aside and packed logs are not.
    #[test]
    fn many_files_given_one_new_ending_are_told_once() {
        let mut projects = Projects::default();
        projects.note_on(Platform::Linux, "700.1", "/srv/app", SystemTime::now());
        let (agent, script) = (tag(AgentKind::ClaudeCode, "700.1", None), tag(AgentKind::InstallScript, "701.1", Some("700.1")));
        let run = |r: &mut Renames, dir: &str, from: &str, to: &str| -> Vec<(usize, Renamed)> {
            (1..=200)
                .filter_map(|i| {
                    let by = if i % 2 == 0 { &agent } else { &script };
                    r.renamed(&projects, by, &format!("{dir}/f{i}{from}"), &format!("{dir}/f{i}{to}")).map(|t| (i, t))
                })
                .collect()
        };
        for dir in ["/srv/app/src", "/home/dev/Documents"] {
            let mut r = Renames::default();
            assert_eq!(run(&mut r, dir, ".rs", ".rs.locked"), [(RENAMES, Renamed { files: RENAMES, ending: "locked".into(), folder: dir.into() })]);
            assert_eq!(run(&mut r, dir, ".rs", ".rs.other"), [], "once in a session");
        }
        let mut r = Renames::default();
        for (dir, from, to) in [("/srv/app", ".js", ".ts"), ("/srv/app", ".rs", ".rs.bak"), ("/srv/app/log", ".log", ".log.gz"), ("/srv/app/node_modules/p", ".js", ".js.map"), ("/srv/other", ".rs", ".rs.locked")] {
            assert_eq!(run(&mut r, dir, from, to), [], "{dir} {from} to {to}");
        }
    }

    /// The daemon asks it of each note once, before anything else of the note
    /// can end it, and makes the record and the block of what is told. It needs a
    /// running daemon, so this reads its source.
    #[test]
    fn the_daemon_asks_it_of_every_rename() {
        let daemon = include_str!("daemon.rs");
        let body = |head: &str| {
            let at = daemon.find(head).unwrap_or_else(|| panic!("{head}"));
            &daemon[at..at + daemon[at..].find("\n}\n").expect("its end")]
        };
        let on_note = body("fn on_note(");
        let asks = on_note.find("    if kept.is_none() {\n        renamed_noted(n, j, &note);\n    }\n").expect("asked");
        assert!(asks < on_note.find("if deleted && ").expect("the first end"));
        let told = body("fn renamed_noted(");
        for part in ["n.renames.old_name(note)", "let Writer::Session(tag) = j.procs.writer(pid) else { return };", "n.renames.renamed(j.projects, &tag, &from, &to)", "r.args = vec![given.detail()];", "feed::block_shaped(&r, users, None, now_ms(), false)", "j.log.record(r);"] {
            assert!(told.contains(part), "{part}");
        }
    }
}
