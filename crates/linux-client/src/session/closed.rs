//! The folders closed to a session (`--closed`): in a CI job, the
//! runner's temporary folder
//! and the folder of the job's command files. `guardd-linux` refuses a
//! session's opens there by the opened file's name, which a rename or a
//! link changes without an open. So, started as root, guard-session also
//! hides each folder from the session in a mount namespace of the
//! session's own, under an empty file system that cannot be written
//! (`linux.rs`): nothing below it can then be reached from the session by
//! any name, and it cannot be renamed there. guard-session itself, outside
//! that namespace, and its forwarder still reach the real command files.
//!
//! A cover holds a name, not a place: a folder above it that is renamed
//! takes the cover along, and what is then made at the old path is what a
//! process outside the session finds there. The kernel refuses to rename or
//! remove a mount point within its own namespace, so each folder above a
//! closed one that the job's account could rename is made a mount point
//! too, itself mounted onto itself (`hold`). The folders `--read-only`
//! names, such as the runner's own programs and the job's actions, are held
//! so and made read-only in the session, but for those `--writable` names in
//! them.
//!
//! Only a file `--readable` names below a closed folder stays readable at
//! its place: the runner's step script, which the action's `guard-shell`
//! names so, and the runner's list of the job's workflow artifacts. The
//! command's own arguments keep nothing, whatever they name. A kept file
//! is opened before the cover is put on, and put back on top of the
//! cover, read-only, so the command keeps its path and no descriptor to it
//! is left to every process the command starts. It is kept only as it is
//! at the path given: there, a regular file, and the file the kernel
//! names by that path when it is opened, so that no symbolic link along
//! the way can stand another file of the folder in its place. Otherwise
//! nothing is kept and the command still runs, but cannot read it there;
//! a line on standard error says why, unless the file is not there, as
//! the list may not be yet.
//!
//! What to cover and what to keep is planned here from real paths, before
//! anything is mounted, with the order a closed file's cover is made in and
//! the words for one the kernel refuses: plain work, built and tested on
//! every system.

use std::path::{Path, PathBuf};

/// What hiding does, planned before anything is mounted.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// Each folder to cover, the outermost only: one below another is
    /// covered with it.
    pub cover: Vec<PathBuf>,
    /// Each file `--readable` names below a covered folder, by the path
    /// given, to keep readable at its place if `judge` allows it.
    pub readable: Vec<PathBuf>,
}

/// Whether `p` is one of `folders` or below one, part by part, so that
/// `/a/_temp` does not hold `/a/_temp-2`.
pub fn under_any(folders: &[PathBuf], p: &Path) -> bool {
    folders.iter().any(|f| p.starts_with(f))
}

/// The plan, from the closed folders' real paths and the files
/// `--readable` names as given, the only files it keeps.
pub fn plan(closed: &[PathBuf], readable: &[PathBuf]) -> Plan {
    let mut cover: Vec<PathBuf> = Vec::new();
    for c in closed {
        let inside_another = closed.iter().any(|o| o != c && c.starts_with(o));
        if !inside_another && !cover.contains(c) {
            cover.push(c.clone());
        }
    }
    let mut kept: Vec<PathBuf> = Vec::new();
    for r in readable {
        if under_any(&cover, r) && !cover.contains(r) && !kept.contains(r) {
            kept.push(r.clone());
        }
    }
    Plan { cover, readable: kept }
}

/// A folder the session cannot rename, remove or replace, being a mount
/// point of its own there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    pub path: PathBuf,
    /// Nor write in, but for the folders mounted below it.
    pub read_only: bool,
}

/// The folders to hold, the outermost first, since a mount hides what was
/// mounted below it before: each `read_only` one, each `writable` one inside
/// one of those, as a work folder inside the runner's own must be, and each
/// above any of them or above a covered one from the first that somebody but
/// root could rename. Each is as the nearest named folder that holds it is.
/// `roots_alone` says whether only root may change what a folder holds. It
/// is never asked about a folder below one the account may change, whose
/// path could be changed as it is looked at.
pub fn hold(cover: &[PathBuf], read_only: &[PathBuf], writable: &[PathBuf], mut roots_alone: impl FnMut(&Path) -> bool) -> Vec<Held> {
    let set_read_only = |p: &Path| p.ancestors().find_map(|a| if read_only.iter().any(|r| r == a) { Some(true) } else { writable.iter().any(|w| w == a).then_some(false) }).unwrap_or(false);
    // One that is as the folder it is in already is needs no mount of its own.
    let own: Vec<&PathBuf> = read_only.iter().chain(writable).filter(|p| !under_any(cover, p) && p.parent().is_some_and(|above| set_read_only(above) != set_read_only(p))).collect();
    let mut held: Vec<Held> = Vec::new();
    for p in &own {
        if !held.iter().any(|h| h.path == **p) {
            held.push(Held { path: (*p).clone(), read_only: set_read_only(p) });
        }
    }
    for target in cover.iter().chain(own) {
        let mut above: Vec<&Path> = target.ancestors().skip(1).collect();
        above.reverse();
        let Some(open) = above.iter().position(|f| !roots_alone(f)) else { continue };
        for f in &above[open + 1..] {
            if !held.iter().any(|h| h.path == *f) {
                held.push(Held { path: f.to_path_buf(), read_only: set_read_only(f) });
            }
        }
    }
    held.sort_by_key(|h| h.path.components().count());
    held
}

/// The measure, for a folder that could not be held.
pub fn not_held(h: &Held) -> String {
    if h.read_only {
        format!("the folder {} held in its place, read-only", h.path.display())
    } else {
        format!("the folder {}, above a closed one, held in its place", h.path.display())
    }
}

/// Whether a file `--readable` names is kept, from what opening it at the
/// path given, without following a link at its end, showed: whether it is
/// a regular file, and the path the kernel gives the file opened, if it
/// could be read. Gives why not.
pub fn judge(given: &Path, regular: bool, opened_at: Option<&Path>) -> Result<(), &'static str> {
    if !regular {
        return Err("it is not a regular file");
    }
    match opened_at {
        Some(at) if at == given => Ok(()),
        Some(_) => Err("a symbolic link along its path leads to another file"),
        None => Err("the path of the file opened could not be read back"),
    }
}

/// The line on standard error for a file `--readable` names below a
/// covered folder that is not kept, saying why: hidden with the rest, it
/// cannot be read there, so a step whose script it is fails.
pub fn not_kept(given: &Path, why: &str) -> String {
    format!("guard-session: not kept readable: {}, as {why}; the command cannot read it there", given.display())
}

/// What a closed path is, as far as it is known, for the words naming it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Folder,
    File,
    /// Not opened, or neither a folder nor a file.
    Path,
}

/// The measure, as guard-session says one not applied, for a closed path
/// not hidden: the path itself, by what it is.
pub fn not_hidden(path: &Path, kind: Kind) -> String {
    let what = match kind {
        Kind::Folder => "folder",
        Kind::File => "file",
        Kind::Path => "path",
    };
    format!("the closed {what} {} hidden", path.display())
}

/// Why a closed file's cover was refused by the kernel at `call`.
pub fn kernel_refused(call: &str, error: &std::io::Error) -> String {
    format!("the kernel refused its cover at {call}: {error}")
}

/// Why a closed file's cover could not be made where `/tmp` could not be
/// opened as a folder, its stage (`cover.rs`): the file system's want, not
/// the kernel's refusal.
pub fn no_stage(error: &std::io::Error) -> String {
    format!("its cover is made on /tmp, which must be a folder, and /tmp could not be opened as one: {error}")
}

/// Why a closed file with `names` names is a measure missing although it
/// is covered: a cover hides one name, and each other still reaches the
/// file.
pub fn more_names(names: u64) -> String {
    format!("it has {names} names, and its cover hides this one alone, so the others still reach it")
}

/// The measure of the stage taken off again (`cover.rs`), told on its own
/// when it could not be, never as a file not hidden.
pub const STAGE_LEFT: &str = "the stage of a closed file's cover taken off /tmp";

/// Why the stage is still on `/tmp`: the session's `/tmp` is then not
/// what it should be, so the command is not run at all.
pub fn stage_left(error: &std::io::Error) -> String {
    format!("umount2 of /tmp: {error}; the session's /tmp is not as it was, so the command is not run, whatever --allow-missing says")
}

/// The order of a closed file's cover, which is made on a stage for the
/// moment it takes (`cover.rs`): `on` puts the stage in place; only if it
/// did, `work` runs, and then `off` takes the stage away whatever `work`
/// gave, so that no way out of it leaves the stage. Gives the cover's
/// answer and the taking off's, each kept, `Ok` for the taking off when
/// nothing was put in place.
pub fn staged<E, F>(on: impl FnOnce() -> Result<(), E>, work: impl FnOnce() -> Result<(), E>, off: impl FnOnce() -> Result<(), F>) -> (Result<(), E>, Result<(), F>) {
    if let Err(e) = on() {
        return (Err(e), Ok(()));
    }
    let done = work();
    (done, off())
}

/// A measure not applied for one closed path, and whether it is one that
/// no `--allow-missing` passes by.
#[derive(Debug, PartialEq, Eq)]
pub struct Missing<E> {
    pub what: E,
    pub fatal: bool,
}

/// Each closed path tried in turn, whatever was missing for one before it,
/// and every measure missing kept; only a fatal one ends it, after which
/// the session's mounts are not as they should be.
pub fn try_each<T, E>(items: impl IntoIterator<Item = T>, mut each: impl FnMut(T) -> Vec<Missing<E>>) -> Vec<Missing<E>> {
    let mut missing = Vec::new();
    for item in items {
        let m = each(item);
        let fatal = m.iter().any(|m| m.fatal);
        missing.extend(m);
        if fatal {
            break;
        }
    }
    missing
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(p: &[&str]) -> Vec<PathBuf> {
        p.iter().map(PathBuf::from).collect()
    }

    /// A step as the action's `guard-shell` starts it: the step's script in
    /// the temporary folder, named with --readable, and the command files'
    /// folder inside it. The plan has no input for the command's own
    /// arguments, so the script is kept only because --readable names it.
    #[test]
    fn the_outermost_folder_is_covered_and_the_steps_script_kept_only_as_readable() {
        let closed = paths(&["/home/runner/work/_temp", "/home/runner/work/_temp/_runner_file_commands", "/home/runner/work/_temp"]);
        let script = "/home/runner/work/_temp/0c5e.sh";
        let p = plan(&closed, &paths(&[script]));
        assert_eq!(p, Plan { cover: paths(&["/home/runner/work/_temp"]), readable: paths(&[script]) });
        assert_eq!(plan(&closed, &[]), Plan { cover: paths(&["/home/runner/work/_temp"]), readable: vec![] });
    }

    /// Only what is below a covered folder, part by part, is kept, each
    /// once; never the folder itself, and nothing beside it, since nothing
    /// hides it.
    #[test]
    fn only_a_file_below_a_covered_folder_is_kept() {
        let closed = paths(&["/home/runner/work/_temp", "/home/runner/work/_outputs"]);
        let readable = paths(&[
            "/home/runner/work/_temp/a.sh",
            "/home/runner/work/_temp-2/b.sh",
            "/home/runner/work/_tempx",
            "/home/runner/work/_temp",
            "/home/runner/work/_outputs/deeper/c",
            "/usr/bin/bash",
            "/home/runner/work/_temp/a.sh",
        ]);
        let p = plan(&closed, &readable);
        assert_eq!(p.cover, closed);
        assert_eq!(p.readable, paths(&["/home/runner/work/_temp/a.sh", "/home/runner/work/_outputs/deeper/c"]));
        assert!(under_any(&closed, Path::new("/home/runner/work/_temp")));
        assert!(!under_any(&closed, Path::new("/home/runner/work/_temp-2")));
        assert_eq!(plan(&[], &readable), Plan::default());
    }

    /// The artifacts list and the step's script, both named with
    /// --readable as `guard-shell` names them, are kept below the covered
    /// folder, each once.
    #[test]
    fn a_readable_file_below_a_covered_folder_is_planned_to_be_kept() {
        let closed = paths(&["/home/runner/work/_temp", "/home/runner/work/_temp/_runner_file_commands"]);
        let list = "/home/runner/work/_temp/_runner_file_commands/artifacts_list.json";
        let script = "/home/runner/work/_temp/0c5e.sh";
        let readable = paths(&[list, list, "/home/runner/work/_temp-2/list.json", "/home/runner/work/_temp", script, script]);
        let p = plan(&closed, &readable);
        assert_eq!(p.cover, paths(&["/home/runner/work/_temp"]));
        assert_eq!(p.readable, paths(&[list, script]));
    }

    /// Opening it showed a regular file at the very path given: kept. A
    /// link at its end opens as a link, which is not a regular file; a link
    /// along its path opens another file, whose path differs.
    #[test]
    fn a_readable_file_is_kept_only_as_a_regular_file_at_its_own_path() {
        let list = Path::new("/home/runner/work/_temp/_runner_file_commands/artifacts_list.json");
        assert_eq!(judge(list, true, Some(list)), Ok(()));
        assert_eq!(judge(list, false, Some(list)), Err("it is not a regular file"));
        let elsewhere = Path::new("/home/runner/work/_temp/git-credentials-1.config");
        assert_eq!(judge(list, true, Some(elsewhere)), Err("a symbolic link along its path leads to another file"));
        let gone = Path::new("/home/runner/work/_temp/_runner_file_commands/artifacts_list.json (deleted)");
        assert!(judge(list, true, Some(gone)).is_err());
        assert_eq!(judge(list, true, None), Err("the path of the file opened could not be read back"));
    }

    /// A step's script that is a link is not kept, and the line says which
    /// file, why, and that the command cannot read it, so a step that then
    /// fails to read its script is explained in the step's own output.
    #[test]
    fn a_file_not_kept_is_named_on_standard_error_with_why() {
        let script = Path::new("/home/runner/work/_temp/0c5e.sh");
        let why = judge(script, false, Some(script)).expect_err("a link is not kept");
        assert_eq!(
            not_kept(script, why),
            "guard-session: not kept readable: /home/runner/work/_temp/0c5e.sh, as it is not a regular file; the command cannot read it there"
        );
        let elsewhere = Path::new("/home/runner/work/_temp/git-credentials-1.config");
        let why = judge(script, true, Some(elsewhere)).expect_err("another file is not kept");
        assert!(not_kept(script, why).ends_with(", as a symbolic link along its path leads to another file; the command cannot read it there"));
    }

    /// Ubuntu 24.04's own 6.8 kernel refused a runner's `.env` its cover
    /// at `open_tree`, and the line said "the closed folders hidden" with
    /// the bare error. The measure now names the file, and why says the
    /// kernel refused its cover and at which call.
    #[test]
    fn a_closed_file_whose_cover_the_kernel_refused_is_named_with_the_call() {
        let env = Path::new("/home/ci-runner/work/actions-runner/.env");
        assert_eq!(not_hidden(env, Kind::File), "the closed file /home/ci-runner/work/actions-runner/.env hidden");
        let why = kernel_refused("open_tree", &std::io::Error::from_raw_os_error(libc::EINVAL));
        assert_eq!(why, "the kernel refused its cover at open_tree: Invalid argument (os error 22)");
        let why = kernel_refused("move_mount onto /tmp", &std::io::Error::from_raw_os_error(libc::EBUSY));
        assert!(why.starts_with("the kernel refused its cover at move_mount onto /tmp: "), "{why}");
    }

    /// The stage of a closed file's cover is taken away on every way out
    /// once it is in place, and only then; the cover's answer and the
    /// taking off's are both kept, so a stage left on `/tmp` is never told
    /// as the file not hidden, nor lost behind a cover refused.
    #[test]
    fn the_stage_is_taken_away_on_every_way_out_once_it_is_in_place() {
        use std::cell::RefCell;
        type Got = (Result<(), &'static str>, Result<(), &'static str>);
        let run = |on: Result<(), &'static str>, work: Result<(), &'static str>, off: Result<(), &'static str>| -> (Got, Vec<&str>) {
            let calls = RefCell::new(Vec::new());
            let got = staged(
                || {
                    calls.borrow_mut().push("on");
                    on
                },
                || {
                    calls.borrow_mut().push("work");
                    work
                },
                || {
                    calls.borrow_mut().push("off");
                    off
                },
            );
            (got, calls.into_inner())
        };
        assert_eq!(run(Ok(()), Ok(()), Ok(())), ((Ok(()), Ok(())), vec!["on", "work", "off"]));
        assert_eq!(run(Ok(()), Err("work"), Ok(())), ((Err("work"), Ok(())), vec!["on", "work", "off"]));
        assert_eq!(run(Ok(()), Ok(()), Err("off")), ((Ok(()), Err("off")), vec!["on", "work", "off"]));
        assert_eq!(run(Ok(()), Err("work"), Err("off")), ((Err("work"), Err("off")), vec!["on", "work", "off"]));
        // Nothing in place, so nothing to do and nothing to take away.
        assert_eq!(run(Err("on"), Ok(()), Ok(())), ((Err("on"), Ok(())), vec!["on"]));
    }

    /// Every closed path is tried, whatever was missing for one before it,
    /// so `--allow-missing` covers all it can and each one missing is told;
    /// only a fatal one, after which the session's mounts are not as
    /// expected, ends the loop.
    #[test]
    fn every_closed_path_is_tried_and_only_a_fatal_one_ends_the_loop() {
        let mut tried = Vec::new();
        let got = try_each(["a", "f", "b", "c"], |p| {
            tried.push(p);
            if p == "f" { vec![Missing { what: p, fatal: false }] } else { vec![] }
        });
        assert_eq!(tried, ["a", "f", "b", "c"]);
        assert_eq!(got, [Missing { what: "f", fatal: false }]);
        let mut tried = Vec::new();
        let got = try_each(["a", "f", "s", "c"], |p| {
            tried.push(p);
            match p {
                "f" => vec![Missing { what: "f", fatal: false }],
                "s" => vec![Missing { what: "s cover", fatal: false }, Missing { what: "s stage", fatal: true }],
                _ => vec![],
            }
        });
        assert_eq!(tried, ["a", "f", "s"], "nothing after the stage left on /tmp");
        assert_eq!(got.len(), 3);
        assert!(got[2].fatal);
    }

    /// Each closed path not hidden is the measure named, by what it is,
    /// however it failed.
    #[test]
    fn each_closed_path_not_hidden_is_named_by_what_it_is() {
        let env = Path::new("/home/ci-runner/work/actions-runner/.env");
        assert_eq!(not_hidden(env, Kind::File), "the closed file /home/ci-runner/work/actions-runner/.env hidden");
        assert_eq!(not_hidden(Path::new("/w/_temp"), Kind::Folder), "the closed folder /w/_temp hidden");
        assert_eq!(not_hidden(Path::new("/w/absent"), Kind::Path), "the closed path /w/absent hidden");
    }

    /// A missing `/tmp` is said as such, not as the kernel's refusal; a stage
    /// left on `/tmp` is its own measure, which the command is not run without;
    /// and a closed file with more names than one is missing, since its cover
    /// hides one name alone.
    #[test]
    fn a_missing_tmp_a_stage_left_and_a_file_of_two_names_are_each_said_as_they_are() {
        let enoent = std::io::Error::from_raw_os_error(libc::ENOENT);
        let why = no_stage(&enoent);
        assert!(!why.contains("kernel"), "{why}");
        assert_eq!(why, "its cover is made on /tmp, which must be a folder, and /tmp could not be opened as one: No such file or directory (os error 2)");
        assert_eq!(STAGE_LEFT, "the stage of a closed file's cover taken off /tmp");
        let why = stage_left(&std::io::Error::from_raw_os_error(libc::EBUSY));
        assert!(why.starts_with("umount2 of /tmp: "), "{why}");
        assert!(why.ends_with("so the command is not run, whatever --allow-missing says"), "{why}");
        assert_eq!(more_names(2), "it has 2 names, and its cover hides this one alone, so the others still reach it");
    }

    /// Root's alone in these tests: `/`, `/home` and `/opt`, as on a hosted
    /// runner, whose account owns all of `/home/runner`.
    fn hosted(p: &Path) -> bool {
        ["/", "/home", "/opt"].iter().any(|r| p == Path::new(r))
    }

    fn held_paths(held: &[Held]) -> Vec<(&str, bool)> {
        held.iter().map(|h| (h.path.to_str().unwrap(), h.read_only)).collect()
    }

    /// Each folder above a closed one, from the first the account could
    /// rename, is held, the outermost first, so that no mount hides one made
    /// before it; the closed folder is a mount of its own already.
    #[test]
    fn each_folder_above_a_closed_one_the_account_could_rename_is_held_outermost_first() {
        let cover = paths(&["/home/runner/work/_actions/o/guard/v1/action", "/home/runner/work/_temp"]);
        let held = hold(&cover, &[], &[], hosted);
        assert_eq!(
            held_paths(&held),
            [
                ("/home/runner/work", false),
                ("/home/runner/work/_actions", false),
                ("/home/runner/work/_actions/o", false),
                ("/home/runner/work/_actions/o/guard", false),
                ("/home/runner/work/_actions/o/guard/v1", false),
            ]
        );
    }

    /// A folder in one that is root's alone cannot be renamed by the
    /// account, but one that is root's below the account's can be, with the
    /// folder it is in. What is below a folder the account may change is
    /// never asked about, as asking walks a path the account may change.
    #[test]
    fn nothing_above_the_first_folder_the_account_could_rename_is_held_and_all_below_it_is() {
        assert!(hold(&paths(&["/opt/guard"]), &[], &[], hosted).is_empty());
        let mut asked = Vec::new();
        let held = hold(&paths(&["/home/runner/a/b/c"]), &[], &[], |p| {
            asked.push(p.to_owned());
            hosted(p) || p == Path::new("/home/runner/a")
        });
        assert_eq!(held_paths(&held), [("/home/runner/a", false), ("/home/runner/a/b", false)]);
        assert_eq!(asked, paths(&["/", "/home", "/home/runner"]));
    }

    /// The runner's programs are held read-only, with each folder above
    /// them; the work folder inside the runner's, above a closed one, stays
    /// one the session can write.
    #[test]
    fn a_read_only_folder_is_held_with_those_above_it_and_one_named_writable_in_it_stays_so() {
        let cover = paths(&["/home/runner/agent/_work/_temp"]);
        let runner = paths(&["/home/runner/agent", "/home/runner/agent/externals"]);
        let work = paths(&["/home/runner/agent/_work"]);
        let held = hold(&cover, &runner, &work, hosted);
        assert_eq!(held_paths(&held), [("/home/runner/agent", true), ("/home/runner/agent/_work", false)]);
        // One not named writable is read-only with the rest.
        assert_eq!(held_paths(&hold(&cover, &runner, &[], hosted)), [("/home/runner/agent", true), ("/home/runner/agent/_work", true)]);
        let held = hold(&[], &paths(&["/home/runner/r/externals"]), &[], hosted);
        assert_eq!(held_paths(&held), [("/home/runner/r", false), ("/home/runner/r/externals", true)]);
        // Root's own is held read-only too, and one a cover hides is not held.
        assert_eq!(held_paths(&hold(&[], &paths(&["/opt/node"]), &[], hosted)), [("/opt/node", true)]);
        assert!(hold(&paths(&["/opt/x"]), &paths(&["/opt/x/y"]), &[], hosted).is_empty());
    }

    /// The actions' folder is read-only all the way down to the closed one in
    /// it, and is so again inside a work folder left writable in the runner's.
    #[test]
    fn a_read_only_folder_is_so_down_to_a_closed_one_and_again_inside_a_writable_one() {
        let cover = paths(&["/home/runner/r/_work/_actions/o/g/action", "/home/runner/r/_work/_temp"]);
        let read_only = paths(&["/home/runner/r/_work/_actions", "/home/runner/r"]);
        let held = hold(&cover, &read_only, &paths(&["/home/runner/r/_work"]), hosted);
        assert_eq!(
            held_paths(&held),
            [
                ("/home/runner/r", true),
                ("/home/runner/r/_work", false),
                ("/home/runner/r/_work/_actions", true),
                ("/home/runner/r/_work/_actions/o", true),
                ("/home/runner/r/_work/_actions/o/g", true),
            ]
        );
        // A writable folder in no read-only one is writable already, and one
        // named both is read-only.
        assert!(hold(&[], &[], &paths(&["/home/runner/w"]), hosted).is_empty());
        let both = paths(&["/home/runner/w"]);
        assert_eq!(held_paths(&hold(&[], &both, &both, hosted)), [("/home/runner/w", true)]);
    }

    #[test]
    fn a_folder_not_held_is_named_by_what_was_asked_of_it() {
        let h = |read_only| Held { path: PathBuf::from("/w/_actions"), read_only };
        assert_eq!(not_held(&h(false)), "the folder /w/_actions, above a closed one, held in its place");
        assert_eq!(not_held(&h(true)), "the folder /w/_actions held in its place, read-only");
    }
}
