//! What install and build scripts read (R-022), known by each file's
//! identity as well as by its name. fanotify refuses an open, not the hard
//! link or the rename that gives a file another name (`notes.rs`), so each
//! file the rule names that the daemon learns of is kept by its device and
//! inode with its file's identity, its handle and its birth time
//! (`notes::Ident`), checked at each lookup as R-013's places and the
//! credentials are (`notes::Known`): a file given a removed one's inode
//! number is not taken for it, while one whose generation its owner changed
//! is still known, by its birth time. The daemon learns of them three ways,
//! each the developer's or an agent's, never a script's, so that no script
//! can fill what is kept or push a file out of it: a walk of the homes at its
//! start, for the files a home keeps at fixed places
//! (`policy::reads::walk_enters_on`); each open of one by its name in
//! an agent's session; and each note, made by a process outside every
//! session, of a file given one of the rule's names, by a create, a link or
//! a rename, or renamed from one (`FAN_MOVED_FROM`), and of a folder that
//! holds such files at fixed names renamed from its place, whose files are
//! looked at one level down. A file at a home's fixed place is pinned, one
//! a name, so an atomic save keeps the new file kept; the rest are learnt,
//! with a budget of their own. An open of such a file by any other name from
//! a script's session is then judged as the file it is
//! (`decide::script_read`).
//!
//! What it does not know: a file the rule names by a name in any folder, a
//! project's `.env` among them, that the developer made before the daemon
//! started, or while lineage could not yet name the writer, and that no
//! agent has opened by its name since, once given another name by a hard
//! link or a rename a script made; and anything at all while the
//! notification group is not there, as under `--marks inodes`. A script's
//! rename or link of such a file is not refused on Linux, which only a hook
//! on the rename and the link closes.

use model::AgentTag;
use policy::Platform;

use crate::notes::{Ident, Known};

/// The most entries looked at in a folder renamed from where it holds such
/// files.
pub const FOLDER_WALK: usize = 4_096;

/// Whether the fail-closed path can show, cheaply, that a process is
/// outside every session, so that a late read of the rule's names by it is
/// let through rather than refused: the opening thread's own cgroup file,
/// `cgroup`, puts it at the root of Guard's hierarchy, named `hierarchy`, so in
/// no session's cgroup; the worker keeps no window, `windows`, for a session's
/// root that may not be moved yet, whose forks it takes in unmoved; and the
/// process started, `started`, in boot ticks, before `lineage_to`, the moment
/// up to which the worker last applied every process event, so that it is no
/// process forked since, which a script's root started while the worker is late
/// would be. Each is a read of `/proc` or an atomic one. A thread's own file,
/// which cannot be ending while its open waits, is read, not its process's.
/// Nothing read, or no hierarchy, as with sessions held by lineage alone,
/// shows nothing. What it cannot show: a process forked before that moment
/// that became a script's root by an exec the worker has not applied yet,
/// whose fork and exec straddle the worker's last drain, is let through.
pub fn shown_outside(cgroup: Option<&[u8]>, hierarchy: Option<&str>, windows: usize, started: Option<u64>, lineage_to: Option<u64>) -> bool {
    let (Some(cgroup), Some(name), Some(started), Some(to)) = (cgroup, hierarchy, started, lineage_to) else {
        return false;
    };
    windows == 0 && started < to && crate::membership::path_in(cgroup, name).as_deref() == Some("/")
}

/// How long the late path keeps a process's place in Guard's hierarchy,
/// found by the hierarchy's own lists, and how many such walks it makes a
/// second, so that a session breaking its own cgroup files cannot drive the
/// cost of answering every late event.
pub const MEMBER_KEEP: std::time::Duration = std::time::Duration::from_millis(250);
pub const MEMBER_WALKS: usize = 8;
const MEMBER_KEPT: usize = 256;

/// The late path's walks of the hierarchy's lists ([`MEMBER_KEEP`]): each
/// answer kept by process, and past [`MEMBER_WALKS`] in a second none made,
/// the answer then not had, which counts as in a session.
#[derive(Debug, Default)]
pub struct MemberCache {
    since: Option<std::time::Instant>,
    walks: usize,
    kept: std::collections::HashMap<(u32, Option<u64>), (std::time::Instant, Option<String>)>,
}

impl MemberCache {
    /// The place of `process`, by its pid and its start, so a pid given
    /// again is not taken for the process before, kept or found by `walk` at
    /// `now`.
    pub fn find(&mut self, process: (u32, Option<u64>), now: std::time::Instant, walk: impl FnOnce() -> Option<String>) -> Option<String> {
        if let Some((at, found)) = self.kept.get(&process)
            && now.saturating_duration_since(*at) < MEMBER_KEEP
        {
            return found.clone();
        }
        if self.since.is_none_or(|s| now.saturating_duration_since(s) >= std::time::Duration::from_secs(1)) {
            self.since = Some(now);
            self.walks = 0;
        }
        if self.walks >= MEMBER_WALKS {
            return None;
        }
        self.walks += 1;
        let found = walk();
        if self.kept.len() >= MEMBER_KEPT {
            self.kept.clear();
        }
        self.kept.insert(process, (now, found.clone()));
        found
    }
}

/// Whether a late requester counts as in a session at a place the late path
/// refuses only to one: `at`, its path in Guard's
/// hierarchy, from its cgroup file or else the hierarchy's own lists, None
/// where neither says. Outside only on the hierarchy's root with lineage
/// shown current for it, as [`shown_outside`] asks; anything it cannot
/// tell, a cgroup file that breaks or the hierarchy absent among them,
/// counts as in a session.
pub fn late_in_session(at: Option<&str>, windows: usize, started: Option<u64>, lineage_to: Option<u64>) -> bool {
    match (at, started, lineage_to) {
        (Some("/"), Some(s), Some(to)) => !(windows == 0 && s < to),
        _ => true,
    }
}

/// How long a script's open waits for the notes left unread at a drain's
/// bound, and how many it reads at a time meanwhile, where it waits for
/// R-022 alone: a budget kept small, since the one worker that answers every
/// open on the machine waits with it. What it costs is counted in the stats
/// line and measured in the Ubuntu VM.
pub const CATCH_UP: std::time::Duration = std::time::Duration::from_millis(5);
pub const CATCH_UP_NOTES: usize = 256;

/// How long an open waits for the notes left unread, and how many are read
/// at a time meanwhile: an open of a place, or of a file known as one or
/// held (`place`), for at most half the `deadline`, a whole drain's worth
/// (`drain`) at a time; a script's open that waits for R-022 alone (`script`,
/// [`waits_for_notes`]), for [`CATCH_UP`] or half the deadline, whichever is
/// less, [`CATCH_UP_NOTES`] at a time; any other open, not at all.
pub fn catch_up_budget(place: bool, script: bool, deadline: std::time::Duration, drain: usize) -> Option<(std::time::Duration, usize)> {
    match (place, script) {
        (true, _) => Some((deadline / 2, drain)),
        (false, true) => Some((CATCH_UP.min(deadline / 2), CATCH_UP_NOTES)),
        (false, false) => None,
    }
}

/// The log's line for a folder renamed from where it holds the rule's
/// files whose look ran past [`FOLDER_WALK`] entries: the budget and the rule,
/// never the folder's path, which may be a session's to choose.
pub fn folder_short_line() -> String {
    format!(
        "a folder renamed from where it holds files scripts may not read had more than {FOLDER_WALK} entries to look at: its files past them are known by their names alone (R-022)"
    )
}

/// The most files kept pinned, at the homes' fixed places, and the most
/// learnt, each a budget of its own.
pub const PINNED: usize = 65_536;
pub const LEARNT: usize = 65_536;

/// What a note teaches ([`from_note`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Learn {
    Nothing,
    /// The note's file was given a name at a home's fixed place: pinned
    /// there, in place of the file pinned at that name before ([`keep`]).
    Pin,
    /// The note's file is one of the rule's, at the note's path: learnt.
    File,
    /// The note's folder held such files at fixed names at the note's path,
    /// before a rename: each is looked at, one level down.
    Folder,
}

/// The real homes the rules cannot name by their places, each with a
/// stand-in the rules can, so that a path below one is judged as the same
/// path below its stand-in. The rules know a home on Linux by its place,
/// `/home/NAME` or `/root`; a home elsewhere, as `/var/home/NAME`, or one whose
/// field leads through a link to such a place, is taken from its account's home
/// field instead.
#[derive(Clone, Debug, Default)]
pub struct Homes {
    /// Each home's path, longest first, and its stand-in.
    other: Vec<(String, String)>,
}

impl Homes {
    /// The homes, each as its account's home field gives it and by its real
    /// path, every link along it followed. A home the rules name by its
    /// place, `/home/NAME` or `/root`, stands in for its real path, if that
    /// is elsewhere; any other home, and its real path, are given a stand-in
    /// of Guard's own, `/home/guard-home-N`, one for each home.
    pub fn new(homes: impl IntoIterator<Item = (String, String)>) -> Homes {
        let mut other: Vec<(String, String)> = Vec::new();
        for (n, (home, real)) in homes.into_iter().enumerate() {
            let (home, real) = (home.trim_end_matches('/'), real.trim_end_matches('/'));
            if !home.starts_with('/') {
                continue;
            }
            let stand_in = if named_by_place(home) { home.to_owned() } else { format!("/home/guard-home-{n}") };
            for p in [home, real] {
                if p.starts_with('/') && p != stand_in && !other.iter().any(|(q, _)| q == p) {
                    other.push((p.to_owned(), stand_in.clone()));
                }
            }
        }
        // The longest first, so a home inside another is matched as itself.
        other.sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
        Homes { other }
    }

    /// `path` as the rules name it: below a home in [`Homes::new`]'s list,
    /// the same path below its stand-in; else as it is.
    pub fn named<'a>(&self, path: &'a str) -> std::borrow::Cow<'a, str> {
        for (home, stand_in) in &self.other {
            if let Some(rest) = path.strip_prefix(home.as_str())
                && (rest.is_empty() || rest.starts_with('/'))
            {
                return std::borrow::Cow::Owned(format!("{stand_in}{rest}"));
            }
        }
        std::borrow::Cow::Borrowed(path)
    }

    /// `path` as the rules name it, a folder above a home elsewhere as the
    /// folder of homes, for what an `rm` of it would delete.
    pub fn named_for_rm(&self, path: &str) -> String {
        match self.other.iter().any(|(home, _)| home.strip_prefix(path).is_some_and(|rest| rest.starts_with('/'))) {
            true => "/home".to_owned(),
            false => self.named(path).into_owned(),
        }
    }

    /// [`is_secret`] of `path` as the rules name it.
    pub fn is_secret(&self, path: &str) -> bool {
        is_secret(&self.named(path))
    }

    /// [`walk_enters`] of `path` as the rules name it.
    pub fn walk_enters(&self, path: &str) -> bool {
        walk_enters(&self.named(path))
    }

    /// [`at_fixed_place`] of `path` as the rules name it.
    pub fn at_fixed_place(&self, path: &str) -> bool {
        at_fixed_place(&self.named(path))
    }
}

/// Whether the rules name the folder at `path` as a home by its place on
/// Linux, as `/home/NAME` or `/root`.
fn named_by_place(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    matches!(parts.as_slice(), ["home", name] if *name != "." && *name != "..") || parts == ["root"]
}

/// Whether `path` names a file the rule names, by Linux's places.
pub fn is_secret(path: &str) -> bool {
    policy::reads::secret_on(Platform::Linux, path).is_some()
}

/// Whether the start's walk of the homes goes into the folder at `path`.
pub fn walk_enters(path: &str) -> bool {
    policy::reads::walk_enters_on(Platform::Linux, path)
}

/// The files of the rule's a home keeps at fixed names, below the home,
/// each found by its name at the start before any folder is listed, so that
/// no number of entries a session makes in a home crowds them out of the
/// walk. `~/.zsh_sessions`' files and the home's own `.env.*` have no fixed
/// names, and are found by the listing.
pub const FIXED: [&str; 25] = [
    ".bash_history",
    ".zsh_history",
    ".sh_history",
    ".histfile",
    ".local/share/fish/fish_history",
    ".python_history",
    ".node_repl_history",
    ".psql_history",
    ".mysql_history",
    ".irb_history",
    ".rediscli_history",
    ".sqlite_history",
    ".mongodb/mongosh/mongosh_repl_history",
    ".cassandra/cql_history",
    ".vault-token",
    ".pgpass",
    ".my.cnf",
    ".claude.json",
    ".codex/config.toml",
    ".mcp.json",
    ".cursor/mcp.json",
    ".gemini/settings.json",
    ".env",
    ".envrc",
    ".config/Claude/claude_desktop_config.json",
];

/// The most entries the walk lists in one home, a budget each home has of
/// its own.
pub const PER_HOME_WALK: usize = 16_384;

/// The homes the start's walk goes into: those `--home` gives, `given`, root's
/// `/root`, and the home field of each account in `/etc/passwd`'s text,
/// `passwd`, whose uid is 1000 or more but the kernel's overflow account,
/// 65534; each absolute, not `/`, once, without a trailing slash. A system
/// account's home is no developer's.
pub fn walk_homes(passwd: &str, given: &[String]) -> Vec<String> {
    let real = passwd.lines().filter_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        let uid: u32 = f.get(2)?.parse().ok()?;
        let home = f.get(5)?.trim_end_matches('/');
        (uid >= 1000 && uid != 65_534 && home.starts_with('/')).then(|| home.to_owned())
    });
    let mut homes: Vec<String> = given.iter().map(|h| h.trim_end_matches('/').to_owned()).chain(std::iter::once("/root".to_owned())).chain(real).filter(|h| !h.is_empty()).collect();
    homes.sort();
    homes.dedup();
    homes
}

/// Walk the home at `home` for the rule's files: first each of [`FIXED`] by
/// its name, pinned where it is a file, or a link to one, as the listing
/// pins them; then a listing of the home and the folders `walk_enters`
/// names, at most `budget` entries, pinning each file `is_secret` names.
/// `ident` gives a file's identity by its path, following a link or not.
/// Gives what the listing did.
pub fn walk_home(
    home: &str,
    budget: usize,
    is_secret: &dyn Fn(&str) -> bool,
    walk_enters: &dyn Fn(&str) -> bool,
    ident: &dyn Fn(&str, bool) -> Ident,
    known: &mut Known,
    guard: &crate::shares::Guard,
) -> crate::notes::Walked {
    use std::os::unix::fs::MetadataExt;
    for rel in FIXED {
        let path = format!("{}/{rel}", home.trim_end_matches('/'));
        if !guard.allows(&path) {
            continue;
        }
        let Ok(lm) = std::fs::symlink_metadata(&path) else { continue };
        if lm.is_dir() {
            continue;
        }
        known.pin((lm.dev(), lm.ino()), ident(&path, false), &path, true);
        if lm.file_type().is_symlink()
            && !guard.leads_to_share(&path)
            && let Ok(t) = std::fs::metadata(&path)
            && !t.is_dir()
        {
            known.pin((t.dev(), t.ino()), ident(&path, true), &path, false);
        }
    }
    crate::notes::walk_places(&[home.to_owned()], budget, is_secret, walk_enters, ident, known, guard)
}

/// Whether `path` is a file of the rule's at one of a home's fixed places,
/// in a folder the start's walk goes into: a file at such a name is pinned
/// rather than learnt.
pub fn at_fixed_place(path: &str) -> bool {
    is_secret(path) && path.rsplit_once('/').is_some_and(|(folder, _)| walk_enters(folder))
}

/// Keep the file at `key`, of identity `ident`, as the rule's file at
/// `path`: pinned there with `pin`, in place of the file pinned at that
/// name before, so that saves keep it kept (`Known::repin`); else, or past
/// the pinned budget, learnt.
pub fn keep(known: &mut Known, key: (u64, u64), ident: Ident, path: &str, pin: bool) {
    if !(pin && known.repin(key, ident.clone(), path)) {
        known.place(key, ident, path);
    }
}

/// What an open in a session of the file at `key`, by the name the kernel
/// gives, `name`, teaches and asks. An open by one of the rule's names from
/// a session whose class does not refuse such reads, an agent's, makes its
/// file known by its file from then, pinned at a home's fixed place and
/// learnt elsewhere ([`keep`]); one removed since it was opened by the name
/// it had. A script's own opens teach nothing, so that no script can fill
/// what is learnt with files of its own at the rule's names. An open by any other name, from a
/// session whose class refuses such reads, or by the name of a project's list of its settings,
/// gives the path its file is known by as the rule's, if it is (`Known::place_of`, which drops an
/// entry that is not the same file by its identity). `ident` gives the opened file's identity,
/// asked only for an agent's open of a file of the rule's, or a script's of a key known.
/// Names are judged as `homes` names them, and kept by their real paths.
pub fn seen_in(homes: &Homes, known: &mut Known, tag: &AgentTag, name: Option<&[u8]>, key: Option<(u64, u64)>, ident: impl Fn() -> Ident) -> Option<String> {
    let key = key?;
    let text = name.map(|n| String::from_utf8_lossy(n.strip_suffix(b" (deleted)").unwrap_or(n)).into_owned());
    let refused = tag.profile().secret_reads_refused;
    if let Some(t) = text.filter(|t| homes.is_secret(t)) {
        if !refused {
            keep(known, key, ident(), &t, homes.at_fixed_place(&t));
        }
        if !(refused && policy::reads::is_template(&t)) {
            return None;
        }
    }
    if !refused {
        return None;
    }
    known.place_of(key, ident).map(|p| p.path.clone())
}

/// [`seen_in`] with no home but those the rules name by their places.
#[cfg(test)]
pub fn seen(known: &mut Known, tag: &AgentTag, name: Option<&[u8]>, key: Option<(u64, u64)>, ident: impl Fn() -> Ident) -> Option<String> {
    seen_in(&Homes::default(), known, tag, name, key, ident)
}

/// Whether an open, by a process of the session `tag` if any, waits for the
/// notes left unread at a drain's bound before it is decided, as an open of
/// a place does: an open, not a run, from a session whose class refuses such
/// reads, since a rename those notes have not yet told of may have given the
/// file it opens one of the rule's files, under a name that says nothing of it.
/// Not while R-022's rename and link programs are attached, `renames_refused`:
/// no rename or link a script made can then be among those notes, only one
/// from outside every session, which on macOS makes a
/// plain file.
pub fn waits_for_notes(tag: Option<&AgentTag>, exec: bool, renames_refused: bool) -> bool {
    !exec && !renames_refused && tag.is_some_and(|t| t.profile().secret_reads_refused)
}

/// What a note of `mask` at `path` teaches, `path` being the entry's new
/// name for a create, a link or a rename to it, and its old one for a
/// rename from it (`FAN_MOVED_FROM`): a file given a name at a home's fixed
/// place ([`Learn::Pin`]); a file at, or renamed from, one of the rule's
/// names anywhere else ([`Learn::File`]); or a folder renamed from a place
/// where it holds such files at fixed names, `.cursor`, `.gemini`,
/// `~/.zsh_sessions`, fish's and Claude's desktop app's ([`Learn::Folder`]).
/// A folder made or put at such a place holds its files under their names
/// there; a project, or a folder above a home's places, keeps its files'
/// names, which the start's walk knows below a home. Only a note whose
/// process is outside every session teaches: `outside` says so, asked only of a
/// note that would teach. A session's own files at the rule's names are its own
/// and need no learning, and a script's rename or link of the developer's file
/// is not refused on Linux in any case, a limit the docs state. `path` is
/// judged as `homes` names it.
pub fn from_note_in(homes: &Homes, mask: u64, path: &str, outside: impl FnOnce() -> bool) -> Learn {
    use crate::notes::{FAN_CREATE, FAN_MOVED_FROM, FAN_MOVED_TO, FAN_ONDIR};
    if mask & (FAN_CREATE | FAN_MOVED_TO | FAN_MOVED_FROM) == 0 {
        return Learn::Nothing;
    }
    let what = if mask & FAN_ONDIR != 0 {
        let held = mask & FAN_MOVED_FROM != 0 && policy::reads::protected_at_on(Platform::Linux, &homes.named(path)).is_some();
        if held { Learn::Folder } else { Learn::Nothing }
    } else if !homes.is_secret(path) {
        Learn::Nothing
    } else if mask & (FAN_CREATE | FAN_MOVED_TO) != 0 && homes.at_fixed_place(path) {
        Learn::Pin
    } else {
        Learn::File
    };
    if what == Learn::Nothing || !outside() {
        return Learn::Nothing;
    }
    what
}

/// [`from_note_in`] with no home but those the rules name by their places.
#[cfg(test)]
pub fn from_note(mask: u64, path: &str, outside: impl FnOnce() -> bool) -> Learn {
    from_note_in(&Homes::default(), mask, path, outside)
}

/// Act on a note as [`from_note`] says, through the notification group that
/// read it: the file the note's child names, if it is a regular file, kept
/// at `path` by its device, inode and identity; or each regular file of the
/// rule's directly in the folder it names, at its name below `path`, at
/// most [`FOLDER_WALK`] looked at, no link followed (`walk_put`). False
/// when a folder's look ran past its budget, for the log to say
/// ([`folder_short_line`]).
#[cfg(target_os = "linux")]
pub fn learn_from_note(group: &crate::notes::NotifyGroup, known: &mut Known, homes: &Homes, note: &crate::notes::Note, path: &str, outside: impl FnOnce() -> bool) -> bool {
    use crate::notes::Object;
    let Some(child) = note.child.as_ref() else { return true };
    match from_note_in(homes, note.mask, path, outside) {
        Learn::Nothing => true,
        what @ (Learn::Pin | Learn::File) => {
            if let (Object::File | Object::Empty | Object::LinkedFile, Some(key)) = group.object(child) {
                keep(known, key, group.ident(child), path, what == Learn::Pin);
            }
            true
        }
        Learn::Folder => group.walk_put(child, path, FOLDER_WALK, &|_| false, &|p| homes.is_secret(p), &mut |e| {
            if !e.link {
                known.place(e.key, e.ident, &e.path);
            }
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A place found by the hierarchy's lists is kept a
    /// moment by process, and no more than a few walks are made a second,
    /// whatever the processes asking.
    #[test]
    fn the_late_paths_walks_of_the_hierarchy_are_kept_and_bounded() {
        let mut cache = MemberCache::default();
        let start = std::time::Instant::now();
        let walked = std::cell::Cell::new(0);
        let walk = || {
            walked.set(walked.get() + 1);
            Some("/s1".to_owned())
        };
        assert_eq!(cache.find((10, Some(1)), start, walk).as_deref(), Some("/s1"));
        assert_eq!(cache.find((10, Some(1)), start + MEMBER_KEEP / 2, walk).as_deref(), Some("/s1"));
        assert_eq!(walked.get(), 1, "kept");
        for pid in 11..40 {
            cache.find((pid, Some(1)), start + MEMBER_KEEP / 2, walk);
        }
        assert_eq!(walked.get(), MEMBER_WALKS, "no more walks in the second");
        assert_eq!(cache.find((99, Some(1)), start + MEMBER_KEEP / 2, walk), None, "past the walks, not had");
        assert_eq!(cache.find((10, Some(1)), start + MEMBER_KEEP * 2, walk), None, "kept no longer, and still past the walks");
        assert_eq!(cache.find((99, Some(1)), start + std::time::Duration::from_secs(2), walk).as_deref(), Some("/s1"), "a second on");
        let walked_then = walked.get();
        cache.find((99, Some(2)), start + std::time::Duration::from_secs(2), walk);
        assert_eq!(walked.get(), walked_then + 1, "the same pid started anew is walked for");
    }

    /// A late requester is outside every session only on the
    /// hierarchy's root with lineage current for it; one in a session's
    /// cgroup, one neither its file nor the lists place, and one started
    /// after lineage's last step or with a window kept, count as in one.
    #[test]
    fn a_late_requester_counts_as_outside_only_where_shown() {
        assert!(!late_in_session(Some("/"), 0, Some(10), Some(20)));
        assert!(late_in_session(Some("/s1"), 0, Some(10), Some(20)));
        assert!(late_in_session(None, 0, Some(10), Some(20)), "neither its file nor the lists say");
        assert!(late_in_session(Some("/"), 0, Some(30), Some(20)), "started after lineage's last step");
        assert!(late_in_session(Some("/"), 1, Some(10), Some(20)), "a window kept");
        assert!(late_in_session(Some("/"), 0, None, Some(20)) && late_in_session(Some("/"), 0, Some(10), None));
    }
    use crate::notes::{Fid, FAN_CREATE, FAN_MOVED_FROM, FAN_MOVED_TO, FAN_ONDIR};
    use model::AgentKind;

    fn session(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "300.4".into(), root_token: crate::procs::token(300, 4), outer: None }
    }

    /// A note made outside every session teaches a file given one of the
    /// rule's names, by a create, a link or a rename into it, or renamed
    /// from one: at a home's fixed place, a file given the name is pinned
    /// there; anywhere else, or renamed away, it is learnt. A folder that
    /// held such files at fixed names, renamed from its place, is looked
    /// into. Nothing else is learnt, and whose the note is is asked only
    /// for a note that would teach.
    #[test]
    fn a_note_teaches_a_file_given_one_of_the_rules_names_or_renamed_from_one() {
        let outside = || true;
        let never = || -> bool { panic!("asked whose the note is") };
        for mask in [FAN_CREATE, FAN_MOVED_TO, FAN_MOVED_FROM, FAN_MOVED_FROM | FAN_CREATE] {
            let to = mask & (FAN_CREATE | FAN_MOVED_TO) != 0;
            for path in ["/home/dev/work/app/.env", "/home/dev/work/app/.env.example", "/home/dev/work/app/.cursor/mcp.json"] {
                assert_eq!(from_note(mask, path, outside), Learn::File, "{mask:#x} {path}");
            }
            for path in ["/home/dev/.bash_history", "/home/dev/.config/Claude/claude_desktop_config.json", "/root/.pgpass", "/home/dev/.env"] {
                assert_eq!(from_note(mask, path, outside), if to { Learn::Pin } else { Learn::File }, "{mask:#x} {path}");
            }
            for path in ["/home/dev/work/app/x", "/home/dev/.npmrc", "/home/dev/.bashrc", "/home/dev/.bash_history-1234.tmp"] {
                assert_eq!(from_note(mask, path, never), Learn::Nothing, "{mask:#x} {path}");
            }
        }
        for path in ["/home/dev/work/app/.cursor", "/home/dev/work/app/.gemini", "/home/dev/.zsh_sessions", "/home/dev/.local/share/fish", "/home/dev/.config/Claude"] {
            assert_eq!(from_note(FAN_MOVED_FROM | FAN_ONDIR, path, outside), Learn::Folder, "{path}");
            assert_eq!(from_note(FAN_MOVED_TO | FAN_ONDIR, path, never), Learn::Nothing, "{path}: its files are named by their names there");
            assert_eq!(from_note(FAN_CREATE | FAN_ONDIR, path, never), Learn::Nothing, "{path}: made empty");
        }
        assert_eq!(from_note(FAN_MOVED_FROM | FAN_ONDIR, "/home/dev/work/app", never), Learn::Nothing, "a project keeps its files' names");
        assert_eq!(from_note(FAN_MOVED_FROM | FAN_ONDIR, "/home/dev/.local", never), Learn::Nothing, "the walk knows what is below a home's folders");
        assert_eq!(from_note(0x08, "/home/dev/work/app/.env", never), Learn::Nothing, "no name given, none taken");
    }

    /// What is kept is the developer's to choose. A note teaches only when its
    /// process is outside every session, so a script's own files at the rule's
    /// names teach nothing and push nothing out, whatever their number; nor
    /// does a script's open of one. A file given a name at a home's fixed place
    /// outside every session, as an atomic save gives a history a new file at
    /// each save, is pinned there in place of the file pinned before, so the
    /// pinned stay one a name and no number of files learnt pushes one out.
    #[test]
    fn only_the_developers_changes_teach_and_a_homes_file_stays_pinned_through_a_save() {
        let id = |n: u8| Ident { handle: Some(Fid { fsid: [1; 8], kind: 1, handle: vec![n; 8] }), born: Some((i64::from(n), 0)) };
        for mask in [FAN_CREATE, FAN_MOVED_TO, FAN_MOVED_FROM] {
            for path in ["/home/dev/work/app/.env", "/home/dev/.bash_history"] {
                assert_eq!(from_note(mask, path, || false), Learn::Nothing, "a session's, or an unknown writer's: {mask:#x} {path}");
            }
        }
        assert_eq!(from_note(FAN_MOVED_FROM | FAN_ONDIR, "/home/dev/work/app/.cursor", || false), Learn::Nothing);
        // Small budgets, to see what is kept.
        let mut known = Known::with_limits(4, 3);
        let history = "/home/dev/.zsh_history";
        assert!(known.pin((1, 10), id(10), history, true), "found by the start's walk");
        // The developer's shell saves it by a rename: a new file at its name.
        keep(&mut known, (1, 11), id(11), history, true);
        keep(&mut known, (1, 12), id(12), history, true);
        assert!(known.place_of((1, 12), || id(12)).is_some_and(|p| p.path == history), "the latest save, pinned");
        assert!(known.place_of((1, 10), || id(10)).is_none(), "the file it replaced, no longer kept");
        assert_eq!(known.len(), 1, "one pinned for the name, whatever the saves");
        // A project's files the developer made are learnt, the oldest first
        // forgotten past the learnt budget; the pinned stays.
        for n in 0..10u64 {
            keep(&mut known, (2, n), id(2), "/home/dev/work/app/.env", false);
        }
        assert_eq!(known.len(), 1 + 3);
        assert!(known.place_of((1, 12), || id(12)).is_some(), "no number learnt pushes a pinned file out");
        // A script's own opens teach nothing, an agent's do.
        let (script, agent) = (session(AgentKind::InstallScript), session(AgentKind::ClaudeCode));
        let mut opens = Known::with_limits(4, 3);
        for n in 0..10u64 {
            assert_eq!(seen(&mut opens, &script, Some(format!("/home/dev/work/x/.env.{n}").as_bytes()), Some((3, n)), || id(3)), None);
        }
        assert_eq!(opens.len(), 0, "a script's opens of its own files at the rule's names");
        assert_eq!(seen(&mut opens, &agent, Some(b"/home/dev/work/app/.env"), Some((4, 0)), || id(4)), None);
        assert_eq!(opens.len(), 1, "an agent's open, learnt");
        assert_eq!(seen(&mut opens, &agent, Some(b"/home/dev/.pgpass"), Some((4, 1)), || id(5)), None);
        assert!(opens.place_of((4, 1), || id(5)).is_some(), "an agent's open at a home's fixed place");
    }

    /// A file of the rule's is known by its file once an open by its name
    /// or a walk has found it: a script's open of it by another name, a hard
    /// link's or a rename's, gives the path it is known by. Its identity
    /// decides, as R-013's places' does: a generation its owner changed
    /// keeps it, by its birth time; a number given to another file does
    /// not, and the stale entry is dropped. An agent's open by another name
    /// asks nothing, since the rule is not an agent's.
    #[test]
    fn a_file_of_the_rules_is_known_by_its_file_under_any_name() {
        let fid = |n: u8| Fid { fsid: [1; 8], kind: 1, handle: vec![n; 8] };
        let id = |n: u8, born: i64| Ident { handle: Some(fid(n)), born: Some((born, 0)) };
        let never = || -> Ident { panic!("the opened file's identity was read") };
        let (script, agent) = (session(AgentKind::InstallScript), session(AgentKind::ClaudeCode));
        let mut known = Known::default();
        let key = Some((2049, 77));
        // An agent's open of a project's .env by its name: known from now,
        // and judged by its name, so nothing to give.
        assert_eq!(seen(&mut known, &agent, Some(b"/home/dev/work/app/.env"), key, || id(1, 100)), None);
        let env = Some("/home/dev/work/app/.env".to_owned());
        assert_eq!(seen(&mut known, &script, Some(b"/tmp/x"), key, || id(1, 100)), env, "a hard link's or a rename's name");
        assert_eq!(seen(&mut known, &agent, Some(b"/tmp/x"), key, never), None, "an agent's");
        assert_eq!(seen(&mut known, &session(AgentKind::CiStep), Some(b"/tmp/x"), key, never), None, "a CI step's own");
        assert_eq!(seen(&mut known, &script, Some(b"/tmp/x"), key, || id(2, 100)), env, "its generation changed by its owner");
        assert_eq!(seen(&mut known, &script, Some(b"/tmp/y"), key, || id(3, 200)), None, "its number given to another file");
        assert_eq!(seen(&mut known, &script, Some(b"/tmp/y"), key, || id(2, 100)), None, "and the stale entry dropped");
        assert_eq!(seen(&mut known, &script, Some(b"/tmp/z"), Some((2049, 78)), never), None, "a key not known");
        assert_eq!(seen(&mut known, &script, Some(b"/tmp/z"), None, never), None, "no key");
        // A script's own open by the rule's name is judged by it, and
        // teaches nothing; an agent's open of one removed
        // since it was opened teaches it by the name it had.
        let pgpass = Some((2049, 90));
        assert_eq!(seen(&mut known, &script, Some(b"/home/dev/.pgpass"), pgpass, never), None);
        assert_eq!(seen(&mut known, &script, Some(b"/home/dev/work/p"), pgpass, never), None);
        let gone = Some((2049, 91));
        assert_eq!(seen(&mut known, &agent, Some(b"/home/dev/.vault-token (deleted)"), gone, || id(6, 400)), None);
        assert_eq!(seen(&mut known, &script, Some(b"/tmp/t"), gone, || id(6, 400)).as_deref(), Some("/home/dev/.vault-token"));
        // The home's own .npmrc is R-003's, a credential's, and not learnt.
        let npmrc = Some((2049, 92));
        assert_eq!(seen(&mut known, &agent, Some(b"/home/dev/.npmrc"), npmrc, never), None);
        assert_eq!(seen(&mut known, &script, Some(b"/tmp/n"), npmrc, never), None);
    }

    /// An open from a script's session waits for the notes left unread at a
    /// drain's bound, for at most half the deadline, as an open of a place
    /// does: a rename they have not yet told of may have given the file it
    /// opens one of the rule's files. No other open waits for them on this
    /// rule's account.
    #[test]
    fn a_scripts_open_waits_for_the_notes_left_unread() {
        for kind in [AgentKind::InstallScript, AgentKind::BuildScript] {
            assert!(waits_for_notes(Some(&session(kind)), false, false), "{kind:?}");
            assert!(!waits_for_notes(Some(&session(kind)), true, false), "{kind:?}: a run, which the rule does not judge");
        }
        for kind in [AgentKind::ClaudeCode, AgentKind::CiStep, AgentKind::SelfTest] {
            assert!(!waits_for_notes(Some(&session(kind)), false, false), "{kind:?}");
        }
        assert!(!waits_for_notes(None, false, false), "the developer's own");
    }

    /// While R-022's rename and link programs are
    /// attached, a script's open waits for no notes for R-022, since no
    /// rename or link a
    /// script made can be among them; only one from outside every session
    /// can, which on macOS makes a plain file. Without the programs the
    /// wait stays.
    #[test]
    fn a_scripts_open_waits_for_no_notes_while_its_renames_are_refused() {
        for kind in [AgentKind::InstallScript, AgentKind::BuildScript] {
            assert!(!waits_for_notes(Some(&session(kind)), false, true), "{kind:?}");
            assert!(waits_for_notes(Some(&session(kind)), false, false), "{kind:?}: the programs not attached");
        }
    }

    /// The walk goes into real homes alone, root's and those of accounts of uid
    /// 1000 or more, by each one's home field, and those `--home` gives, each
    /// once; a system account's, the kernel's overflow account's, a relative
    /// one and `/` are none.
    #[test]
    fn the_walk_goes_into_real_homes_alone() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
                      syslog:x:104:110::/home/syslog:/usr/sbin/nologin\n\
                      dev:x:1000:1000:Dev:/home/dev:/bin/bash\n\
                      also:x:1001:1001::/home/dev/:/bin/bash\n\
                      ops:x:1002:1002::/home/ops:/bin/zsh\n\
                      nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n\
                      odd:x:1003:1003::relative:/bin/sh\n\
                      slash:x:1004:1004::/:/bin/sh\n\
                      not a line\n\
                      short:x:1005\n";
        assert_eq!(walk_homes(passwd, &["/srv/ci".to_owned()]), ["/home/dev", "/home/ops", "/root", "/srv/ci"]);
        assert_eq!(walk_homes("", &[]), ["/root"], "root's, whatever the file says");
    }

    /// The fail-closed path lets a late read of the rule's names through only
    /// to a process it can show is outside every session, cheaply: the opening
    /// thread's line in Guard's hierarchy at its root, no window kept for a
    /// root that may not yet be moved, and the process started before the
    /// moment up to which the worker has applied every process event, so that
    /// it is no root the worker has not yet seen. Anything it cannot read, or
    /// no hierarchy, refuses.
    #[test]
    fn the_late_path_lets_through_only_a_process_shown_outside_every_session() {
        let name = "guard1a2b";
        let at_root = b"12:name=guard1a2b:/\n0::/user.slice/user-1000.slice/session-2.scope\n".as_slice();
        let in_one = b"12:name=guard1a2b:/install_script-812-4433\n0::/user.slice\n".as_slice();
        assert!(shown_outside(Some(at_root), Some(name), 0, Some(100), Some(200)));
        assert!(!shown_outside(Some(in_one), Some(name), 0, Some(100), Some(200)), "in a session's cgroup");
        assert!(!shown_outside(Some(at_root), Some(name), 1, Some(100), Some(200)), "a window kept");
        assert!(!shown_outside(Some(at_root), Some(name), 0, Some(200), Some(200)), "started as the worker last caught up, or after");
        assert!(!shown_outside(Some(at_root), Some(name), 0, Some(300), Some(200)));
        assert!(!shown_outside(Some(at_root), None, 0, Some(100), Some(200)), "sessions held by lineage alone");
        assert!(!shown_outside(None, Some(name), 0, Some(100), Some(200)), "its cgroup file not read");
        assert!(!shown_outside(Some(b"0::/user.slice\n"), Some(name), 0, Some(100), Some(200)), "no line of Guard's");
        assert!(!shown_outside(Some(at_root), Some(name), 0, None, Some(200)), "its start not read");
        assert!(!shown_outside(Some(at_root), Some(name), 0, Some(100), None), "the worker not yet caught up once");
    }

    /// An open of a place, or of a file known as one, waits for the notes left
    /// unread for at most half the deadline, as many at a time as a drain
    /// reads; a script's open that waits for R-022 alone waits a small budget
    /// of its own, a few milliseconds and a few hundred notes at a time, so
    /// that no script's opens hold the one worker that answers every open; any
    /// other open waits not at all.
    #[test]
    fn a_scripts_open_waits_for_the_notes_a_small_budget_alone() {
        use std::time::Duration;
        let d = Duration::from_millis(1000);
        assert_eq!(catch_up_budget(true, false, d, 4096), Some((Duration::from_millis(500), 4096)));
        assert_eq!(catch_up_budget(true, true, d, 4096), Some((Duration::from_millis(500), 4096)), "a place's wait is the longer");
        assert_eq!(catch_up_budget(false, true, d, 4096), Some((CATCH_UP, CATCH_UP_NOTES)));
        assert!(CATCH_UP <= Duration::from_millis(5) && CATCH_UP_NOTES <= 512, "small");
        assert_eq!(catch_up_budget(false, true, Duration::from_millis(4), 4096).map(|b| b.0), Some(Duration::from_millis(2)), "never past half a short deadline");
        assert_eq!(catch_up_budget(false, false, d, 4096), None);
    }

    /// A folder renamed from a place where it holds the rule's files, looked
    /// into past its budget, is said in the log, with the budget and the rule
    /// and no path, since the folder's name and its files' may be a session's
    /// to choose.
    #[test]
    fn a_folder_looked_into_past_its_budget_is_said() {
        let line = folder_short_line();
        assert!(line.contains(&FOLDER_WALK.to_string()) && line.contains("R-022"), "{line}");
        assert!(line.contains("by their names alone"), "{line}");
        assert!(!line.contains('/'), "no path: {line}");
    }

    /// A home the rules cannot name by its place, as `/var/home/NAME`, is taken
    /// from its account's home field, and so is a home's real path where its
    /// field leads through a link: the files below either are the rule's by
    /// their names, at a home's fixed places, and the walk goes into them. A
    /// folder merely beginning so, and paths outside every home, are as they
    /// were.
    #[test]
    fn a_home_outside_home_is_named_by_its_accounts_home_field() {
        let homes = Homes::new([
            ("/var/home/fed".to_owned(), "/var/home/fed".to_owned()),
            ("/home/dev".to_owned(), "/var/home/dev".to_owned()),
            ("/home/ops".to_owned(), "/home/ops".to_owned()),
            ("/srv/users/ci/".to_owned(), "/srv/users/ci".to_owned()),
        ]);
        for path in ["/var/home/fed/.pgpass", "/var/home/dev/.pgpass", "/srv/users/ci/.bash_history", "/home/ops/.pgpass"] {
            assert!(homes.is_secret(path), "{path}");
            assert!(homes.at_fixed_place(path), "{path}");
        }
        assert!(homes.walk_enters("/var/home/fed") && homes.walk_enters("/var/home/fed/.local/share"));
        assert!(homes.is_secret("/var/home/fed/work/app/.env"), "a name of the rule's in any folder");
        assert!(!homes.at_fixed_place("/var/home/fed/work/.pgpass"), "below a home, not at a fixed place");
        for path in ["/var/home/fedora/.pgpass", "/var/tmp/.pgpass", "/var/home/.pgpass"] {
            assert!(!homes.is_secret(path), "{path}");
        }
        assert!(!Homes::default().is_secret("/var/home/fed/.pgpass"), "with no such home, as before");
        assert_eq!(homes.named("/var/home/fed/.pgpass").as_ref(), homes.named("/var/home/fed/.pgpass").as_ref());
        assert_eq!(homes.named("/tmp/x").as_ref(), "/tmp/x");
        // The notes and the opens judge by the home field too.
        let mut known = Known::with_limits(PINNED, LEARNT);
        let (script, agent) = (session(AgentKind::InstallScript), session(AgentKind::ClaudeCode));
        assert_eq!(from_note_in(&homes, FAN_MOVED_TO, "/var/home/fed/.bash_history", || true), Learn::Pin);
        assert_eq!(seen_in(&homes, &mut known, &agent, Some(b"/var/home/fed/work/.env"), Some((9, 1)), || Ident::UNKNOWN), None);
        assert_eq!(seen_in(&homes, &mut known, &script, Some(b"/tmp/x"), Some((9, 1)), || Ident::UNKNOWN).as_deref(), Some("/var/home/fed/work/.env"), "kept by its real path");
    }

    /// Each home has a budget of its own, and its files at fixed places are
    /// found by their names before any folder is listed, so a home filled with
    /// entries a session made still has its history and its configuration known
    /// by their files; what a listing alone finds, `.env.*` in the home, is
    /// found within the budget.
    #[test]
    fn a_homes_fixed_files_are_known_however_full_the_home() {
        use std::os::unix::fs::MetadataExt;
        let base = std::env::temp_dir().join(format!("guardd-linux-reads-full-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for d in [".config/Claude", ".local/share/fish", "junk"] {
            std::fs::create_dir_all(base.join(d)).expect("a folder");
        }
        let fixed = [".bash_history", ".pgpass", ".config/Claude/claude_desktop_config.json", ".local/share/fish/fish_history"];
        for f in fixed {
            std::fs::write(base.join(f), "decoy, not a secret\n").expect("a decoy");
        }
        for n in 0..200 {
            std::fs::write(base.join(format!("junk-{n:03}")), "x").expect("an entry");
        }
        let root = base.to_str().expect("UTF-8").to_owned();
        let as_home = |p: &str| p.replacen(&root, "/home/dev", 1);
        let mut known = Known::with_limits(PINNED, LEARNT);
        let walked = walk_home(&root, 20, &|p| is_secret(&as_home(p)), &|p| walk_enters(&as_home(p)), &|_, _| Ident::UNKNOWN, &mut known, &crate::shares::Guard::none());
        assert!(!walked.complete, "the listing ran out of its budget");
        for rel in fixed {
            let m = std::fs::metadata(base.join(rel)).expect("there");
            assert!(known.place_of((m.dev(), m.ino()), || Ident::UNKNOWN).is_some(), "{rel}, by its name");
        }
        // A listing alone finds the rest, given room.
        std::fs::write(base.join(".env.local"), "decoy\n").expect("a decoy");
        let mut roomy = Known::with_limits(PINNED, LEARNT);
        assert!(walk_home(&root, 4_096, &|p| is_secret(&as_home(p)), &|p| walk_enters(&as_home(p)), &|_, _| Ident::UNKNOWN, &mut roomy, &crate::shares::Guard::none()).complete);
        let m = std::fs::metadata(base.join(".env.local")).expect("there");
        assert!(roomy.place_of((m.dev(), m.ino()), || Ident::UNKNOWN).is_some());
        // Every fixed name is a file of the rule's at a home's fixed place.
        for rel in FIXED {
            assert!(at_fixed_place(&format!("/home/dev/{rel}")), "{rel}");
        }
        std::fs::remove_dir_all(&base).expect("removed");
    }

    /// The walk of a home looks at nothing on a share: a fixed place whose
    /// folder is a mount of one, and a link at one that leads to one, are
    /// not looked at, and the fixed places beside them are known as before.
    #[test]
    fn the_walk_of_a_home_looks_at_no_fixed_place_on_a_share() {
        use std::os::unix::fs::MetadataExt;
        let base = std::env::temp_dir().join(format!("guardd-linux-reads-share-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("a folder");
        let base = std::fs::canonicalize(&base).expect("a real path");
        for d in [".local/share/fish", "nas"] {
            std::fs::create_dir_all(base.join(d)).expect("a folder");
        }
        for f in [".bash_history", ".local/share/fish/fish_history", "nas/target"] {
            std::fs::write(base.join(f), "decoy, not a secret\n").expect("a decoy");
        }
        std::os::unix::fs::symlink(base.join("nas/target"), base.join(".zsh_history")).expect("a link to the share");
        let root = base.to_str().expect("UTF-8").to_owned();
        let table = format!("24 1 8:2 / / rw - ext4 /dev/a rw\n25 24 0:40 / {root}/.local/share/fish rw - nfs4 n:/ rw\n26 24 0:41 / {root}/nas rw - cifs //w/s rw\n");
        let guard = crate::shares::Guard::of(crate::shares::Table::from_bytes(table.as_bytes()));
        let as_home = |p: &str| p.replacen(&root, "/home/dev", 1);
        let mut known = Known::with_limits(PINNED, LEARNT);
        walk_home(&root, 1_000, &|p| is_secret(&as_home(p)), &|p| walk_enters(&as_home(p)), &|_, _| Ident::UNKNOWN, &mut known, &guard);
        let key = |rel: &str| {
            let m = std::fs::metadata(base.join(rel)).expect("there");
            (m.dev(), m.ino())
        };
        assert!(known.place_of(key(".bash_history"), || Ident::UNKNOWN).is_some(), "a local fixed place is known");
        assert!(known.place_of(key(".local/share/fish/fish_history"), || Ident::UNKNOWN).is_none(), "a fixed place on a share is not looked at");
        let mut open = Known::with_limits(PINNED, LEARNT);
        walk_home(&root, 1_000, &|p| is_secret(&as_home(p)), &|p| walk_enters(&as_home(p)), &|_, _| Ident::UNKNOWN, &mut open, &crate::shares::Guard::none());
        assert!(open.place_of(key(".local/share/fish/fish_history"), || Ident::UNKNOWN).is_some(), "with no guard it is, so the guard is what passes it over");
        assert!(open.place_of(key("nas/target"), || Ident::UNKNOWN).is_some(), "and a link's target is known through the link, with none");
        assert!(known.place_of(key("nas/target"), || Ident::UNKNOWN).is_none(), "a link that leads to a share is not followed");
        std::fs::remove_dir_all(&base).expect("removed");
    }

    /// The start's walk of a home, with these predicates, knows the files it
    /// keeps at fixed places each by its file, and what a link there names
    /// as the link's place; it goes into no project, nor any folder that
    /// leads to no such place.
    #[test]
    fn the_walk_of_a_home_knows_its_files_at_fixed_places() {
        use std::os::unix::fs::MetadataExt;
        let base = std::env::temp_dir().join(format!("guardd-linux-reads-walk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for d in [".local/share/fish", ".zsh_sessions", ".codex", ".config/Claude", ".config/gh", "work/app/.cursor", "elsewhere"] {
            std::fs::create_dir_all(base.join(d)).expect("a folder");
        }
        let home_files = [
            ".bash_history",
            ".histfile",
            ".pgpass",
            ".env",
            ".claude.json",
            ".local/share/fish/fish_history",
            ".zsh_sessions/a.history",
            ".codex/config.toml",
            ".config/Claude/claude_desktop_config.json",
        ];
        let others = [".config/gh/hosts.yml", ".bashrc", ".npmrc", "work/app/.env", "work/app/.cursor/mcp.json", "elsewhere/kept"];
        for f in home_files.iter().chain(&others) {
            std::fs::write(base.join(f), "decoy, not a secret\n").expect("a decoy");
        }
        std::os::unix::fs::symlink(base.join("elsewhere/kept"), base.join(".vault-token")).expect("a link");
        let root = base.to_str().expect("UTF-8").to_owned();
        let as_home = |p: &str| p.replacen(&root, "/home/dev", 1);
        let mut known = Known::with_limits(PINNED, LEARNT);
        let walked = walk_home(&root, PER_HOME_WALK, &|p| is_secret(&as_home(p)), &|p| walk_enters(&as_home(p)), &|_, _| Ident::UNKNOWN, &mut known, &crate::shares::Guard::none());
        assert!(walked.complete);
        let mut at = |rel: &str| {
            let m = std::fs::metadata(base.join(rel)).expect("there");
            known.place_of((m.dev(), m.ino()), || Ident::UNKNOWN).map(|p| as_home(&p.path))
        };
        for rel in home_files {
            assert_eq!(at(rel), Some(format!("/home/dev/{rel}")), "{rel}");
        }
        assert_eq!(at("elsewhere/kept"), Some("/home/dev/.vault-token".to_owned()), "what a link at a place names");
        for rel in &others[..5] {
            assert_eq!(at(rel), None, "{rel}");
        }
        std::fs::remove_dir_all(&base).expect("removed");
    }
}
