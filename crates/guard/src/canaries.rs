//! `guard canaries` (R-030): plant decoy credentials in the developer's
//! home, take them away, and say where they are. Shared between macOS and
//! Linux, [`register_path`] and the few other platform differences kept
//! to named functions rather than a second copy of this module.
//!
//! Root decides and keeps the register, a root-only file in Guard's
//! configuration (`policy::tamper::REGISTER` on macOS, [`LINUX_REGISTER`]
//! on Linux) that no session may even read: on macOS under R-008's own
//! refusal; on Linux the file's mode alone keeps a session out, since
//! R-008 there refuses only writes made by an open.
//! Everything done in the developer's home is done as
//! the developer, by this program run again under their account: the
//! listing, the plan, the planting and the removal, so root never writes,
//! reads or removes a file in a folder another account can change. A
//! decoy is always a new file where nothing was (`O_EXCL`, never
//! following a link), and is removed only while it is still as planted:
//! the same file, the same modification time and, read once Guard no
//! longer watches it, the same contents. Root writes the register only
//! from what it checks again itself. Every change is refused inside a
//! session, as every change to Guard is.
//!
//! Linux limits: a decoy's
//! digest is never a real SHA-256, since `crate::update::crypto::sha256`
//! is CommonCrypto, all zeroes off macOS, which the register's own
//! validation already accepts (a file's digest need only be well
//! formed); no creation time is set (`set_born_and_changed` sets it on
//! macOS alone); and a known reader's `platform:ID`, `team:TEAMID:ID` or
//! `cdhash:HEX` is still the only form the register accepts (`reader add`
//! mirrors macOS's own identity syntax exactly), though no Linux process
//! carries one, so a reader named there is never matched; outside-session
//! touches are told rather than recorded for it, as `linux-client`'s own
//! watch already says.

use std::fs;
use std::io::{BufRead, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use control::protocol::{CallError, Op, Reply, Request, Status};
use policy::canary::{self, Canary, Contents, Kind, Listing, Plan, Planned, Register, State};
use serde::{Deserialize, Serialize};

use crate::admin;

pub const USAGE: &str = "\
usage: guard canaries list
       guard canaries on
       guard canaries off
       guard canaries reader add|remove IDENTITY

  list     where each decoy is, so you can tell one from a file of your own,
           and the known readers
  on       plant decoy credentials nothing legitimate reads, an AWS
           credentials copy in ~/.aws, a key in ~/.ssh and a folder of
           Guard's own under ~/.config, where each folder exists; every
           touch of one is told
  off      remove every decoy still as planted, and name any left
  reader   name a program, by code identity (platform:ID, team:TEAMID:ID or
           cdhash:HEX, never a path), whose touches are recorded and not
           told, such as a backup you run

Each asks for your password, and on macOS may use Touch ID instead, and
is refused inside an agent session.";

/// How long `off` waits for guardd to stop watching before it removes.
const UNWATCHED: Duration = Duration::from_secs(6);

/// What the developer's stage found of one entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Still as planted.
    Planted,
    /// Another file, or changed since planting: left alone.
    Changed,
    /// Nothing there.
    Gone,
    /// Removed now.
    Removed,
    /// A folder left because something else is in it.
    Kept,
    /// Could not be checked or removed, for a reason that says nothing
    /// about whether it changed.
    Unreadable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Found {
    pub id: String,
    pub outcome: Outcome,
}

/// The `IdentityFile` and `Include` values in an SSH configuration's text,
/// as written: keywords in any case, a value after spaces or `=`, comments
/// and empty lines skipped (ssh_config(5)).
pub fn ssh_values(text: &str) -> (Vec<String>, Vec<String>) {
    let (mut ids, mut includes) = (Vec::new(), Vec::new());
    for line in text.lines().take(100_000) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let split = line.find(|c: char| c.is_whitespace() || c == '=').unwrap_or(line.len());
        let (key, rest) = line.split_at(split);
        let value = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '=').trim();
        if value.is_empty() {
            continue;
        }
        match key.to_ascii_lowercase().as_str() {
            "identityfile" => ids.push(value.to_owned()),
            "include" => includes.extend(value.split_whitespace().map(str::to_owned)),
            _ => {}
        }
    }
    (ids, includes)
}

/// Every `IdentityFile` value in the developer's SSH configuration and the
/// system's, following `Include` one level, as `ssh` could read them.
/// Bounded: a configuration that cannot be read adds nothing.
pub fn identity_files(home: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let read = |path: &Path, follow: bool, out: &mut Vec<String>| {
        let Ok(text) = fs::read_to_string(path) else { return };
        let (ids, includes) = ssh_values(&text.chars().take(1 << 20).collect::<String>());
        out.extend(ids);
        if !follow {
            return;
        }
        for inc in includes.iter().take(32) {
            for p in included(home, path.parent().unwrap_or(home), inc) {
                let Ok(text) = fs::read_to_string(&p) else { continue };
                out.extend(ssh_values(&text.chars().take(1 << 20).collect::<String>()).0);
            }
        }
    };
    read(&home.join(".ssh/config"), true, &mut out);
    read(Path::new("/etc/ssh/ssh_config"), true, &mut out);
    out
}

/// The files an `Include` value names, relative to `dir` where not
/// absolute, with a `*` in its last part matching any name.
fn included(home: &Path, dir: &Path, value: &str) -> Vec<PathBuf> {
    let value = value.trim_matches('"');
    let path = match value.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None if value.starts_with('/') => PathBuf::from(value),
        None => dir.join(value),
    };
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if !name.contains('*') {
        return vec![path];
    }
    let (before, after) = name.split_once('*').unwrap_or((&name, ""));
    let Some(parent) = path.parent() else { return Vec::new() };
    let Ok(entries) = fs::read_dir(parent) else { return Vec::new() };
    entries
        .flatten()
        .take(256)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(before) && n.ends_with(after) && n.len() >= before.len() + after.len())
        .map(|n| parent.join(n))
        .collect()
}

/// Whether `home` lies in a git working tree, where a broad `git add` would
/// take a decoy: a `.git` in it or a folder above it, or a bare repository
/// in it whose configured work tree is the home, as dotfiles are often kept.
pub fn in_git_tree(home: &Path) -> bool {
    if home.ancestors().any(|d| fs::symlink_metadata(d.join(".git")).is_ok()) {
        return true;
    }
    // `~/.ssh` or `~/.aws` kept as a repository of its own,
    // and dotfile managers whose repository lies deeper with the home as
    // its work tree: yadm's places, before and after its 3.0 (yadm's own
    // documentation, not confirmed).
    let elsewhere = [".ssh/.git", ".aws/.git", ".local/share/yadm/repo.git", ".config/yadm/repo.git", ".yadm/repo.git"];
    if elsewhere.iter().any(|p| fs::symlink_metadata(home.join(p)).is_ok()) {
        return true;
    }
    let Ok(entries) = fs::read_dir(home) else { return false };
    let home_s = home.to_string_lossy();
    entries.flatten().take(10_000).any(|e| {
        let dir = e.path();
        if !dir.join("HEAD").is_file() {
            return false;
        }
        let Ok(text) = fs::read_to_string(dir.join("config")) else { return false };
        text.lines().take(10_000).any(|l| {
            let l = l.trim();
            l.to_ascii_lowercase().starts_with("worktree")
                && l.split_once('=').is_some_and(|(_, v)| {
                    let v = v.trim().trim_matches('"').trim_end_matches('/');
                    v == home_s.trim_end_matches('/') || v == "~" || (v == ".." && dir.parent() == Some(home))
                })
        })
    })
}

/// The names directly in `dir`, None where it is not a folder. Bounded.
fn names_in(dir: &Path) -> Option<Vec<String>> {
    let m = fs::symlink_metadata(dir).ok()?;
    if !m.is_dir() {
        return None;
    }
    Some(fs::read_dir(dir).ok()?.flatten().take(10_000).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
}

/// 8 bytes from the system's random source.
fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut b);
    }
    u64::from_le_bytes(b)
}

/// The SHA-256 of `bytes` as 64 lower-case hex digits.
fn digest(bytes: &[u8]) -> String {
    policy::sha256_hex(&crate::update::crypto::sha256(bytes))
}

fn unix(t: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(u64::try_from(t).unwrap_or(0))
}

/// Make an SSH key at planting, as root: `ssh-keygen` writes it in Guard's
/// own folder, `folder`, at [`key_path`], and its public key is never
/// kept. The key is read only as a plain file of root's own with one name
/// and handed to the developer's stage on its standard input.
pub fn ssh_keygen_in(folder: &Path) -> Result<Vec<u8>, String> {
    let key = key_path(folder);
    let public = key.with_file_name(format!("{}.pub", key.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
    let made = std::process::Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .stdin(std::process::Stdio::null())
        .output();
    let bytes = match made {
        Ok(o) if o.status.success() => read_own_file(&key),
        Ok(o) => Err(format!("ssh-keygen ended with {}", o.status)),
        Err(e) => Err(format!("ssh-keygen could not be run: {e}")),
    };
    let _ = fs::remove_file(&key);
    let _ = fs::remove_file(&public);
    bytes
}

/// Where root's `ssh-keygen` writes a decoy key: a new name in Guard's own
/// folder under the register's temporary prefix, which R-008 refuses to
/// every session even to read, root's included, and never lets one write
/// (`policy::tamper::secret`); never a folder of the developer's, where a
/// session of their account could put a file of its own.
fn key_path(folder: &Path) -> PathBuf {
    folder.join(format!(".canaries.json.key-{:016x}", random_u64()))
}

/// The key root made, as the developer's stage is given it on standard
/// input: none given, none planted.
fn key_given(input: &str) -> Result<Vec<u8>, String> {
    if input.is_empty() {
        return Err("no SSH key was made to plant".into());
    }
    Ok(input.as_bytes().to_vec())
}

/// `bytes` as lower-case hex, with no embedded newline, so a two-phase
/// child's own stdin, read one line at a time, can still carry a key
/// whose own text may have lines of its own: the child's stdin cannot simply be
/// read to its end, since it must read a second line later, once root knows
/// whether to fill or abandon.
fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The inverse of `hex_encode`; empty on anything that is not plain hex
/// of even length, the same as no key given.
fn hex_decode(s: &str) -> Vec<u8> {
    if s.is_empty() || !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Vec::new();
    }
    (0..s.len()).step_by(2).filter_map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

/// One line of standard input, bounded to the same 1 MiB `read_input`
/// allows: a two-phase child's own `ContextualInput` line wraps a whole
/// register, up to `canary::MAX_REGISTER` (64 KiB) on its own, around the
/// queued slugs and the JSON itself, so a smaller cap here could silently
/// cut a large one short where the one-shot path never did.
fn read_line() -> Result<String, String> {
    let mut s = String::new();
    std::io::stdin().lock().take(1 << 20).read_line(&mut s).map_err(|e| e.to_string())?;
    Ok(s)
}

/// The contents of `path` if it is a regular file of this account's own
/// with one name, opened without following a link, and checked through
/// that descriptor.
fn read_own_file(path: &Path) -> Result<Vec<u8>, String> {
    let mut f = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path).map_err(|e| e.to_string())?;
    let m = f.metadata().map_err(|e| e.to_string())?;
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    if !m.is_file() || m.uid() != me || m.nlink() != 1 {
        return Err(format!("{} is not a plain file of this account's own with one name", path.display()));
    }
    let mut bytes = Vec::new();
    f.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    Ok(bytes)
}

/// Make and remove a few files of no use, so that the next decoy's inode
/// number is not the one after the last: APFS numbers new
/// files in order on a volume. In the developer's own temporary folder, on
/// the volume of the home where that is shared.
fn space_inodes() {
    let dir = std::env::temp_dir().join(format!("guard-canary-{:016x}", random_u64()));
    if fs::DirBuilder::new().mode(0o700).create(&dir).is_err() {
        return;
    }
    for i in 0..1 + random_u64() % 12 {
        let _ = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(dir.join(i.to_string()));
    }
    let _ = fs::remove_dir_all(&dir);
}

/// Each folder a plan plants in that is not its own, with its access and
/// modification times now, to be set back once planting is done: a new entry
/// would otherwise date the folder to the planting.
fn folder_times(plan: &Plan) -> Vec<(PathBuf, SystemTime, SystemTime)> {
    let own: Vec<&str> = plan.planted.iter().filter(|p| p.kind == Kind::Folder).map(|p| p.path.as_str()).collect();
    let mut seen: Vec<(PathBuf, SystemTime, SystemTime)> = Vec::new();
    for p in &plan.planted {
        let Some(parent) = Path::new(&p.path).parent() else { continue };
        if own.iter().any(|o| Path::new(o) == parent) || seen.iter().any(|(d, _, _)| d == parent) {
            continue;
        }
        if let Ok(m) = fs::symlink_metadata(parent)
            && m.is_dir()
            && let (Ok(a), Ok(t)) = (m.accessed(), m.modified())
        {
            seen.push((parent.to_owned(), a, t));
        }
    }
    seen
}

/// Plant `plan`, each entry a new file or folder where nothing is, with its
/// mode and its times set some months back (on macOS its creation time
/// too), and say what was planted. An entry that cannot be planted is left
/// out and said, with what it holds; nothing planted is ever replaced. The
/// folders it plants in keep their times, and decoys made one after another
/// do not get adjacent inode numbers. Each decoy's inode change time is left as
/// it falls, since no account can set it back.
///
/// Phase 1 then phase 2 at once, with no gate between them
/// ([`plant_phase1`], [`plant_phase2`]): the planting window this closes
/// is between the two, which only root's own orchestration, waiting for guardd
/// to confirm it watches the register phase 1's own entries were written into,
/// genuinely closes; a caller that needs that gate calls the two phases itself.
/// Kept for the callers and tests that need no gate.
pub fn plant(plan: &Plan, keygen: &dyn Fn() -> Result<Vec<u8>, String>) -> (Vec<Canary>, Vec<String>) {
    let (held, mut said) = plant_phase1(plan, keygen);
    let (planted, said2) = plant_phase2(held);
    said.extend(said2);
    (planted, said)
}

/// What phase 1 leaves open for phase 2 to fill, for one entry whose
/// contents are secret ([`Kind::is_decoy`]): the real bytes, still to be
/// written, and the descriptor's own change time and link count as phase 1
/// last saw them, so phase 2's own re-check can tell a genuine mutation
/// from nothing having happened at all. A folder or an ignore file, whose
/// contents hold nothing secret, needs none of this: phase 1 leaves it
/// whole, and phase 2 only ever confirms it.
struct Fill {
    file: fs::File,
    bytes: Vec<u8>,
    ctime: (i64, i64),
}

/// One entry as phase 1 leaves it: the register's own entry, `Pending`,
/// and, for a decoy whose contents are still to come, the open descriptor
/// phase 2 fills, never reopened by path.
pub struct Held {
    canary: Canary,
    fill: Option<Fill>,
}

impl Held {
    /// The pending register entry, before phase 2 ever runs.
    pub fn pending(&self) -> &Canary {
        &self.canary
    }
}

/// Phase 1: make each entry of `plan` a new file or folder where nothing
/// is, every placeholder of a decoy whose contents are secret empty and
/// mode 000, with its creation date set now, before anything names it in
/// a register anyone reads; a folder or an ignore file is made whole, with
/// nothing left for phase 2. Every held descriptor stays open, never
/// reopened by path, until phase 2 fills or abandons it. An entry that
/// cannot be planted is left out and said, with what it holds; nothing
/// planted is ever replaced. The folders planted in keep their times, put
/// back here, since nothing past this point changes them; and decoys made
/// one after another do not get adjacent inode numbers.
pub fn plant_phase1(plan: &Plan, keygen: &dyn Fn() -> Result<Vec<u8>, String>) -> (Vec<Held>, Vec<String>) {
    let (mut held, mut said) = (Vec::new(), Vec::new());
    let folders = folder_times(plan);
    let mut not_made: Option<String> = None;
    for p in &plan.planted {
        if not_made.as_deref().is_some_and(|f| policy::is_within(f, &p.path)) {
            said.push(format!("{} not planted: its folder was not", p.path));
            continue;
        }
        space_inodes();
        let p = &Planned { mtime: no_later_than(p.mtime, folder_limit(&folders, &p.path)), ..p.clone() };
        let made = match &p.contents {
            Contents::Folder => make_folder(p).map(|canary| Held { canary, fill: None }),
            // A marker's own contents are never secret, unlike a decoy's
            // made whole here, as a folder is, rather than through the
            // placeholder and fill split a decoy whose contents matter needs.
            Contents::Text(t) if p.kind.is_marker() => make_whole(p, t.as_bytes()).map(|canary| Held { canary, fill: None }),
            Contents::Text(t) => make_placeholder(p, t.as_bytes()),
            Contents::SshKey => keygen().and_then(|k| make_placeholder(p, &k)),
        };
        match made {
            Ok(h) => held.push(h),
            Err(e) => {
                said.push(format!("{} not planted: {e}", p.path));
                if p.kind == Kind::Folder {
                    not_made = Some(p.path.clone());
                }
            }
        }
    }
    // A folder's times last, since each file made in it moved them; through
    // its own descriptor, never a link put at its name. It last changed
    // when its newest file was made, and was born by its oldest. Known already
    // from each entry's own `Planned` times, which phase 2's own fill never
    // changes (it resets the same times, not new ones), so this runs here, in
    // phase 1, once.
    let inside = |folder: &str| -> Vec<(i64, i64)> {
        held.iter()
            .map(Held::pending)
            .filter(|c| Path::new(&c.path).parent() == Some(Path::new(folder)))
            .map(|c| (c.birth.unwrap_or(c.mtime), c.mtime))
            .collect()
    };
    let folder_times: Vec<(String, Option<(i64, i64)>)> = held
        .iter()
        .map(Held::pending)
        .filter(|c| c.kind == Kind::Folder)
        .map(|c| {
            let files = inside(&c.path);
            let span = files.iter().map(|f| f.0).min().zip(files.iter().map(|f| f.1).max());
            (c.id.clone(), span)
        })
        .collect();
    for h in held.iter_mut().filter(|h| h.canary.kind == Kind::Folder) {
        let c = &mut h.canary;
        let planned = plan.planted.iter().find(|p| p.id == c.id).map_or(c.mtime, |p| no_later_than(p.mtime, folder_limit(&folders, &p.path)));
        let (first, changed) = folder_times.iter().find(|(id, _)| *id == c.id).and_then(|(_, s)| *s).unwrap_or((planned, planned));
        match open_folder(&c.path).and_then(|f| set_born_and_changed(&f, first.min(planned), changed).and_then(|()| f.metadata())) {
            Ok(m) if (m.dev(), m.ino()) == (c.dev, c.ino) => {
                c.mtime = m.mtime();
                c.birth = born(&m);
            }
            Ok(_) => said.push(format!("{}: no longer the folder planted", c.path)),
            Err(e) => said.push(format!("{}: its times could not be set: {e}", c.path)),
        }
    }
    for (dir, a, t) in folders {
        if let Err(e) = open_folder(&dir.to_string_lossy()).and_then(|f| f.set_times(fs::FileTimes::new().set_accessed(a).set_modified(t))) {
            said.push(format!("{}: its times could not be put back: {e}", dir.display()));
        }
    }
    (held, said)
}

/// Phase 2: fill every placeholder phase 1 held open with its real
/// contents, and confirm every folder and ignore file phase 1 already
/// finished. Each decoy's own descriptor is re-checked first (`fill_one`):
/// any mismatch since phase 1 means something touched it before it was
/// watched, so it is reported, never filled, and removed only while
/// `path` is still genuinely that same file.
pub fn plant_phase2(held: Vec<Held>) -> (Vec<Canary>, Vec<String>) {
    let (mut planted, mut said) = (Vec::new(), Vec::new());
    for h in held {
        let path = h.canary.path.clone();
        let result = match h.fill {
            Some(f) => fill_one(&path, f, h.canary),
            None => Ok(Canary { state: State::Planted, ..h.canary }),
        };
        match result {
            Ok(c) => planted.push(c),
            Err(e) => said.push(e),
        }
    }
    (planted, said)
}

/// Abandon every placeholder phase 1 made: the gate failed, or was never
/// asked. Never filled; each removed while `path` is still genuinely the
/// file or folder planted, left as it is and said otherwise; nothing is
/// ever recorded as planted. `held`'s own order mirrors the plan's, parent
/// before child, so reversed it removes a folder's contents before the folder
/// itself.
fn abandon(mut held: Vec<Held>) -> (Vec<Canary>, Vec<String>) {
    held.reverse();
    let mut said = Vec::new();
    for h in held {
        let path = h.canary.path.clone();
        match fs::symlink_metadata(&path) {
            Ok(m) if (m.dev(), m.ino()) == (h.canary.dev, h.canary.ino) => {
                let removed = if h.canary.kind == Kind::Folder { fs::remove_dir(&path) } else { fs::remove_file(&path) };
                match removed {
                    Ok(()) => said.push(format!("{path}: abandoned, never watched")),
                    Err(e) => said.push(format!("{path}: abandoned but could not be removed, left behind: {e}")),
                }
            }
            _ => said.push(format!("{path}: no longer the file planted, left as it is")),
        }
    }
    (Vec::new(), said)
}

/// A folder opened as itself, never through a link.
fn open_folder(path: &str) -> std::io::Result<fs::File> {
    fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY).open(path)
}

/// Set a file's access and modification times, and on macOS its creation
/// time, to `t`.
fn set_times(f: &fs::File, t: i64) -> std::io::Result<()> {
    set_born_and_changed(f, t, t)
}

/// Set only a file's access and modification times to `t`, never its
/// creation date, which phase 1 alone sets, outside any session's watch
/// phase 2's own write bumps the modification time, so it is reset here to the
/// time planned, but the creation date, already right, must never be touched a
/// second time by a process whose write would then itself be the dated event,
/// at a moment guardd may by then be watching.
fn set_modified_only(f: &fs::File, t: i64) -> std::io::Result<()> {
    f.set_times(fs::FileTimes::new().set_accessed(unix(t)).set_modified(unix(t)))
}

/// Set a file's access and modification times to `changed`, and on macOS
/// its creation time to `born`.
fn set_born_and_changed(f: &fs::File, born: i64, changed: i64) -> std::io::Result<()> {
    let times = fs::FileTimes::new().set_accessed(unix(changed)).set_modified(unix(changed));
    #[cfg(target_os = "macos")]
    let times = {
        use std::os::macos::fs::FileTimesExt;
        times.set_created(unix(born))
    };
    #[cfg(not(target_os = "macos"))]
    let _ = born;
    f.set_times(times)
}

/// How far before its folder's last change an entry's time is put, at
/// most, when the time drawn for it is later.
const BEFORE_FOLDER: i64 = 14 * 86_400;

/// An entry's time `drawn`, no later than `limit`, the last change of the
/// folder it is planted under that was there before planting: an entry born
/// after its folder last changed is one only a folder set back shows. A later
/// time is put before `limit` by up to [`BEFORE_FOLDER`],
/// by how far past it the drawn time was.
fn no_later_than(drawn: i64, limit: Option<i64>) -> i64 {
    match limit {
        Some(l) if drawn >= l => l - 1 - (drawn - l) % BEFORE_FOLDER,
        _ => drawn,
    }
}

/// The last change of the nearest folder above `path` that was there before
/// planting, of `folders`.
fn folder_limit(folders: &[(PathBuf, SystemTime, SystemTime)], path: &str) -> Option<i64> {
    Path::new(path).ancestors().skip(1).find_map(|a| folders.iter().find(|(d, _, _)| d == a)).map(|(_, _, t)| unix_secs(*t))
}

/// `t` in seconds since the epoch, before it negative.
fn unix_secs(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

/// A file's creation time, in seconds since the epoch, where the system
/// keeps one.
fn born(m: &fs::Metadata) -> Option<i64> {
    let t = m.created().ok()?;
    i64::try_from(t.duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()
}

/// The register's entry for `p`, once made, from its own descriptor's
/// metadata, never a lookup by path a session could change in between
/// at `state`, with `size` and `digest` the entry's own, a pending
/// placeholder's its intended ones, not yet real.
fn entry(p: &canary::Planned, m: &fs::Metadata, size: u64, digest: Option<String>, state: State) -> Canary {
    Canary {
        id: p.id.clone(),
        kind: p.kind,
        path: p.path.clone(),
        dev: m.dev(),
        ino: m.ino(),
        digest,
        size,
        mode: p.mode,
        mtime: m.mtime(),
        birth: born(m),
        state,
        service: p.service.clone(),
        last_matched: None,
    }
}

/// Phase 1 of a decoy whose contents are secret: an empty, mode-000
/// placeholder, the only new file at its path (`O_EXCL`, never a link),
/// with its creation date set now, before any register names it: the
/// crucial reason this exists at all. An already-open `AuthSetAttrlist` of a
/// file's creation date is only ever read as a touch outside a session where a
/// register already watches that file (`crates/es-client/src/es.rs`'s
/// `decoy_changed`, called with no `dated` exemption from the no-session branch
/// of `on_change`, unlike the in-session branch, which does have one); setting
/// it before anything watches this path means that read never happens. The
/// descriptor stays open for phase 2's own fill, never reopened by path.
/// Refused if the new file inherited an access control list
/// (`control::trust::has_acl`), which would make its mode 000 no guard at
/// all, or if its list cannot be read.
fn make_placeholder(p: &canary::Planned, bytes: &[u8]) -> Result<Held, String> {
    make_placeholder_with(p, bytes, control::trust::has_acl)
}

/// [`make_placeholder`], the new file's list read by `acl`: apart so that a
/// host test can stand in for a list that cannot be read.
fn make_placeholder_with(p: &canary::Planned, bytes: &[u8], acl: impl Fn(&fs::File) -> Result<bool, String>) -> Result<Held, String> {
    let f = fs::OpenOptions::new().write(true).create_new(true).mode(0o0).custom_flags(libc::O_NOFOLLOW).open(&p.path).map_err(|e| e.to_string())?;
    let made = (|| -> Result<(Canary, (i64, i64)), String> {
        f.set_permissions(fs::Permissions::from_mode(0o0)).map_err(|e| e.to_string())?;
        if acl(&f).map_err(|e| format!("{e}, so whether mode 000 guards it cannot be told"))? {
            return Err("it inherited an access control list, which would make mode 000 no guard on it".into());
        }
        set_times(&f, p.mtime).map_err(|e| e.to_string())?;
        // One fstat for everything this needs, the entry's own fields and
        // the ctime baseline `fill_one` later re-checks: two separate
        // reads here would only add wall time to the already-narrow
        // window between the dated setattrlist just above and the
        // moment that baseline is actually taken.
        let m = f.metadata().map_err(|e| e.to_string())?;
        let ctime = (m.ctime(), m.ctime_nsec());
        Ok((entry(p, &m, bytes.len() as u64, Some(digest(bytes)), State::Pending), ctime))
    })();
    match made {
        Ok((canary, ctime)) => Ok(Held { canary, fill: Some(Fill { file: f, bytes: bytes.to_vec(), ctime }) }),
        Err(e) => {
            let _ = fs::remove_file(&p.path);
            Err(e)
        }
    }
}

/// Phase 2's own fill of one placeholder, `h`, at `path`, into the final
/// entry `pending` describes (its intended digest, size and mode already
/// known since phase 1): re-check the held descriptor first, still empty,
/// mode 000, one link, its change time unchanged since phase 1, and
/// `lstat(path)` still the same file; any mismatch means something
/// touched it before it was watched, so it is reported, never filled, and
/// unlinked only while `path` is still genuinely that file. Never reopens
/// `path` by name, even to write.
fn fill_one(path: &str, h: Fill, pending: Canary) -> Result<Canary, String> {
    let Fill { mut file, bytes, ctime } = h;
    let refuse = |why: String| -> Result<Canary, String> {
        if fs::symlink_metadata(path).is_ok_and(|m| (m.dev(), m.ino()) == (pending.dev, pending.ino)) {
            let _ = fs::remove_file(path);
        }
        Err(format!("{path}: {why}"))
    };
    let m = match file.metadata() {
        Ok(m) => m,
        Err(e) => return refuse(format!("its own descriptor could not be re-checked: {e}")),
    };
    if m.nlink() != 1 || m.len() != 0 || m.mode() & 0o7777 != 0 || (m.ctime(), m.ctime_nsec()) != ctime {
        return refuse("it changed before guardd was confirmed watching it, so it was never filled".into());
    }
    match fs::symlink_metadata(path) {
        Ok(lm) if (lm.dev(), lm.ino()) == (m.dev(), m.ino()) => {}
        _ => return refuse("it is no longer the file planted, so it was never filled".into()),
    }
    let written = (|| -> std::io::Result<fs::Metadata> {
        file.write_all(&bytes)?;
        file.sync_all()?;
        file.set_permissions(fs::Permissions::from_mode(pending.mode))?;
        set_modified_only(&file, pending.mtime)?;
        file.metadata()
    })();
    match written {
        Ok(m2) => Ok(Canary { dev: m2.dev(), ino: m2.ino(), mtime: m2.mtime(), state: State::Planted, ..pending }),
        Err(e) => refuse(format!("could not be filled: {e}")),
    }
}

/// A new folder at `p`'s path, never where anything is, its mode set
/// through its own descriptor: made whole in phase 1, confirmed `Planted` by
/// phase 2 with no further file operation, since a folder holds nothing secret.
fn make_folder(p: &canary::Planned) -> Result<Canary, String> {
    fs::DirBuilder::new().mode(p.mode).create(&p.path).map_err(|e| e.to_string())?;
    let f = open_folder(&p.path).map_err(|e| e.to_string())?;
    f.set_permissions(fs::Permissions::from_mode(p.mode)).map_err(|e| e.to_string())?;
    let m = f.metadata().map_err(|e| e.to_string())?;
    Ok(entry(p, &m, 0, None, State::Pending))
}

/// A new file at `p`'s path holding `bytes` whole, never where anything
/// is (`O_EXCL`, never following a link): for a marker, whose contents
/// are never secret (`Kind::is_marker`), there is nothing to hold back
/// for phase 2, so it is made whole here, as a folder is, with no
/// mode-000 window at all, and no second write once anything watches it.
fn make_whole(p: &canary::Planned, bytes: &[u8]) -> Result<Canary, String> {
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(p.mode).custom_flags(libc::O_NOFOLLOW).open(&p.path).map_err(|e| e.to_string())?;
    let made = (|| -> Result<Canary, String> {
        f.write_all(bytes).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        f.set_permissions(fs::Permissions::from_mode(p.mode)).map_err(|e| e.to_string())?;
        set_times(&f, p.mtime).map_err(|e| e.to_string())?;
        let m = f.metadata().map_err(|e| e.to_string())?;
        Ok(entry(p, &m, bytes.len() as u64, Some(digest(bytes)), State::Pending))
    })();
    if made.is_err() {
        let _ = fs::remove_file(&p.path);
    }
    made
}

/// Whether `c` is still as planted: the same file at its path, never a
/// link, of the size it was planted at; and with `deep`, for a file, the
/// same contents, which reads it. Never by its times, which a session may
/// change with no event Guard judges.
pub fn as_planted(c: &Canary, deep: bool) -> Outcome {
    let m = match fs::symlink_metadata(&c.path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Outcome::Gone,
        // An error here, EACCES included, says only that this read
        // could not tell; it is not evidence the file changed. Treating it as
        // Changed would let a session mode a folder away from the
        // developer's own account and have every decoy inside recorded
        // removed and stop being watched, reachable daily, since this check
        // runs on a schedule and not only at an admin's own upgrade. Left as
        // Planted, the next reconcile with the mode restored (or even without,
        // since lstat itself needs only the parent's search permission, not the
        // file's own) gets another look; nothing is lost by assuming still
        // planted when a read simply could not say.
        Err(_) => return Outcome::Planted,
    };
    if (m.dev(), m.ino()) != (c.dev, c.ino) {
        return Outcome::Changed;
    }
    if c.kind == Kind::Folder {
        return if m.is_dir() { Outcome::Planted } else { Outcome::Changed };
    }
    if !m.is_file() {
        return Outcome::Changed;
    }
    // A pending placeholder is mode 000, so this account cannot read it,
    // not even to find out its size matches: by metadata alone, either it
    // is still the empty placeholder phase 1 left (`m.len() == 0`), or
    // phase 2 has already filled it to its intended size but the
    // register has not yet been told so (a planting killed mid-way, or
    // still waiting on its own next write); either way it is still
    // `Planted` here, never `Changed`, and never read, so that "cannot
    // read it" is never mistaken for "it changed".
    if c.state == State::Pending {
        return if m.len() == 0 || m.len() == c.size { Outcome::Planted } else { Outcome::Changed };
    }
    if c.size != 0 && m.len() != c.size {
        return Outcome::Changed;
    }
    if deep {
        let mut bytes = Vec::new();
        let read = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&c.path)
            .and_then(|f| f.take(canary::MAX_REGISTER as u64 * 4).read_to_end(&mut bytes));
        // On Linux `digest` is always 64 zeroes (`crate::update::crypto::
        // sha256` is CommonCrypto, off macOS unbuilt), as is every digest
        // the register itself holds there,
        // so this comparison always passes: an accepted limit,
        // not a real content check there, left as is rather than closed
        // unasked. The file and dev/ino checks above still stand.
        if read.is_err() || c.digest.as_deref() != Some(digest(&bytes).as_str()) {
            return Outcome::Changed;
        }
    }
    Outcome::Planted
}

/// Remove each of `entries` still as planted: files first, then a folder
/// only once nothing else is in it. Reads each file, so only once Guard no
/// longer watches it. A removal refused for want of permission (as
/// `as_planted` above already answers its own read) says only that,
/// never `Kept` or `Changed`, which both claim to know something this
/// never found out.
pub fn remove(entries: &[Canary]) -> Vec<Found> {
    let files = entries.iter().filter(|c| c.kind != Kind::Folder);
    let folders = entries.iter().filter(|c| c.kind == Kind::Folder);
    files
        .chain(folders)
        .map(|c| {
            let outcome = match as_planted(c, true) {
                Outcome::Planted if c.kind == Kind::Folder => match fs::remove_dir(&c.path) {
                    Ok(()) => Outcome::Removed,
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Outcome::Unreadable,
                    Err(_) => Outcome::Kept,
                },
                Outcome::Planted => match fs::remove_file(&c.path) {
                    Ok(()) => Outcome::Removed,
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Outcome::Unreadable,
                    Err(_) => Outcome::Changed,
                },
                other => other,
            };
            Found { id: c.id.clone(), outcome }
        })
        .collect()
}

/// The register once `found`, what the developer's stage found or removed,
/// is taken in: a decoy removed or gone is off, one changed is left,
/// recorded as removed by the developer and named. With `off`, canaries are
/// off. The lines say what became of each.
pub fn taken_in(reg: &Register, found: &[Found], off: bool) -> (Register, Vec<String>) {
    let mut r = reg.clone();
    if off {
        r.on = false;
    }
    // Something mounted over Guard's own folder gives the folder's own entry a
    // different device, correctly Changed, but every file inside then
    // reads as gone from this view alone, not because any of them were
    // actually removed. Letting only the folder's OWN outcome retire it would
    // hold for one reconcile alone, since `reconcile` only ever re-checks what
    // is still `Planted`; the folder once retired would never come back into
    // `found` for the next pass to see the mount still there, and
    // everything under it would then be retired regardless. The folder's own
    // Changed is left exactly as inconclusive as its children's,
    // during an automatic reconcile (never an admin's own off or
    // uninstall, who would see the mount directly): it stays Planted for
    // as long as the mount does, checked again on every later pass, and
    // only a genuine Gone (the folder truly deleted, never reachable by
    // mounting over it) still retires it.
    let folder_changed = !off && reg.canaries.iter().any(|c| c.kind == Kind::Folder && found.iter().any(|f| f.id == c.id && f.outcome == Outcome::Changed));
    let mut lines = Vec::new();
    for c in r.canaries.iter_mut() {
        let Some(f) = found.iter().find(|f| f.id == c.id) else { continue };
        let outcome = if folder_changed { Outcome::Planted } else { f.outcome };
        let what = c.kind.what();
        match (outcome, off) {
            (Outcome::Removed, _) => {
                c.state = State::Off;
                lines.push(format!("removed {what}, {}", c.path));
            }
            (Outcome::Gone, true) => {
                c.state = State::Off;
                lines.push(format!("{what}, {}, was already gone", c.path));
            }
            (Outcome::Changed, true) => {
                c.state = State::Removed;
                lines.push(format!("left {what}, {}: it changed since it was planted, so it may be yours now", c.path));
            }
            (Outcome::Kept, true) => {
                c.state = State::Removed;
                lines.push(format!("left {what}, {}: something else is in it", c.path));
            }
            // `Unreadable` only ever comes from `remove`'s own refusal, so
            // only `off` (here) and uninstall, which both call it, ever
            // see it; an automatic reconcile never calls `remove` at all,
            // so it needs no arm in the `false` branch below, the same
            // asymmetry `Kept` already has for the same reason.
            (Outcome::Unreadable, true) => {
                c.state = State::Removed;
                lines.push(format!("left {what}, {}: it could not be checked or removed, so nothing can be said about whether it is still the decoy", c.path));
            }
            (Outcome::Gone | Outcome::Changed, false) if matches!(c.state, State::Planted | State::Pending) => {
                c.state = State::Removed;
                lines.push(format!("{what}, {}, is gone or changed: left removed, as it was left", c.path));
            }
            // A pending placeholder is left pending, never silently taken
            // as confirmed watched: only root's own orchestration, once
            // guardd has confirmed it, writes `Planted`. A planting killed
            // mid-way leaves it this way, named here rather than quietly
            // forgotten.
            (Outcome::Planted, false) if c.state == State::Pending => {
                // `on` alone never finishes or cleans up a pending entry left
                // this way; it either sees the register already `on` with
                // nothing confirmed `Planted` and still refuses, through
                // `carried`, until `off` removes it, which does.
                lines.push(format!("{what}, {}, is still pending: not yet confirmed watched; sudo guard canaries off removes it", c.path));
            }
            _ => {}
        }
    }
    (r, lines)
}

/// What a new planting keeps of the register before it: each decoy left in
/// place, recorded as removed, so that uninstall still names it. Refused while
/// any decoy from before is still planted or still pending (a planting killed
/// mid-way), as a removal cut short leaves one: those are taken off first.
pub fn carried(old: &Register) -> Result<Vec<Canary>, String> {
    if old.canaries.iter().any(|c| matches!(c.state, State::Planted | State::Pending)) {
        return Err("decoys from before are still planted or still pending: run sudo guard canaries off first".into());
    }
    Ok(old.canaries.iter().filter(|c| c.state == State::Removed).cloned().collect())
}

/// Of the entries carried over, `left`, the latest that fit in `room`, and
/// those the register has no room for.
fn carry(left: Vec<Canary>, room: usize) -> (Vec<Canary>, Vec<Canary>) {
    let mut latest: Vec<Canary> = left.into_iter().rev().collect();
    let dropped = latest.split_off(room.min(latest.len()));
    (latest, dropped)
}

/// What `on` says of the register it wrote, `canaries`, of which the
/// first `new` were planted now and the rest carried over, and of the
/// entries carried over it had no room for, `dropped`.
fn planted_lines(user: &str, canaries: &[Canary], new: usize, dropped: &[Canary]) -> Vec<String> {
    let (now, before) = canaries.split_at(new.min(canaries.len()));
    let decoys = now.iter().filter(|c| c.kind.is_decoy()).count();
    let line = |c: &Canary| format!("  {:<40} {}", c.kind.what(), c.path);
    let mut lines = vec![format!("Planted {decoys} decoy credentials for {user}, each a new file nothing legitimate reads:")];
    lines.extend(now.iter().map(line));
    if !before.is_empty() {
        lines.push("Kept in the register, left in place before and recorded as removed:".into());
        lines.extend(before.iter().map(line));
    }
    if !dropped.is_empty() {
        let paths: Vec<&str> = dropped.iter().map(|c| c.path.as_str()).collect();
        lines.push(format!("Not kept in the register, which has no room past {} entries: {}", canary::MAX_CANARIES, paths.join(" ")));
    }
    lines
}

/// The developer canaries are planted for.
#[derive(Clone, Debug)]
struct Developer {
    name: String,
    uid: u32,
    gid: u32,
    home: String,
}

/// The register's own path on Linux, root's alone: the same the installer
/// gives `guardd-linux --canaries-register`. On macOS
/// the register is `policy::tamper::REGISTER`, under R-008's own refusal
/// of a session's read; on Linux the file's mode alone keeps a session
/// out.
const LINUX_REGISTER: &str = "/etc/guard-linux/canaries";

/// [`register_path`] for `platform`, so both forms are host-tested.
fn register_path_on(platform: policy::Platform) -> &'static str {
    match platform {
        policy::Platform::Linux => LINUX_REGISTER,
        _ => policy::tamper::REGISTER,
    }
}

/// Where the register is, on whichever platform this runs.
fn register_path() -> &'static str {
    register_path_on(policy::Platform::HOST)
}

/// [`person_uid_floor`] for `platform`.
fn person_uid_floor_on(platform: policy::Platform) -> u32 {
    match platform {
        policy::Platform::Linux => 1000,
        _ => 500,
    }
}

/// The lowest user ID a person's own account has: 500 on macOS, 1000 on
/// Linux (Ubuntu's `useradd` default `UID_MIN`).
fn person_uid_floor() -> u32 {
    person_uid_floor_on(policy::Platform::HOST)
}

/// [`is_a_home`] for `platform`.
fn is_a_home_on(platform: policy::Platform, home: &str) -> bool {
    match platform {
        policy::Platform::Linux => home.starts_with("/home/") || home == "/root",
        _ => home.starts_with("/Users/"),
    }
}

/// Whether `home` is under a home root this platform keeps decoys in:
/// `/Users/` on macOS, `/home/` or `/root` on Linux.
fn is_a_home(home: &str) -> bool {
    is_a_home_on(policy::Platform::HOST, home)
}

/// The words `developer`'s own error names the home roots by.
fn home_root_words() -> &'static str {
    match policy::Platform::HOST {
        policy::Platform::Linux => "/home or /root",
        _ => "/Users",
    }
}

/// The account `uid`, from the account database: a person's, 500 or above
/// on macOS, 1000 or above on Linux.
fn developer(uid: u32) -> Result<Developer, String> {
    if uid < person_uid_floor() {
        return Err(format!("user ID {uid} is no person's account"));
    }
    let mut buf = vec![0 as libc::c_char; 1 << 14];
    // SAFETY: a passwd is plain data, and all zeroes is a valid one.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: `pw` and `found` are writable, and `buf` is writable for its
    // length, which the call is told.
    let rc = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut found) };
    if rc != 0 || found.is_null() || pw.pw_name.is_null() || pw.pw_dir.is_null() {
        return Err(format!("no account has user ID {uid}"));
    }
    // SAFETY: on success both point at C strings in `buf`.
    let (name, home) = unsafe { (std::ffi::CStr::from_ptr(pw.pw_name), std::ffi::CStr::from_ptr(pw.pw_dir)) };
    let (name, home) = (name.to_string_lossy().into_owned(), home.to_string_lossy().into_owned());
    if !is_a_home(&home) {
        return Err(format!("{name}'s home, {home}, is not under {}", home_root_words()));
    }
    Ok(Developer { name, uid, gid: pw.pw_gid, home })
}

/// The developer whose `sudo` this is, or the one `--user UID` names.
fn developer_named(args: &[String]) -> Result<Developer, String> {
    let uid = match args {
        [flag, uid] if flag == "--user" => uid.parse::<u32>().map_err(|_| format!("--user takes a user ID, not {uid:?}"))?,
        [] => std::env::var("SUDO_UID").ok().and_then(|u| u.parse().ok()).ok_or("run it with sudo from your own account")?,
        _ => return Err(USAGE.to_owned()),
    };
    developer(uid)
}

/// Start this program again as `dev`, at `stage`, its standard input and
/// output piped and its standard error inherited. Its environment is
/// only what it needs, and it runs from the root folder.
fn start_as_developer(dev: &Developer, stage: &str) -> Result<std::process::Child, String> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    let exe = std::env::current_exe().map_err(|e| format!("cannot find this program: {e}"))?;
    Command::new(exe)
        .args(["canaries", stage])
        .uid(dev.uid)
        .gid(dev.gid)
        .env_clear()
        .env("HOME", &dev.home)
        .env("USER", &dev.name)
        .env("LOGNAME", &dev.name)
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("TMPDIR", if cfg!(target_os = "linux") { "/tmp" } else { "/private/tmp" })
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("cannot run as {}: {e}", dev.name))
}

/// Run this program again as `dev`, at `stage`, with `input` on its
/// standard input, and take its standard output.
fn as_developer(dev: &Developer, stage: &str, input: &str) -> Result<String, String> {
    let mut child = start_as_developer(dev, stage)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.as_bytes()).map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!("as {}, {stage} ended with {}", dev.name, out.status));
    }
    String::from_utf8(out.stdout).map_err(|_| format!("as {}, {stage} said what is not text", dev.name))
}

/// A still-open child of `start_as_developer`'s own shape, holding every
/// placeholder it made open across the gate: phase 1's own result is its first
/// line, "fill" or anything else (read as "abandon") is then sent on its
/// standard input, and phase 2's own result, or the report of what was
/// abandoned, is its second line.
struct TwoPhaseChild {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    stdout: std::io::BufReader<std::process::ChildStdout>,
}

impl TwoPhaseChild {
    /// Start the child at `stage`, and give it `key` (empty for none) on
    /// its first line. Phase 1 is not asked for yet: a stage that reads
    /// more than its key before planting (`plant-contextual-two-phase-
    /// as-developer`'s own `ContextualInput`) needs `tell` first, or the
    /// child would block reading what root has not sent, while root
    /// blocks reading what the child has not yet written.
    fn start(dev: &Developer, stage: &str, key: &[u8]) -> Result<Self, String> {
        let mut child = start_as_developer(dev, stage)?;
        let mut stdin = child.stdin.take().ok_or("no standard input to the child")?;
        writeln!(stdin, "{}", hex_encode(key)).map_err(|e| e.to_string())?;
        let stdout = child.stdout.take().ok_or("no standard output from the child")?;
        Ok(TwoPhaseChild { child, stdin, stdout: std::io::BufReader::new(stdout) })
    }

    /// One more line on the child's own standard input, read before phase
    /// 1 runs.
    fn tell(&mut self, line: &str) -> Result<(), String> {
        writeln!(self.stdin, "{line}").map_err(|e| e.to_string())
    }

    /// Phase 1's own line, the child's first; an empty one (standard
    /// input closed with nothing said) is the child having ended before
    /// planting anything.
    fn phase1(&mut self) -> Result<String, String> {
        let mut line = String::new();
        self.stdout.read_line(&mut line).map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            let _ = self.child.wait();
            return Err("ended with no output before planting anything".into());
        }
        Ok(line)
    }

    /// Send `command` ("fill" or "abandon"), close standard input, read
    /// phase 2's own line, and wait for the child to exit.
    fn finish(mut self, command: &str) -> Result<String, String> {
        let _ = writeln!(self.stdin, "{command}");
        drop(self.stdin);
        let mut line = String::new();
        self.stdout.read_line(&mut line).map_err(|e| e.to_string())?;
        let status = self.child.wait().map_err(|e| e.to_string())?;
        if !status.success() {
            return Err(format!("ended with {status}"));
        }
        Ok(line)
    }
}

/// What the developer's stage of `plant` says.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Planting {
    planted: Vec<Canary>,
    said: Vec<String>,
}

/// Phase 1's own result, a two-phase child's first line, read back by
/// root before the register ever names any of `pending`.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Phase1Planting {
    pending: Vec<Canary>,
    said: Vec<String>,
}

/// What `plant-contextual-as-developer` reads on standard input: the
/// register as root checked it, and the slugs noticed since the last ask.
#[derive(Debug, Serialize, Deserialize)]
struct ContextualInput {
    register: Register,
    queued: Vec<String>,
}

/// `plant-contextual-as-developer`'s own work: plant whatever `input`'s
/// queue and register admit, through the same `plant` the fixed set uses.
/// A contextual decoy never needs a key, so `keygen` is never called.
fn plant_contextual(input: &str, now: i64, random: &mut dyn FnMut() -> u64) -> Result<String, serde_json::Error> {
    let ContextualInput { register, queued } = serde_json::from_str(input)?;
    let plan = canary::plan_contextual(&register, &canary::CATALOGUE, &queued, now, random);
    let (planted, mut said) = plant(&plan, &|| Err("a contextual decoy never needs a key".to_owned()));
    said.extend(plan.skipped.iter().map(|(k, why)| format!("{} not planted: {why}", k.what())));
    serde_json::to_string(&Planting { planted, said })
}

/// Standard input, bounded.
fn read_input() -> Result<String, String> {
    let mut s = String::new();
    std::io::stdin().take(1 << 20).read_to_string(&mut s).map_err(|e| e.to_string())?;
    Ok(s)
}

/// The developer's own stages, never run as root: plant in their home, or
/// check or remove the entries given on standard input.
fn developer_stage(stage: &str) -> Result<(), String> {
    if admin::is_root() {
        return Err("this stage runs as the developer, never as root".into());
    }
    let out = match stage {
        "plant-as-developer" => {
            let plan = fixed_plan()?;
            let key = key_given(&read_input()?);
            let (planted, mut said) = plant(&plan, &|| key.clone());
            said.extend(plan.skipped.iter().map(|(k, why)| format!("{} not planted: {why}", k.what())));
            serde_json::to_string(&Planting { planted, said })
        }
        "check-as-developer" | "remove-as-developer" => {
            let entries: Vec<Canary> = serde_json::from_str(&read_input()?).map_err(|e| e.to_string())?;
            let found: Vec<Found> = if stage == "remove-as-developer" {
                remove(&entries)
            } else {
                entries.iter().map(|c| Found { id: c.id.clone(), outcome: as_planted(c, false) }).collect()
            };
            serde_json::to_string(&found)
        }
        "plant-contextual-as-developer" => {
            let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)).unwrap_or(0);
            plant_contextual(&read_input()?, now, &mut random_u64)
        }
        _ => return Err(USAGE.to_owned()),
    };
    println!("{}", out.map_err(|e| e.to_string())?);
    Ok(())
}

/// This account's own plan, the listing `plant-as-developer` and
/// `plant-two-phase-as-developer` both build from the environment alone.
fn fixed_plan() -> Result<Plan, String> {
    let home = std::env::var("HOME").ok().filter(|h| is_a_home(h)).ok_or_else(|| format!("HOME is no home under {}", home_root_words()))?;
    let user = std::env::var("USER").unwrap_or_default();
    let (aws, ssh, config) = (names_in(&Path::new(&home).join(".aws")), names_in(&Path::new(&home).join(".ssh")), names_in(&Path::new(&home).join(".config")));
    let ids = identity_files(Path::new(&home));
    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)).unwrap_or(0);
    let listing = Listing {
        home: &home,
        user: &user,
        aws: aws.as_deref(),
        ssh: ssh.as_deref(),
        config: config.as_deref(),
        identity_files: &ids,
        in_git_tree: in_git_tree(Path::new(&home)),
        now,
    };
    Ok(canary::plan(&listing, &mut random_u64))
}

/// `plant-two-phase-as-developer`'s own phase 1: this account's own plan,
/// planted through its placeholder phase alone, with `key` (empty for
/// none) its decoy SSH key.
fn two_phase_fixed(key: &[u8]) -> Result<(Vec<Held>, Vec<String>), String> {
    let plan = fixed_plan()?;
    let (held, mut said) = plant_phase1(&plan, &|| if key.is_empty() { Err("no SSH key was made to plant".into()) } else { Ok(key.to_vec()) });
    said.extend(plan.skipped.iter().map(|(k, why)| format!("{} not planted: {why}", k.what())));
    Ok((held, said))
}

/// `plant-contextual-two-phase-as-developer`'s own phase 1: whatever
/// `input`'s queue and register admit, planted through the placeholder
/// phase alone. A contextual decoy never needs a key.
fn two_phase_contextual(input: &str, now: i64, random: &mut dyn FnMut() -> u64) -> Result<(Vec<Held>, Vec<String>), String> {
    let ContextualInput { register, queued } = serde_json::from_str(input).map_err(|e| e.to_string())?;
    let plan = canary::plan_contextual(&register, &canary::CATALOGUE, &queued, now, random);
    let (held, mut said) = plant_phase1(&plan, &|| Err("a contextual decoy never needs a key".to_owned()));
    said.extend(plan.skipped.iter().map(|(k, why)| format!("{} not planted: {why}", k.what())));
    Ok((held, said))
}

/// The developer's own two-phase stages, never run as root: phase 1 at
/// once, its own line written, then one more line read from standard
/// input, "fill" read literally and anything else (including nothing, at
/// the far end closed) read as "abandon", before phase 2 or abandoning
/// runs and its own line is written. The decoy key, or
/// `plant-contextual-two-phase-as-developer`'s own `ContextualInput`,
/// is read one line at a time (never to the end of input), since
/// standard input must still have a second line to read later, once root
/// knows whether to fill or abandon.
fn two_phase_as_developer(stage: &str) -> Result<(), String> {
    if admin::is_root() {
        return Err("this stage runs as the developer, never as root".into());
    }
    let key = hex_decode(read_line()?.trim());
    let (held, said) = match stage {
        "plant-two-phase-as-developer" => two_phase_fixed(&key)?,
        "plant-contextual-two-phase-as-developer" => {
            let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)).unwrap_or(0);
            two_phase_contextual(&read_line()?, now, &mut random_u64)?
        }
        _ => return Err(USAGE.to_owned()),
    };
    let pending: Vec<Canary> = held.iter().map(|h| h.pending().clone()).collect();
    println!("{}", serde_json::to_string(&Phase1Planting { pending, said }).map_err(|e| e.to_string())?);
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let command = read_line()?;
    let (planted, said2) = if command.trim() == "fill" { plant_phase2(held) } else { abandon(held) };
    println!("{}", serde_json::to_string(&Planting { planted, said: said2 }).map_err(|e| e.to_string())?);
    Ok(())
}

/// The register as root reads it, checked; None where there is none.
fn read_register() -> Result<Option<Register>, String> {
    let path = Path::new(register_path());
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => Register::parse(&control::trust::read_trusted(path, canary::MAX_REGISTER as u64)?).map(Some),
    }
}

/// Write the register, root's alone, mode 600, whole or not at all: never
/// what the daemon's own read would then refuse, which would take every
/// decoy off its watch, fixed and contextual alike.
fn write_register(r: &Register) -> Result<(), String> {
    write_register_at(Path::new(register_path()), r)
}

/// As [`write_register`], at `path` rather than the real register's own
/// fixed one, so the validation and the write can each be proven on a
/// scratch folder, never the host's own.
fn write_register_at(path: &Path, r: &Register) -> Result<(), String> {
    Register::parse(&r.render()).map_err(|e| format!("not writing a register that would be refused on its next read: {e}"))?;
    let dir = path.parent().ok_or("the register has no folder")?;
    let tmp = dir.join(format!(".canaries.json.{}", std::process::id()));
    control::trust::replace(path, &tmp, r.render().as_bytes(), 0o600).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Refused inside a session, as every change to Guard is; guardd must
/// answer, to say whether this is one.
fn outside_every_session() -> Result<(), String> {
    let st = admin::status().map_err(|e| format!("{e}; guardd must answer to tell whether this runs in a session"))?;
    admin::refuse_in_session(&st)
}

/// Wait until guardd watches `n` decoys, or is not running; whether it did.
fn watched(n: usize) -> bool {
    watched_by(n, admin::ask)
}

/// [`watched`], as `ask` answers. A refusal or a silence says neither, so it
/// asks again.
fn watched_by(n: usize, mut ask: impl FnMut() -> Result<Status, CallError>) -> bool {
    let start = Instant::now();
    loop {
        match ask() {
            Ok(st) if st.canaries.as_ref().is_some_and(|c| c.watched == n) => return true,
            Err(CallError::NotRunning(_)) => return n == 0,
            _ if start.elapsed() > UNWATCHED => return false,
            _ => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

/// How long root waits, once the register naming new pending placeholders
/// is written, for guardd to say it is genuinely watching that exact
/// register before a placeholder is ever filled with real contents: long
/// enough for guardd's own polling and reload, at most a second, with
/// headroom for a loaded machine.
const GATE_TIMEOUT: Duration = Duration::from_secs(15);

/// Whether a reported `loaded` fingerprint and `watched` count already
/// prove guardd is watching exactly the register named by
/// `expected_fingerprint`, with `expected_watched` entries: both
/// together, since the count alone is not enough. A reconcile that both
/// drops one decoy and adds another could coincidentally leave the count
/// unchanged while guardd has not reloaded yet; the fingerprint alone
/// tells them apart.
fn gate_passed(loaded: &[u64], watched: usize, expected_fingerprint: &[u64], expected_watched: usize) -> bool {
    !expected_fingerprint.is_empty() && loaded == expected_fingerprint && watched == expected_watched
}

/// Wait up to [`GATE_TIMEOUT`] for [`gate_passed`] to hold, polling
/// `admin::status`; false on a timeout or guardd never answering.
fn wait_for_gate(expected_fingerprint: &[u64], expected_watched: usize) -> bool {
    let start = Instant::now();
    loop {
        if let Ok(st) = admin::status()
            && let Some(c) = &st.canaries
            && gate_passed(&c.loaded, c.watched, expected_fingerprint, expected_watched)
        {
            return true;
        }
        if start.elapsed() > GATE_TIMEOUT {
            return false;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Whether `c` is still genuinely the developer's own file, where it was
/// said to be: the same device and inode planted, owned by `dev`, never
/// followed if it is now a link, and inside `dev`'s own home. Used twice:
/// of phase 1's own claims, before anything is named in the register at
/// all, and of phase 2's own final answer, before it is ever written in
/// as `Planted`.
fn still_the_developers(dev: &Developer, c: &Canary) -> bool {
    fs::symlink_metadata(&c.path).is_ok_and(|m| (m.dev(), m.ino()) == (c.dev, c.ino) && m.uid() == dev.uid) && policy::is_within(&dev.home, &c.path)
}

/// Phase 2's own final answer, `planted`, re-checked once more by
/// `still_the_developers` before any of it is ever written into the
/// register as `Planted`: root re-validates phase 1's own claims this same way,
/// before anything is named in the register at all. An entry that fails this is
/// dropped here and said, exactly as a phase 1 entry that fails the same
/// check is already dropped before ever being named.
fn revalidated(dev: &Developer, planted: Vec<Canary>, mut said: Vec<String>) -> (Vec<Canary>, Vec<String>) {
    let (ok, bad): (Vec<Canary>, Vec<Canary>) = planted.into_iter().partition(|c| still_the_developers(dev, c));
    for c in bad {
        said.push(format!("{}: not recorded as planted, it is no longer genuinely the developer's own file", c.path));
    }
    (ok, said)
}

/// Plant `pending`, phase 1's own result once root has checked it again,
/// through `child`: write the register `with(pending.clone())` gives,
/// every new entry `Pending`, then wait for the gate. The gate passed,
/// tell the child to fill, re-check its own final answer (`revalidated`),
/// and write the register `with` gives of what that leaves, `Planted`.
/// The gate not passed in time, tell the child to abandon instead, write
/// the register `with` gives of nothing new at all, and say why: no file
/// ever gets real contents, and nothing new is ever recorded as planted
/// `with` is asked only for this planting's own new entries; whatever else
/// belongs in the register is `with`'s own to carry in unchanged. Returns,
/// besides the register and what to say, how many of `pending` are genuinely
/// new in it: never `pending.len()` itself, since a refusal in `fill_one` or
/// the final re-check can drop some between the two.
fn gated_plant(dev: &Developer, child: TwoPhaseChild, pending: Vec<Canary>, with: impl Fn(Vec<Canary>) -> Register) -> Result<(Register, usize, Vec<String>), String> {
    let reg = with(pending);
    write_register(&reg)?;
    let expected_fingerprint = control::trust::fingerprint(Path::new(register_path())).unwrap_or_default();
    let expected_watched = reg.watched().len();
    if wait_for_gate(&expected_fingerprint, expected_watched) {
        let line = child.finish("fill")?;
        let Planting { planted, said } = serde_json::from_str(&line).map_err(|e| e.to_string())?;
        let (planted, said) = revalidated(dev, planted, said);
        let new = planted.len();
        let reg2 = with(planted);
        write_register(&reg2)?;
        Ok((reg2, new, said))
    } else {
        let _ = child.finish("abandon");
        let reg2 = with(Vec::new());
        write_register(&reg2)?;
        Err("guardd did not confirm watching the new register in time; nothing was planted".into())
    }
}

/// Whether `args` are ones `guard canaries` takes. The stages `guard` starts
/// itself by, and those guard-setup runs, are known by their first word.
pub fn check(args: &[String]) -> Result<(), String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["list" | "off" | "on" | "help" | "-h" | "--help"] | ["on", "--user", _] => Ok(()),
        ["reader", "add" | "remove", identity] => policy::Identity::parse_mac(identity).map(|_| ()),
        [stage, ..] if stage.ends_with("-as-developer") || matches!(*stage, "uninstall" | "reconcile") => Ok(()),
        _ => Err(USAGE.to_owned()),
    }
}

/// `guard canaries` on macOS.
pub fn run(args: &[String]) -> Result<(), String> {
    check(args)?;
    let first = args.first().map(String::as_str).unwrap_or_default();
    match first {
        "plant-as-developer" | "check-as-developer" | "remove-as-developer" | "plant-contextual-as-developer" => developer_stage(first),
        "plant-two-phase-as-developer" | "plant-contextual-two-phase-as-developer" => two_phase_as_developer(first),
        "uninstall" | "reconcile" if !admin::is_root() => Err("guard-setup runs this, as root".into()),
        "list" | "on" | "off" | "reader" if !admin::is_root() => {
            let mut all = vec!["canaries".to_owned()];
            all.extend(args.iter().cloned());
            Err(admin::as_root(&all))
        }
        "list" => list(),
        "on" => on(&args[1..]),
        "off" => off(),
        "reader" => reader(&args[1..]),
        "uninstall" => uninstall(),
        "reconcile" => reconcile(),
        "help" | "-h" | "--help" => {
            println!("{USAGE}");
            Ok(())
        }
        _ => Err(USAGE.to_owned()),
    }
}

/// Where each decoy is, so the developer can tell one from a file of their
/// own, and the known readers. Root's alone, outside every session.
fn list() -> Result<(), String> {
    if let Err(e) = outside_every_session() {
        // guardd not answering cannot say; a session's read of the register
        // is refused by guardd itself (R-008) whenever it runs.
        if !e.contains("must answer") {
            return Err(e);
        }
    }
    let Some(r) = read_register()? else {
        println!("Canaries are off: none planted. sudo guard canaries on plants them.");
        return Ok(());
    };
    println!("Canaries are {} for {}. The register is {}, root's alone.", if r.on { "on" } else { "off" }, r.user, register_path());
    for c in r.canaries.iter().filter(|c| c.kind != Kind::Folder || matches!(c.state, State::Planted | State::Pending)) {
        let state = match c.state {
            State::Planted => "planted",
            State::Pending => "pending",
            State::Removed => "left removed",
            State::Off => "off",
        };
        println!("  {state:<13} {:<40} {}", c.kind.what(), c.path);
    }
    match r.known_readers.as_slice() {
        [] => println!("No known readers: every touch outside a session is told, once a day per program."),
        readers => println!("Known readers, recorded and never told: {}", readers.join(", ")),
    }
    Ok(())
}

/// Plant the canaries as the developer and record them.
fn on(args: &[String]) -> Result<(), String> {
    outside_every_session()?;
    let dev = developer_named(args)?;
    let old = read_register()?;
    // `on` alone, with no genuinely watched entry, is a gate timeout's own
    // leftover (`with(Vec::new())` below still writes `on: true`), not a
    // live planting to leave alone: only a confirmed `Planted` entry means
    // there is really something running to not disturb. A stuck `Pending` entry
    // (a run crashed mid-flight, never a clean gate timeout, which already
    // abandons its own) is not treated as live here either, but still refused,
    // by `carried` just below, which already refuses on exactly that state and
    // names `off`.
    if let Some(r) = old.as_ref().filter(|r| r.on && r.canaries.iter().any(|c| c.state == State::Planted)) {
        println!("Canaries are on already for {}; sudo guard canaries list shows them.", r.user);
        return Ok(());
    }
    // What was left in place stays in the register, so that
    // uninstall still names it; and decoys still planted are removed first.
    let left = match &old {
        Some(r) => carried(r)?,
        None => Vec::new(),
    };
    // The decoy key, made by root where no session may read it or put a
    // file; none made, the developer's stage plants none and says why.
    let folder = Path::new(register_path()).parent().ok_or("the register has no folder")?;
    let key = match ssh_keygen_in(folder) {
        Ok(k) => k,
        Err(e) => {
            println!("  no decoy SSH key made: {e}");
            Vec::new()
        }
    };
    let readers = old.map(|r| r.known_readers).unwrap_or_default();
    let mut child = TwoPhaseChild::start(&dev, "plant-two-phase-as-developer", &key)?;
    let phase1: Phase1Planting = serde_json::from_str(&child.phase1()?).map_err(|e| e.to_string())?;
    let mut pending = Vec::new();
    for c in phase1.pending {
        // Checked again as root, never followed: the developer's file, where
        // it was said to be, inside their home.
        if still_the_developers(&dev, &c) {
            pending.push(c);
        } else {
            println!("  not recorded, not as pending: {}", c.path);
        }
    }
    let new = pending.len();
    let (kept, dropped) = carry(left, canary::MAX_CANARIES.saturating_sub(new));
    let with = {
        let dev = dev.clone();
        move |mut new: Vec<Canary>| -> Register {
            new.extend(kept.clone());
            Register { on: true, canaries: new, known_readers: readers.clone(), ..Register::new(&dev.name, dev.uid, &dev.home) }
        }
    };
    // Every entry guardd watches, the ignore files among them as markers
    // gated before any placeholder is ever filled with its real contents.
    let (reg, new_planted, said) = gated_plant(&dev, child, pending, with)?;
    for line in planted_lines(&dev.name, &reg.canaries, new_planted, &dropped) {
        println!("{line}");
    }
    for line in phase1.said.iter().chain(&said) {
        println!("  {line}");
    }
    println!("Every touch of one is told. sudo guard canaries list shows where they are; sudo guard canaries off removes them.");
    Ok(())
}

/// Remove every decoy still as planted or still pending, once guardd no
/// longer watches them, so the removal itself is not told; name any left.
fn take_away(reg: &Register) -> Result<(Register, Vec<String>), String> {
    let dev = developer(reg.uid)?;
    let planted: Vec<Canary> = reg.canaries.iter().filter(|c| matches!(c.state, State::Planted | State::Pending)).cloned().collect();
    if planted.is_empty() {
        return Ok((Register { on: false, ..reg.clone() }, Vec::new()));
    }
    let found: Vec<Found> = serde_json::from_str(&as_developer(&dev, "remove-as-developer", &serde_json::to_string(&planted).map_err(|e| e.to_string())?)?)
        .map_err(|e| e.to_string())?;
    Ok(taken_in(reg, &found, true))
}

fn off() -> Result<(), String> {
    outside_every_session()?;
    // Off already but with decoys still planted, as a removal cut short
    // leaves it, is taken off again.
    let Some(reg) = read_register()?.filter(|r| r.on || r.canaries.iter().any(|c| matches!(c.state, State::Planted | State::Pending))) else {
        println!("Canaries are off already.");
        return Ok(());
    };
    // Off in the register first: guardd stops watching, so the removal that
    // follows is not told as a touch.
    write_register(&Register { on: false, ..reg.clone() })?;
    if !watched(0) {
        return Err("guardd still watches the decoys; nothing was removed, and canaries stay off in the register".into());
    }
    let (after, lines) = take_away(&reg)?;
    write_register(&after)?;
    for l in &lines {
        println!("  {l}");
    }
    println!("Canaries are off.");
    Ok(())
}

/// Name a known reader, or forget one.
fn reader(args: &[String]) -> Result<(), String> {
    outside_every_session()?;
    let (add, spec) = match args {
        [verb, spec] if verb == "add" => (true, spec),
        [verb, spec] if verb == "remove" => (false, spec),
        _ => return Err(USAGE.to_owned()),
    };
    policy::Identity::parse_mac(spec)?;
    if let Some(why) = canary::reader_refused(spec).filter(|_| add) {
        return Err(format!("{spec}: {why}"));
    }
    let mut reg = match read_register()? {
        Some(r) => r,
        None => {
            let dev = developer_named(&[])?;
            Register::new(&dev.name, dev.uid, &dev.home)
        }
    };
    reg.known_readers.retain(|r| r != spec);
    if add {
        if reg.known_readers.len() >= canary::MAX_READERS {
            return Err(format!("{} known readers already", canary::MAX_READERS));
        }
        reg.known_readers.push(spec.clone());
    }
    write_register(&reg)?;
    println!("{} {spec}: its touches of a decoy outside every session are {}.", if add { "Named" } else { "Forgot" }, if add { "recorded and not told" } else { "told again" });
    Ok(())
}

/// For guard-setup's uninstall, with guardd stopped: remove every decoy
/// still as planted and say what became of each, for the receipt. The
/// register goes with Guard's folder.
fn uninstall() -> Result<(), String> {
    let reg = match read_register() {
        Ok(Some(r)) => r,
        Ok(None) => {
            println!("canaries: none planted");
            return Ok(());
        }
        Err(e) => {
            println!("canaries: the register could not be read, so nothing was removed: {e}");
            return Ok(());
        }
    };
    match take_away(&reg) {
        Ok((_, lines)) if lines.is_empty() => println!("canaries: none planted"),
        Ok((after, lines)) => {
            for l in &lines {
                println!("canaries: {l}");
            }
            let left: Vec<&str> = after.canaries.iter().filter(|c| c.state == State::Removed).map(|c| c.path.as_str()).collect();
            if !left.is_empty() {
                println!("canaries: left in place, as they are no longer as planted: {}", left.join(" "));
            }
        }
        Err(e) => println!("canaries: none removed: {e}"),
    }
    Ok(())
}

/// For guard-setup's upgrade: what is gone or changed since planting, by a
/// look that reads nothing, is recorded as left removed, and said.
fn reconcile() -> Result<(), String> {
    let Some(reg) = read_register()?.filter(|r| r.on) else {
        println!("canaries: off");
        return Ok(());
    };
    let dev = developer(reg.uid)?;
    let planted: Vec<Canary> = reg.canaries.iter().filter(|c| matches!(c.state, State::Planted | State::Pending)).cloned().collect();
    let found: Vec<Found> = serde_json::from_str(&as_developer(&dev, "check-as-developer", &serde_json::to_string(&planted).map_err(|e| e.to_string())?)?)
        .map_err(|e| e.to_string())?;
    let (mut after, mut lines) = taken_in(&reg, &found, false);
    reconcile_contextual(&dev, &mut after, &mut lines);
    if after != reg {
        write_register(&after)?;
    }
    println!("canaries: on, {} decoys planted", after.watched().iter().filter(|w| w.kind.is_decoy()).count());
    for l in &lines {
        println!("canaries: {l}");
    }
    Ok(())
}

/// A session's own noticing since the last ask, planted the same way the
/// fixed set is (through the same gated, two-phase orchestrator `on`
/// uses), into `reg`. The daemon may not be running, or there may be nothing
/// queued; either way this changes nothing and says nothing. A failed gate
/// leaves `reg` exactly as it was: `with` only ever adds to a clone of `reg`
/// taken before anything is attempted, so abandoning (`with(Vec::new())`)
/// writes back that same clone, nothing new in it.
fn reconcile_contextual(dev: &Developer, reg: &mut Register, lines: &mut Vec<String>) {
    let Ok(Reply::Noticed { slugs }) = crate::channel::call(&Request::new(Op::Noticed), admin::CALL) else {
        return;
    };
    if slugs.is_empty() {
        return;
    }
    let Ok(input) = serde_json::to_string(&ContextualInput { register: reg.clone(), queued: slugs }) else {
        return;
    };
    let Ok(mut child) = TwoPhaseChild::start(dev, "plant-contextual-two-phase-as-developer", &[]) else {
        return;
    };
    if child.tell(&input).is_err() {
        return;
    }
    let Ok(line) = child.phase1() else {
        return;
    };
    let Ok(phase1) = serde_json::from_str::<Phase1Planting>(&line) else {
        return;
    };
    let base = reg.clone();
    let with = move |new: Vec<Canary>| -> Register {
        let mut r = base.clone();
        r.canaries.extend(new);
        r
    };
    match gated_plant(dev, child, phase1.pending, with) {
        Ok((written, _new, said)) => {
            *reg = written;
            lines.extend(phase1.said);
            lines.extend(said);
        }
        Err(e) => lines.push(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a daemon that is not there watches nothing: one that refuses, or
    /// says nothing in time, may be watching still, and is asked again.
    #[test]
    fn a_daemon_that_gives_no_answer_is_not_one_that_watches_nothing() {
        use crate::answer::tests::{asked, missing, refusal};
        let req = Request::new(Op::Status);
        for n in [0, 2] {
            let mut answers = vec![missing(), asked("watched-silent", &req, None).unwrap_err(), asked("watched-refused", &req, Some(refusal())).unwrap_err()];
            assert_eq!(watched_by(n, || Err(answers.pop().expect("asked once more than it had to be"))), n == 0);
            assert!(answers.is_empty(), "gave up with {answers:?} still to come");
        }
    }

    /// The platform differences this module keeps, each host-tested for
    /// both platforms rather than only the one this host happens to be
    /// (`register_path_on`, `person_uid_floor_on`, `is_a_home_on`).
    #[test]
    fn linux_and_macos_differ_in_the_register_path_the_uid_floor_and_the_home_root() {
        assert_eq!(register_path_on(policy::Platform::Linux), LINUX_REGISTER);
        assert_eq!(register_path_on(policy::Platform::MacOs), policy::tamper::REGISTER);
        assert_eq!(person_uid_floor_on(policy::Platform::Linux), 1000);
        assert_eq!(person_uid_floor_on(policy::Platform::MacOs), 500);
        for home in ["/home/dev", "/root"] {
            assert!(is_a_home_on(policy::Platform::Linux, home), "{home}");
            assert!(!is_a_home_on(policy::Platform::MacOs, home), "{home}");
        }
        assert!(is_a_home_on(policy::Platform::MacOs, "/Users/dev"));
        assert!(!is_a_home_on(policy::Platform::Linux, "/Users/dev"));
        assert!(!is_a_home_on(policy::Platform::MacOs, "/Users"), "no account is named /Users itself");
        assert!(!is_a_home_on(policy::Platform::Linux, "/rootless"), "/root alone, not a prefix of it");
    }

    /// A folder of the test's own in the system's temporary folder, never a
    /// home: no decoy is ever planted on the host.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Scratch {
            let p = std::env::temp_dir().join(format!("guard-canaries-test-{}-{name}-{:x}", std::process::id(), random_u64()));
            fs::create_dir_all(&p).unwrap();
            Scratch(p.canonicalize().unwrap())
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn stand_in_key() -> Result<Vec<u8>, String> {
        Ok(b"-----BEGIN OPENSSH PRIVATE KEY-----\nstand-in\n-----END OPENSSH PRIVATE KEY-----\n".to_vec())
    }

    #[test]
    fn identity_files_and_includes_are_read_as_ssh_reads_them() {
        let text = "Host *\n  IdentityFile ~/.ssh/id_ed25519\n  identityfile=\"~/.ssh/work key\"\n# IdentityFile ~/.ssh/commented\nInclude config.d/*\n\tIDENTITYFILE   %d/.ssh/%h\n";
        let (ids, includes) = ssh_values(text);
        assert_eq!(ids, vec!["~/.ssh/id_ed25519", "\"~/.ssh/work key\"", "%d/.ssh/%h"]);
        assert_eq!(includes, vec!["config.d/*"]);
        let s = Scratch::new("ssh");
        fs::create_dir_all(s.0.join(".ssh/config.d")).unwrap();
        fs::write(s.0.join(".ssh/config"), "Include config.d/*\nIdentityFile ~/.ssh/a\n").unwrap();
        fs::write(s.0.join(".ssh/config.d/one"), "IdentityFile ~/.ssh/b\n").unwrap();
        let found = identity_files(&s.0);
        assert!(found.contains(&"~/.ssh/a".to_owned()) && found.contains(&"~/.ssh/b".to_owned()), "{found:?}");
    }

    #[test]
    fn a_home_in_a_git_working_tree_is_known_bare_dotfiles_too() {
        let s = Scratch::new("git");
        let home = s.0.join("e2");
        fs::create_dir_all(&home).unwrap();
        assert!(!in_git_tree(&home));
        fs::create_dir_all(home.join(".dotfiles")).unwrap();
        fs::write(home.join(".dotfiles/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(home.join(".dotfiles/config"), "[core]\n\tbare = true\n").unwrap();
        assert!(!in_git_tree(&home), "a bare repository with no work tree");
        fs::write(home.join(".dotfiles/config"), format!("[core]\n\tbare = true\n\tworktree = {}\n", home.display())).unwrap();
        assert!(in_git_tree(&home), "a bare repository whose work tree is the home");
        fs::remove_dir_all(home.join(".dotfiles")).unwrap();
        fs::create_dir_all(home.join(".git")).unwrap();
        assert!(in_git_tree(&home));
        fs::remove_dir_all(home.join(".git")).unwrap();
        fs::create_dir_all(s.0.join(".git")).unwrap();
        assert!(in_git_tree(&home), "a folder above the home");
    }

    fn home_with_folders(s: &Scratch) -> PathBuf {
        let home = s.0.join("Users/e2");
        for d in [".aws", ".ssh", ".config"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join(".aws/credentials"), "[default]\n").unwrap();
        home
    }

    fn plan_for(home: &Path, seed: u64) -> Plan {
        let names = |d: &str| names_in(&home.join(d));
        let (aws, ssh, config) = (names(".aws"), names(".ssh"), names(".config"));
        let mut x = seed | 1;
        let mut r = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let home_s = home.to_string_lossy().into_owned();
        // The plan's own rules read the host's homes, so the scratch home is
        // planned as one of them and planted at its real path.
        let planned = host_home("e2");
        let listing = Listing {
            home: &planned,
            user: "e2",
            aws: aws.as_deref(),
            ssh: ssh.as_deref(),
            config: config.as_deref(),
            identity_files: &[],
            in_git_tree: false,
            now: 1_796_000_000,
        };
        let mut p = canary::plan(&listing, &mut r);
        // Every kind, so that no test here passes for want of one on a host
        // whose homes the plan does not take.
        for k in [Kind::Aws, Kind::SshKey, Kind::Folder, Kind::Ignore, Kind::Env, Kind::Token] {
            assert!(p.planted.iter().any(|e| e.kind == k), "no {k:?} planned in {planned} on this host: {:?}", p.skipped);
        }
        for e in &mut p.planted {
            e.path = e.path.replacen(&planned, &home_s, 1);
        }
        p
    }

    /// A home the plan and the register take as one on this host: outside
    /// policy's own tests the rules read the host's homes
    /// (`policy::Platform::HOST`), `/Users/NAME` on macOS and `/home/NAME`
    /// on Linux, where this crate's tests run too.
    fn host_home(name: &str) -> String {
        match policy::Platform::HOST {
            policy::Platform::Linux => format!("/home/{name}"),
            _ => format!("/Users/{name}"),
        }
    }

    #[test]
    fn planting_makes_each_entry_new_with_its_mode_and_times_and_records_it() {
        let s = Scratch::new("plant");
        let home = home_with_folders(&s);
        let plan = plan_for(&home, 5);
        let (planted, said) = plant(&plan, &stand_in_key);
        assert!(said.is_empty(), "{said:?}");
        assert_eq!(planted.len(), plan.planted.len());
        for (c, p) in planted.iter().zip(&plan.planted) {
            assert_eq!((c.id.as_str(), c.kind, c.path.as_str(), c.state), (p.id.as_str(), p.kind, p.path.as_str(), State::Planted));
            let m = fs::symlink_metadata(&c.path).unwrap();
            assert_eq!((m.dev(), m.ino()), (c.dev, c.ino));
            assert_eq!(m.mode() & 0o7777, p.mode, "{:?}", c.kind);
            // The scratch home's folders were made now, so no time drawn is
            // later than theirs; Guard's own folder takes its files' times
            let files: Vec<&Canary> = planted.iter().filter(|f| Path::new(&f.path).parent() == Some(Path::new(&c.path))).collect();
            let expected = if c.kind == Kind::Folder { files.iter().map(|f| f.mtime).max().unwrap() } else { p.mtime };
            assert_eq!(m.mtime(), expected, "{:?}: its time set back", c.kind);
            if cfg!(target_os = "macos") && c.kind != Kind::Folder {
                assert_eq!(c.birth, Some(p.mtime), "{:?}: its creation time too", c.kind);
            }
            match c.kind {
                Kind::Folder => assert!(m.is_dir() && c.digest.is_none()),
                _ => assert_eq!(c.digest.as_deref(), Some(digest(&fs::read(&c.path).unwrap()).as_str())),
            }
            assert_eq!(as_planted(c, true), Outcome::Planted);
        }
        assert_eq!(fs::read_to_string(home.join(".aws/credentials")).unwrap(), "[default]\n", "the real file untouched");
        assert!(!planted.iter().any(|c| c.path.ends_with(".pub")));
        // Planted again over itself, nothing is replaced: every entry is said.
        let (again, said) = plant(&plan, &stand_in_key);
        assert!(again.is_empty(), "{again:?}");
        assert_eq!(said.len(), plan.planted.len(), "{said:?}");
    }

    /// A plan with one entry of its own, for the phase 1/phase 2 tests
    /// below, which need no catalogue and no real home.
    fn single_plan(id: &str, kind: Kind, path: &Path, text: &str, mode: u32) -> Plan {
        Plan {
            planted: vec![Planned { id: id.into(), kind, path: path.to_string_lossy().into_owned(), contents: Contents::Text(text.into()), mode, mtime: 1_700_000_000, service: None }],
            skipped: Vec::new(),
        }
    }

    /// Phase 1 of one decoy, held open, not yet filled, for a test to tamper
    /// with before phase 2 ever sees it.
    fn one_placeholder(s: &Scratch, name: &str) -> (Held, PathBuf) {
        let path = s.0.join(name);
        let plan = single_plan("0123456789abcdef", Kind::Env, &path, "SECRET=abc123\n", 0o600);
        let (mut held, said) = plant_phase1(&plan, &stand_in_key);
        assert!(said.is_empty(), "{said:?}");
        (held.remove(0), path)
    }

    /// The planting window: phase 1 leaves a decoy whose contents are secret as
    /// an empty, mode-000 placeholder, its creation date already set, with no
    /// register yet naming it; phase 2 fills it with its real contents once
    /// given the held descriptor, never reopening the path, and never moves its
    /// creation date.
    #[test]
    fn phase_1_leaves_an_empty_mode_000_placeholder_and_phase_2_fills_it_without_moving_its_creation_date() {
        let s = Scratch::new("phase1-2");
        let path = s.0.join("decoy.env");
        let text = "SECRET=abc123\n";
        let plan = single_plan("0123456789abcdef", Kind::Env, &path, text, 0o600);
        let (held, said) = plant_phase1(&plan, &stand_in_key);
        assert!(said.is_empty(), "{said:?}");
        assert_eq!(held.len(), 1);
        let pending = held[0].pending().clone();
        assert_eq!(pending.state, State::Pending);
        assert_eq!(pending.size, text.len() as u64, "the intended size, known already");
        assert_eq!(pending.digest.as_deref(), Some(digest(text.as_bytes()).as_str()), "the intended digest, known already");
        let m = fs::symlink_metadata(&path).unwrap();
        assert_eq!(m.len(), 0, "the placeholder itself is empty");
        assert_eq!(m.mode() & 0o7777, 0, "mode 000");
        assert_eq!(m.nlink(), 1);
        assert_eq!((m.dev(), m.ino()), (pending.dev, pending.ino));
        if cfg!(target_os = "macos") {
            assert_eq!(pending.birth, Some(1_700_000_000), "the creation date is already set, before anything watches it");
        }
        let (planted, said2) = plant_phase2(held);
        assert!(said2.is_empty(), "{said2:?}");
        assert_eq!(planted.len(), 1);
        let c = &planted[0];
        assert_eq!(c.state, State::Planted);
        assert_eq!(c.birth, pending.birth, "never moved by the fill");
        assert_eq!((c.dev, c.ino), (pending.dev, pending.ino));
        assert_eq!(fs::read(&path).unwrap(), text.as_bytes());
        let m2 = fs::symlink_metadata(&path).unwrap();
        assert_eq!(m2.mode() & 0o7777, 0o600, "its final mode");
        assert_eq!(m2.mtime(), 1_700_000_000);
    }

    /// A folder or an ignore file holds nothing secret, so phase 1 makes it
    /// whole and phase 2 only confirms it `Planted`, with no further file
    /// operation.
    #[test]
    fn a_folder_is_made_whole_in_phase_1_and_only_confirmed_in_phase_2() {
        let s = Scratch::new("phase1-folder");
        let path = s.0.join("velmora");
        let plan = Plan {
            planted: vec![Planned { id: "0123456789abcdef".into(), kind: Kind::Folder, path: path.to_string_lossy().into_owned(), contents: Contents::Folder, mode: 0o700, mtime: 1_700_000_000, service: None }],
            skipped: Vec::new(),
        };
        let (held, said) = plant_phase1(&plan, &stand_in_key);
        assert!(said.is_empty(), "{said:?}");
        assert!(held[0].fill.is_none(), "nothing left for phase 2");
        assert_eq!(held[0].pending().state, State::Pending);
        assert!(fs::symlink_metadata(&path).unwrap().is_dir(), "made whole already");
        let (planted, said2) = plant_phase2(held);
        assert!(said2.is_empty(), "{said2:?}");
        assert_eq!(planted[0].state, State::Planted);
    }

    /// Any mismatch between what phase 1 held and what phase 2 finds means
    /// something touched the placeholder before it was watched: it is
    /// never filled, and reported.
    fn refused_and_not_filled(held: Held) -> String {
        let Held { canary, fill } = held;
        plant_phase2(vec![Held { canary, fill }]).1.pop().expect("one line reporting the refusal")
    }

    #[test]
    fn a_placeholder_whose_mode_changed_before_the_fill_is_left_unfilled_reported_and_removed() {
        let s = Scratch::new("mutate-mode");
        let (held, path) = one_placeholder(&s, "decoy.env");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let said = refused_and_not_filled(held);
        assert!(said.contains("decoy.env"), "{said}");
        assert!(fs::symlink_metadata(&path).is_err(), "removed: still genuinely its own file");
    }

    /// Deleting the `ctime` comparison arm of `fill_one`'s own refuse condition
    /// passes every other test, since the mode, length and link count checks
    /// beside it catch a mutated mode, a hard link, a replacement
    /// and a write. This mutates nothing those other checks see: the mode
    /// is put back to what it already was, the length and link count
    /// never move, so only the TOCTOU re-check by change time can catch
    /// it.
    #[test]
    fn a_placeholder_whose_change_time_moved_before_the_fill_with_nothing_else_changed_is_left_unfilled_reported_and_removed() {
        let s = Scratch::new("mutate-ctime");
        let (held, path) = one_placeholder(&s, "decoy.env");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        let said = refused_and_not_filled(held);
        assert!(said.contains("decoy.env"), "{said}");
        assert!(fs::symlink_metadata(&path).is_err(), "removed: still genuinely its own file");
    }

    /// Changing `fill_one`'s own final `set_modified_only` call to
    /// `set_born_and_changed` passes every other test, since the
    /// `plant_phase1`/`plant_phase2` round-trip test above only checks
    /// that the returned `Canary`'s own `birth` field passed through
    /// unchanged (it comes from `..pending`, never a fresh read, so that change
    /// does not touch it at all). This reads the file's own
    /// creation date back from disk instead, and gives phase 2 a
    /// `pending` whose `mtime` differs from the creation date already on
    /// disk (later, as a real fill's write always leaves it until reset;
    /// an earlier one moves APFS's own birth time down to match, a real
    /// filesystem behaviour unrelated to this change, not a path to
    /// rely on here), so a fill that wrongly reset the creation date to
    /// `mtime` would show up as a changed value, not one coincidentally
    /// reused.
    #[test]
    fn fill_one_never_resets_the_files_own_creation_date_on_disk() {
        let s = Scratch::new("fill-born");
        let (held, path) = one_placeholder(&s, "decoy.env");
        let born_before = fs::metadata(&path).unwrap().created();
        let Held { mut canary, fill } = held;
        canary.mtime = 1_750_000_000;
        let filled = fill_one(&canary.path.clone(), fill.unwrap(), canary).unwrap();
        assert_eq!(filled.state, State::Planted);
        assert_eq!(filled.mtime, 1_750_000_000, "the file's modification time is reset to the final one intended");
        if cfg!(target_os = "macos") {
            let born_after = fs::metadata(&path).unwrap().created().unwrap();
            assert_eq!(born_before.unwrap(), born_after, "fill_one must never reset the file's own creation date, the dated setattrlist on_change/decoy_changed would tell as a touch for an already-watched decoy outside a session");
        }
    }

    #[test]
    fn a_placeholder_hard_linked_before_the_fill_is_left_unfilled_reported_and_removed_at_its_own_name() {
        let s = Scratch::new("mutate-link");
        let (held, path) = one_placeholder(&s, "decoy.env");
        let linked = s.0.join("linked");
        fs::hard_link(&path, &linked).unwrap();
        let said = refused_and_not_filled(held);
        assert!(said.contains("decoy.env"), "{said}");
        assert!(fs::symlink_metadata(&path).is_err(), "removed at its own name");
        assert!(fs::symlink_metadata(&linked).is_ok(), "its second name is a stated residual, untouched");
    }

    #[test]
    fn a_placeholder_replaced_before_the_fill_is_left_unfilled_reported_and_never_removed() {
        let s = Scratch::new("mutate-replace");
        let (held, path) = one_placeholder(&s, "decoy.env");
        let other = s.0.join("other");
        fs::write(&other, b"not a decoy").unwrap();
        fs::rename(&other, &path).unwrap();
        let said = refused_and_not_filled(held);
        assert!(said.contains("decoy.env"), "{said}");
        assert_eq!(fs::read(&path).unwrap(), b"not a decoy", "never removed: no longer the file planted");
    }

    #[test]
    fn a_placeholder_unlinked_before_the_fill_is_left_unfilled_and_reported() {
        let s = Scratch::new("mutate-unlink");
        let (held, path) = one_placeholder(&s, "decoy.env");
        fs::remove_file(&path).unwrap();
        let said = refused_and_not_filled(held);
        assert!(said.contains("decoy.env"), "{said}");
        assert!(fs::symlink_metadata(&path).is_err());
    }

    #[test]
    fn a_placeholder_written_into_before_the_fill_is_left_unfilled_reported_and_removed() {
        let s = Scratch::new("mutate-write");
        let (held, path) = one_placeholder(&s, "decoy.env");
        // Mode 000 keeps even its own account from writing it back by
        // name; this models the narrow window (a TOCTOU hit, or root) that is
        // the one thing still able to reach it.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, b"mutated").unwrap();
        let said = refused_and_not_filled(held);
        assert!(said.contains("decoy.env"), "{said}");
        assert!(fs::symlink_metadata(&path).is_err(), "removed: still genuinely its own file");
    }

    #[test]
    fn a_placeholder_that_inherited_an_access_control_list_is_refused_in_phase_1() {
        let s = Scratch::new("acl");
        let path = s.0.join("decoy.env");
        let plan = single_plan("0123456789abcdef", Kind::Env, &path, "SECRET=abc123\n", 0o600);
        let made = std::process::Command::new("/bin/chmod").args(["+a", "everyone allow read,file_inherit", &s.0.to_string_lossy()]).status();
        if !made.map(|s| s.success()).unwrap_or(false) {
            eprintln!("skipped: this host's chmod could not grant an inheritable access control list");
            return;
        }
        let (held, said) = plant_phase1(&plan, &stand_in_key);
        assert!(held.is_empty(), "refused, never held: {said:?}");
        assert!(said.iter().any(|s| s.contains("access control list")), "{said:?}");
        assert!(fs::symlink_metadata(&path).is_err(), "removed, not left behind");
    }

    /// The placeholder's production reader is the shared,
    /// fail-closed `control::trust::has_acl` itself, never one that takes a
    /// list it cannot read for none.
    #[test]
    fn a_placeholders_list_is_read_by_the_shared_fail_closed_reader() {
        let src = include_str!("canaries.rs");
        let start = src.find("fn make_placeholder(").unwrap();
        let body: Vec<&str> = src[start..start + src[start..].find("\n}\n").unwrap()].lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("//")).collect();
        assert_eq!(body, ["fn make_placeholder(p: &canary::Planned, bytes: &[u8]) -> Result<Held, String> {", "make_placeholder_with(p, bytes, control::trust::has_acl)"]);
        let code = src.split("\n#[cfg(test)]\nmod tests {").next().unwrap();
        let calls: Vec<&str> = code.lines().map(str::trim).filter(|l| l.contains("has_acl") && !l.starts_with("//")).collect();
        assert_eq!(calls, ["make_placeholder_with(p, bytes, control::trust::has_acl)"]);
    }

    /// A placeholder whose access control list cannot be read is refused
    /// as one that inherited a list is, never taken for one with none, and
    /// is removed.
    #[test]
    fn a_placeholder_whose_access_control_list_cannot_be_read_is_refused() {
        let s = Scratch::new("acl-unread");
        let path = s.0.join("decoy.env");
        let plan = single_plan("0123456789abcdef", Kind::Env, &path, "SECRET=abc123\n", 0o600);
        let unread = |_: &fs::File| Err("its access control list cannot be read: Bad file descriptor (os error 9)".to_owned());
        let Err(e) = make_placeholder_with(&plan.planted[0], b"SECRET=abc123\n", unread) else { panic!("held though its list could not be read") };
        assert!(e.starts_with("its access control list cannot be read") && e.contains("cannot be told"), "{e}");
        assert!(fs::symlink_metadata(&path).is_err(), "removed, not left behind");
        let Ok(held) = make_placeholder_with(&plan.planted[0], b"SECRET=abc123\n", |_: &fs::File| Ok(false)) else { panic!("refused with no list") };
        drop(held);
    }

    /// The write itself, not only `Register::parse`: a register that would
    /// round-trip is written; one that would not (over `MAX_CANARIES`) is
    /// refused and nothing is written.
    #[test]
    fn write_register_at_refuses_what_its_own_next_read_would() {
        let s = Scratch::new("write-register");
        let path = s.0.join("canaries.json");
        let home = host_home("e2");
        let mut r = Register::new("e2", 501, &home);
        write_register_at(&path, &r).unwrap();
        assert_eq!(Register::parse(&fs::read_to_string(&path).unwrap()), Ok(r.clone()));

        for i in 0..=canary::MAX_CANARIES {
            r.canaries.push(Canary {
                id: format!("{i:016x}"),
                kind: Kind::Env,
                path: format!("{home}/.config/v/{i}"),
                dev: 1,
                ino: 1000 + i as u64,
                digest: Some("ab".repeat(32)),
                size: 4,
                mode: 0o600,
                mtime: 1,
                birth: None,
                state: State::Planted,
                service: None,
                last_matched: None,
            });
        }
        let before = fs::read_to_string(&path).unwrap();
        assert!(write_register_at(&path, &r).is_err(), "an over-cap register must be refused, not written");
        assert_eq!(fs::read_to_string(&path).unwrap(), before, "the old, valid register is left exactly as it was");
    }

    /// The developer stage plants a queued, catalogued slug into the
    /// register's own already-planted folder, through the same `plant`
    /// the fixed set uses, and says why an uncatalogued one is left out.
    #[test]
    fn plant_contextual_plants_a_queued_slug_into_the_existing_folder() {
        let s = Scratch::new("contextual");
        let folder = s.0.join("config/velmora");
        fs::create_dir_all(&folder).unwrap();
        let m = fs::metadata(&folder).unwrap();
        let mut register = Register::new("e2", 501, &host_home("e2"));
        register.on = true;
        register.canaries.push(Canary {
            id: "0000000000000001".into(),
            kind: Kind::Folder,
            path: folder.to_string_lossy().into_owned(),
            dev: m.dev(),
            ino: m.ino(),
            digest: None,
            size: 0,
            mode: 0o700,
            mtime: m.mtime(),
            birth: None,
            state: State::Planted,
            service: None,
            last_matched: None,
        });
        let input = serde_json::to_string(&ContextualInput { register: register.clone(), queued: vec!["stripe".into(), "not-catalogued".into()] }).unwrap();
        let output = plant_contextual(&input, 1_796_000_000, &mut random_u64).unwrap();
        let Planting { planted, said } = serde_json::from_str(&output).unwrap();
        assert_eq!(planted.len(), 1, "{planted:?}");
        assert_eq!(planted[0].service.as_deref(), Some("stripe"));
        // One of stripe's own few names, drawn from a random starting
        // point, not always the first.
        assert!(
            ["stripe.env", "stripe.env.bak", ".stripe.env"].iter().any(|n| Path::new(&planted[0].path) == folder.join(n)),
            "{}",
            planted[0].path
        );
        assert!(fs::read_to_string(&planted[0].path).unwrap().contains("STRIPE_SECRET_KEY"));
        assert!(said.iter().any(|l| l.contains("not-catalogued") && l.contains("catalogue")), "{said:?}");

        // Asked again with the same slug already covered: nothing more is
        // planted, and the folder's own files are untouched.
        register.canaries.extend(planted);
        let input2 = serde_json::to_string(&ContextualInput { register, queued: vec!["stripe".into()] }).unwrap();
        let output2 = plant_contextual(&input2, 1_796_000_000, &mut random_u64).unwrap();
        let Planting { planted, said } = serde_json::from_str(&output2).unwrap();
        assert!(planted.is_empty() && said.is_empty(), "{planted:?} {said:?}");
    }

    /// Planting leaves the folders it plants in with the times they had, and no
    /// two decoys made one after another have adjacent inode numbers.
    #[test]
    fn planting_keeps_the_folders_times_and_spaces_the_inodes() {
        let s = Scratch::new("signals");
        let home = home_with_folders(&s);
        let old = unix(1_700_000_000);
        for d in [".aws", ".ssh", ".config"] {
            fs::File::open(home.join(d)).unwrap().set_times(fs::FileTimes::new().set_accessed(old).set_modified(old)).unwrap();
        }
        let (planted, said) = plant(&plan_for(&home, 11), &stand_in_key);
        assert!(said.is_empty(), "{said:?}");
        for d in [".aws", ".ssh", ".config"] {
            assert_eq!(fs::symlink_metadata(home.join(d)).unwrap().mtime(), 1_700_000_000, "{d}'s time as it was");
        }
        // Nothing planted is born, or last changed, after
        // the folder it was planted under last changed; Guard's own folder
        // last changed when its newest file was made, and was born no later
        // than its oldest.
        for c in &planted {
            let m = fs::symlink_metadata(&c.path).unwrap();
            assert!(m.mtime() < 1_700_000_000, "{}: changed at {}, after its folder", c.path, m.mtime());
            if cfg!(target_os = "macos") {
                assert!(c.birth.is_some_and(|b| b < 1_700_000_000), "{}: born at {:?}, after its folder", c.path, c.birth);
            }
        }
        let folder = planted.iter().find(|c| c.kind == Kind::Folder).expect("Guard's folder planted");
        let inside: Vec<&Canary> = planted.iter().filter(|c| Path::new(&c.path).parent() == Some(Path::new(&folder.path))).collect();
        assert!(inside.len() >= 4, "{inside:?}");
        assert_eq!(folder.mtime, inside.iter().map(|c| c.mtime).max().unwrap(), "the folder changed when its newest file was made");
        if cfg!(target_os = "macos") {
            let oldest = inside.iter().filter_map(|c| c.birth).min().unwrap();
            assert!(folder.birth.is_some_and(|b| b <= oldest), "the folder born by its oldest file: {:?}, {oldest}", folder.birth);
        }
        // The spacing is APFS's: it numbers new files in order across the
        // volume, so throwaway files made anywhere on it space the decoys.
        // A Linux file system need not: ext4 numbers inodes by block group,
        // so throwaway files in a folder of their own may space nothing
        // where the decoys are, and two can come out adjacent. Canaries are
        // built for macOS alone.
        if cfg!(target_os = "macos") {
            let mut inodes: Vec<u64> = planted.iter().filter(|c| c.kind != Kind::Folder).map(|c| c.ino).collect();
            inodes.sort_unstable();
            assert!(inodes.windows(2).all(|w| w[1] - w[0] > 1), "inodes spaced: {inodes:?}");
        }
    }

    /// A time change alone, which no event Guard judges shows, leaves a decoy
    /// as planted, so no reconciliation retires it.
    #[test]
    fn a_time_change_alone_leaves_a_decoy_planted() {
        let s = Scratch::new("times");
        let home = home_with_folders(&s);
        let (planted, _) = plant(&plan_for(&home, 12), &stand_in_key);
        for c in planted.iter().filter(|c| c.kind != Kind::Folder) {
            fs::File::open(&c.path).unwrap().set_modified(SystemTime::now()).unwrap();
            assert_eq!(as_planted(c, false), Outcome::Planted, "{:?}", c.kind);
            assert_eq!(as_planted(c, true), Outcome::Planted, "{:?}: the same contents", c.kind);
        }
    }

    /// The key is read from the folder ssh-keygen wrote it in only as a file of
    /// this account's own, with one name, never through a link.
    #[test]
    fn the_key_is_read_only_as_a_plain_file_of_ones_own() {
        let s = Scratch::new("key");
        let k = s.0.join("k");
        fs::write(&k, b"key").unwrap();
        assert_eq!(read_own_file(&k), Ok(b"key".to_vec()));
        let linked = s.0.join("linked");
        std::os::unix::fs::symlink(&k, &linked).unwrap();
        assert!(read_own_file(&linked).is_err(), "a link");
        fs::hard_link(&k, s.0.join("second")).unwrap();
        assert!(read_own_file(&k).is_err(), "a file with another name");
    }

    /// The key is made by root in Guard's own folder, under
    /// the register's temporary prefix, which R-008 refuses to every
    /// session even to read and never lets one write; never in a folder of
    /// the developer's, where a session of their account could put a file
    /// of its own. The developer's stage takes it from root's standard
    /// input, and makes none of its own.
    #[test]
    fn the_key_is_made_where_no_session_may_read_or_put_a_file() {
        let folder = Path::new(policy::tamper::REGISTER).parent().unwrap();
        let key = key_path(folder);
        let public = key.with_file_name(format!("{}.pub", key.file_name().unwrap().to_string_lossy()));
        for p in [&key, &public] {
            assert!(policy::tamper::secret(&p.to_string_lossy()), "{}", p.display());
            assert!(policy::tamper::is_guard(&p.to_string_lossy()), "{}", p.display());
        }
        assert_ne!(key, key_path(folder), "a new name each time");
        assert_eq!(key_given("-----BEGIN OPENSSH PRIVATE KEY-----\nk\n"), Ok(b"-----BEGIN OPENSSH PRIVATE KEY-----\nk\n".to_vec()));
        assert!(key_given("").is_err(), "no key given, none planted");
    }

    /// Dotfile managers whose repository lies elsewhere, and `~/.ssh` or
    /// `~/.aws` kept as a repository of its own.
    #[test]
    fn dotfile_managers_and_repositories_inside_the_folders_count() {
        let s = Scratch::new("yadm");
        let home = s.0.join("e2");
        fs::create_dir_all(home.join(".local/share/yadm/repo.git")).unwrap();
        assert!(in_git_tree(&home), "yadm's repository");
        let other = s.0.join("e3");
        fs::create_dir_all(other.join(".ssh/.git")).unwrap();
        assert!(in_git_tree(&other), "~/.ssh a repository of its own");
    }

    /// Turning canaries on again keeps every decoy left in
    /// place, so uninstall still names it, and refuses while decoys from
    /// before are still planted.
    #[test]
    fn on_again_keeps_what_was_left_and_refuses_over_planted_decoys() {
        let home = host_home("e2");
        let mut old = Register::new("e2", 501, &home);
        let c = |id: &str, state: State| Canary {
            id: id.into(),
            kind: Kind::Env,
            path: format!("{home}/.config/v/{id}"),
            dev: 1,
            ino: 2,
            digest: Some("ab".repeat(32)),
            size: 4,
            mode: 0o600,
            mtime: 1,
            birth: None,
            state,
            service: None,
            last_matched: None,
        };
        old.canaries = vec![c("0000000000000001", State::Removed), c("0000000000000002", State::Off)];
        let kept = carried(&old).unwrap();
        assert_eq!(kept.iter().map(|k| k.id.as_str()).collect::<Vec<_>>(), vec!["0000000000000001"]);
        old.canaries.push(c("0000000000000003", State::Planted));
        assert!(carried(&old).unwrap_err().contains("canaries off"));
        // What was planted now is said apart from what was
        // carried, and what the register has no room for is named, never
        // dropped without a word.
        let left: Vec<Canary> = (1..=3).map(|n| c(&format!("{n:016x}"), State::Removed)).collect();
        let (kept, dropped) = carry(left, 2);
        assert_eq!((kept.len(), dropped.len()), (2, 1));
        let mut all = vec![c("00000000000000aa", State::Planted)];
        all.extend(kept);
        let lines = planted_lines("e2", &all, 1, &dropped);
        assert_eq!(lines[0], "Planted 1 decoy credentials for e2, each a new file nothing legitimate reads:");
        assert_eq!(lines.iter().filter(|l| l.contains(&format!("{home}/.config/v/"))).count(), 4, "{lines:?}");
        let at = lines.iter().position(|l| l.starts_with("Kept in the register")).expect("the carried entries said apart");
        assert!(lines[1].contains("00000000000000aa") && at == 2, "{lines:?}");
        assert!(lines.last().is_some_and(|l| l.contains("no room") && l.contains(&dropped[0].path)), "{lines:?}");
    }

    #[test]
    fn a_link_where_a_decoy_goes_is_never_followed() {
        let s = Scratch::new("link");
        let home = home_with_folders(&s);
        let plan = plan_for(&home, 6);
        let aws = plan.planted.iter().find(|e| e.kind == Kind::Aws).unwrap();
        let target = s.0.join("elsewhere");
        std::os::unix::fs::symlink(&target, &aws.path).unwrap();
        let (planted, said) = plant(&plan, &stand_in_key);
        assert!(!planted.iter().any(|c| c.kind == Kind::Aws));
        assert!(said.iter().any(|l| l.contains(&aws.path)), "{said:?}");
        assert!(!target.exists(), "nothing written through the link");
    }

    #[test]
    fn a_decoy_is_known_as_planted_changed_or_gone_and_removed_only_as_planted() {
        let s = Scratch::new("remove");
        let home = home_with_folders(&s);
        let (planted, _) = plant(&plan_for(&home, 7), &stand_in_key);
        let of = |k: Kind| planted.iter().find(|c| c.kind == k).unwrap().clone();
        let (aws, key, env, token, folder) = (of(Kind::Aws), of(Kind::SshKey), of(Kind::Env), of(Kind::Token), of(Kind::Folder));
        // The developer edits the AWS copy, keeping its time. On macOS in
        // place, its size kept too, which only the deep check's digest
        // finds. Off macOS this crate makes no digest (`update::crypto`:
        // every one all zeroes), so no same-size edit can be found there,
        // and the edit adds to the file, which every look finds by its size.
        // Canaries are built for macOS alone.
        if cfg!(target_os = "macos") {
            let mut f = fs::OpenOptions::new().write(true).open(&aws.path).unwrap();
            f.write_all(b"[mine]").unwrap();
            drop(f);
            fs::File::open(&aws.path).unwrap().set_modified(unix(aws.mtime)).unwrap();
            assert_eq!(as_planted(&aws, false), Outcome::Planted, "the quick look reads nothing");
            assert_eq!(as_planted(&aws, true), Outcome::Changed);
        } else {
            let mut f = fs::OpenOptions::new().append(true).open(&aws.path).unwrap();
            f.write_all(b"[mine]\n").unwrap();
            drop(f);
            fs::File::open(&aws.path).unwrap().set_modified(unix(aws.mtime)).unwrap();
            assert_eq!(as_planted(&aws, false), Outcome::Changed, "by its size");
        }
        // The key is replaced by another file at its name.
        fs::remove_file(&key.path).unwrap();
        fs::write(&key.path, "mine").unwrap();
        assert_eq!(as_planted(&key, false), Outcome::Changed);
        fs::remove_file(&token.path).unwrap();
        assert_eq!(as_planted(&token, false), Outcome::Gone);
        // A file of the developer's own in Guard's folder keeps the folder.
        fs::write(Path::new(&folder.path).join("notes.txt"), "mine").unwrap();
        let found = remove(&planted);
        let outcome = |c: &Canary| found.iter().find(|f| f.id == c.id).map(|f| f.outcome);
        assert_eq!(outcome(&aws), Some(Outcome::Changed));
        assert_eq!(outcome(&key), Some(Outcome::Changed));
        assert_eq!(outcome(&token), Some(Outcome::Gone));
        assert_eq!(outcome(&env), Some(Outcome::Removed));
        assert_eq!(outcome(&folder), Some(Outcome::Kept));
        assert!(Path::new(&aws.path).exists() && Path::new(&key.path).exists(), "changed files are left");
        assert!(!Path::new(&env.path).exists());
        assert!(Path::new(&folder.path).join("notes.txt").exists());
        // With the developer's file gone, the folder goes too.
        fs::remove_file(Path::new(&folder.path).join("notes.txt")).unwrap();
        let again = remove(std::slice::from_ref(&folder));
        assert_eq!(again, vec![Found { id: folder.id.clone(), outcome: Outcome::Removed }]);
        assert!(!Path::new(&folder.path).exists());
    }

    /// A session's own mode of Guard's folder answers every decoy inside with
    /// EACCES. Read as Changed, that would be reached every day by the daily
    /// timer, not only at an admin's own upgrade. Left as Planted, as any other
    /// read this cannot tell anything from already is.
    #[test]
    fn a_read_that_cannot_tell_leaves_a_decoy_as_planted_not_changed() {
        let s = Scratch::new("eacces");
        let home = home_with_folders(&s);
        let (planted, _) = plant(&plan_for(&home, 8), &stand_in_key);
        let env = planted.iter().find(|c| c.kind == Kind::Env).unwrap().clone();
        let folder = Path::new(&env.path).parent().unwrap().to_path_buf();
        let original = fs::metadata(&folder).unwrap().permissions();
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o000)).unwrap();
        let outcome = as_planted(&env, false);
        fs::set_permissions(&folder, original).unwrap();
        assert_eq!(outcome, Outcome::Planted, "a folder the owner's own account cannot read says nothing was changed");
    }

    /// `remove`'s own gap this task closes: the same EACCES the test above
    /// already leaves `as_planted` answering with `Planted` also meets
    /// `remove`'s own `fs::remove_file`, which must not then claim the
    /// file changed, a different thing it never found out.
    #[test]
    fn a_file_remove_cannot_check_is_unreadable_not_changed() {
        let s = Scratch::new("remove-eacces-file");
        let home = home_with_folders(&s);
        let (planted, _) = plant(&plan_for(&home, 9), &stand_in_key);
        let env = planted.iter().find(|c| c.kind == Kind::Env).unwrap().clone();
        let folder = Path::new(&env.path).parent().unwrap().to_path_buf();
        let original = fs::metadata(&folder).unwrap().permissions();
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o000)).unwrap();
        let found = remove(std::slice::from_ref(&env));
        fs::set_permissions(&folder, original).unwrap();
        assert_eq!(found, vec![Found { id: env.id.clone(), outcome: Outcome::Unreadable }]);
        assert!(Path::new(&env.path).exists(), "left exactly as it was, nothing removed");
    }

    /// The same gap in `remove`'s other match arm, `fs::remove_dir` for
    /// Guard's own decoy folder: its parent, not the folder itself, loses
    /// search permission, since `rmdir` needs that of the parent, not of
    /// what it removes.
    #[test]
    fn a_folder_remove_cannot_check_is_unreadable_not_kept() {
        let s = Scratch::new("remove-eacces-folder");
        let home = home_with_folders(&s);
        let (planted, _) = plant(&plan_for(&home, 10), &stand_in_key);
        let folder = planted.iter().find(|c| c.kind == Kind::Folder).unwrap().clone();
        let parent = Path::new(&folder.path).parent().unwrap().to_path_buf();
        let original = fs::metadata(&parent).unwrap().permissions();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o000)).unwrap();
        let found = remove(std::slice::from_ref(&folder));
        fs::set_permissions(&parent, original).unwrap();
        assert_eq!(found, vec![Found { id: folder.id.clone(), outcome: Outcome::Unreadable }]);
        assert!(Path::new(&folder.path).exists(), "left exactly as it was, nothing removed");
    }

    #[test]
    fn the_register_takes_in_what_was_found_and_names_what_was_left() {
        // The host's home: a register reads its home by the host's rules.
        let home = host_home("e2");
        let mut reg = Register::new("e2", 501, &home);
        reg.on = true;
        let entry = |id: &str, kind: Kind, path: &str| Canary {
            id: id.into(),
            kind,
            path: path.into(),
            dev: 1,
            ino: 2,
            digest: (kind != Kind::Folder).then(|| "ab".repeat(32)),
            size: 4,
            mode: 0o600,
            mtime: 1,
            birth: None,
            state: State::Planted,
            service: None,
            last_matched: None,
        };
        reg.canaries = vec![
            entry("0000000000000001", Kind::Aws, &format!("{home}/.aws/credentials.bak")),
            entry("0000000000000002", Kind::SshKey, &format!("{home}/.ssh/deploy.key")),
            entry("0000000000000003", Kind::Env, &format!("{home}/.config/velmora/.env")),
        ];
        let found = vec![
            Found { id: "0000000000000001".into(), outcome: Outcome::Removed },
            Found { id: "0000000000000002".into(), outcome: Outcome::Changed },
            Found { id: "0000000000000003".into(), outcome: Outcome::Gone },
        ];
        let (off, lines) = taken_in(&reg, &found, true);
        assert!(!off.on);
        let states: Vec<State> = off.canaries.iter().map(|c| c.state).collect();
        assert_eq!(states, vec![State::Off, State::Removed, State::Off]);
        assert!(lines.iter().any(|l| l.contains(&format!("{home}/.ssh/deploy.key")) && l.contains("left")), "{lines:?}");
        if let Err(e) = Register::parse(&off.render()) {
            panic!("the register taken in is refused: {e}");
        }
        // An upgrade's quick look: what is gone or changed is recorded as
        // removed by the developer and left so; canaries stay on.
        let quick = vec![
            Found { id: "0000000000000001".into(), outcome: Outcome::Planted },
            Found { id: "0000000000000002".into(), outcome: Outcome::Gone },
        ];
        let (kept, lines) = taken_in(&reg, &quick, false);
        assert!(kept.on);
        assert_eq!(kept.canaries.iter().map(|c| c.state).collect::<Vec<_>>(), vec![State::Planted, State::Removed, State::Planted]);
        assert!(lines.iter().any(|l| l.contains("deploy.key") && l.contains("left removed")), "{lines:?}");
    }

    /// The honest receipt this task adds: `Unreadable` only ever comes
    /// from `off` or uninstall's own `remove`, so it is left, never
    /// taken off, with words that claim only what was actually found,
    /// not a guessed change or a guessed other occupant.
    #[test]
    fn an_unreadable_entry_is_left_with_an_honest_receipt() {
        let home = host_home("e2");
        let mut reg = Register::new("e2", 501, &home);
        reg.on = true;
        reg.canaries = vec![Canary {
            id: "0000000000000004".into(),
            kind: Kind::Env,
            path: format!("{home}/.config/velmora/stripe.env"),
            dev: 1,
            ino: 2,
            digest: Some("ab".repeat(32)),
            size: 4,
            mode: 0o600,
            mtime: 1,
            birth: None,
            state: State::Planted,
            service: None,
            last_matched: None,
        }];
        let found = vec![Found { id: "0000000000000004".into(), outcome: Outcome::Unreadable }];
        let (off, lines) = taken_in(&reg, &found, true);
        assert_eq!(off.canaries[0].state, State::Removed);
        assert!(
            lines[0].contains("stripe.env") && lines[0].contains("could not be checked or removed") && lines[0].contains("nothing can be said about whether it is still the decoy"),
            "{lines:?}"
        );
    }

    /// The planting window: `remove` takes away a placeholder still `Pending`,
    /// exactly as it does a `Planted` one, since `as_planted` never needs to
    /// read a file it cannot read to say it is still as planted.
    #[test]
    fn remove_takes_away_an_empty_pending_placeholder() {
        let s = Scratch::new("remove-pending");
        let path = s.0.join("decoy.env");
        let plan = single_plan("0123456789abcdef", Kind::Env, &path, "SECRET=abc123\n", 0o600);
        let (held, said) = plant_phase1(&plan, &stand_in_key);
        assert!(said.is_empty(), "{said:?}");
        let pending = held[0].pending().clone();
        assert_eq!(pending.state, State::Pending);
        assert_eq!(remove(&[pending]), vec![Found { id: "0123456789abcdef".into(), outcome: Outcome::Removed }]);
        assert!(fs::symlink_metadata(&path).is_err());
    }

    /// The gate: both the fingerprint and the watched count must match what
    /// root just wrote, since the count alone is not enough. A reconcile that
    /// drops one decoy and adds another could coincidentally leave the count
    /// unchanged while guardd has not reloaded the register at all; only the
    /// fingerprint tells that case apart from a genuine match.
    #[test]
    fn the_gate_needs_the_fingerprint_and_the_count_together() {
        assert!(gate_passed(&[1, 2, 3], 4, &[1, 2, 3], 4));
        assert!(!gate_passed(&[9, 9, 9], 4, &[1, 2, 3], 4), "the count-coincidence case: the count matches, the fingerprint does not");
        assert!(!gate_passed(&[1, 2, 3], 3, &[1, 2, 3], 4), "the fingerprint matches, the count does not");
        assert!(!gate_passed(&[], 0, &[], 0), "nothing expected yet is never a pass");
    }

    /// A failed gate: `abandon` never fills a placeholder, and removes it while
    /// it is still genuinely the file phase 1 made, saying why; nothing is ever
    /// recorded as planted.
    #[test]
    fn abandon_leaves_no_file_holding_contents_and_says_why() {
        let s = Scratch::new("abandon");
        let (held, path) = one_placeholder(&s, "decoy.env");
        let (planted, said) = abandon(vec![held]);
        assert!(planted.is_empty(), "nothing is ever recorded as planted");
        assert!(fs::symlink_metadata(&path).is_err(), "the placeholder is removed, never filled");
        assert!(said.iter().any(|l| l.contains("decoy.env") && l.contains("abandoned")), "{said:?}");
    }

    /// `abandon` on a placeholder already replaced by something else
    /// (the same tamper the fill's own re-check catches) leaves that
    /// other file alone and says so, rather than removing it.
    #[test]
    fn abandon_never_removes_a_placeholder_already_replaced() {
        let s = Scratch::new("abandon-replaced");
        let (held, path) = one_placeholder(&s, "decoy.env");
        fs::remove_file(&path).unwrap();
        fs::write(&path, "not a placeholder").unwrap();
        let (planted, said) = abandon(vec![held]);
        assert!(planted.is_empty());
        assert_eq!(fs::read_to_string(&path).unwrap(), "not a placeholder", "left alone, not the file planted");
        assert!(said.iter().any(|l| l.contains("decoy.env") && l.contains("no longer the file planted")), "{said:?}");
    }

    /// `plant-contextual-two-phase-as-developer`'s own phase 1: the same
    /// planting `plant_contextual` already proves, through the
    /// placeholder phase alone, so nothing is ever recorded as planted
    /// until phase 2 confirms it.
    #[test]
    fn two_phase_contextual_plants_a_queued_slug_as_a_pending_placeholder() {
        let s = Scratch::new("contextual-two-phase");
        let folder = s.0.join("config/velmora");
        fs::create_dir_all(&folder).unwrap();
        let m = fs::metadata(&folder).unwrap();
        let register = Register {
            on: true,
            canaries: vec![Canary {
                id: "0000000000000001".into(),
                kind: Kind::Folder,
                path: folder.to_string_lossy().into_owned(),
                dev: m.dev(),
                ino: m.ino(),
                digest: None,
                size: 0,
                mode: 0o700,
                mtime: m.mtime(),
                birth: None,
                state: State::Planted,
                service: None,
                last_matched: None,
            }],
            ..Register::new("e2", 501, &host_home("e2"))
        };
        let input = serde_json::to_string(&ContextualInput { register, queued: vec!["stripe".into()] }).unwrap();
        let (held, said) = two_phase_contextual(&input, 1_796_000_000, &mut random_u64).unwrap();
        assert!(said.is_empty(), "{said:?}");
        assert_eq!(held.len(), 1);
        let pending = held[0].pending();
        assert_eq!(pending.state, State::Pending, "nothing is planted until phase 2 confirms it");
        assert_eq!(pending.service.as_deref(), Some("stripe"));
        let m = fs::symlink_metadata(&pending.path).unwrap();
        assert_eq!(m.len(), 0, "the placeholder itself is empty");
        assert_eq!(m.mode() & 0o7777, 0, "mode 000, unreadable until phase 2 fills it");
        let (planted, said2) = plant_phase2(held);
        assert!(said2.is_empty(), "{said2:?}");
        assert!(fs::read_to_string(&planted[0].path).unwrap().contains("STRIPE_SECRET_KEY"));
    }

    /// A minimal register entry for the pending-handling tests below,
    /// which care about state, never about a real file on disk.
    fn pending_env_entry(id: &str, home: &str) -> Canary {
        Canary {
            id: id.into(),
            kind: Kind::Env,
            path: format!("{home}/.config/velmora/.env"),
            dev: 1,
            ino: 2,
            digest: Some("ab".repeat(32)),
            size: 4,
            mode: 0o600,
            mtime: 1,
            birth: None,
            state: State::Pending,
            service: None,
            last_matched: None,
        }
    }

    #[test]
    fn carried_refuses_while_anything_is_still_pending() {
        let home = host_home("e2");
        let mut reg = Register::new("e2", 501, &home);
        reg.canaries = vec![pending_env_entry("0123456789abcdef", &home)];
        assert!(carried(&reg).is_err(), "a planting killed mid-way must be taken off first");
    }

    /// A reconcile check (`taken_in` with `off: false`) that finds a
    /// pending entry still as it was (`Outcome::Planted`, by metadata
    /// alone) leaves it `Pending`, never silently promotes it to
    /// confirmed watched: only root's own orchestration does that, once
    /// guardd's own `loaded` fingerprint confirms it. It stays
    /// watched throughout, and the check names it.
    #[test]
    fn a_reconcile_check_leaves_a_pending_entry_pending_and_watched() {
        let home = host_home("e2");
        let mut reg = Register::new("e2", 501, &home);
        reg.on = true;
        reg.canaries = vec![pending_env_entry("0123456789abcdef", &home)];
        let found = vec![Found { id: "0123456789abcdef".into(), outcome: Outcome::Planted }];
        let (after, lines) = taken_in(&reg, &found, false);
        assert_eq!(after.canaries[0].state, State::Pending, "left pending, never silently adopted");
        assert_eq!(after.watched().len(), 1, "still watched while pending");
        assert!(lines.iter().any(|l| l.contains("still pending")), "{lines:?}");
    }

    /// A placeholder a phase 2 fill wrote its real contents into but
    /// never finished finalising (a planting killed mid-way between the
    /// write and the final `chmod`) is by metadata alone indistinguishable
    /// from a genuinely untouched one: both read `Planted`, never
    /// `Changed`, and `taken_in` still leaves it `Pending` and names it,
    /// rather than quietly treating its matching size as proof it is
    /// confirmed watched.
    #[test]
    fn a_filled_but_still_mode_000_placeholder_is_left_pending_and_named_not_silently_adopted() {
        let s = Scratch::new("filled-pending");
        let path = s.0.join("decoy.env");
        let text: &[u8] = b"SECRET=abc123\n";
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o0)).unwrap();
        let m = fs::symlink_metadata(&path).unwrap();
        let c = Canary {
            id: "0123456789abcdef".into(),
            kind: Kind::Env,
            path: path.to_string_lossy().into_owned(),
            dev: m.dev(),
            ino: m.ino(),
            digest: Some(digest(text)),
            size: text.len() as u64,
            mode: 0o600,
            mtime: m.mtime(),
            birth: None,
            state: State::Pending,
            service: None,
            last_matched: None,
        };
        assert_eq!(as_planted(&c, true), Outcome::Planted, "filled to its intended size, but never read to confirm it: not Changed");
        let mut reg = Register::new("e2", 501, "/Users/e2");
        reg.on = true;
        reg.canaries = vec![c.clone()];
        let (after, lines) = taken_in(&reg, &[Found { id: c.id.clone(), outcome: Outcome::Planted }], false);
        assert_eq!(after.canaries[0].state, State::Pending, "not silently adopted as confirmed watched");
        assert!(lines.iter().any(|l| l.contains("still pending")), "{lines:?}");
    }

    /// A mount over Guard's own folder gives the folder's own entry a different
    /// device, Changed, while every file inside it then reads as gone from that
    /// same view, though none of them were actually removed. An automatic
    /// reconcile must not act on either: the folder's own Changed stays
    /// inconclusive too, not only its children's, so it stays Planted
    /// and checked again on every later pass for as long as the mount
    /// does, rather than retiring once and dropping out of what the
    /// next pass even looks at. An admin's own off or uninstall, who
    /// would see the mount directly, still acts on it (`off: true`,
    /// untouched by this).
    #[test]
    fn a_folder_reported_changed_during_an_automatic_reconcile_leaves_everything_else_alone() {
        let home = host_home("e2");
        let mut reg = Register::new("e2", 501, &home);
        reg.on = true;
        let entry = |id: &str, kind: Kind, path: &str| Canary {
            id: id.into(),
            kind,
            path: path.into(),
            dev: 1,
            ino: 2,
            digest: (kind != Kind::Folder).then(|| "ab".repeat(32)),
            size: 4,
            mode: 0o600,
            mtime: 1,
            birth: None,
            state: State::Planted,
            service: None,
            last_matched: None,
        };
        reg.canaries = vec![
            entry("0000000000000001", Kind::Folder, &format!("{home}/.config/velmora")),
            entry("0000000000000002", Kind::Env, &format!("{home}/.config/velmora/.env")),
            entry("0000000000000003", Kind::Env, &format!("{home}/.config/velmora/stripe.env")),
        ];
        let mounted = vec![
            Found { id: "0000000000000001".into(), outcome: Outcome::Changed },
            Found { id: "0000000000000002".into(), outcome: Outcome::Gone },
            Found { id: "0000000000000003".into(), outcome: Outcome::Gone },
        ];
        let (day1, lines) = taken_in(&reg, &mounted, false);
        assert_eq!(
            day1.canaries.iter().map(|c| c.state).collect::<Vec<_>>(),
            vec![State::Planted, State::Planted, State::Planted],
            "the folder itself stays Planted too, not only its children, so the next pass still checks it"
        );
        assert!(lines.is_empty(), "{lines:?}");
        // The mount is still there a second day later; every entry, the
        // folder included, is still in the register's own Planted
        // state, so this pass checks it again, finds it Changed again,
        // and protects everything again. A folder retired on day one would
        // never come back into what the next pass even checks, so day two would
        // retire everything under it regardless.
        let (day2, lines2) = taken_in(&day1, &mounted, false);
        assert_eq!(day2.canaries.iter().map(|c| c.state).collect::<Vec<_>>(), vec![State::Planted, State::Planted, State::Planted]);
        assert!(lines2.is_empty(), "{lines2:?}");
        // The same two files genuinely gone, with the folder itself
        // correctly Planted (no mount): acted on.
        let genuinely_gone = vec![
            Found { id: "0000000000000001".into(), outcome: Outcome::Planted },
            Found { id: "0000000000000002".into(), outcome: Outcome::Gone },
            Found { id: "0000000000000003".into(), outcome: Outcome::Gone },
        ];
        let (after, lines3) = taken_in(&reg, &genuinely_gone, false);
        assert_eq!(after.canaries.iter().map(|c| c.state).collect::<Vec<_>>(), vec![State::Planted, State::Removed, State::Removed]);
        assert_eq!(lines3.len(), 2, "{lines3:?}");
        // An admin's own off still acts on what a mount left reading
        // gone or changed: they see the mount itself.
        let (off, lines4) = taken_in(&reg, &mounted, true);
        assert!(!off.on);
        assert_eq!(off.canaries.iter().map(|c| c.state).collect::<Vec<_>>(), vec![State::Removed, State::Off, State::Off]);
        assert_eq!(lines4.len(), 3, "{lines4:?}");
    }
}
