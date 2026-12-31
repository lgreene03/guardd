//! The keys' agent's sockets of accounts behind Guard's SSH agent proxy, kept
//! by volume and inode across a restart of `guardd`, so that one the developer
//! renamed or linked elsewhere stays an agent's socket to R-007, behind the
//! proxy, after `guardd` starts again, when a listing can no longer find it: a
//! listing finds a listener by the path it bound, which a rename leaves empty.
//!
//! One JSON line for each socket, in a file of root's beside the decision
//! log, mode 600, written whole to a file of its own and renamed into
//! place. It is read at `guardd`'s start only if it is a regular file, its
//! owner's, reached through no link and written by no one else; and of what
//! it holds only the sockets whose listener, the keys' agent's process by
//! its pid and pidversion, is that account's keys' agent still are kept, so
//! the agent's end forgets them, and so does a reboot, though pids and
//! pidversions count afresh at each boot.
//!
//! It is written with no sync to the disk: it need outlive only `guardd`,
//! not the system, since a reboot ends every agent it names; and a full
//! sync, which `File::sync_all` is on macOS, stalled the Endpoint Security
//! worker for 30 ms at a bind in macOS 26's VM.

use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// One socket the keys' agent of the account `uid` listens on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kept {
    pub uid: u32,
    pub dev: u64,
    pub ino: u64,
    /// Where it was found, for R-007's index and its records.
    pub path: String,
    /// The keys' agent's process, by pid and pidversion.
    pub pid: u32,
    pub generation: u32,
}

/// The most sockets the record holds: the proxy's limit for each account,
/// for every account the configuration may name.
pub const MAX_KEPT: usize = crate::agent_answer::MAX_KEYS_SOCKETS * 16;

/// The record's lines, each one socket.
pub fn text(kept: &[Kept]) -> String {
    let mut out = String::new();
    for k in kept.iter().take(MAX_KEPT) {
        if let Ok(line) = serde_json::to_string(k) {
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}

/// The sockets a record's text holds, at most [`MAX_KEPT`]; a line that
/// is not one is passed over.
pub fn parse(text: &str) -> Vec<Kept> {
    text.lines().filter_map(|l| serde_json::from_str(l).ok()).take(MAX_KEPT).collect()
}

/// Those of `kept` whose listener, by `alive`, still listens.
pub fn live(kept: Vec<Kept>, alive: impl Fn(&Kept) -> bool) -> Vec<Kept> {
    kept.into_iter().filter(|k| alive(k)).collect()
}

/// The most bytes the record is read to: [`MAX_KEPT`] lines of a socket
/// path's length and more.
const MAX_BYTES: u64 = (MAX_KEPT as u64) * 512;

/// The record at `path`, if it is a regular file of `owner`'s, reached
/// through no link, that no one else may write; nothing otherwise.
pub fn load(path: &Path, owner: u32) -> Vec<Kept> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let Ok(f) = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path) else {
        return Vec::new();
    };
    let Ok(m) = f.metadata() else { return Vec::new() };
    if !m.is_file() || m.uid() != owner || m.mode() & 0o022 != 0 {
        return Vec::new();
    }
    let mut text = String::new();
    if f.take(MAX_BYTES).read_to_string(&mut text).is_err() {
        return Vec::new();
    }
    parse(&text)
}

/// Write the record at `path` whole: to a file of its own beside it, mode
/// 600, then renamed into place.
pub fn save(path: &Path, kept: &[Kept]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".new");
    let new = path.with_file_name(name);
    let _ = std::fs::remove_file(&new);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&new)?;
    f.write_all(text(kept).as_bytes())?;
    std::fs::rename(&new, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kept(ino: u64) -> Kept {
        Kept { uid: 501, dev: 1, ino, path: format!("/Users/e2/elsewhere {ino}.sock"), pid: 50, generation: 1 }
    }

    fn folder(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("guardd-keys-record-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        d
    }

    fn me() -> u32 {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() }
    }

    /// A record reads back as written, one line a socket; a line that is
    /// none is passed over; it holds at most so many.
    #[test]
    fn the_record_reads_back_as_written() {
        let all = vec![kept(80), kept(81)];
        let t = text(&all);
        assert_eq!(t.lines().count(), 2, "{t}");
        assert_eq!(parse(&t), all);
        assert_eq!(parse(&format!("{t}not a line\n{{\"uid\":1}}\n")), all, "lines that are none passed over");
        let many: Vec<Kept> = (0..MAX_KEPT as u64 + 10).map(kept).collect();
        assert_eq!(parse(&text(&many)).len(), MAX_KEPT);
    }

    /// Only the sockets whose listener still runs, by pid and pidversion,
    /// are kept.
    #[test]
    fn only_the_sockets_of_a_listener_still_running_are_kept() {
        let mut other = kept(82);
        other.generation = 2;
        let left = live(vec![kept(80), other.clone()], |k| k.pid == 50 && k.generation == 1);
        assert_eq!(left, vec![kept(80)]);
    }

    /// Saved whole and read back; a record that is a link, another's, or
    /// one others may write is not read.
    #[test]
    fn the_record_is_read_only_as_a_file_of_its_owners_alone() {
        use std::os::unix::fs::PermissionsExt;
        let d = folder("load");
        let at = d.join("ssh-keys-sockets.jsonl");
        save(&at, &[kept(80)]).unwrap();
        assert_eq!(std::fs::metadata(&at).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(load(&at, me()), vec![kept(80)]);
        assert!(load(&at, me() + 1).is_empty(), "another's");
        let link = d.join("link.jsonl");
        std::os::unix::fs::symlink(&at, &link).unwrap();
        assert!(load(&link, me()).is_empty(), "a link");
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o622)).unwrap();
        assert!(load(&at, me()).is_empty(), "others may write it");
        assert!(load(&d.join("none"), me()).is_empty());
        save(&at, &[kept(81), kept(82)]).unwrap();
        assert_eq!(load(&at, me()).len(), 2, "saved whole over the old");
        let _ = std::fs::remove_dir_all(&d);
    }
}
