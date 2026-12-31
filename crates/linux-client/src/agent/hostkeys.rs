//! This machine's own SSH host keys, which a session's `ssh` may not sign
//! in to through the agent: a sign-in here starts a shell under `sshd`, outside
//! any session. They are read from the folder OpenSSH keeps them in, each
//! `ssh_host_*_key.pub` holding `TYPE BASE64 [COMMENT]` on one line, the base64
//! being the key's blob as a session bind names it; read at start, and again
//! whenever the files there change. A host key `sshd` is configured to take
//! from anywhere else is not known. Built and tested on every system.

use std::path::{Path, PathBuf};

/// Where OpenSSH keeps the host keys on Ubuntu.
pub const DIR: &str = "/etc/ssh";

/// The most bytes of one public key file read.
const MAX_FILE: u64 = 64 * 1024;

/// The most host key files taken.
const MAX_FILES: usize = 64;

/// Standard base64, with padding, as OpenSSH writes a public key; None for
/// anything else.
pub fn base64(text: &str) -> Option<Vec<u8>> {
    let value = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    };
    let b = text.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    for (i, quad) in b.chunks(4).enumerate() {
        let last = i == b.len() / 4 - 1;
        let pad = quad.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0u32;
        for &c in &quad[..4 - pad] {
            n = (n << 6) | value(c)?;
        }
        n <<= 6 * pad as u32;
        let bytes = n.to_be_bytes();
        out.extend_from_slice(&bytes[1..4 - pad]);
    }
    Some(out)
}

/// The key blob of one public key file's text: its first line's second
/// word, in base64.
pub fn blob_of(text: &str) -> Option<Vec<u8>> {
    let mut words = text.lines().next()?.split_whitespace();
    let (_kind, encoded) = (words.next()?, words.next()?);
    base64(encoded)
}

/// Whether a file name is one of OpenSSH's public host key files.
fn is_host_key_name(name: &str) -> bool {
    name.strip_prefix("ssh_host_").and_then(|r| r.strip_suffix("_key.pub")).is_some_and(|kind| !kind.is_empty())
}

/// The host keys, read from their folder, with what they were read from so
/// that a change is seen.
#[derive(Debug)]
pub struct HostKeys {
    dir: PathBuf,
    /// Each file's name, length and modification time, as last read.
    stamp: Vec<(String, u64, i64, i64)>,
    keys: Vec<Vec<u8>>,
}

impl HostKeys {
    pub fn new(dir: impl Into<PathBuf>) -> HostKeys {
        let mut h = HostKeys { dir: dir.into(), stamp: Vec::new(), keys: Vec::new() };
        h.reload_if_changed();
        h
    }

    fn files(&self) -> Vec<(String, u64, i64, i64)> {
        use std::os::unix::fs::MetadataExt;
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut v: Vec<(String, u64, i64, i64)> = entries
            .filter_map(Result::ok)
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                if !is_host_key_name(&name) {
                    return None;
                }
                let m = std::fs::metadata(e.path()).ok()?;
                m.is_file().then(|| (name, m.len(), m.mtime(), m.mtime_nsec()))
            })
            .take(MAX_FILES)
            .collect();
        v.sort();
        v
    }

    /// Read the keys again if the files changed since they were last read.
    pub fn reload_if_changed(&mut self) {
        let now = self.files();
        if now == self.stamp && !self.stamp.is_empty() {
            return;
        }
        self.keys = now.iter().filter_map(|(name, ..)| read_blob(&self.dir.join(name))).collect();
        self.stamp = now;
    }

    /// The keys, as now.
    pub fn current(&mut self) -> Vec<Vec<u8>> {
        self.reload_if_changed();
        self.keys.clone()
    }
}

/// This machine's host keys, from [`DIR`], read at the first call and
/// again whenever the files change.
pub fn machine() -> Vec<Vec<u8>> {
    static KEYS: std::sync::OnceLock<std::sync::Mutex<HostKeys>> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| std::sync::Mutex::new(HostKeys::new(DIR))).lock().unwrap_or_else(std::sync::PoisonError::into_inner).current()
}

fn read_blob(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path).ok()?.take(MAX_FILE).read_to_string(&mut text).ok()?;
    blob_of(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_is_read_as_openssh_writes_it() {
        assert_eq!(base64("TWFu"), Some(b"Man".to_vec()));
        assert_eq!(base64("TWE="), Some(b"Ma".to_vec()));
        assert_eq!(base64("TQ=="), Some(b"M".to_vec()));
        assert_eq!(base64("AAAAC3NzaC1lZDI1NTE5"), Some(b"\0\0\0\x0bssh-ed25519".to_vec()));
        for bad in ["", "TWF", "TW=u", "T===", "TQ==TWFu", "TW!u"] {
            assert_eq!(base64(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_public_key_files_blob_is_its_second_word() {
        let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 root@host\n";
        assert_eq!(blob_of(line), Some(b"\0\0\0\x0bssh-ed25519".to_vec()));
        assert_eq!(blob_of("ssh-ed25519\n"), None);
        assert_eq!(blob_of(""), None);
        assert!(is_host_key_name("ssh_host_ed25519_key.pub") && is_host_key_name("ssh_host_rsa_key.pub"));
        assert!(!is_host_key_name("ssh_host_ed25519_key") && !is_host_key_name("ssh_host__key.pub") && !is_host_key_name("id_ed25519.pub"));
    }

    /// Read at start, and again only once the files change: one added, one
    /// rewritten; a file of another name is passed over.
    #[test]
    fn the_keys_are_read_again_when_their_files_change() {
        let dir = std::env::temp_dir().join(format!("guard-hostkeys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("ssh_host_ed25519_key.pub"), "ssh-ed25519 TWFu root@a\n").unwrap();
        std::fs::write(dir.join("ssh_host_ed25519_key"), "not public\n").unwrap();
        std::fs::write(dir.join("other.pub"), "ssh-ed25519 TWE= x\n").unwrap();
        let mut h = HostKeys::new(&dir);
        assert_eq!(h.current(), vec![b"Man".to_vec()]);
        std::fs::write(dir.join("ssh_host_rsa_key.pub"), "ssh-rsa TQ== root@a\n").unwrap();
        let mut now = h.current();
        now.sort();
        assert_eq!(now, vec![b"M".to_vec(), b"Man".to_vec()]);
        std::fs::write(dir.join("ssh_host_ed25519_key.pub"), "ssh-ed25519 TWE= root@a, rewritten\n").unwrap();
        let mut now = h.current();
        now.sort();
        assert_eq!(now, vec![b"M".to_vec(), b"Ma".to_vec()]);
        assert!(HostKeys::new(dir.join("none")).current().is_empty(), "no folder, no keys");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
