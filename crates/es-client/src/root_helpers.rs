//! The helpers that applications have launchd run for them as root, by the
//! names of their files. The names are read here every few seconds and kept, so
//! that a connection to a service is known for one to a helper, or passed over,
//! as it comes in: every connection made on the Mac is asked of, and none waits
//! for the disk. A helper installed since the last reading is not known until
//! the next, so a connection made to it by then is passed over.

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use std::thread;
use std::time::Duration;

/// How long between two readings.
pub const EVERY: Duration = Duration::from_secs(5);
/// The most names kept, and the most entries of the folder read for them.
const MOST: usize = 1024;

/// The names of the helpers installed, as last read.
#[derive(Default)]
pub struct Installed(RwLock<HashSet<String>>);

impl Installed {
    pub fn holds(&self, name: &str) -> bool {
        self.0.read().unwrap_or_else(PoisonError::into_inner).contains(name)
    }

    /// Keeps what a reading found. One that could not be made changes nothing,
    /// and the first of those is what there is to say.
    fn keep(&self, read: io::Result<HashSet<String>>, said: &mut bool) -> Option<String> {
        match read {
            Ok(names) => *self.0.write().unwrap_or_else(PoisonError::into_inner) = names,
            Err(e) if !std::mem::replace(said, true) => {
                return Some(format!("guardd: cannot read which applications have a helper that runs as root: {e}; until it can, a session's connection to one not known already is not told"));
            }
            Err(_) => {}
        }
        None
    }
}

/// The names of the files in `folder`, none where there is no such folder.
fn names(folder: &Path) -> io::Result<HashSet<String>> {
    match std::fs::read_dir(folder) {
        Ok(entries) => Ok(entries.take(MOST).flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_file())).filter_map(|e| e.file_name().into_string().ok()).collect()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(HashSet::new()),
        Err(e) => Err(e),
    }
}

/// Reads the helpers in `folder` now, and then every so often on a thread of
/// its own, for as long as what it keeps is held. The thread is never waited
/// for: a folder that does not answer holds it alone.
pub fn start(folder: PathBuf, every: Duration) -> Arc<Installed> {
    let installed = Arc::new(Installed::default());
    let mut said = false;
    if let Some(words) = installed.keep(names(&folder), &mut said) {
        model::stderr_line!("{words}");
    }
    let kept = Arc::downgrade(&installed);
    let started = thread::Builder::new().name("guardd-root-helpers".into()).spawn(move || {
        loop {
            thread::sleep(every);
            let Some(kept) = kept.upgrade() else { return };
            if let Some(words) = kept.keep(names(&folder), &mut said) {
                model::stderr_line!("{words}");
            }
        }
    });
    if let Err(e) = started {
        model::stderr_line!("guardd: cannot start the thread that reads which applications have a helper that runs as root: {e}; a session's connection to one installed from now on is not told");
    }
    installed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_helpers_installed_are_known_by_their_files_and_kept_when_the_folder_cannot_be_read() {
        let dir = std::env::temp_dir().join(format!("guard-root-helpers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (kept, mut said) = (Installed::default(), false);
        assert_eq!(kept.keep(names(&dir), &mut said), None);
        assert!(!kept.holds("com.example.helper"), "no folder, no helper");
        std::fs::create_dir_all(dir.join("com.example.folder")).unwrap();
        std::fs::write(dir.join("com.example.helper"), b"").unwrap();
        std::os::unix::fs::symlink(dir.join("com.example.helper"), dir.join("com.example.link")).unwrap();
        assert!(!kept.holds("com.example.helper"), "installed since the last reading");
        assert_eq!(kept.keep(names(&dir), &mut said), None);
        let known = ["com.example.helper", "com.example.folder", "com.example.link", "com.example.helpe", ""].map(|n| kept.holds(n));
        assert_eq!(known, [true, false, false, false, false]);
        let unread = || names(&dir.join("com.example.helper"));
        let words = kept.keep(unread(), &mut said).expect("said");
        assert!(words.contains("is not told"), "{words}");
        assert_eq!(kept.keep(unread(), &mut said), None, "once");
        assert!(kept.holds("com.example.helper"), "a folder that is a file cannot be read");
        std::fs::remove_file(dir.join("com.example.helper")).unwrap();
        assert_eq!(kept.keep(names(&dir), &mut said), None);
        assert!(!kept.holds("com.example.helper"), "removed");
        for n in 0..MOST + 9 {
            std::fs::write(dir.join(format!("h{n}")), b"").unwrap();
        }
        assert!((MOST - 9..=MOST).contains(&names(&dir).unwrap().len()));
        std::fs::remove_dir_all(&dir).unwrap();
        kept.keep(Ok(HashSet::from(["h0".into()])), &mut said);
        assert_eq!(kept.keep(names(&dir), &mut said), None);
        assert!(!kept.holds("h0"), "the folder is gone, and every helper with it");
    }

    #[test]
    fn a_helper_installed_after_the_start_is_known_at_the_next_reading() {
        let dir = std::env::temp_dir().join(format!("guard-root-helpers-later-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("com.example.first"), b"").unwrap();
        let installed = start(dir.clone(), Duration::from_millis(20));
        assert!(installed.holds("com.example.first") && !installed.holds("com.example.later"));
        std::fs::write(dir.join("com.example.later"), b"").unwrap();
        let until = std::time::Instant::now() + Duration::from_secs(20);
        while !installed.holds("com.example.later") && std::time::Instant::now() < until {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(installed.holds("com.example.first") && installed.holds("com.example.later"));
        // It ends with what it keeps the names for.
        let gone = Arc::downgrade(&installed);
        drop(installed);
        while gone.strong_count() > 0 && std::time::Instant::now() < until {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(gone.strong_count(), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
