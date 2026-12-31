//! What `guard-ssh-agent` checks before it starts anything: that it runs
//! as an account of its own, and that its folder is that account's alone,
//! below one of root's, so that no process of the developer's account can
//! reach the agent's socket or put another in the proxy's place. Built
//! and tested on every system.

/// A folder's owner and mode, as `lstat` gives them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    pub uid: u32,
    pub mode: u32,
    pub is_dir: bool,
    pub is_link: bool,
}

/// Why this process may not serve the developer `developer`, if it may
/// not: as root, or as the developer's own account, every process of which
/// would have the rights the proxy has.
pub fn account_fault(me: u32, developer: u32) -> Option<&'static str> {
    if me == 0 {
        Some("guard-ssh-agent runs as an account of its own, never as root")
    } else if me == developer {
        Some("guard-ssh-agent runs as an account of its own, never the developer's, whose every process, a session's too, would have its rights")
    } else {
        None
    }
}

/// Why `dir`, below `parent`, is not a folder the proxy may serve from, if
/// it is not: the folder must be a real folder of `me`'s that no one else
/// may write, and its parent a real folder of root's that no one else may
/// write either, so that no other account can rename or replace it.
pub fn dir_fault(dir: Seen, parent: Seen, me: u32) -> Option<String> {
    if parent.is_link || !parent.is_dir || parent.uid != 0 || parent.mode & 0o022 != 0 {
        return Some(format!("its parent is not a folder of root's that no one else may write (owner {}, mode {:o})", parent.uid, parent.mode & 0o7777));
    }
    if dir.is_link || !dir.is_dir || dir.uid != me || dir.mode & 0o022 != 0 {
        return Some(format!("it is not a folder of this account's that no one else may write (owner {}, mode {:o})", dir.uid, dir.mode & 0o7777));
    }
    None
}

/// Why the agent's own folder, `keys`, is not one only this account may
/// enter, if it is not, once made: no one else may even look up a name in
/// it (`path_resolution(7)`).
pub fn keys_fault(keys: Seen, me: u32) -> Option<String> {
    if keys.is_link || !keys.is_dir || keys.uid != me || keys.mode & 0o077 != 0 {
        return Some(format!("the agent's folder is not this account's alone (owner {}, mode {:o})", keys.uid, keys.mode & 0o7777));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(uid: u32, mode: u32) -> Seen {
        Seen { uid, mode, is_dir: true, is_link: false }
    }

    #[test]
    fn the_proxy_runs_as_an_account_of_its_own() {
        assert!(account_fault(0, 1000).is_some());
        assert!(account_fault(1000, 1000).unwrap().contains("never the developer's"));
        assert_eq!(account_fault(998, 1000), None);
    }

    #[test]
    fn its_folder_is_its_own_below_roots_and_the_agents_its_alone() {
        assert_eq!(dir_fault(d(998, 0o755), d(0, 0o755), 998), None);
        for (dir, parent) in [
            (d(998, 0o775), d(0, 0o755)),
            (d(1000, 0o755), d(0, 0o755)),
            (d(998, 0o755), d(998, 0o755)),
            (d(998, 0o755), d(0, 0o777)),
            (Seen { is_link: true, ..d(998, 0o755) }, d(0, 0o755)),
            (Seen { is_dir: false, ..d(998, 0o644) }, d(0, 0o755)),
            (d(998, 0o755), Seen { is_link: true, ..d(0, 0o755) }),
        ] {
            assert!(dir_fault(dir, parent, 998).is_some(), "{dir:?} below {parent:?}");
        }
        assert_eq!(keys_fault(d(998, 0o700), 998), None);
        for k in [d(998, 0o750), d(998, 0o701), d(1000, 0o700), Seen { is_link: true, ..d(998, 0o700) }] {
            assert!(keys_fault(k, 998).is_some(), "{k:?}");
        }
    }
}
