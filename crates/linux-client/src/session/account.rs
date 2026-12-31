//! Which account the command runs as, and which groups it keeps.
//!
//! Making a PID namespace and dropping groups need root, so on a hosted runner
//! `guard-session` is started through `sudo`, and runs the command as the job's
//! account once the privileged steps are done.

/// A user and its primary group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Account {
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Plan {
    /// Started as root: run the command as this account.
    Drop(Account),
    /// Not started as root: the command runs as the account that started
    /// it, which is the job's.
    Stay,
    /// Why the command must not run. Unlike a measure the kernel lacks,
    /// `--allow-missing` never waives this.
    Refuse(String),
}

/// The account to run as. `caller` is the effective user and group
/// guard-session runs as, `named` the account `--user` gives, `sudo` the
/// one sudo recorded in `SUDO_UID` and `SUDO_GID`; `--user` wins. The
/// caller passes `sudo` only when it can tell that sudo started
/// guard-session, since any environment can hold those variables.
///
/// Neither root's user nor root's group is ever the job's account: a
/// session run as root keeps every privilege the other measures take
/// away, and one in root's group may read and write what that group may.
pub fn choose(caller: Account, named: Option<Account>, sudo: Option<Account>) -> Plan {
    if caller.uid != 0 {
        if let Some(a) = named
            && a.uid != caller.uid
        {
            return Plan::Refuse(format!("not started as root, so it cannot run the command as uid {}", a.uid));
        }
        if caller.gid == 0 {
            return Plan::Refuse("it runs with root's group, gid 0, which the command would keep".into());
        }
        return Plan::Stay;
    }
    match named.or(sudo) {
        Some(a) if a.uid == 0 => Plan::Refuse("the account given is root".into()),
        Some(a) if a.gid == 0 => Plan::Refuse(format!("the account given, uid {}, has root's group, gid 0", a.uid)),
        Some(a) => match sudo {
            Some(s) if s.uid != a.uid => Plan::Refuse(format!("--user names uid {}, but uid {} started it through sudo", a.uid, s.uid)),
            _ => Plan::Drop(a),
        },
        None => Plan::Refuse("started as root with no --user to name the job's account".into()),
    }
}

/// The account sudo started from, if both its variables hold a number.
/// Read only when guard-session can tell that sudo started it for its own
/// restart (`sudo::started_by_sudo`); otherwise a session started as root
/// needs `--user`.
pub fn from_sudo(uid: Option<std::ffi::OsString>, gid: Option<std::ffi::OsString>) -> Option<Account> {
    let number = |v: Option<std::ffi::OsString>| v?.to_str()?.parse::<u32>().ok();
    Some(Account { uid: number(uid)?, gid: number(gid)? })
}

/// The supplementary groups a process holds beyond its own group, which
/// `getgroups` may list too.
pub fn extra_groups(groups: &[u32], gid: u32) -> Vec<u32> {
    groups.iter().copied().filter(|g| *g != gid).collect()
}

/// The account `--user` names, by name or number, from the password
/// database.
#[cfg(target_os = "linux")]
pub fn lookup(user: &str) -> Result<Account, String> {
    use std::ffi::CString;

    let c = CString::new(user).map_err(|_| format!("--user {user:?} holds a NUL"))?;
    // SAFETY: a zeroed passwd is a valid place for the lookup to write to.
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf: Vec<libc::c_char> = vec![0; 16 * 1024];
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: the lookup writes only into `entry` and `buf`, within the
    // length given, and sets `found` to `&entry` or null.
    let r = unsafe {
        match user.parse::<u32>() {
            Ok(uid) => libc::getpwuid_r(uid, &mut entry, buf.as_mut_ptr(), buf.len(), &mut found),
            Err(_) => libc::getpwnam_r(c.as_ptr(), &mut entry, buf.as_mut_ptr(), buf.len(), &mut found),
        }
    };
    if r != 0 {
        return Err(format!("cannot look up the account {user:?}: {}", std::io::Error::from_raw_os_error(r)));
    }
    if found.is_null() {
        return Err(format!("no account {user:?} in the password database"));
    }
    Ok(Account { uid: entry.pw_uid, gid: entry.pw_gid })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::*;

    const RUNNER: Account = Account { uid: 1001, gid: 118 };
    const OTHER: Account = Account { uid: 1002, gid: 1002 };
    const ROOT: Account = Account { uid: 0, gid: 0 };
    /// An account that is not root but has root's group as its own.
    const ROOT_GROUP: Account = Account { uid: 1003, gid: 0 };

    #[test]
    fn root_runs_the_command_as_the_named_account_or_else_sudos() {
        assert_eq!(choose(ROOT, Some(RUNNER), None), Plan::Drop(RUNNER));
        assert_eq!(choose(ROOT, None, Some(RUNNER)), Plan::Drop(RUNNER));
        assert_eq!(choose(ROOT, Some(RUNNER), Some(RUNNER)), Plan::Drop(RUNNER));
    }

    #[test]
    fn an_account_started_through_sudo_cannot_name_another() {
        let Plan::Refuse(why) = choose(ROOT, Some(OTHER), Some(RUNNER)) else { panic!() };
        assert!(why.contains("uid 1002") && why.contains("uid 1001"), "{why}");
    }

    #[test]
    fn root_with_no_account_or_with_roots_user_or_group_named_is_refused() {
        for (named, sudo) in [
            (None, None),
            (Some(ROOT), None),
            (None, Some(ROOT)),
            (Some(ROOT), Some(RUNNER)),
            (Some(ROOT_GROUP), None),
            (None, Some(ROOT_GROUP)),
            (Some(ROOT_GROUP), Some(RUNNER)),
        ] {
            let Plan::Refuse(why) = choose(ROOT, named, sudo) else { panic!("{named:?} {sudo:?}") };
            assert!(why.contains("root"), "{why}");
        }
        // Root's group alone, with a user that is not root, as the root
        // caller's own group says nothing of the account's.
        assert_eq!(choose(Account { uid: 0, gid: 5 }, Some(RUNNER), None), Plan::Drop(RUNNER));
    }

    #[test]
    fn an_account_that_is_not_root_stays_itself_and_cannot_become_another() {
        assert_eq!(choose(RUNNER, None, None), Plan::Stay);
        assert_eq!(choose(RUNNER, Some(RUNNER), None), Plan::Stay);
        assert_eq!(choose(RUNNER, None, Some(OTHER)), Plan::Stay);
        let Plan::Refuse(why) = choose(RUNNER, Some(OTHER), None) else { panic!() };
        assert!(why.contains("uid 1002"), "{why}");
    }

    #[test]
    fn an_account_that_is_not_root_but_runs_in_roots_group_is_refused() {
        let Plan::Refuse(why) = choose(ROOT_GROUP, None, None) else { panic!() };
        assert!(why.contains("gid 0"), "{why}");
        // Named as itself, it is refused all the same.
        assert!(matches!(choose(ROOT_GROUP, Some(ROOT_GROUP), None), Plan::Refuse(_)));
    }

    #[test]
    fn sudos_account_needs_both_numbers() {
        let v = |s: &str| Some(OsString::from(s));
        assert_eq!(from_sudo(v("1001"), v("118")), Some(RUNNER));
        assert_eq!(from_sudo(v("1001"), None), None);
        assert_eq!(from_sudo(None, v("118")), None);
        assert_eq!(from_sudo(v("runner"), v("118")), None);
        assert_eq!(from_sudo(v("-1"), v("118")), None);
    }

    #[test]
    fn a_process_own_group_is_not_a_supplementary_one() {
        assert_eq!(extra_groups(&[118, 4, 999], 118), [4, 999]);
        assert!(extra_groups(&[118], 118).is_empty());
        assert!(extra_groups(&[], 118).is_empty());
    }
}
