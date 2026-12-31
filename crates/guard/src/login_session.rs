//! The audit session a process is in, which macOS keeps for every process
//! and lets only root change: whether sshd made it for a remote login.
//! Apple's sshd sets `AU_SESSION_FLAG_IS_REMOTE` on the session it makes for
//! each login (its OpenSSH's `audit-bsm.c`, `bsm_audit_session_setup`), and
//! the session follows everything the login starts, through tmux, screen,
//! mosh and sudo, wherever launchd adopts it. `su` moves its shell to a new
//! session that is not marked remote (recorded on macOS 26), so a run after
//! `su` in an SSH login is not taken as remote.

/// `AU_SESSION_FLAG_IS_REMOTE`, from `<bsm/audit.h>`.
pub const IS_REMOTE: u64 = 0x1000;

/// One audit session: its ID and flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    pub asid: i32,
    pub flags: u64,
}

impl Session {
    pub fn remote(&self) -> bool {
        self.flags & IS_REMOTE != 0
    }

    /// The installer's word for it: `remote ASID` or `local ASID`.
    pub fn word(&self) -> String {
        format!("{} {}", if self.remote() { "remote" } else { "local" }, self.asid)
    }
}

/// The calling process's own audit session (`getaudit_addr(2)`, which
/// needs no privilege for the session's ID and flags).
#[cfg(target_os = "macos")]
pub fn own() -> Result<Session, String> {
    #[repr(C)]
    struct AuMask {
        am_success: u32,
        am_failure: u32,
    }
    #[repr(C)]
    struct AuTidAddr {
        at_port: i32,
        at_type: u32,
        at_addr: [u32; 4],
    }
    #[repr(C)]
    struct AuditinfoAddr {
        ai_auid: u32,
        ai_mask: AuMask,
        ai_termid: AuTidAddr,
        ai_asid: i32,
        ai_flags: u64,
    }
    unsafe extern "C" {
        fn getaudit_addr(info: *mut AuditinfoAddr, length: u32) -> i32;
    }
    const _: () = assert!(std::mem::size_of::<AuditinfoAddr>() == 48);
    let mut info = AuditinfoAddr {
        ai_auid: 0,
        ai_mask: AuMask { am_success: 0, am_failure: 0 },
        ai_termid: AuTidAddr { at_port: 0, at_type: 0, at_addr: [0; 4] },
        ai_asid: 0,
        ai_flags: 0,
    };
    // SAFETY: `info` is a local, writable `auditinfo_addr` of exactly the
    // length given, laid out as `<bsm/audit.h>` lays it out.
    if unsafe { getaudit_addr(&mut info, std::mem::size_of::<AuditinfoAddr>() as u32) } != 0 {
        return Err(format!("cannot read this process's audit session: {}", std::io::Error::last_os_error()));
    }
    Ok(Session { asid: info.ai_asid, flags: info.ai_flags })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_sshd_made_is_remote_and_a_console_login_is_not() {
        // The flags Apple's sshd sets for a login with a pty, and those a Mac's
        // own console login was read to carry.
        let ssh = Session { asid: 100109, flags: IS_REMOTE | 0x4000 | 0x0020 };
        let console = Session { asid: 100024, flags: 0x2030 };
        assert_eq!(ssh.word(), "remote 100109");
        assert_eq!(console.word(), "local 100024");
    }

    #[test]
    fn only_the_remote_flag_reads_as_remote() {
        // 0x1000 is AU_SESSION_FLAG_IS_REMOTE in <bsm/audit.h>, written out
        // so a wrong constant cannot agree with itself.
        assert!(Session { asid: 1, flags: 0x1000 }.remote());
        assert!(!Session { asid: 1, flags: !0x1000 }.remote());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn this_process_has_an_audit_session() {
        let s = own().unwrap();
        assert!(s.asid > 0, "{s:?}");
    }
}
