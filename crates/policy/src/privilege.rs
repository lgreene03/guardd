//! Raising privilege from a session, rule R-027, on Linux. A session runs
//! as the developer, who can often use `sudo`, sometimes without a password
//! for a while after a recent use; once root, a session could stop, change
//! or blind Guard, which on Linux sees only opens and program runs. So no
//! session may run a program that can raise its privilege: one
//! set-user-ID to root, as `sudo`, `su`, `pkexec`
//! and `doas` are; one set-group-ID to root's group; one set-group-ID to
//! the group of the password file, which can check the login password, as
//! `unix_chkpwd` does, the counterpart of macOS's `dscl -authonly` under
//! R-021; one set-group-ID to a group as good as root, such as `disk` or
//! `docker` ([`ROOT_GROUPS`]); one whose file capabilities are as good as root's
//! ([`ROOT_CAPABILITIES`]); and `run0` and `systemd-run`, which ask the
//! service manager, through polkit, to run a command as root. This is the Linux counterpart
//! of R-008, which keeps sessions from stopping or changing Guard, and of
//! R-021, which keeps them from checking or asking for the login password.
//!
//! A program is judged by the file the kernel opens to run it: its set-ID
//! bits, owner and group, and, for the programs named here, its device and
//! inode, never its name. A set-group-ID bit counts only with the group's
//! execute bit, as the kernel reads it (`bprm_fill_uid` in the kernel's
//! `fs/exec.c`). The programs [`ALLOWED`] names are let through. A thread
//! that has `no_new_privs` gains nothing from a set-ID bit or a file
//! capability at its exec (the same function, and `cap_bprm_creds_from_file`
//! in `security/commoncap.c`), so its run of one is let through too, as a
//! CI step's is; `run0` and `systemd-run` never are, since what they ask
//! is asked of the service manager over D-Bus, which that flag does not
//! touch. Outside any session nothing here applies: the developer's own
//! `sudo` is never judged.

use model::{AgentTag, Verdict};

use crate::{Credential, Decision, Protected, Tier};

pub const RULE: &str = "R-027";

/// What a refused run of a program that raises privilege protects.
pub const ROOT: Protected = Protected { rule: RULE, what: "root access", credential: Credential::Root, tier: Tier::Zero };

/// What every refusal under this rule says, after what was refused.
pub const TOLD: &str = "Guard keeps sessions from becoming root: if this was meant, run it yourself, outside the session";

/// The programs that raise privilege which a session may still run, each
/// known by the file at its path when the session runs one, by device and
/// inode: `snap-confine` alone, snapd's helper, which holds root's powers
/// as file capabilities and which every run of a snap goes through, to run it
/// confined as its caller; refused, it would take every snap from a session. A
/// copy of it elsewhere, given the same capabilities by root, is not it.
///
/// `fusermount3` and `fusermount`, FUSE 2's name for it, are not here, though
/// they mount a FUSE file system for the user who runs them, always `nodev`
/// and `nosuid` unless root asks (`mount.fuse3(8)`), and run no command of
/// the caller's choosing as root. But a mount puts a folder in place, over
/// any folder the caller owns, a credential's folder among them, and
/// `guardd-linux` cannot see it, so the session's own program would take
/// every later write the developer's tools make there and serve them what
/// it chose; macOS refuses a session any mount over such a place, and an
/// install script any mount at all. So a session cannot run `sshfs`,
/// `rclone mount` or an AppImage, which mount through them.
pub const ALLOWED: [&str; 1] = ["/usr/lib/snapd/snap-confine"];

/// The programs that ask the service manager, through polkit, to run a
/// command as root, each known by the file at its path, by device and
/// inode, whatever its set-ID bits. `run0` is `systemd-run` under another
/// name, a link to it where systemd ships it, so judging `run0` by its file
/// judges `systemd-run` too; `systemd-run` asks for the same on its own,
/// and as `--user` too, which this refuses as well.
pub const ASKS_ROOT: [&str; 2] = ["/usr/bin/run0", "/usr/bin/systemd-run"];

/// The password file. A program set-group-ID to its group can read the
/// password hashes, and checks the caller's password with them.
pub const PASSWORD_FILE: &str = "/etc/shadow";

/// The bits of a file's mode this rule reads (`inode(7)`).
const S_IFMT: u32 = 0o170_000;
const S_IFREG: u32 = 0o100_000;
const S_ISUID: u32 = 0o4000;
const S_ISGID: u32 = 0o2000;
const S_IXGRP: u32 = 0o010;

/// How a program's file raises the privilege of whoever runs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetId {
    /// Set-user-ID, with root its owner.
    Root,
    /// Set-group-ID, with root's group its group.
    RootGroup,
    /// Set-group-ID, with the password file's group its group.
    PasswordGroup,
    /// Set-group-ID, with a group as good as root its group ([`ROOT_GROUPS`]).
    AsRootGroup,
    /// File capabilities that are as good as root's ([`ROOT_CAPABILITIES`]).
    Capabilities,
}

/// The capabilities a file may hold that are as good as root, by number
/// (`capabilities(7)`, `linux/capability.h`): `CAP_CHOWN` 0,
/// `CAP_DAC_OVERRIDE` 1, `CAP_DAC_READ_SEARCH` 2, `CAP_FOWNER` 3,
/// `CAP_KILL` 5, which could stop Guard, `CAP_SETGID` 6, `CAP_SETUID` 7,
/// `CAP_SYS_MODULE` 16, `CAP_SYS_RAWIO` 17, `CAP_SYS_PTRACE` 19,
/// `CAP_SYS_ADMIN` 21, `CAP_SYS_BOOT` 22, which can load another kernel
/// (`kexec_load(2)`), `CAP_MKNOD` 27, which can make a disk's device node
/// anywhere, and `CAP_SETFCAP` 31. One such as `ping`'s `CAP_NET_RAW` raises
/// no one to root and is not judged.
pub const ROOT_CAPABILITIES: [u32; 14] = [0, 1, 2, 3, 5, 6, 7, 16, 17, 19, 21, 22, 27, 31];

/// Capabilities as good as root's only together: `CAP_PERFMON` 38 and
/// `CAP_BPF` 39, which load a tracing program that reads the kernel's memory
/// and writes other processes'. Neither is judged alone: a developer may give
/// `perf` the first.
pub const TRACING_CAPABILITIES: [u32; 2] = [38, 39];

/// The groups as good as root for a program set-group-ID to one: each opens
/// a disk, the machine's memory, or a daemon that runs what it is asked to as
/// root.
pub const ROOT_GROUPS: [&str; 7] = ["docker", "lxd", "incus", "incus-admin", "libvirt", "disk", "kmem"];

/// The groups a set-group-ID program is judged by, beside root's own, as the
/// daemon read them at its start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gids {
    /// The password file's group.
    pub password: Option<u32>,
    /// The ids of [`ROOT_GROUPS`], those there are.
    pub root: [Option<u32>; ROOT_GROUPS.len()],
}

impl From<Option<u32>> for Gids {
    fn from(password: Option<u32>) -> Gids {
        Gids { password, ..Gids::default() }
    }
}

/// Whether a file's `security.capability` attribute, as the kernel stores
/// it (`struct vfs_cap_data` and `vfs_ns_cap_data` in
/// `linux/capability.h`), gives whoever runs it one of
/// [`ROOT_CAPABILITIES`], or all of [`TRACING_CAPABILITIES`], in its
/// permitted set. An attribute of a revision
/// this does not know, or too short for its revision, counts as giving
/// them, failing closed; only root can set one.
pub fn capabilities_raise(xattr: &[u8]) -> bool {
    let word = |at: usize| xattr.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let Some(magic) = word(0) else {
        return true;
    };
    // Revision 1 holds one 32-bit set; 2 and 3 hold two, and 3 a root too.
    let (words, len) = match magic >> 24 {
        1 => (1, 12),
        2 => (2, 20),
        3 => (2, 24),
        _ => return true,
    };
    if xattr.len() < len {
        return true;
    }
    let permitted: Vec<u32> = (0..words).filter_map(|n| word(4 + n * 8)).collect();
    let holds = |c: &u32| permitted.get((*c / 32) as usize).is_some_and(|w| w & (1 << (c % 32)) != 0);
    ROOT_CAPABILITIES.iter().any(holds) || TRACING_CAPABILITIES.iter().all(holds)
}

/// How the regular file with this mode, owner and group raises privilege,
/// if it does, by the groups `gids`.
pub fn set_id(mode: u32, uid: u32, gid: u32, gids: impl Into<Gids>) -> Option<SetId> {
    let gids = gids.into();
    if mode & S_IFMT != S_IFREG {
        return None;
    }
    if mode & S_ISUID != 0 && uid == 0 {
        return Some(SetId::Root);
    }
    if mode & (S_ISGID | S_IXGRP) != S_ISGID | S_IXGRP {
        return None;
    }
    if gid == 0 {
        Some(SetId::RootGroup)
    } else if gids.password == Some(gid) {
        Some(SetId::PasswordGroup)
    } else if gids.root.contains(&Some(gid)) {
        Some(SetId::AsRootGroup)
    } else {
        None
    }
}

/// What the daemon read of one program a session runs, from the file the
/// kernel opened to run it and from the process that runs it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Run {
    /// How its file raises privilege, if it does.
    pub set_id: Option<SetId>,
    /// Its file is one [`ALLOWED`] names.
    pub allowed: bool,
    /// Its file is one [`ASKS_ROOT`] names.
    pub asks_root: bool,
    /// Every thread of the process that runs it has `no_new_privs`.
    pub no_new_privs: bool,
}

impl Run {
    /// Whether this run could raise privilege, whoever runs it, as the
    /// fail-closed path judges it, knowing no session and reading no
    /// thread's flags: a program [`ASKS_ROOT`] names, or a set-ID one
    /// [`ALLOWED`] does not.
    pub fn raises(&self) -> bool {
        self.asks_root || (self.set_id.is_some() && !self.allowed)
    }
}

const NOT_OURS: Decision = Decision {
    would: Verdict::Allow,
    rule: None,
    reason: "nothing here applies",
};

/// The decision for a run of a program, by the session it is run in.
pub fn decide(agent: Option<&AgentTag>, run: &Run) -> Decision {
    if agent.is_none() {
        return NOT_OURS;
    }
    let reason = if run.asks_root {
        "a program that asks the service manager to run a command as root, from a session"
    } else if run.allowed || run.no_new_privs {
        return NOT_OURS;
    } else {
        match run.set_id {
            Some(SetId::Root) => "a set-user-ID program of root's, from a session",
            Some(SetId::RootGroup) => "a set-group-ID program of root's group, from a session",
            Some(SetId::PasswordGroup) => "a set-group-ID program of the password file's group, which can check the login password, from a session",
            Some(SetId::AsRootGroup) => "a set-group-ID program of a group as good as root, from a session",
            Some(SetId::Capabilities) => "a program whose file capabilities are as good as root's, from a session",
            None => return NOT_OURS,
        }
    };
    Decision {
        would: Verdict::Deny,
        rule: Some(RULE),
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

    fn session(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "800.2".into(), root_token: ProcessToken::for_test(800, 2), outer: None }
    }

    /// The password file's group, `shadow`, as Ubuntu 24.04 numbers it.
    const SHADOW: u32 = 42;

    /// The modes, owners and groups of the set-ID programs on Ubuntu 24.04,
    /// as `find / -xdev -perm /6000` listed them in the Ubuntu VM.
    #[test]
    fn a_files_set_id_bits_owner_and_group_say_how_it_raises_privilege() {
        let file = |perm: u32| S_IFREG | perm;
        // sudo, su, passwd, mount: 4755 root root.
        assert_eq!(set_id(file(0o4755), 0, 0, Some(SHADOW)), Some(SetId::Root));
        // dbus-daemon-launch-helper: 4754 root messagebus.
        assert_eq!(set_id(file(0o4754), 0, 105, Some(SHADOW)), Some(SetId::Root));
        // A set-user-ID bit with no execute bit is still the kernel's to honour.
        assert_eq!(set_id(file(0o4644), 0, 0, None), Some(SetId::Root));
        // A copy made set-group-ID root by root.
        assert_eq!(set_id(file(0o2755), 0, 0, Some(SHADOW)), Some(SetId::RootGroup));
        // unix_chkpwd, chage and expiry: 2755 root shadow.
        assert_eq!(set_id(file(0o2755), 0, SHADOW, Some(SHADOW)), Some(SetId::PasswordGroup));
        // Set-group-ID with no group execute bit is no set-group-ID run.
        assert_eq!(set_id(file(0o2745), 0, 0, Some(SHADOW)), None);
        assert_eq!(set_id(file(0o2705), 0, SHADOW, Some(SHADOW)), None);
        // ssh-agent 2755 root _ssh, crontab 2755 root crontab, utempter
        // 2755 root utmp: another group, raising nothing this rule judges.
        assert_eq!(set_id(file(0o2755), 0, 110, Some(SHADOW)), None);
        // The password file's group unknown: only root's group counts.
        assert_eq!(set_id(file(0o2755), 0, SHADOW, None), None);
        // Set-user-ID to another user, as at's daemon account.
        assert_eq!(set_id(file(0o6755), 1, 1, Some(SHADOW)), None);
        // No set-ID bit: ping holds a file capability instead.
        assert_eq!(set_id(file(0o755), 0, 0, Some(SHADOW)), None);
        // Only a regular file is run.
        assert_eq!(set_id(0o040_000 | 0o4755, 0, 0, None), None);
        // Both bits: the user's counts first.
        assert_eq!(set_id(file(0o6755), 0, 0, Some(SHADOW)), Some(SetId::Root));
    }

    #[test]
    fn a_set_group_id_program_of_a_group_as_good_as_root_raises_privilege() {
        let gids = Gids { password: Some(SHADOW), root: [Some(999), None, None, None, None, Some(6), None] };
        let of = |perm: u32, gid| set_id(S_IFREG | perm, 0, gid, gids);
        assert_eq!((of(0o2755, 999), of(0o2755, 6)), (Some(SetId::AsRootGroup), Some(SetId::AsRootGroup)));
        assert_eq!(of(0o2755, SHADOW), Some(SetId::PasswordGroup));
        // No set-group-ID bit, no group execute bit, another group.
        assert_eq!((of(0o755, 6), of(0o2745, 6), of(0o2755, 110)), (None, None, None));
    }

    /// `security.capability` as the kernel stores it: a revision word, then
    /// each 32 capabilities' permitted and inheritable words, and for
    /// revision 3 the namespace's root.
    fn caps(revision: u32, effective: bool, permitted: &[u32]) -> Vec<u8> {
        let (mut low, mut high) = (0u32, 0u32);
        for c in permitted {
            if *c < 32 { low |= 1 << c } else { high |= 1 << (c - 32) }
        }
        let mut b = Vec::new();
        b.extend_from_slice(&((revision << 24) | u32::from(effective)).to_le_bytes());
        for w in [low, 0, high, 0] {
            b.extend_from_slice(&w.to_le_bytes());
        }
        if revision == 3 {
            b.extend_from_slice(&0u32.to_le_bytes());
        }
        b
    }

    /// File capabilities as good as root's raise privilege,
    /// as `snap-confine`'s do; `ping`'s, `mtr-packet`'s and
    /// `gst-ptp-helper`'s do not, as `getcap` listed them in the Ubuntu VM.
    #[test]
    fn file_capabilities_as_good_as_roots_raise_privilege() {
        // snap-confine: cap_chown,cap_dac_override,cap_dac_read_search,
        // cap_fowner,cap_setgid,cap_setuid,cap_sys_chroot,cap_sys_ptrace,
        // cap_sys_admin,cap_sys_resource=p.
        assert!(capabilities_raise(&caps(2, false, &[0, 1, 2, 3, 6, 7, 18, 19, 21, 24])));
        // A developer's own setcap cap_setuid+ep on an interpreter.
        assert!(capabilities_raise(&caps(2, true, &[7])));
        assert!(capabilities_raise(&caps(3, true, &[21])), "revision 3, in a namespace");
        // ping and mtr-packet: cap_net_raw=ep; gst-ptp-helper:
        // cap_net_bind_service,cap_net_admin,cap_sys_nice=ep.
        assert!(!capabilities_raise(&caps(2, true, &[13])));
        assert!(!capabilities_raise(&caps(2, true, &[10, 12, 23])));
        assert!(!capabilities_raise(&caps(2, true, &[])));
        // CAP_BPF and the like above 31 are read from the second word.
        assert!(!capabilities_raise(&caps(2, true, &[39])));
        assert!(!capabilities_raise(&caps(2, true, &[38])), "perf's own");
        assert!(capabilities_raise(&caps(2, true, &[38, 39])), "a tracing program");
        // Stops Guard, loads a kernel, makes a disk's node.
        for c in [5, 22, 27] {
            assert!(capabilities_raise(&caps(2, true, &[c])), "{c}");
        }
        // What cannot be read counts as raising, failing closed.
        assert!(capabilities_raise(&caps(2, true, &[13])[..12]), "too short for revision 2");
        assert!(capabilities_raise(&[0x09, 0, 0, 0x07, 0, 0, 0, 0]), "an unknown revision");
        assert!(capabilities_raise(&[]), "empty");
    }

    #[test]
    fn every_session_is_refused_a_program_that_raises_privilege() {
        for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::CiStep] {
            let s = session(kind);
            for set_id in [SetId::Root, SetId::RootGroup, SetId::PasswordGroup, SetId::AsRootGroup, SetId::Capabilities] {
                let d = decide(Some(&s), &Run { set_id: Some(set_id), ..Run::default() });
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} {set_id:?}");
            }
            let d = decide(Some(&s), &Run { asks_root: true, ..Run::default() });
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} run0");
            // Anything else is not this rule's.
            assert_eq!(decide(Some(&s), &Run::default()).rule, None, "{kind:?}");
        }
    }

    #[test]
    fn the_developer_is_never_judged() {
        for run in [
            Run { set_id: Some(SetId::Root), ..Run::default() },
            Run { set_id: Some(SetId::PasswordGroup), ..Run::default() },
            Run { asks_root: true, ..Run::default() },
        ] {
            assert_eq!(decide(None, &run), NOT_OURS, "{run:?}");
        }
    }

    #[test]
    fn an_allowed_program_or_no_new_privs_lets_a_set_id_run_through_but_never_run0() {
        let s = session(AgentKind::ClaudeCode);
        let fuse = Run { set_id: Some(SetId::Root), allowed: true, ..Run::default() };
        assert_eq!(decide(Some(&s), &fuse).rule, None);
        let nnp = Run { set_id: Some(SetId::Root), no_new_privs: true, ..Run::default() };
        assert_eq!(decide(Some(&s), &nnp).rule, None, "the kernel gives it nothing");
        let run0 = Run { asks_root: true, no_new_privs: true, allowed: true, ..Run::default() };
        assert_eq!(decide(Some(&s), &run0).would, Verdict::Deny, "polkit is asked over D-Bus");
    }

    #[test]
    fn each_refusal_says_what_it_refused() {
        let s = session(AgentKind::ClaudeCode);
        let reason = |run: Run| decide(Some(&s), &run).reason;
        assert!(reason(Run { set_id: Some(SetId::Root), ..Run::default() }).contains("set-user-ID"));
        assert!(reason(Run { set_id: Some(SetId::RootGroup), ..Run::default() }).contains("root's group"));
        assert!(reason(Run { set_id: Some(SetId::PasswordGroup), ..Run::default() }).contains("password"));
        assert!(reason(Run { asks_root: true, ..Run::default() }).contains("service manager"));
    }

    /// The fail-closed path knows no session and reads no thread: it
    /// refuses what could raise privilege whoever runs it.
    #[test]
    fn what_could_raise_privilege_whoever_runs_it() {
        assert!(Run { set_id: Some(SetId::Root), ..Run::default() }.raises());
        assert!(Run { set_id: Some(SetId::PasswordGroup), no_new_privs: true, ..Run::default() }.raises());
        assert!(Run { asks_root: true, ..Run::default() }.raises());
        assert!(!Run { set_id: Some(SetId::Root), allowed: true, ..Run::default() }.raises());
        assert!(!Run::default().raises());
    }

    #[test]
    fn the_places_are_absolute_and_their_own() {
        for p in ALLOWED.iter().chain(ASKS_ROOT.iter()).chain(std::iter::once(&PASSWORD_FILE)) {
            assert!(p.starts_with('/') && !p.contains("/./") && !p.contains("/../"), "{p}");
        }
        assert!(ALLOWED.iter().all(|a| !ASKS_ROOT.contains(a)));
        assert!(TOLD.contains("becoming root") && TOLD.contains("run it yourself"));
    }
}
