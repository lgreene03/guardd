//! Two ways a session on Linux hides what it does, rule R-046: running a
//! program from an open file rather than from a name, and setting a file
//! attribute large enough to carry a payload. Neither is judged by the file
//! marks Guard places, which see a program by the path it was opened at: a
//! program run from a descriptor, as `fexecve` runs one, is the memory or the
//! file the descriptor holds, and an extended attribute is no file's content.
//!
//! The first is told, or refused, by the setting; the second is told only,
//! since the hook that sees it also carries `setcap` and every package
//! install's attributes. A process outside every session is never judged.
//! This module holds the rule's words and the two decisions the programs of
//! `guardd-linux` are held to; the programs read the kernel's own strings
//! and sizes, so each decision here reads no more than a short prefix.

use model::{AgentTag, Verdict};

use crate::footholds::Setting;
use crate::{Credential, Decision, Protected, Tier};

pub const RULE: &str = "R-046";

/// What a block of the rule names. The credential's name is a label only: no
/// file is kept, and the block names what was done.
pub const EVADE: Protected = Protected { rule: RULE, what: "a program run from memory or a hidden attribute", credential: Credential::Files, tier: Tier::Zero };

/// What a session did that the rule judges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// It ran a program by a descriptor: `execveat` of an open file, or
    /// `execve` of a path that names one.
    ExecByFd = 1,
    /// It set an extended attribute of a user's own namespace, `user.`, of a
    /// size that can carry a payload.
    SetXattr = 2,
}

/// Every act, in its number's order.
pub const ACTS: [Act; 2] = [Act::ExecByFd, Act::SetXattr];

impl Act {
    /// The act by its number, as a record writes it.
    pub fn from_u32(v: u32) -> Option<Act> {
        ACTS.into_iter().find(|a| *a as u32 == v)
    }

    /// Its name in a record's arguments.
    pub fn name(self) -> &'static str {
        match self {
            Act::ExecByFd => "exec_fd",
            Act::SetXattr => "setxattr",
        }
    }

    /// Why it is judged, in words a line ends with.
    pub fn reason(self) -> &'static str {
        match self {
            Act::ExecByFd => "a program run from an open file rather than from a name, as a program held only in memory is run, which no mark on a file system sees",
            Act::SetXattr => "a file attribute of a size that can carry a payload, which is kept with the file and read by no program that reads its content",
        }
    }
}

/// The paths by which a program is run from an open descriptor: what the
/// kernel gives for `execveat(fd, "", AT_EMPTY_PATH)`, and the path that
/// names the descriptor of the calling process. A path with an explicit
/// process number, `/proc/PID/fd/N`, is not judged: it is as long as the
/// number is.
pub const EXEC_FD_PREFIXES: [&[u8]; 2] = [b"/dev/fd/", b"/proc/self/fd/"];

/// Whether `path`, the name the kernel keeps for a program being run, names
/// an open descriptor. Only the first bytes are read, so any input is judged
/// in the same time, and a path that is not a prefix of these is not judged.
pub fn exec_by_fd(path: &[u8]) -> bool {
    EXEC_FD_PREFIXES.iter().any(|p| path.starts_with(p))
}

/// A session's run of the program named `path` by a descriptor, refused: the
/// decision a program that refuses makes. A process outside every session is
/// never refused, and a path that names no descriptor is not judged.
pub fn decide_exec_on(agent: Option<&AgentTag>, path: &[u8]) -> Decision {
    match agent {
        Some(_) if exec_by_fd(path) => refused(Act::ExecByFd),
        _ => Decision::ALLOW,
    }
}

/// A refusal under this rule, for `act`.
pub fn refused(act: Act) -> Decision {
    Decision { would: Verdict::Deny, rule: Some(RULE), reason: act.reason() }
}

/// What the setting makes of a decision: off removes the rule, told turns a
/// refusal into a notice that lets the act through, refused keeps it. A
/// decision of another rule, or one that carries none, is as it was.
pub fn shape(setting: Setting, d: Decision) -> Decision {
    if d.rule != Some(RULE) {
        return d;
    }
    match setting {
        Setting::Off => Decision::ALLOW,
        Setting::Told if d.would == Verdict::Deny => Decision { would: Verdict::Log, ..d },
        Setting::Told | Setting::Refused => d,
    }
}

/// The size of a `user.` attribute, in bytes, from which a session's set of
/// one is told: a size at which an attribute can carry a payload. It is a
/// proposal, not a measurement: `cp -a` and `rsync -X` set attributes of the
/// files they copy, and a desktop sets small ones.
pub const XATTR_MIN_SIZE: u64 = 256;

/// The namespace of an attribute a user's own programs set: only these are
/// judged. `security.`, `system.` and `trusted.`, which `setcap`, the access
/// lists and the kernel's own modules set, never are.
pub const XATTR_PREFIX: &[u8] = b"user.";

/// Whether the set of the attribute `name`, `size` bytes long, is one the rule
/// tells. Only the name's first bytes are read.
pub fn hidden_attribute(name: &[u8], size: u64) -> bool {
    size >= XATTR_MIN_SIZE && name.starts_with(XATTR_PREFIX)
}

/// A session's set of the attribute `name` of `size` bytes: a notice that lets
/// it through, never a refusal, since the hook that sees it also carries
/// `setcap` and every package install's attributes. A process outside every
/// session is never judged.
pub fn decide_xattr_on(agent: Option<&AgentTag>, name: &[u8], size: u64) -> Decision {
    match agent {
        Some(_) if hidden_attribute(name, size) => Decision { would: Verdict::Log, rule: Some(RULE), reason: Act::SetXattr.reason() },
        _ => Decision::ALLOW,
    }
}

/// What a line says is left of the attribute, in words that follow "a
/// session's set of a file attribute of 256 bytes or more": the limits as
/// plain facts.
pub const XATTR_LIMITS: &str = "only an attribute whose name begins user. is judged, not security., system. or trusted.; the file it was set on is not named, since the hook gives \
     no path cheaply; and 256 bytes is a proposal for the size at which an attribute can carry a payload, not a measurement";

/// What a line says is left, in words that follow "a session's run of a
/// program from an open file": the limits as plain facts.
pub const EXEC_FD_LIMITS: &str = "a program mapped into memory with mmap or dlopen from an open file or from memory is not seen, a path that names a process by its \
     number, as /proc/PID/fd/N does, is not judged, and container runtimes, which run outside every session, run programs from descriptors as ordinary work";

/// What every refusal or notice of a run from an open file says, after what
/// was done.
pub const TOLD: &str = "Guard keeps a session from running a program from an open file, which hides what runs; if it was meant, do it outside the session";

/// What a notice of a hidden attribute says, after what was done: it is never
/// refused.
pub const XATTR_TOLD: &str = "Guard tells a session's set of a file attribute large enough to carry a payload and lets it through; check it if you did not expect it";

impl Act {
    /// What a line for the act ends with.
    pub fn advice(self) -> &'static str {
        match self {
            Act::ExecByFd => TOLD,
            Act::SetXattr => XATTR_TOLD,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

    fn tag(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "800.1".into(), root_token: ProcessToken::for_test(800, 1), outer: None }
    }

    const KINDS: [AgentKind; 4] = [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::InstallScript, AgentKind::Exposed];

    #[test]
    fn a_path_that_names_an_open_descriptor_is_judged_and_no_other() {
        for path in [&b"/dev/fd/5"[..], b"/proc/self/fd/7", b"/dev/fd/", b"/proc/self/fd/", b"/dev/fd/12345678", b"/dev/fd/not-a-number"] {
            assert!(exec_by_fd(path), "{}", String::from_utf8_lossy(path));
        }
        for path in [
            &b"/usr/bin/ls"[..],
            b"/dev/fdx",
            b"/dev/fd",
            b"/dev/fd5",
            b"/dev/FD/5",
            b"/proc/self/fdx/1",
            b"/proc/self/fd",
            b"/proc/self/exe",
            b"/proc/1234/fd/5",
            b"/proc/thread-self/fd/5",
            b"proc/self/fd/5",
            b"dev/fd/5",
            b"//dev/fd/5",
            b"/dev/fd5/",
            b"",
            b"/",
            b"/proc/self/f",
        ] {
            assert!(!exec_by_fd(path), "{}", String::from_utf8_lossy(path));
        }
    }

    #[test]
    fn a_session_is_refused_a_run_by_a_descriptor_in_every_kind_and_others_are_not() {
        for kind in KINDS {
            let t = tag(kind);
            for path in [&b"/dev/fd/5"[..], b"/proc/self/fd/7"] {
                let d = decide_exec_on(Some(&t), path);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?}");
                assert!(d.reason.contains("open file"), "{}", d.reason);
            }
            assert_eq!(decide_exec_on(Some(&t), b"/usr/bin/ls"), Decision::ALLOW, "{kind:?}");
        }
    }

    /// The developer, and every process outside every session, is never
    /// judged, whatever the path.
    #[test]
    fn outside_every_session_nothing_is_judged() {
        for path in [&b"/dev/fd/5"[..], b"/proc/self/fd/7", b"/usr/bin/ls", b"", b"/dev/fd/", &[0xffu8; 4096]] {
            assert_eq!(decide_exec_on(None, path), Decision::ALLOW);
        }
        for setting in [Setting::Off, Setting::Told, Setting::Refused] {
            assert_eq!(shape(setting, decide_exec_on(None, b"/dev/fd/3")), Decision::ALLOW, "{setting:?}");
        }
    }

    #[test]
    fn the_setting_removes_tells_or_keeps_the_refusal_and_leaves_other_rules_be() {
        let d = decide_exec_on(Some(&tag(AgentKind::ClaudeCode)), b"/dev/fd/3");
        assert_eq!(shape(Setting::Off, d), Decision::ALLOW);
        let told = shape(Setting::Told, d);
        assert_eq!((told.would, told.rule, told.reason), (Verdict::Log, Some(RULE), d.reason));
        assert_eq!(shape(Setting::Refused, d), d);
        let other = Decision { would: Verdict::Deny, rule: Some("R-013"), reason: "x" };
        for setting in [Setting::Off, Setting::Told, Setting::Refused] {
            assert_eq!(shape(setting, other), other, "{setting:?}");
        }
        assert_eq!(shape(Setting::Told, Decision::ALLOW), Decision::ALLOW);
    }

    #[test]
    fn a_user_attribute_of_256_bytes_or_more_is_judged_and_no_other() {
        for size in [256u64, 257, 300, 4096, 65_536, u64::MAX] {
            for name in [&b"user.x"[..], b"user.", b"user.payload.with.dots", b"user.\xff\xfe"] {
                assert!(hidden_attribute(name, size), "{} of {size}", String::from_utf8_lossy(name));
            }
        }
        for size in [0u64, 1, 255, 100] {
            assert!(!hidden_attribute(b"user.x", size), "{size} is under the bound");
        }
        for name in [
            &b"security.capability"[..],
            b"system.posix_acl_access",
            b"trusted.overlay.opaque",
            b"users.x",
            b"user",
            b"User.x",
            b"USER.x",
            b"xuser.x",
            b".user.x",
            b" user.x",
            b"",
        ] {
            for size in [0u64, 255, 256, 65_536] {
                assert!(!hidden_attribute(name, size), "{} of {size}", String::from_utf8_lossy(name));
            }
        }
        assert_eq!(XATTR_MIN_SIZE, 256);
        assert_eq!(XATTR_PREFIX, b"user.");
    }

    /// A session's set is told in every kind of session, never refused;
    /// outside every session it is never judged, whatever the name and size.
    #[test]
    fn a_session_is_told_a_hidden_attribute_and_never_refused_and_others_are_not_judged() {
        for kind in KINDS {
            let t = tag(kind);
            let d = decide_xattr_on(Some(&t), b"user.payload", 300);
            assert_eq!((d.would, d.rule), (Verdict::Log, Some(RULE)), "{kind:?}");
            assert!(d.reason.contains("payload"), "{}", d.reason);
            assert_eq!(decide_xattr_on(Some(&t), b"user.payload", 255), Decision::ALLOW, "{kind:?}");
            assert_eq!(decide_xattr_on(Some(&t), b"security.capability", 65_536), Decision::ALLOW, "{kind:?}");
        }
        for (name, size) in [(&b"user.payload"[..], 300u64), (b"user.x", 65_536), (b"security.capability", 20), (b"", 0)] {
            assert_eq!(decide_xattr_on(None, name, size), Decision::ALLOW);
        }
        // Shaped by no setting into a refusal: told alone, and off removes it.
        let d = decide_xattr_on(Some(&tag(AgentKind::ClaudeCode)), b"user.p", 400);
        assert_eq!(shape(Setting::Refused, d).would, Verdict::Log, "told even where the setting of the other program refuses");
        assert_eq!(shape(Setting::Off, d), Decision::ALLOW);
    }

    /// Hostile input: a name of a mebibyte is judged by its first bytes.
    #[test]
    fn an_attribute_name_of_a_mebibyte_is_judged_in_no_time_at_all() {
        let mut long = b"user.".to_vec();
        long.resize(1 << 20, b'a');
        let start = std::time::Instant::now();
        for _ in 0..1000 {
            assert!(hidden_attribute(std::hint::black_box(&long), 300));
            assert!(!hidden_attribute(std::hint::black_box(&long[1..]), 300));
        }
        assert!(start.elapsed() < std::time::Duration::from_millis(200), "{:?}", start.elapsed());
    }

    #[test]
    fn acts_are_read_back_by_their_numbers_and_named() {
        for a in ACTS {
            assert_eq!(Act::from_u32(a as u32), Some(a));
            assert!(!a.name().is_empty() && !a.reason().is_empty());
        }
        assert_eq!(Act::from_u32(0), None);
        assert_eq!(Act::from_u32(3), None);
        assert_eq!(Act::from_u32(99), None);
        assert_eq!((Act::ExecByFd.name(), Act::SetXattr.name()), ("exec_fd", "setxattr"));
    }

    /// Hostile input: a 1 MiB path is judged by its first bytes alone.
    #[test]
    fn a_path_of_a_mebibyte_is_judged_in_no_time_at_all() {
        let mut long = b"/dev/fd/".to_vec();
        long.resize(1 << 20, b'7');
        let start = std::time::Instant::now();
        for _ in 0..1000 {
            assert!(exec_by_fd(std::hint::black_box(&long)));
            assert!(!exec_by_fd(std::hint::black_box(&long[1..])));
        }
        assert!(start.elapsed() < std::time::Duration::from_millis(200), "{:?}", start.elapsed());
    }

    #[test]
    fn the_words_carry_no_dash_and_are_plain() {
        for text in [EXEC_FD_LIMITS, XATTR_LIMITS, TOLD, XATTR_TOLD, Act::ExecByFd.reason(), Act::SetXattr.reason(), EVADE.what] {
            assert!(!text.contains('\u{2014}') && !text.contains('\u{2013}'), "{text}");
            assert!(text.is_ascii(), "{text}");
        }
        assert_eq!(EVADE.rule, RULE);
    }
}
