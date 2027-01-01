//! Files of a Linux machine that installing a package changes as well, part of
//! rule R-013: the list of its accounts, the modules that check a login, the
//! certificates it trusts, and the systemd units and udev rules outside `/etc`.
//! A session's change of one is told and never refused, since a session that
//! runs as root and installs a package or adds an account makes the same
//! change. It is told once for each session and kind, so an install is a line
//! for each kind and no more.

use model::{AgentTag, Verdict};

use crate::persist::{self, PLANTING};
use crate::{Decision, Platform, Protected};

/// What a file is to the machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The machine's accounts, groups and their passwords.
    Accounts,
    /// The modules a login, `sudo` and the like load to check who asks.
    LoginModule,
    /// The certificates programs trust, as the system's tools make the list.
    Trusted,
    /// A systemd unit or generator where packages keep theirs, or in `/run`.
    Unit,
    /// A udev rule there.
    DeviceRule,
}

impl Kind {
    pub const ALL: [Kind; 5] = [Kind::Accounts, Kind::LoginModule, Kind::Trusted, Kind::Unit, Kind::DeviceRule];

    /// The rule, worded for the kind.
    pub const fn protected(self) -> Protected {
        Protected {
            what: match self {
                Kind::Accounts => "list of the machine's accounts",
                Kind::LoginModule => "PAM module",
                Kind::Trusted => "list of trusted certificates",
                Kind::Unit => "installed systemd unit",
                Kind::DeviceRule => "installed udev file",
            },
            ..PLANTING
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Kind::Accounts => "the machine's accounts or groups changed from a session",
            Kind::LoginModule => "a module that checks who logs in changed from a session",
            Kind::Trusted => "the certificates programs trust changed from a session",
            Kind::Unit => "a systemd unit where packages keep theirs changed from a session",
            Kind::DeviceRule => "a udev rule where packages keep theirs changed from a session",
        }
    }
}

/// Where every file below is.
const ROOTS: [&str; 5] = ["/etc/", "/usr/lib", "/lib", "/run/systemd/", "/run/udev/"];

/// The kind `what`, a block's words, names.
pub fn of_what(what: &str) -> Option<Kind> {
    Kind::ALL.into_iter().find(|k| k.protected().what == what)
}

/// The kind of file `path` is, on `platform`, where none of R-013's other
/// places is there, which are refused.
pub fn kind_on(platform: Platform, path: &str) -> Option<Kind> {
    // Asked of every open and note of a session, so a look at the path's
    // start comes first.
    if platform != Platform::Linux || !ROOTS.iter().any(|r| path.starts_with(r)) {
        return None;
    }
    let parts = crate::normalise(path)?;
    let all: Vec<&str> = parts.iter().map(String::as_str).collect();
    let kind = match all.as_slice() {
        ["etc", "passwd" | "shadow" | "group" | "gshadow"] => Kind::Accounts,
        ["usr", "lib" | "lib64", "security", name] | ["usr", "lib", _, "security", name] | ["lib" | "lib64", "security", name] | ["lib", _, "security", name] if name.starts_with("pam_") => {
            Kind::LoginModule
        }
        ["usr", "lib", rest @ ..] | ["lib" | "run", rest @ ..] if matches!(rest, ["systemd", "system" | "user" | "system-generators" | "user-generators", _, ..]) => Kind::Unit,
        ["usr", "lib", "udev", "rules.d", _] | ["lib" | "run", "udev", "rules.d", _] => Kind::DeviceRule,
        // Debian's list and Java's, then Fedora's.
        ["etc", "ssl", "certs", _, ..] | ["etc", "ssl", "cert.pem"] => Kind::Trusted,
        ["etc", "pki", "ca-trust", "extracted", _, ..] | ["etc", "pki", "tls", "certs", _, ..] | ["etc", "pki", "tls", "cert.pem"] => Kind::Trusted,
        _ => return None,
    };
    persist::planted_on(platform, path).is_none().then_some(kind)
}

/// The decision on a session's change of a file of `kind`. Outside every
/// session nothing is said.
pub fn decide(kind: Kind, agent: Option<&AgentTag>) -> Decision {
    if agent.is_none() {
        return Decision::ALLOW;
    }
    Decision { would: Verdict::Log, rule: Some(persist::RULE), reason: kind.reason() }
}

#[cfg(test)]
mod tests {
    use model::{AgentKind, ProcessToken};

    use super::*;

    fn tag(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "7.1".into(), root_token: ProcessToken::for_test(7, 1), outer: None }
    }

    #[test]
    fn the_files_of_accounts_are_known_and_their_neighbours_are_not() {
        for path in ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc//passwd"] {
            assert_eq!(kind_on(Platform::Linux, path), Some(Kind::Accounts), "{path}");
            assert_eq!(kind_on(Platform::MacOs, path), None, "{path}");
        }
        for path in ["/etc/passwd-", "/etc/passwd.lock", "/etc/subuid", "/etc/hostname", "/home/dev/app/etc/passwd", "/srv/rootfs/etc/group", "/etc/passwd/x"] {
            assert_eq!(kind_on(Platform::Linux, path), None, "{path}");
        }
    }

    #[test]
    fn a_login_module_is_known_in_each_distributions_folder_and_other_code_is_not() {
        for path in [
            "/usr/lib/x86_64-linux-gnu/security/pam_unix.so",
            "/usr/lib/aarch64-linux-gnu/security/pam_x.so.dpkg-new",
            "/usr/lib64/security/pam_unix.so",
            "/usr/lib/security/pam_unix.so",
            "/lib/security/pam_unix.so",
            "/lib64/security/pam_unix.so",
            "/lib/x86_64-linux-gnu/security/pam_unix.so",
        ] {
            assert_eq!(kind_on(Platform::Linux, path), Some(Kind::LoginModule), "{path}");
        }
        for path in ["/usr/lib/x86_64-linux-gnu/libpam.so.0", "/usr/lib/jvm/security/policy", "/usr/lib/python3/security/pam/x.so", "/home/dev/pam/usr/lib/security/pam_x.so", "/opt/x/lib/security/pam_x.so"] {
            assert_eq!(kind_on(Platform::Linux, path), None, "{path}");
        }
    }

    /// The list `update-ca-certificates` and `update-ca-trust` make is known,
    /// and a folder of certificates a person adds to stays a refused place.
    #[test]
    fn the_list_of_trusted_certificates_is_known_and_its_sources_stay_refused() {
        for path in [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/ssl/certs/3513523f.0",
            "/etc/ssl/certs/java/cacerts",
            "/etc/ssl/cert.pem",
            "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/pki/tls/cert.pem",
        ] {
            assert_eq!(kind_on(Platform::Linux, path), Some(Kind::Trusted), "{path}");
        }
        for path in ["/etc/ssl/openssl.cnf", "/etc/ssl/certs", "/etc/pki/rpm-gpg/x", "/home/dev/app/certs/ca-certificates.crt", "/usr/share/ca-certificates/mozilla/x.crt"] {
            assert_eq!(kind_on(Platform::Linux, path), None, "{path}");
        }
        let source = "/usr/local/share/ca-certificates/x.crt";
        assert!(kind_on(Platform::Linux, source).is_none() && persist::planted_on(Platform::Linux, source).is_some());
    }

    /// The administrator's own folders of both stay refused places.
    #[test]
    fn units_and_udev_rules_are_known_where_packages_and_the_running_system_keep_them() {
        for path in [
            "/usr/lib/systemd/system/x.service",
            "/usr/lib/systemd/system/x.service.d/y.conf",
            "/usr/lib/systemd/user/x.timer",
            "/usr/lib/systemd/system-generators/x",
            "/lib/systemd/system/x.service",
            "/run/systemd/system/x.service",
        ] {
            assert_eq!(kind_on(Platform::Linux, path), Some(Kind::Unit), "{path}");
        }
        for path in ["/usr/lib/udev/rules.d/99-x.rules", "/lib/udev/rules.d/99-x.rules", "/run/udev/rules.d/99-x.rules"] {
            assert_eq!(kind_on(Platform::Linux, path), Some(Kind::DeviceRule), "{path}");
        }
        for path in ["/usr/lib/systemd/systemd", "/run/systemd/journal/x", "/run/systemd/transient/x.scope", "/run/udev/data/b8:1", "/usr/lib/udev/hwdb.d/x", "/home/dev/app/usr/lib/systemd/system/x.service"] {
            assert_eq!(kind_on(Platform::Linux, path), None, "{path}");
        }
        for path in ["/etc/systemd/system/x.service", "/etc/udev/rules.d/99-x.rules"] {
            assert!(kind_on(Platform::Linux, path).is_none() && persist::planted_on(Platform::Linux, path).is_some(), "{path}");
        }
    }

    /// Adding an account or installing a package goes on in every session,
    /// a script's as well.
    #[test]
    fn a_change_is_told_of_every_session_and_refused_to_none() {
        for kind in Kind::ALL {
            for agent in [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::CiStep, AgentKind::Exposed] {
                let d = decide(kind, Some(&tag(agent)));
                assert_eq!((d.would, d.rule), (Verdict::Log, Some("R-013")), "{kind:?} {agent:?}");
            }
            assert_eq!(decide(kind, None), Decision::ALLOW);
            assert_eq!(of_what(kind.protected().what), Some(kind));
        }
        assert_eq!(of_what(PLANTING.what), None);
    }
}
