//! Files of a Linux machine that a session's change of is told and never
//! refused, part of rule R-013, since ordinary work changes them as well. Most
//! are those a session that runs as root changes by installing a package or
//! adding an account: the list of its accounts, the modules that check a login,
//! the certificates it trusts, the systemd units and udev rules outside `/etc`,
//! and its programs, libraries, applications and their settings. One is a
//! browser profile's own settings, which the browser saves itself. And a
//! removal of a security tool's settings or of a backup is told
//! ([`removed_on`]), and so is a change of the mail in `~/Mail`, which can be
//! a project's name. Each is told once for each session and kind, so an install
//! is a line for each kind and no more.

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
    /// A program of the system's own, or the link that says which of several
    /// its name runs.
    Program,
    /// One of the administrator's programs.
    AdminProgram,
    /// The code below the system's library folders, and the loader's list of
    /// them.
    Library,
    /// An application a package or Flatpak installs in a folder of its own.
    Application,
    /// An entry of the desktop's for every account.
    DesktopEntry,
    /// What the login screen shows, where packages and `dconf` keep it.
    LoginScreen,
    /// The settings and environment an installed service is started with, and
    /// the AppArmor profiles that confine one.
    Service,
    /// A browser profile's own settings, which can name an extension kept
    /// anywhere.
    BrowserProfile,
    /// The mail in `~/Mail` or `~/mail`, where mutt, Claws Mail, Sylpheed,
    /// Alpine and Balsa keep it.
    Mail,
    /// The settings of a security tool or firewall, removed.
    Watcher,
    /// A backup or a snapshot, removed.
    Backup,
}

impl Kind {
    pub const ALL: [Kind; 16] = [
        Kind::Accounts,
        Kind::LoginModule,
        Kind::Trusted,
        Kind::Unit,
        Kind::DeviceRule,
        Kind::Program,
        Kind::AdminProgram,
        Kind::Library,
        Kind::Application,
        Kind::DesktopEntry,
        Kind::LoginScreen,
        Kind::Service,
        Kind::BrowserProfile,
        Kind::Mail,
        Kind::Watcher,
        Kind::Backup,
    ];

    /// The rule, worded for the kind.
    pub const fn protected(self) -> Protected {
        Protected {
            what: match self {
                Kind::Accounts => "list of the machine's accounts",
                Kind::LoginModule => "PAM module",
                Kind::Trusted => "list of trusted certificates",
                Kind::Unit => "installed systemd unit",
                Kind::DeviceRule => "installed udev file",
                Kind::Program => "system program",
                Kind::AdminProgram => "system administration program",
                Kind::Library => "system library",
                Kind::Application => "application's own files",
                Kind::DesktopEntry => "installed desktop entry",
                Kind::LoginScreen => "login screen's settings",
                Kind::Service => "installed service's settings",
                Kind::BrowserProfile => "browser profile's settings",
                Kind::Mail => "mail folder",
                Kind::Watcher => "security tool's or firewall's settings",
                Kind::Backup => "backup or snapshot",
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
            Kind::Program => "one of the system's programs changed from a session",
            Kind::AdminProgram => "one of the system's administration programs changed from a session",
            Kind::Library => "the system's libraries or the loader's list of them changed from a session",
            Kind::Application => "an installed application changed from a session",
            Kind::DesktopEntry => "a desktop entry every account sees changed from a session",
            Kind::LoginScreen => "what the login screen shows changed from a session",
            Kind::Service => "the settings an installed service starts with changed from a session",
            Kind::BrowserProfile => "a browser profile's settings changed from a session by a program that is not the browser",
            Kind::Mail => "a folder mail programs keep mail in changed from a session",
            Kind::Watcher => "the settings of a security tool or firewall removed from a session",
            Kind::Backup => "a backup or snapshot removed from a session",
        }
    }
}

/// Where every file below is, but for those in a home.
const ROOTS: [&str; 14] = [
    "/etc/", "/usr/bin/", "/usr/sbin/", "/usr/lib", "/usr/share/", "/usr/local/", "/bin/", "/sbin/", "/lib", "/opt/", "/run/systemd/", "/run/udev/", "/var/lib/flatpak/", "/var/lib/exim4/",
];

/// The names of the files below in a home, and the folders applications are
/// kept in there, Flatpak's, JetBrains Toolbox's and the one for AppImages, and
/// mail.
const HOME_NAMES: [&str; 5] = ["preferences", "secure preferences", "extensions.json", "addonstartup.json.lz4", "prefs.js"];
const HOME_FOLDERS: [&str; 5] = ["/.local/share/flatpak/", "/.local/share/JetBrains/Toolbox/apps/", "/Applications/", "/Mail/", "/mail/"];

/// The folders in `/usr/share` that desktop applications' own packages put
/// their code in.
const SHARE: [&str; 8] = ["code", "code-insiders", "codium", "cursor", "discord", "spotify", "vscodium", "windsurf"];

/// The kind `what`, a block's words, names.
pub fn of_what(what: &str) -> Option<Kind> {
    Kind::ALL.into_iter().find(|k| k.protected().what == what)
}

/// Whether `path` could be one of the files below, by how it starts or ends,
/// asked of every open and note of a session before the path is taken apart.
fn may_be(path: &str) -> bool {
    if path.starts_with("/home/") || path.starts_with("/root/") {
        let name = path.rsplit('/').next().unwrap_or_default();
        return HOME_FOLDERS.iter().any(|a| path.contains(a)) || HOME_NAMES.iter().any(|n| name.eq_ignore_ascii_case(n));
    }
    ROOTS.iter().any(|r| path.starts_with(r))
}

/// The kind of file `path` is, on `platform`, where none of R-013's other
/// places is there, which are refused.
pub fn kind_on(platform: Platform, path: &str) -> Option<Kind> {
    if platform != Platform::Linux || !may_be(path) {
        return None;
    }
    let parts = crate::normalise(path)?;
    let all: Vec<&str> = parts.iter().map(String::as_str).collect();
    let kind = match crate::below_home(platform, &all) {
        Some([".local", "share", "flatpak", "app" | "runtime" | "exports", _, ..] | [".local", "share", "jetbrains", "toolbox", "apps", _, ..] | ["applications", _]) => Kind::Application,
        Some(["mail", _, ..]) => Kind::Mail,
        Some(rest) if crate::browsers::linux_profile_settings(rest) => Kind::BrowserProfile,
        Some(_) => return None,
        None => system_kind(&all)?,
    };
    persist::planted_on(platform, path).is_none().then_some(kind)
}

fn system_kind(all: &[&str]) -> Option<Kind> {
    Some(match all {
        ["etc", "passwd" | "shadow" | "group" | "gshadow"] => Kind::Accounts,
        ["usr", "lib" | "lib64", "security", name] | ["usr", "lib", _, "security", name] | ["lib" | "lib64", "security", name] | ["lib", _, "security", name] if name.starts_with("pam_") => {
            Kind::LoginModule
        }
        ["usr", "lib", rest @ ..] | ["lib" | "run", rest @ ..] if matches!(rest, ["systemd", "system" | "user" | "system-generators" | "user-generators", _, ..]) => Kind::Unit,
        ["usr", "lib", "udev", "rules.d", _] | ["lib" | "run", "udev", "rules.d", _] => Kind::DeviceRule,
        // Debian's list and Java's, then Fedora's.
        ["etc", "ssl", "certs", _, ..] | ["etc", "ssl", "cert.pem"] => Kind::Trusted,
        ["etc", "pki", "ca-trust", "extracted", _, ..] | ["etc", "pki", "tls", "certs", _, ..] | ["etc", "pki", "tls", "cert.pem"] => Kind::Trusted,
        // `dconf`'s databases, LightDM's and SDDM's own folders and GDM's, and
        // the list of which account numbers are a person's.
        ["usr", "share", "lightdm" | "gdm" | "gdm3", _, ..] | ["usr", "lib", "sddm", _, ..] | ["etc", "dconf", "db", _] | ["etc", "login.defs"] => Kind::LoginScreen,
        ["usr", "bin", _, ..] | ["bin", _, ..] | ["etc", "alternatives", _] => Kind::Program,
        ["usr", "sbin", _, ..] | ["sbin", _, ..] => Kind::AdminProgram,
        // Python writes what it compiles beside the code it runs.
        ["usr", "lib" | "lib32" | "lib64" | "libx32" | "libexec", rest @ ..] | ["lib" | "lib32" | "lib64" | "libx32", rest @ ..] if !rest.is_empty() && !rest.contains(&"__pycache__") => Kind::Library,
        // The folders the loader looks in before the system's, by Debian's and
        // Ubuntu's own list, where a package of Python's keeps nothing.
        ["usr", "local", "lib" | "lib64", name] | ["usr", "local", "lib", _, name] if name.ends_with(".so") || name.contains(".so.") => Kind::Library,
        ["etc", "ld.so.conf" | "ld.so.cache"] => Kind::Library,
        ["etc", name] if name.starts_with("ld-musl-") => Kind::Library,
        // But for the tools a build server fetches for each job.
        ["opt", app, _, ..] if *app != "hostedtoolcache" && !all.contains(&"__pycache__") => Kind::Application,
        ["usr", "share", app, _, ..] if SHARE.contains(app) => Kind::Application,
        ["usr", "share", "mozilla", "extensions", _, ..] => Kind::Application,
        ["var", "lib", "flatpak", "app" | "runtime" | "exports", _, ..] => Kind::Application,
        ["usr", "share", "applications" | "xsessions" | "wayland-sessions", _, ..] | ["usr", "local", "share", "applications", _, ..] => Kind::DesktopEntry,
        ["usr", "share", "dbus-1", "services" | "system-services", _] => Kind::DesktopEntry,
        // The environment files units and start scripts read, Debian's, the
        // Red Hat family's and OpenRC's; the journal's settings; the audit
        // daemon's plug-ins; the settings Debian's Exim is run with and the
        // options its Chromium is; and the libraries Postfix, OpenSSL and the
        // lookup of accounts and hosts load. Installing a package changes each.
        ["etc", "default" | "sysconfig" | "conf.d", _] | ["etc", "apparmor.d", _, ..] => Kind::Service,
        ["etc", "systemd", "journald.conf"] | ["etc", "systemd", "journald.conf.d", _] | ["etc", "audit", "plugins.d", _] => Kind::Service,
        ["var", "lib", "exim4", "config.autogenerated"] | ["etc", "postfix", "dynamicmaps.cf"] | ["etc", "postfix", "dynamicmaps.cf.d", _] => Kind::Service,
        ["etc", "ssl", "openssl.cnf"] | ["etc", "pki", "tls", "openssl.cnf"] | ["etc", "nsswitch.conf"] | ["etc", "chromium.d", _] => Kind::Service,
        _ => return None,
    })
}

/// What a removal of `path`, or a move of it away, takes from the machine: the
/// settings of a security tool or firewall, whose writes are refused and whose
/// removal is known only once it is made; or a backup or snapshot; or else a
/// file [`kind_on`] knows.
pub fn removed_on(platform: Platform, path: &str) -> Option<Kind> {
    if let Some(kind) = kind_on(platform, path) {
        return Some(kind);
    }
    if platform != Platform::Linux || !["/etc/", "/var/ossec/", "/var/backups/", "/timeshift/", "/.snapshots/"].iter().any(|r| path.starts_with(r)) {
        return None;
    }
    let parts = crate::normalise(path)?;
    let all: Vec<&str> = parts.iter().map(String::as_str).collect();
    match all.as_slice() {
        ["var", "backups", _, ..] | ["timeshift", _, ..] | [".snapshots", _, ..] => Some(Kind::Backup),
        // A folder moved away takes the files directly in it.
        _ => [path.to_owned(), format!("{path}/x")].iter().any(|p| persist::planted_on(platform, p).is_some_and(|p| p.watches())).then_some(Kind::Watcher),
    }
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
            let installed = [("/usr/lib/", Kind::Library), ("/opt/", Kind::Application)].into_iter().find(|(at, _)| path.starts_with(at)).map(|(_, k)| k);
            assert_eq!(kind_on(Platform::Linux, path), installed, "{path}");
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
        for path in ["/etc/ssl/private/x", "/etc/ssl/certs", "/etc/pki/rpm-gpg/x", "/home/dev/app/certs/ca-certificates.crt", "/usr/share/ca-certificates/mozilla/x.crt"] {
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
        for path in ["/usr/lib/systemd/systemd", "/usr/lib/udev/hwdb.d/x"] {
            assert_eq!(kind_on(Platform::Linux, path), Some(Kind::Library), "{path}");
        }
        for path in ["/run/systemd/journal/x", "/run/systemd/transient/x.scope", "/run/udev/data/b8:1", "/home/dev/app/usr/lib/systemd/system/x.service"] {
            assert_eq!(kind_on(Platform::Linux, path), None, "{path}");
        }
        for path in ["/etc/systemd/system/x.service", "/etc/udev/rules.d/99-x.rules"] {
            assert!(kind_on(Platform::Linux, path).is_none() && persist::planted_on(Platform::Linux, path).is_some(), "{path}");
        }
    }

    fn each_is(kind: Kind, paths: &[&str]) {
        for path in paths {
            assert_eq!(kind_on(Platform::Linux, path), Some(kind), "{path}");
            assert_eq!(kind_on(Platform::MacOs, path), None, "{path}");
        }
    }

    #[test]
    fn the_systems_own_programs_and_libraries_are_known_by_their_folders() {
        each_is(Kind::Program, &["/usr/bin/ssh", "/usr/bin/ssh.dpkg-new", "/bin/ls", "/usr/bin/vendor_perl/x", "/etc/alternatives/editor"]);
        each_is(Kind::AdminProgram, &["/usr/sbin/sshd", "/sbin/init"]);
        each_is(
            Kind::Library,
            &[
                "/usr/lib/openssh/sshd-session", "/usr/lib/x86_64-linux-gnu/libc.so.6", "/usr/lib64/libcrypto.so.3", "/usr/libexec/git-core/git", "/lib/ld-musl-x86_64.so.1", "/usr/lib/firefox/firefox",
                "/usr/lib/python3/dist-packages/apt/cache.py", "/usr/local/lib/libssl.so.3", "/usr/local/lib/x86_64-linux-gnu/libx.so", "/etc/ld.so.conf", "/etc/ld.so.cache", "/etc/ld-musl-x86_64.path",
            ],
        );
        each_is(
            Kind::Application,
            &[
                "/opt/google/chrome/chrome", "/opt/brave.com/brave/brave", "/opt/CrowdStrike/falcon-sensor", "/opt/tool/bin/tool", "/home/dev/.local/share/JetBrains/Toolbox/apps/goland/bin/goland", "/home/dev/Applications/x.AppImage", "/usr/share/code/code", "/var/lib/flatpak/app/org.mozilla.firefox/x86_64/stable/a/files/lib/firefox/firefox",
                "/home/dev/.local/share/flatpak/app/org.x.Y/current/active/files/bin/y", "/usr/share/mozilla/extensions/{ec8030f7-c20a-464f-9b0e-13a3a9e97384}/x.xpi",
            ],
        );
    }

    /// What a session that runs as root does in ordinary work beside them:
    /// Python's compiled files, a tool a build puts in `/opt`, what pip and npm
    /// install for the machine, and a tree that looks like a system's.
    #[test]
    fn ordinary_work_beside_the_systems_programs_is_not_told() {
        for path in [
            "/usr/lib/python3/dist-packages/apt/__pycache__/cache.cpython-312.pyc",
            "/usr/lib/python3.12/json/__pycache__/x.pyc.140234",
            "/usr/bin",
            "/usr/lib",
            "/opt/tool/lib/__pycache__/x.pyc",
            "/home/dev/app/dist/x.AppImage",
            "/home/dev/app/Applications/x/y.rs",
            "/opt/hostedtoolcache/node/22.1.0/x64/bin/node",
            "/opt/google",
            "/usr/local/lib/python3.12/dist-packages/numpy/core/x.so",
            "/usr/local/lib/python3.12/dist-packages/x.py",
            "/usr/local/share/man/man1/x.1",
            "/usr/share/doc/x/readme",
            "/usr/src/app/main.rs",
            "/home/dev/app/usr/bin/ssh",
            "/home/dev/rootfs/usr/lib/libc.so.6",
            "/home/dev/.local/share/flatpak/overrides/global",
            "/var/lib/dpkg/status",
            "/etc/hostname",
            "/etc/default",
        ] {
            assert_eq!(kind_on(Platform::Linux, path), None, "{path}");
        }
    }

    #[test]
    fn mail_kept_in_a_folder_a_project_could_be_named_is_known() {
        each_is(Kind::Mail, &["/home/dev/Mail/inbox/12", "/home/dev/mail/sent-mail", "/root/mail/x"]);
        for path in ["/home/dev/mail", "/home/dev/app/mail/welcome.html", "/home/dev/mailer/index.js"] {
            assert_eq!(kind_on(Platform::Linux, path), None, "{path}");
        }
    }

    #[test]
    fn what_installed_things_start_and_are_shown_with_is_known() {
        each_is(Kind::DesktopEntry, &["/usr/share/applications/firefox.desktop", "/usr/share/xsessions/x.desktop", "/usr/share/dbus-1/system-services/x.service"]);
        each_is(Kind::LoginScreen, &["/usr/share/lightdm/lightdm.conf.d/50-x.conf", "/usr/share/gdm/greeter.dconf-defaults", "/usr/lib/sddm/sddm.conf.d/x.conf", "/etc/dconf/db/gdm", "/etc/login.defs"]);
        each_is(
            Kind::Service,
            &["/etc/default/ssh", "/etc/sysconfig/sshd", "/etc/conf.d/sshd", "/etc/apparmor.d/usr.bin.man", "/etc/systemd/journald.conf", "/etc/systemd/journald.conf.d/x.conf", "/etc/audit/plugins.d/syslog.conf", "/var/lib/exim4/config.autogenerated", "/etc/ssl/openssl.cnf", "/etc/postfix/dynamicmaps.cf.d/pcre", "/etc/nsswitch.conf", "/etc/chromium.d/default-flags"],
        );
        // Those R-013 refuses stay so.
        for path in ["/etc/default/grub", "/etc/apparmor.d/disable/x", "/etc/sysconfig/iptables", "/etc/dconf/db/gdm.d/x", "/usr/local/bin/x"] {
            assert!(kind_on(Platform::Linux, path).is_none() && persist::planted_on(Platform::Linux, path).is_some(), "{path}");
        }
    }

    /// A profile's settings are told for each browser the tables name, in a
    /// snap and a Flatpak too; a browser given a folder of its own, as a test
    /// gives one, is not.
    #[test]
    fn a_browser_profiles_own_settings_are_known_and_a_tests_profile_is_not() {
        each_is(
            Kind::BrowserProfile,
            &[
                "/home/dev/.config/google-chrome/Default/Preferences",
                "/home/dev/.config/google-chrome/Profile 1/Secure Preferences",
                "/home/dev/.config/chromium/Default/Preferences",
                "/home/dev/.config/microsoft-edge/Default/Secure Preferences",
                "/home/dev/.config/BraveSoftware/Brave-Browser/Default/Preferences",
                "/home/dev/.config/vivaldi/Default/Preferences",
                "/home/dev/snap/chromium/common/chromium/Default/Preferences",
                "/home/dev/.var/app/com.google.Chrome/config/google-chrome/Default/Preferences",
                "/root/.mozilla/firefox/a.default/prefs.js",
                "/home/dev/.mozilla/firefox/a.default/extensions.json",
                "/home/dev/.mozilla/firefox/a.default/addonStartup.json.lz4",
                "/home/dev/.config/mozilla/firefox/a.default/prefs.js",
                "/home/dev/snap/firefox/common/.mozilla/firefox/a.default/extensions.json",
                "/home/dev/.librewolf/a.default/prefs.js",
                "/home/dev/.waterfox/a.default/prefs.js",
                "/home/dev/.zen/a.default/prefs.js",
            ],
        );
        for path in [
            "/tmp/playwright_chromiumdev_profile-Ab12Cd/Default/Preferences",
            "/tmp/rust_mozprofileAb12Cd/prefs.js",
            "/home/dev/app/.browser/Default/Preferences",
            "/home/dev/app/extensions.json",
            "/home/dev/app/.vscode/extensions.json",
            "/home/dev/.cache/ms-playwright/mcp-chrome-profile/Default/Preferences",
            "/home/dev/.cache/chrome-devtools-mcp/chrome-profile/Default/Secure Preferences",
            "/home/dev/.config/google-chrome-for-testing/Default/Preferences",
            "/home/dev/.config/google-chrome/Default/Bookmarks",
            "/home/dev/.config/Code/Preferences",
            "/home/dev/.mozilla/firefox/a.default/prefs-1.js",
            "/home/dev/.mozilla/firefox/a.default/extensions.json.tmp",
        ] {
            assert_eq!(kind_on(Platform::Linux, path), None, "{path}");
        }
    }

    #[test]
    fn a_security_tools_settings_or_a_backup_is_known_when_it_is_removed() {
        for path in ["/etc/audit/rules.d/audit.rules", "/etc/falco/falco_rules.local.yaml", "/var/ossec/etc/ossec.conf", "/etc/clamav/clamd.conf", "/etc/ufw/user.rules"] {
            assert_eq!((removed_on(Platform::Linux, path), kind_on(Platform::Linux, path)), (Some(Kind::Watcher), None), "{path}");
        }
        for path in ["/etc/falco", "/etc/audit/rules.d", "/etc/clamav"] {
            assert_eq!(removed_on(Platform::Linux, path), Some(Kind::Watcher), "{path}, moved away whole");
        }
        for path in ["/var/backups/dpkg.status.0", "/timeshift/snapshots/2026-01-01_00-00-01/info.json", "/.snapshots/12/info.xml"] {
            assert_eq!((removed_on(Platform::Linux, path), kind_on(Platform::Linux, path)), (Some(Kind::Backup), None), "{path}");
        }
        for path in ["/etc/postfix/main.cf", "/etc/hosts", "/home/dev/app/.snapshots/a.snap", "/home/dev/backups/x", "/var/lib/x"] {
            assert_eq!(removed_on(Platform::Linux, path), None, "{path}");
        }
        assert_eq!(removed_on(Platform::Linux, "/usr/bin/ssh"), Some(Kind::Program));
        assert_eq!(removed_on(Platform::MacOs, "/etc/audit/rules.d/audit.rules"), None);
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
