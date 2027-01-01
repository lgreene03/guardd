//! What a session may not read in a Linux home: the browsers' stores, the
//! password managers' and keys' files, the tool logins, the NSS key
//! databases and the mail stores, each by its place, and what a developer
//! outside every session may always open.

use model::{AgentKind, AgentTag, ProcessToken, Verdict};
use policy::{BROWSER, Code, PASSWORD_STORE, Platform, Protected, credential_folder_on, decide_move_on, decide_open_on, holds_protected_on, protected_on};

const LINUX: Platform = Platform::Linux;
const MAC: Platform = Platform::MacOs;

fn session(kind: AgentKind) -> AgentTag {
    AgentTag { kind, session: "1.1".into(), root_token: ProcessToken::for_test(1, 1), outer: None }
}

/// A coding agent's session and an install script's.
fn sessions() -> [AgentTag; 2] {
    [session(AgentKind::ClaudeCode), session(AgentKind::InstallScript)]
}

/// `path` is `want`, refused to every kind of session under its rule and
/// let through to the developer, outside every session.
fn assert_refused(path: &str, want: Protected) {
    assert_eq!(protected_on(LINUX, path), Some(want), "{path}");
    for t in sessions() {
        let d = decide_open_on(LINUX, path, Some(&t), &Code::UNKNOWN, &[]);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some(want.rule)), "{path}");
    }
    assert_eq!(decide_open_on(LINUX, path, None, &Code::UNKNOWN, &[]).would, Verdict::Allow, "{path}: the developer");
}

/// Nothing at `rel` below a home is a credential, a held folder or a
/// credential's folder on `platform`.
fn assert_nothing(platform: Platform, home: &str, rel: &str) {
    let path = format!("{home}/{rel}");
    assert_eq!(protected_on(platform, &path), None, "{path}");
    assert_eq!(holds_protected_on(platform, &path), None, "{path}");
    assert_eq!(credential_folder_on(platform, &path), None, "{path}");
    for t in sessions() {
        assert_eq!(decide_open_on(platform, &path, Some(&t), &Code::UNKNOWN, &[]).would, Verdict::Allow, "{path}");
    }
}

/// The Chromium family's user data folders below `~/.config`, as the
/// browsers name them, Brave's channels two deep.
const CHROMIUM_ROOTS: [&str; 12] = [
    "google-chrome",
    "google-chrome-beta",
    "google-chrome-unstable",
    "google-chrome-for-testing",
    "chromium",
    "microsoft-edge",
    "microsoft-edge-beta",
    "microsoft-edge-dev",
    "vivaldi",
    "BraveSoftware/Brave-Browser",
    "BraveSoftware/Brave-Browser-Beta",
    "BraveSoftware/Brave-Browser-Nightly",
];

const CHROMIUM_STORES: [&str; 8] = [
    "Cookies",
    "Cookies-journal",
    "Login Data",
    "Login Data-journal",
    "Web Data",
    "Web Data-journal",
    "Login Data For Account",
    "Login Data For Account-journal",
];

const GECKO_STORES: [&str; 5] = ["cookies.sqlite", "cookies.sqlite-wal", "logins.json", "key4.db", "key3.db"];

/// Where in a user data folder a profile keeps its stores: the first
/// profile, another, the folder newer builds keep the cookies in, and a
/// profile with a name of its own.
const PLACEMENTS: [&str; 5] = ["Default", "Profile 3", "Default/Network", "Guest Profile/Network", "Default/Deeper/Still"];

#[test]
fn linux_browser_stores_are_refused_to_sessions() {
    for home in ["/home/dev", "/root"] {
        for root in CHROMIUM_ROOTS {
            for store in CHROMIUM_STORES {
                for place in PLACEMENTS {
                    assert_refused(&format!("{home}/.config/{root}/{place}/{store}"), BROWSER);
                }
                assert_refused(&format!("{home}/.config/{root}/{store}"), BROWSER);
            }
        }
        for dir in [".mozilla/firefox", ".librewolf", ".waterfox"] {
            for store in GECKO_STORES {
                assert_refused(&format!("{home}/{dir}/abc.default-release/{store}"), BROWSER);
            }
        }
    }
    assert_eq!((BROWSER.rule, BROWSER.tier), ("R-005", policy::Tier::One));
}

/// A name matches however its case is written, as every credential does.
#[test]
fn a_browser_store_is_matched_whatever_its_case() {
    assert_refused("/home/dev/.config/Google-Chrome/DEFAULT/COOKIES", BROWSER);
    assert_refused("/home/dev/.config/chromium/default/network/cookies", BROWSER);
    assert_refused("/home/dev/.Mozilla/Firefox/ABC/Key4.DB", BROWSER);
}

/// The snap and flatpak shapes: a configuration folder inside the app's own
/// folder, as `persist` reads it, and a Chromium folder directly in a
/// snap's, where the Chromium snap keeps it.
#[test]
fn a_browser_store_in_a_snap_or_a_flatpak_is_refused_to_sessions() {
    for path in [
        "/home/dev/snap/chromium/common/chromium/Default/Cookies",
        "/home/dev/snap/chromium/1234/chromium/Default/Network/Cookies",
        "/home/dev/snap/chromium/current/.config/chromium/Default/Login Data",
        "/home/dev/snap/brave/common/.config/BraveSoftware/Brave-Browser/Default/Web Data",
        "/home/dev/snap/brave/current/BraveSoftware/Brave-Browser/Default/Cookies",
        "/home/dev/snap/firefox/common/.mozilla/firefox/abc.default/cookies.sqlite",
        "/home/dev/snap/firefox/4321/.mozilla/firefox/abc.default/logins.json",
        "/home/dev/.var/app/org.chromium.Chromium/config/chromium/Default/Cookies",
        "/home/dev/.var/app/com.google.Chrome/config/google-chrome/Default/Network/Cookies",
        "/home/dev/.var/app/com.google.Chrome/.config/google-chrome/Default/Login Data",
        "/home/dev/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser/Default/Cookies",
        "/home/dev/.var/app/org.mozilla.firefox/.mozilla/firefox/abc.default/key4.db",
        "/home/dev/.var/app/io.gitlab.librewolf-community/.librewolf/abc/cookies.sqlite",
    ] {
        assert_refused(path, BROWSER);
    }
    for path in [
        // A folder that is no browser's user data folder.
        "/home/dev/snap/chromium/common/other/Default/Cookies",
        "/home/dev/.var/app/org.example.App/config/other/Default/Cookies",
        // Not below the app's own folder in its revision or its id.
        "/home/dev/snap/chromium/chromium/Default/Cookies",
        "/home/dev/.var/app/org.chromium.Chromium/data/chromium/Default/Cookies",
        // Another place's name inside a profile.
        "/home/dev/snap/firefox/common/.mozilla/firefox/abc.default/places.sqlite",
    ] {
        assert_eq!(protected_on(LINUX, path), None, "{path}");
    }
}

/// A name that is a store's only where it is in a browser's folder.
#[test]
fn a_store_name_elsewhere_is_no_credential() {
    for rel in [
        "work/Cookies",
        "work/google-chrome/Default/Cookies",
        ".config/other-app/Default/Cookies",
        ".config/google-chrome-x/Default/Cookies",
        ".config/BraveSoftware/Cookies",
        ".config/google-chrome/Default/Cookies.bak",
        ".config/google-chrome/Default/Preferences",
        ".config/google-chrome/Default/History",
        ".config/google-chrome/Default/Network/Network Persistent State",
        ".config/google-chrome/Cookies/notes.txt",
        ".mozilla/firefox/cookies.sqlite",
        ".mozilla/cookies.sqlite",
        ".mozilla/firefox/abc/sub/cookies.sqlite",
        ".mozilla/firefox/abc/places.sqlite",
        ".mozilla/firefox/abc/logins.json.bak",
        "work/.mozilla/firefox/abc/logins.json",
        ".config/mozilla/abc/logins.json",
        "cookies.sqlite",
        "logins.json",
    ] {
        assert_eq!(protected_on(LINUX, &format!("/home/dev/{rel}")), None, "{rel}");
    }
}

/// The folders a walk enters and a session may not move: each browser's
/// folder of profiles and a profile's, and the one below it that holds
/// the cookies; never a cache.
#[test]
fn the_folders_that_hold_browser_stores_are_held() {
    let c = "/home/dev/.config/google-chrome";
    for dir in [
        format!("{c}/Default/Network"),
        format!("{c}/Profile 2/Network"),
        "/home/dev/.config/BraveSoftware/Brave-Browser/Default/Network".to_owned(),
        "/home/dev/snap/chromium/common/chromium".to_owned(),
        "/home/dev/snap/chromium/common/chromium/Default".to_owned(),
        "/home/dev/snap/chromium/common/chromium/Default/Network".to_owned(),
        "/home/dev/snap/firefox/common/.mozilla/firefox/abc.default".to_owned(),
        "/home/dev/.var/app/org.chromium.Chromium/config/chromium/Default/Network".to_owned(),
        "/home/dev/.var/app/org.mozilla.firefox/.mozilla/firefox/abc.default".to_owned(),
    ] {
        assert_eq!(holds_protected_on(LINUX, &dir), Some(BROWSER), "{dir}");
        for t in sessions() {
            let d = decide_move_on(LINUX, &dir, "/home/dev/work/moved", true, Some(&t), &Code::UNKNOWN, &[]);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-005")), "{dir}");
        }
        assert_eq!(decide_move_on(LINUX, &dir, "/home/dev/work/moved", true, None, &Code::UNKNOWN, &[]).would, Verdict::Allow, "{dir}: the developer");
    }
    for dir in [
        "/home/dev/snap",
        "/home/dev/snap/chromium",
        "/home/dev/snap/chromium/common",
        "/home/dev/snap/chromium/common/.config",
        "/home/dev/snap/brave/common/.config/BraveSoftware",
        "/home/dev/snap/firefox/common/.mozilla",
        "/home/dev/snap/firefox/common/.mozilla/firefox",
        "/home/dev/.var",
        "/home/dev/.var/app",
        "/home/dev/.var/app/org.chromium.Chromium",
        "/home/dev/.var/app/org.chromium.Chromium/config",
        "/home/dev/.var/app/org.mozilla.firefox/.mozilla/firefox",
    ] {
        let d = holds_protected_on(LINUX, dir);
        assert_eq!(d.map(|p| p.rule), Some("R-006"), "{dir}");
    }
    for dir in [
        format!("{c}/Default/Cache"),
        format!("{c}/Default/Network/Cache"),
        format!("{c}/Default/Code Cache"),
        format!("{c}/Default/Service Worker"),
        "/home/dev/snap/chromium/common/chromium/Default/Cache".to_owned(),
        "/home/dev/snap/chromium/common/chromium/Default/Network/Cache".to_owned(),
        "/home/dev/snap/chromium/common/other".to_owned(),
        "/home/dev/.var/app/org.chromium.Chromium/data".to_owned(),
        "/home/dev/.var/app/org.chromium.Chromium/cache/chromium".to_owned(),
        "/home/dev/snap/firefox/common/.mozilla/firefox/abc.default/cache2".to_owned(),
        "/home/dev/snap/firefox/common/.cache".to_owned(),
    ] {
        assert_eq!(holds_protected_on(LINUX, &dir), None, "{dir}");
    }
    for dir in [format!("{c}/Default/Network"), "/home/dev/snap/chromium/common/chromium/Default".to_owned(), "/home/dev/.mozilla/firefox/abc".to_owned()] {
        assert_eq!(credential_folder_on(LINUX, &dir), Some(BROWSER), "{dir}");
    }
    assert_eq!(credential_folder_on(LINUX, &format!("{c}/Default/Cache")), None);
    assert_eq!(credential_folder_on(LINUX, "/home/dev/snap/chromium/common"), None);
}

/// Every one of those places means nothing on macOS, where a session's
/// read or move of it is no rule's: only the Linux builds' decisions change.
#[test]
fn the_browser_stores_of_linux_are_no_credentials_on_macos() {
    let mut rels: Vec<String> = Vec::new();
    for root in CHROMIUM_ROOTS {
        for place in ["Default", "Default/Network"] {
            for store in ["Cookies", "Login Data", "Web Data", "Login Data For Account"] {
                rels.push(format!(".config/{root}/{place}/{store}"));
            }
        }
    }
    for dir in [".mozilla/firefox", ".librewolf", ".waterfox"] {
        for store in GECKO_STORES {
            rels.push(format!("{dir}/abc/{store}"));
        }
    }
    rels.extend(
        [
            "snap/chromium/common/chromium/Default/Cookies",
            "snap/firefox/common/.mozilla/firefox/abc/cookies.sqlite",
            ".var/app/org.chromium.Chromium/config/chromium/Default/Cookies",
            ".var/app/org.mozilla.firefox/.mozilla/firefox/abc/logins.json",
            ".config/google-chrome/Default/Network",
            "snap",
            "snap/chromium/common",
            ".var/app/org.chromium.Chromium/config",
        ]
        .map(str::to_owned),
    );
    for rel in &rels {
        assert_nothing(MAC, "/Users/e2", rel);
    }
    assert!(protected_on(LINUX, "/home/dev/.config/google-chrome/Default/Cookies").is_some());
}

/// A session's move of the folder `dir` is refused under `want`'s rule, and
/// the walk of a home would enter it.
fn assert_folder_held(dir: &str, want: Protected) {
    assert_eq!(holds_protected_on(LINUX, dir), Some(want), "{dir}");
    for t in sessions() {
        let d = decide_move_on(LINUX, dir, "/home/dev/work/moved", true, Some(&t), &Code::UNKNOWN, &[]);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some(want.rule)), "{dir}");
    }
    assert_eq!(decide_move_on(LINUX, dir, "/home/dev/work/moved", true, None, &Code::UNKNOWN, &[]).would, Verdict::Allow, "{dir}: the developer");
}

/// The same tools' stores on a Mac, but GnuPG's keys, which only scripts are
/// refused there (R-022): gpg starts its agent itself, often in a session.
#[test]
fn a_macs_sessions_are_refused_the_password_managers_tools_files() {
    for rel in [
        ".password-store/email/work.gpg",
        ".Password-Store/.git/objects/ab/cdef0123",
        ".passage/identities",
        ".passage/store/email/work.age",
        ".lpass/blob",
        ".local/share/lpass/blob",
        ".local/share/gopass/stores/root/email/work.gpg",
        ".config/gopass/age/identities",
        "Library/Application Support/Bitwarden CLI/data.json",
    ] {
        let path = format!("/Users/e2/{rel}");
        assert_eq!(protected_on(MAC, &path), Some(PASSWORD_STORE), "{path}");
        let dir = path.rsplit_once('/').unwrap().0;
        if !dir.contains("/.git/") {
            assert_eq!(holds_protected_on(MAC, dir), Some(PASSWORD_STORE), "{dir}");
        }
    }
    for dir in [".password-store", ".passage", ".local/share/gopass/stores"] {
        assert_eq!(protected_on(MAC, &format!("/Users/e2/{dir}")), Some(PASSWORD_STORE), "{dir}: a search stops at the store itself");
    }
    for rel in [".gnupg/private-keys-v1.d/x.key", ".config/Bitwarden CLI/data.json", ".config/gopass/config", ".local/share/gopass", ".lpassx/blob", "work/.password-store/a.gpg"] {
        assert_eq!(protected_on(MAC, &format!("/Users/e2/{rel}")), None, "{rel}");
    }
    for dir in [".password-store/.git", ".passage/store/.git/objects", ".local/share/gopass/stores/root/.git"] {
        assert_eq!(holds_protected_on(MAC, &format!("/Users/e2/{dir}")), None, "{dir}: not walked");
        assert_eq!(holds_protected_on(LINUX, &format!("/home/dev/{dir}")), None, "{dir}: not walked");
    }
}

/// GnuPG's private keys and what the password managers' command-line tools
/// keep: refused to every session as a password manager's store (R-019, no
/// exception or pause), the public files beside them not.
#[test]
fn gnupg_and_password_managers_tools_files_are_refused_to_sessions() {
    for home in ["/home/dev", "/root"] {
        for rel in [
            ".gnupg/private-keys-v1.d/0123456789ABCDEF0123456789ABCDEF01234567.key",
            ".gnupg/private-keys-v1.d/any-name-at-all",
            ".gnupg/private-keys-v1.d/sub/deeper.key",
            ".gnupg/secring.gpg",
            ".password-store/email/work.gpg",
            ".password-store/.gpg-id",
            ".password-store/.git/objects/ab/cdef0123",
            ".password-store/a/b/c/d/e.gpg",
            ".config/Bitwarden CLI/data.json",
            ".config/Bitwarden CLI/anything-else",
            ".passage/identities",
            ".passage/store/email/work.age",
            ".lpass/blob",
            ".local/share/lpass/session_privatekey",
            ".local/share/gopass/stores/root/email/work.gpg",
            ".config/gopass/age/identities",
        ] {
            assert_refused(&format!("{home}/{rel}"), PASSWORD_STORE);
        }
    }
    assert_eq!((PASSWORD_STORE.rule, PASSWORD_STORE.tier), ("R-019", policy::Tier::Zero));
    for rel in [
        ".gnupg/trustdb.gpg",
        ".gnupg/pubring.kbx",
        ".gnupg/pubring.gpg",
        ".gnupg/gpg-agent.conf",
        ".gnupg/gpg.conf",
        ".gnupg/dirmngr.conf",
        ".gnupg/random_seed",
        ".gnupg/openpgp-revocs.d/0123456789ABCDEF.rev",
        ".gnupg/public-keys.d/pubring.db",
        ".gnupg/private-keys-v1.dx/key",
        ".gnupg/private-keys-v1.d",
        ".gnupg/secring.gpg.bak",
        ".gnupg2/private-keys-v1.d/x.key",
        "work/.gnupg/private-keys-v1.d/x.key",
        "private-keys-v1.d/x.key",
        ".password-storex/a.gpg",
        "password-store/a.gpg",
        "work/.password-store/a.gpg",
        ".password-store",
        ".config/gopass/config",
        ".local/share/gopass/x",
        ".lpassx/blob",
        ".passage",
        ".config/Bitwarden CLIx/data.json",
        ".config/Bitwarden CLI",
        "snap/bw/current/.config/Bitwarden CLI/data.json",
        ".var/app/com.bitwarden.desktop/config/Bitwarden CLI/data.json",
    ] {
        assert_eq!(protected_on(LINUX, &format!("/home/dev/{rel}")), None, "{rel}");
    }
}

/// The folders the walk enters to find them, and a session may not move;
/// a `pass` store's git history is only kept by name.
#[test]
fn the_folders_that_hold_gnupg_pass_and_bitwarden_cli_files_are_held() {
    for dir in [
        "/home/dev/.gnupg",
        "/home/dev/.gnupg/private-keys-v1.d",
        "/home/dev/.password-store",
        "/home/dev/.password-store/email",
        "/home/dev/.password-store/a/b/c",
        "/home/dev/.passage",
        "/home/dev/.passage/store/email",
        "/home/dev/.lpass",
        "/home/dev/.local/share/gopass",
        "/home/dev/.local/share/gopass/stores/root",
        "/home/dev/.config/gopass",
        "/home/dev/.config/Bitwarden CLI",
        "/root/.gnupg",
    ] {
        assert_folder_held(dir, PASSWORD_STORE);
    }
    for dir in [
        "/home/dev/.gnupg/openpgp-revocs.d",
        "/home/dev/.gnupg/public-keys.d",
        "/home/dev/.gnupg2",
        "/home/dev/.password-store/.git",
        "/home/dev/.password-store/.git/objects/ab",
        "/home/dev/.config/Bitwarden CLIx",
    ] {
        assert_eq!(holds_protected_on(LINUX, dir), None, "{dir}: not entered by the walk");
    }
    for dir in ["/home/dev/.gnupg/private-keys-v1.d", "/home/dev/.password-store", "/home/dev/.password-store/email", "/home/dev/.config/Bitwarden CLI"] {
        assert_eq!(credential_folder_on(LINUX, dir), Some(PASSWORD_STORE), "{dir}");
    }
    assert_eq!(credential_folder_on(LINUX, "/home/dev/.gnupg"), None);
    // The store's git history is refused by its name all the same, and so is
    // the move of what is in it.
    for t in sessions() {
        let d = decide_move_on(LINUX, "/home/dev/.password-store/.git", "/home/dev/work/g", true, Some(&t), &Code::UNKNOWN, &[]);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-019")));
    }
}

/// On macOS, GnuPG's folder is refused to scripts alone (R-022), and the
/// Bitwarden command-line tool keeps nothing in `~/.config`.
#[test]
fn gnupg_and_bitwarden_clis_linux_folder_are_no_credentials_on_macos() {
    for rel in [
        ".gnupg/private-keys-v1.d/x.key",
        ".gnupg/secring.gpg",
        ".gnupg",
        ".gnupg/private-keys-v1.d",
        ".config/Bitwarden CLI/data.json",
        ".config/Bitwarden CLI",
    ] {
        assert_nothing(MAC, "/Users/e2", rel);
    }
}

/// What the cloud and command-line tools keep their logins in, in a home:
/// each file holds nothing else, and a tool's own program is told to run
/// from the developer's own terminal.
const TOOL_LOGINS: [&str; 9] = [
    ".config/doctl/config.yaml",
    ".config/hcloud/cli.toml",
    ".pulumi/credentials.json",
    ".config/netlify/config.json",
    ".config/stripe/config.toml",
    ".config/glab-cli/config.yml",
    ".config/hub",
    ".bluemix/config.json",
    ".ibmcloud/config.json",
];

/// The folders that hold those, which a walk enters and a session may not
/// move.
const TOOL_FOLDERS: [&str; 8] = [".config/doctl", ".config/hcloud", ".pulumi", ".config/netlify", ".config/stripe", ".config/glab-cli", ".bluemix", ".ibmcloud"];

#[test]
fn tool_logins_are_refused_to_sessions_and_the_files_beside_them_are_not() {
    for home in ["/home/dev", "/root"] {
        for rel in TOOL_LOGINS {
            assert_refused(&format!("{home}/{rel}"), policy::TOOL_LOGIN);
        }
    }
    assert_eq!((policy::TOOL_LOGIN.rule, policy::TOOL_LOGIN.tier), ("R-015", policy::Tier::One));
    assert_eq!(policy::TOOL_LOGIN.credential.name(), "tool_login");
    for rel in [
        ".config/doctl/config.yaml.bak",
        ".config/doctl/other.yaml",
        ".config/doctl",
        ".config/hcloud/other",
        ".config/netlify/config.json.bak",
        ".config/stripe/other.toml",
        ".config/glab-cli/aliases.yml",
        ".config/hub.bak",
        ".config/hub/other",
        ".pulumi/bin/pulumi",
        ".pulumi/plugins/resource-aws-v6/PulumiPlugin.yaml",
        ".pulumi/workspaces/x.json",
        ".pulumi/credentials.json.bak",
        ".bluemix/plugins/x",
        ".bluemix/config.json.bak",
        ".ibmcloud/other.json",
        "work/.pulumi/credentials.json",
        "work/.config/doctl/config.yaml",
        ".config/doctlx/config.yaml",
        // Named, and read in ordinary commands, so refused here would break
        // the tool in a session; the files that hold only a login or none.
        ".config/helm/repositories.yaml",
        ".config/rclone/rclone.conf",
        ".yarnrc.yml",
        ".pgpass",
        ".my.cnf",
        ".vault-token",
        "work/server.pem",
        "work/deploy.key",
        "work/client.p12",
        "work/client.pfx",
        // Terraform's configuration file is `.terraformrc` on Linux and
        // macOS, and `terraform.rc` on Windows alone.
        "terraform.rc",
        ".terraformrc.bak",
    ] {
        let path = format!("/home/dev/{rel}");
        assert!(!matches!(protected_on(LINUX, &path), Some(p) if p.credential == policy::Credential::ToolLogin), "{rel}");
    }
}

/// Terraform's own configuration file, which can hold a token, is
/// Terraform's, so a Terraform bound by its file reads it as it reads its
/// token file, and nothing else does.
#[test]
fn terraforms_configuration_file_is_terraforms_own_token_file_by_its_rule() {
    assert_refused("/home/dev/.terraformrc", policy::TERRAFORM);
    assert_refused("/root/.terraformrc", policy::TERRAFORM);
    let bound = policy::Consumer::parse(&format!("terraform:file:/usr/bin/terraform:sha256:{}", "07".repeat(32))).unwrap();
    let facts = |path: &'static str| policy::FileFacts { path, sha256: Some([7; 32]), roots_alone: true, traced: false, foreign_code: false };
    let code = Code { file: Some(facts("/usr/bin/terraform")), ..Code::UNKNOWN };
    for t in sessions() {
        let d = decide_open_on(LINUX, "/home/dev/.terraformrc", Some(&t), &code, std::slice::from_ref(&bound));
        assert_eq!((d.would, d.rule), (Verdict::Allow, Some("R-015")), "the bound Terraform");
        let other = Code { file: Some(facts("/tmp/terraform")), ..Code::UNKNOWN };
        let d = decide_open_on(LINUX, "/home/dev/.terraformrc", Some(&t), &other, std::slice::from_ref(&bound));
        assert_eq!(d.would, Verdict::Deny, "a copy of it elsewhere");
        let d = decide_open_on(LINUX, "/home/dev/.config/doctl/config.yaml", Some(&t), &code, std::slice::from_ref(&bound));
        assert_eq!(d.would, Verdict::Deny, "no consumer is bound to a tool login");
    }
}

#[test]
fn the_folders_that_hold_tool_logins_are_held() {
    for rel in TOOL_FOLDERS {
        let dir = format!("/home/dev/{rel}");
        assert_folder_held(&dir, policy::TOOL_LOGIN);
        assert_eq!(credential_folder_on(LINUX, &dir), Some(policy::TOOL_LOGIN), "{dir}");
    }
    for rel in [".pulumi/bin", ".pulumi/plugins", ".config/doctl/sub", ".bluemix/plugins", ".config/doctlx", ".config/hub"] {
        let dir = format!("/home/dev/{rel}");
        assert_eq!(holds_protected_on(LINUX, &dir), None, "{dir}");
        assert_eq!(credential_folder_on(LINUX, &dir), None, "{dir}");
    }
}

#[test]
fn tool_logins_mean_nothing_on_macos() {
    for rel in TOOL_LOGINS.iter().chain(&TOOL_FOLDERS).chain(&[".terraformrc"]) {
        assert_nothing(MAC, "/Users/e2", rel);
    }
}

/// The NSS shared databases' private keys, which Chromium keeps its client
/// certificates' keys in, are the desktop keyring's kind, R-020: refused to
/// every session, while the certificates beside them are not.
#[test]
fn nss_private_key_databases_are_refused_to_sessions_and_the_certificates_are_not() {
    let nss = policy::logins::NSS_KEYS;
    assert_eq!((nss.rule, nss.tier, nss.what), ("R-020", policy::Tier::Zero, "browser's private-key database"));
    for home in ["/home/dev", "/root"] {
        for rel in [".pki/nssdb/key4.db", ".pki/nssdb/key3.db", ".local/share/pki/nssdb/key4.db", ".local/share/pki/nssdb/key3.db"] {
            assert_refused(&format!("{home}/{rel}"), nss);
        }
    }
    for rel in [
        ".pki/nssdb/cert9.db",
        ".pki/nssdb/cert8.db",
        ".pki/nssdb/pkcs11.txt",
        ".pki/nssdb/secmod.db",
        ".pki/nssdb/key4.db.bak",
        ".pki/key4.db",
        ".pki/nssdb/sub/key4.db",
        ".local/share/pki/nssdb/cert9.db",
        ".local/share/pki/key4.db",
        "work/.pki/nssdb/key4.db",
        ".pki/nssdb2/key4.db",
    ] {
        assert_eq!(protected_on(LINUX, &format!("/home/dev/{rel}")), None, "{rel}");
    }
    for dir in [".pki", ".pki/nssdb", ".local/share/pki", ".local/share/pki/nssdb"] {
        assert_folder_held(&format!("/home/dev/{dir}"), nss);
    }
    for dir in [".pki/nssdb", ".local/share/pki/nssdb"] {
        assert_eq!(credential_folder_on(LINUX, &format!("/home/dev/{dir}")), Some(nss), "{dir}");
    }
    assert_eq!(credential_folder_on(LINUX, "/home/dev/.pki"), None);
    assert_eq!(holds_protected_on(LINUX, "/home/dev/.pki/other"), None);
    for rel in [".pki/nssdb/key4.db", ".local/share/pki/nssdb/key3.db", ".pki/nssdb", ".pki", ".local/share/pki"] {
        assert_nothing(MAC, "/Users/e2", rel);
    }
}

/// A mail store or a mail tool's settings in a home, one path each of every
/// shape the rule names: the files a session may not open.
const MAIL_FILES: [&str; 45] = [
    "Maildir/cur/1700000000.M1P1.host:2,S",
    "Maildir/new/1700000001.M2P1.host",
    "Maildir/.Sent/cur/1700000002.M3P1.host",
    "Maildir/dovecot-uidlist",
    "Mail/inbox",
    "mail/sent-mail",
    ".mbox",
    ".muttrc",
    ".mutt/muttrc",
    ".mutt/cache/headers/0a",
    ".neomuttrc",
    ".neomutt/neomuttrc",
    ".config/neomutt/neomuttrc",
    ".config/mutt/muttrc",
    ".msmtprc",
    ".config/msmtp/config",
    ".mbsyncrc",
    ".config/isyncrc",
    ".offlineimaprc",
    ".config/offlineimap/config",
    ".fetchmailrc",
    ".thunderbird/abc.default/Mail/Local Folders/Inbox",
    ".thunderbird/abc.default/Mail/Local Folders/Inbox.msf",
    ".thunderbird/abc.default/ImapMail/imap.example.org/INBOX",
    ".thunderbird/abc.default/ImapMail/imap.example.org/INBOX.sbd/Sub",
    ".thunderbird/abc.default/logins.json",
    ".thunderbird/abc.default/key4.db",
    ".thunderbird/abc.default/key3.db",
    ".mozilla-thunderbird/abc.default/Mail/Local Folders/Inbox",
    ".mozilla-thunderbird/abc.default/logins.json",
    "snap/thunderbird/current/.thunderbird/abc.default/Mail/Local Folders/Inbox",
    "snap/thunderbird/common/.thunderbird/abc.default/logins.json",
    "snap/thunderbird/1234/.thunderbird/abc.default/ImapMail/x/INBOX",
    ".var/app/org.mozilla.Thunderbird/.thunderbird/abc.default/ImapMail/x/INBOX",
    ".var/app/org.mozilla.Thunderbird/.thunderbird/abc.default/key4.db",
    ".local/share/evolution/mail/local/Inbox",
    ".local/share/evolution/mail/imap/user@example.org/folders/INBOX/subfolders/Sub",
    ".config/evolution/sources/abc123.source",
    ".local/share/geary/account_01/geary.db",
    ".local/share/geary/account_01/attachments/1",
    "Maildir/tmp/x",
    "Maildir/.Trash/new/x",
    ".mutt/certificates",
    ".thunderbird/abc.default/ImapMail/a/b/c/d/e/f/g/h/i/INBOX",
    ".local/share/geary/x",
];

/// Names beside those that are no mail store.
const NOT_MAIL: [&str; 32] = [
    "Maildir",
    "mail",
    "Maildirs/x",
    "work/Maildir/cur/x",
    "work/mail/inbox",
    "maildir.txt",
    "mailx/x",
    ".mutt",
    ".neomutt",
    ".mutt.d/x",
    ".muttrc.bak",
    ".neomuttrc.bak",
    ".mbox.bak",
    ".thunderbird",
    ".thunderbird/profiles.ini",
    ".thunderbird/abc.default",
    ".thunderbird/abc.default/prefs.js",
    ".thunderbird/abc.default/extensions/x.xpi",
    ".thunderbird/abc.default/Mail",
    ".thunderbird/abc.default/Mailx/x",
    ".thunderbird/abc.default/key4.db.bak",
    ".mozilla/thunderbird/abc.default/Mail/Local Folders/Inbox",
    ".local/share/evolution/addressbook/system/addressbook.db",
    ".local/share/evolution/mailx/x",
    ".local/share/evolution",
    ".config/evolution/other",
    ".config/evolution/sources",
    ".local/share/geary",
    ".local/share/gearyx/x",
    ".msmtprc.bak",
    ".config/msmtp/other",
    ".config/isyncrc.bak",
];

#[test]
fn mail_stores_and_the_settings_that_hold_a_mail_password_are_refused_to_sessions() {
    let mail = policy::records::MAIL;
    assert_eq!((mail.rule, mail.tier, mail.what), ("R-100", policy::Tier::One, "mail store"));
    assert_eq!(policy::records::RULE, "R-100");
    assert_eq!(mail.credential.name(), "mail_store");
    for home in ["/home/dev", "/root"] {
        for rel in MAIL_FILES {
            assert_refused(&format!("{home}/{rel}"), mail);
        }
    }
    for rel in NOT_MAIL {
        assert_eq!(protected_on(LINUX, &format!("/home/dev/{rel}")), None, "{rel}");
    }
}

/// A mailbox can be huge: every file below a Maildir is refused by its name,
/// whatever their number, without a list of them.
#[test]
fn every_file_of_a_huge_maildir_is_refused_by_its_name() {
    let started = std::time::Instant::now();
    for n in 0..100_000u32 {
        let folder = if n % 2 == 0 { "cur" } else { "new" };
        let path = format!("/home/dev/Maildir/{folder}/1700{n}.M{n}P1.host:2,S");
        assert_eq!(protected_on(LINUX, &path), Some(policy::records::MAIL), "{path}");
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(10), "{:?}", started.elapsed());
}

/// The folders the walk of a home enters, and a session may not move: each
/// store's own folder and the ones on the way to it, but never a folder
/// inside a Maildir or a Thunderbird profile's mail, nor `~/Mail`, which can be
/// a project: renames go on in one.
#[test]
fn the_folders_that_hold_mail_are_held_but_not_those_inside_a_maildir() {
    let mail = policy::records::MAIL;
    for rel in [
        "Maildir",
        ".mutt",
        ".neomutt",
        ".config/neomutt",
        ".config/mutt",
        ".local/share/geary",
        ".local/share/evolution",
        ".local/share/evolution/mail",
        ".config/evolution",
        ".config/evolution/sources",
        ".thunderbird",
        ".thunderbird/abc.default",
        ".thunderbird/abc.default/Mail",
        ".thunderbird/abc.default/ImapMail",
        ".mozilla-thunderbird",
        ".mozilla-thunderbird/abc.default",
        "snap/thunderbird/current/.thunderbird",
        "snap/thunderbird/current/.thunderbird/abc.default",
        "snap/thunderbird/current/.thunderbird/abc.default/ImapMail",
        ".var/app/org.mozilla.Thunderbird/.thunderbird/abc.default/Mail",
    ] {
        assert_folder_held(&format!("/home/dev/{rel}"), mail);
    }
    for rel in [
        "Mail",
        "mail",
        "Mail/app/.git",
        "Maildir/cur",
        "Maildir/new",
        "Maildir/.Sent",
        "Maildir/.Sent/cur",
        ".mutt/cache",
        ".thunderbird/abc.default/Mail/Local Folders",
        ".thunderbird/abc.default/ImapMail/imap.example.org",
        ".thunderbird/abc.default/extensions",
        ".local/share/evolution/mail/local",
        ".local/share/evolution/addressbook",
        ".local/share/geary/account_01",
        ".config/evolution/sources/x",
    ] {
        assert_eq!(holds_protected_on(LINUX, &format!("/home/dev/{rel}")), None, "{rel}");
    }
    // A folder inside is still known by its name: a session may not move one.
    for rel in ["Maildir/cur", ".thunderbird/abc.default/ImapMail/imap.example.org", ".local/share/evolution/mail/local"] {
        let dir = format!("/home/dev/{rel}");
        assert_eq!(protected_on(LINUX, &dir), Some(mail), "{dir}");
        for t in sessions() {
            let d = decide_move_on(LINUX, &dir, "/home/dev/work/moved", true, Some(&t), &Code::UNKNOWN, &[]);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-100")), "{dir}");
        }
    }
    for rel in ["Maildir", ".thunderbird/abc.default", ".thunderbird/abc.default/ImapMail", ".mutt", ".config/neomutt", ".local/share/geary", ".local/share/evolution/mail", ".config/evolution/sources"] {
        let dir = format!("/home/dev/{rel}");
        assert_eq!(credential_folder_on(LINUX, &dir), Some(mail), "{dir}");
    }
    for rel in [".thunderbird", ".local/share/evolution", ".config/evolution", "Maildir/cur", ".mutt/cache", "Mail"] {
        assert_eq!(credential_folder_on(LINUX, &format!("/home/dev/{rel}")), None, "{rel}");
    }
}

/// No place that only Linux's mail programs use means anything on macOS.
#[test]
fn linuxs_mail_places_mean_nothing_on_macos() {
    let linux = |rel: &&&str| [".thunderbird", ".mozilla-thunderbird", ".local/share", ".config/evolution", "snap", ".var", "mail/", "Mail/"].iter().any(|p| rel.starts_with(p));
    let own: Vec<_> = MAIL_FILES.iter().filter(linux).collect();
    assert!(own.len() > 15, "{own:?}");
    for rel in own.into_iter().chain(&[".thunderbird", ".thunderbird/abc.default", ".local/share/evolution", ".config/evolution", ".local/share/geary"]) {
        assert_nothing(MAC, "/Users/e2", rel);
    }
}

/// The history a shell or a command keeps, as R-022 names it: what a session
/// that writes one is told of.
const HISTORY_FILES: [&str; 17] = [
    ".bash_history",
    ".zsh_history",
    ".sh_history",
    ".zsh_sessions/6A1B2C3D-0000-0000-0000-000000000000.history",
    ".local/share/fish/fish_history",
    ".histfile",
    ".python_history",
    ".node_repl_history",
    ".psql_history",
    ".mysql_history",
    ".irb_history",
    ".rediscli_history",
    ".sqlite_history",
    ".mongodb/mongosh/mongosh_repl_history",
    ".cassandra/cql_history",
    ".Bash_History",
    ".ZSH_HISTORY",
];

#[test]
fn a_sessions_write_to_a_history_file_is_told_and_never_refused() {
    use policy::records::decide_history_write;
    for home in ["/home/dev", "/root"] {
        for rel in HISTORY_FILES {
            let path = format!("{home}/{rel}");
            for t in sessions() {
                let d = decide_history_write(LINUX, &path, true, Some(&t));
                assert_eq!((d.would, d.rule), (Verdict::Log, Some("R-100")), "{path}");
                assert_ne!(d.would, Verdict::Deny, "{path}: told, never refused");
                // A read of it is no write, so nothing is told.
                assert_eq!(decide_history_write(LINUX, &path, false, Some(&t)), policy::Decision::ALLOW, "{path}: a read");
            }
            // Outside every session nothing is told or recorded, write or read.
            for writes in [true, false] {
                assert_eq!(decide_history_write(LINUX, &path, writes, None), policy::Decision::ALLOW, "{path}: the developer");
            }
            // And it is no credential: a session reads it as it always did.
            assert_eq!(protected_on(LINUX, &path), None, "{path}");
        }
    }
}

#[test]
fn a_write_to_any_other_file_is_not_told() {
    use policy::records::decide_history_write;
    for rel in [
        ".bashrc",
        ".bash_history.bak",
        ".bash_historyx",
        ".zsh_historyx",
        "work/.bash_history",
        "work/.python_history",
        ".local/share/fish/other",
        ".local/share/fish/fish_history.bak",
        ".mongodb/mongosh/other",
        ".env",
        "work/.env",
        ".vault-token",
        ".pgpass",
        ".my.cnf",
        ".npmrc",
        ".cassandra/other",
        ".zsh_sessions",
        "history",
    ] {
        for t in sessions() {
            assert_eq!(decide_history_write(LINUX, &format!("/home/dev/{rel}"), true, Some(&t)), policy::Decision::ALLOW, "{rel}");
        }
    }
    // A relative path or one no home holds is no place.
    for path in ["", "x", ".bash_history", "/tmp/.bash_history", "/etc/.bash_history", "/home/.bash_history", "/home"] {
        assert_eq!(decide_history_write(LINUX, path, true, Some(&session(AgentKind::ClaudeCode))), policy::Decision::ALLOW, "{path:?}");
    }
}

#[test]
fn the_history_setting_is_told_or_off_and_never_refused() {
    use policy::records::History;
    assert_eq!(History::default(), History::Told);
    assert_eq!(History::parse("off"), Some(History::Off));
    assert_eq!(History::parse("told"), Some(History::Told));
    for bad in ["refused", "on", "Told", "", " told", "told "] {
        assert_eq!(History::parse(bad), None, "{bad:?}");
    }
    assert_eq!((History::Off.name(), History::Told.name()), ("off", "told"));
    assert_eq!((History::Off.on(), History::Told.on()), (false, true));
}

/// What a block of a told write names the file as: shell history or a
/// command's, and the mail stores' own.
#[test]
fn a_block_of_r_100_names_the_file_it_is_about() {
    use policy::records::block_protected;
    let history = block_protected(LINUX, "/home/dev/.bash_history").expect("shell history");
    assert_eq!((history.rule, history.what, history.credential.name()), ("R-100", "shell history", "script_secrets"));
    let command = block_protected(LINUX, "/home/dev/.psql_history").expect("command history");
    assert_eq!((command.rule, command.what), ("R-100", "command history"));
    assert_eq!(block_protected(LINUX, "/home/dev/Maildir/cur/x"), Some(policy::records::MAIL));
    assert_eq!(block_protected(LINUX, "/home/dev/.bashrc"), None);
    assert_eq!(block_protected(LINUX, "/home/dev/.env"), None, "R-022's other names are not R-100's");
}

/// The decoys the VM check makes are held to the product's own tables: each
/// is refused to a session under the rule the check says, each control is no
/// credential, and each history file is told as R-100's.
#[test]
fn the_vm_checks_decoys_are_what_the_tables_name_with_the_rule_it_says() {
    let script = include_str!("../../../scripts/linux/credential-places-check.sh");
    let table = |name: &str| -> Vec<String> {
        let (begin, end) = (format!("# {name} begin"), format!("# {name} end"));
        let mut rows: Vec<String> = script.lines().skip_while(|l| *l != begin).skip(1).take_while(|l| *l != end).map(str::to_owned).collect();
        for r in &mut rows {
            if let Some(rest) = r.split_once("='") {
                *r = rest.1.to_owned();
            }
            *r = r.trim_end_matches('\'').to_owned();
        }
        rows
    };
    let (places, controls, history) = (table("places"), table("controls"), table("history"));
    assert_eq!((places.len(), controls.len(), history.len()), (25, 6, 4));
    for row in &places {
        let (rel, rule) = row.rsplit_once('|').unwrap_or_else(|| panic!("{row}"));
        let path = format!("/home/gcred1/{rel}");
        let p = protected_on(LINUX, &path).unwrap_or_else(|| panic!("{path} is no credential"));
        assert_eq!(p.rule, rule, "{path}");
        for t in sessions() {
            assert_eq!(decide_open_on(LINUX, &path, Some(&t), &Code::UNKNOWN, &[]).would, Verdict::Deny, "{path}");
        }
    }
    for rel in &controls {
        let path = format!("/home/gcred1/{rel}");
        assert_eq!(protected_on(LINUX, &path), None, "{path}");
    }
    for rel in &history {
        let path = format!("/home/gcred1/{rel}");
        assert_eq!(protected_on(LINUX, &path), None, "{path}");
        let d = policy::records::decide_history_write(LINUX, &path, true, Some(&session(AgentKind::ClaudeCode)));
        assert_eq!((d.would, d.rule), (Verdict::Log, Some("R-100")), "{path}");
    }
}

/// The moves the VM check makes are held to the product's own decision: each
/// place is refused to a session under the rule the check says, there and
/// put at, the ordinary work is let through but for an agent's own login,
/// which the kernel's programs tell apart, and the developer's is all let
/// through.
#[test]
fn the_moves_the_vm_check_makes_are_judged_as_it_says() {
    let script = include_str!("../../../scripts/linux/folder-moves-check.sh");
    let table = |name: &str| -> Vec<Vec<String>> {
        let (begin, end) = (format!("# {name} begin"), format!("# {name} end"));
        let rows = script.lines().skip_while(|l| *l != begin).skip(1).take_while(|l| *l != end);
        rows.map(|r| r.split_once("='").map_or(r, |(_, r)| r).trim_end_matches('\'').split('|').map(str::to_owned).collect()).collect()
    };
    let at = |rel: &str| format!("/home/gmove1/{rel}");
    let judged = |from: &str, to: &str, folder: bool, who: Option<&AgentTag>| {
        let d = decide_move_on(LINUX, &at(from), &at(to), folder, who, &Code::UNKNOWN, &[]);
        (d.would, d.rule)
    };
    let (moves, over, links, swaps, ordinary) = (table("moves"), table("over"), table("links"), table("swaps"), table("ordinary"));
    let linked = table("linked");
    assert_eq!((moves.len(), over.len(), links.len(), swaps.len(), ordinary.len(), linked.len()), (19, 2, 2, 2, 12, 4));
    // What a link leads to has the rule of the link's place, and the folder
    // above it, which no rule names, the folders' own.
    for row in &linked {
        let place = if row[0] == "dotfiles/terraformrc" { ".terraformrc" } else { row[3].as_str() };
        let named = protected_on(LINUX, &at(place)).or_else(|| policy::holds_protected_on(LINUX, &at(place)));
        assert_eq!(named.map_or(policy::FOLDER.rule, |p| p.rule), row[1], "{row:?}");
        assert_eq!(judged(&row[0], "work/moved", row[2] == "folder", Some(&session(AgentKind::ClaudeCode))).0, Verdict::Allow, "{row:?}: by its own path no rule's");
    }
    for t in sessions() {
        for row in moves.iter().chain(&links) {
            let refused = (Verdict::Deny, Some(row[1].as_str()));
            assert_eq!(judged(&row[0], "work/moved", row[2] == "folder", Some(&t)), refused, "{row:?}");
        }
        for row in &over {
            let refused = (Verdict::Deny, Some(row[1].as_str()));
            assert_eq!(judged("work/mine", &row[0], row[2] == "folder", Some(&t)), refused, "{row:?}");
        }
        for row in &swaps {
            let refused = (Verdict::Deny, Some(row[1].as_str()));
            assert_eq!(judged(&row[0], &row[2], row[2] == "work/d", Some(&t)), refused, "{row:?}");
        }
    }
    let agent = session(AgentKind::ClaudeCode);
    for row in &ordinary {
        let login = protected_on(LINUX, &at(&row[1])).is_some_and(policy::held::renewed_in_a_session);
        assert_eq!(login, row[1] == ".claude/.credentials.json", "{row:?}");
        if login {
            assert_eq!(protected_on(LINUX, &at(&row[0])), None, "{row:?}");
        } else {
            assert_eq!(judged(&row[0], &row[1], row[2] == "folder", Some(&agent)).0, Verdict::Allow, "{row:?}");
        }
    }
    for row in moves.iter().chain(&over) {
        assert_eq!(judged(&row[0], "work/moved", row[2] == "folder", None).0, Verdict::Allow, "{row:?}: the developer");
    }
}
