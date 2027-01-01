//! What a session may not move, told by a folder and a name in it: the form
//! a kernel program can ask, which has no path, only each entry's name and
//! the folder it lies in. Everything here is read from the rules
//! ([`crate::guarded_on`], [`crate::holds_protected_on`]), so the kernel and
//! [`crate::decide_rename_on`] share one decision; what is kept is only the
//! names a rule gives in full, so that a place is known by its folder and
//! name while nothing is there.

use crate::{Platform, Protected, guarded_on, holds_protected_on, protected_on};

/// A folder a session may not move.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Folder {
    pub protected: Protected,
    /// Whether everything in it, at any depth and by any name, is protected
    /// too, as in `~/.aws`.
    pub all: bool,
    /// Whether a file directly in it is by any name, or nearly any, as in
    /// `~/.ssh`.
    pub any: bool,
}

/// A name in a folder that a rule gives in full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Name {
    pub name: &'static str,
    pub protected: Protected,
    /// Whether whatever has the name is protected, or only a folder.
    pub any: bool,
    /// Whether it is so in every folder below too, as a browser's stores are
    /// below its user data folder.
    pub deep: bool,
}

/// Names no rule can list, and those a rule leaves out of a folder it
/// otherwise takes whole: with every one protected, a folder is protected
/// throughout.
const PROBES: [&str; 8] = ["\u{1}", "\u{1}/\u{1}", "\u{1}/\u{1}/\u{1}", "known_hosts", "\u{1}.pub", "\u{1}.lock", "config.d/\u{1}", "cache"];

/// What the folder `dir` is to a move of it, or None where a session may
/// move it.
pub fn folder_on(platform: Platform, dir: &str) -> Option<Folder> {
    let protected = guarded_on(platform, dir).or_else(|| holds_protected_on(platform, dir))?;
    let all = PROBES.iter().all(|n| protected_on(platform, &format!("{dir}/{n}")) == Some(protected));
    Some(Folder { protected, all, any: protected_on(platform, &format!("{dir}/{}", PROBES[0])).is_some() })
}

/// The names in `dir` a rule gives in full, whether or not anything has them
/// now. None in a folder protected throughout, where every name is.
pub fn names_on(platform: Platform, dir: &str) -> Vec<Name> {
    let at = |rel: &str| protected_on(platform, &format!("{dir}/{rel}"));
    let one = |name: &'static str| {
        let path = format!("{dir}/{name}");
        let own = guarded_on(platform, &path);
        let protected = own.or_else(|| holds_protected_on(platform, &path))?;
        let deep = own.is_some() && ["\u{1}", "\u{1}/\u{1}/\u{1}"].iter().all(|below| at(&format!("{below}/{name}")) == own);
        Some(Name { name, protected, any: own.is_some(), deep })
    };
    if folder_on(platform, dir).is_some_and(|f| f.all) {
        return Vec::new();
    }
    let placed = PLACED.iter().filter(|n| given(platform, dir, n) || given_file(platform, dir, n));
    NAMES.iter().chain(placed).filter_map(|n| one(n)).collect()
}

/// Whether `name` is one a program gives its file unasked, as `ssh-keygen`
/// does, so that it is worth keeping in a folder whose rule takes any.
pub fn usual(name: &str) -> bool {
    name.starts_with("id_")
}

/// Whether a folder of `name` in `dir` leads to credentials by a name a rule
/// gives in full, and not by a rule that takes any name there, so that there
/// are only so many such folders in a home.
pub fn given(platform: Platform, dir: &str, name: &str) -> bool {
    let holds = |n: &str| holds_protected_on(platform, &format!("{dir}/{n}")).is_some();
    NAMES.iter().chain(&PLACED).any(|n| n.eq_ignore_ascii_case(name)) && holds(name) && !holds(PROBES[0])
}

/// The same of a file of `name` in `dir`.
pub fn given_file(platform: Platform, dir: &str, name: &str) -> bool {
    let guarded = |n: &str| guarded_on(platform, &format!("{dir}/{n}")).is_some();
    NAMES.iter().chain(&PLACED).any(|n| n.eq_ignore_ascii_case(name)) && guarded(name) && !guarded(PROBES[0])
}

/// Whether this credential is an agent's own login, which the agent renews in
/// its session by writing a new file and renaming it over the old. A program
/// bound to a credential may only read it, so its binding opens nothing here:
/// where no program can be told from another, it would open it to them all.
pub fn renewed_in_a_session(p: Protected) -> bool {
    crate::signed_owner_kind(p.credential).is_some() || crate::SCRIPT_OWNERS.iter().any(|(c, _)| *c == p.credential)
}

/// The rules a folder or a name in one is protected under.
pub const RULES: [&str; 14] =
    ["R-001", "R-002", "R-003", "R-004", "R-005", "R-006", "R-007", "R-009", "R-010", "R-011", "R-015", "R-019", "R-020", "R-100"];

/// The rule numbered `n`, of those.
pub fn rule(n: u32) -> Option<&'static str> {
    RULES.into_iter().find(|r| r[2..].parse() == Ok(n))
}

/// A KeePassXC database's endings, the longest first, protected in any
/// folder of a home (R-019).
pub const DATABASE_ENDINGS: [&str; 2] = [".kdbx", ".kdb"];

/// What a file with one of [`DATABASE_ENDINGS`] is.
pub use crate::PASSWORD_STORE as DATABASE;

/// Every name the rules give in full below a home on Linux, in lower case,
/// and the names `ssh-keygen` gives a key, which its folder's rule takes with
/// every other.
const NAMES: [&str; 213] = [
    ".aider", ".aws", ".azure", ".bitcoin", ".bluemix", ".boto", ".cargo", ".claude", ".codex", ".config", ".copilot", ".credentials.json", ".docker",
    ".electrum", ".fetchmailrc", ".gem", ".gemini", ".git-credentials", ".gnome2", ".gnupg", ".ibmcloud", ".kube", ".librewolf", ".local", ".lpass", ".mbox",
    ".mbsyncrc", ".minikube", ".mozilla", ".mozilla-thunderbird", ".msmtprc", ".mutt", ".muttrc", ".neomutt", ".neomuttrc", ".netrc", ".npmrc",
    ".offlineimaprc", ".passage", ".password-store", ".pki", ".pulumi", ".pypirc", ".sparrow", ".ssh", ".terraform.d", ".terraformrc", ".thunderbird", ".var",
    ".walletwasabi", ".waterfox", ".zen", "1password", "@trezor", "a2a-oauth-tokens.json", "access_tokens.db", "access_tokens.db-journal",
    "accesstokens.json", "acmacodkjbdgmoleebolmdjonilkdbch", "adc.json", "age", "agent", "app", "application_default_credentials.json", "apps.json", "atomic",
    "auth.json", "bfnaelmomeimhlpmgjnjophhpkkoljpa", "bitwarden", "bitwarden cli", "bravesoftware", "ca-key.pem", "ca.key", "certs", "chromium", "cli.toml",
    "client", "client.key", "config", "config.json", "config.toml", "config.yaml", "config.yml", "cookies", "cookies-journal", "cookies.sqlite",
    "cookies.sqlite-wal", "credentials", "credentials.db", "credentials.db-journal", "credentials.json", "credentials.tfrc.json", "credentials.toml",
    "default", "discord", "discordcanary", "discordptb", "dmkamcknogkgcdfhhbddcghachkejeap", "doctl", "documents", "egjidjbpglichdcondbcbdnbeeppgdph",
    "element", "enpass", "evolution", "exodus", "exodus.wallet", "figma", "firefox", "gcloud", "geary", "gemini-credentials.json", "gh", "git", "github-copilot",
    "glab-cli", "google-chrome", "google-chrome-beta", "google-chrome-for-testing", "google-chrome-unstable", "gopass", "hcloud",
    "hnfanknocfeofbddgcijnmhnfnkdnaad", "hosts.json", "hosts.yml", "hub", "id_dsa", "id_ecdsa", "id_ecdsa_sk", "id_ed25519", "id_ed25519_sk", "id_rsa",
    "imapmail", "indexeddb", "isyncrc", "keepassxc", "keepassxc.ini", "key.pem", "key3.db", "key4.db", "keyrings", "kwalletd", "ledger live",
    "legacy_credentials", "linear", "local extension settings", "local storage", "login data", "login data-journal", "logins.json", "lpass", "machine",
    "mail", "maildir", "mcp-auth.json", "mcp-oauth-config", "mcp-oauth-tokens.json", "mcp-secrets", "microsoft-edge", "microsoft-edge-beta",
    "microsoft-edge-dev", "monero", "mozilla", "msal_token_cache.bin", "msal_token_cache.json", "msmtp", "mutt", "neomutt", "net.imput.helium", "netlify",
    "network", "nkbihfbeogaeaoehlefnkodbefgpgknn", "notion", "nssdb", "oauth-keys.env", "oauth_creds.json", "offlineimap", "opencode", "opera", "opera-beta",
    "pki", "private-keys-v1.d", "profiles", "providers.json", "regtest", "secring.gpg", "service_principal_entries.bin", "service_principal_entries.json",
    "session storage", "share", "signal", "signet", "slack", "snap", "sources", "sparrow", "sql", "state", "storage", "stores", "stripe", "suite-desktop",
    "tdata", "teams-for-linux", "telegramdesktop", "testnet3", "thorium", "vivaldi", "wallet.dat", "wallet.dat-journal", "wallets", "web data",
    "web data-journal", "yandex-browser",
];

/// The names of the rules for agents' logins that no other rule gives. Left
/// out of a folder whose rule takes any name, as each browser's is, which
/// has none of these: the kernel's map has room for only so many.
const PLACED: [&str; 27] = [
    ".cline", ".env", ".kiro", ".openclaw", "agents", "amazon-q", "auth-profiles.json", "cline_mcp_settings.json", "connectors.db", "connectors.db-journal",
    "connectors.db-wal", "data", "data.sqlite3", "data.sqlite3-journal", "data.sqlite3-wal", "db", "kiro-cli", "node-openclaw-id", "openclaw-agent.sqlite",
    "openclaw-agent.sqlite-journal", "openclaw-agent.sqlite-wal", "openclaw-id", "openclaw.sqlite", "openclaw.sqlite-journal", "openclaw.sqlite-wal",
    "secrets.json", "settings",
];

/// How the program that makes it on Linux writes each of [`NAMES`] that has a
/// capital.
const SPELT: [&str; 31] = [
    "1Password", "Bitwarden", "Bitwarden CLI", "BraveSoftware", "Cookies", "Cookies-journal", "Documents", "Element", "Enpass", "Exodus", "Figma", "ImapMail",
    "IndexedDB", "Ledger Live", "Linear", "Local Extension Settings", "Local Storage", "Login Data", "Login Data-journal", "Mail", "Maildir", "Monero", "Network",
    "Notion", "Session Storage", "Signal", "Slack", "TelegramDesktop", "Web Data", "Web Data-journal", "accessTokens.json",
];

/// Whether `name`, one of the rules' names in any letters, is in lower case or
/// as its program writes it, of which there are two at the most, and not in one
/// of the many other ways a session could write it.
pub fn own_letters(name: &str) -> bool {
    !name.bytes().any(|b| b.is_ascii_uppercase()) || SPELT.contains(&name)
}

/// The spellings of `name`, one of the rules' names in lower case, that
/// [`own_letters`] takes.
pub fn spellings(name: &'static str) -> impl Iterator<Item = &'static str> {
    [name].into_iter().chain(SPELT.into_iter().filter(move |s| s.eq_ignore_ascii_case(name)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::LazyLock;

    const LINUX: Platform = Platform::Linux;

    const HOME: &str = "/home/dev";
    /// A name no rule gives.
    const ANY: &str = "\u{1}";

    /// Every string in the rules' own files, in lower case, that could be a
    /// name in a path.
    static LITERALS: LazyLock<BTreeSet<String>> = LazyLock::new(|| {
        let sources = [include_str!("lib.rs"), include_str!("browsers.rs"), include_str!("apps.rs"), include_str!("logins.rs"), include_str!("records.rs")];
        let name = |s: &&str| !matches!(*s, "" | "." | "..") && s.len() < 60 && s.matches(' ').count() < 3 && !s.contains(['{', '\\', ',', ':', ';']) && s.to_lowercase() == **s;
        let lines = sources.iter().flat_map(|s| s.lines().take_while(|l| !l.starts_with("mod tests"))).filter(|l| !l.trim_start().starts_with("//"));
        lines.flat_map(|l| l.split('"').skip(1).step_by(2)).flat_map(|s| s.split('/')).filter(name).map(str::to_owned).collect()
    });

    /// Whether the rules protect whatever has the name `rel` in `dir`, and
    /// whether they do a folder of that name.
    fn protects(dir: &str, rel: &str) -> [bool; 2] {
        let path = format!("{dir}/{rel}");
        let own = guarded_on(LINUX, &path).is_some();
        [own, own || holds_protected_on(LINUX, &path).is_some()]
    }

    /// The folders below a home the rules name, a folder they take by any
    /// name entered as one such. A Flatpak's own folder is a snap's again.
    static FOLDERS: LazyLock<Vec<String>> = LazyLock::new(|| {
        let literals = &*LITERALS;
        let mut out: Vec<String> = Vec::new();
        let mut left = vec![HOME.to_owned()];
        while let Some(d) = left.pop() {
            assert!(out.len() < 2_000, "the rules' folders do not end: {d}");
            if d.matches(ANY).count() < 3 && !d.starts_with("/home/dev/.var/app/") && !folder_on(LINUX, &d).unwrap().all {
                let next: Vec<&str> = if protects(&d, ANY)[1] { vec![ANY] } else { literals.iter().map(String::as_str).filter(|l| protects(&d, l)[1]).collect() };
                left.extend(next.iter().map(|n| format!("{d}/{n}")).filter(|p| holds_protected_on(LINUX, p).is_some()));
            }
            out.push(d);
        }
        out
    });

    #[test]
    fn every_name_the_rules_give_in_full_is_listed() {
        let (literals, folders) = (&*LITERALS, &*FOLDERS);
        assert!(literals.len() > 300, "{} strings read", literals.len());
        let mut used = BTreeSet::new();
        for d in folders {
            let listed: BTreeMap<&str, Name> = names_on(LINUX, d).into_iter().map(|n| (n.name, n)).collect();
            used.extend(listed.keys().copied());
            if folder_on(LINUX, d).unwrap().all {
                assert!(listed.is_empty(), "{d}: a name listed where every name is protected");
                continue;
            }
            let [any, any_folder] = protects(d, ANY);
            for l in literals {
                let [own, folder] = protects(d, l);
                let part = DATABASE_ENDINGS.iter().any(|e| l.ends_with(e)) || ["moz-extension+++", "service_principal_entries."].iter().any(|b| l.starts_with(b));
                if part || !((own && !any) || (folder && !any_folder)) {
                    continue;
                }
                let n = listed.get(l.as_str()).unwrap_or_else(|| panic!("{d}/{l} is protected and not listed"));
                assert_eq!(n.any, own, "{d}/{l}");
            }
        }
        assert!(folders.len() > 150, "{} folders", folders.len());
        assert_eq!(NAMES.iter().chain(&PLACED).filter(|n| !used.contains(**n)).collect::<Vec<_>>(), Vec::<&&str>::new(), "a name in no folder");
    }

    #[test]
    fn what_a_folder_and_a_name_are_is_what_the_move_decision_says() {
        use crate::{Code, decide_rename_on};
        let agent = model::AgentTag { kind: model::AgentKind::ClaudeCode, session: "1.1".into(), root_token: model::ProcessToken::for_test(1, 1), outer: None };
        let decide = |path: &str, dir: bool| decide_rename_on(LINUX, path, "/tmp/x", dir, Some(&agent), &Code::UNKNOWN, &[]);
        for d in FOLDERS.iter() {
            let f = folder_on(LINUX, d).unwrap();
            assert_eq!(decide(d, true).rule, Some(f.protected.rule), "{d}");
            if f.all {
                for rel in ["x", "x/y/z", "x.pub", "config", ".git/HEAD"] {
                    assert_eq!(decide(&format!("{d}/{rel}"), false).rule, Some(f.protected.rule), "{d}/{rel}");
                }
            }
            for n in names_on(LINUX, d) {
                let path = format!("{d}/{}", n.name);
                assert_eq!(decide(&path, true).rule, Some(n.protected.rule), "{path}");
                assert_eq!(decide(&path, false).rule, n.any.then_some(n.protected.rule), "{path}");
                // Else the folder there is the nearest the kernel knows.
                if folder_on(LINUX, &format!("{d}/a")).is_none() {
                    let below = format!("{d}/a/b/c/d/{}", n.name);
                    assert_eq!(decide(&below, false).rule, n.deep.then_some(n.protected.rule), "{below}");
                }
            }
        }
    }

    /// The folders given in full are a few of a home's, and each of the
    /// others is one of any name.
    #[test]
    fn a_folder_a_rule_gives_in_full_is_told_from_one_of_any_name() {
        let split = |d: &str| d.rsplit_once('/').map(|(a, b)| (a.to_owned(), b.to_owned())).unwrap();
        let all_given = |d: &str| {
            let mut d = d.to_owned();
            while d != HOME {
                let (dir, name) = split(&d);
                if !given(LINUX, &dir, &name) {
                    return false;
                }
                d = dir;
            }
            true
        };
        let some: Vec<&String> = FOLDERS.iter().filter(|d| all_given(d)).collect();
        assert!(some.len() > 100 && some.len() < 400, "{}", some.len());
        for (rel, want) in [
            (".aws", true), (".Config", true), (".config/google-chrome", true), (".mozilla/firefox", true), (".password-store", true), (".local/share/gopass/stores", true), (".gnupg/private-keys-v1.d", true),
            (".aws/sso", false), (".aws/network", false), (".ssh/work", false), (".config/google-chrome/Default", false), (".config/google-chrome/network", false), (".password-store/work", false), ("work", false), ("share", false),
        ] {
            let (dir, name) = split(&format!("{HOME}/{rel}"));
            assert_eq!(given(LINUX, &dir, &name), want, "{rel}");
        }
        for (rel, want) in [(".npmrc", true), (".NPMRC", true), (".config/gh/hosts.yml", true), (".ssh/id_rsa", false), (".aws/credentials", false), ("notes.txt", false), (".aws", false), (".config", false)] {
            let (dir, name) = split(&format!("{HOME}/{rel}"));
            assert_eq!(given_file(LINUX, &dir, &name), want, "{rel}");
        }
    }

    #[test]
    fn a_name_is_the_rules_own_in_lower_case_and_as_its_program_writes_it() {
        for (i, spelt) in SPELT.iter().enumerate() {
            let lower = spelt.to_ascii_lowercase();
            assert!(lower != *spelt && NAMES.contains(&lower.as_str()) && own_letters(spelt) && own_letters(&lower), "{spelt}");
            assert!(!own_letters(&spelt.to_ascii_uppercase()) && !SPELT[..i].contains(spelt), "{spelt}");
        }
        for (name, own) in [("Maildir", true), ("maildir", true), ("MailDir", false), (".config", true), (".Config", false), (".AWS", false), ("Bitwarden CLI", true), ("Bitwarden cli", false)] {
            assert_eq!(own_letters(name), own, "{name}");
        }
    }

    /// A browser's folders lead to its wallet extensions' too, and are the
    /// browser's; the folder above a Gecko browser's profiles is not.
    #[test]
    fn a_browsers_folders_are_the_browsers() {
        for (rel, protected) in [
            (".config/google-chrome", crate::BROWSER),
            (".config/google-chrome/Default", crate::BROWSER),
            (".config/bravesoftware/brave-browser/profile 1/network", crate::BROWSER),
            (".mozilla/firefox/ab.default", crate::BROWSER),
            (".var/app/org.mozilla.firefox/.mozilla/firefox/ab.default", crate::BROWSER),
            (".mozilla/firefox/ab.default/storage/default", crate::EXTENSION_STORE),
            (".mozilla/firefox", crate::EXTENSION_STORE),
            (".var/app/org.mozilla.firefox", crate::FOLDER),
            (".config", crate::FOLDER),
        ] {
            assert_eq!(folder_on(LINUX, &format!("{HOME}/{rel}")).map(|f| f.protected), Some(protected), "{rel}");
        }
    }

    #[test]
    fn a_folder_is_protected_throughout_only_where_every_name_in_it_is() {
        for (rel, all) in [
            (".aws", true),
            (".aws/sso/cache", true),
            (".password-store", true),
            (".gnupg/private-keys-v1.d", true),
            (".local/share/keyrings", true),
            ("Maildir", true),
            (".config/Slack/Local Storage", true),
            (".gnupg", false),
            (".ssh", false),
            (".ssh/work", false),
            (".kube", false),
            (".config", false),
            (".config/google-chrome/Default", false),
            (".claude", false),
            ("", false),
        ] {
            assert_eq!(folder_on(LINUX, &format!("{HOME}/{rel}")).map(|f| f.all), Some(all), "{rel}");
        }
        for rel in ["project", ".config/nvim", ".cargo/registry", ".kube/cache", ".claude/projects", ".docker/buildx", ".cache"] {
            assert_eq!(folder_on(LINUX, &format!("{HOME}/{rel}")), None, "{rel}");
            assert_eq!(names_on(LINUX, &format!("{HOME}/{rel}")), Vec::new(), "{rel}");
        }
    }

    #[test]
    fn every_rule_a_folder_or_a_name_has_is_known_by_its_number() {
        let folders = FOLDERS.iter().map(|d| folder_on(LINUX, d).unwrap().protected.rule);
        let names = FOLDERS.iter().flat_map(|d| names_on(LINUX, d)).map(|n| n.protected.rule);
        let given: BTreeSet<&str> = folders.chain(names).chain([DATABASE.rule]).collect();
        assert_eq!(given.iter().copied().collect::<Vec<_>>(), RULES);
        for r in RULES {
            assert_eq!(rule(r[2..].parse().unwrap()), Some(r));
        }
        assert_eq!((rule(0), rule(8), rule(22), rule(101)), (None, None, None, None));
    }

    #[test]
    fn a_databases_endings_are_what_the_rules_take_in_any_folder() {
        for end in DATABASE_ENDINGS {
            for rel in ["", "Sync/a/b/c/"] {
                assert_eq!(protected_on(LINUX, &format!("{HOME}/{rel}x{end}")), Some(DATABASE), "{rel}x{end}");
            }
            assert_eq!(protected_on(LINUX, &format!("{HOME}/x{end}.bak")), None);
            assert_eq!(protected_on(LINUX, &format!("/srv/x{end}")), None);
        }
    }

    #[test]
    fn a_login_an_agent_renews_is_told_apart() {
        let at = |rel: &str| protected_on(LINUX, &format!("{HOME}/{rel}")).unwrap();
        for rel in [
            ".claude/.credentials.json", ".codex/auth.json", ".gemini/oauth_creds.json", ".aider/oauth-keys.env", ".local/share/opencode/auth.json", ".copilot/config.json",
            ".local/share/kiro-cli/data.sqlite3", ".cline/data/secrets.json", ".openclaw/state/openclaw.sqlite",
        ] {
            assert!(renewed_in_a_session(at(rel)), "{rel}: an agent's own");
        }
        for rel in [
            ".git-credentials", ".config/gh/hosts.yml", ".npmrc", ".netrc", ".pypirc", ".cargo/credentials.toml", ".aws/credentials", ".docker/config.json", ".kube/config",
            ".terraform.d/credentials.tfrc.json", ".ssh/id_ed25519", ".config/github-copilot/hosts.json",
        ] {
            assert!(!renewed_in_a_session(at(rel)), "{rel}: no agent's");
        }
    }
}
