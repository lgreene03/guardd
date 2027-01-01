//! The logins and private keys command-line tools keep in a home, which an
//! install or build script may not read (R-022). An agent may, since it
//! runs the tools; a login no session may read at all is R-015's or
//! R-019's instead, and no place of this table is one of theirs on the
//! same system.
//!
//! Left out on purpose: the settings package managers and build tools read
//! while a package is built, which can hold a token too (pip's, Bundler's,
//! Maven's, Gradle's, NuGet's, conda's and Yarn's).
//!
//! Each place is as recalled, unverified.

use super::{Above, NameAt, NameKind, Protected, SCRIPT_READS};
use crate::Platform;

pub const TOOL_LOGIN: Protected = Protected {
    what: "command-line tool's login",
    ..SCRIPT_READS
};

pub const PRIVATE_KEY: Protected = Protected {
    what: "private key",
    ..SCRIPT_READS
};

/// A place below a home, its names in lower case: a file, or with `within`
/// a folder every file below which is one. `on` is macOS, then Linux.
#[derive(Clone, Copy, Debug)]
pub(super) struct Place {
    pub on: (bool, bool),
    pub path: &'static [&'static str],
    pub within: bool,
    pub what: Protected,
}

const BOTH: (bool, bool) = (true, true);
const MAC: (bool, bool) = (true, false);

const fn login(on: (bool, bool), path: &'static [&'static str]) -> Place {
    Place { on, path, within: false, what: TOOL_LOGIN }
}

const fn logins(on: (bool, bool), path: &'static [&'static str]) -> Place {
    Place { on, path, within: true, what: TOOL_LOGIN }
}

const fn key(on: (bool, bool), path: &'static [&'static str]) -> Place {
    Place { on, path, within: false, what: PRIVATE_KEY }
}

const fn keys(on: (bool, bool), path: &'static [&'static str]) -> Place {
    Place { on, path, within: true, what: PRIVATE_KEY }
}

/// The kernel's table on Linux reads a path of four names at most, and a
/// `within` folder only directly in the home.
/// So Foundry's and geth's key folders and Proton Pass's session, deeper, are
/// named on macOS alone: all of `.foundry` would take its programs with it.
pub(super) const PLACES: &[Place] = &[
    // Clouds and hosting.
    logins(BOTH, &[".oci"]),
    login(BOTH, &[".aliyun", "config.json"]),
    login(BOTH, &[".tccli", "default.credential"]),
    login(MAC, &[".config", "doctl", "config.yaml"]),
    login(MAC, &["library", "application support", "doctl", "config.yaml"]),
    login(MAC, &[".config", "hcloud", "cli.toml"]),
    login(BOTH, &[".config", "scw", "config.yaml"]),
    login(BOTH, &[".config", "linode-cli"]),
    login(BOTH, &[".config", "vultr-cli.yaml"]),
    login(BOTH, &[".vultr-cli.yaml"]),
    login(MAC, &[".bluemix", "config.json"]),
    login(BOTH, &[".fly", "config.yml"]),
    login(BOTH, &[".railway", "config.json"]),
    login(BOTH, &[".render", "cli.yaml"]),
    login(MAC, &[".config", "netlify", "config.json"]),
    login(MAC, &["library", "preferences", "netlify", "config.json"]),
    login(BOTH, &[".wrangler", "config", "default.toml"]),
    login(BOTH, &[".config", ".wrangler", "config", "default.toml"]),
    login(MAC, &["library", "preferences", ".wrangler", "config", "default.toml"]),
    login(BOTH, &[".local", "share", "com.vercel.cli", "auth.json"]),
    login(MAC, &["library", "application support", "com.vercel.cli", "auth.json"]),
    login(BOTH, &[".config", "configstore", "firebase-tools.json"]),
    login(BOTH, &[".supabase", "access-token"]),
    logins(BOTH, &[".cloudflared"]),
    login(BOTH, &[".ngrok2", "ngrok.yml"]),
    login(BOTH, &[".config", "ngrok", "ngrok.yml"]),
    login(MAC, &["library", "application support", "ngrok", "ngrok.yml"]),
    login(MAC, &[".pulumi", "credentials.json"]),
    login(MAC, &[".terraformrc"]),
    // Data.
    login(BOTH, &[".config", "planetscale", "access-token"]),
    login(BOTH, &[".config", "neonctl", "credentials.json"]),
    login(BOTH, &[".databrickscfg"]),
    login(BOTH, &[".databricks", "token-cache.json"]),
    login(BOTH, &[".snowsql", "config"]),
    login(BOTH, &[".snowflake", "connections.toml"]),
    login(BOTH, &[".config", "snowflake", "connections.toml"]),
    login(BOTH, &[".dbt", "profiles.yml"]),
    login(BOTH, &[".mylogin.cnf"]),
    login(BOTH, &[".pgadmin", "pgadmin4.db"]),
    login(BOTH, &[".kaggle", "kaggle.json"]),
    login(BOTH, &[".huggingface", "token"]),
    login(BOTH, &[".cache", "huggingface", "token"]),
    login(BOTH, &[".cache", "huggingface", "stored_tokens"]),
    // Containers and clusters.
    login(BOTH, &[".config", "containers", "auth.json"]),
    login(BOTH, &[".config", "helm", "registry", "config.json"]),
    login(BOTH, &[".config", "argocd", "config"]),
    login(BOTH, &[".talos", "config"]),
    // Code, packages and services.
    login(MAC, &[".config", "glab-cli", "config.yml"]),
    login(MAC, &["library", "application support", "glab-cli", "config.yml"]),
    login(MAC, &[".config", "hub"]),
    login(BOTH, &[".config", "tea", "config.yml"]),
    login(BOTH, &[".local", "share", "gem", "credentials"]),
    login(BOTH, &[".composer", "auth.json"]),
    login(BOTH, &[".config", "composer", "auth.json"]),
    login(BOTH, &[".hex", "hex.config"]),
    login(BOTH, &[".pub-cache", "credentials.json"]),
    login(BOTH, &[".config", "dart", "pub-credentials.json"]),
    login(BOTH, &[".config", "pypoetry", "auth.toml"]),
    login(MAC, &["library", "application support", "pypoetry", "auth.toml"]),
    login(BOTH, &[".circleci", "cli.yml"]),
    login(BOTH, &[".sentryclirc"]),
    login(BOTH, &[".config", "configstore", "snyk.json"]),
    login(MAC, &[".config", "stripe", "config.toml"]),
    login(BOTH, &[".twilio-cli", "config.json"]),
    login(BOTH, &[".slack", "credentials.json"]),
    login(BOTH, &[".expo", "state.json"]),
    login(BOTH, &[".authinfo"]),
    login(BOTH, &[".authinfo.gpg"]),
    // Model services.
    login(BOTH, &[".continue", "config.json"]),
    login(BOTH, &[".continue", "config.yaml"]),
    login(BOTH, &[".aider.conf.yml"]),
    login(BOTH, &[".config", "goose", "secrets.yaml"]),
    login(BOTH, &[".config", "io.datasette.llm", "keys.json"]),
    login(MAC, &["library", "application support", "io.datasette.llm", "keys.json"]),
    // Storage, backups and secret managers.
    login(BOTH, &[".config", "rclone", "rclone.conf"]),
    login(BOTH, &[".s3cfg"]),
    login(BOTH, &[".boto"]),
    login(BOTH, &[".passwd-s3fs"]),
    login(BOTH, &[".mc", "config.json"]),
    login(BOTH, &[".config", "filezilla", "sitemanager.xml"]),
    login(BOTH, &[".config", "op", "config"]),
    login(BOTH, &[".op", "config"]),
    logins(BOTH, &[".keeper"]),
    logins(MAC, &[".local", "share", "proton-pass-cli"]),
    logins(MAC, &["library", "application support", "proton-pass-cli"]),
    login(BOTH, &[".doppler", ".doppler.yaml"]),
    // Keys.
    key(BOTH, &[".config", "sops", "age", "keys.txt"]),
    key(MAC, &["library", "application support", "sops", "age", "keys.txt"]),
    keys(MAC, &[".gnupg", "private-keys-v1.d"]),
    key(MAC, &[".gnupg", "secring.gpg"]),
    key(BOTH, &[".android", "adbkey"]),
    keys(BOTH, &[".appstoreconnect"]),
    keys(BOTH, &[".private_keys"]),
    keys(BOTH, &[".acme.sh"]),
    // Developers' chain keys.
    key(BOTH, &[".config", "solana", "id.json"]),
    keys(MAC, &[".foundry", "keystores"]),
    keys(MAC, &[".ethereum", "keystore"]),
    keys(MAC, &["library", "ethereum", "keystore"]),
    keys(BOTH, &[".near-credentials"]),
    key(BOTH, &[".sui", "sui_config", "sui.keystore"]),
    key(BOTH, &[".aptos", "config.yaml"]),
];

impl Place {
    pub(super) fn is_on(&self, platform: Platform) -> bool {
        match platform {
            Platform::MacOs => self.on.0,
            Platform::Linux => self.on.1,
        }
    }

    /// The folders above the place, the nearest the home first, but those
    /// many tools share, whose moves other rules judge; a `within` place's
    /// own folder too.
    fn folders(&self) -> impl Iterator<Item = &'static [&'static str]> {
        let path = self.path;
        (1..path.len() + usize::from(self.within)).map(move |n| &path[..n]).filter(|f| !SHARED.contains(f))
    }
}

/// Folders whose moves are another rule's: many tools share the first five,
/// which R-006 refuses a session's move of on macOS and the Linux hook names
/// itself; git's and macOS's preferences are R-013's.
const SHARED: &[&[&str]] = &[
    &[".config"],
    &[".local"],
    &[".local", "share"],
    &["library"],
    &["library", "application support"],
    &[".config", "git"],
    &["library", "preferences"],
];

fn here(platform: Platform) -> impl Iterator<Item = &'static Place> {
    PLACES.iter().filter(move |p| p.is_on(platform))
}

/// The folders of a home people leave files in. No project is one, though one
/// may be in it.
const LOOSE: [&[&str]; 3] = [&["downloads"], &["desktop"], &["documents"]];

/// Whether `rest`, a path below a home, is a private key by its name's end,
/// directly in the home or in one of [`LOOSE`]. A `.pem` is not taken for
/// one: it names a certificate as often, such as a company's own, which every
/// script may be told to read.
fn loose_key(rest: &[&str]) -> bool {
    let Some((name, folder)) = rest.split_last() else { return false };
    (folder.is_empty() || LOOSE.contains(&folder)) && name.rsplit_once('.').is_some_and(|(stem, end)| !stem.is_empty() && ["key", "p12", "pfx", "ppk"].contains(&end))
}

/// The file at `rest`, a path below a home.
pub(super) fn file(platform: Platform, rest: &[&str]) -> Option<Protected> {
    if loose_key(rest) {
        return Some(PRIVATE_KEY);
    }
    here(platform)
        .find(|p| if p.within { rest.len() > p.path.len() && rest.starts_with(p.path) } else { rest == p.path })
        .map(|p| p.what)
}

/// The folder at `rest`, if moving it would take a place with it.
pub(super) fn holds(platform: Platform, rest: &[&str]) -> Option<Protected> {
    if LOOSE.contains(&rest) {
        return Some(PRIVATE_KEY);
    }
    here(platform).find(|p| p.folders().any(|f| f == rest)).map(|p| p.what)
}

/// Whether the walk of a home goes into the folder at `rest`.
pub(super) fn walk_enters(platform: Platform, rest: &[&str]) -> bool {
    LOOSE.contains(&rest) || here(platform).any(|p| rest.len() < p.path.len() + usize::from(p.within) && p.path.starts_with(rest))
}

/// The places, and the folders above them, as Linux's hook reads names.
pub(super) fn names_on_linux() -> Vec<NameAt> {
    let mut out: Vec<NameAt> = Vec::new();
    let mut add = |path, kind| {
        let n = NameAt { path, above: Above::Home, kind };
        if !out.contains(&n) {
            out.push(n);
        }
    };
    for p in here(Platform::Linux) {
        add(p.path, if p.within { NameKind::Within } else { NameKind::File });
        for f in p.folders() {
            add(f, NameKind::Folder);
        }
    }
    // A loose key itself has no one name for the hook to know: its open is
    // judged by its path, and by its file once it is renamed.
    for f in LOOSE {
        add(f, NameKind::Folder);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::{decide_move_on, decide_open_on, secret_on, walk_enters_on, RULE};
    use model::{AgentKind, Verdict};

    const READ: i32 = 1;

    fn homes() -> [(Platform, &'static str); 2] {
        [(Platform::MacOs, "/Users/e2"), (Platform::Linux, "/home/dev")]
    }

    fn a_file(p: &Place) -> String {
        format!("{}{}", p.path.join("/"), if p.within { "/x" } else { "" })
    }

    #[test]
    fn a_script_may_not_read_a_tools_login_and_an_agent_may() {
        let tag = crate::reads::tests::tag;
        for (on, home) in homes() {
            for p in PLACES {
                let path = format!("{home}/{}", a_file(p));
                if !p.is_on(on) {
                    assert_ne!(secret_on(on, &path), Some(p.what), "{path} on {on:?}");
                    continue;
                }
                assert_eq!(secret_on(on, &path), Some(p.what), "{path}");
                assert_eq!(secret_on(on, &path.to_uppercase().replacen(&home.to_uppercase(), home, 1)), Some(p.what), "{path} in capitals");
                for kind in [AgentKind::InstallScript, AgentKind::BuildScript] {
                    let d = decide_open_on(on, &path, READ, Some(&tag(kind)));
                    assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{path}");
                }
                assert_eq!(decide_open_on(on, &path, READ, Some(&tag(AgentKind::ClaudeCode))).would, Verdict::Allow, "{path}");
                assert_eq!(decide_open_on(on, &path, READ, None).would, Verdict::Allow, "{path}");
                assert_eq!(secret_on(on, &format!("{home}/work/{}", a_file(p))), None, "{path} below a project");
            }
        }
    }

    /// A private key named as one and left where people leave files is not a
    /// script's to read or move. A certificate is, and so is a key anywhere a
    /// project, a tool or a package keeps its own.
    #[test]
    fn a_script_may_not_read_a_key_left_in_the_home() {
        let tag = crate::reads::tests::tag;
        let to = |on, path: &str, kind: Option<AgentKind>| decide_open_on(on, path, READ, kind.map(tag).as_ref()).would;
        for (on, home) in homes() {
            for name in ["identity.p12", "Downloads/Client.PFX", "Desktop/server.key", "Documents/box.ppk"] {
                let path = format!("{home}/{name}");
                assert_eq!(secret_on(on, &path), Some(PRIVATE_KEY), "{path}");
                for kind in [AgentKind::InstallScript, AgentKind::BuildScript] {
                    assert_eq!(to(on, &path, Some(kind)), Verdict::Deny, "{path}");
                    assert_eq!(decide_move_on(on, &path, "/tmp/x", false, Some(&tag(kind))).would, Verdict::Deny, "{path}");
                }
                assert_eq!((to(on, &path, Some(AgentKind::ClaudeCode)), to(on, &path, None)), (Verdict::Allow, Verdict::Allow), "{path}");
            }
            for folder in ["Downloads", "Desktop", "Documents"] {
                let folder = format!("{home}/{folder}");
                assert_eq!(decide_move_on(on, &folder, "/tmp/x", true, Some(&tag(AgentKind::BuildScript))).would, Verdict::Deny, "{folder}");
                assert!(walk_enters_on(on, &folder) && !walk_enters_on(on, &format!("{folder}/x")), "{folder}");
            }
            for name in [
                // A company's own certificate, which NODE_EXTRA_CA_CERTS and
                // PIP_CERT name to every script.
                "corp-ca.pem",
                "certs/corp-ca.pem",
                "Downloads/ca.crt",
                ".local/share/mkcert/rootCA-key.pem",
                "Library/Application Support/mkcert/rootCA.pem",
                ".minikube/ca.key",
                ".docker/machine/certs/key.pem",
                ".pyenv/versions/3.13.0/lib/python3.13/test/certdata/keycert.p12",
                "work/app/tests/server.key",
                "Documents/app/tests/client.p12",
                "work/app/node_modules/x/test/agent1.pfx",
                ".key",
            ] {
                assert_eq!(secret_on(on, &format!("{home}/{name}")), None, "{name}");
            }
        }
    }

    /// A place every session is refused belongs to that rule alone.
    #[test]
    fn no_place_is_one_every_session_is_refused() {
        for (on, home) in homes() {
            for p in PLACES.iter().filter(|p| p.is_on(on)) {
                let path = format!("{home}/{}", a_file(p));
                assert_eq!(crate::protected_on(on, &path), None, "{path} on {on:?}");
            }
        }
    }

    #[test]
    fn a_script_may_not_move_a_folder_that_holds_one() {
        let tag = crate::reads::tests::tag;
        for (on, home) in homes() {
            for p in PLACES.iter().filter(|p| p.is_on(on)) {
                for f in p.folders() {
                    let dir = format!("{home}/{}", f.join("/"));
                    assert_eq!(decide_move_on(on, &dir, "/tmp/x", true, Some(&tag(AgentKind::BuildScript))).would, Verdict::Deny, "{dir}");
                    assert_eq!(decide_move_on(on, &dir, "/tmp/x", true, Some(&tag(AgentKind::Codex))).would, Verdict::Allow, "{dir}");
                }
                let folder = format!("{home}/{}", a_file(p)).rsplit_once('/').map(|(f, _)| f.to_owned()).unwrap();
                assert!(walk_enters_on(on, &folder), "{folder}");
            }
            assert_eq!(decide_move_on(on, &format!("{home}/.fly/bin"), "/tmp/x", true, Some(&tag(AgentKind::BuildScript))).would, Verdict::Allow);
            assert!(!walk_enters_on(on, &format!("{home}/.android/avd")));
        }
    }
}
