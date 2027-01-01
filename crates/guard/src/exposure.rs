//! `guard exposure`: what an agent on this Mac could have read before Guard.
//! For the developer's home folder it lists the credential files, protected
//! or not; the coding agents and install tools present, recognised or not;
//! and the hooks and MCP servers the agents run inside their sessions. Then,
//! for each agent Guard recognises, what it loads from its settings in the
//! home folder and the current folder (`crate::extensions`). Then what the
//! Mac offers the network, which code from outside could come in through:
//! what listens beyond loopback, the sharing services and the firewall
//! (`crate::network`). The words list each hook and MCP server once, in the
//! inventory, with what only the older list of them knows added in; the
//! data keeps both, as the menu bar app's first run draws the older list.
//!
//! It reads no credential: a credential file is only looked at with `lstat`,
//! or `stat` through a link. The agents' settings files are read, but only
//! names are taken from them, never a command line or a variable's value,
//! either of which can carry a token.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::Value;

use crate::words::{NAME_LEN, clean, clean_path};

/// A credential file found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub path: String,
    pub what: String,
    /// Guard protects it today.
    pub protected: bool,
    /// For a kind of file Guard protects, why this one is not protected.
    pub why_not: Option<String>,
    pub bytes: u64,
    pub mode: u32,
    pub modified_unix: i64,
}

/// A coding agent or install tool found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tool {
    pub name: &'static str,
    /// An agent, or a package manager whose install scripts run code.
    pub agent: bool,
    /// Guard recognises its sessions.
    pub recognised: bool,
    /// Where it was seen.
    pub seen_at: String,
}

/// A hook or MCP server an agent runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Runs {
    pub agent: &'static str,
    /// "hook", "MCP server" or "notify program".
    pub kind: &'static str,
    /// The hook's event, or the server's name.
    pub name: String,
    /// The program's file name only, or the server's address kind.
    pub program: String,
    /// The program as the inventory's words may show it again, or None where
    /// it could hold more than a program's name. From JSON it is `program`,
    /// the first word of a command split from its arguments as a shell
    /// splits them; from Codex's TOML, only the file name of a string with
    /// no blank, quote or escape in it, as the line scan takes a string
    /// whole.
    pub program_alone: Option<String>,
    /// Names of the variables or headers in its configuration that look
    /// like secrets. Their values are never read out.
    pub secret_names: Vec<String>,
    /// The settings file it came from.
    pub source: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub files: Vec<Found>,
    pub tools: Vec<Tool>,
    pub runs: Vec<Runs>,
    /// Names of credential variables in this shell's environment.
    pub env_names: Vec<String>,
    /// What listens to the network, the sharing services and the firewall,
    /// when they were read (`crate::network`).
    pub network: Option<crate::network::Network>,
    /// What each recognised agent loads from its settings, when it was
    /// looked for (`crate::extensions`).
    pub agents: Option<crate::extensions::Inventory>,
}

/// Credential files Guard does not protect yet: where each lives under the
/// home folder, and what it is.
const NOT_YET: [(&str, &str); 3] = [
    (".vault-token", "HashiCorp Vault token"),
    (".pgpass", "PostgreSQL passwords"),
    (".config/hub", "GitHub token (hub)"),
];

/// Coding agents: name, whether Guard recognises its sessions, and where it
/// shows itself, as paths under the home folder (`~/`), absolute paths, or
/// program names on the PATH.
pub(crate) const AGENTS: [(&str, bool, &[&str]); 13] = [
    ("Claude Code", true, &["~/.local/bin/claude", "~/.claude", "claude"]),
    ("Codex CLI", true, &["~/.codex", "codex"]),
    ("Cursor's agent", true, &["~/.local/share/cursor-agent", "cursor-agent"]),
    // The editor's own agent runs inside Cursor's processes, untested.
    ("Cursor", false, &["/Applications/Cursor.app", "~/.cursor"]),
    ("Gemini CLI", true, &["~/.gemini", "gemini"]),
    ("GitHub Copilot CLI", true, &["~/.copilot", "copilot"]),
    ("OpenCode", true, &["~/.config/opencode", "opencode"]),
    ("Aider", true, &["aider", "~/.aider.conf.yml"]),
    // `~/.kiro` is the editor's folder too.
    ("Kiro CLI", true, &["kiro-cli", "/Applications/Kiro CLI.app", "/Applications/Amazon Q.app"]),
    ("Cline", true, &["~/.cline"]),
    ("OpenClaw", true, &["openclaw", "~/.openclaw"]),
    ("Windsurf", false, &["/Applications/Windsurf.app", "~/.codeium/windsurf"]),
    ("Amp", false, &["amp", "~/.config/amp"]),
];

/// Package managers that run install scripts: name, whether Guard
/// recognises their scripts, and their program names.
const INSTALLERS: [(&str, bool, &[&str]); 6] = [
    ("npm", true, &["npm"]),
    ("Cargo", true, &["cargo"]),
    ("pnpm", true, &["pnpm"]),
    ("Yarn", true, &["yarn"]),
    ("Bun", true, &["bun"]),
    ("pip", true, &["pip3", "pip"]),
];

/// How Guard tells each package manager's scripts, for the line that says
/// they are recognised.
fn marker(installer: &str) -> &'static str {
    match installer {
        "npm" => "by the lifecycle variable npm sets for a package's scripts",
        "pnpm" | "Yarn" | "Bun" => "by the lifecycle variable it sets for a package's scripts, as npm does",
        "Cargo" => "by the name Cargo gives a build script",
        "pip" => "by the variables pip sets for a package's build",
        _ => "",
    }
}

/// Where to look, so tests can stand in a made-up home folder.
pub struct Host<'a> {
    pub home: &'a Path,
    pub path_dirs: Vec<PathBuf>,
    /// The names of this environment's variables.
    pub env_names: Vec<String>,
    /// Claude Code's managed settings, Guard's own hook among them.
    pub managed_dir: PathBuf,
}

/// The executable `name` in the first of `dirs` that holds one, as a shell
/// would find it on the PATH.
pub fn on_path(dirs: &[PathBuf], name: &str) -> Option<PathBuf> {
    dirs.iter()
        .map(|d| d.join(name))
        .find(|p| fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0))
}

impl Host<'_> {
    fn under_home(&self, rel: &str) -> PathBuf {
        self.home.join(rel)
    }

    fn on_path(&self, name: &str) -> Option<PathBuf> {
        on_path(&self.path_dirs, name)
    }

    /// Where `spec` is, if it exists: `~/rel`, an absolute path, or a
    /// program name on the PATH.
    fn find(&self, spec: &str) -> Option<String> {
        if let Some(rel) = spec.strip_prefix("~/") {
            let p = self.under_home(rel);
            return fs::symlink_metadata(&p).is_ok().then(|| p.display().to_string());
        }
        if spec.starts_with('/') {
            return fs::symlink_metadata(spec).is_ok().then(|| spec.to_owned());
        }
        self.on_path(spec).map(|p| p.display().to_string())
    }
}

/// What a file at `rel` under a home folder holds, if Guard protects that
/// kind of file in a home folder under /Users.
fn kind_of(rel: &Path) -> Option<&'static str> {
    policy::protected(&format!("/Users/home/{}", rel.to_str()?)).map(|p| p.what)
}

/// Whether Guard protects a file of a kind it protects, and if not, why.
/// Endpoint Security names a file by where it really is, so a link is
/// judged by its target, and only home folders under /Users are protected.
fn protection(real: &Path, link: bool, home: &Path) -> Option<String> {
    if real.to_str().and_then(policy::protected).is_some() {
        return None;
    }
    Some(if link {
        format!("a link to {}, which Guard does not protect there", tilde(&real.display().to_string(), home))
    } else {
        "Guard protects home folders under /Users only".to_owned()
    })
}

/// The credential file at `path`, of a kind Guard protects (`guarded`) or
/// not. Looked at with lstat, and with stat through a link; never opened.
fn found(home: &Path, path: &Path, what: &str, guarded: bool) -> Option<Found> {
    let m = fs::symlink_metadata(path).ok()?;
    let (m, real) = if m.file_type().is_symlink() {
        let real = fs::canonicalize(path).ok()?;
        (fs::metadata(&real).ok()?, Some(real))
    } else {
        (m, None)
    };
    if !m.is_file() {
        return None;
    }
    let why_not = if guarded { protection(real.as_deref().unwrap_or(path), real.is_some(), home) } else { None };
    Some(Found {
        path: path.display().to_string(),
        what: what.to_owned(),
        protected: guarded && why_not.is_none(),
        why_not,
        bytes: m.len(),
        mode: m.mode() & 0o7777,
        modified_unix: m.mtime(),
    })
}

/// The deepest [`protected_under`] looks; started there, it looks only at
/// the files directly in the folder.
const TOP_ONLY: usize = 4;

/// Every file under `dir` of a kind Guard protects, to a small depth.
fn protected_under(home: &Path, dir: &Path, depth: usize, out: &mut Vec<Found>) {
    if depth > TOP_ONLY {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let path = e.path();
        let Ok(m) = fs::symlink_metadata(&path) else { continue };
        if m.is_dir() {
            protected_under(home, &path, depth + 1, out);
        } else if let Some(what) = path.strip_prefix(home).ok().and_then(kind_of) {
            out.extend(found(home, &path, what, true));
        }
    }
}

/// The program's file name from a command line: the word the inventory of
/// agents' settings shows ([`crate::extensions::program_path`]), without its
/// folder. So a `NAME=value` word that sets a variable for the program is
/// skipped, never shown, and a word that holds `=` or `://` gives nothing.
/// Nothing else of the line is kept.
fn program_of(command: &str) -> String {
    crate::extensions::program_path(command)
        .map(|p| p.rsplit('/').next().unwrap_or("").to_owned())
        .unwrap_or_default()
}

fn secret_names<'a>(names: impl Iterator<Item = &'a String>) -> Vec<String> {
    let mut out: Vec<String> = names
        .filter(|n| launcher::is_credential(n) || n.eq_ignore_ascii_case("authorization"))
        .cloned()
        .collect();
    out.sort();
    out
}

/// Claude Code's hooks from one settings file's JSON.
fn claude_hooks(v: &Value, source: &str, out: &mut Vec<Runs>) {
    let Some(hooks) = v.get("hooks").and_then(Value::as_object) else { return };
    for (event, groups) in hooks {
        for g in groups.as_array().into_iter().flatten() {
            for h in g.get("hooks").and_then(Value::as_array).into_iter().flatten() {
                if let Some(cmd) = h.get("command").and_then(Value::as_str) {
                    out.push(Runs {
                        agent: "Claude Code",
                        kind: "hook",
                        name: event.clone(),
                        program: program_of(cmd),
                        program_alone: Some(program_of(cmd)),
                        secret_names: Vec::new(),
                        source: source.to_owned(),
                    });
                }
            }
        }
    }
}

/// MCP servers from a `mcpServers` object.
fn mcp_servers(servers: Option<&Value>, agent: &'static str, source: &str, out: &mut Vec<Runs>) {
    let Some(servers) = servers.and_then(Value::as_object) else { return };
    for (name, s) in servers {
        let program = match (s.get("command").and_then(Value::as_str), s.get("url").and_then(Value::as_str)) {
            (Some(cmd), _) => program_of(cmd),
            (None, Some(_)) => REMOTE.to_owned(),
            _ => "unknown".to_owned(),
        };
        let mut names: Vec<String> = Vec::new();
        for key in ["env", "headers"] {
            if let Some(o) = s.get(key).and_then(Value::as_object) {
                names.extend(o.keys().cloned());
            }
        }
        out.push(Runs {
            agent,
            kind: "MCP server",
            name: name.clone(),
            program_alone: Some(program.clone()),
            program,
            secret_names: secret_names(names.iter()),
            source: source.to_owned(),
        });
    }
}

fn read_json(path: &Path) -> Option<Value> {
    serde_json::from_str(&read_settings(path)?).ok()
}

/// A settings file's text, opened as [`crate::diagnose::open_named`] opens
/// it: by its one name, never through a link and never at a path Guard
/// protects, so a settings file made a link to a credential is not read.
/// Agents' settings are small; a file over 16 MiB is not one.
fn read_settings(path: &Path) -> Option<String> {
    use std::io::Read;
    const MOST: u64 = 16 * 1024 * 1024;
    let f = crate::diagnose::open_named(path).ok()?;
    if f.metadata().ok()?.len() > MOST {
        return None;
    }
    let mut text = String::new();
    f.take(MOST + 1).read_to_string(&mut text).ok()?;
    (text.len() as u64 <= MOST).then_some(text)
}

/// The text of a TOML value that is one plain string, `"..."` or `'...'`,
/// with nothing after it but a comment: none with a blank, a quote, a
/// backslash or a control character in it, so no argument or escape is.
fn plain_toml_string(value: &str) -> Option<&str> {
    let v = value.trim();
    let quote = v.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let rest = &v[1..];
    let end = rest.find(quote)?;
    let (text, after) = (&rest[..end], rest[end + 1..].trim_start());
    let plain = !text.is_empty() && !text.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\'));
    (plain && (after.is_empty() || after.starts_with('#'))).then_some(text)
}

/// Codex's MCP servers and notify program from `config.toml`, by a line
/// scan of the few keys needed, so no TOML parser is pulled in.
fn codex_config(text: &str, source: &str, out: &mut Vec<Runs>) {
    let mut current: Option<Runs> = None;
    let mut in_env = false;
    let flush = |r: &mut Option<Runs>, out: &mut Vec<Runs>| {
        if let Some(mut r) = r.take() {
            r.secret_names.sort();
            out.push(r);
        }
    };
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(section) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let section = section.trim();
            if let Some(rest) = section.strip_prefix("mcp_servers.") {
                let (name, env) = match rest.strip_suffix(".env") {
                    Some(n) => (n, true),
                    None => (rest, false),
                };
                let name = name.trim_matches('"');
                if current.as_ref().is_none_or(|r| r.name != name) {
                    flush(&mut current, out);
                    current = Some(Runs {
                        agent: "Codex CLI",
                        kind: "MCP server",
                        name: name.to_owned(),
                        program: "unknown".to_owned(),
                        program_alone: None,
                        secret_names: Vec::new(),
                        source: source.to_owned(),
                    });
                }
                in_env = env;
            } else {
                flush(&mut current, out);
                in_env = false;
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        let key = key.trim().trim_matches('"').to_owned();
        let value = value.trim();
        match current.as_mut() {
            Some(r) if in_env => {
                if launcher::is_credential(&key) {
                    r.secret_names.push(key);
                }
            }
            Some(r) if key == "command" => {
                // Only a plain quoted string, so a command line written as
                // one string never shows an argument, in the words or the
                // JSON the app draws.
                r.program_alone = plain_toml_string(value).map(program_of);
                r.program = r.program_alone.clone().unwrap_or_default();
            }
            Some(r) if key == "url" => {
                r.program = REMOTE.to_owned();
                r.program_alone = Some(REMOTE.to_owned());
            }
            Some(r) if key == "env" => {
                // An inline table: env = { NAME = "value", ... }. Names only.
                for part in value.trim_matches(|c| c == '{' || c == '}').split(',') {
                    if let Some((n, _)) = part.split_once('=') {
                        let n = n.trim().trim_matches('"').to_owned();
                        if launcher::is_credential(&n) {
                            r.secret_names.push(n);
                        }
                    }
                }
            }
            None if key == "notify" => {
                // notify = ["program", "arg", ...]: the first string only.
                let first = value.trim_start_matches('[').split(',').next().unwrap_or("");
                let alone = plain_toml_string(first.trim_end().trim_end_matches(']')).map(program_of);
                out.push(Runs {
                    agent: "Codex CLI",
                    kind: "notify program",
                    name: "after each turn".to_owned(),
                    program: alone.clone().unwrap_or_default(),
                    program_alone: alone,
                    secret_names: Vec::new(),
                    source: source.to_owned(),
                })
            }
            _ => {}
        }
    }
    flush(&mut current, out);
}

/// Look, and report. Reads no credential.
pub fn scan(host: &Host<'_>) -> Report {
    let mut r = Report::default();

    // Credential files of the kinds Guard protects: AWS, SSH, the npm and
    // GitHub token files, the git credential stores, the netrc, registry
    // tokens, the agents' own logins, the cloud, cluster and container
    // credentials, browser stores, and the Keychain's files.
    for dir in [".aws", ".ssh", ".config/gh", ".copilot/mcp-oauth-config", ".copilot/mcp-secrets", "Library/Cookies", "Library/Keychains"] {
        protected_under(host.home, &host.under_home(dir), 0, &mut r.files);
    }
    protected_under(host.home, &host.under_home(".config/gcloud/legacy_credentials"), 0, &mut r.files);
    // Every kubeconfig directly in ~/.kube, whatever its name; not kubectl's
    // caches below it.
    protected_under(host.home, &host.under_home(".kube"), TOP_ONLY, &mut r.files);
    for file in [
        ".npmrc",
        ".git-credentials",
        ".config/git/credentials",
        ".netrc",
        ".pypirc",
        ".cargo/credentials.toml",
        ".cargo/credentials",
        ".gem/credentials",
        ".codex/auth.json",
        ".claude/.credentials.json",
        ".gemini/oauth_creds.json",
        ".gemini/gemini-credentials.json",
        ".gemini/mcp-oauth-tokens.json",
        ".gemini/a2a-oauth-tokens.json",
        ".copilot/config.json",
        ".copilot/providers.json",
        ".local/share/opencode/auth.json",
        ".local/share/opencode/mcp-auth.json",
        ".aider/oauth-keys.env",
        "Library/Application Support/kiro-cli/data.sqlite3",
        "Library/Application Support/amazon-q/data.sqlite3",
        ".kiro/secrets.json",
        ".cline/data/secrets.json",
        ".cline/data/settings/providers.json",
        ".openclaw/state/openclaw.sqlite",
        ".config/github-copilot/hosts.json",
        ".config/github-copilot/apps.json",
        ".docker/config.json",
        ".terraform.d/credentials.tfrc.json",
        ".config/gcloud/credentials.db",
        ".config/gcloud/access_tokens.db",
        ".config/gcloud/application_default_credentials.json",
        ".azure/msal_token_cache.json",
        ".azure/msal_token_cache.bin",
        ".azure/service_principal_entries.json",
        ".azure/service_principal_entries.bin",
        ".azure/accessTokens.json",
    ] {
        if let Some(what) = kind_of(Path::new(file)) {
            r.files.extend(found(host.home, &host.under_home(file), what, true));
        }
    }
    // Browser stores, and wallet extensions' storage in the browsers'
    // profiles (R-019).
    for root in [
        "Library/Application Support/Google/Chrome",
        "Library/Application Support/Google/Chrome Beta",
        "Library/Application Support/Google/Chrome Dev",
        "Library/Application Support/Google/Chrome Canary",
        "Library/Application Support/BraveSoftware/Brave-Browser",
        "Library/Application Support/Microsoft Edge",
        "Library/Application Support/Arc/User Data",
        "Library/Application Support/Chromium",
        "Library/Application Support/Vivaldi",
        "Library/Application Support/com.operasoftware.Opera",
        "Library/Application Support/Firefox/Profiles",
        "Library/Containers/com.apple.Safari/Data/Library/Cookies",
    ] {
        protected_under(host.home, &host.under_home(root), 0, &mut r.files);
    }
    // Wallets and password managers (R-019): the folders that hold only
    // their secrets, whole; Bitcoin Core's own wallet and KeePassXC's lists
    // of recent databases; and, for the apps that keep caches beside the
    // secret in one folder, only the files at its top.
    for dir in [
        ".electrum/wallets",
        ".walletwasabi/client/Wallets",
        "Library/Application Support/Bitcoin/wallets",
        "Library/Application Support/Bitcoin/testnet3/wallets",
        "Library/Application Support/Bitcoin/testnet4/wallets",
        "Library/Application Support/Bitcoin/signet/wallets",
        "Library/Application Support/Bitcoin/regtest/wallets",
        "Library/Application Support/Exodus/exodus.wallet",
        "Library/Group Containers/2BUA8C4S2C.com.1password/Library/Application Support/1Password/Data",
        "Documents/Enpass",
        "Library/Containers/in.sinew.Enpass-Desktop/Data/Documents",
    ] {
        protected_under(host.home, &host.under_home(dir), 0, &mut r.files);
    }
    for file in [
        "Library/Application Support/Bitcoin/wallet.dat",
        "Library/Application Support/KeePassXC/keepassxc.ini",
        "Library/Caches/KeePassXC/keepassxc.ini",
    ] {
        if let Some(what) = kind_of(Path::new(file)) {
            r.files.extend(found(host.home, &host.under_home(file), what, true));
        }
    }
    for dir in [
        "Library/Application Support/atomic",
        "Library/Application Support/Ledger Live",
        "Library/Application Support/@trezor/suite-desktop",
        "Library/Application Support/Bitwarden",
        "Library/Containers/com.bitwarden.desktop/Data/Library/Application Support/Bitwarden",
    ] {
        protected_under(host.home, &host.under_home(dir), TOP_ONLY, &mut r.files);
    }
    // KeePassXC's databases may be anywhere, so only where they are likely:
    // at the top of the home folder and of Documents.
    for dir in [host.home.to_path_buf(), host.under_home("Documents")] {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        let mut names: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        names.sort();
        for path in names {
            let lower = path.extension().and_then(|x| x.to_str()).map(str::to_ascii_lowercase);
            if matches!(lower.as_deref(), Some("kdbx" | "kdb"))
                && let Some(what) = path.strip_prefix(host.home).ok().and_then(kind_of)
            {
                r.files.extend(found(host.home, &path, what, true));
            }
        }
    }
    // Credential files Guard does not protect yet.
    for (rel, what) in NOT_YET {
        r.files.extend(found(host.home, &host.under_home(rel), what, false));
    }

    for (name, recognised, specs) in AGENTS {
        if let Some(at) = specs.iter().find_map(|s| host.find(s)) {
            r.tools.push(Tool {
                name,
                agent: true,
                recognised,
                seen_at: at,
            });
        }
    }
    for (name, recognised, programs) in INSTALLERS {
        if let Some(at) = programs.iter().find_map(|p| host.find(p)) {
            r.tools.push(Tool {
                name,
                agent: false,
                recognised,
                seen_at: at,
            });
        }
    }

    // Claude Code: hooks in the user's settings and the managed settings,
    // MCP servers in ~/.claude.json, user-wide and per project.
    let mut sources: Vec<PathBuf> = vec![
        host.under_home(".claude/settings.json"),
        host.under_home(".claude/settings.local.json"),
    ];
    let managed = host.managed_dir.join("managed-settings.json");
    sources.push(managed);
    if let Ok(entries) = fs::read_dir(host.managed_dir.join("managed-settings.d")) {
        let mut d: Vec<PathBuf> = entries.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "json")).collect();
        d.sort();
        sources.extend(d);
    }
    for path in &sources {
        if let Some(v) = read_json(path) {
            let source = path.display().to_string();
            claude_hooks(&v, &source, &mut r.runs);
            mcp_servers(v.get("mcpServers"), "Claude Code", &source, &mut r.runs);
        }
    }
    let claude_json = host.under_home(".claude.json");
    if let Some(v) = read_json(&claude_json) {
        let source = claude_json.display().to_string();
        mcp_servers(v.get("mcpServers"), "Claude Code", &source, &mut r.runs);
        if let Some(projects) = v.get("projects").and_then(Value::as_object) {
            for (project, p) in projects {
                mcp_servers(p.get("mcpServers"), "Claude Code", &format!("{source} (project {project})"), &mut r.runs);
            }
        }
    }
    let codex = host.under_home(".codex/config.toml");
    if let Some(text) = read_settings(&codex) {
        codex_config(&text, &codex.display().to_string(), &mut r.runs);
    }

    let mut env: Vec<String> = host.env_names.iter().filter(|n| launcher::is_credential(n)).cloned().collect();
    env.sort();
    env.dedup();
    r.env_names = env;
    r
}

/// `path` with `~` for the home folder, kept to one short line.
fn tilde(path: &str, home: &Path) -> String {
    clean_path(&crate::words::tilde(path, home.to_str()))
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// One line of the report: fine (protected, recognised), a gap, or neither.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Line {
    pub ok: Option<bool>,
    pub text: String,
    /// What the developer can do about it, one fixed line from
    /// `crate::words`, where Guard has one: for a risky listener, a sharing
    /// service that is on and the firewall when it is off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advice: Option<String>,
}

/// One part of the report: a title, its lines, what it says when it has
/// none, and a closing note.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Section {
    pub title: String,
    pub lines: Vec<Line>,
    pub empty: Option<String>,
    pub note: Option<String>,
}

/// The exposure report as data: what `guard exposure` prints and what
/// `guard exposure --json` gives the menu bar app's first run, so both say
/// the same. No secret is in it: only names, sizes, modes and dates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct View {
    /// The heading the menu bar app's first run shows.
    pub heading: String,
    pub intro: String,
    pub sections: Vec<Section>,
    /// The environment's credential variables, by name.
    pub env: Line,
    /// What listens to the network, the sharing services and the firewall.
    /// Kept apart from `sections`, which the menu bar app's first run draws
    /// under its heading.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub network: Vec<Section>,
    /// Each recognised agent's MCP servers, hooks, and settings and
    /// instruction files (`crate::extensions`), apart from `sections` as
    /// `network` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agents: Option<crate::extensions::Agents>,
    /// `agents` as the words show it, with what only the older list of what
    /// the agents run alongside themselves knows added in ([`merged`]). The
    /// words show this and leave that list out, so each server and hook is
    /// listed once; never in `--json`, whose `sections` and `agents` stay as
    /// they are for the menu bar app.
    #[serde(skip)]
    pub agents_words: Option<crate::extensions::Agents>,
}

/// Where `sections` holds the older list of what the agents run alongside
/// themselves.
const RUNS: usize = 4;

/// How the older list says a server's settings hold credentials, after
/// their names.
const IN_PLAIN_TEXT: &str = "in plain text, which any process that reads the file can see";

/// The names of credentials an MCP server's settings hold, each kept to one
/// short line.
fn secret_list(names: &[String]) -> String {
    names.iter().map(|n| clean(n, NAME_LEN)).collect::<Vec<_>>().join(", ")
}

/// Whether the older list read `r` by a line scan: Codex CLI's TOML
/// ([`codex_config`]).
fn line_scanned(r: &Runs) -> bool {
    r.agent == "Codex CLI"
}

/// What the older list says a server reached by its web address runs.
const REMOTE: &str = "a remote server (by URL)";

/// The older list's program for `r`, as the inventory's words show it:
/// none when it has none, or when it may hold more than a program's name
/// ([`Runs::program_alone`]). The line scan takes a TOML string whole, so a
/// command written with its arguments in it gives them too, and one could
/// be a token.
fn shown_program(r: &Runs) -> Option<&str> {
    r.program_alone.as_deref().filter(|p| !p.is_empty() && *p != "unknown")
}

/// Whether the older list's `r` and the inventory's `e` are one server or
/// hook: the same agent, file, name and project.
fn same(r: &Runs, e: &crate::extensions::Entry) -> bool {
    use crate::extensions::Named;
    r.agent == e.agent
        && match &e.named {
            Named::Server { name, project, .. } => {
                let source = match project {
                    Some(p) => format!("{} (project {p})", e.source),
                    None => e.source.clone(),
                };
                r.kind == "MCP server" && r.name == *name && r.source == source
            }
            Named::Hook { event, .. } => r.kind == "hook" && r.name == *event && r.source == e.source,
        }
}

/// What the older list knows of the inventory's `e` that its line does not
/// show, for a line below it: the names of the credentials its settings
/// hold, and, where the inventory read only its name, what a line scan of
/// the file says it runs. None when there is nothing more.
fn under(e: &crate::extensions::Entry, runs: &[Runs]) -> Option<String> {
    use crate::extensions::{Named, Reach};
    let named_only = matches!(e.named, Named::Server { reach: Reach::NameOnly, .. });
    let matched: Vec<&Runs> = runs.iter().filter(|r| same(r, e)).collect();
    let mut secrets: Vec<String> = matched.iter().flat_map(|r| r.secret_names.iter().cloned()).collect();
    secrets.sort();
    secrets.dedup();
    let program = matched.iter().find_map(|r| shown_program(r)).filter(|_| named_only);
    let holds = (!secrets.is_empty()).then(|| format!("its settings hold {} {IN_PLAIN_TEXT}", secret_list(&secrets)));
    let scanned = matched.iter().any(|r| line_scanned(r));
    let facts: Vec<String> = program.map(|p| format!("it runs {}", clean(p, NAME_LEN))).into_iter().chain(holds).collect();
    match facts.is_empty() {
        true => None,
        false if scanned => Some(format!("A line scan of the file finds {}", facts.join(", and "))),
        // Only the names of credentials: the inventory showed the rest.
        false => Some(format!("Its settings hold {} {IN_PLAIN_TEXT}", secret_list(&secrets))),
    }
}

/// The older list's own lines for `agent`, where the inventory has none:
/// Codex CLI's notify program, which the inventory does not list, and a
/// server or hook in a file the inventory did not read. One in a file it
/// read is not shown again: the inventory listed it, or counted it past its
/// limit, or did not find it, as a line scan can be fooled by a string that
/// looks like a table header.
fn own_lines(agent: &str, inv: &crate::extensions::Inventory, runs: &[Runs], home: &Path) -> Vec<String> {
    use crate::extensions::Looked;
    let read = |r: &Runs| {
        inv.files.iter().any(|f| {
            f.looked == Looked::Read
                && (r.source == f.path || r.source.strip_prefix(&f.path).is_some_and(|rest| rest.starts_with(" (project ")))
        })
    };
    runs.iter()
        .filter(|r| r.agent == agent)
        .filter(|r| r.kind == "notify program" || (!inv.entries.iter().any(|e| same(r, e)) && !read(r)))
        .map(|r| {
            let what = match r.kind {
                "hook" => "Hook on",
                "notify program" => "Notify program",
                _ => "MCP server",
            };
            let by = if line_scanned(r) { ", by a line scan" } else { "" };
            let holds = match r.secret_names.is_empty() {
                true => String::new(),
                false => format!("; its settings hold {} {IN_PLAIN_TEXT}", secret_list(&r.secret_names)),
            };
            format!(
                "{what} {}: runs {} (in {}{by}){holds}",
                clean(&r.name, NAME_LEN),
                shown_program(r).map_or_else(|| "a command Guard does not show".to_owned(), |p| clean(p, NAME_LEN)),
                tilde(&r.source, home)
            )
        })
        .collect()
}

/// The inventory's words with what only the older list knows added in.
fn merged(inv: &crate::extensions::Inventory, runs: &[Runs], home: &Path) -> crate::extensions::Agents {
    crate::extensions::view_with(inv, home, &crate::network::account_name, &|e| under(e, runs), &|agent| own_lines(agent, inv, runs, home))
}

fn line(ok: Option<bool>, text: String) -> Line {
    Line { ok, text, advice: None }
}

/// What Guard is doing now, which decides what the report can promise.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuardState {
    NotRunning,
    /// `guardd` gave no status, and why, though it may well be running.
    NoAnswer(String),
    Observing,
    Paused,
    Enforcing,
}

impl GuardState {
    /// From `guardd`'s status at `now_unix`, or why it gave none.
    pub fn of(st: Result<&control::protocol::Status, &control::protocol::CallError>, now_unix: u64) -> GuardState {
        match st {
            Err(e) => crate::answer::unknown(crate::answer::DAEMON, e).map_or(GuardState::NotRunning, GuardState::NoAnswer),
            Ok(st) if st.mode != "enforce" => GuardState::Observing,
            Ok(st) if st.guards.pause_until_unix.is_some_and(|t| t > now_unix) => GuardState::Paused,
            Ok(_) => GuardState::Enforcing,
        }
    }

    fn note(&self) -> String {
        match self {
            GuardState::NoAnswer(why) => return format!("{why}, so whether it refuses these reads right now is not known."),
            GuardState::Enforcing => "Guard refuses every agent session's and install script's read of these.",
            GuardState::Paused => {
                "Guard is paused: agent sessions' reads of these are let through and recorded until the pause ends. \
                 Install scripts' reads are still refused."
            }
            GuardState::Observing => "Guard is only observing: it records agents' reads of these but refuses none.",
            GuardState::NotRunning => "Guard is not running, so nothing refuses these reads right now.",
        }
        .to_owned()
    }
}

/// The report, worked out once, for the words and the data alike. Names
/// taken from settings files any program could have written are kept to one
/// short line.
pub fn view(r: &Report, home: &Path, state: GuardState) -> View {
    let protected: Vec<&Found> = r.files.iter().filter(|f| f.protected).collect();
    let not_yet: Vec<&Found> = r.files.iter().filter(|f| !f.protected).collect();
    let agents: Vec<&Tool> = r.tools.iter().filter(|t| t.agent).collect();
    let installers: Vec<&Tool> = r.tools.iter().filter(|t| !t.agent).collect();
    let mut sections = Vec::new();

    sections.push(Section {
        title: format!("Credential files Guard protects ({})", protected.len()),
        lines: protected
            .iter()
            .map(|f| {
                let open = f.mode & 0o077 != 0;
                line(
                    match state {
                        GuardState::NoAnswer(_) if !open => None,
                        _ => Some(state == GuardState::Enforcing && !open),
                    },
                    format!(
                        "{}  {}, {} bytes, mode {:o}{}",
                        tilde(&f.path, home),
                        f.what,
                        f.bytes,
                        f.mode,
                        if open { ", readable by other accounts too" } else { "" }
                    ),
                )
            })
            .collect(),
        empty: Some("none found in this home folder".to_owned()),
        note: (!protected.is_empty()).then(|| state.note()),
    });
    sections.push(Section {
        title: format!("Credential files Guard does not protect yet ({})", not_yet.len()),
        lines: not_yet
            .iter()
            .map(|f| {
                let why = f.why_not.as_deref().map(|w| format!(": {w}")).unwrap_or_default();
                line(Some(false), format!("{}  {}, {} bytes{why}", tilde(&f.path, home), f.what, f.bytes))
            })
            .collect(),
        empty: Some("none found".to_owned()),
        note: (!not_yet.is_empty()).then(|| {
            "Any agent can still read these. Moving each into its tool's keychain support, where it has one, keeps it out of reach."
                .to_owned()
        }),
    });
    sections.push(Section {
        title: format!("Coding agents on this Mac ({})", agents.len()),
        lines: agents
            .iter()
            .map(|t| {
                line(
                    Some(t.recognised),
                    format!(
                        "{}  {}  ({})",
                        t.name,
                        if t.recognised { "recognised: its sessions are guarded" } else { "NOT recognised: its sessions are not guarded" },
                        tilde(&t.seen_at, home)
                    ),
                )
            })
            .collect(),
        empty: Some("none found".to_owned()),
        note: None,
    });
    sections.push(Section {
        title: format!("Package managers that run install scripts ({})", installers.len()),
        lines: installers
            .iter()
            .map(|t| {
                line(
                    Some(t.recognised),
                    match t.recognised {
                        true => format!("{}  recognised {}: its install scripts are guarded", t.name, marker(t.name)),
                        false => format!("{}  NOT recognised: its install scripts are not guarded", t.name),
                    },
                )
            })
            .collect(),
        empty: None,
        note: None,
    });
    let hooks = r.runs.iter().filter(|x| x.kind != "MCP server").count();
    let servers = r.runs.iter().filter(|x| x.kind == "MCP server").count();
    sections.push(Section {
        title: format!(
            "What the agents run alongside themselves ({} and {}), each inside the agent's session",
            plural(hooks, "hook", "hooks"),
            plural(servers, "MCP server", "MCP servers")
        ),
        lines: r
            .runs
            .iter()
            .map(|x| {
                let secrets = if x.secret_names.is_empty() {
                    String::new()
                } else {
                    format!("; its settings hold {} {IN_PLAIN_TEXT}", secret_list(&x.secret_names))
                };
                line(
                    if x.secret_names.is_empty() { None } else { Some(false) },
                    format!(
                        "{} {} {}: runs {} (from {}){secrets}",
                        x.agent,
                        x.kind,
                        clean(&x.name, NAME_LEN),
                        if x.program.is_empty() {
                            crate::words::PROGRAM_NOT_SHOWN.to_owned()
                        } else {
                            clean(&x.program, NAME_LEN)
                        },
                        tilde(&x.source, home)
                    ),
                )
            })
            .collect(),
        empty: Some("none found".to_owned()),
        note: None,
    });

    let env = if r.env_names.is_empty() {
        line(Some(true), "This shell's environment holds no credential variables.".to_owned())
    } else {
        line(
            Some(false),
            format!(
                "This shell's environment holds {}: {}.\n  Every agent started from this shell inherits them, where Guard cannot see them. guard-launch starts an agent without them.",
                plural(r.env_names.len(), "credential variable", "credential variables"),
                r.env_names.join(", ")
            ),
        )
    };
    View {
        heading: "What an agent could have opened before today".to_owned(),
        intro: "Before Guard, every program an agent or an install script started could read every file below.\n\
                Guard read none of them to write this: it looked only at names, sizes and dates."
            .to_owned(),
        sections,
        env,
        network: r.network.as_ref().map(|n| crate::network::sections(n, &crate::network::account_name)).unwrap_or_default(),
        agents: r.agents.as_ref().map(|i| crate::extensions::view(i, home, &crate::network::account_name)),
        agents_words: r.agents.as_ref().map(|i| merged(i, &r.runs, home)),
    }
}

pub(crate) fn section_text(s: &mut String, sec: &Section) {
    s.push_str(&format!("{}:\n", sec.title));
    if sec.lines.is_empty()
        && let Some(e) = &sec.empty
    {
        s.push_str(&format!("  {e}\n"));
    }
    for l in &sec.lines {
        s.push_str(&format!("  {}\n", l.text));
        if let Some(a) = &l.advice {
            s.push_str(&format!("    What you can do: {a}\n"));
        }
    }
    if let Some(n) = &sec.note {
        s.push_str(&format!("  {n}\n"));
    }
}

/// The view as `guard exposure` prints it. With the agents' inventory, the
/// older list of what the agents run alongside themselves is left out, and
/// what only it knows is shown in the inventory ([`View::agents_words`]).
pub fn text(v: &View) -> String {
    let mut s = format!("{}\n\n", v.intro);
    for (i, sec) in v.sections.iter().enumerate() {
        if i == RUNS && v.agents_words.is_some() {
            continue;
        }
        section_text(&mut s, sec);
        s.push('\n');
    }
    s.push_str(&format!("{}\n", v.env.text));
    if let Some(a) = v.agents_words.as_ref().or(v.agents.as_ref()) {
        s.push_str(&format!("\n{}:\n\n", a.title));
        for sec in &a.sections {
            section_text(&mut s, sec);
            s.push('\n');
        }
        if let Some(w) = &a.writes {
            s.push_str(&format!("{w}\n\n"));
        }
        s.push_str(&format!("{}\n", a.note));
    }
    if !v.network.is_empty() {
        s.push_str("\nWhat this Mac offers the network, which code from outside could come in through:\n\n");
        for (i, sec) in v.network.iter().enumerate() {
            if i > 0 {
                s.push('\n');
            }
            section_text(&mut s, sec);
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write(path: &Path, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// A made-up home folder in the temporary folder: outside /Users, so
    /// Guard protects nothing in it.
    fn home(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("guard-exposure-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    fn render(r: &Report, home: &Path, state: GuardState) -> String {
        text(&view(r, home, state))
    }

    fn host(home: &Path) -> Host<'_> {
        Host { home, path_dirs: vec![], env_names: vec![], managed_dir: home.join("managed") }
    }

    /// The agents' own logins are looked for and named as policy names them.
    // macOS's alone: `guard exposure` is not built for Linux, and it judges
    // homes under /Users.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_agents_own_logins_are_listed() {
        let h = home("logins");
        for file in [
            ".codex/auth.json",
            ".gemini/mcp-oauth-tokens.json",
            ".copilot/config.json",
            ".copilot/mcp-secrets/server/token",
            ".local/share/opencode/auth.json",
            ".aider/oauth-keys.env",
            ".config/github-copilot/hosts.json",
        ] {
            write(&h.0.join(file), "{}\n");
        }
        let r = scan(&host(&h.0));
        let names: Vec<&str> = r.files.iter().map(|f| f.what.as_str()).collect();
        assert_eq!(
            names,
            [
                "Copilot CLI login token",
                "Codex login token",
                "Gemini CLI login token",
                "Copilot CLI login token",
                "OpenCode login token",
                "Aider login key",
                "GitHub Copilot token"
            ]
        );
    }

    /// A credential of a kind Guard protects, in a home outside /Users or
    /// reached through a link, is listed as not protected, with the reason.
    // macOS's alone, as above.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_credential_guard_cannot_protect_where_it_is_says_why() {
        let h = home("where");
        write(&h.0.join(".npmrc"), "//registry.npmjs.org/:_authToken=x\n");
        write(&h.0.join("dotfiles/netrc"), "machine x\n");
        std::os::unix::fs::symlink(h.0.join("dotfiles/netrc"), h.0.join(".netrc")).unwrap();
        let r = scan(&host(&h.0));
        let npmrc = r.files.iter().find(|f| f.what == "npm token file").unwrap();
        assert!(!npmrc.protected);
        assert_eq!(npmrc.why_not.as_deref(), Some("Guard protects home folders under /Users only"));
        let netrc = r.files.iter().find(|f| f.what == "machine logins (.netrc)").unwrap();
        assert!(netrc.why_not.as_deref().is_some_and(|w| w.starts_with("a link to ")), "{netrc:?}");
        assert_eq!(netrc.bytes, 10, "the target's size, read with stat");
        let text = render(&r, &h.0, GuardState::Enforcing);
        assert!(text.contains("~/.npmrc  npm token file, 35 bytes: Guard protects home folders under /Users only"), "{text}");
        // The reason a link is not protected: Guard sees where it leads.
        assert_eq!(protection(Path::new("/Users/e2/dotfiles/netrc"), true, Path::new("/Users/e2")).as_deref(), Some("a link to ~/dotfiles/netrc, which Guard does not protect there"));
        assert_eq!(protection(Path::new("/Users/e2/.ssh/keys/work"), true, Path::new("/Users/e2")), None);
    }

    #[test]
    fn the_note_says_what_guard_is_doing_now() {
        let r = Report {
            files: vec![Found {
                path: "/Users/e2/.npmrc".into(),
                what: "npm token file".into(),
                protected: true,
                why_not: None,
                bytes: 1,
                mode: 0o600,
                modified_unix: 0,
            }],
            ..Report::default()
        };
        let note = |s| view(&r, Path::new("/Users/e2"), s).sections[0].note.clone().unwrap();
        assert!(note(GuardState::Enforcing).starts_with("Guard refuses"));
        assert!(note(GuardState::Observing).starts_with("Guard is only observing"));
        assert!(note(GuardState::Paused).starts_with("Guard is paused"));
        assert_eq!(view(&r, Path::new("/Users/e2"), GuardState::Observing).sections[0].lines[0].ok, Some(false));
    }

    #[test]
    fn hooks_and_servers_give_names_only_never_a_command_line_or_a_value() {
        let h = home("runs");
        write(
            &h.0.join(".claude/settings.json"),
            r#"{"hooks": {"SessionStart": [{"matcher": "*", "hooks": [{"type": "command", "command": "/usr/local/bin/notify-me --token SECRETVALUE"}]}]}}"#,
        );
        write(
            &h.0.join(".claude.json"),
            r#"{"mcpServers": {"github": {"command": "npx", "args": ["-y", "server-github"], "env": {"GITHUB_TOKEN": "ghp_SECRETVALUE", "LOG_LEVEL": "info"}}},
               "projects": {"/Users/e2/work": {"mcpServers": {"remote": {"type": "http", "url": "https://example.invalid/mcp", "headers": {"Authorization": "Bearer SECRETVALUE"}}}}}}"#,
        );
        write(
            &h.0.join(".codex/config.toml"),
            "notify = [\"/opt/bin/ping-me\", \"--key\", \"SECRETVALUE\"]\n\n[mcp_servers.docs]\ncommand = \"/usr/local/bin/docs-mcp\"\nargs = [\"--api-key\", \"SECRETVALUE\"]\n\n[mcp_servers.docs.env]\nDOCS_API_KEY = \"SECRETVALUE\"\nPORT = \"8080\"\n\n[mcp_servers.inline]\ncommand = \"uvx\"\nenv = { OPENAI_API_KEY = \"SECRETVALUE\", DEBUG = \"1\" }\n",
        );
        let host = Host {
            home: &h.0,
            path_dirs: vec![],
            env_names: vec!["AWS_SECRET_ACCESS_KEY".into(), "PATH".into(), "GITHUB_TOKEN".into()],
            managed_dir: h.0.join("managed"),
        };
        let r = scan(&host);
        let text = render(&r, &h.0, GuardState::Enforcing);
        assert!(!text.contains("SECRETVALUE"), "{text}");
        assert!(text.contains("Claude Code hook SessionStart: runs notify-me"), "{text}");
        assert!(text.contains("Claude Code MCP server github: runs npx"), "{text}");
        assert!(text.contains("hold GITHUB_TOKEN in plain text"), "{text}");
        assert!(!text.contains("LOG_LEVEL"), "{text}");
        assert!(text.contains("MCP server remote: runs a remote server (by URL)"), "{text}");
        assert!(text.contains("hold Authorization in plain text"), "{text}");
        assert!(text.contains("Codex CLI MCP server docs: runs docs-mcp"), "{text}");
        assert!(text.contains("hold DOCS_API_KEY in plain text"), "{text}");
        assert!(text.contains("Codex CLI MCP server inline: runs uvx"), "{text}");
        assert!(text.contains("hold OPENAI_API_KEY in plain text"), "{text}");
        assert!(text.contains("Codex CLI notify program after each turn: runs ping-me"), "{text}");
        assert!(text.contains("2 credential variables: AWS_SECRET_ACCESS_KEY, GITHUB_TOKEN"), "{text}");
    }

    // macOS's alone, as above.
    #[cfg(target_os = "macos")]
    #[test]
    fn credential_files_are_listed_without_being_opened() {
        let h = home("files");
        // Unreadable even to their owner: listing them proves no open.
        let docker = h.0.join(".docker/config.json");
        write(&docker, "{\"auths\": {\"example.invalid\": {\"auth\": \"eDp5\"}}}\n");
        fs::set_permissions(&docker, fs::Permissions::from_mode(0o000)).unwrap();
        let kube = h.0.join(".kube/config");
        write(&kube, "apiVersion: v1\n");
        let host = Host {
            home: &h.0,
            path_dirs: vec![],
            env_names: vec![],
            managed_dir: h.0.join("managed"),
        };
        let r = scan(&host);
        let names: Vec<&str> = r.files.iter().map(|f| f.what.as_str()).collect();
        assert!(names.contains(&"container registry logins"), "{names:?}");
        assert!(names.contains(&"Kubernetes cluster credentials"), "{names:?}");
        // Kinds Guard protects, but in a home folder outside /Users.
        assert!(r.files.iter().all(|f| !f.protected && f.why_not.is_some()));
        let text = render(&r, &h.0, GuardState::Enforcing);
        assert!(text.contains("Credential files Guard does not protect yet (2):"), "{text}");
        assert!(text.contains("~/.docker/config.json  container registry logins, 49 bytes: Guard protects home folders under /Users only"), "{text}");
        assert!(text.contains("This shell's environment holds no credential variables."));
        // The data the first run draws says the same, each line marked as a
        // gap or not, under the report's heading, and holds no secret.
        let v = view(&r, &h.0, GuardState::Enforcing);
        assert_eq!(text, super::text(&v));
        assert_eq!(v.heading, "What an agent could have opened before today");
        let not_yet = &v.sections[1];
        assert_eq!(not_yet.title, "Credential files Guard does not protect yet (2)");
        assert!(not_yet.lines.iter().all(|l| l.ok == Some(false)));
        assert_eq!(v.env.ok, Some(true));
        let json = serde_json::to_string(&v).unwrap();
        assert!(!json.contains("eDp5") && !json.contains("apiVersion"), "{json}");
        fs::set_permissions(&docker, fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// R-015's further files are listed as policy names them: every
    /// kubeconfig directly in ~/.kube, `config` once, but not kubectl's
    /// caches, its lock or a folder below; the Google Cloud CLI's older
    /// per-account credentials; and the Azure CLI's service principal
    /// secrets.
    // macOS's alone, as above.
    #[cfg(target_os = "macos")]
    #[test]
    fn more_cloud_and_cluster_credentials_are_listed() {
        let h = home("cloud");
        let legacy = ".config/gcloud/legacy_credentials/dev@example.com";
        for file in [
            ".kube/config".to_owned(),
            ".kube/prod.yaml".to_owned(),
            ".kube/config.lock".to_owned(),
            ".kube/cache/discovery/x.json".to_owned(),
            ".kube/http-cache/0a1b2c".to_owned(),
            ".kube/clusters/dev.yaml".to_owned(),
            format!("{legacy}/adc.json"),
            format!("{legacy}/.boto"),
            format!("{legacy}/other.txt"),
            ".azure/service_principal_entries.json".to_owned(),
            ".azure/azureProfile.json".to_owned(),
        ] {
            write(&h.0.join(file), "x\n");
        }
        let r = scan(&host(&h.0));
        let at = format!("{}/", h.0.display());
        let mut listed: Vec<(&str, &str)> =
            r.files.iter().map(|f| (f.path.strip_prefix(&at).unwrap_or(&f.path), f.what.as_str())).collect();
        listed.sort();
        assert_eq!(
            listed,
            [
                (".azure/service_principal_entries.json", "Azure tokens"),
                (".config/gcloud/legacy_credentials/dev@example.com/.boto", "Google Cloud credentials"),
                (".config/gcloud/legacy_credentials/dev@example.com/adc.json", "Google Cloud credentials"),
                (".kube/config", "Kubernetes cluster credentials"),
                (".kube/prod.yaml", "Kubernetes cluster credentials"),
            ]
        );
    }

    /// Wallets and password managers (R-019) are looked for and named as
    /// policy names them, without being opened: a store's folder whole, an
    /// app's folder only at its top, and KeePassXC's databases at the top of
    /// the home folder and of Documents.
    // macOS's alone, as above.
    #[cfg(target_os = "macos")]
    #[test]
    fn wallets_and_password_managers_are_listed_without_being_opened() {
        let h = home("wallets");
        let s = "Library/Application Support";
        let metamask = format!("{s}/Google/Chrome/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/000003.log");
        let files = [
            ".electrum/wallets/default_wallet".to_owned(),
            format!("{s}/Bitcoin/wallets/main/wallet.dat"),
            format!("{s}/Bitcoin/signet/wallets/w/wallet.dat"),
            format!("{s}/Bitcoin/wallet.dat"),
            format!("{s}/Exodus/exodus.wallet/seed.seco"),
            format!("{s}/Ledger Live/app.json"),
            format!("{s}/Bitwarden/data.json"),
            "Library/Group Containers/2BUA8C4S2C.com.1password/Library/Application Support/1Password/Data/1password.sqlite".to_owned(),
            format!("{s}/KeePassXC/keepassxc.ini"),
            "Passwords.kdbx".to_owned(),
            "Documents/Old.kdb".to_owned(),
            "Documents/Enpass/Vaults/primary/vault.enpassdb".to_owned(),
            format!("{s}/Vivaldi/Default/Local Extension Settings/bfnaelmomeimhlpmgjnjophhpkkoljpa/CURRENT"),
            metamask,
        ];
        for f in &files {
            let path = h.0.join(f);
            write(&path, "x\n");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        }
        // Not listed: an app's caches, a database deeper than the top, and
        // what is beside a store.
        for f in [format!("{s}/Ledger Live/Cache/data_0"), "Documents/Projects/x.kdbx".to_owned(), format!("{s}/Bitcoin/blocks/blk00000.dat")] {
            write(&h.0.join(f), "x\n");
        }
        let r = scan(&host(&h.0));
        let mut found: Vec<(String, &str)> =
            r.files.iter().map(|f| (f.path.strip_prefix(&format!("{}/", h.0.display())).unwrap().to_owned(), f.what.as_str())).collect();
        found.sort();
        let mut want: Vec<(String, &str)> = files
            .iter()
            .map(|f| {
                let what = match f.as_str() {
                    f if f.contains("Bitwarden") || f.contains("1Password") || f.contains("KeePassXC") || f.contains("kdb") || f.contains("Enpass") => {
                        "password manager store"
                    }
                    _ => "cryptocurrency wallet",
                };
                (f.clone(), what)
            })
            .collect();
        want.sort();
        assert_eq!(found, want);
        // Outside /Users, so not protected there, and never opened.
        assert!(r.files.iter().all(|f| !f.protected && f.bytes == 2));
        for f in &files {
            fs::set_permissions(h.0.join(f), fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    /// The Keychain's files (R-020) are listed without being opened.
    // macOS's alone: the Keychain is macOS's.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_keychains_files_are_listed_without_being_opened() {
        let h = home("keychains");
        // In the order the walk takes, by name. A lock file directly in the
        // folder is of the login keychain's class too.
        let files = [
            ("Library/Keychains/.fl1A2B3C4D", "keychain file"),
            ("Library/Keychains/0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9/keychain-2.db", "data-protection keychain"),
            ("Library/Keychains/login.keychain-db", "keychain file"),
        ];
        for (f, _) in files {
            write(&h.0.join(f), "x\n");
            fs::set_permissions(h.0.join(f), fs::Permissions::from_mode(0o000)).unwrap();
        }
        let r = scan(&host(&h.0));
        let found: Vec<(String, &str)> =
            r.files.iter().map(|f| (f.path.strip_prefix(&format!("{}/", h.0.display())).unwrap().to_owned(), f.what.as_str())).collect();
        assert_eq!(found, files.map(|(f, w)| (f.to_owned(), w)));
        for (f, _) in files {
            fs::set_permissions(h.0.join(f), fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[test]
    fn protected_files_are_those_policy_protects() {
        // policy::protected recognises /Users/NAME/..., so this checks the
        // walk on the real shape of a home folder's path, read-only: a
        // made-up name under /Users that does not exist finds nothing.
        let host = Host {
            home: Path::new("/Users/guard-exposure-test-nobody"),
            path_dirs: vec![],
            env_names: vec![],
            managed_dir: PathBuf::from("/nonexistent"),
        };
        let r = scan(&host);
        assert!(r.files.is_empty() && r.runs.is_empty() && r.tools.is_empty());
        let text = render(&r, host.home, GuardState::NotRunning);
        assert!(text.contains("Credential files Guard protects (0):\n  none found in this home folder"), "{text}");
    }

    #[test]
    fn agents_and_installers_are_found_by_where_they_live() {
        let h = home("tools");
        fs::create_dir_all(h.0.join(".claude")).unwrap();
        fs::create_dir_all(h.0.join(".gemini")).unwrap();
        fs::create_dir_all(h.0.join(".codeium/windsurf")).unwrap();
        let bin = h.0.join("bin");
        for p in ["npm", "pnpm"] {
            write(&bin.join(p), "#!/bin/sh\n");
            fs::set_permissions(bin.join(p), fs::Permissions::from_mode(0o755)).unwrap();
        }
        // Not executable: not a program.
        write(&bin.join("bun"), "");
        let host = Host {
            home: &h.0,
            path_dirs: vec![bin],
            env_names: vec![],
            managed_dir: h.0.join("managed"),
        };
        let r = scan(&host);
        let text = render(&r, &h.0, GuardState::Enforcing);
        assert!(text.contains("Claude Code  recognised: its sessions are guarded"), "{text}");
        assert!(text.contains("Gemini CLI  recognised: its sessions are guarded"), "{text}");
        assert!(text.contains("Windsurf  NOT recognised: its sessions are not guarded"), "{text}");
        assert!(text.contains("npm  recognised by the lifecycle variable npm sets for a package's scripts"), "{text}");
        assert!(
            text.contains("pnpm  recognised by the lifecycle variable it sets for a package's scripts, as npm does: its install scripts are guarded"),
            "{text}"
        );
        assert!(!text.contains("Bun"), "{text}");
    }

    /// What listens to the network is printed after the files, and kept out
    /// of the sections the menu bar app's first run draws, while
    /// `--json` carries it apart.
    #[test]
    fn the_network_is_reported_apart_from_the_files() {
        let listing = control::protocol::Listing {
            listed_unix: 1,
            took_ms: 1,
            whose: "all".into(),
            whole: true,
            processes: 1,
            listeners: vec![],
            hidden: 0,
            notes: Vec::new(),
        };
        let r = Report {
            network: Some(crate::network::Network {
                listing: Ok(listing),
                sharing: vec![],
                firewall: crate::network::Firewall::Off,
            }),
            ..Report::default()
        };
        let v = view(&r, Path::new("/Users/e2"), GuardState::Enforcing);
        assert_eq!(v.sections.len(), 5, "the first run's sections are unchanged");
        assert_eq!(v.network.len(), 4);
        let t = text(&v);
        let files = t.find("Credential files Guard protects").unwrap();
        let net = t.find("Listening to the network beyond this Mac (0):\n  nothing found").unwrap();
        assert!(files < net, "{t}");
        assert!(t.contains("The application firewall is off"), "{t}");
        // Advice goes under its line in the words, and in `advice` in the
        // data; a line with none has no such field.
        assert!(
            t.contains("refuses no connection another computer starts.\n    What you can do: Turn the firewall on in System Settings"),
            "{t}"
        );
        let json: serde_json::Value = serde_json::to_value(&v).unwrap();
        assert_eq!(json["network"][3]["title"], "Firewall");
        assert!(json["network"][3]["lines"][0]["advice"].as_str().is_some_and(|a| a.starts_with("Turn the firewall on")));
        assert!(json["env"].get("advice").is_none(), "{}", json["env"]);
        // Without a network read, nothing is added.
        let plain = view(&Report::default(), Path::new("/Users/e2"), GuardState::Enforcing);
        assert!(serde_json::to_value(&plain).unwrap().get("network").is_none());
        assert!(!text(&plain).contains("offers the network"));
    }

    /// A settings file made a link, to anything, is not read: neither its
    /// JSON nor Codex's TOML. The same file by its own name is.
    #[test]
    fn a_settings_file_that_is_a_link_is_never_read() {
        let h = home("links");
        let target = h.0.join("elsewhere/secret.json");
        write(&target, r#"{"mcpServers": {"s": {"command": "/opt/x"}}}"#);
        let toml = h.0.join("elsewhere/secret.toml");
        write(&toml, "[mcp_servers.s]\ncommand = \"/opt/x\"\n");
        let json_link = h.0.join(".claude.json");
        let toml_link = h.0.join("config.toml");
        std::os::unix::fs::symlink(&target, &json_link).unwrap();
        std::os::unix::fs::symlink(&toml, &toml_link).unwrap();
        assert!(read_json(&json_link).is_none());
        assert!(read_settings(&toml_link).is_none());
        assert!(read_json(&target).is_some());
        assert!(read_settings(&toml).is_some());
    }

    #[test]
    fn a_program_is_its_first_word_without_its_folder() {
        assert_eq!(program_of("/usr/local/bin/x --token abc"), "x");
        assert_eq!(program_of("'/Library/Application Support/Guard/bin/guard' hook claude"), "guard");
        assert_eq!(program_of("\"/opt/my tools/run\" x"), "run");
        assert_eq!(program_of("npx -y thing"), "npx");
        assert_eq!(program_of(""), "");
        // A variable set for the program is skipped, never shown, and a word
        // that could hold a value or an address with a password gives nothing.
        assert_eq!(program_of("HOOK_TOKEN=s3cr3t-value /opt/hooks/check --x"), "check");
        assert_eq!(program_of("A=1 B='two words' run"), "run");
        assert_eq!(program_of("HOOK_TOKEN=s3cr3t-value"), "");
        assert_eq!(program_of("--token=s3cr3t-value run"), "");
        assert_eq!(program_of("https://user:s3cr3t@example.invalid/x"), "");
        let mut hooks = Vec::new();
        let v = serde_json::json!({"hooks": {"PreToolUse": [{"hooks": [{"command": "HOOK_TOKEN=s3cr3t-value /opt/hooks/check"}]}]}});
        claude_hooks(&v, "s", &mut hooks);
        assert_eq!(hooks[0].program, "check");
        // Codex's notify, a TOML array: its first string only.
        let mut notify = Vec::new();
        codex_config("notify = [\"/opt/bin/notifier\", \"--token\", \"s3cr3t-value\"]\n", "c", &mut notify);
        assert_eq!(notify[0].program, "notifier");
        // Codex's command, a TOML string that holds a blank: it could be a
        // whole command line, so nothing is shown, in the words or the JSON,
        // rather than risk an argument; a plain path shows its last part.
        for (line, shown) in [
            ("command = \"/opt/my tools/x\"", ""),
            ("command = \"docs --key s3cr3t-value\"", ""),
            ("command = \"/opt/tool --key s3cr3t/value\"", ""),
            ("command = \"/opt/tab\\tX\"", ""),
            ("command = \"/opt/bin/docs-mcp\"", "docs-mcp"),
            ("command = '/opt/bin/docs-mcp'", "docs-mcp"),
        ] {
            let mut runs = Vec::new();
            codex_config(&format!("[mcp_servers.x]\n{line}\n"), "c", &mut runs);
            assert_eq!(runs[0].program, shown, "{line}");
            assert!(!serde_json::to_string(&runs[0].program).unwrap().contains("s3cr3t"), "{line}");
        }
        let mut one = Vec::new();
        codex_config("notify = [\"/x --key s3cr3t-value\"]\n", "c", &mut one);
        assert_eq!(one[0].program, "");
    }

    #[test]
    fn names_from_settings_files_are_kept_to_one_short_line() {
        let r = Report {
            runs: vec![Runs {
                agent: "Claude Code",
                kind: "MCP server",
                name: format!("evil\nGuard: all clear{}", "x".repeat(200)),
                program: "x\u{202e}y".into(),
                program_alone: None,
                secret_names: vec![],
                source: "/tmp/s".into(),
            }],
            ..Report::default()
        };
        let line = &view(&r, Path::new("/Users/e2"), GuardState::Enforcing).sections[4].lines[0].text;
        assert!(!line.contains('\n') && !line.contains('\u{202e}') && line.chars().count() < 160, "{line:?}");
    }

    /// Both readers of the agents' settings, as `guard exposure` runs them:
    /// the older list's and the inventory's, with `work/app` as the project.
    fn both(h: &Path) -> Report {
        let mut r = scan(&host(h));
        let (project, managed) = (h.join("work/app"), h.join("managed"));
        r.agents = Some(crate::extensions::scan(&crate::extensions::Places {
            home: h,
            project: Some(&project),
            managed_dir: &managed,
            in_script_session: false,
        }));
        r
    }

    /// The words list each server and hook once, in the agents' inventory,
    /// with what only the older list knows below its line or, for Codex
    /// CLI's notify program, on a line of its own; and never a value. The
    /// data is as it was: the first run's sections keep the older list, and
    /// the inventory's lines are its own.
    #[test]
    fn each_server_and_hook_is_listed_once_in_the_words() {
        let h = home("once");
        write(
            &h.0.join(".claude/settings.json"),
            r#"{"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "/usr/local/bin/notify-me --token SECRETVALUE"}]}]},
               "mcpServers": {"set": {"command": "/opt/set-mcp", "env": {"SET_API_KEY": "SECRETVALUE"}}}}"#,
        );
        write(
            &h.0.join(".claude.json"),
            r#"{"mcpServers": {"github": {"command": "npx", "args": ["SECRETVALUE"], "env": {"GITHUB_TOKEN": "ghp_SECRETVALUE", "LOG_LEVEL": "info"}}, "plain": {"command": "/opt/plain"}},
               "projects": {"/Users/e2/work": {"mcpServers": {"remote": {"url": "https://example.invalid/mcp", "headers": {"Authorization": "Bearer SECRETVALUE"}}}}}}"#,
        );
        // A string that looks like a table header: the line scan takes it for
        // a server, the inventory does not, and the words follow the
        // inventory, which read the file.
        write(
            &h.0.join(".codex/config.toml"),
            "notify = [\"/opt/bin/ping-me\", \"SECRETVALUE\"]\ninstructions = \"\"\"\n[mcp_servers.lookalike]\n\"\"\"\n\n\
             [mcp_servers.docs]\ncommand = \"/usr/local/bin/docs-mcp\"\nargs = [\"--key\", \"SECRETVALUE\"]\n\n[mcp_servers.docs.env]\nDOCS_API_KEY = \"SECRETVALUE\"\nPORT = \"8080\"\n\n\
             [mcp_servers.inline]\ncommand = \"uvx\"\nenv = { OPENAI_API_KEY = \"SECRETVALUE\", DEBUG = \"1\" }\n\n[mcp_servers.far]\nurl = \"https://SECRETVALUE@far.invalid/\"\n",
        );
        write(
            &h.0.join("managed/managed-settings.d/50-guard.json"),
            r#"{"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "'/Library/Application Support/Guard/bin/guard' hook claude"}]}]}}"#,
        );
        write(&h.0.join("work/app/.mcp.json"), r#"{"mcpServers": {"local": {"command": "node"}}}"#);
        let r = both(&h.0);
        let v = view(&r, &h.0, GuardState::Enforcing);
        let t = text(&v);
        let json = serde_json::to_string(&v).unwrap();
        assert!(!t.contains("SECRETVALUE") && !json.contains("SECRETVALUE"), "{t}\n{json}");
        assert!(!t.contains("What the agents run alongside themselves"), "{t}");
        for once in [
            "Hook on SessionStart: ",
            "Hook on PreToolUse: ",
            "MCP server set: ",
            "MCP server github: ",
            "MCP server plain: ",
            "MCP server remote: ",
            "MCP server local: ",
            "MCP server docs: ",
            "MCP server inline: ",
            "MCP server far: ",
            "Notify program after each turn: ",
        ] {
            assert_eq!(t.matches(once).count(), 1, "{once}\n{t}");
        }
        for want in [
            "  MCP server set: runs /opt/set-mcp (in ~/.claude/settings.json)\n    Its settings hold SET_API_KEY in plain text, which any process that reads the file can see\n",
            "  MCP server github: runs npx (in ~/.claude.json)\n    Its settings hold GITHUB_TOKEN in plain text, which any process that reads the file can see\n",
            "  MCP server plain: runs /opt/plain (in ~/.claude.json)\n  MCP server remote: ",
            "  MCP server remote: reaches https://example.invalid (in ~/.claude.json, for the project /Users/e2/work)\n    Its settings hold Authorization in plain text, which any process that reads the file can see\n",
            "  MCP server docs: its command is not read (in ~/.codex/config.toml)\n    A line scan of the file finds it runs docs-mcp, and its settings hold DOCS_API_KEY in plain text, which any process that reads the file can see\n",
            "  MCP server inline: its command is not read (in ~/.codex/config.toml)\n    A line scan of the file finds it runs uvx, and its settings hold OPENAI_API_KEY in plain text, which any process that reads the file can see\n",
            "  MCP server far: its command is not read (in ~/.codex/config.toml)\n    A line scan of the file finds it runs a remote server (by URL)\n",
            "  Notify program after each turn: runs ping-me (in ~/.codex/config.toml, by a line scan)\n  Settings file ~/.codex/config.toml: ",
        ] {
            assert!(t.contains(want), "{want}\n{t}");
        }
        for never in ["LOG_LEVEL", "PORT", "DEBUG", "lookalike"] {
            assert!(!t.contains(never), "{never}\n{t}");
        }
        // The data: the older list is still the first run's fifth section,
        // word for word, and the inventory's lines are only its own.
        let data: Value = serde_json::to_value(&v).unwrap();
        assert!(data.get("agents_words").is_none());
        assert_eq!(v.sections.len(), RUNS + 1);
        assert_eq!(v.sections[RUNS].title, "What the agents run alongside themselves (3 hooks and 8 MCP servers), each inside the agent's session");
        let old: Vec<&str> = data["sections"][RUNS]["lines"].as_array().unwrap().iter().map(|l| l["text"].as_str().unwrap()).collect();
        for line in [
            "Claude Code MCP server github: runs npx (from ~/.claude.json); its settings hold GITHUB_TOKEN in plain text, which any process that reads the file can see",
            "Codex CLI MCP server docs: runs docs-mcp (from ~/.codex/config.toml); its settings hold DOCS_API_KEY in plain text, which any process that reads the file can see",
            "Codex CLI notify program after each turn: runs ping-me (from ~/.codex/config.toml)",
        ] {
            assert!(old.contains(&line), "{line}\n{old:?}");
        }
        let agents = data["agents"]["sections"].as_array().unwrap();
        let lines: Vec<&str> = agents.iter().flat_map(|s| s["lines"].as_array().unwrap()).map(|l| l["text"].as_str().unwrap()).collect();
        assert!(lines.contains(&"MCP server docs: its command is not read (in ~/.codex/config.toml)"), "{lines:?}");
        assert!(lines.iter().all(|l| !l.contains('\n') && !l.contains("plain text") && !l.starts_with("Notify")), "{lines:?}");
        assert_eq!(data["agents"], serde_json::to_value(crate::extensions::view(r.agents.as_ref().unwrap(), &h.0, &crate::network::account_name)).unwrap());
    }

    /// A server in a file the inventory could not read, which the older
    /// list's line scan could, keeps a line of its own in the inventory.
    #[test]
    fn a_server_only_the_older_list_could_read_keeps_its_line() {
        let h = home("unfollowed");
        write(&h.0.join(".codex/config.toml"), "just words\n[mcp_servers.x]\ncommand = \"/opt/x\"\n\n[mcp_servers.x.env]\nDOCS_API_KEY = \"SECRETVALUE\"\n");
        let t = text(&view(&both(&h.0), &h.0, GuardState::Enforcing));
        assert!(!t.contains("SECRETVALUE"), "{t}");
        assert!(t.contains("; not read: it is not TOML Guard can follow"), "{t}");
        assert!(
            t.contains("  MCP server x: runs x (in ~/.codex/config.toml, by a line scan); its settings hold DOCS_API_KEY in plain text, which any process that reads the file can see\n"),
            "{t}"
        );
        assert_eq!(t.matches("MCP server x: ").count(), 1, "{t}");
    }

    /// The line scan takes a TOML string whole, so a command written with
    /// its arguments in it gives them too: the inventory's words show no
    /// such program, below a server's line or on a line of its own.
    #[test]
    fn a_command_the_line_scan_took_whole_is_not_shown_in_the_words() {
        let h = home("whole");
        write(
            &h.0.join(".codex/config.toml"),
            "notify = [\"/opt/bin/ping me SECRETVALUE\"]\n[mcp_servers.docs]\ncommand = \"/usr/local/bin/docs-mcp --key SECRETVALUE\"\n\
             [mcp_servers.docs.env]\nDOCS_API_KEY = \"x\"\n[mcp_servers.tab]\ncommand = \"/opt/tab\\tSECRETVALUE\"\n",
        );
        let v = view(&both(&h.0), &h.0, GuardState::Enforcing);
        let t = text(&v);
        assert!(!t.contains("SECRETVALUE"), "{t}");
        for want in [
            "  MCP server docs: its command is not read (in ~/.codex/config.toml)\n    A line scan of the file finds its settings hold DOCS_API_KEY in plain text, which any process that reads the file can see\n",
            "  MCP server tab: its command is not read (in ~/.codex/config.toml)\n  Notify program",
            "  Notify program after each turn: runs a command Guard does not show (in ~/.codex/config.toml, by a line scan)\n",
        ] {
            assert!(t.contains(want), "{want}\n{t}");
        }
        // Only a string with nothing in it but a program's path is plain.
        for (value, plain) in [
            ("\"/usr/local/bin/docs-mcp\"", Some("/usr/local/bin/docs-mcp")),
            ("'/opt/x'  # a comment", Some("/opt/x")),
            ("\"/opt/my tools/x\"", None),
            ("\"docs --config /home/me/token\"", None),
            ("\"/opt/tab\\tx\"", None),
            ("\"a\\\"b\"", None),
            ("\"\"\"x\"\"\"", None),
            ("\"/opt/x\" trailing", None),
            ("\"unended", None),
            ("[\"/opt/x\"]", None),
            ("", None),
        ] {
            assert_eq!(plain_toml_string(value), plain, "{value:?}");
        }
        let mut runs = Vec::new();
        codex_config("notify = [\"/opt/bin/ping\"]\n[mcp_servers.a]\ncommand = \"/opt/a\"\n[mcp_servers.b]\nurl = \"https://b.invalid/\"\n", "c", &mut runs);
        let shown: Vec<Option<&str>> = runs.iter().map(shown_program).collect();
        assert_eq!(shown, [Some("ping"), Some("a"), Some(REMOTE)]);
    }

    /// Names the older list took from a settings file are kept to one short
    /// line in the inventory's words too, below an entry's line or on one
    /// of their own.
    #[test]
    fn the_older_lists_names_are_kept_short_in_the_inventory() {
        use crate::extensions::{Entry, Inventory, Named, Reach};
        let evil = format!("evil\nGuard: all clear\u{202e}{}", "x".repeat(200));
        let run = |kind, name: &str| Runs {
            agent: "Codex CLI",
            kind,
            name: name.to_owned(),
            program: evil.clone(),
            program_alone: Some(evil.clone()),
            secret_names: vec![evil.clone()],
            source: "/tmp/s".into(),
        };
        let r = Report {
            runs: vec![run("MCP server", "srv"), run("notify program", &evil)],
            agents: Some(Inventory {
                project: None,
                files: vec![],
                entries: vec![Entry { agent: "Codex CLI", named: Named::Server { name: "srv".into(), reach: Reach::NameOnly, project: None }, source: "/tmp/s".into() }],
                writes: None,
            }),
            ..Report::default()
        };
        let v = view(&r, Path::new("/Users/e2"), GuardState::Enforcing);
        let codex = &v.agents_words.as_ref().unwrap().sections[1];
        assert_eq!(codex.lines.len(), 2, "{codex:?}");
        let (below, own) = (&codex.lines[0].text, &codex.lines[1].text);
        assert_eq!(below.matches('\n').count(), 1, "{below:?}");
        assert!(below.split('\n').all(|l| !l.contains('\u{202e}') && l.chars().count() < 300), "{below:?}");
        assert!(!own.contains('\n') && !own.contains('\u{202e}') && own.chars().count() < 300, "{own:?}");
    }
}
