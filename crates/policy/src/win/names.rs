//! One name at a time: how Windows compares a file or folder name, and what
//! else a name can be spelt as.
//!
//! Sources, from Microsoft Learn: "Naming Files, Paths, and Namespaces"
//! (`windows/win32/fileio/naming-a-file`), "File Streams"
//! (`windows/win32/fileio/file-streams`), "File path formats on Windows
//! systems" (`dotnet/standard/io/file-path-formats`), "Case Sensitivity"
//! (`windows/wsl/case-sensitivity`) and `RtlGenerate8dot3Name`
//! (`windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgenerate8dot3name`).
//!
//! Every rule here only ever widens what a name can mean, so a place that
//! matches under the file system's own reading matches under this one too:
//! a false match tells more, never less.

use std::sync::OnceLock;

/// `name` folded for comparison. Windows compares names without regard to
/// case, but per volume, and a directory can be marked case sensitive
/// (needing an administrator), so the fold is a superset. It is
/// [`model::name::fold`], which also folds what the default APFS volume
/// folds, with the dotless i and the dotted capital I as `i`, which the
/// Unicode upper-case mapping gives an ASCII `I` (unverified against a
/// volume's own table). No Unicode normal form is unified: the page says
/// the file system treats a name as an opaque sequence of characters.
pub fn fold(name: &str) -> String {
    if name.is_ascii() {
        return name.to_ascii_lowercase();
    }
    model::name::fold(&name.replace(['\u{0131}', '\u{0130}'], "i"))
}

/// What a name ends in that the Win32 layer takes off: periods and spaces. A
/// name that is nothing else, such as `...`, is a real name and is kept.
pub fn trim_end(name: &str) -> &str {
    let t = name.trim_end_matches(['.', ' ']);
    if t.is_empty() { name } else { t }
}

/// The characters no file name may hold: `< > : " / \ | ? *` and those from
/// 0 to 31. A stream's name may hold the controls except 0, so the colon
/// and the controls are told apart by the caller.
pub fn has_reserved_character(name: &str) -> bool {
    name.chars().any(|c| matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || (c as u32) < 32)
}

/// A component split at its first colon: the name of the file or folder, and
/// the stream named after it, whatever its type. `file::$DATA`, `file:s`,
/// `file:s:$DATA` and `dir::$INDEX_ALLOCATION` all name the file or folder.
pub fn split_stream(component: &str) -> (&str, Option<&str>) {
    match component.split_once(':') {
        Some((name, stream)) => (name, Some(stream)),
        None => (component, None),
    }
}

/// The legacy device `name` is, in upper case, if it is one: `CON`, `PRN`,
/// `AUX`, `NUL`, `COM1` to `COM9` and `LPT1` to `LPT9`, the superscript digits
/// `¹`, `²` and `³` counting as digits, with or without an extension, and
/// whatever the case.
pub fn reserved_device(name: &str) -> Option<String> {
    let folded = fold(name);
    let stem = folded.split('.').next().unwrap_or("").trim_end_matches(' ');
    let device = match stem {
        "con" | "prn" | "aux" | "nul" => stem.to_owned(),
        _ => {
            let digit = stem.strip_prefix("com").or_else(|| stem.strip_prefix("lpt"))?;
            let mut chars = digit.chars();
            let one = chars.next()?;
            if chars.next().is_some() || !matches!(one, '1'..='9' | '\u{00B9}' | '\u{00B2}' | '\u{00B3}') {
                return None;
            }
            stem.to_owned()
        }
    };
    Some(device.to_uppercase())
}

/// A name in the shape of an 8.3 alias: up to eight characters, the last of
/// them `~` and digits, then optionally a period and up to three more. What
/// it keeps is the leading letters and digits of the long name it stands for,
/// and of its extension: the alias is made from the long name with leading
/// periods skipped, in upper case, with invalid characters dropped or made
/// underscores, so only letters and digits are compared, and only as a prefix.
/// "Using Long File Names" (`previous-versions/windows/it-pro/windows-2000-server/cc976806`,
/// Windows 2000) says the long name is cut to six characters and a tilde and a
/// number are added, and that for the fifth and later file whose names would
/// be alike, the alias keeps only the first two letters, then four made from
/// the rest, then `~1` (its example, `TH0FF9~1.TXT`, has hexadecimal digits).
/// Whether a current Windows makes the same hashed form is unverified, so a
/// shape of two characters, four hexadecimal digits and `~` stands for any name
/// that starts with the two. How many characters a plain alias keeps is
/// unverified too, so any prefix counts. A letter outside ASCII may be kept or
/// discarded in the alias (`RtlGenerate8dot3Name` says either), so the alias is
/// also compared by its ASCII letters and digits alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Short {
    base: String,
    ascii: String,
    ext: String,
    /// The two letters a hashed alias keeps, where the alias has that shape.
    hashed: Option<String>,
}

/// The letters and digits of `s`, folded.
fn key(s: &str) -> String {
    fold(s).chars().filter(|c| c.is_alphanumeric()).collect()
}

/// The 8.3 alias shape of `name`, if it has it. A real long name may have it
/// too, so a name is kept as itself as well.
pub fn short_form(name: &str) -> Option<Short> {
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i + 1..]),
        _ => (name, ""),
    };
    if ext.chars().count() > 3 || ext.contains('~') {
        return None;
    }
    let (before, digits) = stem.rsplit_once('~')?;
    let sized = !before.is_empty() && !digits.is_empty() && before.chars().count() + 1 + digits.len() <= 8;
    if !sized || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let base = key(before);
    let ascii = ascii_part(&base);
    // Two characters, then hexadecimal digits: the two are the long name's first two, whatever they are, so
    // what they key to is the lead (`@A` is `a`, as the name `@anthropic-ai` starts). The tenth alias of a
    // name and later ones, which leave less room, are read as hashed when they have five.
    let hashed = ((5..=6).contains(&before.chars().count()) && before.chars().skip(2).all(|c| c.is_ascii_hexdigit())).then(|| key(&before.chars().take(2).collect::<String>())).filter(|h| !h.is_empty());
    (!base.is_empty()).then(|| Short { base, ascii, ext: key(ext), hashed })
}

/// The ASCII letters and digits of `key`.
fn ascii_part(key: &str) -> String {
    key.chars().filter(char::is_ascii).collect()
}

/// The letters and digits of the base of a folded long name and of its
/// extension, leading periods skipped: what an alias is compared with.
fn key_parts(long: &str) -> (String, String) {
    let long = long.trim_start_matches('.');
    let (base, ext) = match long.rfind('.') {
        Some(i) => (&long[..i], &long[i + 1..]),
        None => (long, ""),
    };
    (key(base), key(ext))
}

/// A name from [`KNOWN`] with what an alias is compared with.
struct Known {
    name: &'static str,
    base: String,
    ext: String,
}

fn known() -> &'static [Known] {
    static KEYS: OnceLock<Vec<Known>> = OnceLock::new();
    KEYS.get_or_init(|| {
        KNOWN
            .iter()
            .map(|name| {
                let (base, ext) = key_parts(name);
                Known { name, base, ext }
            })
            .collect()
    })
}

impl Short {
    /// The letters and digits of its extension, folded.
    pub fn ext(&self) -> &str {
        &self.ext
    }

    fn fits(&self, base: &str, ext: &str) -> bool {
        let base_fits = base.starts_with(&self.base) || (!self.ascii.is_empty() && ascii_part(base).starts_with(&self.ascii)) || self.hashed.as_deref().is_some_and(|h| base.starts_with(h));
        base_fits && (self.ext.is_empty() || (!ext.is_empty() && ext.starts_with(&self.ext)))
    }

    /// Whether the long name `long`, already folded, could have this alias.
    pub fn could_be(&self, long: &str) -> bool {
        let (base, ext) = key_parts(long);
        self.fits(&base, &ext)
    }

    /// The long names this alias could stand for, among `extra` and
    /// [`KNOWN`], at most `limit` of them, and whether there were more. A name
    /// the tables hold by its end, such as `.pth`, is any name that ends so, and
    /// is read as the alias's own letters followed by that end; one they hold by
    /// its start, such as `service_principal_entries.`, as that start followed
    /// by the alias's extension.
    pub fn stands_for(&self, extra: &[&str], limit: usize) -> (Vec<String>, bool) {
        fn add(out: &mut Vec<String>, more: &mut bool, limit: usize, name: String) {
            if out.contains(&name) {
                return;
            }
            if out.len() < limit {
                out.push(name);
            } else {
                *more = true;
            }
        }
        let (mut out, mut more) = (Vec::new(), false);
        let mut take = |name: &str, base: &str, ext: &str| {
            if self.fits(base, ext) {
                add(&mut out, &mut more, limit, name.to_owned());
            }
            let end = name.strip_prefix('.').filter(|e| !e.is_empty() && !e.contains('.'));
            if let Some(end) = end.filter(|e| !self.ext.is_empty() && key(e).starts_with(&self.ext)) {
                add(&mut out, &mut more, limit, format!("{}.{end}", self.base));
            }
            // A name the tables hold by its start, as `name.`, is any name that starts so.
            if !self.ext.is_empty() && name.len() > 1 && name.ends_with('.') && self.fits(&key(name), &self.ext) {
                add(&mut out, &mut more, limit, format!("{name}{}", self.ext));
            }
        };
        for name in extra {
            let folded = fold(name);
            let (base, ext) = key_parts(&folded);
            take(&folded, &base, &ext);
        }
        for k in known() {
            take(k.name, &k.base, &k.ext);
        }
        (out, more)
    }
}

/// Every name the tables of the credential and startup places hold, in lower
/// case, found by scanning the string literals of the code that holds them (the
/// crate's `lib.rs`, `persist.rs` and `browsers.rs`, and each file of this
/// directory that holds file names, but not the words a table uses to say what a
/// place is): the vocabulary an 8.3 alias is expanded
/// against. A test scans those sources again and fails for a name that is not
/// here, and for a file of this directory that is in neither list of files, so
/// a table cannot gain a name that an alias gets past.
pub const KNOWN: &[&str] = &[
    "-flags.conf",
    "-linux-",
    "-linuxmusl-",
    ".1password",
    ".agents",
    ".aider",
    ".amazonq",
    ".asdf",
    ".asp",
    ".aspx",
    ".aws",
    ".azure",
    ".bash_completion",
    ".bash_login",
    ".bash_logout",
    ".bash_profile",
    ".bashrc",
    ".binarycookies",
    ".bitcoin",
    ".boto",
    ".bun",
    ".cargo",
    ".cgi",
    ".claude",
    ".claude.json",
    ".cline",
    ".codex",
    ".conf",
    ".config",
    ".copilot",
    ".credentials.json",
    ".cursor",
    ".cursor-server",
    ".deno",
    ".docker",
    ".dylib",
    ".electrum",
    ".env",
    ".fnm",
    ".framework",
    ".gdbinit",
    ".gem",
    ".gemini",
    ".git",
    ".git-credentials",
    ".gitconfig",
    ".github",
    ".gnome2",
    ".gnupg",
    ".gvimrc",
    ".irbrc",
    ".jsp",
    ".jspx",
    ".kdb",
    ".kdbx",
    ".kiro",
    ".kube",
    ".librewolf",
    ".linuxbrew",
    ".lldbinit",
    ".local",
    ".lock",
    ".lpass",
    ".mailcap",
    ".mcp.json",
    ".minikube",
    ".mozilla",
    ".netrc",
    ".nofollow",
    ".npm",
    ".npm-global",
    ".npmrc",
    ".nvm",
    ".oh-my-zsh",
    ".openclaw",
    ".opencode",
    ".pam_environment",
    ".passage",
    ".password-store",
    ".phar",
    ".php",
    ".phtml",
    ".pki",
    ".pl",
    ".pnpm",
    ".profile",
    ".pryrc",
    ".psqlrc",
    ".pth",
    ".pub",
    ".pypirc",
    ".resolve",
    ".rprofile",
    ".sample",
    ".so",
    ".so.",
    ".sparrow",
    ".ssh",
    ".tbd",
    ".terraform.d",
    ".thunderbird",
    ".tmp",
    ".tmux.conf",
    ".var",
    ".vhdx",
    ".vim",
    ".vimrc",
    ".volta",
    ".vscode",
    ".vscode-insiders",
    ".vscode-oss",
    ".vscode-server",
    ".vscode-server-insiders",
    ".vscodium-server",
    ".walletwasabi",
    ".waterfox",
    ".windsurf",
    ".windsurf-server",
    ".xinitrc",
    ".xprofile",
    ".xsession",
    ".xsessionrc",
    ".yarnrc",
    ".yarnrc.yml",
    ".zen",
    ".zlogin",
    ".zlogin.zwc",
    ".zlogout",
    ".zlogout.zwc",
    ".zprofile",
    ".zprofile.zwc",
    ".zshenv",
    ".zshenv.zwc",
    ".zshrc",
    ".zshrc.zwc",
    "1password",
    "2bua8c4s2c.com.1password",
    "2dc432gll2",
    "5nz4q7nxj4",
    "7d7ae5-aws",
    "94kv3e626l",
    "9bnsxjn65r",
    "@anthropic-ai",
    "@cline",
    "@github",
    "@google",
    "@openai",
    "@opencode",
    "@trezor",
    "_gvimrc",
    "_netrc",
    "_npx",
    "_vimrc",
    "a2a-oauth-tokens.json",
    "access",
    "access_tokens.db",
    "access_tokens.db-journal",
    "accesstokens.json",
    "acmacodkjbdgmoleebolmdjonilkdbch",
    "adc.json",
    "addonstartup.json.lz4",
    "administrators_authorized_keys",
    "age",
    "agent",
    "agent command",
    "agent instructions",
    "agent plugin",
    "agent skill",
    "agent.",
    "agent.sock",
    "agents",
    "aider_login",
    "aliases",
    "all users",
    "allowed_signers",
    "amazon-q",
    "amazonq",
    "anchors",
    "anthropic.claude-code-",
    "app",
    "apparmor.d",
    "appdata",
    "application data",
    "application support",
    "application_default_credentials.json",
    "applications",
    "apppatch",
    "apppatch64",
    "apps.json",
    "apt",
    "apt.conf.d",
    "arc",
    "at",
    "atjobs",
    "atomic",
    "audit",
    "audit.rules",
    "auditd.conf",
    "auth-profiles.json",
    "auth.db",
    "auth.json",
    "authorized_keys",
    "authorized_keys2",
    "autolaunch",
    "autostart",
    "autostart entry",
    "autostart-scripts",
    "aws",
    "azure_login",
    "bash-completion",
    "bash.bash_logout",
    "bash.bashrc",
    "bash_completion.d",
    "bfnaelmomeimhlpmgjnjophhpkkoljpa",
    "bin",
    "bitcoin",
    "bitwarden",
    "bitwarden cli",
    "body_checks",
    "boot",
    "brave",
    "brave-browser",
    "brave-browser-beta",
    "brave-browser-nightly",
    "bravesoftware",
    "broker",
    "broker_hand_back",
    "browser",
    "browser extension",
    "browser policy",
    "browser-data",
    "ca-certificates",
    "ca-key.pem",
    "ca-trust",
    "ca.key",
    "cache",
    "caches",
    "canonical",
    "caskroom",
    "cdb",
    "cdhash",
    "cellar",
    "certs",
    "cgi-bin",
    "chrome",
    "chrome beta",
    "chrome canary",
    "chrome dev",
    "chrome for testing",
    "chrome sxs",
    "chrome-extension_",
    "chromium",
    "chromium-browser",
    "ci workflow",
    "ci_located",
    "claude",
    "claude-code",
    "claude.exe",
    "claude_login",
    "cli",
    "cli-agents",
    "client",
    "client.key",
    "cline",
    "cline_login",
    "cline_mcp_settings.json",
    "closed",
    "code",
    "codex",
    "codex_login",
    "com.anthropic.claude-code",
    "com.apple.backgroundtaskmanagement",
    "com.apple.backgroundtaskmanagementagent",
    "com.apple.dock.plist",
    "com.apple.git-credential-osxkeychain",
    "com.apple.launchd.",
    "com.apple.safari",
    "com.apple.security",
    "com.apple.ssh",
    "com.apple.ssh-add",
    "com.apple.ssh-agent",
    "com.apple.sshd",
    "com.apple.sshd-session",
    "com.bitwarden.desktop",
    "com.maxgoedjen.secretive.secretagent",
    "com.openai.atlas",
    "com.operasoftware.opera",
    "com.operasoftware.operagx",
    "comet",
    "commands",
    "completions",
    "conf.d",
    "config",
    "config.d",
    "config.fish",
    "config.json",
    "config.toml",
    "connectors.db",
    "connectors.db-journal",
    "connectors.db-wal",
    "containers",
    "cookies",
    "cookies-journal",
    "cookies.sqlite",
    "cookies.sqlite-wal",
    "copilot",
    "copilot-cli",
    "copilot-instructions.md",
    "copilot_cli_login",
    "copilot_login",
    "credentials",
    "credentials.db",
    "credentials.db-journal",
    "credentials.tfrc.json",
    "credentials.toml",
    "cron",
    "cron.d",
    "cron.daily",
    "cron.hourly",
    "cron.monthly",
    "cron.weekly",
    "crontab",
    "crontabs",
    "current",
    "cursor",
    "custom",
    "d38wu7d763",
    "data",
    "data.sqlite3",
    "data.sqlite3-journal",
    "data.sqlite3-wal",
    "db",
    "dbus-1",
    "dconf",
    "decoy",
    "default",
    "default user",
    "depmod.d",
    "desktop",
    "desktop_keyring",
    "device",
    "dia",
    "dir",
    "disable",
    "dispatcher.d",
    "dist-packages",
    "dkms",
    "dkms.conf",
    "dmkamcknogkgcdfhhbddcghachkejeap",
    "dnf",
    "docker",
    "docker_config",
    "documents",
    "documents and settings",
    "downloaded crate source",
    "downloads",
    "dpkg",
    "dpkg.cfg",
    "dpkg.cfg.d",
    "dracut",
    "dracut.conf",
    "dracut.conf.d",
    "edge",
    "edge beta",
    "edge dev",
    "edge sxs",
    "egjidjbpglichdcondbcbdnbeeppgdph",
    "emond.d",
    "enpass",
    "env",
    "environment",
    "environment.d",
    "etc",
    "excel",
    "exim4",
    "exim4.conf",
    "exodus",
    "exodus.wallet",
    "ext4.vhdx",
    "extensions",
    "extensions.json",
    "external extensions",
    "fail2ban",
    "favorites",
    "file",
    "files",
    "firefox",
    "firefox-bin",
    "firefox-esr",
    "firewall settings",
    "firewalld",
    "fish",
    "flatpak",
    "fnm",
    "folder",
    "folder of subagents",
    "folders",
    "force-complain",
    "framework.conf",
    "framework.conf.d",
    "frameworks",
    "functions",
    "gcloud",
    "gcloud_login",
    "gemini-cli",
    "gemini-credentials.json",
    "gemini_login",
    "generic",
    "gh",
    "gh_hosts",
    "git",
    "git configuration",
    "git hook",
    "git_credentials",
    "gitconfig",
    "github cli",
    "github-copilot",
    "global-settings.json",
    "go",
    "google",
    "google-chrome",
    "google-chrome-beta",
    "google-chrome-for-testing",
    "google-chrome-unstable",
    "gopass",
    "gpg-agent.conf",
    "group containers",
    "gtk-3.0",
    "guard",
    "guard-broker-credentials-",
    "handlers.json",
    "header_checks",
    "helium",
    "history",
    "hnfanknocfeofbddgcijnmhnfnkdnaad",
    "home",
    "homebrew",
    "hooks",
    "host",
    "hosts.json",
    "hosts.yml",
    "http",
    "http-cache",
    "ide extension",
    "image",
    "in.sinew.enpass-desktop",
    "indexeddb",
    "inetsrv",
    "init",
    "init.d",
    "init.lua",
    "init.vim",
    "initramfs-tools",
    "input",
    "installation",
    "installed program code",
    "installed-plugins",
    "installs",
    "installs.ini",
    "iptables",
    "iterm2",
    "jail.d",
    "jail.local",
    "jetbrains",
    "jobs",
    "keepassxc",
    "keepassxc.ini",
    "kernel module list",
    "key.pem",
    "key3.db",
    "key4.db",
    "keybindings.json",
    "keychain",
    "keychains",
    "keyrings",
    "kiro-cli",
    "kiro-cli-chat",
    "kiro_login",
    "known_hosts",
    "known_hosts.",
    "known_hosts.old",
    "kube_config",
    "kubectl",
    "kwalletd",
    "launchagents",
    "launchd",
    "launchdaemons",
    "ld.so.conf.d",
    "ld.so.preload",
    "ledger live",
    "legacy_credentials",
    "lib",
    "libalpm",
    "library",
    "librewolf",
    "linux",
    "listeners",
    "lmdb",
    "local",
    "local extension settings",
    "local settings",
    "local state",
    "locallow",
    "localstate",
    "login",
    "login data",
    "login data-journal",
    "login environment file",
    "login items store",
    "login_keychain",
    "login_password",
    "logind.conf",
    "logind.conf.d",
    "logins.json",
    "lookalike",
    "lpass",
    "machine",
    "mail transport settings",
    "mail_store",
    "main.cf",
    "managed preferences",
    "managed-storage",
    "managedstorage",
    "master.cf",
    "mcp-auth.json",
    "mcp-oauth-config",
    "mcp-oauth-tokens.json",
    "mcp-secrets",
    "mcp.json",
    "microsoft",
    "microsoft edge",
    "microsoft edge beta",
    "microsoft edge canary",
    "microsoft edge dev",
    "microsoft-edge",
    "microsoft-edge-beta",
    "microsoft-edge-dev",
    "milter_header_checks",
    "mime_header_checks",
    "mimeapps.list",
    "mise",
    "modprobe.d",
    "modules",
    "modules-load.d",
    "modules.alias",
    "modules.alias.bin",
    "modules.builtin",
    "modules.builtin.alias.bin",
    "modules.builtin.bin",
    "modules.builtin.modinfo",
    "modules.d",
    "modules.dep",
    "modules.dep.bin",
    "modules.devname",
    "modules.order",
    "modules.softdep",
    "modules.symbols",
    "modules.symbols.bin",
    "modules.weakdep",
    "modules.weakdep.bin",
    "monero",
    "moz-extension",
    "mozilla",
    "mpv",
    "msal_token_cache.bin",
    "msal_token_cache.json",
    "msedge",
    "music",
    "my documents",
    "my music",
    "my pictures",
    "my videos",
    "native-messaging-hosts",
    "nativemessaginghosts",
    "nautilus",
    "net.imput.helium",
    "nethood",
    "netrc",
    "network",
    "network shortcuts",
    "networkmanager",
    "nftables.conf",
    "nkbihfbeogaeaoehlefnkodbefgpgknn",
    "no rule applies",
    "node",
    "node-openclaw-id",
    "node-versions",
    "node_modules",
    "nodejs",
    "npm",
    "npmrc",
    "nssdb",
    "ntds",
    "ntds.dit",
    "nvim",
    "oauth-keys.env",
    "oauth_creds.json",
    "objects",
    "openai.chatgpt-",
    "openclaw",
    "openclaw-agent.sqlite",
    "openclaw-agent.sqlite-journal",
    "openclaw-agent.sqlite-wal",
    "openclaw-id",
    "openclaw.json",
    "openclaw.sqlite",
    "openclaw.sqlite-journal",
    "openclaw.sqlite-wal",
    "openclaw_login",
    "opencode",
    "opencode-ai",
    "opencode.exe",
    "opencode_login",
    "openssh",
    "openssh-ssh-agent",
    "openssl",
    "openssl.cnf",
    "openvpn",
    "opera",
    "opera gx stable",
    "opera software",
    "opera stable",
    "opera-beta",
    "opt",
    "other_app",
    "other_process",
    "outlook",
    "overrides",
    "packages",
    "pacman.d",
    "pag",
    "pam",
    "pam configuration",
    "pam.conf",
    "pam.d",
    "password_store",
    "persistence",
    "pictures",
    "pipx",
    "pkcs11-modules",
    "pkcs11.txt",
    "pkcs11modules",
    "pki",
    "plasma-workspace",
    "platform",
    "plugin",
    "plugins",
    "pnpm",
    "policies",
    "postfix",
    "power settings",
    "powers",
    "powershell",
    "preferences",
    "prefs.js",
    "printer shortcuts",
    "printhood",
    "privacy",
    "private",
    "private-keys-v1.d",
    "profile",
    "profile.d",
    "profiles",
    "profiles.ini",
    "program",
    "programs",
    "prompts",
    "protect",
    "providers.json",
    "prtprocs",
    "public",
    "python start-up code",
    "q6l2sf6ydw",
    "qchat",
    "rc",
    "rc.boot",
    "rc.common",
    "rc.d",
    "rc.local",
    "rc.netboot",
    "rc0.d",
    "rc1.d",
    "rc2.d",
    "rc3.d",
    "rc4.d",
    "rc5.d",
    "rc6.d",
    "rcs.d",
    "recent",
    "refs",
    "regback",
    "registry",
    "registry_token",
    "regtest",
    "relocated",
    "requirements.toml",
    "roaming",
    "root",
    "rooted",
    "rootfs",
    "rsyslog.conf",
    "rsyslog.d",
    "rules",
    "rules.d",
    "run",
    "sam",
    "sbin",
    "script_secrets",
    "scripts",
    "secrets.json",
    "secring.gpg",
    "secure preferences",
    "security",
    "security tool settings",
    "securityagentplugins",
    "selinux",
    "send to",
    "sendto",
    "service_principal_entries.",
    "services",
    "settings",
    "settings.ini",
    "settings.json",
    "settings.local.json",
    "sha256",
    "share",
    "shared library",
    "shell profile",
    "signet",
    "site-packages",
    "sitecustomize.py",
    "skills",
    "sleep.conf",
    "sleep.conf.d",
    "snap",
    "socket.ssh",
    "software",
    "source",
    "sources.list",
    "sources.list.d",
    "sparrow",
    "spool",
    "src",
    "srv",
    "ssh",
    "ssh configuration",
    "ssh login file",
    "ssh-",
    "ssh-agent",
    "ssh_config",
    "ssh_config.d",
    "ssh_host_",
    "ssh_key",
    "sshd_config",
    "sshd_config.d",
    "sshrc",
    "sso",
    "stagedextensions",
    "standalone",
    "start menu",
    "startmenu",
    "startup",
    "startup item",
    "startupitems",
    "state",
    "storage",
    "store",
    "stores",
    "subagent",
    "sudo settings",
    "sudoers",
    "sudoers.d",
    "suite-desktop",
    "sysconfig",
    "sysctl.conf",
    "sysctl.d",
    "sysmain.sdb",
    "system",
    "system start-up file",
    "system-generators",
    "system.conf",
    "system.conf.d",
    "system.control",
    "system32",
    "system_secret",
    "systemd",
    "systemd unit",
    "systemextensions",
    "sysvol",
    "t",
    "tabs",
    "tasks.json",
    "team",
    "templates",
    "temporary internet files",
    "terminal",
    "terraform",
    "terraform_token",
    "testnet3",
    "thorium",
    "thunderbird",
    "tmp",
    "tmux",
    "tmux.conf",
    "tool settings",
    "tool_login",
    "tools",
    "transport",
    "trust store source",
    "trusted.gpg",
    "trusted.gpg.d",
    "udev",
    "ufw",
    "update-motd.d",
    "user",
    "user data",
    "user-generators",
    "user.conf",
    "user.conf.d",
    "user.control",
    "user.js",
    "usercustomize.py",
    "users",
    "usr",
    "var",
    "vault",
    "vbaproject.otm",
    "vektx9h2n7",
    "vendor_conf.d",
    "vendor_functions.d",
    "venvs",
    "versions",
    "videos",
    "vimfiles",
    "virtual",
    "vivaldi",
    "vivaldi-bin",
    "volume",
    "volumes",
    "wallet",
    "wallet.dat",
    "wallet.dat-journal",
    "wallets",
    "waterfox",
    "waterfox-bin",
    "web data",
    "web data-journal",
    "windows",
    "windows.old",
    "windowsapps",
    "windowspowershell",
    "winnt",
    "wireguard",
    "word",
    "workflows",
    "www",
    "x11",
    "xdg",
    "xlstart",
    "xsession.d",
    "yandex",
    "yandex-browser",
    "yandex_browser",
    "yandexbrowser",
    "yum.repos.d",
    "zen",
    "zen-bin",
    "zlogin",
    "zlogout",
    "zprofile",
    "zsh",
    "zshenv",
    "zshrc",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_fold_as_a_volume_may_fold_them() {
        // Naming Files, "Do not assume case sensitivity".
        for (a, b) in [("OSCAR", "oscar"), ("Oscar", "oscar"), (".AWS", ".aws"), ("CREDENTIALS", "credentials")] {
            assert_eq!(fold(a), fold(b), "{a}");
        }
        // The Kelvin sign and the long s fold to ASCII, as the volume's table
        // may; the dotless i and the dotted I too.
        for (a, b) in [(".\u{212A}ube", ".kube"), (".z\u{017F}hrc", ".zshrc"), ("\u{0131}d_rsa", "id_rsa"), ("\u{0130}D_RSA", "id_rsa")] {
            assert_eq!(fold(a), b, "{a}");
        }
        // Not unified: a name is a sequence of characters.
        assert_ne!(fold("e\u{0301}"), fold("\u{00E9}"));
    }

    #[test]
    fn a_name_loses_its_trailing_periods_and_spaces_but_never_all_of_itself() {
        // Naming Files, "Do not end a file or directory name with a space or a period".
        for (a, b) in [("credentials.", "credentials"), ("credentials ", "credentials"), ("credentials. . ", "credentials"), (".aws.", ".aws"), (".temp", ".temp")] {
            assert_eq!(trim_end(a), b, "{a:?}");
        }
        // File path formats, "Trim characters": three or more periods are a name.
        for kept in ["...", "....", " ", ". ", ".."] {
            assert_eq!(trim_end(kept), kept);
        }
    }

    #[test]
    fn the_reserved_characters_are_those_the_page_lists() {
        for c in ['<', '>', ':', '"', '/', '\\', '|', '?', '*', '\0', '\u{1}', '\u{1f}'] {
            assert!(has_reserved_character(&format!("a{c}b")), "{c:?}");
        }
        for ok in ["credentials", ".aws", "a b", "a-b_c", "\u{00e9}t\u{00e9}", "a\u{7f}b", "a~1"] {
            assert!(!has_reserved_character(ok), "{ok}");
        }
    }

    #[test]
    fn a_stream_is_part_of_its_file() {
        // File Streams, "Naming Conventions for Streams".
        for (full, name) in [
            ("credentials", "credentials"),
            ("credentials::$DATA", "credentials"),
            ("credentials:s", "credentials"),
            ("credentials:s:$DATA", "credentials"),
            (".aws::$INDEX_ALLOCATION", ".aws"),
            (".aws:$I30:$INDEX_ALLOCATION", ".aws"),
            ("sample:$DATA:$DATA", "sample"),
            (":s", ""),
        ] {
            assert_eq!(split_stream(full).0, name, "{full}");
        }
        assert_eq!(split_stream("a:b:$DATA"), ("a", Some("b:$DATA")));
        assert_eq!(split_stream("a"), ("a", None));
    }

    #[test]
    fn the_legacy_device_names_are_those_the_page_lists() {
        // Naming Files, "Do not use the following reserved names".
        for name in ["CON", "PRN", "AUX", "NUL", "COM1", "COM9", "LPT1", "LPT9", "COM\u{00B9}", "COM\u{00B2}", "COM\u{00B3}", "LPT\u{00B9}", "LPT\u{00B2}", "LPT\u{00B3}"] {
            assert_eq!(reserved_device(name), Some(name.to_uppercase()), "{name}");
            assert_eq!(reserved_device(&name.to_lowercase()), Some(name.to_uppercase()), "{name} in lower case");
        }
        // "NUL.txt and NUL.tar.gz are both equivalent to NUL".
        for name in ["NUL.txt", "NUL.tar.gz", "con.log", "Com1.x", "nul .txt", "NUL "] {
            assert!(reserved_device(name).is_some(), "{name}");
        }
        for name in ["COM0", "COM10", "LPT", "CONSOLE", "NULL", "xCON", "COM", "COMA", "AUXX", "", ".", "com1x"] {
            assert_eq!(reserved_device(name), None, "{name:?}");
        }
    }

    #[test]
    fn an_alias_is_known_by_its_shape_and_could_be_any_name_that_starts_as_it_does() {
        // Naming Files, "Short vs. Long Names"; RtlGenerate8dot3Name.
        let credentials = short_form("CREDEN~1").unwrap();
        let toml = short_form("CREDEN~2.TOM").unwrap();
        let aws = short_form("AWS~1").unwrap();
        let gitconfig = short_form("GITCON~1").unwrap();
        // Leading periods are skipped when the alias is made.
        assert!(aws.could_be(".aws") && gitconfig.could_be(".gitconfig"));
        assert!(credentials.could_be("credentials") && credentials.could_be("credentials.toml"));
        assert!(toml.could_be("credentials.toml") && !toml.could_be("credentials") && !toml.could_be("credentials.json"));
        // Punctuation is dropped or made an underscore, so it is not compared.
        assert!(short_form("GITHUB~1").unwrap().could_be("github-copilot"));
        assert!(short_form("A_B~1").unwrap().could_be("a+b"));
        // A letter outside ASCII is kept in the alias or dropped from it.
        assert!(short_form("JOS_GA~1").unwrap().could_be("jos\u{e9} garc\u{ed}a"));
        assert!(short_form("JOS\u{c9}GA~1").unwrap().could_be("jos\u{e9} garc\u{ed}a"));
        assert!(!short_form("JOS_XY~1").unwrap().could_be("jos\u{e9} garc\u{ed}a"));
        // It is a prefix, never more than the name holds.
        assert!(aws.could_be(".awsx"), "a prefix may match a longer name");
        assert!(!short_form("AWSXYZ~1").unwrap().could_be(".aws"));
        // The shape: a tilde and digits ending a base of at most eight, an extension of at most three.
        for not in ["credentials", "a~", "~1", "a~b", "toolongname~1", "a~1.long", "a~1.t~1", "", "~", "a~1b"] {
            assert_eq!(short_form(not), None, "{not:?}");
        }
        assert!(short_form("a~1.").is_some());
    }

    #[test]
    fn a_hashed_alias_could_be_any_name_that_starts_with_its_two_letters() {
        // "Using Long File Names": from the fifth alike name, the first two
        // letters, four made from the rest and ~1 (TH0FF9~1.TXT).
        let hashed = short_form("AW1A2B~1").unwrap();
        for name in [".aws", ".awsx", "awscli", ".aws-sam"] {
            assert!(hashed.could_be(name), "{name}");
        }
        assert!(short_form("TH0FF9~1.TXT").unwrap().could_be("this is test 5.txt"));
        assert!(short_form("THFEF5~1.TXT").unwrap().could_be("this is test 6.txt"));
        // Not the first two letters, not the extension, or not the shape (the
        // letters after two are not all hexadecimal digits).
        assert!(!hashed.could_be(".ssh") && !short_form("TH0FF9~1.TXT").unwrap().could_be("this is test 5.log"));
        assert!(!short_form("AWSXYZ~1").unwrap().could_be(".awsq"), "a plain alias is a prefix");
        // The two kept may be punctuation, which the long name's letters then start after; the tenth alias and later ones
        // have five before the tilde.
        assert!(short_form("@A1B2C~1").unwrap().could_be("@anthropic-ai"));
        assert!(short_form("AW1A2~10").unwrap().could_be(".aws"));
        assert!(short_form("@A1B2C~1").unwrap().could_be("@anthropic-ai") && !short_form("@A1B2C~1").unwrap().could_be("@bnthropic-ai"));
        // A plain six-letter alias is a prefix, and is not also every name with its first two.
        assert!(!short_form("CONFIG~1").unwrap().could_be("code"));
    }

    #[test]
    fn what_an_alias_stands_for_is_every_name_it_could_and_a_name_the_tables_hold_by_its_end() {
        let (names, more) = short_form("CREDEN~1").unwrap().stands_for(&[], 16);
        assert!(!more && names.iter().all(|n| n.trim_start_matches('.').starts_with("creden")), "{names:?}");
        for expected in ["credentials", "credentials.db", ".credentials.json", "credentials.toml", "credentials.tfrc.json"] {
            assert!(names.iter().any(|n| n == expected), "{expected} in {names:?}");
        }
        // A suffix the tables hold, as .pth, is any name with that end.
        let (names, _) = short_form("MYPATH~1.PTH").unwrap().stands_for(&[], 16);
        assert!(names.iter().any(|n| n == "mypath.pth"), "{names:?}");
        // A name that is not one, or an extension that does not start so.
        let (names, _) = short_form("MYPATH~1.TXT").unwrap().stands_for(&[], 16);
        assert!(names.is_empty(), "{names:?}");
        // More than the limit says so, and keeps the limit.
        let (names, more) = short_form("CO~1").unwrap().stands_for(&[], 4);
        assert!(more && names.len() == 4, "{names:?}");
        let (names, more) = short_form("CO~1").unwrap().stands_for(&[], usize::MAX);
        assert!(!more && names.len() > 16, "{} names", names.len());
        // The caller's own names come first.
        let (names, _) = short_form("ZZZ~1").unwrap().stands_for(&["zzzzz"], 16);
        assert_eq!(names, ["zzzzz"]);
    }

    /// The names the string literals of `src` hold, up to its test module: a
    /// literal that is a name, or a path of names with at most two spaces in
    /// each, in lower case, and not a rule's number.
    fn literal_names(src: &str) -> std::collections::BTreeSet<String> {
        let src = src.split("\n#[cfg(test)]\nmod tests {").next().unwrap_or(src);
        let b = src.as_bytes();
        let mut found = std::collections::BTreeSet::new();
        let mut i = 0;
        while i < b.len() {
            let at = i;
            let literal = match b[i] {
                b'/' if b.get(i + 1) == Some(&b'/') => {
                    i += b[i..].iter().position(|&c| c == b'\n').unwrap_or(b.len() - i);
                    continue;
                }
                b'/' if b.get(i + 1) == Some(&b'*') => {
                    i = src[i + 2..].find("*/").map_or(b.len(), |j| i + 2 + j + 2);
                    continue;
                }
                b'r' if (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_')) && matches!(b.get(i + 1), Some(b'"' | b'#')) => {
                    let hashes = b[i + 1..].iter().take_while(|&&c| c == b'#').count();
                    if b.get(i + 1 + hashes) != Some(&b'"') {
                        i += 1;
                        continue;
                    }
                    let start = i + 2 + hashes;
                    let close = format!("\"{}", "#".repeat(hashes));
                    let end = src[start..].find(&close).map_or(b.len(), |j| start + j);
                    i = end + close.len();
                    &src[start..end.min(b.len())]
                }
                b'"' => {
                    let start = i + 1;
                    let mut j = start;
                    while j < b.len() && b[j] != b'"' {
                        j += if b[j] == b'\\' { 2 } else { 1 };
                    }
                    i = j + 1;
                    &src[start..j.min(b.len())]
                }
                b'\'' => {
                    // A character, or a lifetime.
                    let rest = &src[i + 1..];
                    let len = if rest.starts_with('\\') { rest.find('\'').map_or(0, |j| j + 1) } else { rest.chars().next().map_or(0, char::len_utf8) };
                    i += if len > 0 && rest.as_bytes().get(len) == Some(&b'\'') { len + 2 } else { 1 };
                    continue;
                }
                _ => {
                    i += 1;
                    continue;
                }
            };
            // What a table says a place is, in words, is no name of a file.
            let before = src[..at].trim_end();
            if before.ends_with("kind(") || before.ends_with("what:") {
                continue;
            }
            let parts: Vec<&str> = literal.split('/').collect();
            let name = |c: &&str| !c.is_empty() && c.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '@' | '+' | '~' | ' ' | '-' | '*')) && c.matches(' ').count() <= 2;
            if literal.contains('\\') || !parts.iter().all(name) {
                continue;
            }
            for c in parts {
                // A pattern's fixed part is the name, as the tables' own vocabulary takes it.
                let c = c.to_lowercase();
                let c = c.trim_start_matches('*').trim_end_matches(['*', '+']);
                let rule_number = c.strip_prefix("r-").is_some_and(|n| n.bytes().all(|d| d.is_ascii_digit()));
                let technique = c.strip_prefix('t').is_some_and(|n| n.len() >= 4 && n.split('.').all(|d| d.bytes().all(|b| b.is_ascii_digit())));
                if !(c.is_empty() || rule_number || technique || c.bytes().all(|d| d.is_ascii_digit()) || c == "." || c == "..") {
                    found.insert(c.to_owned());
                }
            }
        }
        found
    }

    /// The files of `src/win` that hold names a file can have, which an 8.3 alias
    /// is expanded against ([`KNOWN`]).
    const NAME_FILES: &[&str] = &["browsers.rs", "places.rs", "profile.rs"];

    /// The files of `src/win` that hold none, and what they hold instead. A file
    /// in neither list fails the test below, so a new table is put in one of them.
    const NOT_NAMES: &[(&str, &str)] = &[
        ("cmdline.rs", "command-line words and switches"),
        ("identity.rs", "facts about a program, not names"),
        ("mod.rs", "module lines"),
        ("names.rs", "the vocabulary itself"),
        ("path.rs", "the words of the object manager, which are not files"),
        ("ports.rs", "service names"),
        ("psline.rs", "cmdlet names and their aliases"),
        ("reach.rs", "access rights"),
        ("registry.rs", "registry words"),
        ("regplaces.rs", "registry keys and values, which have no 8.3 alias"),
        ("rules.rs", "rule text"),
        ("subject.rs", "kinds of session"),
        ("tools.rs", "program and command names, matched whole"),
    ];

    /// An 8.3 alias of a name the tables hold is read as that name, whatever
    /// the name is: the vocabulary is every name in the string literals of the
    /// code that holds the tables (the crate's three and each file of this
    /// directory that holds names), not the names a test happens to use.
    #[test]
    fn the_vocabulary_holds_every_name_in_the_tables() {
        let mut sources: Vec<(String, String)> = [("lib.rs", include_str!("../lib.rs")), ("persist.rs", include_str!("../persist.rs")), ("browsers.rs", include_str!("../browsers.rs"))].iter().map(|(n, s)| (format!("src/{n}"), (*s).to_owned())).collect();
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/win");
        let mut unclassified = Vec::new();
        let mut files: Vec<_> = std::fs::read_dir(dir).unwrap().filter_map(Result::ok).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".rs")).collect();
        files.sort();
        for file in &files {
            if NAME_FILES.contains(&file.as_str()) {
                sources.push((format!("src/win/{file}"), std::fs::read_to_string(format!("{dir}/{file}")).unwrap()));
            } else if !NOT_NAMES.iter().any(|(n, _)| n == file) {
                unclassified.push(file.clone());
            }
        }
        assert!(unclassified.is_empty(), "files of src/win in neither NAME_FILES nor NOT_NAMES (a file of names is scanned; any other is said to hold none): {unclassified:?}");
        for list in [NAME_FILES.iter().map(|n| (*n, "")).collect::<Vec<_>>(), NOT_NAMES.to_vec()] {
            for (n, _) in list {
                assert!(files.iter().any(|f| f == n), "{n} is listed and is not a file of src/win");
            }
        }
        let known: std::collections::BTreeSet<&str> = KNOWN.iter().copied().collect();
        let mut missing = Vec::new();
        let mut seen = 0;
        let mut scanned = std::collections::BTreeSet::new();
        for (_, src) in &sources {
            let names = literal_names(src);
            seen += names.len();
            missing.extend(names.iter().filter(|n| !known.contains(n.as_str())).cloned());
            scanned.extend(names);
        }
        let stale: Vec<&str> = KNOWN.iter().copied().filter(|n| !scanned.contains(*n)).collect();
        assert!(stale.is_empty(), "names in KNOWN that no table holds (take them out): {stale:?}");
        assert!(seen > 500, "{seen} names scanned");
        missing.sort();
        missing.dedup();
        let as_code: String = missing.iter().map(|n| format!("    {n:?},\n")).collect();
        assert!(missing.is_empty(), "names in the tables, not in KNOWN (add them, keeping it sorted):\n{as_code}");
        assert!(KNOWN.windows(2).all(|w| w[0] < w[1]), "KNOWN is sorted and has each name once");
        assert!(KNOWN.iter().all(|n| *n == fold(n)), "KNOWN is folded");
        // The scan finds names that the match arms of the tables hold, as well as those of their lists, and the names
        // of the legacy folders that are links.
        for name in ["gpg-agent.conf", ".tmux.conf", "a2a-oauth-tokens.json", "msal_token_cache.bin", "access_tokens.db", "mcp-auth.json", ".gnupg", "authorized_keys2", "modules.softdep", ".yarnrc.yml", "documents and settings", "local settings", "application data", "my documents", "startmenu", "nethood", "printhood", "sendto", "templates", "cookies", "recent", "temporary internet files"] {
            assert!(known.contains(name), "{name}");
        }
    }
}
