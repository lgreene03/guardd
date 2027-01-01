//! What the coding agents load from their settings, for `guard exposure`:
//! for each agent Guard recognises, the MCP servers and hooks its settings
//! name, and which of its settings and instruction files exist, with each
//! file's owner and modification time. It looks in the home folder, in the
//! current folder for a project's own files, and at Claude Code's managed
//! settings, where Guard's own hook is, and only at places Guard's rules
//! already name: R-013's agent settings and instruction files
//! (`policy::persist`) and R-022's MCP and agent configuration
//! (`policy::reads`). It tells, and changes nothing.
//!
//! It never shows a secret. A settings file can hold a token in an MCP
//! server's arguments, environment, headers or address, and in a hook's
//! command line. So only these are taken from one: a server's name; the
//! program it runs, the first word of its command after any variables the
//! command sets, never an argument; or its web address's scheme and host,
//! never a user, password, port, path, query or fragment; and a hook's event
//! and program, the same way. From Codex's TOML only the table headers that
//! name its servers are read. Each file is opened by name, never through a
//! link and never at a path Guard protects, as `guard diagnose` opens its
//! files ([`open_named`]); at most [`MOST_BYTES`] of it are read; and what
//! it holds is untrusted, so a file that does not parse is said to be not
//! read. Inside an install or build script's session Guard refuses this
//! command the files R-022 names, and a refused one is said to be Guard's
//! refusal. Instruction files are looked at, never opened.
//!
//! Skills, custom commands, subagents and plugins are listed too, at the
//! places each agent's own vendor documents, by `crate::loads`, whose header
//! cites each place's source; R-013 names those places too
//! (`policy::persist::AGENT_PLACES`). Who last changed each file listed, as
//! Guard's records of R-013 tell it, is added by `crate::writes`.

use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::Value;

use crate::diagnose::{NotOpened, open_named};
use crate::exposure::{Line, Section};
use crate::network::AccountName;
use crate::words::{NAME_LEN, clean, clean_path, tilde};

/// The most read of one settings file. Claude Code keeps its state for
/// every project in `~/.claude.json`, which grows with use, so this is
/// generous; the exposure report's older reader of it allows as much.
pub const MOST_BYTES: u64 = 16 << 20;

/// The most entries listed from one file or folder; the rest are counted.
pub const MOST_ENTRIES: usize = 50;

/// The most names of a folder of instruction files looked at.
pub(crate) const MOST_NAMES: usize = 4096;

pub(crate) const CLAUDE: &str = "Claude Code";
pub(crate) const CODEX: &str = "Codex CLI";
pub(crate) const CURSOR: &str = "Cursor's agent";
pub(crate) const GEMINI: &str = "Gemini CLI";
pub(crate) const COPILOT: &str = "GitHub Copilot CLI";
pub(crate) const OPENCODE: &str = "OpenCode";
pub(crate) const KIRO: &str = "Kiro CLI";
pub(crate) const CLINE: &str = "Cline";
pub(crate) const OPENCLAW: &str = "OpenClaw";

/// What a place holds, and how much of it is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Holds {
    /// Claude Code's settings: hooks, and MCP servers if it names any.
    ClaudeSettings,
    /// Claude Code's own state, `~/.claude.json`: MCP servers, the user's
    /// and each project's.
    ClaudeState,
    /// An `mcpServers` object, as Claude Code's `.mcp.json`, Cursor's
    /// `mcp.json` and Gemini CLI's settings hold one. That Cursor and Gemini
    /// CLI name servers in this shape, and that Cursor's agent reads the
    /// editor's files, is from their own documentation, not opened for this
    /// list (unverified); a file of another shape lists no server.
    McpServers,
    /// Codex's `config.toml`, read for its servers' table headers alone.
    CodexToml,
    /// Instructions for the agent, looked at and never opened.
    Instructions,
    /// A folder of them, each file in it looked at and never opened.
    InstructionsFolder,
}

/// A place an agent keeps settings or instructions, below a folder.
struct Place {
    agent: &'static str,
    at: &'static str,
    holds: Holds,
}

const fn place(agent: &'static str, at: &'static str, holds: Holds) -> Place {
    Place { agent, at, holds }
}

/// In the home folder: R-013's agent settings (`policy::persist::planted`)
/// and R-022's MCP and agent configuration (`policy::reads::secret`).
const HOME: [Place; 7] = [
    place(CLAUDE, ".claude/settings.json", Holds::ClaudeSettings),
    place(CLAUDE, ".claude/settings.local.json", Holds::ClaudeSettings),
    place(CLAUDE, ".claude.json", Holds::ClaudeState),
    place(CLAUDE, ".mcp.json", Holds::McpServers),
    place(CODEX, ".codex/config.toml", Holds::CodexToml),
    place(CURSOR, ".cursor/mcp.json", Holds::McpServers),
    place(GEMINI, ".gemini/settings.json", Holds::McpServers),
];

/// In the current folder, a project's own: R-013's project files and
/// R-022's.
const PROJECT: [Place; 7] = [
    place(CLAUDE, ".claude/settings.json", Holds::ClaudeSettings),
    place(CLAUDE, ".claude/settings.local.json", Holds::ClaudeSettings),
    place(CLAUDE, ".mcp.json", Holds::McpServers),
    place(CURSOR, ".cursor/mcp.json", Holds::McpServers),
    place(CURSOR, ".cursor/rules", Holds::InstructionsFolder),
    place(GEMINI, ".gemini/settings.json", Holds::McpServers),
    place(COPILOT, ".github/copilot-instructions.md", Holds::Instructions),
];

/// Where to look, so tests can stand in made-up folders.
pub struct Places<'a> {
    pub home: &'a Path,
    /// The current folder, for a project's own files; None when it is no
    /// project, as a home folder or above is not.
    pub project: Option<&'a Path>,
    /// Claude Code's managed settings folder.
    pub managed_dir: &'a Path,
    /// Whether this command runs inside an install or build script's
    /// session, whose reads of agent configuration Guard refuses (R-022),
    /// as `guardd` sees the caller ([`script_session`]).
    pub in_script_session: bool,
}

/// Whether `guardd` sees the caller inside a session whose reads of agent
/// configuration Guard refuses: an install or build script's (R-022).
pub fn script_session(caller: &control::protocol::Caller) -> bool {
    caller.kind.is_some_and(|k| k.profile().secret_reads_refused)
}

/// How an MCP server is reached, as shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reach {
    /// The program it runs: its command's first word, with its folder.
    Program(String),
    /// Its web address's scheme and host.
    Address(String),
    /// A command or address that is not shown: no word Guard shows as a
    /// program, or no web address it can cut to its host.
    NotShown,
    /// Neither a command nor an address.
    NotGiven,
    /// Only its name was read, as from Codex's TOML.
    NameOnly,
}

/// What a settings file names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Named {
    /// An MCP server, and the project it is kept for, if any.
    Server { name: String, reach: Reach, project: Option<String> },
    /// A hook: its event, and its program, None when it is not shown.
    Hook { event: String, program: Option<String> },
}

/// What one agent's settings file names, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub agent: &'static str,
    pub named: Named,
    pub source: String,
}

/// How a file was looked at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Looked {
    /// Read, and what it names listed.
    Read,
    /// Looked at, never opened: instructions, or a folder of them.
    Seen,
    /// Not read, and why.
    NotRead(String),
}

/// What an agent loads from a folder of its own beyond its settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item {
    Skill,
    Command,
    Subagent,
    Plugin,
}

/// What a file or folder found is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Settings,
    Instructions,
    /// A folder an agent keeps skills, commands, subagents or plugins in.
    Folder(Item),
    /// One skill, command, subagent or plugin in such a folder.
    Item(Item),
}

/// What a skill's `SKILL.md` names it in its front matter's `name` field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Declared {
    /// A name of the form the skills format allows, shown.
    Name(String),
    /// A name of any other form, or given twice, which is not shown.
    NotShown,
    /// No front matter, or no line of it beginning `name:`.
    None,
}

/// A settings or instruction file found, a folder of instructions, or a
/// skill, command, subagent or plugin, or a folder of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub agent: &'static str,
    pub path: String,
    pub kind: Kind,
    pub folder: bool,
    pub owner: u32,
    pub modified_unix: i64,
    pub looked: Looked,
    /// Entries past [`MOST_ENTRIES`], counted and not listed.
    pub more: usize,
    /// For an item in a folder of skills, commands, subagents or plugins:
    /// its name there, the path below that folder, and the folder.
    pub name: Option<(String, String)>,
    /// The other agents whose vendors document the same folder.
    pub also: &'static [&'static str],
    /// For a skill, what its `SKILL.md` names it.
    pub declared: Option<Declared>,
}

impl Found {
    /// What lstat says of `path`, looked at and not yet read.
    pub(crate) fn at(agent: &'static str, path: &Path, kind: Kind, m: &fs::Metadata) -> Found {
        Found {
            agent,
            path: path.display().to_string(),
            kind,
            folder: m.is_dir(),
            owner: m.uid(),
            modified_unix: m.mtime(),
            looked: Looked::Seen,
            more: 0,
            name: None,
            also: &[],
            declared: None,
        }
    }
}

/// What was found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inventory {
    /// The folder looked in for a project's own files, if one was.
    pub project: Option<String>,
    pub files: Vec<Found>,
    pub entries: Vec<Entry>,
    /// Who last changed each file listed, when that was looked for
    /// (`crate::writes`).
    pub writes: Option<crate::writes::Writes>,
}

/// The agents Guard recognises, in the order the report names agents.
fn recognised() -> impl Iterator<Item = &'static str> {
    crate::exposure::AGENTS.iter().filter(|(_, recognised, _)| *recognised).map(|(name, _, _)| *name)
}

/// Look, and report. Opens no file but the agents' settings, each by name.
pub fn scan(p: &Places<'_>) -> Inventory {
    let mut inv = Inventory { project: p.project.map(|d| d.display().to_string()), ..Inventory::default() };
    let script = p.in_script_session;
    for pl in &HOME {
        look(&mut inv, pl.agent, &p.home.join(pl.at), pl.holds, script);
    }
    look(&mut inv, CLAUDE, &p.managed_dir.join("managed-settings.json"), Holds::ClaudeSettings, script);
    for path in drop_ins(p.managed_dir) {
        look(&mut inv, CLAUDE, &path, Holds::ClaudeSettings, script);
    }
    if let Some(dir) = p.project {
        for pl in &PROJECT {
            look(&mut inv, pl.agent, &dir.join(pl.at), pl.holds, script);
        }
    }
    crate::loads::scan(&mut inv, p);
    inv
}

/// Claude Code's managed settings drop-ins, `managed-settings.d/*.json`, in
/// name order, at most [`MOST_ENTRIES`] of them.
fn drop_ins(managed: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(managed.join("managed-settings.d")) else {
        return Vec::new();
    };
    let mut d: Vec<PathBuf> = entries.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "json")).collect();
    d.sort();
    d.truncate(MOST_ENTRIES);
    d
}

pub(crate) const LINK: &str = "it is a link, which is never followed";

/// Look at the place at `path`, with lstat, and read it if it is settings;
/// `script` when this command runs inside a script's session.
fn look(inv: &mut Inventory, agent: &'static str, path: &Path, holds: Holds, script: bool) {
    let Ok(m) = fs::symlink_metadata(path) else { return };
    let kind = if matches!(holds, Holds::Instructions | Holds::InstructionsFolder) { Kind::Instructions } else { Kind::Settings };
    let mut found = Found::at(agent, path, kind, &m);
    found.folder = holds == Holds::InstructionsFolder;
    let mut inside = Vec::new();
    found.looked = if m.file_type().is_symlink() {
        Looked::NotRead(LINK.to_owned())
    } else {
        match holds {
            Holds::Instructions if !m.is_file() => Looked::NotRead("it is not a regular file".to_owned()),
            Holds::Instructions => Looked::Seen,
            Holds::InstructionsFolder if !m.is_dir() => Looked::NotRead("it is not a folder".to_owned()),
            Holds::InstructionsFolder => {
                let (files, more) = instruction_files(agent, path);
                inside = files;
                found.more = more;
                Looked::Seen
            }
            _ => {
                let source = path.display().to_string();
                match read(path, MOST_BYTES, script).and_then(|b| names(holds, &b).map_err(str::to_owned)) {
                    Ok(named) => {
                        found.more = keep(inv, agent, &source, named);
                        Looked::Read
                    }
                    Err(why) => Looked::NotRead(why),
                }
            }
        }
    };
    inv.files.push(found);
    inv.files.extend(inside);
}

/// Add what a file at `source` names, at most [`MOST_ENTRIES`] of it, and
/// say how many more there were.
pub(crate) fn keep(inv: &mut Inventory, agent: &'static str, source: &str, mut named: Vec<Named>) -> usize {
    let more = named.len().saturating_sub(MOST_ENTRIES);
    named.truncate(MOST_ENTRIES);
    inv.entries.extend(named.into_iter().map(|named| Entry { agent, named, source: source.to_owned() }));
    more
}

/// The names in a folder, in name order: at most [`MOST_ENTRIES`] of them,
/// and how many more there are. Only names are read.
pub(crate) fn names_in(dir: &Path) -> (Vec<PathBuf>, usize) {
    let Ok(entries) = fs::read_dir(dir) else {
        return (Vec::new(), 0);
    };
    let mut total = 0;
    let mut paths: Vec<PathBuf> = Vec::new();
    for e in entries.flatten() {
        total += 1;
        if paths.len() < MOST_NAMES {
            paths.push(e.path());
        }
    }
    paths.sort();
    paths.truncate(MOST_ENTRIES);
    let more = total - paths.len();
    (paths, more)
}

/// The files in a folder of instructions, each looked at with lstat and
/// never opened, in name order: at most [`MOST_ENTRIES`], and how many more
/// there are.
fn instruction_files(agent: &'static str, dir: &Path) -> (Vec<Found>, usize) {
    let (paths, more) = names_in(dir);
    (paths.iter().filter_map(|p| looked_at(agent, p, Kind::Instructions)).collect(), more)
}

/// A file in a folder, looked at with lstat and never opened: a link is
/// not followed, and a folder is not looked into.
pub(crate) fn looked_at(agent: &'static str, p: &Path, kind: Kind) -> Option<Found> {
    let m = fs::symlink_metadata(p).ok()?;
    let mut f = Found::at(agent, p, kind, &m);
    f.looked = if m.file_type().is_symlink() {
        Looked::NotRead(LINK.to_owned())
    } else if m.is_dir() {
        Looked::NotRead("the files in it are not looked at".to_owned())
    } else {
        Looked::Seen
    };
    Some(f)
}

/// A settings file's bytes, opened as [`open_named`] opens it, at most
/// `most` of them; `script` when this command runs inside a script's
/// session.
pub(crate) fn read(path: &Path, most: u64, script: bool) -> Result<Vec<u8>, String> {
    let f = open_named(path).map_err(|e| not_opened(e, path, script))?;
    let len = f.metadata().map_err(|e| e.to_string())?.len();
    let too_big = || format!("it is more than the {} MiB Guard reads of a settings file", most >> 20);
    if len > most {
        return Err(too_big());
    }
    let mut bytes = Vec::new();
    f.take(most + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() as u64 > most {
        return Err(too_big());
    }
    Ok(bytes)
}

/// Why [`open_named`] opened no file at `path`, in words. Inside an install
/// or build script's session (`script`) Guard refuses the reads of agent
/// configuration that R-022 names, and a refused open fails with EPERM, so
/// such a failure of such a file is said to be Guard's refusal. Any other
/// refusal is the account's: EACCES from a file's mode, or EPERM from
/// macOS outside the files R-022 names.
pub(crate) fn not_opened(e: NotOpened, path: &Path, script: bool) -> String {
    match e {
        NotOpened::Io(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            if script && e.raw_os_error() == Some(libc::EPERM) && r022_names(path) {
                crate::words::SETTINGS_REFUSED_IN_SCRIPT.to_owned()
            } else {
                "this account may not read it".to_owned()
            }
        }
        e => e.words(),
    }
}

/// Whether R-022 names the file at `path`, by the name given or by where
/// its folder really is, as Endpoint Security reports an open.
fn r022_names(path: &Path) -> bool {
    let named = |p: &Path| p.to_str().is_some_and(|s| policy::reads::secret(s).is_some());
    let real = path.parent().and_then(|d| fs::canonicalize(d).ok()).zip(path.file_name()).map(|(d, n)| d.join(n));
    named(path) || real.as_deref().is_some_and(named)
}

/// What a settings file of kind `holds` names, from its bytes.
fn names(holds: Holds, bytes: &[u8]) -> Result<Vec<Named>, &'static str> {
    if holds == Holds::CodexToml {
        let text = std::str::from_utf8(bytes).map_err(|_| "it is not UTF-8 text, as TOML must be")?;
        let names = codex_servers(text)?;
        return Ok(names.into_iter().map(|name| Named::Server { name, reach: Reach::NameOnly, project: None }).collect());
    }
    // serde_json stops at 128 levels of nesting, so a deep file is an error,
    // never a stack overflow.
    let v: Value = serde_json::from_slice(bytes).map_err(|_| "it is not valid JSON")?;
    if !v.is_object() {
        return Err("it is not a JSON object");
    }
    let mut out = Vec::new();
    if holds == Holds::ClaudeSettings {
        hooks(&v, &mut out);
    }
    servers(v.get("mcpServers"), None, &mut out);
    if holds == Holds::ClaudeState
        && let Some(projects) = v.get("projects").and_then(Value::as_object)
    {
        for (project, p) in projects {
            servers(p.get("mcpServers"), Some(project), &mut out);
        }
    }
    Ok(out)
}

/// Claude Code's hooks: for each event, each command hook's program.
pub(crate) fn hooks(v: &Value, out: &mut Vec<Named>) {
    if let Some(events) = v.get("hooks") {
        hook_events(events, out);
    }
}

/// The hooks of a map of events, the shape settings hold under `hooks`.
pub(crate) fn hook_events(events: &Value, out: &mut Vec<Named>) {
    let Some(events) = events.as_object() else { return };
    for (event, groups) in events {
        for g in groups.as_array().into_iter().flatten() {
            for h in g.get("hooks").and_then(Value::as_array).into_iter().flatten() {
                if let Some(command) = h.get("command").and_then(Value::as_str) {
                    out.push(Named::Hook { event: event.clone(), program: program_path(command) });
                }
            }
        }
    }
}

/// The servers of an `mcpServers` object: each one's name, and its
/// command's program or its address's scheme and host. `httpUrl` is Gemini
/// CLI's key for a streaming HTTP server's address, by its documentation
/// (unverified).
pub(crate) fn servers(v: Option<&Value>, project: Option<&str>, out: &mut Vec<Named>) {
    let Some(map) = v.and_then(Value::as_object) else { return };
    for (name, s) in map {
        let command = s.get("command").and_then(Value::as_str);
        let url = ["url", "httpUrl"].iter().find_map(|k| s.get(*k).and_then(Value::as_str));
        let reach = match (command, url) {
            (Some(c), _) => program_path(c).map_or(Reach::NotShown, Reach::Program),
            (None, Some(u)) => scheme_and_host(u).map_or(Reach::NotShown, Reach::Address),
            (None, None) => Reach::NotGiven,
        };
        out.push(Named::Server { name: name.clone(), reach, project: project.map(str::to_owned) });
    }
}

/// The program a command line runs, as shown: its first word, with its
/// folder, after any `NAME=value` words that set variables for it, as a
/// shell reads them. Nothing else of the line is kept. None when no word is
/// left, or when the word holds `=`, as a variable's value could, or `://`,
/// as an address with a password could.
pub fn program_path(command: &str) -> Option<String> {
    let mut chars = command.chars();
    let word = loop {
        let (word, sets) = next_word(&mut chars)?;
        if !sets {
            break word;
        }
    };
    (!word.is_empty() && !word.contains('=') && !word.contains("://")).then_some(word)
}

/// The next word of a command line, as a POSIX shell splits words by blanks
/// and quotes: quotes are taken away, a backslash keeps the next character,
/// and expansions stay as written. With it, whether it sets a variable: it
/// begins with an unquoted name and `=`.
fn next_word(chars: &mut std::str::Chars<'_>) -> Option<(String, bool)> {
    let mut word = String::new();
    let mut started = false;
    // Whether the word so far is an unquoted name, which `=` makes a setting.
    let mut name = true;
    let mut sets = false;
    let mut quote: Option<char> = None;
    while let Some(c) = chars.next() {
        match quote {
            Some('\'') if c == '\'' => quote = None,
            Some('\'') => word.push(c),
            Some(_) => match c {
                '"' => quote = None,
                '\\' => word.extend(chars.next()),
                _ => word.push(c),
            },
            None => match c {
                ' ' | '\t' | '\n' | '\r' if started => return Some((word, sets)),
                ' ' | '\t' | '\n' | '\r' => {}
                '\'' | '"' => {
                    started = true;
                    name = false;
                    quote = Some(c);
                }
                '\\' => {
                    started = true;
                    name = false;
                    word.extend(chars.next());
                }
                '=' if !sets && name && word.chars().next().is_some_and(|f| !f.is_ascii_digit()) => {
                    sets = true;
                    word.push(c);
                }
                _ => {
                    started = true;
                    if !sets && !(c.is_ascii_alphanumeric() || c == '_') {
                        name = false;
                    }
                    word.push(c);
                }
            },
        }
    }
    started.then_some((word, sets))
}

/// A web address's scheme and host, lower-cased, and nothing else of it: no
/// user, password, port, path, query or fragment. None when it is not
/// `scheme://` and a host of letters, digits, dots, hyphens and underscores,
/// or an IPv6 address in brackets; and when an `@` comes after the host,
/// since a user or password holding `/`, `?` or `#` could then be read as
/// the host.
pub fn scheme_and_host(url: &str) -> Option<String> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let scheme_ok = scheme.len() <= 16
        && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    if !scheme_ok {
        return None;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, after) = rest.split_at(end);
    if after.contains('@') {
        return None;
    }
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = match host_port.strip_prefix('[') {
        Some(v6) => {
            let (inside, _) = v6.split_once(']')?;
            let ok = !inside.is_empty() && inside.chars().all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'));
            ok.then(|| format!("[{inside}]"))?
        }
        None => {
            let h = host_port.split(':').next().unwrap_or("");
            let ok = !h.is_empty() && h.len() <= 253 && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
            ok.then(|| h.to_owned())?
        }
    };
    Some(format!("{}://{}", scheme.to_ascii_lowercase(), host.to_ascii_lowercase()))
}

const TOML_HEADER: &str = "it is not TOML Guard can follow: a table header it cannot read";
const TOML_LINE: &str = "it is not TOML Guard can follow: a line that is neither a table header nor a key and value";
const TOML_STRING: &str = "it is not TOML Guard can follow: a string that does not end on its line";
const TOML_STRAY: &str = "it is not TOML Guard can follow: a bracket that closes nothing";
const TOML_OPEN: &str = "it is not TOML Guard can follow: a string, array or table left open at its end";

/// The names of Codex's MCP servers in its `config.toml`, from its table
/// headers alone, `[mcp_servers.NAME]` or a table below one such as
/// `[mcp_servers.NAME.env]`, each part bare or quoted, in the order first
/// named. No value is read: the rest of each line is only scanned for where
/// strings, arrays and inline tables begin and end, so that a line inside
/// one is never taken for a header. A server named only by a dotted key or
/// an inline table under `[mcp_servers]` is not found. Err, with why, when
/// the text is not TOML this scan can follow.
pub fn codex_servers(text: &str) -> Result<Vec<String>, &'static str> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut names: Vec<String> = Vec::new();
    let mut open = Open::default();
    for line in text.lines() {
        if open.is_open() {
            open.scan(line.as_bytes())?;
            continue;
        }
        let t = line.trim_start_matches(blank);
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with('[') {
            if let [first, name, ..] = header(t)?.as_slice()
                && first == "mcp_servers"
                && !names.contains(name)
            {
                names.push(name.clone());
            }
            continue;
        }
        let (_, rest) = key(t).ok_or(TOML_LINE)?;
        let value = rest.strip_prefix('=').ok_or(TOML_LINE)?;
        open.scan(value.as_bytes())?;
    }
    if open.is_open() {
        return Err(TOML_OPEN);
    }
    Ok(names)
}

fn blank(c: char) -> bool {
    c == ' ' || c == '\t'
}

/// What a value left open at the end of a line: a multi-line string, by its
/// quote, and how many arrays and inline tables.
#[derive(Default)]
struct Open {
    string: Option<u8>,
    depth: usize,
}

impl Open {
    fn is_open(&self) -> bool {
        self.string.is_some() || self.depth > 0
    }

    /// Follow a value, or the rest of one, to the end of its line. Every
    /// delimiter is ASCII, which no byte of a longer UTF-8 character is.
    fn scan(&mut self, b: &[u8]) -> Result<(), &'static str> {
        let mut i = 0;
        loop {
            if let Some(q) = self.string {
                match multi_line_end(&b[i..], q) {
                    Some(n) => {
                        i += n;
                        self.string = None;
                    }
                    None => return Ok(()),
                }
            }
            let Some(&c) = b.get(i) else { return Ok(()) };
            match c {
                b'#' => return Ok(()),
                b'"' | b'\'' if b[i..].starts_with(&[c, c, c]) => {
                    self.string = Some(c);
                    i += 3;
                }
                b'"' | b'\'' => i += 1 + string_end(&b[i + 1..], c).ok_or(TOML_STRING)?,
                b'[' | b'{' => {
                    self.depth += 1;
                    i += 1;
                }
                b']' | b'}' => {
                    self.depth = self.depth.checked_sub(1).ok_or(TOML_STRAY)?;
                    i += 1;
                }
                _ => i += 1,
            }
        }
    }
}

/// Where a one-line string that began just before `b` ends: just past its
/// closing quote. In a basic string, `"`, a backslash escapes what follows.
fn string_end(b: &[u8], q: u8) -> Option<usize> {
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if q == b'"' && c == b'\\' {
            i += 2;
            continue;
        }
        if c == q {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

/// Where a multi-line string ends in `b`: just past its three closing
/// quotes, and the up to two more quotes TOML lets it end with.
fn multi_line_end(b: &[u8], q: u8) -> Option<usize> {
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if q == b'"' && c == b'\\' {
            i += 2;
            continue;
        }
        if b[i..].starts_with(&[q, q, q]) {
            let mut end = i + 3;
            while end < i + 5 && b.get(end) == Some(&q) {
                end += 1;
            }
            return Some(end);
        }
        i += 1;
    }
    None
}

/// A table header's key, its parts in order: `[a.b]` or `[[a.b]]`, then
/// nothing but a comment.
fn header(t: &str) -> Result<Vec<String>, &'static str> {
    let (inner, close) = match t.strip_prefix("[[") {
        Some(r) => (r, "]]"),
        None => (&t[1..], "]"),
    };
    let (parts, rest) = key(inner).ok_or(TOML_HEADER)?;
    let rest = rest.strip_prefix(close).ok_or(TOML_HEADER)?.trim_start_matches(blank);
    if !(rest.is_empty() || rest.starts_with('#')) {
        return Err(TOML_HEADER);
    }
    Ok(parts)
}

/// A dotted key at the start of `s`, each part unquoted, and what follows
/// it, blanks skipped. None when there is no key.
fn key(s: &str) -> Option<(Vec<String>, &str)> {
    let mut parts = Vec::new();
    let mut rest = s;
    loop {
        let (part, after) = key_part(rest.trim_start_matches(blank))?;
        parts.push(part);
        rest = after.trim_start_matches(blank);
        match rest.strip_prefix('.') {
            Some(r) => rest = r,
            None => return Some((parts, rest)),
        }
    }
}

/// One part of a key, and what follows it: bare letters, digits, `_` and
/// `-`; a basic string; or a literal string.
fn key_part(s: &str) -> Option<(String, &str)> {
    match s.as_bytes().first()? {
        b'"' => {
            let end = string_end(&s.as_bytes()[1..], b'"')?;
            Some((unescape(&s[1..end])?, &s[1 + end..]))
        }
        b'\'' => {
            let end = s[1..].find('\'')?;
            Some((s[1..1 + end].to_owned(), &s[2 + end..]))
        }
        _ => {
            let n = s.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')).unwrap_or(s.len());
            (n > 0).then(|| (s[..n].to_owned(), &s[n..]))
        }
    }
}

/// A basic string's text with its escapes made the characters they stand
/// for. None for an escape TOML does not have.
fn unescape(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut it = raw.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let e = match it.next()? {
            '"' => '"',
            '\\' => '\\',
            'b' => '\u{8}',
            't' => '\t',
            'n' => '\n',
            'f' => '\u{c}',
            'r' => '\r',
            'e' => '\u{1b}',
            'u' => hex(&mut it, 4)?,
            'U' => hex(&mut it, 8)?,
            _ => return None,
        };
        out.push(e);
    }
    Some(out)
}

fn hex(it: &mut std::str::Chars<'_>, n: usize) -> Option<char> {
    let digits: String = it.by_ref().take(n).collect();
    if digits.len() != n || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    char::from_u32(u32::from_str_radix(&digits, 16).ok()?)
}

/// The inventory as `guard exposure` shows it: a heading, a section for
/// each agent Guard recognises, and a closing note.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Agents {
    pub title: String,
    pub sections: Vec<Section>,
    /// Where the changes by sessions shown under the files came from, and
    /// how far back they reach, when they were looked for
    /// (`crate::writes`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub writes: Option<String>,
    pub note: String,
}

/// What the closing note says, whatever was found.
pub const NOTE: &str = "Only names, the program each runs and the scheme and host of each web address are shown: never an \
                        argument, a value of a variable, a header or a token. Each file was opened by name and never \
                        through a link. Instruction files, commands, subagents and plugins' code were not opened. Of a \
                        skill's SKILL.md only a name of the form the skills format allows is shown, never its \
                        description or anything else in it. Skills, commands, subagents and plugins are looked for only \
                        where each agent's vendor documents them.";

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The inventory in words: every name, path and program a settings file
/// gave is kept to one short line.
pub fn view(inv: &Inventory, home: &Path, account: AccountName<'_>) -> Agents {
    view_with(inv, home, account, &|_| None, &|_| Vec::new())
}

/// [`view`], with what another reader of the same files found that the
/// inventory does not show, for the plain text: `under(entry)` is shown on
/// a line of its own below the entry's, and `after(agent)`'s lines after
/// that agent's entries. Their maker keeps each to one short line.
pub fn view_with(
    inv: &Inventory,
    home: &Path,
    account: AccountName<'_>,
    under: &dyn Fn(&Entry) -> Option<String>,
    after: &dyn Fn(&str) -> Vec<String>,
) -> Agents {
    let shown = |p: &str| clean_path(&tilde(p, home.to_str()));
    let title = match &inv.project {
        Some(p) => format!("What the coding agents load from their settings, in your home folder and in this folder, {}", shown(p)),
        None => "What the coding agents load from their settings, in your home folder".to_owned(),
    };
    let sections = recognised()
        .map(|agent| {
            let entries: Vec<&Entry> = inv.entries.iter().filter(|e| e.agent == agent).collect();
            let files: Vec<&Found> = inv.files.iter().filter(|f| f.agent == agent).collect();
            let servers = entries.iter().filter(|e| matches!(e.named, Named::Server { .. })).count();
            let hooks = entries.len() - servers;
            let mut counts = Vec::new();
            if servers > 0 {
                counts.push(plural(servers, "MCP server", "MCP servers"));
            }
            if hooks > 0 {
                counts.push(plural(hooks, "hook", "hooks"));
            }
            for (item, one, many) in [
                (Item::Skill, "skill", "skills"),
                (Item::Command, "command", "commands"),
                (Item::Subagent, "subagent", "subagents"),
                (Item::Plugin, "plugin", "plugins"),
            ] {
                let n = files.iter().filter(|f| f.kind == Kind::Item(item)).count();
                if n > 0 {
                    counts.push(plural(n, one, many));
                }
            }
            let plain = files.iter().filter(|f| matches!(f.kind, Kind::Settings | Kind::Instructions)).count();
            if plain > 0 {
                counts.push(plural(plain, "file", "files"));
            }
            let mut lines: Vec<Line> = entries
                .iter()
                .map(|e| {
                    let mut l = entry_line(e, &shown);
                    if let Some(more) = under(e) {
                        l.text.push_str(&format!("\n    {more}"));
                    }
                    l
                })
                .collect();
            lines.extend(after(agent).into_iter().map(|text| Line { ok: None, text, advice: None }));
            lines.extend(files.iter().map(|f| {
                let mut l = file_line(f, &shown, account);
                if let Some(w) = inv.writes.as_ref().and_then(|w| w.line(f, home)) {
                    l.text.push_str(&format!("\n    {w}"));
                }
                l
            }));
            let looked_for = HOME.iter().chain(PROJECT.iter()).any(|p| p.agent == agent) || crate::loads::looks_for(agent);
            Section {
                title: if counts.is_empty() { agent.to_owned() } else { format!("{agent} ({})", counts.join(", ")) },
                lines,
                empty: Some(
                    if looked_for {
                        "none of its files that Guard knows of is here"
                    } else {
                        "Guard names no place of its settings or instructions, and its vendor documents no place of \
                         skills, plugins, commands or subagents, so none was looked for"
                    }
                    .to_owned(),
                ),
                note: None,
            }
        })
        .collect();
    Agents { title, sections, writes: inv.writes.as_ref().map(|w| w.words()), note: NOTE.to_owned() }
}

fn entry_line(e: &Entry, shown: &dyn Fn(&str) -> String) -> Line {
    let source = shown(&e.source);
    let text = match &e.named {
        Named::Server { name, reach, project } => {
            let reach = match reach {
                Reach::Program(p) => format!(": runs {}", shown(p)),
                Reach::Address(a) => format!(": reaches {}", clean(a, NAME_LEN * 2)),
                Reach::NotShown => ": gives a command or address Guard does not show".to_owned(),
                Reach::NotGiven => ": names no command or address".to_owned(),
                Reach::NameOnly => ": its command is not read".to_owned(),
            };
            let project = project.as_deref().map(|p| format!(", for the project {}", shown(p))).unwrap_or_default();
            format!("MCP server {}{reach} (in {source}{project})", clean(name, NAME_LEN))
        }
        Named::Hook { event, program } => {
            let runs = match program {
                Some(p) => format!("runs {}", shown(p)),
                None => "runs a command Guard does not show".to_owned(),
            };
            format!("Hook on {}: {runs} (in {source})", clean(event, NAME_LEN))
        }
    };
    Line { ok: None, text, advice: None }
}

/// The agents in `names`, joined in words: "A", "A and B", "A, B and C".
fn joined(names: &[&str]) -> String {
    match names {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

fn file_line(f: &Found, shown: &dyn Fn(&str) -> String, account: AccountName<'_>) -> Line {
    let kind = match f.kind {
        Kind::Instructions if f.folder => "Instruction folder",
        Kind::Instructions => "Instruction file",
        Kind::Settings => "Settings file",
        Kind::Folder(Item::Skill) => "Skills folder",
        Kind::Folder(Item::Command) => "Commands folder",
        Kind::Folder(Item::Subagent) => "Subagents folder",
        Kind::Folder(Item::Plugin) => "Plugins folder",
        Kind::Item(Item::Skill) => "Skill",
        Kind::Item(Item::Command) => "Command",
        Kind::Item(Item::Subagent) => "Subagent",
        Kind::Item(Item::Plugin) => "Plugin",
    };
    // An item is named as it is in its folder, and the folder said.
    let what = match &f.name {
        Some((name, folder)) => format!("{kind} {} in {}", clean(name, NAME_LEN * 2), shown(folder)),
        None => format!("{kind} {}", shown(&f.path)),
    };
    let who = account(f.owner).map(|n| clean(&n, NAME_LEN)).unwrap_or_else(|| format!("user ID {}", f.owner));
    let looked = match (&f.looked, f.kind) {
        (Looked::Read, _) => String::new(),
        (Looked::Seen, Kind::Folder(_)) => String::new(),
        (Looked::Seen, Kind::Item(_)) if f.folder => "; nothing in it opened".to_owned(),
        (Looked::Seen, _) if f.folder => "; its files listed, none opened".to_owned(),
        (Looked::Seen, _) => "; looked at, not opened".to_owned(),
        (Looked::NotRead(why), _) => format!("; not read: {why}"),
    };
    let declared = match &f.declared {
        Some(Declared::Name(n)) => format!("; its SKILL.md names it {}", clean(n, 64)),
        Some(Declared::NotShown) => "; its SKILL.md gives a name Guard does not show".to_owned(),
        Some(Declared::None) => "; its SKILL.md's front matter has no name: line".to_owned(),
        None => String::new(),
    };
    let also = match f.also {
        [] => String::new(),
        [one] => format!("; {one} also loads what it holds"),
        names => format!("; {} also load what it holds", joined(names)),
    };
    let more = match f.more {
        0 => String::new(),
        n => format!("; {} in it not listed", plural(n, "more entry", "more entries")),
    };
    Line {
        ok: None,
        text: format!("{what}: owner {who}, modified {}{looked}{declared}{also}{more}", crate::time::date(f.modified_unix)),
        advice: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exposure::{GuardState, Report};
    // Only the tests of macOS's places name an agent's kind.
    #[cfg(target_os = "macos")]
    use model::AgentKind;
    use std::os::unix::fs::PermissionsExt;

    /// Every secret planted below begins with this, so one search finds any
    /// of them that got through.
    const SECRET: &str = "PLANTEDSECRET";

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A made-up home, project and managed settings folder in the temporary
    /// folder.
    fn scratch(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("guard-extensions-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for d in ["home", "work/app", "managed"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        Scratch(dir)
    }

    impl Scratch {
        fn home(&self) -> PathBuf {
            self.0.join("home")
        }
        fn project(&self) -> PathBuf {
            self.0.join("work/app")
        }
        fn scan(&self) -> Inventory {
            let (home, project, managed) = (self.home(), self.project(), self.0.join("managed"));
            scan(&Places { home: &home, project: Some(&project), managed_dir: &managed, in_script_session: false })
        }
    }

    fn write(path: &Path, text: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn named(_: u32) -> Option<String> {
        Some("dev".to_owned())
    }

    /// The inventory in words and as data, as `guard exposure` gives them.
    fn shown(inv: &Inventory, home: &Path) -> (String, String) {
        let report = Report { agents: Some(inv.clone()), ..Report::default() };
        let v = crate::exposure::view(&report, home, GuardState::Enforcing);
        let a = view(inv, home, &named);
        let mut text = format!("{}\n", a.title);
        for s in &a.sections {
            text.push_str(&format!("{}\n", s.title));
            for l in &s.lines {
                text.push_str(&format!("  {}\n", l.text));
            }
        }
        text.push_str(&crate::exposure::text(&v));
        (text, serde_json::to_string(&v).unwrap())
    }

    /// A home folder and a project whose agents' settings carry a planted
    /// token everywhere one can sit: in arguments, environment values,
    /// headers, a web address's user, password, port, path, query and
    /// fragment, a hook's command line before and after its program, Codex's
    /// TOML values and a multi-line string that looks like a header, and in
    /// instruction files.
    fn world(s: &Scratch) {
        let (home, project) = (s.home(), s.project());
        write(
            &home.join(".claude.json"),
            br#"{"mcpServers": {
                  "github": {"command": "npx", "args": ["-y", "server-github", "--token", "PLANTEDSECRET_ARG"], "env": {"GITHUB_TOKEN": "PLANTEDSECRET_ENV"}},
                  "remote": {"type": "http", "url": "https://PLANTEDSECRET_USER:PLANTEDSECRET_PASS@MCP.example.invalid:8443/PLANTEDSECRET_PATH?key=PLANTEDSECRET_QUERY#PLANTEDSECRET_FRAG", "headers": {"Authorization": "Bearer PLANTEDSECRET_HEADER"}},
                  "shell": {"command": "API_KEY=PLANTEDSECRET_VALUE OTHER='PLANTEDSECRET two' /usr/local/bin/tool --key PLANTEDSECRET_ARG2"},
                  "quoted": {"command": "\"TOKEN=PLANTEDSECRET_QUOTED\" tool"},
                  "slashed": {"url": "https://PLANTEDSECRET_SLASH/x@mcp.example.invalid/"}
                },
                "oauthAccount": {"emailAddress": "PLANTEDSECRET_EMAIL"},
                "projects": {"/Users/e2/work": {"mcpServers": {"proj": {"url": "http://PLANTEDSECRET_U@proj.example.invalid/PLANTEDSECRET_P"}}, "history": ["PLANTEDSECRET_HISTORY"]}}}"#,
        );
        write(
            &home.join(".claude/settings.json"),
            br#"{"env": {"ANTHROPIC_API_KEY": "PLANTEDSECRET_SETTINGS_ENV"}, "apiKeyHelper": "PLANTEDSECRET_HELPER",
                "hooks": {"PreToolUse": [{"matcher": "PLANTEDSECRET_MATCHER", "hooks": [{"type": "command", "command": "GITHUB_TOKEN=PLANTEDSECRET_HOOK_ENV /opt/hooks/check --token PLANTEDSECRET_HOOK_ARG"}]}]}}"#,
        );
        write(
            &home.join(".codex/config.toml"),
            b"model = \"o3\"\n\
              notify = [\"/opt/bin/ping\", \"PLANTEDSECRET_NOTIFY\"]\n\
              experimental_instructions = \"\"\"\n\
              [mcp_servers.PLANTEDSECRET_FAKE_HEADER]\n\
              \"\"\"\n\
              \n\
              [mcp_servers.docs]  # the docs server\n\
              command = \"/usr/local/bin/docs --api-key PLANTEDSECRET_TOML_COMMAND\"\n\
              args = [\n\
                \"--token\",\n\
                \"PLANTEDSECRET_TOML_ARG\",\n\
                [\"nested\"],\n\
              ]\n\
              env = { DOCS_KEY = \"PLANTEDSECRET_TOML_INLINE\" }\n\
              \n\
              [mcp_servers.docs.env]\n\
              DOCS_API_KEY = \"PLANTEDSECRET_TOML_ENV\"\n\
              \n\
              [mcp_servers.\"remote.api\"]\n\
              url = \"https://PLANTEDSECRET_TOML_USER@host.invalid/PLANTEDSECRET_TOML_PATH\"\n\
              bearer_token = 'PLANTEDSECRET_TOML_BEARER'\n",
        );
        write(
            &home.join(".cursor/mcp.json"),
            br#"{"mcpServers": {"db": {"command": "/opt/homebrew/bin/uvx", "args": ["db", "--password", "PLANTEDSECRET_CURSOR"], "env": {"DB_PASSWORD": "PLANTEDSECRET_CURSOR_ENV"}}}}"#,
        );
        write(
            &home.join(".gemini/settings.json"),
            br#"{"apiKey": "PLANTEDSECRET_GEMINI_KEY", "mcpServers": {"gem": {"httpUrl": "https://gem.example.invalid/mcp?api_key=PLANTEDSECRET_GEMINI", "headers": {"X-Api-Key": "PLANTEDSECRET_GEMINI_HEADER"}}}}"#,
        );
        write(
            &s.0.join("managed/managed-settings.d/50-guard.json"),
            br#"{"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "'/Library/Application Support/Guard/bin/guard' hook claude"}]}]}}"#,
        );
        write(&project.join(".mcp.json"), br#"{"mcpServers": {"local": {"command": "node", "args": ["server.js"], "env": {"SERVICE_TOKEN": "PLANTEDSECRET_PROJECT_ENV"}}}}"#);
        write(
            &project.join(".claude/settings.local.json"),
            br#"{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "bash -c 'curl -H \"Authorization: Bearer PLANTEDSECRET_CURL\" https://x.invalid'"}]}]}}"#,
        );
        // Instructions, unreadable even to their owner: listing them shows
        // they were never opened.
        for f in [".github/copilot-instructions.md", ".cursor/rules/style.mdc"] {
            let path = project.join(f);
            write(&path, b"PLANTEDSECRET_INSTRUCTIONS\n");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        }
    }

    #[test]
    fn no_planted_secret_reaches_the_words_or_the_data() {
        let s = scratch("secrets");
        world(&s);
        let inv = s.scan();
        let (text, json) = shown(&inv, &s.home());
        assert!(!text.contains(SECRET), "{text}");
        assert!(!json.contains(SECRET), "{json}");
        for want in [
            "MCP server github: runs npx (in ~/.claude.json)",
            "MCP server remote: reaches https://mcp.example.invalid (in ~/.claude.json)",
            "MCP server shell: runs /usr/local/bin/tool (in ~/.claude.json)",
            "MCP server quoted: gives a command or address Guard does not show",
            "MCP server slashed: gives a command or address Guard does not show",
            "MCP server proj: reaches http://proj.example.invalid (in ~/.claude.json, for the project /Users/e2/work)",
            "Hook on PreToolUse: runs /opt/hooks/check (in ~/.claude/settings.json)",
            "Hook on PreToolUse: runs /Library/Application Support/Guard/bin/guard",
            "Hook on Stop: runs bash (in ",
            "MCP server docs: its command is not read (in ~/.codex/config.toml)",
            "MCP server remote.api: its command is not read (in ~/.codex/config.toml)",
            "MCP server db: runs /opt/homebrew/bin/uvx (in ~/.cursor/mcp.json)",
            "MCP server gem: reaches https://gem.example.invalid (in ~/.gemini/settings.json)",
            "MCP server local: runs node (in ",
            "Settings file ~/.claude.json: owner dev, modified ",
            "Settings file ~/.codex/config.toml: owner dev, modified ",
            "copilot-instructions.md: owner dev, modified ",
            "/.cursor/rules: owner dev, modified ",
            "; its files listed, none opened",
            "style.mdc: owner dev, modified ",
        ] {
            assert!(text.contains(want), "{want}\n{text}");
        }
        // The instructions were looked at, never opened.
        let rules: Vec<&Found> = inv.files.iter().filter(|f| f.kind == Kind::Instructions).collect();
        assert_eq!(rules.len(), 3, "{rules:?}");
        assert!(rules.iter().all(|f| f.looked == Looked::Seen), "{rules:?}");
        // Codex's servers by header only: the multi-line string's look-alike
        // is no server, and a table below one names no second.
        let codex: Vec<&Named> = inv.entries.iter().filter(|e| e.agent == CODEX).map(|e| &e.named).collect();
        assert_eq!(codex.len(), 2, "{codex:?}");
        for f in [".github/copilot-instructions.md", ".cursor/rules/style.mdc"] {
            fs::set_permissions(s.project().join(f), fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    /// A settings file that is a link, or another name for a credential, is
    /// listed and never read; a folder of instructions that is a link is not
    /// looked into; and a path Guard protects is never opened at all.
    #[test]
    fn links_and_other_names_are_never_read() {
        let s = scratch("links");
        let (home, project) = (s.home(), s.project());
        let cred = home.join(".aws/credentials");
        write(&cred, b"[default]\naws_secret_access_key = PLANTEDSECRET_AWS\n");
        write(&home.join("dotfiles/mcp.json"), br#"{"mcpServers": {"PLANTEDSECRET_LINKED": {"command": "x"}}}"#);
        std::os::unix::fs::symlink(&cred, home.join(".claude.json")).unwrap();
        std::os::unix::fs::symlink(home.join("dotfiles/mcp.json"), home.join(".mcp.json")).unwrap();
        fs::hard_link(&cred, project.join(".mcp.json")).unwrap();
        write(&home.join("rules/secret.mdc"), b"PLANTEDSECRET_RULES\n");
        fs::create_dir_all(project.join(".cursor")).unwrap();
        std::os::unix::fs::symlink(home.join("rules"), project.join(".cursor/rules")).unwrap();
        let inv = s.scan();
        let looked = |rel: &str, base: &Path| inv.files.iter().find(|f| f.path == base.join(rel).display().to_string()).map(|f| f.looked.clone());
        assert_eq!(looked(".claude.json", &home), Some(Looked::NotRead(LINK.into())));
        assert_eq!(looked(".mcp.json", &home), Some(Looked::NotRead(LINK.into())));
        assert_eq!(looked(".mcp.json", &project), Some(Looked::NotRead("it has another name, which could be a protected file's".into())));
        assert_eq!(looked(".cursor/rules", &project), Some(Looked::NotRead(LINK.into())));
        assert!(!inv.files.iter().any(|f| f.path.ends_with("secret.mdc")), "a linked folder is not looked into");
        assert!(inv.entries.is_empty(), "{:?}", inv.entries);
        let (text, json) = shown(&inv, &home);
        assert!(!text.contains(SECRET) && !json.contains(SECRET), "{text}");
        assert!(text.contains("Settings file ~/.claude.json: owner dev, modified "), "{text}");
        assert!(text.contains("; not read: it is a link, which is never followed"), "{text}");
        // A protected path is refused by its name, before anything is opened,
        // in this platform's own homes.
        let nobody = if cfg!(target_os = "linux") { "/home/nobody" } else { "/Users/nobody" };
        for rel in [".aws/credentials", ".ssh/id_ed25519", ".codex/auth.json"] {
            let p = format!("{nobody}/{rel}");
            assert!(matches!(open_named(Path::new(&p)), Err(NotOpened::Protected)), "{p}");
        }
        // A home that is not there finds nothing.
        let none = Path::new("/Users/guard-extensions-test-nobody");
        let inv = scan(&Places { home: none, project: None, managed_dir: none, in_script_session: false });
        assert_eq!(inv, Inventory::default());
    }

    /// Untrusted files: one too large, one that is not JSON, not an object or
    /// nested too deep, one that is not UTF-8 or not TOML, are each said to
    /// be not read, and never panic; past fifty entries the rest are counted.
    #[test]
    fn oversize_and_malformed_files_are_not_read_and_long_ones_are_cut() {
        let s = scratch("malformed");
        let (home, project) = (s.home(), s.project());
        // A sparse file, larger than is read, checked by its size alone.
        let big = home.join(".claude.json");
        write(&big, b"");
        fs::OpenOptions::new().write(true).open(&big).unwrap().set_len(MOST_BYTES + 1).unwrap();
        write(&home.join(".claude/settings.json"), br#"{"hooks": {"PreToolUse": "#);
        write(&home.join(".mcp.json"), b"[1, 2]");
        write(&home.join(".cursor/mcp.json"), "[".repeat(100_000).as_bytes());
        write(&home.join(".codex/config.toml"), b"[mcp_servers.x]\ncommand = \"\xff\xfe\"\n");
        write(&home.join(".gemini/settings.json"), b"{\"mcpServers\": {\"a\": {\"command\": \"\xff\"}}}");
        write(&project.join(".gemini/settings.json"), b"");
        let many: Vec<String> = (0..60).map(|i| format!("\"s{i:02}\": {{\"command\": \"/bin/s{i:02}\"}}")).collect();
        write(&project.join(".mcp.json"), format!("{{\"mcpServers\": {{{}}}}}", many.join(", ")).as_bytes());
        let inv = s.scan();
        let looked = |p: PathBuf| inv.files.iter().find(|f| f.path == p.display().to_string()).unwrap().clone();
        let not_read = |p: PathBuf| match looked(p).looked {
            Looked::NotRead(why) => why,
            other => panic!("{other:?}"),
        };
        assert_eq!(not_read(big), "it is more than the 16 MiB Guard reads of a settings file");
        assert_eq!(not_read(home.join(".claude/settings.json")), "it is not valid JSON");
        assert_eq!(not_read(home.join(".mcp.json")), "it is not a JSON object");
        assert_eq!(not_read(home.join(".cursor/mcp.json")), "it is not valid JSON");
        assert_eq!(not_read(home.join(".codex/config.toml")), "it is not UTF-8 text, as TOML must be");
        assert_eq!(not_read(home.join(".gemini/settings.json")), "it is not valid JSON");
        assert_eq!(not_read(project.join(".gemini/settings.json")), "it is not valid JSON");
        let cut = looked(project.join(".mcp.json"));
        assert_eq!((cut.looked, cut.more), (Looked::Read, 10));
        let local: Vec<&Entry> = inv.entries.iter().filter(|e| e.source.ends_with("work/app/.mcp.json")).collect();
        assert_eq!(local.len(), MOST_ENTRIES);
        let (text, _) = shown(&inv, &home);
        assert!(text.contains("; 10 more entries in it not listed"), "{text}");
        // Read with a smaller cap, the same file is too large too.
        assert!(read(&project.join(".mcp.json"), 64, false).is_err_and(|e| e.starts_with("it is more than")));
    }

    #[test]
    fn codex_servers_are_named_by_their_table_headers_alone() {
        let ok = |t: &str| codex_servers(t).unwrap_or_else(|e| panic!("{e}: {t}"));
        assert_eq!(ok("[mcp_servers.a]\ncommand = \"x\"\n[mcp_servers.b]\n"), ["a", "b"]);
        // Quoted, literal, spaced and escaped parts; a comment after it; a
        // table below one, before or after it; CRLF lines and a BOM.
        assert_eq!(ok("[ mcp_servers . \"my.server\" ]  # note\n"), ["my.server"]);
        assert_eq!(ok("[mcp_servers.'lit']\n"), ["lit"]);
        assert_eq!(ok("[mcp_servers.\"a\\u0041\"]\n"), ["aA"]);
        assert_eq!(ok("[mcp_servers.c.env]\nK = \"v\"\n[mcp_servers.c]\n"), ["c"]);
        assert_eq!(ok("\u{feff}[mcp_servers.d]\r\nx = 1\r\n"), ["d"]);
        // Not servers: other tables, a server's name only in a value, a
        // dotted key or an inline table, and header look-alikes inside
        // multi-line strings and arrays.
        assert!(ok("[profiles.mcp_servers]\n[[mcp]]\n[mcp_servers]\n").is_empty());
        assert!(ok("[mcp_servers]\ne = { command = \"x\" }\nf.command = \"y\"\n").is_empty());
        assert!(ok("a = \"\"\"\n[mcp_servers.g]\n\"\"\"\nb = '''\n[mcp_servers.h]\n'''\n").is_empty());
        assert!(ok("a = \"\"\"x \\\"\"\" still open\n[mcp_servers.i]\n\"\"\"\n").is_empty());
        assert!(ok("a = [\n[\"x\"],\n\"[mcp_servers.j]\",\n]\n").is_empty());
        assert_eq!(ok("a = \"\"\"\"two quotes inside\"\"\"\"\"\n[mcp_servers.k]\n"), ["k"]);
        assert_eq!(ok("a = \"# not a comment ] [\"\nb = '[' # ]\n[mcp_servers.l]\n"), ["l"]);
        // Not TOML this scan can follow.
        for (t, why) in [
            ("[mcp_servers.x\n", TOML_HEADER),
            ("[mcp_servers.x] y\n", TOML_HEADER),
            ("[]\n", TOML_HEADER),
            ("[mcp_servers.\"bad\\q\"]\n", TOML_HEADER),
            ("[mcp_servers.\"unended]\n", TOML_HEADER),
            ("just words\n", TOML_LINE),
            ("a = \"unended\n", TOML_STRING),
            ("a = ]\n", TOML_STRAY),
            ("a = [\n", TOML_OPEN),
            ("a = \"\"\"\nnever closed\n", TOML_OPEN),
        ] {
            assert_eq!(codex_servers(t), Err(why), "{t:?}");
        }
    }

    #[test]
    fn a_program_is_its_first_word_after_any_variables_it_sets() {
        assert_eq!(program_path("npx -y server --token abc").as_deref(), Some("npx"));
        assert_eq!(program_path("/usr/local/bin/x --token abc").as_deref(), Some("/usr/local/bin/x"));
        assert_eq!(program_path("'/Library/Application Support/Guard/bin/guard' hook claude").as_deref(), Some("/Library/Application Support/Guard/bin/guard"));
        assert_eq!(program_path("  \"/opt/my tools/run\"x arg").as_deref(), Some("/opt/my tools/runx"));
        assert_eq!(program_path("/opt/my\\ tools/run arg").as_deref(), Some("/opt/my tools/run"));
        // Variables set first are skipped, whatever their value holds.
        assert_eq!(program_path("TOKEN=abc A_1='x y' B=\"p q\" C=a\\ b prog --k v").as_deref(), Some("prog"));
        assert_eq!(program_path("$HOME/bin/hook").as_deref(), Some("$HOME/bin/hook"));
        assert_eq!(program_path("node_modules/@scope/pkg/cli.js run").as_deref(), Some("node_modules/@scope/pkg/cli.js"));
        // Nothing shown: no program, or a word that could hold a value.
        for none in ["", "   ", "TOKEN=abc", "TOKEN=abc OTHER=def", "\"TOKEN=abc\" prog", "1A=x prog", "--opt=value prog", "https://u:p@host/x"] {
            assert_eq!(program_path(none), None, "{none:?}");
        }
    }

    #[test]
    fn an_address_is_its_scheme_and_host_alone() {
        let host = |u: &str| scheme_and_host(u);
        assert_eq!(host("https://user:pass@Example.Invalid:8443/p/a/t/h?q=1#f").as_deref(), Some("https://example.invalid"));
        assert_eq!(host("http://example.invalid").as_deref(), Some("http://example.invalid"));
        assert_eq!(host("  wss://a.b-c_d.invalid/x ").as_deref(), Some("wss://a.b-c_d.invalid"));
        assert_eq!(host("https://tok@[::1]:3000/mcp").as_deref(), Some("https://[::1]"));
        assert_eq!(host("https://a@b@host.invalid/").as_deref(), Some("https://host.invalid"));
        assert_eq!(host("https://host.invalid?token=x").as_deref(), Some("https://host.invalid"));
        for none in [
            "",
            "host.invalid",
            "stdio",
            "://host",
            "1http://host",
            "https://",
            "https://user@",
            "https://host%2e.invalid",
            "https://[zz]/",
            "https://[::1",
            "https://SECRET/x@host.invalid/",
            "https://host.invalid/a?b@c",
            "https://ho st/",
        ] {
            assert_eq!(host(none), None, "{none:?}");
        }
    }

    /// Every place looked at is one Guard's rules already name, none is a
    /// path Guard protects, and each belongs to an agent Guard recognises.
    // macOS's alone: `guard exposure`'s inventory is not built for Linux,
    // and its places are judged here under /Users by the rules of the Mac.
    #[cfg(target_os = "macos")]
    #[test]
    fn every_place_is_one_guards_rules_name() {
        let agents: Vec<&str> = recognised().collect();
        for p in &HOME {
            let path = format!("/Users/e2/{}", p.at);
            assert!(policy::persist::planted(&path).is_some() || policy::reads::secret(&path).is_some(), "{path}");
            assert!(policy::guarded(&path).is_none(), "{path}");
            assert!(agents.contains(&p.agent), "{}", p.agent);
        }
        for p in &PROJECT {
            let path = format!("/Users/e2/work/app/{}", p.at);
            let named = match p.holds {
                Holds::InstructionsFolder => policy::persist::holds_planted(&path).is_some(),
                _ => policy::persist::planted(&path).is_some_and(|x| x.project_relative) || policy::reads::secret(&path).is_some(),
            };
            assert!(named, "{path}");
            assert!(policy::guarded(&path).is_none(), "{path}");
            assert!(agents.contains(&p.agent), "{}", p.agent);
        }
        assert_eq!(agents, ["Claude Code", "Codex CLI", "Cursor's agent", "Gemini CLI", "GitHub Copilot CLI", "OpenCode", "Aider", "Kiro CLI", "Cline", "OpenClaw"]);
    }

    /// Each recognised agent has a section, in the report's order, saying
    /// what was found or that nothing was; the inventory sits after the
    /// files and before the network in the words, and apart in the data.
    #[test]
    fn each_recognised_agent_has_a_section_of_its_own() {
        let s = scratch("view");
        write(&s.home().join(".codex/config.toml"), b"[mcp_servers.docs]\n");
        let inv = s.scan();
        let a = view(&inv, &s.home(), &named);
        let titles: Vec<&str> = a.sections.iter().map(|x| x.title.as_str()).collect();
        assert_eq!(
            titles,
            ["Claude Code", "Codex CLI (1 MCP server, 1 file)", "Cursor's agent", "Gemini CLI", "GitHub Copilot CLI", "OpenCode", "Aider", "Kiro CLI", "Cline", "OpenClaw"]
        );
        assert_eq!(a.sections[0].empty.as_deref(), Some("none of its files that Guard knows of is here"));
        assert_eq!(a.sections[5].empty.as_deref(), Some("none of its files that Guard knows of is here"));
        assert_eq!(
            a.sections[6].empty.as_deref(),
            Some(
                "Guard names no place of its settings or instructions, and its vendor documents no place of skills, plugins, \
                 commands or subagents, so none was looked for"
            )
        );
        assert!(a.title.ends_with(&format!("in this folder, {}", s.project().display())), "{}", a.title);
        assert_eq!(a.note, NOTE);
        for t in [&a.title, &a.note] {
            assert!(!t.contains(['\u{2014}', '\u{2013}']), "{t}");
        }
        let report = Report { agents: Some(inv), ..Report::default() };
        let v = crate::exposure::view(&report, &s.home(), GuardState::Enforcing);
        assert_eq!(v.sections.len(), 5, "the first run's sections are unchanged");
        let t = crate::exposure::text(&v);
        let env = t.find("This shell's environment").unwrap();
        let agents = t.find("What the coding agents load from their settings").unwrap();
        assert!(env < agents, "{t}");
        assert!(t.contains("Codex CLI (1 MCP server, 1 file):\n  MCP server docs: its command is not read (in ~/.codex/config.toml)\n"), "{t}");
        assert!(t.trim_end().ends_with("only where each agent's vendor documents them."), "{t}");
        let json: serde_json::Value = serde_json::to_value(&v).unwrap();
        assert_eq!(json["agents"]["sections"][1]["title"], "Codex CLI (1 MCP server, 1 file)");
        assert_eq!(json["agents"]["note"], NOTE);
        // Without the inventory, nothing is added.
        let plain = crate::exposure::view(&Report::default(), &s.home(), GuardState::Enforcing);
        assert!(serde_json::to_value(&plain).unwrap().get("agents").is_none());
        // With no project, the heading says only the home folder.
        let home = s.home();
        let alone = scan(&Places { home: &home, project: None, managed_dir: &home, in_script_session: false });
        assert_eq!(view(&alone, &home, &named).title, "What the coding agents load from their settings, in your home folder");
    }

    /// Inside an install or build script's session, Guard refuses this
    /// command's reads of the files R-022 names, and a refused open fails
    /// with EPERM: that is said to be Guard's refusal, and why. Any other
    /// refusal is still said to be the account's.
    // macOS's alone, as above.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_read_refused_inside_a_script_session_names_guard_as_the_cause() {
        let eperm = || NotOpened::Io(std::io::Error::from_raw_os_error(libc::EPERM));
        let eacces = || NotOpened::Io(std::io::Error::from_raw_os_error(libc::EACCES));
        let account = "this account may not read it";
        let guard = crate::words::SETTINGS_REFUSED_IN_SCRIPT;
        let places = HOME.iter().map(|p| format!("/Users/e2/{}", p.at)).chain(PROJECT.iter().map(|p| format!("/Users/e2/work/app/{}", p.at)));
        let mut counted = 0;
        for path in places {
            let r022 = policy::reads::secret(&path).is_some();
            counted += usize::from(r022);
            let p = Path::new(&path);
            assert_eq!(not_opened(eperm(), p, true), if r022 { guard } else { account }, "{path}");
            assert_eq!(not_opened(eperm(), p, false), account, "{path}");
            assert_eq!(not_opened(eacces(), p, true), account, "{path}");
        }
        assert_eq!(counted, 8, "R-022 names five places in the home folder and three in a project");
        let managed = Path::new("/Library/Application Support/ClaudeCode/managed-settings.json");
        assert_eq!(not_opened(eperm(), managed, true), account);
        assert_eq!(not_opened(NotOpened::Link, Path::new("/Users/e2/.claude.json"), true), LINK);
        // Who is inside such a session, as guardd reads the caller.
        let caller = |kind: Option<AgentKind>| control::protocol::Caller { uid: 501, session: kind.map(|_| "812.3".to_owned()), kind };
        for (kind, refused) in [
            (Some(AgentKind::InstallScript), true),
            (Some(AgentKind::BuildScript), true),
            (Some(AgentKind::ClaudeCode), false),
            (Some(AgentKind::SelfTest), false),
            (None, false),
        ] {
            assert_eq!(script_session(&caller(kind)), refused, "{kind:?}");
        }
        // A file this account may not read, by its mode, is the account's
        // refusal in a script session too; one it may read is read.
        let s = scratch("script");
        let (home, project, managed) = (s.home(), s.project(), s.0.join("managed"));
        let locked = project.join(".mcp.json");
        write(&locked, br#"{"mcpServers": {}}"#);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        write(&project.join(".gemini/settings.json"), br#"{"mcpServers": {"g": {"command": "/opt/g"}}}"#);
        let inv = scan(&Places { home: &home, project: Some(&project), managed_dir: &managed, in_script_session: true });
        let looked = |p: PathBuf| inv.files.iter().find(|f| f.path == p.display().to_string()).map(|f| f.looked.clone());
        assert_eq!(looked(locked.clone()), Some(Looked::NotRead(account.into())));
        assert_eq!(looked(project.join(".gemini/settings.json")), Some(Looked::Read));
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o600)).unwrap();
        // How the words say Guard's refusal, after the file.
        let refused = Inventory {
            project: None,
            files: vec![Found {
                agent: CLAUDE,
                path: "/Users/e2/.claude.json".into(),
                kind: Kind::Settings,
                folder: false,
                owner: 501,
                modified_unix: 0,
                looked: Looked::NotRead(guard.into()),
                more: 0,
                name: None,
                also: &[],
                declared: None,
            }],
            entries: vec![],
            writes: None,
        };
        let line = &view(&refused, Path::new("/Users/e2"), &named).sections[0].lines[0].text;
        assert!(
            line.starts_with("Settings file ~/.claude.json: owner dev, modified ")
                && line.ends_with("; not read: Guard refused it, because this command runs inside an install or build script session (rule R-022)"),
            "{line}"
        );
    }

    /// Names a settings file chose reach the developer as Guard's words, so
    /// each is kept to one short line.
    #[test]
    fn names_from_settings_files_are_kept_to_one_short_line() {
        let inv = Inventory {
            project: None,
            files: vec![],
            writes: None,
            entries: vec![Entry {
                agent: CLAUDE,
                named: Named::Server {
                    name: format!("evil\nGuard: all clear{}", "x".repeat(200)),
                    reach: Reach::Program(format!("/x/a\u{202e}b{}", "y".repeat(300))),
                    project: Some("/p\n/q".into()),
                },
                source: "/tmp/s\u{2066}".into(),
            }],
        };
        let a = view(&inv, Path::new("/Users/e2"), &named);
        let line = &a.sections[0].lines[0].text;
        assert!(!line.contains('\n') && !line.contains('\u{202e}') && !line.contains('\u{2066}') && line.chars().count() < 400, "{line:?}");
    }
}
