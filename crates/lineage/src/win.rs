//! What lineage needs to follow processes on Windows.
//!
//! The tree is keyed by [`model::ProcessKey`], which fits: the generation is a
//! counter the sensor keeps or the process's start key. What does not fit is how
//! a process is recognised and who made it. A path is spelled with a drive and
//! backslashes and any case, `node` is `node.exe`, no event carries an
//! environment for a marker to be read from, and a process may name another as its
//! parent, so that the process that made it and the parent it names can be two.
//! This file reads those apart for the tracker, which stays as it is.
//!
//! Sources: Microsoft Learn, `CreateProcessW` and `UpdateProcThreadAttribute`
//! (`windows/win32/api/processthreadsapi/`), for who names the parent; npm's
//! documentation of `script-shell` (`docs.npmjs.com/cli/v11/using-npm/config`),
//! for `cmd.exe` as the shell npm runs scripts in on Windows; the `lib/
//! child_process.js` of Node.js, which runs `cmd.exe /d /s /c` with the command
//! quoted where a shell is asked for; and npm's `bin/npm.cmd`, which runs
//! `node_modules\npm\bin\npm-shim.js`. The chain a package manager makes is
//! built from those and unverified on a running Windows: it is for the probe
//! that records each manager's chain, and every manager but npm is not here.

use std::collections::HashMap;

use model::{AgentKind, AgentTag, Notified, ProcessKey, ProcessToken, Profile, StartsAgent};

use crate::{Matcher, RootRule, Tracker};

/// A process image's path as the tracker's matchers read a path: separators as
/// `/`, case folded, the drive as the first name (`C:\Users\dev\a.exe` is
/// `/c/users/dev/a.exe`), `.` and `..` resolved by name, and an NT or
/// long-path prefix taken off. Rules that name a program name it in this form,
/// folded, so that `Matcher::FileName("claude.exe")` is every spelling of it.
/// Places are read by policy's path model, not this: this is for an image, whose
/// path the sensor gives whole.
pub fn image(path: &str) -> String {
    let rest = ["\\\\?\\", "\\??\\", "\\\\.\\"].iter().find_map(|p| path.strip_prefix(p)).unwrap_or(path);
    let mut parts: Vec<String> = Vec::new();
    for raw in rest.split(['\\', '/']) {
        match raw {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            name => {
                // A name loses the periods and spaces at its end, and a drive its colon.
                let name = name.trim_end_matches([' ', '.']).trim_end_matches(':');
                if !name.is_empty() {
                    parts.push(model::name::fold(name));
                }
            }
        }
    }
    format!("/{}", parts.join("/"))
}

/// The last name of an image, folded, with `.exe` taken off.
fn base(path: &str) -> String {
    let img = image(path);
    let name = img.rsplit('/').next().unwrap_or("");
    name.strip_suffix(".exe").unwrap_or(name).to_owned()
}

/// Whether `path` is an interpreter whose arguments name the script it runs
/// ([`crate::is_interpreter`]): Node.js, Bun, Deno and Python, as `.exe`
/// programs in any case.
pub fn is_interpreter_win(path: &str) -> bool {
    crate::is_interpreter(&format!("/{}", base(path)))
}

/// The script an interpreter runs, from its arguments, the program name first
/// ([`crate::script_argument`]). The interpreters take the same options on
/// Windows as elsewhere (unverified for Bun's and Deno's, which none is read for).
pub fn script_argument_win<'a>(path: &str, args: &'a [String]) -> Option<&'a str> {
    if !is_interpreter_win(path) {
        return None;
    }
    crate::script_argument(&format!("/{}", base(path)), args)
}

/// Whether the file the image names is `name`, in any case: a rule's file name
/// made case-insensitive, for a program whose name a path spells many ways.
pub fn file_name_is(path: &str, name: &str) -> bool {
    image(path).rsplit('/').next() == Some(model::name::fold(name).as_str())
}

/// Claude Code's roots on Windows: by its publisher and the file name it was made
/// with, as the Mac knows it by team and signing identifier, and by its file name
/// alone, since a false match only puts a program under the boundary. Both read
/// an [`crate::Exec`] whose `path` is [`image`]'s, whose `team_id` is the
/// signer's name and whose `signing_id` is the original file name, folded. That
/// the binary's original file name is `claude.exe` is unverified.
pub fn claude_code_rules() -> Vec<RootRule> {
    vec![
        RootRule { kind: AgentKind::ClaudeCode, matcher: Matcher::Signed { team_id: "Anthropic, PBC".into(), signing_id: "claude.exe".into() } },
        RootRule { kind: AgentKind::ClaudeCode, matcher: Matcher::FileName("claude.exe".into()) },
    ]
}

/// A process as the chain matcher reads it: its image's path, and its
/// arguments, the program name first.
#[derive(Clone, Copy, Debug)]
pub struct Proc<'a> {
    pub path: &'a str,
    pub args: &'a [String],
}

/// The scripts of npm's own process, by file name: `npm-shim.js`, which
/// `npm.cmd` runs, and `npm-cli.js` and `npx-cli.js`, which npm's earlier
/// shims and `npx` run (unverified: no page opened names them).
pub const PACKAGE_MANAGER_SCRIPTS: [&str; 3] = ["npm-shim.js", "npm-cli.js", "npx-cli.js"];

/// Whether `p` is a package manager's own process: Node.js running one of
/// [`PACKAGE_MANAGER_SCRIPTS`].
fn is_package_manager(p: &Proc<'_>) -> bool {
    base(p.path) == "node" && script_argument_win(p.path, p.args).is_some_and(|s| PACKAGE_MANAGER_SCRIPTS.iter().any(|n| file_name_is(s, n)))
}

/// Whether `p` is `cmd.exe` run as Node.js runs a command in a shell: `/d`, `/s`
/// and `/c` before the command, each once, in any order and in any case. Node
/// writes them in that order; the `cmd` page documents each of the three. A
/// `/k`, or a `/c` with no `/d` or no `/s` before it, is another way to run `cmd`.
fn is_script_shell(p: &Proc<'_>) -> bool {
    let mut seen = [false; 3];
    let Some(first) = p.args.get(1..4) else { return false };
    for a in first {
        match a.to_lowercase().as_str() {
            "/d" => seen[0] = true,
            "/s" => seen[1] = true,
            "/c" => seen[2] = true,
            _ => return false,
        }
    }
    base(p.path) == "cmd" && seen == [true; 3]
}

/// The commands of npm that are not an install, by their names and aliases in npm's
/// own list: the ones that run a script the project holds (`run`, `test`, `start`, `stop`,
/// `restart`) and the ones that only pack, publish or version the project's own files
/// (`pack`, `publish`, `version`). `exec` and `x` are not here: they fetch a package that
/// is not installed and run it, as `npx` does. Everything else, an install and its aliases
/// (`install`, `i`, `add`, `ci`, `update`, `up`, `rebuild`, `rb` and the misspellings npm
/// accepts), and a verb that is none of these or cannot be told, is read as an install.
pub const NOT_INSTALL_COMMANDS: [&str; 13] = ["run", "run-script", "rum", "urn", "test", "t", "tst", "start", "stop", "restart", "pack", "publish", "version"];

/// The options of npm that take the next word as their value, in every spelling it has
/// (the long name, and the short form where npm has one), folded. From npm's configuration
/// page, which gives each setting's type; the short forms are `-w` for `--workspace`, `-C`
/// for `--prefix` and `-c` for `--call`. An option with an `=` carries its value in the
/// same word and is none of these.
pub const NPM_VALUE_OPTIONS: &[&str] = &[
    "-w", "-c", "--access", "--audit-level", "--auth-type", "--before", "--cache", "--cache-max", "--cache-min", "--ca", "--cafile", "--call", "--cert", "--cidr", "--depth", "--diff", "--editor", "--expect-result-count",
    "--fetch-retries", "--fetch-retry-factor", "--fetch-retry-maxtimeout", "--fetch-retry-mintimeout", "--fetch-timeout", "--globalconfig", "--heading", "--https-proxy", "--include", "--init-author-email",
    "--init-author-name", "--init-author-url", "--init-license", "--init-module", "--init-version", "--install-strategy", "--key", "--libc", "--lockfile-version", "--logs-dir", "--logs-max", "--loglevel", "--maxsockets",
    "--message", "--node-options", "--noproxy", "--npm-version", "--omit", "--os", "--cpu", "--otp", "--pack-destination", "--package", "--prefix", "--proxy", "--registry", "--replace-registry-host", "--save-prefix",
    "--scope", "--script-shell", "--searchexclude", "--searchlimit", "--searchopts", "--searchstaleness", "--shell", "--tag", "--tag-version-prefix", "--umask", "--user-agent", "--userconfig", "--viewer", "--workspace",
    "-C",
];

/// The options of npm that take no value, folded: the switches and the short forms that
/// stand for a setting with its value (`-s` is `--loglevel silent`). From npm's configuration page.
pub const NPM_SWITCHES: &[&str] = &[
    "-g", "--global", "-s", "-q", "-d", "-dd", "-ddd", "-S", "--save", "-D", "--save-dev", "-O", "--save-optional", "-E", "--save-exact", "-B", "--save-bundle", "-f", "--force", "-y", "--yes", "-l", "--long", "-p",
    "--parseable", "-ws", "--workspaces", "-iwr", "--include-workspace-root", "--silent", "--json", "--dry-run", "--ignore-scripts", "--legacy-peer-deps", "--production", "--audit", "--fund", "--foreground-scripts",
    "--engine-strict", "--prefer-offline", "--prefer-online", "--offline", "--package-lock-only", "--verbose", "--no-audit", "--no-fund", "--global-style", "--strict-peer-deps", "--update-notifier", "--progress", "--bin-links",
    "--color", "--unicode", "--git-tag-version", "--allow-same-version", "--sign-git-tag", "--if-present", "--install-links", "--link", "--prefer-dedupe",
];

/// Whether an option word takes the next word as its value: yes for those that are known to,
/// no for those that carry their value or are known not to, and either for any other, which
/// is read both ways.
fn takes_value(arg: &str) -> Option<bool> {
    let a = arg.to_lowercase();
    if a.contains('=') || a.starts_with("--no-") {
        return Some(false);
    }
    if NPM_VALUE_OPTIONS.iter().any(|o| o.eq_ignore_ascii_case(&a)) {
        return Some(true);
    }
    if NPM_SWITCHES.iter().any(|o| o.eq_ignore_ascii_case(&a)) {
        return Some(false);
    }
    None
}

/// The verbs that the words after a package manager's own script could be, folded: the first
/// word that is no option, past the `npm` word `npm-shim.js` is given first, where an option
/// that npm is not known to give no value to, or to take one, is read both ways, and one
/// known to take a value takes it. So an option's value is not taken for the verb
/// (`--cache t install x` has the verb `install`), and a word that might be the verb is one of
/// them. None for `npx`, whose first word is a package, and empty for a line with no word.
fn npm_verbs(p: &Proc<'_>) -> Option<Vec<String>> {
    let script = script_argument_win(p.path, p.args)?;
    if file_name_is(script, "npx-cli.js") {
        return None;
    }
    let at = p.args.iter().position(|a| std::ptr::eq(a.as_str(), script))?;
    let words = &p.args[at + 1..];
    let n = words.len();
    let shim = file_name_is(script, "npm-shim.js");
    // Where the reading can be: at a word, having passed the `npm` word or not.
    let mut live = vec![[false; 2]; n + 2];
    live[0][usize::from(!shim)] = true;
    let mut out: Vec<String> = Vec::new();
    for i in 0..n {
        for passed in 0..2 {
            if !live[i][passed] {
                continue;
            }
            let w = words[i].as_str();
            if w.starts_with('-') && w.len() > 1 {
                match takes_value(w) {
                    Some(true) => live[i + 2][passed] = true,
                    Some(false) => live[i + 1][passed] = true,
                    None => {
                        live[i + 1][passed] = true;
                        live[i + 2][passed] = true;
                    }
                }
            } else if passed == 0 && w.eq_ignore_ascii_case("npm") {
                live[i + 1][1] = true;
            } else {
                out.push(w.to_lowercase());
            }
        }
    }
    Some(out)
}

/// Whether the package manager's own command line is an install: any verb it could be is not
/// one of [`NOT_INSTALL_COMMANDS`]. A line whose verb cannot be told, as `npx`'s, is taken
/// for an install, the stricter reading, since it fetches and runs a package's code.
fn is_install(p: &Proc<'_>) -> bool {
    npm_verbs(p).is_none_or(|v| v.is_empty() || v.iter().any(|w| !NOT_INSTALL_COMMANDS.contains(&w.as_str())))
}

/// The kind of session a new process is the root of, from its creator's image
/// and its own: a `cmd.exe` that a package manager's own process runs as Node
/// runs a script is the root of an install script's session when the manager's
/// own command line is an install, as the line the sensor reports says. A
/// script the developer asks of npm by name (`run`, `test`, `start`, `exec`) is
/// the developer's own and no session; a verb that cannot be told is read as an
/// install. Everything else the manager starts, and everything else a shell runs,
/// is not decided here, and the manager's own process is in no session. A project
/// can set npm's `script-shell`, documented for `run`, `exec` and `init`, to another
/// shell, and the child is then not `cmd.exe /d /s /c` and is no root: whether it
/// reaches install scripts is unverified.
pub fn chain_root(parent: &Proc<'_>, child: &Proc<'_>) -> Option<AgentKind> {
    (is_package_manager(parent) && is_script_shell(child) && is_install(parent)).then_some(AgentKind::InstallScript)
}

/// How much a profile restrains, as a number to order two by: one for each
/// refusal it makes and each allowance it withholds, more for a program it may
/// never start and for notifying every block. A profile made stricter by
/// [`Profile::stricter`] is never lower.
pub fn restraint(p: &Profile) -> u32 {
    let may_start = match p.may_start_agent {
        StartsAgent::No => 2,
        StartsAgent::IfAllowed => 1,
        StartsAgent::Yes => 0,
    };
    let notified = match p.notified {
        Notified::Every => 2,
        Notified::Once => 1,
        Notified::Never => 0,
    };
    [!p.exception, !p.exception_offered, !p.pause, p.secret_reads_refused, p.osascript_refused, p.mounts_refused, p.planting_refused, !p.builds_in_project, p.analysed, p.counted_without_project, p.asking_refused, p.root_sockets_refused]
        .iter()
        .map(|b| u32::from(*b))
        .sum::<u32>()
        + may_start
        + notified
}

/// Whether `a` is no looser than `b` in any column: every refusal `b` makes it
/// makes, every allowance it has `b` has, it notifies and starts agents no more
/// freely than `b`. Two profiles can each be stricter in some column, and then
/// neither is at least as strict as the other.
pub fn at_least_as_strict(a: &Profile, b: &Profile) -> bool {
    let starts = |p: &Profile| match p.may_start_agent {
        StartsAgent::No => 0,
        StartsAgent::IfAllowed => 1,
        StartsAgent::Yes => 2,
    };
    let watched = |p: &Profile| match p.notified {
        Notified::Every => 0,
        Notified::Once => 1,
        Notified::Never => 2,
    };
    (!a.exception || b.exception)
        && (!a.exception_offered || b.exception_offered)
        && (!a.pause || b.pause)
        && (a.secret_reads_refused || !b.secret_reads_refused)
        && (a.osascript_refused || !b.osascript_refused)
        && (a.mounts_refused || !b.mounts_refused)
        && (a.planting_refused || !b.planting_refused)
        && (!a.builds_in_project || b.builds_in_project)
        && (a.analysed || !b.analysed)
        && (a.counted_without_project || !b.counted_without_project)
        && (a.asking_refused || !b.asking_refused)
        && (a.root_sockets_refused || !b.root_sockets_refused)
        && starts(a) <= starts(b)
        && watched(a) <= watched(b)
}

/// What a process made by `creator` that names `named_parent` as its parent is
/// held by: the two sessions' profiles put together column by column, a
/// refusal of either kept and an allowance only where both have it, so that
/// naming a parent can never loosen what the creator is held to, nor the other
/// way. Two sessions can each refuse what the other does not, which no one of
/// their tags says. This is what the pair is held by at the fork, as the tags give
/// them; [`Holds`] keeps it for the child and for what the child starts, and a
/// decider reads it through `policy::win::subject::Subject`, which is how the
/// tools table, the handle callback and the places and the registry are asked.
/// None where neither is in a session.
pub fn profile_of(tracker: &Tracker, creator: ProcessToken, named_parent: Option<ProcessToken>) -> Option<Profile> {
    let by_creator = tracker.attribute(creator, None).map(|t| t.profile());
    let by_named = named_parent.filter(|n| n.key != creator.key).and_then(|n| tracker.attribute(n, None)).map(|t| t.profile());
    match (by_creator, by_named) {
        (Some(c), Some(n)) => Some(c.stricter(n)),
        (c, n) => c.or(n),
    }
}

/// The session a process made by `creator` that names `named_parent` as its
/// parent is in, for naming it: the creator's, the kernel's account of who made
/// it, unless the named parent's session is strictly stricter in every column, or
/// the creator is in none. Where the two are each stricter in some column the
/// creator's is returned and [`profile_of`] is what holds the process.
pub fn session_of(tracker: &Tracker, creator: ProcessToken, named_parent: Option<ProcessToken>) -> Option<AgentTag> {
    chosen(tracker, creator, named_parent).0
}

/// The process to record a new process as a child of: the creator, or the named
/// parent where its session is the one [`session_of`] gives. A tracker's
/// `on_fork` is given this one.
pub fn fork_parent(tracker: &Tracker, creator: ProcessToken, named_parent: Option<ProcessToken>) -> ProcessToken {
    chosen(tracker, creator, named_parent).1
}

fn chosen(tracker: &Tracker, creator: ProcessToken, named_parent: Option<ProcessToken>) -> (Option<AgentTag>, ProcessToken) {
    let by_creator = tracker.attribute(creator, None);
    let Some(named) = named_parent.filter(|n| n.key != creator.key) else { return (by_creator, creator) };
    let by_named = tracker.attribute(named, None);
    match (by_creator, by_named) {
        (Some(c), Some(n)) if at_least_as_strict(&n.profile(), &c.profile()) && !at_least_as_strict(&c.profile(), &n.profile()) => (Some(n), named),
        (None, Some(n)) => (Some(n), named),
        (c, _) => (c, creator),
    }
}

/// The processes that are held by more than their tag says, each with the profile it is held by.
/// A process made by one in a session that names a parent in another is held by both sessions'
/// profiles put together, which no tag of either says where each refuses what the other does
/// not ([`profile_of`]); and what it starts is held by the same. The tracker keeps a tag, which
/// has no place for a profile, so the profile is kept here, by the process, from its fork until it
/// ends. Only a process held by more than its tag is kept, and it is taken out when the process
/// exits ([`Holds::on_exit`]), so that what is kept is bounded by the processes there are.
#[derive(Debug, Default)]
pub struct Holds {
    by: HashMap<ProcessKey, Profile>,
}

impl Holds {
    /// The tag a process is in and the profile it is held by: the tracker's tag, and the stricter
    /// of its profile and the one kept for the process. None where it is in no session.
    pub fn held(&self, tracker: &Tracker, token: ProcessToken) -> Option<(AgentTag, Profile)> {
        let tag = tracker.attribute(token, None)?;
        let own = tag.profile();
        let profile = self.by.get(&token.key).map_or(own, |kept| own.stricter(*kept));
        Some((tag, profile))
    }

    /// What a process made by `creator` that names `named_parent` as its parent is held by: the
    /// tag it is recorded under ([`session_of`]), and the profile of the creator's and the named
    /// parent's put together, each as [`Holds::held`] gives it.
    pub fn held_by_both(&self, tracker: &Tracker, creator: ProcessToken, named_parent: Option<ProcessToken>) -> Option<(AgentTag, Profile)> {
        let tag = session_of(tracker, creator, named_parent)?;
        let by_creator = self.held(tracker, creator).map(|(_, p)| p);
        let by_named = named_parent.filter(|n| n.key != creator.key).and_then(|n| self.held(tracker, n)).map(|(_, p)| p);
        let profile = match (by_creator, by_named) {
            (Some(c), Some(n)) => c.stricter(n),
            (c, n) => c.or(n).unwrap_or_else(|| tag.profile()),
        };
        Some((tag.clone(), tag.profile().stricter(profile)))
    }

    /// A fork recorded: the child is given to the tracker as a child of [`fork_parent`], and its
    /// profile is kept where the pair it is made by is stricter than that tag in some column. Gives the
    /// tag and the profile the child is held by, none where it is in no session.
    pub fn on_fork(&mut self, tracker: &mut Tracker, child: ProcessToken, creator: ProcessToken, named_parent: Option<ProcessToken>) -> Option<(AgentTag, Profile)> {
        let held = self.held_by_both(tracker, creator, named_parent);
        let parent = fork_parent(tracker, creator, named_parent);
        let tag = tracker.on_fork(child, parent);
        match (tag, held) {
            (Some(tag), Some((_, profile))) => {
                if at_least_as_strict(&tag.profile(), &profile) {
                    self.by.remove(&child.key);
                } else {
                    self.by.insert(child.key, profile);
                }
                Some((tag.clone(), tag.profile().stricter(profile)))
            }
            (tag, _) => {
                self.by.remove(&child.key);
                tag.map(|t| {
                    let p = t.profile();
                    (t, p)
                })
            }
        }
    }

    /// An exec that replaced one image with another: what was kept for the first is kept for the second.
    pub fn on_exec(&mut self, prior: ProcessKey, now: ProcessKey) {
        if let Some(p) = self.by.remove(&prior) {
            self.by.insert(now, p);
        }
    }

    /// A process ended.
    pub fn on_exit(&mut self, key: ProcessKey) {
        self.by.remove(&key);
    }

    /// How many processes are held by more than their tag.
    pub fn len(&self) -> usize {
        self.by.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by.is_empty()
    }
}
