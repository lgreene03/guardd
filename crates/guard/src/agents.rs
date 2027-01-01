//! The coding agents installed on this Linux machine, looked for in the
//! places their installers use, and whether Guard holds each: `guard
//! status` names one it does not hold, which can read what the developer
//! can. The places are `guard-setup.sh`'s, which looks before Guard is
//! installed; a test holds the two lists alike, and both to
//! `packaging/linux/agent-installs.tsv`.

use std::path::{Path, PathBuf};

use control::agent_places::{COMMANDS, FOLDERS, PLACES, expand, names_in};
use lineage::{Exec, Matcher};
use model::{AgentKind, ProcessToken};

/// Version managers' own programs, which stand on the PATH under the name
/// of each command they start.
const MANAGERS: [&str; 4] = ["volta-shim", "mise", "asdf", "snap"];

/// The most folders of the PATH looked in, and programs named, so that a look
/// is short whatever is there.
const MOST_FOLDERS: usize = 64;
const MOST_FOUND: usize = 64;

/// Whether Guard holds an agent found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    Yes,
    /// Held, but where a program other than root's may change it, so it is
    /// not taken for its login's own agent (`why_not_own` in guardd-linux),
    /// and why.
    NotItsLogin(&'static str),
    /// Held, but its program's file is none guardd-linux knows as the
    /// agent's own, as after an update by something it did not see.
    NotKnown,
    No,
    /// A script or a version manager's program stands for the command, and
    /// what it starts is not told by its path.
    Untold,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub kind: String,
    pub path: String,
    pub held: Held,
}

/// Where to look: the home and PATH of whoever asks, and the folder that
/// stands for `/` in a test.
pub struct Look<'a> {
    pub under: &'a Path,
    pub home: &'a str,
    pub path: Vec<String>,
    /// Whether root alone may change the file at a path, down its folders.
    pub roots_alone: &'a dyn Fn(&str) -> bool,
    /// Whether guardd-linux knows this file, by its device and inode, as an
    /// agent's own program; true where it does not say.
    pub known: &'a dyn Fn((u64, u64)) -> bool,
}

/// Every agent found, each program once, judged by `roots` as guardd-linux
/// gave them.
pub fn found(look: &Look<'_>, roots: &[String]) -> Vec<Found> {
    let mut at: Vec<(&str, String)> = Vec::new();
    let folders = FOLDERS.split(' ').map(|f| f.replacen('~', look.home, 1));
    let mut folders: Vec<String> = folders.flat_map(|f| look.expand(&f)).collect();
    folders.extend(look.path.iter().filter(|p| p.starts_with('/')).take(MOST_FOLDERS).cloned());
    for (kind, name) in COMMANDS.split(' ').filter_map(|c| c.split_once(':')) {
        at.extend(folders.iter().map(|f| (kind, format!("{}/{name}", f.trim_end_matches('/')))));
        at.extend(PLACES.split(' ').filter_map(|p| p.split_once(':')).filter(|(k, _)| *k == kind).flat_map(|(_, p)| {
            look.expand(&p.replacen('~', look.home, 1)).into_iter().map(move |p| (kind, p))
        }));
    }
    let mut out: Vec<Found> = Vec::new();
    let mut seen: Vec<(&str, String)> = Vec::new();
    for (kind, path) in at {
        let Some(real) = look.real(&path).filter(|r| look.is_agent(kind, r)) else { continue };
        if seen.contains(&(kind, real.clone())) || out.len() == MOST_FOUND {
            continue;
        }
        out.push(Found { kind: kind.to_owned(), held: look.judge(kind, &path, &real, roots), path });
        seen.push((kind, real));
    }
    // A shim is told by the program found behind it.
    let known: Vec<String> = out.iter().filter(|f| f.held != Held::Untold).map(|f| f.kind.clone()).collect();
    out.retain(|f| f.held != Held::Untold || !known.contains(&f.kind));
    out
}

impl Look<'_> {
    fn on_disk(&self, path: &str) -> PathBuf {
        self.under.join(path.trim_start_matches('/'))
    }

    /// The regular file `path` leads to, every link followed.
    fn real(&self, path: &str) -> Option<String> {
        let real = std::fs::canonicalize(self.on_disk(path)).ok().filter(|r| r.is_file())?;
        let below = real.strip_prefix(std::fs::canonicalize(self.under).ok()?).ok()?;
        Some(format!("/{}", below.to_str()?))
    }

    fn expand(&self, pattern: &str) -> Vec<String> {
        expand(pattern, &|dir| names_in(&self.on_disk(dir)))
    }

    /// Cline, Amp and Goose share their commands' names with other programs,
    /// so each is taken for the agent only where its own files are.
    fn is_agent(&self, kind: &str, real: &str) -> bool {
        match kind {
            "cline" => real.contains("/node_modules/cline/") || real.contains("/node_modules/@cline/"),
            "amp" => real.contains("/.amp/") || real.contains("/@ampcode/") || real.contains("/@sourcegraph/amp/"),
            "goose" => real.contains("/block-goose-cli/") || self.on_disk(&format!("{}/.config/goose", self.home)).is_dir(),
            _ => true,
        }
    }

    fn judge(&self, kind: &str, path: &str, real: &str, roots: &[String]) -> Held {
        let first = first_line(&self.on_disk(real));
        // A launcher gives Node.js a script that need name no interpreter.
        let given = first.is_none() && real.ends_with(".js");
        let interpreter = given || first.as_deref().is_some_and(|l| ["node", "bun", "deno", "python"].iter().any(|i| l.contains(i)));
        let native = first.is_none() && !given;
        let e = Exec {
            token: ProcessToken::default(),
            prior_token: None,
            parent_token: None,
            path: if native { real } else { "/usr/bin/env" },
            signing_id: None,
            team_id: None,
            npm_lifecycle_event: None,
            build_env: None,
            script: interpreter.then_some(path),
            real_script: interpreter.then_some(real),
            dyld_env: false,
            platform: false,
            file: None,
        };
        let mut of_kind = roots.iter().filter_map(|r| matcher(r)).filter(|(k, _)| *k == kind).peekable();
        let named = of_kind.peek().is_some();
        if of_kind.any(|(_, m)| m.matches(&e)) {
            return if !self.owns_login(kind, real) {
                Held::NotItsLogin(policy::persist::why_not_kept_on_linux(real))
            } else if self.is_known(kind, real) {
                Held::Yes
            } else {
                Held::NotKnown
            };
        }
        let stands_for = (!native && !interpreter) || MANAGERS.contains(&real.rsplit('/').next().unwrap_or_default());
        if named && stands_for { Held::Untold } else { Held::No }
    }

    /// Whether guardd-linux knows the file of the agent's program at `real`,
    /// or, for Codex's npm package, whose script starts it, of one in the
    /// package. A program only root can change is asked nothing, nor is a
    /// script, which is known by its path.
    fn is_known(&self, kind: &str, real: &str) -> bool {
        use std::os::unix::fs::MetadataExt;
        let programs = match real.strip_suffix("/bin/codex.js").filter(|_| kind == "codex") {
            Some(package) => ["", "/node_modules/@openai/codex-linux-*"].iter().flat_map(|p| ["bin", "codex"].map(|dir| self.expand(&format!("{package}{p}/vendor/*/{dir}/codex")))).flatten().collect(),
            None if policy::persist::is_agent_program_on_linux(real) => vec![real.to_owned()],
            None => Vec::new(),
        };
        let files: Vec<_> = programs.iter().filter(|p| !(self.roots_alone)(p)).filter_map(|p| std::fs::metadata(self.on_disk(p)).ok()).collect();
        files.is_empty() || files.iter().any(|m| (self.known)((m.dev(), m.ino())))
    }

    /// Whether guardd-linux takes the program at `real`, or the one its
    /// script starts, for its login's own agent (`why_not_own`), as far as
    /// its path says: an agent that is a script by its script.
    fn owns_login(&self, kind: &str, real: &str) -> bool {
        let own = match kind {
            "claude_code" => AgentKind::ClaudeCode,
            "codex" => AgentKind::Codex,
            "copilot_cli" => AgentKind::CopilotCli,
            "opencode" => AgentKind::OpenCode,
            "kiro_cli" => AgentKind::KiroCli,
            "cline" => AgentKind::Cline,
            "gemini_cli" if first_line(&self.on_disk(real)).is_none() => return (self.roots_alone)(real),
            _ => return true,
        };
        policy::persist::agent_package_on_linux(real) == Some(own)
            || policy::persist::agent_program_on_linux(real).is_some_and(|p| p.kind == own)
            || policy::persist::agent_program_told_on_linux(own, real)
            || (self.roots_alone)(real)
    }
}

/// The kind and matcher of a root rule that names an agent's program or
/// script, as guardd-linux writes it.
fn matcher(root: &str) -> Option<(&str, Matcher)> {
    let mut parts = root.splitn(3, ':');
    let (kind, how, value) = (parts.next()?, parts.next()?, parts.next()?.to_owned());
    let m = match how {
        "path" => Matcher::Path(value),
        "file" => Matcher::FileName(value),
        "script" => Matcher::Script(value),
        _ => return None,
    };
    Some((kind, m))
}

/// A script's first line, of its first 128 bytes; None for a program.
fn first_line(file: &Path) -> Option<String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut head = Vec::new();
    // A pipe put where the file was must not hold the look up.
    let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(file).ok()?;
    file.take(128).read_to_end(&mut head).ok()?;
    let line = head.strip_prefix(b"#!")?.split(|b| *b == b'\n').next()?;
    Some(String::from_utf8_lossy(line).into_owned())
}

/// Whether root alone may change the file at `path`, by the owner and mode
/// of it and of each folder above it.
pub fn roots_alone(path: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    Path::new(path).ancestors().all(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0))
}

/// The home whose agents are looked for: `home`, or that of the account
/// that ran `sudo`, whose user ID it gives, by the password file's text.
pub fn home_of(home: Option<String>, sudo_uid: Option<&str>, passwd: &str) -> Option<String> {
    let theirs = sudo_uid.filter(|u| *u != "0").and_then(|uid| {
        passwd.lines().map(|l| l.split(':').collect::<Vec<_>>()).find(|f| f.len() == 7 && f[2] == uid && f[5].starts_with('/')).map(|f| f[5].to_owned())
    });
    theirs.or(home)
}

/// The agents found for whoever runs this command, by what guardd-linux's
/// status says it knows.
pub fn here(st: &control::protocol::Status) -> Vec<Found> {
    // SAFETY: geteuid takes nothing and cannot fail.
    let sudo = std::env::var("SUDO_UID").ok().filter(|_| unsafe { libc::geteuid() } == 0);
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let Some(home) = home_of(crate::words::home(), sudo.as_deref(), &passwd) else { return Vec::new() };
    let path = std::env::var("PATH").unwrap_or_default().split(':').map(str::to_owned).collect();
    let programs = programs_of(st);
    let known = |file| programs.is_none_or(|p| !p.whole || p.files.contains(&file));
    found(&Look { under: Path::new("/"), home: &home, path, roots_alone: &roots_alone, known: &known }, &st.roots)
}

fn programs_of(st: &control::protocol::Status) -> Option<&control::protocol::AgentPrograms> {
    st.linux.as_ref()?.agent_programs.as_deref()
}

/// What `guard status` says where guardd-linux's look at its start did not
/// reach every program.
pub fn cut_short(st: &control::protocol::Status) -> Option<&'static str> {
    programs_of(st).filter(|p| p.cut_short).map(|_| {
        "Guard's look for the agents' programs, when it started, stopped before its end, since a home holds many files or links: an agent it did not reach may be \
         refused its own saved login, and a link a session puts in place of a folder above it may stay, until it is installed or updated again. \
         One put in place of a link of your own that leads to npm's folders may stay for as long as Guard runs."
    })
}

/// An agent's name, for a sentence.
pub fn name(kind: &str) -> &str {
    match kind {
        "claude_code" => "Claude Code",
        "codex" => "Codex",
        "gemini_cli" => "Gemini CLI",
        "copilot_cli" => "Copilot CLI",
        "opencode" => "OpenCode",
        "cursor_agent" => "Cursor's agent",
        "kiro_cli" => "Kiro CLI",
        "cline" => "Cline",
        "openclaw" => "OpenClaw",
        "aider" => "Aider",
        "amp" => "Amp",
        "goose" => "Goose",
        other => other,
    }
}

/// The agents found that Guard does not hold, each once.
pub fn not_held(found: &[Found]) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for f in found.iter().filter(|f| f.held == Held::No) {
        if !out.contains(&name(&f.kind)) {
            out.push(name(&f.kind));
        }
    }
    out
}

/// `guard status`'s lines on them, a line for each agent and state.
pub fn lines(found: &[Found]) -> Vec<String> {
    if found.is_empty() {
        return vec!["Coding agents on this machine: none found where Guard looks for them, for this account.".to_owned()];
    }
    let mut out = vec!["Coding agents found on this machine, for this account:".to_owned()];
    let mut said: Vec<(&str, Held)> = Vec::new();
    for f in found {
        if said.contains(&(&f.kind, f.held)) {
            continue;
        }
        said.push((&f.kind, f.held));
        let at: Vec<String> = found.iter().filter(|o| (&o.kind, o.held) == (&f.kind, f.held)).map(|o| control::tripwire::visible(o.path.as_bytes())).collect();
        let more = if at.len() > 3 { format!(", and {} more", at.len() - 3) } else { String::new() };
        let says = match f.held {
            Held::Yes => "held".to_owned(),
            Held::NotItsLogin(why) => format!("held, but refused its own saved login too: {why}; {}", policy::persist::KEPT_INSTALLS),
            Held::NotKnown => "held, but may be refused its own saved login too: Guard does not know its program's file. Start the agent again if it was updated; if that does not help, \
                 install it again from a terminal of your own"
                .to_owned(),
            Held::No => "NOT HELD: Guard refuses it nothing, so it can read your credentials as you can".to_owned(),
            Held::Untold => "a script or a version manager's program starts it, so whether Guard holds it is not told from here".to_owned(),
        };
        out.push(format!("  {}  {}{more}: {says}.", name(&f.kind), at[..at.len().min(3)].join(", ")));
    }
    out
}

/// The agents found, for `guard status --json`.
pub fn json(found: &[Found]) -> serde_json::Value {
    let said = |h| match h {
        Held::Yes => "held",
        Held::NotItsLogin(_) | Held::NotKnown => "held_without_its_login",
        Held::No => "not_held",
        Held::Untold => "not_told",
    };
    found.iter().map(|f| serde_json::json!({ "agent": f.kind, "path": f.path, "guard": said(f.held) })).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const INSTALLS: &str = include_str!("../../../packaging/linux/agent-installs.tsv");

    /// guardd-linux's default roots, from its source, since `guard` is built
    /// without it.
    fn roots() -> Vec<String> {
        let source = include_str!("../../linux-client/src/config.rs");
        let list = source.split_once("pub const DEFAULT_ROOTS").and_then(|(_, s)| s.split_once("= [")).and_then(|(_, s)| s.split_once("];")).expect("the roots").0;
        let roots: Vec<String> = list.lines().filter_map(|l| Some(l.trim().strip_prefix('"')?.strip_suffix("\",")?.to_owned())).collect();
        assert!(roots.len() > 9 && roots.iter().any(|r| r == "claude_code:file:claude"), "{roots:?}");
        roots
    }

    struct Machine(PathBuf);

    impl Machine {
        fn new(name: &str) -> Machine {
            let at = std::env::temp_dir().join(format!("guard-agents-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&at);
            std::fs::create_dir_all(at.join("home/dev")).unwrap();
            Machine(at)
        }
        fn at(&self, path: &str) -> PathBuf {
            self.0.join(path.replacen('~', "home/dev", 1).trim_start_matches('/'))
        }
        fn put(&self, path: &str, text: &str) {
            std::fs::create_dir_all(self.at(path).parent().unwrap()).unwrap();
            std::fs::write(self.at(path), text).unwrap();
        }
        fn link(&self, from: &str, to: &str) {
            std::fs::create_dir_all(self.at(from).parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(self.at(to), self.at(from)).unwrap();
        }
        fn found(&self, path: &[&str], roots: &[String]) -> Vec<Found> {
            self.found_by(path, roots, &|_| true)
        }
        fn found_by(&self, path: &[&str], roots: &[String], known: &dyn Fn((u64, u64)) -> bool) -> Vec<Found> {
            let path = path.iter().map(|p| (*p).to_owned()).collect();
            found(&Look { under: &self.0, home: "/home/dev", path, roots_alone: &|p| p.starts_with("/usr/bin/"), known }, roots)
        }
    }

    impl Drop for Machine {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const NATIVE: &str = "\x7fELF";

    /// Each install the table names is found, where its row says status
    /// names it, and said to be held or not as the row says.
    #[test]
    fn each_install_is_found_and_said_to_be_held_as_its_row_says() {
        let roots = roots();
        let mut named = 0;
        for (n, line) in INSTALLS.lines().filter(|l| !l.starts_with('#')).skip(1).enumerate() {
            let row: Vec<&str> = line.split('\t').collect();
            let [agent, installed, start, start_is, runs, how, held, login, name, _] = row[..] else { panic!("not ten columns: {line}") };
            let m = Machine::new(&n.to_string());
            m.put(runs, match how {
                "native" => NATIVE,
                "by_python" => "#!/home/dev/.local/share/uv/tools/aider-chat/bin/python\n",
                // Cursor's launcher gives Node.js this one by its name.
                "by_node" if agent == "cursor_agent" => "import './agent.js'\n",
                "by_node" => "#!/usr/bin/env node\n",
                _ => "#!/usr/bin/env bash\n",
            });
            match start_is {
                "link" => m.link(start, runs),
                "shim" if installed == "Volta" => {
                    m.put("~/.volta/bin/volta-shim", NATIVE);
                    m.link(start, "~/.volta/bin/volta-shim");
                }
                "shim" => m.put(start, "#!/bin/sh\n"),
                _ => {}
            }
            // pnpm links each package it installs to its store.
            if let Some((above, kept)) = runs.split_once("/.pnpm/") {
                m.link(&format!("{above}/{}", kept.split_once('/').unwrap().1), runs);
            }
            if agent == "goose" {
                m.put("~/.config/goose/config.yaml", "");
            }
            let got = m.found(&["/home/dev/.volta/bin"], &roots);
            let who = format!("row {n}: {agent}, {installed}: {got:?}");
            if name == "no" {
                assert!(got.is_empty(), "{who}");
                continue;
            }
            named += 1;
            assert_eq!(got.len(), 1, "{who}");
            assert_eq!((got[0].kind.as_str(), matches!(got[0].held, Held::Yes | Held::NotItsLogin(_)), got[0].held == Held::No), (agent, held == "yes", held == "no"), "{who}");
            if held == "yes" && login != "root" {
                assert_eq!(got[0].held == Held::Yes, login != "no", "{who}");
            }
            if let Held::NotItsLogin(why) = got[0].held {
                assert_eq!(why.split(' ').next(), Some(if installed.starts_with("pnpm") { "pnpm" } else if installed == "Bun" { "Bun" } else { "other" }), "{who}");
                let setup = include_str!("../../../packaging/linux/guard-setup.sh");
                assert!(setup.contains(&format!("al_why=\"{why}\"")) && setup.contains(policy::persist::KEPT_INSTALLS), "{who}");
            }
        }
        assert!(named > 40, "{named}");
    }

    /// The two that look, this and `guard-setup.sh`, look in the same places.
    #[test]
    fn the_places_are_guard_setups() {
        let setup = include_str!("../../../packaging/linux/guard-setup.sh");
        for (name, places) in [("AGENT_COMMANDS", COMMANDS), ("AGENT_FOLDERS", FOLDERS), ("AGENT_PLACES", PLACES)] {
            assert!(setup.contains(&format!("\n{name}=\"{places}\"\n")), "{name}");
        }
        assert!(setup.contains(&format!("\nAGENT_EDITORS=\"{}\"\n", policy::persist::LINUX_IDE_HOMES.join(" "))));
        let kinds: Vec<&str> = COMMANDS.split(' ').filter_map(|c| Some(c.split_once(':')?.0)).collect();
        let agents: Vec<String> = roots().into_iter().filter(|r| kinds.contains(&r.split(':').next().unwrap())).collect();
        assert!(setup.contains(&format!("\nAGENT_ROOTS=\"{}\"\n", agents.join(" "))), "{agents:?}");
    }

    #[test]
    fn an_agents_own_login_is_said_to_be_refused_where_other_programs_may_change_it() {
        let m = Machine::new("login");
        let ext = "~/.other/extensions/anthropic.claude-code-2.1.358-linux-x64/resources/native-binary/claude";
        m.put(ext, NATIVE);
        m.put("/usr/bin/claude", NATIVE);
        m.put("~/.npm-global/lib/node_modules/@openai/codex/bin/codex.js", "#!/usr/bin/env node\n");
        m.link("~/.npm-global/bin/codex", "~/.npm-global/lib/node_modules/@openai/codex/bin/codex.js");
        let got = m.found(&[], &roots());
        let held = |kind, path: &str| got.iter().find(|f| f.kind == kind && f.path == path.replacen('~', "/home/dev", 1)).map(|f| f.held);
        assert_eq!(held("claude_code", ext), Some(Held::NotItsLogin("other programs can change it where it is installed")));
        assert_eq!(held("claude_code", "/usr/bin/claude"), Some(Held::Yes));
        assert_eq!(held("codex", "~/.npm-global/bin/codex"), Some(Held::Yes));
        let said = lines(&got).join("\n");
        assert!(said.contains("Claude Code  /usr/bin/claude: held.\n") && said.contains("native-binary/claude: held, but refused its own saved login"), "{said}");
    }

    /// guardd-linux gives a login to a program by its very file, so status
    /// says so of one it does not know, Codex's behind its script among them.
    #[test]
    fn a_program_the_daemon_does_not_know_is_said_to_be_refused_its_login() {
        use std::os::unix::fs::MetadataExt;
        let m = Machine::new("known");
        let claude = "~/.npm-global/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe";
        let codex = "~/.npm-global/lib/node_modules/@openai/codex";
        let native = format!("{codex}/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex");
        m.put(claude, NATIVE);
        m.link("~/.npm-global/bin/claude", claude);
        m.put(&format!("{codex}/bin/codex.js"), "#!/usr/bin/env node\n");
        m.link("~/.npm-global/bin/codex", &format!("{codex}/bin/codex.js"));
        m.put(&native, NATIVE);
        m.put("/usr/bin/claude", NATIVE);
        m.put("~/.npm-global/lib/node_modules/@google/gemini-cli/bundle/gemini.js", "#!/usr/bin/env node\n");
        m.link("~/.npm-global/bin/gemini", "~/.npm-global/lib/node_modules/@google/gemini-cli/bundle/gemini.js");
        let key = |p: &str| std::fs::metadata(m.at(p)).map(|m| (m.dev(), m.ino())).unwrap();
        let held = |known: &[(u64, u64)]| m.found_by(&[], &roots(), &|f| known.contains(&f)).iter().map(|f| (f.kind.clone(), f.path.starts_with("/usr"), f.held)).collect::<Vec<_>>();
        let want = |claude, codex| [("claude_code", false, claude), ("claude_code", true, Held::Yes), ("codex", false, codex), ("gemini_cli", false, Held::Yes)].map(|(k, u, h)| (k.to_owned(), u, h)).to_vec();
        assert_eq!(held(&[]), want(Held::NotKnown, Held::NotKnown));
        assert_eq!(held(&[key(claude)]), want(Held::Yes, Held::NotKnown));
        assert_eq!(held(&[key(&native)]), want(Held::NotKnown, Held::Yes));
        let got = m.found_by(&[], &roots(), &|_| false);
        assert!(lines(&got).iter().any(|l| l.contains("/.npm-global/bin/claude: held, but may be refused its own saved login too: Guard does not know its program's file.")), "{:?}", lines(&got));
        assert!(not_held(&got).is_empty());
        assert_eq!(json(&got)[0]["guard"], "held_without_its_login");
    }

    #[test]
    fn a_program_named_as_gemini_clis_command_is_not_given_its_login() {
        let m = Machine::new("gemini");
        m.put("~/.local/bin/gemini", NATIVE);
        assert!(matches!(m.found(&[], &roots())[0].held, Held::NotItsLogin(_)));
    }

    /// What is not known is not said to be held: a daemon with other roots,
    /// a script of the developer's own, and a program of another name.
    #[test]
    fn what_no_root_names_is_not_said_to_be_held() {
        let m = Machine::new("others");
        m.put("/opt/x/claude-linux-x64", NATIVE);
        m.link("~/.local/bin/claude", "/opt/x/claude-linux-x64");
        m.put("~/bin/codex", "#!/bin/sh\nexec /opt/x/y \"$@\"\n");
        m.put("/usr/local/bin/goose", NATIVE);
        m.put("~/.local/bin/amp", NATIVE);
        m.put("~/.local/bin/cline", NATIVE);
        m.put("~/.local/bin/aider/not-a-file", "");
        let got = m.found(&["/usr/local/bin", "relative", ""], &roots());
        let states: Vec<_> = got.iter().map(|f| (f.kind.as_str(), f.held)).collect();
        assert_eq!(states, [("claude_code", Held::No), ("codex", Held::Untold)], "another goose, amp and cline, and a folder, are no agents");
        assert_eq!(not_held(&got), ["Claude Code"]);
        assert!(m.found(&[], &["install_script:npm".to_owned()]).iter().all(|f| f.held == Held::No));
        let given = m.found(&[], &["claude_code:path:/opt/x/claude-linux-x64".to_owned()]);
        assert!(matches!(given[0].held, Held::NotItsLogin(_)));
    }

    #[test]
    fn a_look_through_sudo_is_at_the_home_of_who_ran_it() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\ndev:x:1000:1000::/home/dev:/bin/bash\nodd:x:7:7::relative:/bin/sh\n";
        let root = || Some("/root".to_owned());
        assert_eq!(home_of(root(), Some("1000"), passwd).as_deref(), Some("/home/dev"));
        for uid in [None, Some("0"), Some("7"), Some("99")] {
            assert_eq!(home_of(root(), uid, passwd).as_deref(), Some("/root"), "{uid:?}");
        }
    }

    /// A look is bounded, whatever a folder holds.
    #[test]
    fn a_look_ends_in_a_home_of_many_files() {
        let m = Machine::new("many");
        for n in 0..200 {
            m.put(&format!("~/.vscode/extensions/anthropic.claude-code-{n}/resources/native-binary/claude"), NATIVE);
        }
        let got = m.found(&["/usr/bin"; 5000], &roots());
        assert_eq!(got.len(), MOST_FOUND);
        assert!(lines(&got)[1].contains(", and 61 more: held."), "{:?}", lines(&got));
    }

    #[test]
    fn a_name_a_folder_gives_cannot_write_lines_of_its_own() {
        let f = Found { kind: "codex".into(), path: "/home/dev/a\n  Codex  held\u{1b}[2K".into(), held: Held::No };
        let said = lines(&[f]);
        assert_eq!(said.len(), 2);
        assert!(!said[1].contains('\n') && !said[1].contains('\u{1b}'), "{said:?}");
    }
}
