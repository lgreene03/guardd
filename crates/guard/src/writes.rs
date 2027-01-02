//! Who last changed each file the agents' inventory lists, for `guard
//! exposure`: the newest change by an agent or script session that Guard
//! recorded under rule R-013, which refuses each session's write to the
//! agents' settings and instruction files and to their skills, commands,
//! subagents and plugins, or lets it through and tells the developer
//! (`policy::persist`).
//!
//! It reads only what `guard log` reads, as that command reads it, and shows
//! no more of a record than `guard log` shows. Every caller is given the
//! blocks `guardd` gives it, the newest it keeps. Only root also reads the
//! decision log, `/Library/Logs/Guard/decisions.jsonl` and its rotated
//! files, which only root can read: through `timeline::read_decisions`,
//! with its bounds, each file opened only if root alone can have written
//! it and never through a link
//! (`control::trust::open_trusted`). Inside a session only that session's
//! changes are shown, as `guard log` shows them ([`Scope`]). Of a change only
//! its time, what became of it, its event, the program that made it with its
//! process ID, its session and what started that session are shown: never a
//! run's arguments, an environment variable's name, a block's detail or a
//! file's contents.
//!
//! A change is matched to a listed file by a path its record or block names,
//! and to a listed folder by any path within it, by the name listed or by
//! where the parent folder really is. Only R-013's records are read, so a
//! file R-013 does not name is said to be one, and a change R-013 lets
//! through without telling, as an agent's to its own state file, is not on
//! record.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use control::protocol::{Block, Outcome};
use model::{AgentKind, EventKind, Outer, Target};

use crate::extensions::{Found, Inventory, Kind, Looked};
use crate::timeline::{GUARDD_KEEPS, LogRead, Open, Scope};
use crate::words::{NAME_LEN, clean, clean_path, tilde};

/// One change a session made, as a block or a record of R-013 tells it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub unix_ms: u64,
    pub outcome: Outcome,
    /// What was done, in words: "write", "rename", "truncate".
    pub event: String,
    /// The program that made it.
    pub program: String,
    pub pid: u32,
    pub session: String,
    pub kind: AgentKind,
    pub outer: Option<Outer>,
}

/// A path the inventory lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    /// R-013 names it, so a session's change to it is recorded.
    pub named: bool,
    /// The newest change by a session on record.
    pub last: Option<Change>,
}

/// What the decision log's reading came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogReach {
    pub read: LogRead,
    /// Its oldest record's time.
    pub oldest_ms: Option<u64>,
}

/// What the blocks `guardd` gave came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlocksReach {
    /// The blocks the caller may see.
    pub seen: usize,
    pub oldest_ms: Option<u64>,
    /// Blocks of every account `guardd` no longer keeps, at least.
    pub not_kept: u64,
}

/// Who last changed each listed path, and what that was read from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Writes {
    /// Each listed path.
    pub listed: BTreeMap<String, Listed>,
    /// Why nothing was read, when nothing was.
    pub not_read: Option<String>,
    /// The caller is root.
    pub root: bool,
    /// The caller's session, when it runs inside one, as named.
    pub session: Option<String>,
    pub log: Option<LogReach>,
    pub blocks: Option<BlocksReach>,
    /// Why `guardd` gave no blocks.
    pub blocks_error: Option<String>,
    /// Skills, commands, subagents and plugins listed, and their folders,
    /// that R-013 does not name.
    pub unnamed_items: usize,
}

/// A path the inventory lists, to match changes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wanted {
    pub path: String,
    /// A folder, not a link to one: any path within it matches.
    pub folder: bool,
    /// A skill, command, subagent or plugin, or a folder of them.
    pub item: bool,
}

/// The paths the inventory lists.
pub fn wanted(inv: &Inventory) -> Vec<Wanted> {
    inv.files
        .iter()
        .map(|f| Wanted {
            path: f.path.clone(),
            folder: f.folder && f.looked != Looked::NotRead(crate::extensions::LINK.to_owned()),
            item: matches!(f.kind, Kind::Item(_) | Kind::Folder(_)),
        })
        .collect()
}

/// Whether R-013 names the file, or with `folder` the folder, at `path`.
fn r013_names(path: &str, folder: bool) -> bool {
    policy::persist::planted(path).is_some() || (folder && policy::persist::holds_planted(path).is_some())
}

/// `path` as listed, and as it is where its parent folder really is, as
/// Endpoint Security names a file. Only names are resolved: nothing is
/// opened.
fn names_of(path: &str) -> Vec<String> {
    let p = Path::new(path);
    let real = p.parent().and_then(|d| std::fs::canonicalize(d).ok()).zip(p.file_name()).map(|(d, n)| d.join(n).display().to_string());
    let mut out = vec![path.to_owned()];
    out.extend(real.filter(|r| r != path));
    out
}

/// The changes found so far, by listed path.
struct Matcher {
    /// Each name of a listed path, to the paths it names.
    exact: HashMap<String, Vec<usize>>,
    /// The same, for listed folders only.
    folders: HashMap<String, Vec<usize>>,
    last: Vec<Option<Change>>,
}

impl Matcher {
    fn new(wanted: &[Wanted]) -> Matcher {
        let mut m = Matcher { exact: HashMap::new(), folders: HashMap::new(), last: vec![None; wanted.len()] };
        for (i, w) in wanted.iter().enumerate() {
            for n in names_of(&w.path) {
                if w.folder {
                    m.folders.entry(n.clone()).or_default().push(i);
                }
                m.exact.entry(n).or_default().push(i);
            }
        }
        m
    }

    /// Note `c`, which touched `paths`, for each listed path they name or
    /// lie within, where it is the newest.
    fn note(&mut self, paths: &[&str], c: &Change) {
        let mut hit: Vec<usize> = Vec::new();
        for p in paths {
            hit.extend(self.exact.get(*p).into_iter().flatten());
            let mut at = *p;
            while let Some(i) = at.rfind('/') {
                at = &at[..i];
                hit.extend(self.folders.get(at).into_iter().flatten());
            }
        }
        hit.sort_unstable();
        hit.dedup();
        for i in hit {
            if self.last[i].as_ref().is_none_or(|l| c.unix_ms >= l.unix_ms) {
                self.last[i] = Some(c.clone());
            }
        }
    }
}

/// What a decision record's event did, in words: an open R-013 judged is a
/// write, as `guardd` names it in a block (`block_of` in
/// `crates/es-client/src/feed.rs`).
fn record_event(e: EventKind) -> String {
    match e {
        EventKind::AuthOpen => "write".to_owned(),
        e => crate::words::event_words(e),
    }
}

/// Said when `guardd` did not answer.
pub const NOT_RUNNING: &str = "Who last changed each file was not looked for: guardd did not answer, so neither the blocks it \
                               keeps nor who is asking could be read.";

/// [`NOT_RUNNING`], or what is so where `guardd` is there and gave no status.
pub fn no_status(daemon: &str, e: &control::protocol::CallError) -> String {
    match crate::answer::unknown(daemon, e) {
        None => NOT_RUNNING.to_owned(),
        Some(why) => format!("Who last changed each file was not looked for: {why}, so neither the blocks it keeps nor who is asking could be read."),
    }
}

impl Writes {
    /// Nothing read, and why.
    pub fn not_read(wanted: &[Wanted], why: &str) -> Writes {
        Writes { not_read: Some(why.to_owned()), ..Writes::listing(wanted) }
    }

    /// Each path in , with no change found yet.
    fn listing(wanted: &[Wanted]) -> Writes {
        let listed = wanted.iter().map(|x| (x.path.clone(), Listed { named: r013_names(&x.path, x.folder), last: None })).collect();
        Writes { listed, ..Writes::default() }
    }
}

/// The newest change by a session to each path in `wanted` that `scope`
/// may see: from `blocks`, those `guardd` gave and the latest block's seq of
/// every account, or why it gave none; and for root from the decision log
/// at `log`, opened with its `Open`.
pub fn last(wanted: &[Wanted], scope: &Scope, blocks: Result<(&[Block], u64), String>, log: Option<(&Path, Open<'_>)>) -> Writes {
    let mut w = Writes::listing(wanted);
    w.root = scope.is_root();
    w.session = scope.session.as_deref().map(|s| clean(s, NAME_LEN));
    w.unnamed_items = wanted.iter().filter(|x| x.item && !r013_names(&x.path, x.folder)).count();
    let mut m = Matcher::new(wanted);
    match blocks {
        Ok((given, total)) => {
            let seen: Vec<&Block> = given.iter().filter(|b| scope.sees_block(b)).collect();
            w.blocks = Some(BlocksReach {
                seen: seen.len(),
                oldest_ms: seen.iter().map(|b| b.unix_ms).min(),
                not_kept: total.saturating_sub(GUARDD_KEEPS),
            });
            for b in seen.iter().filter(|b| b.rule == policy::persist::RULE) {
                let c = Change {
                    unix_ms: b.unix_ms,
                    outcome: b.outcome,
                    event: b.event.clone(),
                    program: b.process.clone(),
                    pid: b.pid,
                    session: b.session.clone(),
                    kind: b.kind,
                    outer: b.outer.clone(),
                };
                let paths: Vec<&str> = [Some(b.file.as_str()), b.alias_of.as_deref()].into_iter().flatten().collect();
                m.note(&paths, &c);
            }
        }
        Err(e) => w.blocks_error = Some(e),
    }
    if let Some((path, open)) = log.filter(|_| scope.is_root()) {
        let mut oldest: Option<u64> = None;
        let read = crate::timeline::read_decisions(path, open, &mut |r, ms| {
            oldest = Some(oldest.map_or(ms, |o| o.min(ms)));
            if r.rule.as_deref() != Some(policy::persist::RULE) {
                return;
            }
            let Some(tag) = r.agent.as_ref().filter(|t| scope.sees_tag(t, &r.run)) else { return };
            let Some(outcome) = crate::timeline::outcome_of(r) else { return };
            let c = Change {
                unix_ms: ms,
                outcome,
                event: record_event(r.event),
                program: r.actor.path.clone(),
                pid: r.actor.pid,
                session: tag.session.clone(),
                kind: tag.kind,
                outer: tag.outer.clone(),
            };
            let paths: Vec<&str> = match &r.target {
                Target::File { path, alias_of } => [Some(path.as_str()), alias_of.as_deref()].into_iter().flatten().collect(),
                Target::Move { source, destination, source_alias_of, destination_alias_of, .. } => {
                    [Some(source.as_str()), Some(destination.as_str()), source_alias_of.as_deref(), destination_alias_of.as_deref()]
                        .into_iter()
                        .flatten()
                        .collect()
                }
                _ => Vec::new(),
            };
            m.note(&paths, &c);
        });
        w.log = Some(LogReach { read, oldest_ms: oldest });
    }
    for (x, last) in wanted.iter().zip(m.last) {
        if let Some(l) = w.listed.get_mut(&x.path) {
            l.last = last;
        }
    }
    w
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

impl Writes {
    /// What is on record of `f`, for a line below its own; None where there
    /// is nothing to say of it alone.
    pub fn line(&self, f: &Found, home: &Path) -> Option<String> {
        if self.not_read.is_some() {
            return None;
        }
        let l = self.listed.get(&f.path)?;
        match &l.last {
            Some(c) => Some(change_words(c, home)),
            None if l.named => Some("No change to it by a session is on record.".to_owned()),
            None if matches!(f.kind, Kind::Settings | Kind::Instructions) => {
                Some("R-013 does not name it, so no change to it by a session is looked for.".to_owned())
            }
            // Said once for all of them, in the words below.
            None => None,
        }
    }

    /// Where the changes shown came from, how far back they reach, and what
    /// was not read.
    pub fn words(&self) -> String {
        if let Some(why) = &self.not_read {
            return why.clone();
        }
        let at = |ms: u64| crate::time::stamp(ms / 1000);
        let mut from = Vec::new();
        if let Some(l) = &self.log {
            from.push(match l.oldest_ms {
                Some(ms) => format!("the decision log, whose oldest record read is from {}", at(ms)),
                None => "the decision log, which holds no record".to_owned(),
            });
        }
        if let Some(b) = &self.blocks {
            from.push(match b.oldest_ms {
                Some(ms) => format!("the {} guardd gave, the oldest from {}", plural(b.seen as u64, "block", "blocks"), at(ms)),
                None => "the blocks guardd gave, of which there were none".to_owned(),
            });
        }
        let mut out = vec![if from.is_empty() {
            "Who last changed each file was looked for in Guard's records of R-013, but nothing was read."
                .to_owned()
        } else {
            format!(
                "Who last changed each file is taken from Guard's records of R-013, the rule that refuses a session's change to \
                 the agents' settings, instruction files, skills, commands, subagents and plugins or lets it through and tells \
                 you: from {}. A change it lets through without telling, as an agent's to its own state file, is not on record.",
                from.join(", and from ")
            )
        }];
        if let Some(b) = self.blocks.as_ref().filter(|b| b.not_kept > 0) {
            out.push(format!(
                "guardd keeps only the newest {GUARDD_KEEPS} blocks of every account, and at least {} older ones are no longer kept.",
                b.not_kept
            ));
        }
        if let Some(e) = &self.blocks_error {
            out.push(format!("guardd gave no blocks: {}.", clean(e, NAME_LEN * 4)));
        }
        if let Some(l) = &self.log {
            out.extend(crate::words::read_notes("decision log", &l.read));
        } else if !self.root {
            out.push("The decision log, which only root can read, was not read.".to_owned());
        }
        if let Some(s) = &self.session {
            out.push(format!("This command runs inside session {s}, so only that session's changes are shown."));
        }
        if self.unnamed_items > 0 {
            out.push(format!(
                "R-013 does not name {} of the skills, commands, subagents and plugins listed, or their folders, so for those no \
                 change by a session is looked for; a change to a file it does name within one is shown.",
                self.unnamed_items
            ));
        }
        out.join(" ")
    }
}

/// One change, as the line below a file says it.
fn change_words(c: &Change, home: &Path) -> String {
    let outcome = crate::words::recorded_outcome(c.outcome);
    let mut chars = outcome.chars();
    let outcome: String = chars.next().map(|f| f.to_lowercase().chain(chars).collect()).unwrap_or_default();
    format!(
        "Last change by a session on record: {}, {outcome}: {} (pid {}), {}, in session {}, {} (rule {}).",
        crate::time::stamp(c.unix_ms / 1000),
        clean_path(&tilde(&c.program, home.to_str())),
        c.pid,
        clean(&c.event, NAME_LEN),
        clean(&c.session, NAME_LEN),
        crate::words::session_kind(c.kind, c.outer.as_ref()),
        policy::persist::RULE
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extensions::{Places, scan};
    use model::{AgentTag, Answer, Mode, ProcessInfo, ProcessToken, Record, Verdict};
    use std::fs::{self, File};
    use std::io::Write as _;
    use std::path::PathBuf;

    /// Every secret planted below begins with this, so one search finds any
    /// of them that got through.
    const SECRET: &str = "PLANTEDSECRET";

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A made-up home and project, with Claude Code's project settings, an
    /// MCP file, Copilot's instructions and a skill.
    fn scratch(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("guard-writes-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let app = dir.join("work/app");
        for (f, text) in [
            (".claude/settings.json", "{}"),
            (".mcp.json", "{}"),
            (".github/copilot-instructions.md", "PLANTEDSECRET_INSTRUCTIONS"),
            (".claude/skills/s/SKILL.md", "---\nname: s\n---\n"),
        ] {
            fs::create_dir_all(app.join(f).parent().unwrap()).unwrap();
            fs::write(app.join(f), text).unwrap();
        }
        fs::create_dir_all(dir.join("home")).unwrap();
        Scratch(dir)
    }

    impl Scratch {
        fn home(&self) -> PathBuf {
            self.0.join("home")
        }
        /// The project as listed, and as Endpoint Security names its files,
        /// where the temporary folder really is.
        fn project(&self) -> PathBuf {
            self.0.join("work/app")
        }
        fn real(&self, rel: &str) -> String {
            fs::canonicalize(self.project()).unwrap().join(rel).display().to_string()
        }
        fn inventory(&self) -> Inventory {
            let (home, project) = (self.home(), self.project());
            scan(&Places { home: &home, project: Some(&project), managed_dir: &home, in_script_session: false })
        }
    }

    fn plain(p: &Path) -> Result<File, String> {
        File::open(p).map_err(|e| e.to_string())
    }

    fn tag(kind: AgentKind, session: &str, pid: u32, outer: Option<Outer>) -> AgentTag {
        AgentTag { kind, session: session.into(), root_token: ProcessToken::for_test(pid, 1), outer }
    }

    /// Claude Code's session 800.2.
    fn agent() -> AgentTag {
        tag(AgentKind::ClaudeCode, "800.2", 800, None)
    }

    /// An install script started inside it.
    fn script() -> AgentTag {
        tag(AgentKind::InstallScript, "950.1", 950, Some(Outer { kind: AgentKind::ClaudeCode, session: "800.2".into(), outside: None }))
    }

    /// Another account's Codex session.
    fn other() -> AgentTag {
        tag(AgentKind::Codex, "700.9", 700, None)
    }

    /// A decision record `secs` into the test's minute: `rule`'s judgement of
    /// `program`'s `event` on `target`, refused or told, with arguments that
    /// must never be shown.
    fn record(secs: u64, rule: &str, refused: bool, who: AgentTag, program: &str, event: EventKind, target: Target) -> Record {
        Record {
            late: false,
            mach_time: None,
            project: None,
            claimed_package: None,
            wrote: false,
            trunc: false,
            schema: model::SCHEMA,
            ts: model::rfc3339_utc(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_794_259_000 + secs)),
            run: "20261118T210000Z".into(),
            seq: secs,
            mode: Mode::Enforce,
            event,
            msg_version: 8,
            actor: ProcessInfo {
                pid: 900 + secs as u32,
                token: ProcessToken::for_test(900 + secs as u32, 1),
                path: program.into(),
                signing_id: Some("PLANTEDSECRET_SIGNING".into()),
                team_id: None,
                code: None,
            },
            target,
            parent_token: None,
            responsible_token: None,
            agent: Some(who),
            marker: None,
            would: if refused { Verdict::Deny } else { Verdict::Log },
            sent: if refused { Answer::Deny } else { Answer::Allow },
            cache: false,
            rule: Some(rule.into()),
            latency_us: 3,
            case: None,
            canary: None,
            guard: None,
            credential_env: Vec::new(),
            tripwire: Vec::new(),
            npm_lifecycle_event: None,
            build_env: None,
            args: vec!["PLANTEDSECRET_ARGS".into()],
        }
    }

    fn file(path: String) -> Target {
        Target::File { path, alias_of: None }
    }

    /// A decision log, `PATH.1` the older and `PATH` the newer: a change
    /// told to Claude Code's settings, then one refused to its script; an
    /// older change by another account's session to the MCP file; a rename
    /// into the skill; another rule's refusal on the settings, which is no
    /// write; and a line that is no record.
    fn write_log(s: &Scratch) -> PathBuf {
        let settings = s.real(".claude/settings.json");
        let lines: Vec<String> = [
            record(5, "R-013", false, other(), "/opt/codex", EventKind::AuthOpen, file(s.real(".mcp.json"))),
            record(10, "R-013", false, agent(), "/usr/bin/sed", EventKind::AuthOpen, file(settings.clone())),
            record(20, "R-013", true, script(), "/bin/sh", EventKind::AuthTruncate, file(settings.clone())),
            record(
                30,
                "R-013",
                false,
                agent(),
                "/bin/mv",
                EventKind::AuthRename,
                Target::Move {
                    source: "/tmp/PLANTEDSECRET_SOURCE".into(),
                    destination: s.real(".claude/skills/s/SKILL.md"),
                    folder: false,
                    source_alias_of: None,
                    destination_alias_of: None,
                    counted_destination: false,
                },
            ),
            record(40, "R-001", true, agent(), "/usr/bin/PLANTEDSECRET_OTHER_RULE", EventKind::AuthOpen, file(settings)),
        ]
        .iter()
        .map(|r| serde_json::to_string(r).unwrap())
        .collect();
        let path = s.0.join("decisions.jsonl");
        let mut older = File::create(s.0.join("decisions.jsonl.1")).unwrap();
        writeln!(older, "{}", lines[0]).unwrap();
        writeln!(older, "not a record PLANTEDSECRET_GARBAGE").unwrap();
        let mut newer = File::create(&path).unwrap();
        for l in &lines[1..] {
            writeln!(newer, "{l}").unwrap();
        }
        path
    }

    fn root(session: Option<&str>) -> Scope {
        Scope { uid: 0, session: session.map(str::to_owned), kind: session.map(|_| AgentKind::ClaudeCode), run: session.map(|_| "20261118T210000Z".to_owned()) }
    }

    fn developer() -> Scope {
        Scope { uid: 501, session: None, kind: None, run: None }
    }

    /// The inventory's words, with `w`, owners named `dev`, and its data.
    fn shown(inv: &Inventory, w: Writes, home: &Path) -> (String, String) {
        let mut inv = inv.clone();
        inv.writes = Some(w);
        let a = crate::extensions::view(&inv, home, &|_| Some("dev".to_owned()));
        let mut text = String::new();
        for s in &a.sections {
            for l in &s.lines {
                text.push_str(&format!("{}\n", l.text));
            }
        }
        text.push_str(a.writes.as_deref().unwrap_or_default());
        (text, serde_json::to_string(&a).unwrap())
    }

    /// The line below the listed file at `rel` in the project.
    fn under(text: &str, s: &Scratch, rel: &str) -> String {
        under_line(text, &format!("{}: owner dev", s.project().join(rel).display()))
    }

    /// The line below the one holding `at`.
    fn under_line(text: &str, at: &str) -> String {
        let i = text.find(at).unwrap_or_else(|| panic!("{at}\n{text}"));
        let rest = &text[i..];
        let line = rest.split('\n').nth(1).unwrap_or_default();
        line.trim().to_owned()
    }

    #[test]
    fn root_is_shown_the_last_change_to_each_file_from_the_decision_log() {
        let s = scratch("root");
        let log = write_log(&s);
        let inv = s.inventory();
        let wanted = wanted(&inv);
        let w = last(&wanted, &root(None), Ok((&[], 0)), Some((&log, &plain)));
        let (text, json) = shown(&inv, w, &s.home());
        assert!(!text.contains(SECRET) && !json.contains(SECRET), "{text}");
        let settings = under(&text, &s, ".claude/settings.json");
        assert!(
            settings.starts_with("Last change by a session on record: ")
                && settings.ends_with(
                    ", stopped: /bin/sh (pid 920), truncate, in session 950.1, a package's install script run by Claude Code (rule R-013)."
                ),
            "{settings}"
        );
        assert!(under(&text, &s, ".mcp.json").ends_with(": /opt/codex (pid 905), write, in session 700.9, Codex (rule R-013)."), "{text}");
        assert_eq!(under(&text, &s, ".github/copilot-instructions.md"), "No change to it by a session is on record.");
        // A change within a skill is shown under it and under its folder,
        // both of which R-013 names, so nothing is said to be unnamed.
        let skills = s.project().join(".claude/skills");
        for at in [format!("Skill s in {}: owner dev", skills.display()), format!("Skills folder {}: owner dev", skills.display())] {
            assert!(under_line(&text, &at).contains(", allowed: /bin/mv (pid 930), rename, in session 800.2, Claude Code"), "{text}");
        }
        assert!(text.contains("from the decision log, whose oldest record read is from "), "{text}");
        assert!(text.contains("1 line of the decision log could not be read and was skipped."), "{text}");
        assert!(text.contains("the agents' settings, instruction files, skills, commands, subagents and plugins"), "{text}");
        assert!(!text.contains("R-013 does not name"), "{text}");
        assert!(!text.contains("which only root can read, was not read"), "{text}");
        // An item R-013 did not name, were one listed, would be said to be one.
        let mut more = wanted.clone();
        more.push(Wanted { path: s.project().join("skills/x").display().to_string(), folder: true, item: true });
        let (text, _) = shown(&inv, last(&more, &root(None), Ok((&[], 0)), None), &s.home());
        assert!(text.contains("R-013 does not name 1 of the skills, commands, subagents and plugins listed"), "{text}");
    }

    /// Inside a session, even root is shown only that session's changes and
    /// its scripts'.
    #[test]
    fn inside_a_session_only_its_own_changes_are_shown() {
        let s = scratch("session");
        let log = write_log(&s);
        let inv = s.inventory();
        let w = last(&wanted(&inv), &root(Some("800.2")), Ok((&[], 0)), Some((&log, &plain)));
        let (text, _) = shown(&inv, w, &s.home());
        assert!(under(&text, &s, ".claude/settings.json").contains("in session 950.1"), "{text}");
        assert_eq!(under(&text, &s, ".mcp.json"), "No change to it by a session is on record.");
        assert!(text.contains("This command runs inside session 800.2, so only that session's changes are shown."), "{text}");
    }

    /// Anyone but root is shown the blocks guardd gives it, never the
    /// decision log, and never another account's block.
    #[test]
    fn anyone_else_is_shown_its_own_blocks_and_never_the_decision_log() {
        let s = scratch("blocks");
        let log = write_log(&s);
        let inv = s.inventory();
        let mut mine = crate::words::tests::block();
        (mine.rule, mine.outcome, mine.event, mine.file) = ("R-013".into(), Outcome::Told, "write".into(), s.real(".claude/settings.json"));
        mine.detail = Some("rename to /tmp/PLANTEDSECRET_DETAIL".into());
        mine.process = "/usr/bin/perl".into();
        let mut theirs = mine.clone();
        (theirs.auid, theirs.euid, theirs.unix_ms, theirs.process) = (502, 502, mine.unix_ms + 1000, "/usr/bin/PLANTEDSECRET_THEIRS".into());
        let mut other_rule = crate::words::tests::block();
        other_rule.unix_ms -= 60_000;
        let given = [other_rule, mine, theirs];
        let w = last(&wanted(&inv), &developer(), Ok((&given, 1500)), Some((&log, &plain)));
        assert!(w.log.is_none());
        let (text, json) = shown(&inv, w, &s.home());
        assert!(!text.contains(SECRET) && !json.contains(SECRET), "{text}");
        assert!(under(&text, &s, ".claude/settings.json").ends_with(", allowed: /usr/bin/perl (pid 812), write, in session 800.2, Claude Code (rule R-013)."), "{text}");
        assert_eq!(under(&text, &s, ".mcp.json"), "No change to it by a session is on record.");
        for want in [
            "from the 2 blocks guardd gave, the oldest from ",
            "guardd keeps only the newest 1000 blocks of every account, and at least 500 older ones are no longer kept.",
            "The decision log, which only root can read, was not read.",
        ] {
            assert!(text.contains(want), "{want}\n{text}");
        }
        // When guardd gives no blocks, or does not answer, that is said.
        let w = last(&wanted(&inv), &developer(), Err("the control socket was not there".into()), None);
        let (text, _) = shown(&inv, w, &s.home());
        assert!(text.contains("guardd gave no blocks: the control socket was not there."), "{text}");
        let w = Writes::not_read(&wanted(&inv), NOT_RUNNING);
        let (text, json) = shown(&inv, w, &s.home());
        assert!(!text.contains("No change to it") && text.ends_with(NOT_RUNNING), "{text}");
        assert!(serde_json::from_str::<serde_json::Value>(&json).unwrap()["writes"] == NOT_RUNNING);
    }

    /// A change is matched by the path listed or where its folder really
    /// is, and to a folder by any path within it; never by a name that only
    /// begins the same.
    #[test]
    fn changes_are_matched_by_whole_paths() {
        let wanted = [
            Wanted { path: "/Users/e2/.claude/skills/pdf".into(), folder: true, item: true },
            Wanted { path: "/Users/e2/.claude/settings.json".into(), folder: false, item: false },
        ];
        let mut m = Matcher::new(&wanted);
        let c = |ms| Change {
            unix_ms: ms,
            outcome: Outcome::Told,
            event: "write".into(),
            program: "/bin/x".into(),
            pid: 1,
            session: "1.1".into(),
            kind: AgentKind::ClaudeCode,
            outer: None,
        };
        m.note(&["/Users/e2/.claude/skills/pdf-other/SKILL.md", "/Users/e2/.claude/settings.json.bak"], &c(1));
        assert_eq!(m.last, vec![None, None]);
        m.note(&["/Users/e2/.claude/skills/pdf/scripts/run.sh"], &c(5));
        m.note(&["/Users/e2/.claude/skills/pdf"], &c(3));
        m.note(&["/Users/e2/.claude/settings.json"], &c(2));
        assert_eq!(m.last.iter().map(|l| l.as_ref().map(|c| c.unix_ms)).collect::<Vec<_>>(), [Some(5), Some(2)]);
    }
}
