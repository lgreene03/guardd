//! The macOS and Linux outputs of the path, run, launchctl, Guard's own place
//! and open tables, frozen.
//!
//! Each line of a `frozen/NAME.frozen.txt` is an input, a tab, and what the
//! tables answer for it, but for two: the inputs of `launchctl` are in
//! `frozen/launchctl.txt`, and `opens` is worked out from the inputs of
//! `paths` and `arms`. `paths` and `runs` are a corpus chosen by hand. `arms`
//! was written from the tables themselves: every slice pattern of the code
//! that holds the path tables (a match arm or a `matches!`) as a path, each
//! alternative of each name once, the names a guard lists in place of a name
//! that stands for any, and a name that is none; `guard` is each absolute path
//! the code of Guard's own places names, with the paths beside, below and
//! above it; `launchctl` is each subcommand its code names, and others, with
//! the jobs and files that are Guard's. `opens` asks the open decisions of
//! every credential those paths find.
//!
//! What is frozen is what these inputs reach. A table entry that no input has
//! a name of, a function that none of them calls and a decision on a kind of
//! input that none of them carries are not pinned: `decide_connect`,
//! `decide_move`, `decide_rename`, `decide_remove`, `decide_link_in` and the
//! modules of `reads`, `bulk`, `copies`, `environ`, `footholds`, `grant`,
//! `identity`, `listen`, `mount`, `net`, `privilege`, `prompt`, `remote`,
//! `tripwire`, `canary`, `broker` and `agent` among them. A table entry
//! changed whose input is among these changes a line and fails the test. A
//! table meant to change is blessed again on purpose, which shows in the diff:
//! `GUARD_FROZEN_BLESS=1 cargo test -p policy --test frozen`, which writes the
//! fixtures and then fails, and which is refused where `CI` is set. To add an
//! input, add a line that holds it alone (for a run, its first four columns),
//! raise the count its test names, and bless. The counts are exact so that a
//! line lost from a file fails.

use std::fmt::Write as _;
use std::path::PathBuf;

use model::{AgentKind, AgentTag, ProcessToken, Verdict};
use policy::outside::{self, Run};
use policy::persist::{self, Planted};
use policy::tamper::{self, Act};
use policy::{Code, Consumer, Decision, Identity, Platform, Protected, Tier};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/frozen").join(name)
}

fn read(name: &str) -> String {
    std::fs::read_to_string(fixture(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The first column of each line of a fixture.
fn inputs(name: &str) -> Vec<String> {
    read(name).lines().map(|l| l.split('\t').next().unwrap().to_owned()).collect()
}

/// A list of arguments as `{:?}` writes it, read back.
fn args(list: &str) -> Vec<String> {
    serde_json::from_str(list).unwrap_or_else(|e| panic!("{list}: {e}"))
}

fn fnv(s: &str) -> u32 {
    s.bytes().fold(0x811c_9dc5u32, |h, b| (h ^ u32::from(b)).wrapping_mul(0x0100_0193)) & 0x00ff_ffff
}

fn protected(p: Option<Protected>) -> String {
    match p {
        None => "-".to_owned(),
        Some(p) => format!("{}/{:?}/{}/{}", p.rule, p.credential, if p.tier == Tier::Zero { "0" } else { "1" }, p.what),
    }
}

fn planted(p: Option<Planted>) -> String {
    match p {
        None => "-".to_owned(),
        Some(p) => {
            let flags: String = [(p.project_relative, 'p'), (p.state, 's'), (p.loaded, 'l'), (p.on_path, 'b'), (p.installed, 'i'), (p.late_session_only, 'x'), (p.scripts_only, 'r')]
                .iter()
                .filter(|(on, _)| *on)
                .map(|(_, c)| *c)
                .collect();
            format!("{}/{flags}/{:?}", p.what, p.owner)
        }
    }
}

fn decision(d: Decision) -> String {
    let v = match d.would {
        Verdict::Allow => 'A',
        Verdict::Deny => 'D',
        Verdict::Log => 'L',
    };
    format!("{v}{}.{:06x}", d.rule.map_or("-", |r| r.trim_start_matches("R-")), fnv(d.reason))
}

/// One token when every decision is the same, else all of them.
fn together(all: Vec<String>) -> String {
    if all.windows(2).all(|w| w[0] == w[1]) { format!("*{}", all[0]) } else { all.join(",") }
}

fn tag(kind: AgentKind) -> AgentTag {
    AgentTag { kind, session: "200.2".into(), root_token: ProcessToken::for_test(200, 2), outer: None }
}

fn codes() -> [Code<'static>; 3] {
    let own = Code { agent_own: true, ..Code::UNKNOWN };
    let claude = Code { signing_id: Some("com.anthropic.claude-code"), team_id: Some("Q6L2SF6YDW"), cs_flags: policy::CS_VALID, cdhash: [1; 20], ..Code::UNKNOWN };
    [Code::UNKNOWN, own, claude]
}

const KINDS: [AgentKind; 4] = [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::SelfTest, AgentKind::CiStep];

fn writes(platform: Platform, path: &str, project: &str) -> String {
    let mut all = vec![decision(persist::decide_on(platform, path, None, &Code::UNKNOWN, None))];
    for kind in KINDS {
        let t = tag(kind);
        for code in codes() {
            for project in [None, Some(project)] {
                all.push(decision(persist::decide_on(platform, path, Some(&t), &code, project)));
            }
        }
    }
    together(all)
}

fn path_line(path: &str) -> String {
    let mut out = path.to_owned();
    for (name, platform, project) in [("macos", Platform::MacOs, "/Users/dev/proj"), ("linux", Platform::Linux, "/home/dev/proj")] {
        write!(
            out,
            "\t{name}: {} | {} | {} | {} | {} | {} | {}",
            protected(policy::protected_on(platform, path)),
            protected(policy::holds_protected_on(platform, path)),
            protected(policy::credential_folder_on(platform, path)),
            protected(policy::agent_socket_on(platform, path)),
            planted(persist::planted_on(platform, path)),
            planted(persist::holds_planted_on(platform, path)),
            writes(platform, path, project),
        )
        .unwrap();
    }
    out
}

struct Exec {
    path: String,
    signing_id: Option<String>,
    platform: bool,
    args: Vec<String>,
}

fn execs() -> Vec<Exec> {
    read("runs.frozen.txt")
        .lines()
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            Exec { path: f[0].to_owned(), signing_id: (f[1] != "-").then(|| f[1].to_owned()), platform: f[2] == "1", args: args(f[3]) }
        })
        .collect()
}

fn run_line(e: &Exec) -> String {
    let mut out = format!("{}\t{}\t{}\t{:?}", e.path, e.signing_id.as_deref().unwrap_or("-"), u8::from(e.platform), e.args);
    let found: Vec<(&str, Option<Run>)> = [("macos", Platform::MacOs), ("linux", Platform::Linux)]
        .iter()
        .map(|(n, p)| (*n, outside::run_on(*p, &e.path, e.signing_id.as_deref(), e.platform)))
        .collect();
    for (name, run) in &found {
        write!(out, "\t{name}: {run:?}").unwrap();
    }
    let runs: Vec<Run> = found.iter().filter_map(|(_, r)| *r).fold(Vec::new(), |mut v, r| {
        if !v.contains(&r) {
            v.push(r);
        }
        v
    });
    for run in runs {
        let mut all = Vec::new();
        for whole in [true, false] {
            all.push(decision(outside::decide_run(run, &e.args, whole, None)));
            for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::CiStep, AgentKind::Content, AgentKind::Remote] {
                all.push(decision(outside::decide_run(run, &e.args, whole, Some(&tag(kind)))));
            }
        }
        write!(out, "\t{run:?}: {}", together(all)).unwrap();
    }
    out
}

fn compare(what: &str, frozen: &str, lines: &[String], bless: bool) {
    let path = fixture(frozen);
    let text = lines.join("\n") + "\n";
    if bless {
        // By rename, since another test may be reading its inputs from it.
        let new = path.with_extension("new");
        std::fs::write(&new, &text).unwrap();
        std::fs::rename(&new, &path).unwrap();
        panic!("blessed {}: {} lines; run the test again without GUARD_FROZEN_BLESS", path.display(), lines.len());
    }
    let frozen_lines: Vec<String> = read(frozen).lines().map(str::to_owned).collect();
    let mut wrong = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if frozen_lines.get(i) != Some(line) {
            wrong.push(format!("line {}:\n  frozen: {}\n  now:    {line}", i + 1, frozen_lines.get(i).map_or("(none)", String::as_str)));
        }
    }
    assert!(
        wrong.is_empty() && frozen_lines.len() == lines.len(),
        "{what}: {} of {} lines differ from {frozen} ({} frozen); the first:\n{}",
        wrong.len(),
        lines.len(),
        frozen_lines.len(),
        wrong.iter().take(5).cloned().collect::<Vec<_>>().join("\n")
    );
}


#[test]
fn the_path_tables_answer_as_they_were_frozen() {
    let paths = inputs("paths.frozen.txt");
    assert_eq!(paths.len(), 517, "paths");
    let lines: Vec<String> = paths.iter().map(|p| path_line(p)).collect();
    compare("paths", "paths.frozen.txt", &lines, bless());
}

#[test]
fn the_run_tables_answer_as_they_were_frozen() {
    let runs = execs();
    assert_eq!(runs.len(), 104, "runs");
    let lines: Vec<String> = runs.iter().map(run_line).collect();
    compare("runs", "runs.frozen.txt", &lines, bless());
}

/// The fixture is not a list of nothing: both platforms protect, plant,
/// refuse and tell for some input, so a table emptied or a corpus of paths
/// that match nothing cannot pass.
#[test]
fn the_frozen_answers_hold_every_kind_of_decision() {
    let frozen = read("paths.frozen.txt");
    for platform in ["macos", "linux"] {
        let mut protected = 0;
        let mut planted = 0;
        let (mut denied, mut told) = (0, 0);
        for line in frozen.lines() {
            let Some(field) = line.split('\t').find_map(|f| f.strip_prefix(&format!("{platform}: "))) else { continue };
            let cols: Vec<&str> = field.split(" | ").collect();
            protected += usize::from(cols[0] != "-");
            planted += usize::from(cols[4] != "-");
            denied += usize::from(cols[6].contains('D'));
            told += usize::from(cols[6].contains('L'));
        }
        assert!(protected >= 50 && planted >= 90 && denied >= 90 && told >= 30, "{platform}: {protected} protected, {planted} planted, {denied} refused, {told} told");
    }
    let runs = read("runs.frozen.txt");
    for run in ["Crontab", "At", "Osascript", "Open", "Dscl", "Sudo", "Security"] {
        assert!(runs.contains(run), "{run}");
    }
    for token in ["D017.", "D018.", "D021.", "L018."] {
        assert!(runs.contains(token), "{token}");
    }
}

/// Whether the fixtures are to be written: only on the value `1`, and never where `CI` is set.
fn bless_from(value: Option<&str>, ci: bool) -> Result<bool, String> {
    match value {
        None => Ok(false),
        Some("1") if !ci => Ok(true),
        Some(v) => Err(format!("GUARD_FROZEN_BLESS must be exactly 1, and is refused where CI is set; it is {v:?} (CI {ci})")),
    }
}

fn bless() -> bool {
    let value = std::env::var("GUARD_FROZEN_BLESS").ok();
    bless_from(value.as_deref(), std::env::var_os("CI").is_some()).unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn the_fixtures_are_written_only_on_one_and_not_in_ci() {
    assert_eq!(bless_from(None, false), Ok(false));
    assert_eq!(bless_from(None, true), Ok(false));
    assert_eq!(bless_from(Some("1"), false), Ok(true));
    for bad in ["0", "", "true", "yes", "11", " 1"] {
        assert!(bless_from(Some(bad), false).is_err(), "{bad:?}");
    }
    assert!(bless_from(Some("1"), true).is_err());
}

/// A path's answers, shorter than [`path_line`]: what each table says of it and what three sessions get.
fn arm_line(path: &str) -> String {
    let mut out = path.to_owned();
    for (name, platform, project) in [("macos", Platform::MacOs, "/Users/e2/proj"), ("linux", Platform::Linux, "/home/e2/proj")] {
        let (agent, script) = (tag(AgentKind::ClaudeCode), tag(AgentKind::InstallScript));
        let writes = together(vec![
            decision(persist::decide_on(platform, path, Some(&agent), &Code::UNKNOWN, None)),
            decision(persist::decide_on(platform, path, Some(&script), &Code::UNKNOWN, None)),
            decision(persist::decide_on(platform, path, Some(&agent), &Code::UNKNOWN, Some(project))),
        ]);
        write!(
            out,
            "\t{name}: {} | {} | {} | {} | {} | {} | {writes}",
            protected(policy::protected_on(platform, path)),
            protected(policy::holds_protected_on(platform, path)),
            protected(policy::credential_folder_on(platform, path)),
            protected(policy::agent_socket_on(platform, path)),
            planted(persist::planted_on(platform, path)),
            planted(persist::holds_planted_on(platform, path)),
        )
        .unwrap();
    }
    out
}

fn guard_line(path: &str) -> String {
    let agent = tag(AgentKind::ClaudeCode);
    let mut out = format!("{path}\t{} | {} | {} | {:?} | {:?}", tamper::is_guard(path), tamper::holds_guard(path), tamper::secret(path), tamper::read_act(&[path], true), tamper::read_act(&[path], false));
    let acts = [Act::Write, Act::Delete, Act::Create, Act::Change, Act::Move, Act::Signal(9), Act::Control, Act::Read, Act::Other];
    let by_agent: Vec<String> = acts.iter().map(|a| decision(tamper::decide(*a, &[path], Some(&agent), false))).collect();
    let in_session: Vec<String> = acts.iter().map(|a| decision(tamper::decide(*a, &[path], Some(&agent), true))).collect();
    let outside: Vec<String> = acts.iter().map(|a| decision(tamper::decide(*a, &[path], None, false))).collect();
    write!(out, "\t{} | {} | {}", together(by_agent), together(in_session), together(outside)).unwrap();
    let linux = together(vec![decision(tamper::decide_linux_open(path.as_bytes(), false, true, Some(&agent))), decision(tamper::decide_linux_open(path.as_bytes(), true, false, Some(&agent)))]);
    write!(out, "\tlinux: {} | {linux}", tamper::is_guard_linux(path.as_bytes())).unwrap();
    for (name, platform) in [("macos", Platform::MacOs), ("linux", Platform::Linux)] {
        write!(out, "\t{name}: {}", protected(policy::guarded_on(platform, path))).unwrap();
    }
    out
}

fn launchctl_line(line: &str) -> String {
    let args: Vec<String> = line.split('\t').map(str::to_owned).collect();
    let mut all = vec![decision(outside::decide_launchctl(&args, None))];
    for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::CiStep, AgentKind::Content, AgentKind::Remote] {
        all.push(decision(outside::decide_launchctl(&args, Some(&tag(kind)))));
    }
    format!("{args:?}\t{} | {} | {}", together(all), tamper::launchctl_names_guard(&args), tamper::launchctl_changes_guard(&args))
}

/// The open decisions of every credential the path tables find, asked of each platform, each kind of session,
/// each code, with and without a consumer for it, for a read and for a write.
fn open_lines(found: &[Protected]) -> Vec<String> {
    let consumer_code = Code { signing_id: Some("com.example.tool"), platform: true, cs_flags: policy::CS_VALID, cdhash: [2; 20], ..Code::UNKNOWN };
    let mut lines = Vec::new();
    for p in found {
        let consumer = Consumer { name: "tool".into(), credential: p.credential, identity: Identity::Platform("com.example.tool".into()) };
        for (name, platform) in [("macos", Platform::MacOs), ("linux", Platform::Linux)] {
            let mut all = Vec::new();
            for agent in [None, Some(tag(AgentKind::ClaudeCode)), Some(tag(AgentKind::InstallScript)), Some(tag(AgentKind::CiStep))] {
                for code in codes().into_iter().chain([consumer_code]) {
                    for consumers in [&[][..], std::slice::from_ref(&consumer)] {
                        all.push(decision(policy::decide_protected_open_on(platform, Some(*p), agent.as_ref(), &code, consumers)));
                        for writes in [false, true] {
                            all.push(decision(policy::decide_open_access_on(platform, Some(*p), agent.as_ref(), &code, consumers, writes)));
                        }
                    }
                }
            }
            lines.push(format!("{}\t{name}: {}", protected(Some(*p)), together(all)));
        }
    }
    lines
}

/// Every distinct credential the path tables find over the inputs, in an order that does not change.
fn credentials_found() -> Vec<Protected> {
    let mut found: std::collections::BTreeMap<String, Protected> = std::collections::BTreeMap::new();
    for path in inputs("paths.frozen.txt").iter().chain(&inputs("arms.frozen.txt")) {
        for platform in [Platform::MacOs, Platform::Linux] {
            let all = [
                policy::protected_on(platform, path),
                policy::holds_protected_on(platform, path),
                policy::credential_folder_on(platform, path),
                policy::agent_socket_on(platform, path),
                policy::guarded_on(platform, path),
            ];
            for p in all.into_iter().flatten() {
                found.entry(protected(Some(p))).or_insert(p);
            }
        }
    }
    found.into_values().collect()
}

#[test]
fn the_tables_answer_for_the_paths_written_from_them_as_they_were_frozen() {
    let paths = inputs("arms.frozen.txt");
    assert_eq!(paths.len(), 5496, "paths");
    let lines: Vec<String> = paths.iter().map(|p| arm_line(p)).collect();
    compare("arms", "arms.frozen.txt", &lines, bless());
}

#[test]
fn guards_own_places_answer_as_they_were_frozen() {
    let paths = inputs("guard.frozen.txt");
    assert_eq!(paths.len(), 493, "paths");
    let lines: Vec<String> = paths.iter().map(|p| guard_line(p)).collect();
    compare("guard", "guard.frozen.txt", &lines, bless());
}

#[test]
fn launchctl_answers_as_it_was_frozen() {
    let text = read("launchctl.txt");
    let lines: Vec<String> = text.lines().filter(|l| !l.is_empty() && !l.starts_with('#')).map(launchctl_line).collect();
    assert_eq!(lines.len(), 783, "lists of arguments");
    compare("launchctl", "launchctl.frozen.txt", &lines, bless());
}

#[test]
fn the_open_decisions_answer_as_they_were_frozen() {
    let found = credentials_found();
    assert!(found.len() >= 25, "{} credentials", found.len());
    compare("opens", "opens.frozen.txt", &open_lines(&found), bless());
}
