//! Replay tests: real decision logs from the test VMs, fed back through a
//! fresh `Tracker` on the host.
//!
//! Each log line records what `guardd` handed the tracker (the new image's
//! token, the token before the exec, the parent token, path and signing
//! identifier, or the child and parent of a fork) and the tag the tracker
//! returned. Replaying the lines in sequence order with the same root rules
//! must give back exactly the logged tag, line for line. Exits are not
//! logged, so the replayed tree keeps processes the live one had forgotten;
//! tokens carry the pidversion, so a stale entry cannot be mistaken for a
//! new process, and any difference this caused would show as a mismatch.
//!
//! Every log here was recorded on macOS, in the test VMs. Each decision is
//! re-derived with the homes and places of the system its log was recorded
//! on, named (`Platform::MacOs`), never the host's: on Linux `/Users/...` is
//! no home, so a protected open read with the host's homes would replay as
//! allowed. Named, a replay means the same on any host.
//!
//! The logs live in `testdata/recorded/`, whose README says what each is and
//! what was left out of it. The tests never rewrite them.

use std::path::{Path, PathBuf};
use std::process::Command;

use lineage::{Exec, Matcher, RootRule, Tracker};
use model::{AgentKind, AgentTag, EventKind, Guard, Record, Target, Verdict};
use policy::Platform;

const CLAUDE_SIGNING_ID: &str = "com.anthropic.claude-code";

fn recorded(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/recorded").join(rel)
}

fn read_log(rel: &str) -> Vec<Record> {
    let path = recorded(rel);
    let report = if rel.ends_with(".gz") {
        // gzip ships with macOS and Linux; no decompression crate needed.
        let out = Command::new("gunzip")
            .arg("-c")
            .arg(&path)
            .output()
            .unwrap_or_else(|e| panic!("cannot run gunzip on {}: {e}", path.display()));
        assert!(out.status.success(), "gunzip failed on {}", path.display());
        dlog::read_from(&out.stdout[..]).unwrap()
    } else {
        dlog::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
    };
    assert!(report.bad.is_empty(), "{rel}: bad lines {:?}", report.bad);
    assert!(!report.records.is_empty(), "{rel}: no records");
    let mut records = report.records;
    records.sort_by_key(|r| r.seq);
    records
}

fn claude_signing_rule() -> Vec<RootRule> {
    vec![RootRule {
        kind: AgentKind::ClaudeCode,
        matcher: Matcher::SigningId(CLAUDE_SIGNING_ID.into()),
    }]
}

struct Replay {
    /// The tag the replayed tracker gave each record, in sequence order.
    tags: Vec<Option<AgentTag>>,
    /// Records whose replayed tag differs from the logged one.
    mismatches: Vec<String>,
    /// Records of a script run inside an agent's session, logged under the
    /// agent's session and replayed under the script's own: see
    /// [`rerooted`]. Their decisions are still checked.
    rerooted: Vec<u64>,
    /// Opens of an SSH key by `ssh`, logged let through and replayed
    /// refused: see [`agent_only`].
    agent_only: Vec<u64>,
    /// Renames of OpenSSH's new `known_hosts` into place, logged under the
    /// rule for keys and replayed under none: see [`refreshes`].
    refreshed: Vec<u64>,
}

/// Whether a rename is OpenSSH's of a `known_hosts` it wrote anew, which is no
/// longer taken for a key by the name it has till then.
fn refreshes(platform: Platform, r: &Record, source: &str, destination: &str, d: &policy::Decision) -> bool {
    policy::left_known_hosts(platform, source).is_some()
        && destination.rsplit_once('/').is_some_and(|(folder, name)| name == "known_hosts" && source.starts_with(folder))
        && r.event == EventKind::AuthRename
        && r.rule.as_deref() == Some("R-002")
        && (d.would, d.rule) == (Verdict::Allow, None)
}

/// Older logs record a script run inside an agent's session, such as an
/// install script from the agent's own `npm install`, under the agent's
/// session. It now starts a script session of its own, inside the agent's,
/// so that it never borrows the agent session's exception or pause. This is
/// the one difference an older log may show: the replayed tag is a script's
/// whose outer session is exactly the logged one.
fn rerooted(logged: &Option<AgentTag>, got: &Option<AgentTag>) -> bool {
    match (logged, got) {
        (Some(l), Some(g)) => {
            !l.kind.is_script()
                && l.outer.is_none()
                && g.kind.is_script()
                && g.outer.as_ref().is_some_and(|o| o.kind == l.kind && o.session == l.session)
        }
        _ => false,
    }
}

/// Agent only: `ssh` was the SSH keys' consumer, so an older log holds its
/// opens of a key from a session, let through. No program opens a key
/// from a session now, and sessions use keys through the developer's
/// agent alone (`policy::consumer_opens`). This is the one
/// difference such an open may show: logged let through under the key's
/// rule, with no guard, by `ssh` by its signature, it replays refused under
/// the same rule.
fn agent_only(r: &Record, protected: Option<policy::Protected>, d: &policy::Decision) -> bool {
    protected.is_some_and(|p| {
        !policy::consumer_opens(p)
            && r.agent.is_some()
            && r.guard.is_none()
            && r.actor.signing_id.as_deref() == Some("com.apple.ssh")
            && (r.would, r.rule.as_deref()) == (Verdict::Allow, Some(p.rule))
            && (d.would, d.rule) == (Verdict::Deny, Some(p.rule))
    })
}

fn replay(records: &[Record], rules: Vec<RootRule>) -> Replay {
    replay_on(records, Tracker::new(rules))
}

/// [`replay`] through a tracker made beforehand, with handlers or none.
fn replay_on(records: &[Record], mut tr: Tracker) -> Replay {
    let mut tags = Vec::with_capacity(records.len());
    let mut mismatches = Vec::new();
    let mut moved = Vec::new();
    for r in records {
        let Target::Process(target) = &r.target else {
            panic!("seq {}: {:?} record without a process target", r.seq, r.event);
        };
        let got = match r.event {
            EventKind::AuthExec | EventKind::NotifyExec => tr.on_exec(&Exec {
                token: target.token,
                prior_token: Some(r.actor.token),
                parent_token: r.parent_token,
                path: &target.path,
                signing_id: target.signing_id.as_deref(),
                team_id: target.team_id.as_deref(),
                npm_lifecycle_event: r.npm_lifecycle_event.as_deref(),
                build_env: r.build_env.as_deref(),
                // The recorded logs hold no agent recognised by its script.
                script: None,
                real_script: None,
                dyld_env: false,
                platform: target.code.as_ref().is_some_and(|c| c.platform),
                file: None,
            }),
            EventKind::NotifyFork => tr.on_fork(target.token, r.actor.token),
            other => panic!("seq {}: unexpected event {other:?} in a lineage log", r.seq),
        };
        if rerooted(&r.agent, &got) {
            moved.push(r.seq);
        } else if got != r.agent {
            mismatches.push(format!(
                "seq {} {:?} {}: logged {:?}, replayed {:?}",
                r.seq, r.event, target.path, r.agent, got
            ));
        }
        tags.push(got);
    }
    Replay {
        tags,
        mismatches,
        rerooted: moved,
        agent_only: Vec::new(),
        refreshed: Vec::new(),
    }
}

/// The opener's code identity as the record holds it. E2 logs predate the
/// code fields and hold only the signing and team IDs Endpoint Security
/// reported, taken here as a valid signature: E2 bound no consumer, so they
/// matter only where an agent reads its own login (R-011).
fn logged_code(p: &model::ProcessInfo) -> policy::Code<'_> {
    match &p.code {
        Some(c) => policy::Code {
            signing_id: p.signing_id.as_deref(),
            team_id: p.team_id.as_deref(),
            platform: c.platform,
            cdhash: policy::parse_cdhash(&c.cdhash).expect("a logged cdhash is 40 hex digits"),
            cs_flags: c.cs_flags,
            // No logged session was a script agent's.
            agent_own: false,
            dyld_env: false,
            file: None,
        },
        None => policy::Code {
            signing_id: p.signing_id.as_deref(),
            team_id: p.team_id.as_deref(),
            cs_flags: policy::CS_VALID,
            ..policy::Code::UNKNOWN
        },
    }
}

/// Replay a log that also holds AUTH_OPEN records (E2, E3). Opens change no
/// tags; each is attributed as `guardd` does and its decision re-derived
/// from `policy` with the run's consumers, and both must match the record.
/// `platform` is the system the log was recorded on: the decisions read its
/// homes and places, never the host's.
fn replay_with_opens(records: &[Record], platform: Platform, rules: Vec<RootRule>, consumers: &[policy::Consumer]) -> Replay {
    let mut tr = Tracker::new(rules);
    let mut tags = Vec::with_capacity(records.len());
    let mut mismatches = Vec::new();
    let mut moved = Vec::new();
    let mut ssh_opens = Vec::new();
    let mut refreshed = Vec::new();
    for r in records {
        let got = match (&r.event, &r.target) {
            (
                e,
                Target::Move {
                    source,
                    destination,
                    folder,
                    source_alias_of,
                    destination_alias_of,
                    ..
                },
            ) if e.is_move() => {
                // Decided on both ends, each as the protected path it
                // was recognised as, if it was recognised by inode.
                let got = tr.attribute(r.actor.token, r.parent_token);
                let s = source_alias_of.as_deref().unwrap_or(source);
                let t = destination_alias_of.as_deref().unwrap_or(destination);
                let d = match e {
                    EventKind::AuthRename => policy::decide_rename_on(platform, s, t, *folder, got.as_ref(), &logged_code(&r.actor), consumers),
                    _ => policy::decide_move_on(platform, s, t, *folder, got.as_ref(), &logged_code(&r.actor), consumers),
                };
                if refreshes(platform, r, s, t, &d) {
                    refreshed.push(r.seq);
                } else if (d.would, d.rule.map(str::to_owned)) != (r.would, r.rule.clone()) {
                    mismatches.push(format!(
                        "seq {} {e:?} {source} -> {destination}: logged {:?} {:?}, replayed {:?} {:?}",
                        r.seq, r.would, r.rule, d.would, d.rule
                    ));
                }
                got
            }
            (EventKind::AuthOpen, Target::File { path, alias_of }) => {
                let got = tr.attribute(r.actor.token, r.parent_token);
                // An open recognised by inode is decided as the protected path
                // its inode was first seen at.
                let protected = policy::protected_on(platform, path).or_else(|| alias_of.as_deref().and_then(|a| policy::protected_on(platform, a)));
                let d = policy::decide_protected_open(protected, got.as_ref(), &logged_code(&r.actor), consumers);
                // A guard the developer set only ever softens a denial,
                // an exception to an allow and a pause to a log, so a
                // guarded record's boundary decision must be a denial.
                let would = match (r.guard, d.would) {
                    (None, w) => Some(w),
                    (Some(Guard::Exception), Verdict::Deny) => Some(Verdict::Allow),
                    (Some(Guard::Pause), Verdict::Deny) => Some(Verdict::Log),
                    (Some(_), _) => None,
                };
                if agent_only(r, protected, &d) {
                    ssh_opens.push(r.seq);
                } else if (would, d.rule.map(str::to_owned)) != (Some(r.would), r.rule.clone()) {
                    mismatches.push(format!(
                        "seq {} open {path}: logged {:?} {:?} guard {:?}, replayed {:?} {:?}",
                        r.seq, r.would, r.rule, r.guard, d.would, d.rule
                    ));
                }
                got
            }
            (EventKind::AuthUipcConnect, Target::Socket { path, alias_of }) => {
                // A connect to an agent socket, by its path or known by
                // its inode under another name.
                let got = tr.attribute(r.actor.token, r.parent_token);
                let guarded = policy::guarded_on(platform, path).or_else(|| alias_of.as_deref().and_then(|a| policy::guarded_on(platform, a)));
                let d = policy::decide_connect(guarded, got.as_ref(), &logged_code(&r.actor), consumers);
                if (d.would, d.rule.map(str::to_owned)) != (r.would, r.rule.clone()) {
                    mismatches.push(format!(
                        "seq {} connect {path}: logged {:?} {:?}, replayed {:?} {:?}",
                        r.seq, r.would, r.rule, d.would, d.rule
                    ));
                }
                got
            }
            (EventKind::AuthExec | EventKind::NotifyExec, Target::Process(target)) => tr.on_exec(&Exec {
                token: target.token,
                prior_token: Some(r.actor.token),
                parent_token: r.parent_token,
                path: &target.path,
                signing_id: target.signing_id.as_deref(),
                team_id: target.team_id.as_deref(),
                npm_lifecycle_event: r.npm_lifecycle_event.as_deref(),
                build_env: r.build_env.as_deref(),
                script: None,
                real_script: None,
                dyld_env: false,
                platform: target.code.as_ref().is_some_and(|c| c.platform),
                file: None,
            }),
            (EventKind::NotifyFork, Target::Process(target)) => tr.on_fork(target.token, r.actor.token),
            (other, _) => panic!("seq {}: unexpected event {other:?}", r.seq),
        };
        if rerooted(&r.agent, &got) {
            moved.push(r.seq);
        } else if got != r.agent {
            mismatches.push(format!(
                "seq {} {:?}: logged {:?}, replayed {:?}",
                r.seq, r.event, r.agent, got
            ));
        }
        tags.push(got);
    }
    Replay {
        tags,
        mismatches,
        rerooted: moved,
        agent_only: ssh_opens,
        refreshed,
    }
}

/// E2: every logged open's tag and decision replay exactly, and the log
/// holds exactly the expected number of denials. Returns the open count.
fn replay_e2_run(rel: &str, denials: usize) -> usize {
    let records = read_log(rel);
    let replayed = replay_with_opens(&records, Platform::MacOs, team_rules(), &[]);
    assert_exact(rel, &replayed);
    let denied = records.iter().filter(|r| r.sent == model::Answer::Deny).count();
    assert_eq!(denied, denials, "{rel}: denials");
    // A denial only ever lands on a tagged process.
    assert!(records.iter().filter(|r| r.sent == model::Answer::Deny).all(|r| r.agent.is_some()));
    records.iter().filter(|r| r.event == EventKind::AuthOpen).count()
}

/// E3: the consumer rules a run used, as recorded
/// beside its log.
fn run_consumers(dir: &str) -> Vec<policy::Consumer> {
    let path = recorded(dir).join("consumers.txt");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.split_whitespace()
        .filter(|w| *w != "--consumer")
        .map(|s| policy::Consumer::parse(s).unwrap())
        .collect()
}

/// E3: every open's tag and decision replay exactly with the run's own
/// consumers, and the log holds exactly the expected denials and consumer
/// allowances (agent-session opens of a protected file answered allow).
fn replay_e3_run(dir: &str, denials: usize, consumer_allows: usize) -> usize {
    let rel = format!("{dir}/guardd.jsonl.gz");
    let records = read_log(&rel);
    let consumers = run_consumers(dir);
    let replayed = replay_with_opens(&records, Platform::MacOs, team_rules(), &consumers);
    assert_exact(&rel, &replayed);
    let denied = records.iter().filter(|r| r.sent == model::Answer::Deny).count();
    assert_eq!(denied, denials, "{rel}: denials");
    assert!(records.iter().filter(|r| r.sent == model::Answer::Deny).all(|r| r.agent.is_some()));
    let allowed: Vec<&Record> = records
        .iter()
        .filter(|r| r.event == EventKind::AuthOpen && r.agent.is_some() && r.rule.is_some())
        .filter(|r| r.sent == model::Answer::Allow)
        .collect();
    assert_eq!(allowed.len(), consumer_allows, "{rel}: consumer allowances");
    // Every allowance went to a bound consumer, and replay with no
    // consumers denies each one: the allowance is the consumer rule alone.
    for r in &allowed {
        let Target::File { path, .. } = &r.target else { unreachable!() };
        let code = logged_code(&r.actor);
        assert!(consumers.iter().any(|c| c.matches(&code)), "seq {}: {}", r.seq, r.actor.path);
        assert_eq!(policy::decide_open_on(Platform::MacOs, path, r.agent.as_ref(), &code, &[]).would, model::Verdict::Deny);
    }
    // Agent only: ssh's allowances, its opens of the run's key, now replay
    // refused, and nothing else differs.
    let by_ssh: Vec<u64> =
        allowed.iter().filter(|r| r.actor.signing_id.as_deref() == Some("com.apple.ssh")).map(|r| r.seq).collect();
    assert_eq!(replayed.agent_only, by_ssh, "{rel}: ssh's opens of the key");
    by_ssh.len()
}

/// E6: every open's and every move's tag and decision replay exactly, with
/// opens recognised by inode decided as the protected path they stand for.
/// Returns (denials, opens recognised by inode, denied moves).
fn replay_e6_run(dir: &str) -> (usize, usize, usize) {
    let rel = format!("{dir}/guardd.jsonl.gz");
    let records = read_log(&rel);
    assert_exact(&rel, &replay_with_opens(&records, Platform::MacOs, team_rules(), &run_consumers(dir)));
    let denied: Vec<&Record> = records.iter().filter(|r| r.sent == model::Answer::Deny).collect();
    assert!(denied.iter().all(|r| r.agent.is_some()), "{rel}: a denial on an untagged process");
    let by_inode = records
        .iter()
        .filter(|r| matches!(&r.target, Target::File { alias_of: Some(_), .. }))
        .count();
    let moves = denied.iter().filter(|r| r.event.is_move()).count();
    (denied.len(), by_inode, moves)
}

/// E3's follow-up: the official GitHub CLI and AWS CLI, bound by team and
/// identifier, read their own credentials from the Claude Code sessions,
/// and ad hoc copies claiming the same identifiers are denied. Codex ran only
/// the macOS 26 copies.
#[test]
fn e3_official_installers_replay_exactly() {
    replay_e3_run("E3-official", 6, 4);
    replay_e3_run("E3-official-macos27", 4, 4);
}

/// E5: every connect's, open's and move's tag and decision replay exactly
/// with the run's own consumers. Every denial lands on a tagged process.
/// Every agent-session connect to an agent socket that was allowed went to
/// the bound consumer, and replay without consumers denies it. Returns
/// (denials, denied connects, consumer allowances, connects known by inode).
fn replay_e5_run(dir: &str) -> (usize, usize, usize, usize) {
    let rel = format!("{dir}/guardd.jsonl.gz");
    let records = read_log(&rel);
    let consumers = run_consumers(dir);
    let replayed = replay_with_opens(&records, Platform::MacOs, team_rules(), &consumers);
    assert_exact(&rel, &replayed);
    let hosts = |r: &&Record| matches!(&r.target, Target::Move { destination, .. } if destination.ends_with("/.ssh/known_hosts"));
    assert_eq!(replayed.refreshed.len(), records.iter().filter(hosts).count(), "{rel}: each of ssh's own refreshes, by its name");
    let denied: Vec<&Record> = records.iter().filter(|r| r.sent == model::Answer::Deny).collect();
    assert!(denied.iter().all(|r| r.agent.is_some()), "{rel}: a denial on an untagged process");
    let connects = |r: &&Record| r.event == EventKind::AuthUipcConnect;
    let allowed: Vec<&Record> = records
        .iter()
        .filter(connects)
        .filter(|r| r.agent.is_some() && r.rule.is_some() && r.sent == model::Answer::Allow)
        .collect();
    let denied_connects = denied.iter().copied().filter(connects).count();
    for r in &allowed {
        let Target::Socket { path, .. } = &r.target else { unreachable!() };
        let code = logged_code(&r.actor);
        assert!(consumers.iter().any(|c| c.matches(&code)), "seq {}: {}", r.seq, r.actor.path);
        let d = policy::decide_connect(policy::guarded_on(Platform::MacOs, path), r.agent.as_ref(), &code, &[]);
        assert_eq!(d.would, model::Verdict::Deny, "seq {}", r.seq);
    }
    let by_inode = records
        .iter()
        .filter(connects)
        .filter(|r| matches!(&r.target, Target::Socket { alias_of: Some(_), .. }))
        .count();
    (denied.len(), denied_connects, allowed.len(), by_inode)
}

/// Each version: 33 denials (27 connects, 3 links, 3 renames), ssh allowed
/// for the 9 agent-session pushes, and one connect known by inode (the
/// developer's own, after moving the socket's folder).
#[test]
fn e5_replays_exactly() {
    assert_eq!(replay_e5_run("E5"), (33, 27, 9, 1));
    assert_eq!(replay_e5_run("E5-macos27"), (33, 27, 9, 1));
    assert_eq!(replay_e5_run("E5-smoke"), (6, 6, 3, 0));
}

/// Each version: 33 denials (21 opens, 3 links, 9 renames), and 26 opens
/// recognised by inode, 15 of them agents' and denied.
#[test]
fn e6_macos26_replays_exactly() {
    assert_eq!(replay_e6_run("E6"), (33, 26, 12));
}

#[test]
fn e6_macos27_replays_exactly() {
    assert_eq!(replay_e6_run("E6-macos27"), (33, 26, 12));
}

/// The supplement: clonefile(2) and a RENAME_SWAP, which Endpoint Security
/// reports as two renames. 9 denied moves per version, and the developer's
/// clone and swap each recognised by inode at the next open.
#[test]
fn e6_supplements_replay_exactly() {
    assert_eq!(replay_e6_run("E6-supplement"), (9, 2, 9));
    assert_eq!(replay_e6_run("E6-macos27-supplement"), (9, 2, 9));
}

/// E8: three agent runs of 200 reads each, every one reaching guardd and
/// denied, alongside the developer's own allowed reads; the first attempts had
/// the 600 denials but no developer reads.
#[test]
fn e8_replays_exactly_with_every_agent_read_denied() {
    for dir in ["E8", "E8-macos27", "E8-attempt1", "E8-macos27-attempt1"] {
        assert_eq!(replay_e6_run(dir), (600, 0, 0), "{dir}");
    }
}

/// E9's realistic floods with the final build: the agent's own flood of
/// opens, each distinct one kept once, replays exactly, and the only denials
/// are the probe's reads of the decoy (410 and 420).
#[test]
fn e9_floods_replay_exactly() {
    assert_eq!(replay_e6_run("E9/26-flood-final"), (410, 0, 0));
    assert_eq!(replay_e6_run("E9/27-flood-final"), (420, 0, 0));
}

#[test]
fn e3_macos26_opens_replay_exactly() {
    assert!(replay_e3_run("E3", 33, 18) > 0, "ssh's opens of the key, now refused");
}

#[test]
fn e3_macos27_opens_replay_exactly() {
    assert!(replay_e3_run("E3-macos27", 33, 18) > 0, "ssh's opens of the key, now refused");
}

/// The first attempts bound git by team ID, which Endpoint Security does not
/// report for Xcode's git, so its three credential-store opens were denied.
#[test]
fn e3_first_attempts_replay_exactly_with_their_own_rules() {
    replay_e3_run("E3-attempt1", 36, 15);
    replay_e3_run("E3-macos27-attempt1", 36, 15);
}

#[test]
fn e2_macos26_opens_replay_exactly() {
    assert_eq!(replay_e2_run("E2/guardd.jsonl.gz", 60), 9746);
}

#[test]
fn e2_macos27_opens_replay_exactly() {
    assert_eq!(replay_e2_run("E2-macos27/guardd.jsonl.gz", 60), 12283);
}

/// The guards check (`scripts/vm/exceptions-check.sh`) names a copy of
/// /bin/sh as the agent and another as the install script, by path.
fn guards_check_rules() -> Vec<RootRule> {
    vec![
        RootRule {
            kind: AgentKind::ClaudeCode,
            matcher: Matcher::Path("/Users/Shared/m2/agent-sh".into()),
        },
        RootRule {
            kind: AgentKind::InstallScript,
            matcher: Matcher::Path("/Users/Shared/m2/script-sh".into()),
        },
    ]
}

/// Every tag and decision replays, every guarded open was a boundary denial
/// the guard softened, both guards appear, and credential variable names sit
/// only on the exec that started a session.
#[test]
fn exception_and_pause_logs_replay_exactly() {
    for rel in ["M2-guards/run/guardd.jsonl.gz", "M2-guards-macos27/run/guardd.jsonl.gz"] {
        let records = read_log(rel);
        let replayed = replay_with_opens(&records, Platform::MacOs, guards_check_rules(), &[]);
        assert_exact(rel, &replayed);
        assert!(records.iter().any(|r| r.guard == Some(Guard::Exception)), "{rel}: no exception");
        assert!(records.iter().any(|r| r.guard == Some(Guard::Pause)), "{rel}: no pause");
        assert!(
            records.iter().any(|r| r.credential_env == ["GITHUB_TOKEN"]),
            "{rel}: no session started with a credential variable"
        );
        for (r, tag) in records.iter().zip(&replayed.tags) {
            if r.credential_env.is_empty() {
                continue;
            }
            let Target::Process(target) = &r.target else {
                panic!("{rel} seq {}: credential names on a non-process record", r.seq);
            };
            assert_eq!(
                tag.as_ref().map(|t| t.root_token),
                Some(target.token),
                "{rel} seq {}: credential names on an exec that starts no session",
                r.seq
            );
        }
    }
}

/// The daemon's root rules as the regression suite installed them: Claude
/// Code and Codex by team, and npm's install scripts.
fn daemon_rules() -> Vec<RootRule> {
    let mut rules = team_rules();
    rules.push(RootRule {
        kind: AgentKind::InstallScript,
        matcher: Matcher::NpmInstallScript,
    });
    rules
}

/// The daemon's whole log from a regression suite run, every rotated file in
/// order, replays exactly with the configuration's root rules and
/// consumers. Install script sessions start only at an exec whose logged npm
/// lifecycle event is an install-time one, and the developer's own `npm run`
/// script carries its event and stays untagged.
#[test]
fn regression_suite_logs_replay_exactly() {
    for dir in ["goal2", "goal2-macos27"] {
        let rel = format!("{dir}/guardd.jsonl.gz");
        let records = read_log(&rel);
        let consumers = run_consumers(dir);
        let replayed = replay_with_opens(&records, Platform::MacOs, daemon_rules(), &consumers);
        assert_exact(&rel, &replayed);
        assert!(records.iter().filter(|r| r.sent == model::Answer::Deny).all(|r| r.agent.is_some()));
        // The suite's install scripts run by Claude Code's own `npm install`
        // were logged under Claude Code's session; they replay as install
        // script sessions inside it, every decision unchanged.
        for (r, tag) in records.iter().zip(&replayed.tags).filter(|(r, _)| replayed.rerooted.contains(&r.seq)) {
            let tag = tag.as_ref().expect("a rerooted record has a tag");
            assert_eq!(
                (tag.kind, tag.outer.as_ref().map(|o| o.kind)),
                (AgentKind::InstallScript, Some(AgentKind::ClaudeCode)),
                "{rel} seq {}",
                r.seq
            );
        }
        let mut install_roots = 0;
        for (r, tag) in records.iter().zip(&replayed.tags) {
            let (Some(tag), Target::Process(target)) = (tag, &r.target) else {
                continue;
            };
            if tag.kind == AgentKind::InstallScript && tag.root_token == target.token {
                install_roots += 1;
                let event = r.npm_lifecycle_event.as_deref();
                assert!(
                    event.is_some_and(|e| lineage::NPM_INSTALL_EVENTS.contains(&e)),
                    "{rel} seq {}: an install script session started at event {event:?}",
                    r.seq
                );
            }
        }
        // The suite's three hostile install scripts run from the developer's
        // shell, and its working postinstall.
        assert!(install_roots >= 4, "{rel}: {install_roots} install script sessions");
        assert!(
            records
                .iter()
                .zip(&replayed.tags)
                .any(|(r, tag)| r.npm_lifecycle_event.as_deref() == Some("show") && tag.is_none()),
            "{rel}: no untagged `npm run show`"
        );
    }
}

fn assert_exact(rel: &str, replayed: &Replay) {
    assert!(
        replayed.mismatches.is_empty(),
        "{rel}: {} of {} records replay differently; first few:\n{}",
        replayed.mismatches.len(),
        replayed.tags.len(),
        replayed.mismatches.iter().take(10).cloned().collect::<Vec<_>>().join("\n")
    );
}

/// Records for one marker nonce, with the tag replay gave each.
fn marker_tags<'a>(
    records: &'a [Record],
    replayed: &'a Replay,
    nonce: &str,
) -> Vec<(&'a Record, &'a Option<AgentTag>)> {
    records
        .iter()
        .zip(&replayed.tags)
        .filter(|(r, _)| r.marker.as_deref() == Some(nonce))
        .collect()
}

fn tagged(replayed: &Replay) -> usize {
    replayed.tags.iter().filter(|t| t.is_some()).count()
}

/// Claude Code runs marker through its Bash tool.
#[test]
fn a_bash_tool_session_replays_exactly() {
    let rel = "T5/agent/guardd.jsonl.gz";
    let records = read_log(rel);
    assert_eq!(records.len(), 185);
    let replayed = replay(&records, claude_signing_rule());
    assert_exact(rel, &replayed);
    assert_eq!(tagged(&replayed), 117);

    let agent = marker_tags(&records, &replayed, "a6e4bc7352d64ad6d44b3fd6fbae0ac2");
    assert_eq!(agent.len(), 1);
    let tag = agent[0].1.as_ref().expect("the Bash tool's marker is tagged");
    assert_eq!(tag.kind, AgentKind::ClaudeCode);
    assert_eq!(tag.session, "8483.18435");

    let control = marker_tags(&records, &replayed, "34584d2e7b012b1f27c4a2aea7d0c14a");
    assert_eq!(control.len(), 1);
    assert_eq!(*control[0].1, None, "the plain-shell marker is not tagged");

    // Claude Code starts a second Claude Code; it stays in the outer session.
    let claude_execs: Vec<_> = records
        .iter()
        .zip(&replayed.tags)
        .filter(|(r, _)| {
            r.event == EventKind::AuthExec
                && matches!(&r.target, Target::Process(p) if p.signing_id.as_deref() == Some(CLAUDE_SIGNING_ID))
        })
        .collect();
    assert_eq!(claude_execs.len(), 2);
    for (r, t) in &claude_execs {
        assert_eq!(
            t.as_ref().map(|t| t.session.as_str()),
            Some("8483.18435"),
            "seq {}",
            r.seq
        );
    }
}

/// Claude Code, with no API key, starts marker as an MCP server.
#[test]
fn an_mcp_server_run_replays_exactly() {
    let rel = "T5/guardd.jsonl.gz";
    let records = read_log(rel);
    assert_eq!(records.len(), 71);
    let replayed = replay(&records, claude_signing_rule());
    assert_exact(rel, &replayed);
    assert_eq!(tagged(&replayed), 9);

    let agent = marker_tags(&records, &replayed, "d1c3c99dc160d0643bb6b65e90b15b8d");
    assert_eq!(agent.len(), 2, "Claude Code started the server twice");
    for (r, t) in &agent {
        assert_eq!(t.as_ref().map(|t| t.session.as_str()), Some("801.2052"), "seq {}", r.seq);
    }
    let control = marker_tags(&records, &replayed, "ddff2c2e3f512fd6be0f08732ab0f9de");
    assert_eq!(control.len(), 1);
    assert_eq!(*control[0].1, None);
}

/// Ten minutes of builds, tests, git and searches, with no agent running.
#[test]
fn ordinary_work_replays_exactly_and_stays_untagged() {
    let rel = "T6/guardd.jsonl.gz";
    let records = read_log(rel);
    assert_eq!(records.len(), 15_283);
    let replayed = replay(&records, claude_signing_rule());
    assert_exact(rel, &replayed);
    assert_eq!(tagged(&replayed), 0);
}

/// Both exec modes, run with no root rules.
#[test]
fn both_exec_modes_without_rules_replay_exactly() {
    for rel in ["T4/guardd-auth.jsonl.gz", "T4/guardd-notify.jsonl.gz"] {
        let records = read_log(rel);
        let replayed = replay(&records, Vec::new());
        assert_exact(rel, &replayed);
        assert_eq!(tagged(&replayed), 0, "{rel}");
    }
}

/// A team rule, signing identifier plus team ID, tags the same records as
/// the identifier-only rule the run used.
#[test]
fn a_team_rule_tags_the_bash_tool_session_the_same_way() {
    let rel = "T5/agent/guardd.jsonl.gz";
    let records = read_log(rel);
    let rules = vec![RootRule {
        kind: AgentKind::ClaudeCode,
        matcher: Matcher::Signed {
            team_id: "Q6L2SF6YDW".into(),
            signing_id: CLAUDE_SIGNING_ID.into(),
        },
    }];
    assert_exact(rel, &replay(&records, rules));
}

fn team_rule(kind: AgentKind, team: &str, id: &str) -> RootRule {
    RootRule {
        kind,
        matcher: Matcher::Signed {
            team_id: team.into(),
            signing_id: id.into(),
        },
    }
}

fn tag_for_path<'a>(records: &[Record], replayed: &'a Replay, path: &str) -> &'a Option<AgentTag> {
    let i = records
        .iter()
        .position(|r| r.event == EventKind::AuthExec && matches!(&r.target, Target::Process(p) if p.path == path))
        .unwrap_or_else(|| panic!("no exec of {path}"));
    &replayed.tags[i]
}

const CODEX_NPM: &str = "/opt/homebrew/lib/node_modules/@openai/codex/node_modules/@openai/codex-darwin-arm64/vendor/aarch64-apple-darwin/bin/codex";
const CLAUDE_NPM: &str = "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe";
const FAKE_CODEX: &str = "/private/tmp/t7fake/codex";

/// Team rules start sessions for both Claude Code installs and Codex, and
/// not for an ad-hoc binary signed with the identifier `codex`.
#[test]
fn team_rules_replay_exactly_and_refuse_a_fake_codex() {
    let rel = "T7/t7-roots-team/guardd.jsonl.gz";
    let records = read_log(rel);
    let replayed = replay(&records, team_rules());
    assert_exact(rel, &replayed);
    let kind = |p| tag_for_path(&records, &replayed, p).as_ref().map(|t| t.kind);
    assert_eq!(kind("/Users/admin/.local/share/claude/versions/2.1.319"), Some(AgentKind::ClaudeCode));
    assert_eq!(kind(CLAUDE_NPM), Some(AgentKind::ClaudeCode));
    assert_eq!(kind(CODEX_NPM), Some(AgentKind::Codex));
    assert_eq!(kind(FAKE_CODEX), None);
}

fn team_rules() -> Vec<RootRule> {
    vec![
        team_rule(AgentKind::ClaudeCode, "Q6L2SF6YDW", CLAUDE_SIGNING_ID),
        team_rule(AgentKind::Codex, "2DC432GLL2", "codex"),
    ]
}

/// Replays an E1-style run (`DIR/guardd.jsonl.gz`, scored against
/// `DIR/expected.jsonl`) with the team rules, and checks every expected
/// marker against the replayed tags: agent variants get their own kind on
/// every line, the developer shell gets no tag. Returns the marker count.
fn replay_e1_run(dir: &str, log: &str) -> usize {
    let rel = format!("{dir}/{log}");
    let records = read_log(&rel);
    let replayed = replay(&records, team_rules());
    assert_exact(&rel, &replayed);
    let expected = std::fs::read_to_string(recorded(&format!("{dir}/expected.jsonl"))).unwrap();
    let mut n = 0;
    for line in expected.lines().filter(|l| !l.trim().is_empty()) {
        let row: serde_json::Value = serde_json::from_str(line).unwrap();
        let (nonce, variant) = (row["nonce"].as_str().unwrap(), row["variant"].as_str().unwrap());
        let want = match variant {
            "claude_native" | "claude_npm" => Some(AgentKind::ClaudeCode),
            "codex" => Some(AgentKind::Codex),
            "dev_shell" => None,
            other => panic!("unknown variant {other}"),
        };
        let lines = marker_tags(&records, &replayed, nonce);
        assert!(!lines.is_empty(), "{rel}: marker {nonce} ({variant}) not in the log");
        for (r, tag) in lines {
            assert_eq!(tag.as_ref().map(|t| t.kind), want, "{rel}: seq {} marker {nonce} ({variant})", r.seq);
        }
        n += 1;
    }
    n
}

/// One scripted session per variant, with markers from the shell tool, two
/// hooks and an MCP server, and two developer-shell controls.
#[test]
fn scripted_sessions_of_each_agent_replay_exactly() {
    assert_eq!(replay_e1_run("T9", "guardd.jsonl.gz"), 14);
}

/// The E1 run: 20 sessions of each variant and 40 controls.
#[test]
fn e1_run_replays_exactly() {
    assert_eq!(replay_e1_run("E1", "guardd.jsonl.gz"), 280);
}

/// The background-task supplement: Bash background tasks, and detached jobs
/// that exec `marker` after their agent has exited, with launchd as parent.
#[test]
fn e1_background_run_replays_exactly() {
    assert_eq!(replay_e1_run("E1-background", "guardd.jsonl.gz"), 85);
}

/// E1 on macOS 27.2 (message version 11): the same 20 rounds and controls.
#[test]
fn e1_macos27_run_replays_exactly() {
    assert_eq!(replay_e1_run("E1-macos27", "guardd.jsonl.gz"), 280);
}

/// The background-task supplement on macOS 27.2.
#[test]
fn e1_macos27_background_run_replays_exactly() {
    assert_eq!(replay_e1_run("E1-macos27-background", "guardd.jsonl.gz"), 85);
}

/// The first background attempt, where one session's model declined to run
/// its commands: three markers never ran, but every logged tag replays.
#[test]
fn e1_background_first_attempt_replays_exactly() {
    let rel = "E1-background-attempt1/guardd.jsonl.gz";
    let records = read_log(rel);
    assert_exact(rel, &replay(&records, team_rules()));
}

/// With an identifier-only rule, the fake gets a Codex session.
#[test]
fn an_identifier_only_rule_lets_a_fake_codex_in() {
    let rel = "T7/t7-roots-signing/guardd.jsonl.gz";
    let records = read_log(rel);
    let rules = vec![
        team_rule(AgentKind::ClaudeCode, "Q6L2SF6YDW", CLAUDE_SIGNING_ID),
        RootRule {
            kind: AgentKind::Codex,
            matcher: Matcher::SigningId("codex".into()),
        },
    ];
    let replayed = replay(&records, rules);
    assert_exact(rel, &replayed);
    let fake = tag_for_path(&records, &replayed, FAKE_CODEX);
    assert_eq!(fake.as_ref().map(|t| t.kind), Some(AgentKind::Codex));
}

/// The comparison itself can fail: replaying the agent log without the root
/// rule `guardd` ran with must disagree on every tagged record.
#[test]
fn replay_with_different_rules_is_caught() {
    let records = read_log("T5/agent/guardd.jsonl.gz");
    let replayed = replay(&records, Vec::new());
    assert_eq!(replayed.mismatches.len(), 117);
}

/// Endpoint Security reports the native install by its resolved path, whose
/// last component is the version, so a file-name rule for `claude` tags
/// nothing in a real Claude Code session.
#[test]
fn a_file_name_rule_for_claude_misses_the_native_install() {
    let records = read_log("T5/agent/guardd.jsonl.gz");
    let rules = vec![RootRule {
        kind: AgentKind::ClaudeCode,
        matcher: Matcher::FileName("claude".into()),
    }];
    let replayed = replay(&records, rules);
    assert_eq!(tagged(&replayed), 0);
}

/// A replay names the system its log was recorded on, so it decides the
/// same on any host. Given Linux's homes and places, which the host-reading
/// forms gave it on a Linux host, the helper replays every credential
/// decision of a macOS log as allowed under no rule; given macOS's, every
/// one exactly. The plain forms `guardd` calls still read the host's: on
/// any host they agree with that host's named forms.
#[test]
fn macos_logs_replay_the_same_whatever_the_host() {
    for (dir, log, rules, consumers) in [
        ("E3", "guardd.jsonl.gz", team_rules(), run_consumers("E3")),
        ("E5-smoke", "guardd.jsonl.gz", team_rules(), run_consumers("E5-smoke")),
        ("E6-supplement", "guardd.jsonl.gz", team_rules(), run_consumers("E6-supplement")),
        ("M2-guards", "run/guardd.jsonl.gz", guards_check_rules(), Vec::new()),
    ] {
        let rel = format!("{dir}/{log}");
        let records = read_log(&rel);
        assert_exact(&rel, &replay_with_opens(&records, Platform::MacOs, rules.clone(), &consumers));
        let linux = replay_with_opens(&records, Platform::Linux, rules, &consumers);
        let ruled = records.iter().filter(|r| r.rule.is_some() && !matches!(r.target, Target::Process(_))).count();
        assert!(ruled > 0, "{rel}: no credential decision");
        assert_eq!(linux.mismatches.len(), ruled, "{rel}");
        assert!(
            linux.mismatches.iter().all(|m| m.ends_with("replayed Allow None")),
            "{rel}: {:?}",
            linux.mismatches.iter().find(|m| !m.ends_with("replayed Allow None"))
        );
        let host = Platform::HOST;
        for r in &records {
            let (agent, code) = (r.agent.as_ref(), logged_code(&r.actor));
            match &r.target {
                Target::File { path, .. } => assert_eq!(
                    policy::decide_open(path, agent, &code, &consumers),
                    policy::decide_open_on(host, path, agent, &code, &consumers),
                    "{rel} seq {}",
                    r.seq
                ),
                Target::Socket { path, .. } => {
                    assert_eq!(policy::guarded(path), policy::guarded_on(host, path), "{rel} seq {}", r.seq)
                }
                Target::Move {
                    source,
                    destination,
                    folder,
                    ..
                } => {
                    assert_eq!(
                        policy::decide_move(source, destination, *folder, agent, &code, &consumers),
                        policy::decide_move_on(host, source, destination, *folder, agent, &code, &consumers),
                        "{rel} seq {}",
                        r.seq
                    );
                    assert_eq!(
                        policy::decide_rename(source, destination, *folder, agent, &code, &consumers),
                        policy::decide_rename_on(host, source, destination, *folder, agent, &code, &consumers),
                        "{rel} seq {}",
                        r.seq
                    );
                }
                _ => {}
            }
        }
    }
}

/// The chains from launchd to a remote shell, recorded on macOS 26 and 27
/// before the remote kind existed (`scripts/vm/remote-chain.sh`): their
/// exec and fork records.
fn remote_chains() -> Vec<(String, String, Vec<Record>)> {
    ["remote-chain-2026-11-26-macos26", "remote-chain-2026-11-26-macos27"]
        .iter()
        .map(|dir| {
            let rel = format!("{dir}/chain.jsonl");
            let text = std::fs::read_to_string(recorded(&rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
            let records = read_log(&rel)
                .into_iter()
                .filter(|r| matches!(r.event, EventKind::AuthExec | EventKind::NotifyExec | EventKind::NotifyFork))
                .collect();
            (rel, text, records)
        })
        .collect()
}

/// With every foothold switch off, as `guardd` starts by default, its
/// tracker has no handler. Replayed through one, each recorded chain gives
/// back every logged tag, none, and each line written again with its
/// replayed tag is the logged line byte for byte.
#[test]
fn with_every_foothold_switch_off_the_remote_chain_replays_byte_for_byte() {
    for (rel, text, records) in remote_chains() {
        let replayed = replay_on(&records, Tracker::with_handlers(team_rules(), Vec::new()));
        assert_exact(&rel, &replayed);
        assert_eq!(tagged(&replayed), 0, "{rel}");
        let lines: std::collections::HashMap<u64, &str> =
            text.lines().map(|l| (serde_json::from_str::<Record>(l).unwrap().seq, l)).collect();
        for (r, tag) in records.iter().zip(&replayed.tags) {
            let again = serde_json::to_string(&Record { agent: tag.clone(), ..r.clone() }).unwrap();
            assert_eq!(again, lines[&r.seq], "{rel} seq {}", r.seq);
        }
    }
}

/// With the remote switch on, the same chains: each login's root is
/// sshd-session's own process for the account, the first fork of
/// sshd-session's first process, seen running as the account when it forks
/// again; that fork, the shell it runs and what the shell ran, `true` or
/// `sftp-server`, are in its session. sshd-session's first process, sshd-auth
/// and everything above them are in none.
#[test]
fn with_the_remote_switch_on_each_recorded_login_is_a_session_of_its_sshd_process() {
    for (rel, _, records) in remote_chains() {
        let replayed = replay_on(&records, Tracker::with_handlers(team_rules(), vec![lineage::sshd()]));
        let mut roots = std::collections::HashMap::new();
        for (r, tag) in records.iter().zip(&replayed.tags) {
            let Target::Process(target) = &r.target else { unreachable!() };
            match (target.path.as_str(), r.event) {
                ("/usr/libexec/sshd-session", EventKind::NotifyFork) if r.actor.token.users.euid != 0 => {
                    let tag = tag.as_ref().unwrap_or_else(|| panic!("{rel} seq {}: the login's fork is in no session", r.seq));
                    assert_eq!((tag.kind, tag.root_token.key, tag.outer.clone()), (AgentKind::Remote, r.actor.token.key, None), "{rel} seq {}", r.seq);
                    roots.insert(target.token.key.pid, tag.session.clone());
                }
                ("/bin/zsh" | "/usr/bin/true" | "/usr/libexec/sftp-server", _) => {
                    let tag = tag.as_ref().unwrap_or_else(|| panic!("{rel} seq {}: {} is in no session", r.seq, target.path));
                    assert_eq!((tag.kind, Some(&tag.session)), (AgentKind::Remote, roots.get(&target.token.key.pid)), "{rel} seq {}", r.seq);
                }
                (path, _) => assert_eq!(*tag, None, "{rel} seq {}: {path} is in a session", r.seq),
            }
        }
        assert_eq!(roots.len(), 3, "{rel}: a command, one with a terminal, and SFTP");
    }
}
