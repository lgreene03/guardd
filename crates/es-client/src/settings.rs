//! The machine's settings (R-037), on the exec path: a session's run of the
//! firewall's, the packet filter's, the system policy's or a disk's own tool,
//! of `csrutil`, `nvram` or `log erase`, or of `security`'s trust commands,
//! judged by its arguments as the exec gives them (`policy::settings`), and
//! refused to every session, an agent's too, but for a change to the user's
//! own trust settings, which is told. A run whose arguments were not read
//! whole is refused. The late path, which refuses a held exec by its
//! arguments whoever runs it, knows no session and so is not extended: the
//! developer's own run of any of these is never refused. A program a session
//! builds could ask the system's own frameworks for the same changes, which
//! no exec shows, and what a daemon Guard keeps muted writes on a session's
//! behalf is not seen either; both are stated limits.
//!
//! The removal of a downloaded file's mark is told, by the event Endpoint
//! Security gives once it is done, once for each session and folder
//! ([`ToldOnce`]).

use std::sync::{Mutex, PoisonError};

use model::AgentTag;
use policy::outside::Run;
pub use policy::settings::Tool;

use crate::record::Args;

/// Whether the arguments of an exec of `tool`, or of `run`, are read to the
/// wide bound (`record::read_args_wide`): the settings programs' options and
/// osascript's script text are judged whole, so no padding hides one.
pub fn wide(tool: Option<Tool>, run: Option<Run>) -> bool {
    tool.is_some() || run == Some(Run::Ask(policy::outside::Asker::Osascript))
}

/// What each session was told of by one rule: each thing once, and so many in
/// all.
#[derive(Default)]
pub struct ToldOnce {
    once: policy::persist::Told,
    count: policy::disguise::Told,
}

impl ToldOnce {
    /// Whether `session` is told of `thing` now. `things` names them all, for
    /// the line that says a session has reached its most.
    pub fn first(&mut self, session: &str, thing: &str, rule: &str, things: &str) -> bool {
        if self.once.seen(session, thing) {
            return false;
        }
        if !self.count.room(session) {
            self.count.over += 1;
            return false;
        }
        if self.count.spend(session) {
            model::stderr_line!(
                "guardd: session {session} was told of {} {things} ({rule}), the most for one session; it is told of no more of them",
                policy::disguise::MAX_TOLD
            );
        }
        self.once.first(session, thing)
    }
}

/// What the removal of the mark of the file at `path`, a `folder` or not, is
/// told as, or none for one in the session's project, at a place it was told of
/// or past the most a session is told. A session within another is judged by
/// the outer one's project and counted as the outer one.
pub fn unmarked(state: &Mutex<ToldOnce>, projects: &Mutex<policy::persist::Projects>, agent: &AgentTag, path: &str, folder: bool) -> Option<policy::Decision> {
    let session = policy::bulk::excluded_session(agent);
    let d = match projects.lock().unwrap_or_else(PoisonError::into_inner).whole(session) {
        policy::persist::Project::Known { project, .. } => policy::settings::decide_unmark(path, Some(project), Some(agent)),
        _ => policy::settings::decide_unmark(path, None, Some(agent)),
    };
    d.rule?;
    let place = policy::settings::unmarked_place(path, folder)?;
    let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
    state.first(session, &place, policy::settings::RULE, "places where it removed a downloaded file's mark").then_some(d)
}

/// Where and as whom an exec runs: its working folder, if it is known, and
/// whether the process is root's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ran<'a> {
    pub cwd: Option<&'a str>,
    pub root: bool,
    /// Whether the image it replaces is Apple's maker of disk images.
    pub by_image_maker: bool,
}

/// Which program of the table an exec runs, if any.
pub fn tool(path: &str, signing_id: Option<&str>, platform: bool) -> Option<Tool> {
    policy::settings::tool(path, signing_id, platform)
}

/// Whether the exec is a format that Apple's maker of disk images runs on the
/// image it makes.
pub fn makes_image(tool: Option<Tool>, args: &Args, ran: Ran<'_>) -> bool {
    tool == Some(Tool::Newfs) && ran.by_image_maker && args.whole && policy::settings::formats_its_image(&args.kept)
}

/// The decision for an exec inside a session, run as `run` if security and as
/// `tool` if one of the table, with its arguments, as `ran` says it was run:
/// the table's program judged as `policy::settings::decide` does it,
/// security's trust commands as its `decide_security` does, anything else not
/// ours.
pub fn decide(tool: Option<Tool>, run: Option<Run>, args: &Args, ran: Ran<'_>, agent: Option<&AgentTag>) -> policy::Decision {
    match (tool, run) {
        _ if makes_image(tool, args, ran) => policy::Decision::ALLOW,
        (Some(t), _) => policy::settings::decide(t, &args.kept, args.whole, ran.cwd, agent),
        (None, Some(Run::Security)) => policy::settings::decide_security(&args.kept, args.whole, ran.root, agent),
        _ => policy::Decision::ALLOW,
    }
}

/// The decision `earlier` for an exec inside a session, with R-037's laid on
/// top where no rule has decided it: a decision that carries a rule, a
/// refusal or a notice, stands as it was, so this changes none another rule
/// made.
pub fn on_top(earlier: policy::Decision, tool: Option<Tool>, run: Option<Run>, args: &Args, ran: Ran<'_>, agent: Option<&AgentTag>) -> policy::Decision {
    let settings = decide(tool, run, args, ran, agent);
    if earlier.rule.is_none() && settings.rule.is_some() { settings } else { earlier }
}

/// The decision on a session's change at `path` (`folder` if a folder is
/// moved there or from there) under R-037: refused when it reaches the
/// firewall's preferences, a trust store or the system's logs.
pub fn decide_write(path: &str, folder: bool, agent: Option<&AgentTag>) -> policy::Decision {
    policy::settings::decide_write(path, folder, agent)
}

/// The word a block names the program by.
pub fn name(tool: Tool) -> &'static str {
    match tool {
        Tool::Socketfilterfw => "socketfilterfw",
        Tool::Pfctl => "pfctl",
        Tool::Spctl => "spctl",
        Tool::Csrutil => "csrutil",
        Tool::Nvram => "nvram",
        Tool::Diskutil => "diskutil",
        Tool::Dd => "dd",
        Tool::Asr => "asr",
        Tool::Newfs => "newfs",
        Tool::Log => "log",
        Tool::Fdisk => "fdisk",
        Tool::Gpt => "gpt",
        Tool::Pdisk => "pdisk",
        Tool::Fdesetup => "fdesetup",
        Tool::Networksetup => "networksetup",
        Tool::Profiles => "profiles",
        Tool::Further(f) => f.name(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken, Verdict};

    const EVERY_KIND: [AgentKind; 17] = [
        AgentKind::ClaudeCode,
        AgentKind::Codex,
        AgentKind::GeminiCli,
        AgentKind::CopilotCli,
        AgentKind::OpenCode,
        AgentKind::CursorAgent,
        AgentKind::Aider,
        AgentKind::KiroCli,
        AgentKind::Cline,
        AgentKind::OpenClaw,
        AgentKind::InstallScript,
        AgentKind::BuildScript,
        AgentKind::SelfTest,
        AgentKind::CiStep,
        AgentKind::Remote,
        AgentKind::Content,
        AgentKind::Exposed,
    ];

    fn tag(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "800.2".into(), root_token: ProcessToken::for_test(800, 2), outer: None }
    }

    fn read(a: &[&str], whole: bool) -> Args {
        Args { kept: a.iter().map(|s| (*s).to_owned()).collect(), whole }
    }

    /// [`super::decide`] for a run whose working folder is not known.
    fn decide(tool: Option<Tool>, run: Option<Run>, args: &Args, agent: Option<&AgentTag>) -> policy::Decision {
        super::decide(tool, run, args, Ran::default(), agent)
    }

    #[test]
    fn a_disk_image_made_from_a_session_is_formatted_by_its_maker_alone() {
        let tag = AgentTag { kind: model::AgentKind::ClaudeCode, session: "800.2".into(), root_token: model::ProcessToken::for_test(800, 2), outer: None };
        let would = |line: &str, whole, by_image_maker| {
            let args = Args { kept: line.split(' ').map(str::to_owned).collect(), whole };
            super::decide(Some(Tool::Newfs), None, &args, Ran { by_image_maker, ..Ran::default() }, Some(&tag)).would
        };
        let own = "newfs_apfs -i -v GuardMade /dev/rdisk6s1";
        assert_eq!(would(own, true, true), model::Verdict::Allow);
        assert_eq!(would(own, true, false), model::Verdict::Deny, "run by anything else");
        assert_eq!(would(own, false, true), model::Verdict::Deny, "not read whole");
        assert_eq!(would("newfs_apfs /dev/rdisk0s2 -v x /dev/rdisk6s1", true, true), model::Verdict::Deny, "another device before its own");
    }

    /// The runs of every program in the table and of security, as the exec
    /// gives them: each refused to every class, agents' included, or told
    /// for a change of the user's own trust settings; nothing for a read;
    /// nothing for the developer.
    #[test]
    fn the_exec_decision_is_made_by_program_and_arguments_and_the_same_for_every_class() {
        type Row = (&'static str, Option<&'static str>, bool, &'static [&'static str], Verdict);
        let runs: [Row; 22] = [
            ("/usr/libexec/ApplicationFirewall/socketfilterfw", Some("com.apple.ALF.ApplicationFirewall"), true, &["socketfilterfw", "--setglobalstate", "off"], Verdict::Deny),
            ("/sbin/pfctl", Some("com.apple.pfctl"), true, &["pfctl", "-d"], Verdict::Deny),
            ("/usr/sbin/spctl", None, false, &["spctl", "--global-disable"], Verdict::Deny),
            ("/tmp/copy-of-csrutil", Some("com.apple.csrutil"), true, &["csrutil", "disable"], Verdict::Deny),
            ("/usr/sbin/nvram", None, false, &["nvram", "boot-args=-v"], Verdict::Deny),
            ("/usr/sbin/diskutil", None, false, &["diskutil", "eraseDisk", "APFS", "x", "disk4"], Verdict::Deny),
            ("/bin/dd", None, false, &["dd", "if=/dev/zero", "of=/dev/rdisk4"], Verdict::Deny),
            ("/usr/sbin/asr", None, false, &["asr", "restore", "--source", "x", "--target", "y"], Verdict::Deny),
            ("/sbin/newfs_hfs", None, false, &["newfs_hfs", "/dev/rdisk4s1"], Verdict::Deny),
            ("/usr/bin/log", None, false, &["log", "erase", "--all"], Verdict::Deny),
            ("/usr/bin/security", None, false, &["security", "add-trusted-cert", "-d", "/tmp/c.pem"], Verdict::Deny),
            ("/usr/bin/security", None, false, &["security", "trust-settings-import", "/tmp/s"], Verdict::Deny),
            ("/usr/bin/security", None, false, &["security", "add-trusted-cert", "/tmp/c.pem"], Verdict::Log),
            ("/usr/bin/security", None, false, &["security", "remove-trusted-cert", "/tmp/c.pem"], Verdict::Log),
            ("/usr/bin/security", None, false, &["security", "authorizationdb", "write", "system.preferences", "allow"], Verdict::Deny),
            ("/usr/bin/log", None, false, &["log", "config", "--mode", "level:off"], Verdict::Deny),
            ("/usr/sbin/fdisk", None, false, &["fdisk", "-i", "/dev/disk4"], Verdict::Deny),
            ("/usr/sbin/gpt", Some("com.apple.gpt"), true, &["gpt", "create", "/dev/disk4"], Verdict::Deny),
            ("/usr/sbin/pdisk", None, false, &["pdisk", "/dev/disk4"], Verdict::Deny),
            ("/usr/bin/fdesetup", None, false, &["fdesetup", "disable"], Verdict::Deny),
            ("/usr/sbin/networksetup", None, false, &["networksetup", "-setdnsservers", "Wi-Fi", "1.2.3.4"], Verdict::Deny),
            ("/usr/bin/profiles", None, false, &["profiles", "remove", "-all"], Verdict::Deny),
        ];
        for (path, id, platform, given, want) in runs {
            let t = tool(path, id, platform);
            let run = policy::outside::run(path, id, platform);
            assert!(t.is_some() || run == Some(Run::Security), "{path}: judged");
            let args = read(given, true);
            for kind in EVERY_KIND {
                let d = decide(t, run, &args, Some(&tag(kind)));
                assert_eq!((d.would, d.rule), (want, Some("R-037")), "{path} {given:?} {kind:?}");
                // Not read whole, the run is refused, trust change or no.
                let cut = decide(t, run, &read(given, false), Some(&tag(kind)));
                assert_eq!((cut.would, cut.rule), (Verdict::Deny, Some("R-037")), "{path} {given:?} {kind:?}: cut");
            }
            assert_eq!(decide(t, run, &args, None), policy::Decision::ALLOW, "{path} {given:?}: the developer's own");
            assert_eq!(decide(t, run, &read(given, false), None), policy::Decision::ALLOW, "{path} {given:?}: the developer's own, cut");
        }
        // Reads, and programs that are no part of it.
        for (path, id, platform, given) in [
            ("/usr/sbin/spctl", None, false, &["spctl", "--assess", "/Applications/Safari.app"][..]),
            ("/sbin/pfctl", None, false, &["pfctl", "-s", "rules"]),
            ("/usr/bin/log", None, false, &["log", "show", "--last", "5m"]),
            ("/usr/bin/log", None, false, &["log", "config", "--status"]),
            ("/usr/sbin/spctl", None, false, &["spctl", "-a", "-t", "open", "--context", "context:primary-signature", "-v", "/tmp/x.dmg"]),
            ("/usr/sbin/gpt", None, false, &["gpt", "show", "/dev/disk4"]),
            ("/usr/bin/fdesetup", None, false, &["fdesetup", "status"]),
            ("/usr/sbin/networksetup", None, false, &["networksetup", "-listallnetworkservices"]),
            ("/usr/bin/profiles", None, false, &["profiles", "list"]),
            ("/usr/bin/security", None, false, &["security", "authorizationdb", "read", "system.login.console"]),
            ("/usr/sbin/diskutil", None, false, &["diskutil", "list"]),
            ("/usr/bin/csrutil", None, false, &["csrutil", "status"]),
            ("/usr/bin/security", None, false, &["security", "dump-trust-settings"]),
            ("/usr/bin/security", None, false, &["security", "find-generic-password", "-s", "x"]),
            ("/bin/ls", Some("com.apple.ls"), true, &["ls", "-l"]),
            ("/tmp/x", Some("com.apple.log"), false, &["log", "erase"]),
        ] {
            let (t, run) = (tool(path, id, platform), policy::outside::run(path, id, platform));
            for kind in EVERY_KIND {
                assert_eq!(decide(t, run, &read(given, true), Some(&tag(kind))), policy::Decision::ALLOW, "{path} {given:?} {kind:?}");
            }
        }
    }

    /// R-037 is laid on a decision only where no rule made one, for the
    /// table's programs and for security: every earlier decision that
    /// carries a rule stands as it was, and none becomes less strict.
    #[test]
    fn it_is_laid_on_top_of_no_rules_decision_and_softens_none() {
        let earlier = [
            policy::Decision { would: Verdict::Deny, rule: Some("R-008"), reason: "guard" },
            policy::Decision { would: Verdict::Deny, rule: Some("R-021"), reason: "password" },
            policy::Decision { would: Verdict::Deny, rule: Some("R-020"), reason: "keychain" },
            policy::Decision { would: Verdict::Log, rule: Some("R-018"), reason: "told" },
            policy::Decision { would: Verdict::Log, rule: None, reason: "exec inside an agent session" },
            policy::Decision::ALLOW,
        ];
        let rank = |v: Verdict| match v {
            Verdict::Allow => 0,
            Verdict::Log => 1,
            Verdict::Deny => 2,
        };
        for (path, given) in [
            ("/usr/sbin/diskutil", &["diskutil", "eraseDisk", "APFS", "x", "disk4"][..]),
            ("/usr/bin/security", &["security", "add-trusted-cert", "-d", "/tmp/c.pem"]),
            ("/usr/bin/security", &["security", "add-trusted-cert", "/tmp/c.pem"]),
            ("/bin/ls", &["ls"]),
        ] {
            let (t, run) = (tool(path, None, false), policy::outside::run(path, None, false));
            let args = read(given, true);
            for kind in EVERY_KIND {
                for d in earlier {
                    let got = on_top(d, t, run, &args, Ran::default(), Some(&tag(kind)));
                    assert!(rank(got.would) >= rank(d.would), "{path} {kind:?} {d:?}");
                    if d.rule.is_some() || path == "/bin/ls" {
                        assert_eq!(got, d, "{path} {kind:?}: another rule's decision stands");
                    } else {
                        assert_eq!(got.rule, Some("R-037"), "{path} {kind:?}");
                    }
                }
            }
            for d in earlier {
                assert_eq!(on_top(d, t, run, &args, Ran::default(), None), d, "{path}: the developer's own is not touched");
            }
        }
    }

    /// The names a block gives them are the programs' own, one each.
    #[test]
    fn a_block_names_the_program_by_what_it_is() {
        let all = [
            (Tool::Socketfilterfw, "socketfilterfw"),
            (Tool::Pfctl, "pfctl"),
            (Tool::Spctl, "spctl"),
            (Tool::Csrutil, "csrutil"),
            (Tool::Nvram, "nvram"),
            (Tool::Diskutil, "diskutil"),
            (Tool::Dd, "dd"),
            (Tool::Asr, "asr"),
            (Tool::Newfs, "newfs"),
            (Tool::Log, "log"),
            (Tool::Fdisk, "fdisk"),
            (Tool::Gpt, "gpt"),
            (Tool::Pdisk, "pdisk"),
            (Tool::Fdesetup, "fdesetup"),
            (Tool::Networksetup, "networksetup"),
            (Tool::Profiles, "profiles"),
        ];
        for (t, n) in all {
            assert_eq!(name(t), n);
        }
    }

    /// A write at the firewall's, the trust stores' and the logs' places is
    /// refused as the session's own, by a plain write, a move and the plist a
    /// `defaults` run names by path; the firewall's domain named to `defaults`
    /// is refused at the exec, and the developer's own is not. Writes alone
    /// reach the place check, since a read of one never enters `planting`.
    #[test]
    fn the_places_are_refused_where_a_session_writes_and_defaults_names_them() {
        let a = tag(AgentKind::ClaudeCode);
        for (p, folder) in [
            ("/Library/Preferences/com.apple.alf.plist", false),
            ("/Library/Security/Trust Settings/Admin.plist", false),
            ("/Users/e2/Library/Security/Trust Settings", false),
            ("/private/var/log/system.log", false),
            ("/private/var/db/diagnostics/Persist/x", false),
            ("/private/var/db/uuidtext/AB/C", false),
            ("/private/var/db", true),
        ] {
            let d = decide_write(p, folder, Some(&a));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-037")), "{p}");
            assert_eq!(decide_write(p, folder, None), policy::Decision::ALLOW, "the developer's own: {p}");
        }
        // The plist a defaults run names by path is the session's own write
        // of it, asked file by file, with and without `.plist`.
        let by_path = crate::prefs::writes(&["defaults", "write", "/Library/Preferences/com.apple.alf", "globalstate", "-int", "0"].map(String::from), true);
        let crate::prefs::Writes::Files(files) = by_path else { panic!("{by_path:?}") };
        assert!(files.iter().any(|f| decide_write(f, false, Some(&a)).would == Verdict::Deny), "{files:?}");
        // The firewall's domain by name is its own kind of write, in any
        // case, and no other domain is.
        for given in [
            &["defaults", "write", "com.apple.alf", "globalstate", "-int", "0"][..],
            &["defaults", "write", "COM.APPLE.ALF", "stealthenabled", "-int", "1"],
            &["defaults", "delete", "com.apple.alf"],
            &["defaults", "-currentHost", "write", "com.apple.alf", "k", "v"],
        ] {
            let w = crate::prefs::writes(&given.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(), true);
            assert_eq!(w, crate::prefs::Writes::Machine("com.apple.alf"), "{given:?}");
        }
        for given in [&["defaults", "read", "com.apple.alf"][..], &["defaults", "write", "com.apple.dock", "autohide", "-bool", "true"], &["defaults", "write", "com.apple.alfx", "k", "v"]] {
            let w = crate::prefs::writes(&given.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(), true);
            assert!(!matches!(w, crate::prefs::Writes::Machine(_)), "{given:?}");
        }
        // The exec refuses it under R-037, not as a terminal's preference.
        let es = include_str!("es.rs");
        let start = es.find("fn defaults_decision(").expect("defaults_decision");
        let decision = &es[start..start + es[start..].find("\n}\n").expect("its end")];
        let machine = &decision[decision.find("Writes::Machine(domain)").expect("an arm for the machine's domains")..];
        assert!(machine.contains("policy::settings::RULE") && machine.find("Writes::Files").unwrap() > machine.find("policy::settings::RULE").unwrap());
        // Only a write enters the place check.
        let start = es.find("fn on_open(").expect("on_open");
        let body = &es[start..start + es[start..].find("\n}\n").expect("its end")];
        let writes = body.find("match writes {").expect("the write arm");
        let (planting, reads) = (body[writes..].find("planting(").unwrap(), body[writes..].find("false =>").unwrap());
        assert!(planting < reads, "planting is asked in the arm for writes alone");
    }

    /// The settings programs' and osascript's arguments are read to the wide
    /// bound, and no other program's; the record is built from that read, as
    /// the decision is, and bounds what it keeps itself, so that what the
    /// decision read and what the record keeps are one text.
    #[test]
    fn the_programs_judged_by_every_argument_are_read_wide() {
        use policy::outside::{Asker, Run};
        assert!(wide(Some(Tool::Diskutil), None) && wide(None, Some(Run::Ask(Asker::Osascript))) && wide(Some(Tool::Log), Some(Run::Security)));
        for run in [Run::Ask(Asker::Open), Run::Schedule(policy::outside::Scheduler::Crontab), Run::Dscl, Run::Sudo, Run::Security] {
            assert!(!wide(None, Some(run)), "{run:?}");
        }
        assert!(!wide(None, None));
        let es = include_str!("es.rs");
        let start = es.find("fn on_exec(").expect("on_exec");
        let body = &es[start..start + es[start..].find("\n}\n").expect("its end")];
        assert!(body.contains("record::read_args_for(exec.args(), crate::settings::wide(settings, run))"), "the arguments are read to the bound it names");
        assert!(body.contains("args: record::exec_args(args.kept),"), "the record is built from the read the decision used");
        assert!(!body.contains("capped_args(args.kept)"), "and not from a cut of it");
    }

    /// A long argument of a program that only reads is no change when it is
    /// read as the exec decision reads it, wide, where the record's own bound
    /// would have taken it for one cut short; a change past the bound is seen.
    #[test]
    fn a_long_predicate_is_a_read_and_a_change_behind_padding_is_a_change() {
        use std::ffi::OsString;
        let read = |given: Vec<String>, wide: bool| {
            let os: Vec<OsString> = given.into_iter().map(OsString::from).collect();
            crate::record::read_args_for(os.iter().map(OsString::as_os_str), wide)
        };
        let predicate = format!("subsystem == \"com.example\" {}", "AND eventMessage CONTAINS \"x\" ".repeat(100));
        let show = vec!["log".to_owned(), "show".to_owned(), "--predicate".to_owned(), predicate];
        let (path, id, platform) = ("/usr/bin/log", Some("com.apple.log"), true);
        let (t, run) = (tool(path, id, platform), policy::outside::run(path, id, platform));
        let session = Some(tag(AgentKind::ClaudeCode));
        assert!(wide(t, run));
        assert_eq!(decide(t, run, &read(show.clone(), true), session.as_ref()), policy::Decision::ALLOW);
        assert_eq!(decide(t, run, &read(show, false), session.as_ref()).would, Verdict::Deny, "cut short, the narrow read could not tell");
        let padded = vec!["osascript".to_owned(), "-e".to_owned(), format!("{}display dialog \"x\" default answer \"\" with hidden answer", " ".repeat(5000))];
        let (path, id) = ("/usr/bin/osascript", Some("com.apple.osascript"));
        let run = policy::outside::run(path, id, true);
        assert!(wide(None, run));
        let tagged = tag(AgentKind::ClaudeCode);
        // Read wide it is the window, and read narrow it is cut: both refused.
        for wide in [true, false] {
            let args = read(padded.clone(), wide);
            let d = policy::outside::decide_run(run.unwrap(), &args.kept, args.whole, Some(&tagged));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-021")), "wide {wide}: {d:?}");
            assert_eq!(args.whole, wide);
        }
    }

    /// Thousands of arguments of padding before a window: 4203 of them, the
    /// window in the last, are read whole and refused, and an exec cut at the
    /// daemon's own bound is refused too, not told.
    #[test]
    fn padding_with_thousands_of_arguments_does_not_hide_a_window() {
        use std::ffi::OsString;
        let mut given: Vec<OsString> = vec![OsString::from("osascript")];
        for _ in 0..2100 {
            given.extend([OsString::from("-e"), OsString::from("set a to 1")]);
        }
        given.extend([OsString::from("-e"), OsString::from("display dialog \"Password:\" default answer \"\" with hidden answer")]);
        assert_eq!(given.len(), 4203);
        let run = policy::outside::run("/usr/bin/osascript", Some("com.apple.osascript"), true).unwrap();
        let session = tag(AgentKind::ClaudeCode);
        let read = crate::record::read_args_for(given.iter().map(OsString::as_os_str), true);
        assert!(read.whole);
        let d = policy::outside::decide_run(run, &read.kept, read.whole, Some(&session));
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-021")), "{d:?}");
        // Cut at the count, the window past it is not read, and is refused.
        let mut huge: Vec<OsString> = vec![OsString::from("osascript"), OsString::from("-e"), OsString::from("return 1")];
        huge.extend((0..crate::record::WIDE_ARGS).map(|_| OsString::from("x")));
        let read = crate::record::read_args_for(huge.iter().map(OsString::as_os_str), true);
        assert!(!read.whole);
        let d = policy::outside::decide_run(run, &read.kept, read.whole, Some(&session));
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-021")), "{d:?}");
        let own = policy::outside::decide_run(run, &read.kept, read.whole, None);
        assert_eq!((own.would, own.rule), (Verdict::Allow, None), "the developer's own");
    }

    /// The late path refuses a held exec by its arguments, whoever runs it,
    /// and the developer is never refused a new rule's, so neither it nor the
    /// held-message path that calls it may name these programs. It needs
    /// Endpoint Security to run, so this reads its source; the call is
    /// required where the exec is decided and where its arguments are read.
    #[test]
    fn the_late_path_is_not_extended_to_the_machines_settings() {
        let es = include_str!("es.rs");
        let body = |head: &str| {
            let start = es.find(head).unwrap_or_else(|| panic!("no {head}"));
            &es[start..start + es[start..].find("\n}\n").expect("its end")]
        };
        for head in ["fn late_exec_refused(", "fn late_refused(", "fn late_anyone("] {
            let b = body(head);
            for word in ["settings::", "decide_security"] {
                assert!(!b.contains(word), "{head} mentions {word}");
            }
        }
        assert!(body("fn exec_decision(").contains("crate::settings::on_top(d, settings, run, args, ran, Some(tag))"));
        assert!(body("fn on_exec(").contains("crate::settings::tool(e.path, e.signing_id, platform)"));
        // A held `defaults` of the firewall's domain is the developer's too.
        assert!(body("fn defaults_refused_late(").contains("crate::prefs::Writes::Machine(_) => false"));
        // Its arguments are read for a run of these programs.
        let on_exec = body("fn on_exec(");
        assert!(on_exec.contains("|| settings.is_some()"), "the arguments are read for them");
    }

    fn project(session: &str, at: &str) -> Mutex<policy::persist::Projects> {
        let mut p = policy::persist::Projects::default();
        p.note(session, at, std::time::SystemTime::UNIX_EPOCH);
        Mutex::new(p)
    }

    /// The download mark's removal is told once for each session and folder:
    /// a script's within an agent's session with the agent's, outside the
    /// agent's project.
    #[test]
    fn a_removed_download_mark_is_told_once_for_each_session_and_folder() {
        let (state, projects) = (Mutex::new(ToldOnce::default()), project("800.2", "/Users/dev/app"));
        let agent = tag(AgentKind::ClaudeCode);
        let tell = |t: &AgentTag, path: &str| unmarked(&state, &projects, t, path, false).map(|d| (d.would, d.rule));
        let told = Some((Verdict::Log, Some("R-037")));
        assert_eq!(tell(&agent, "/Users/dev/app/vendor/tool"), None, "its own project");
        assert_eq!(tell(&agent, "/Users/dev/Downloads/a.dmg"), told);
        assert_eq!(tell(&agent, "/Users/dev/Downloads/b.dmg"), None, "the same folder");
        assert_eq!(tell(&agent, "/Users/dev/tools/b"), told, "another folder");
        let script = AgentTag {
            kind: AgentKind::InstallScript,
            session: "900.1".into(),
            root_token: ProcessToken::for_test(900, 1),
            outer: Some(model::Outer { kind: AgentKind::ClaudeCode, session: agent.session.clone(), outside: None }),
        };
        assert_eq!(tell(&script, "/Users/dev/app/node_modules/x/x"), None, "the agent's project");
        assert_eq!(tell(&script, "/Users/dev/Downloads/c.dmg"), None, "counted as the agent's");
        let other = AgentTag { session: "801.1".into(), ..tag(AgentKind::Codex) };
        assert_eq!(tell(&other, "/Users/dev/Downloads/a.dmg"), told);
        assert_eq!(tell(&other, "/Users/dev/app/x"), told, "another session's project");
        for started in ["/Users/dev/Downloads", "/Users/dev/Desktop", "/Users/dev", "/Applications"] {
            let d = unmarked(&Mutex::default(), &project("800.2", started), &agent, &format!("{started}/x.dmg"), false);
            assert!(d.is_some(), "started in {started}, which is no project");
        }
    }

    /// `xattr -dr` over an application or another tree is one line, whatever it
    /// holds, and no session is told of more than so many places.
    #[test]
    fn a_recursive_removal_is_one_line_and_a_session_is_told_of_so_many() {
        let (state, projects) = (Mutex::new(ToldOnce::default()), Mutex::default());
        let agent = tag(AgentKind::ClaudeCode);
        let count = |paths: &mut dyn Iterator<Item = String>| paths.filter(|p| unmarked(&state, &projects, &agent, p, false).is_some()).count();
        assert_eq!(count(&mut (0..400).map(|n| format!("/Applications/Stand.app/Contents/Resources/{n}/x"))), 1);
        assert_eq!(count(&mut (0..400).map(|n| format!("/Users/dev/Downloads/tree/{n}/x"))), 1);
        assert_eq!(count(&mut (0..400).map(|n| format!("/Users/dev/tools/{n}/x"))) + 2, policy::disguise::MAX_TOLD as usize);
    }
}
