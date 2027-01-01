//! What a session may watch (R-035), on the exec path: a session's run of
//! `screencapture` or `pbpaste` is told for an agent and refused for every
//! other class, by the program alone (`policy::input`), so no argument is
//! read. A run is told once per session by the notifier, which tells an
//! agent's blocks once per file for a session. The late path, which refuses a
//! held exec by its arguments whoever runs it, knows no session and so is not
//! extended: the developer's own run of either is never refused.
//!
//! What a session's own program reaches of the screen, the clipboard, an
//! input device or a packet device (R-102) is told once for each session and
//! program, up to so many of all of them together in a session ([`State`]).

use std::sync::{Mutex, PoisonError};

use lineage::Exec;
use model::{AgentTag, Verdict};
use policy::footholds::Switches;
use policy::input::Reached;

/// What each session was told its programs reached: each program and thing
/// once, and so many in all.
#[derive(Default)]
pub struct State {
    once: policy::persist::Told,
    count: policy::disguise::Told,
}

impl State {
    /// Whether this is the first telling that `program` reached `what` in
    /// `tag`'s session, and there is room for it. A session within another is
    /// counted as the outer one, so starting more is no way to more.
    pub fn first(&mut self, tag: &AgentTag, what: Reached, program: &str) -> bool {
        self.first_of(tag, what.name(), program)
    }

    fn first_of(&mut self, tag: &AgentTag, what: &str, program: &str) -> bool {
        let session = tag.outer.as_ref().map_or(&tag.session, |o| &o.session);
        let key = format!("{what} {program}");
        if self.once.seen(session, &key) {
            return false;
        }
        if !self.count.room(session) {
            self.count.over += 1;
            return false;
        }
        if self.count.spend(session) {
            model::stderr_line!(
                "guardd: {} programs of session {session} that reached the screen, the clipboard, an input device or a packet device are told ({}, {}), the most for one session; it is told no more of them",
                policy::disguise::MAX_TOLD,
                policy::input::RULE,
                policy::devices::RULE
            );
        }
        self.once.first(session, &key)
    }
}

/// The decision for an exec inside `agent`'s session under R-035, or "not
/// ours" for any other program, and for no session.
pub fn decide(e: &Exec<'_>, agent: Option<&AgentTag>) -> policy::Decision {
    match policy::input::tool(e.path, e.signing_id, e.platform) {
        Some(tool) => policy::input::decide(tool, agent),
        None => policy::Decision::ALLOW,
    }
}

/// The decision `earlier` for an exec inside a session, with R-035's laid on
/// top where no rule has decided it: a decision that carries a rule, a
/// refusal or a notice, stands as it was, so this changes none another rule
/// made.
pub fn on_top(earlier: policy::Decision, e: &Exec<'_>, agent: Option<&AgentTag>) -> policy::Decision {
    let watched = decide(e, agent);
    if earlier.rule.is_none() && watched.rule.is_some() { watched } else { earlier }
}

/// An open's decision and whether it is told, `earlier`, with R-102's laid on
/// top where no rule has decided it and the file is a packet device: every
/// refusal told, and an open let through, an agent's or one `switches` lets
/// through, told once for each session and program. The decision is given as
/// it was before the switches. `program` is read for such an open alone.
pub fn packet(
    state: &Mutex<State>,
    switches: &Switches,
    earlier: (policy::Decision, bool),
    agent: Option<&AgentTag>,
    (path, mode, rdev): (&str, u32, u32),
    program: &dyn Fn() -> String,
) -> (policy::Decision, bool) {
    let Some(tag) = agent.filter(|_| earlier.0.rule.is_none() && policy::devices::mac::packet(path, mode, rdev)) else {
        return earlier;
    };
    let d = policy::devices::mac::decide(Some(tag));
    let tell = switches.shape(d, Some(tag)).would == Verdict::Deny
        || state.lock().unwrap_or_else(PoisonError::into_inner).first_of(tag, policy::devices::mac::PACKET, &program());
    (d, tell)
}

/// The word a block names the program by.
pub fn name(tool: policy::input::Tool) -> &'static str {
    match tool {
        policy::input::Tool::Screencapture => "screencapture",
        policy::input::Tool::Pbpaste => "pbpaste",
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

    fn exec<'a>(path: &'a str, signing_id: Option<&'a str>, platform: bool) -> Exec<'a> {
        Exec {
            token: ProcessToken::for_test(900, 1),
            prior_token: None,
            parent_token: None,
            path,
            signing_id,
            team_id: None,
            npm_lifecycle_event: None,
            build_env: None,
            script: None,
            real_script: None,
            dyld_env: false,
            platform,
            file: None,
        }
    }

    /// Each class's run of each tool, by path, by Apple signature wherever
    /// the file is, and as the exec gives them: told for an agent and the
    /// probe, refused for the rest, none for a program that is no tool, an ad
    /// hoc file claiming the identifier, or no session.
    #[test]
    fn the_exec_decision_is_made_by_class_and_by_program() {
        for (path, id, platform) in [
            ("/usr/sbin/screencapture", Some("com.apple.screencapture"), true),
            ("/usr/sbin/screencapture", None, false),
            ("/tmp/copy-of-screencapture", Some("com.apple.screencapture"), true),
            ("/usr/bin/pbpaste", Some("com.apple.pbpaste"), true),
            ("/usr/bin/pbpaste", None, false),
            ("/tmp/copy-of-pbpaste", Some("com.apple.pbpaste"), true),
        ] {
            let e = exec(path, id, platform);
            for kind in EVERY_KIND {
                let d = decide(&e, Some(&tag(kind)));
                let want = if kind.profile().capture_refused { Verdict::Deny } else { Verdict::Log };
                assert_eq!((d.would, d.rule), (want, Some("R-035")), "{path} {kind:?}");
            }
            assert_eq!(decide(&e, None), policy::Decision::ALLOW, "{path}: the developer's own");
        }
        for (path, id, platform) in [
            ("/tmp/x", Some("com.apple.pbpaste"), false),
            ("/tmp/x", Some("com.apple.screencapture"), false),
            ("/usr/bin/pbcopy", Some("com.apple.pbcopy"), true),
            ("/bin/ls", Some("com.apple.ls"), true),
            ("/usr/sbin/screencapture-helper", None, false),
        ] {
            let e = exec(path, id, platform);
            for kind in EVERY_KIND {
                assert_eq!(decide(&e, Some(&tag(kind))), policy::Decision::ALLOW, "{path} {kind:?}");
            }
        }
    }

    /// R-035 is laid on a decision only where no rule made one: every
    /// earlier decision that carries a rule stands as it was, for every
    /// class and tool, and no decision becomes less strict than it was.
    #[test]
    fn it_is_laid_on_top_of_no_rules_decision_and_softens_none() {
        let earlier = [
            policy::Decision { would: Verdict::Deny, rule: Some("R-008"), reason: "guard" },
            policy::Decision { would: Verdict::Deny, rule: Some("R-021"), reason: "password" },
            policy::Decision { would: Verdict::Deny, rule: Some("R-012"), reason: "agent" },
            policy::Decision { would: Verdict::Log, rule: Some("R-018"), reason: "told" },
            policy::Decision { would: Verdict::Log, rule: None, reason: "exec inside an agent session" },
            policy::Decision::ALLOW,
        ];
        let rank = |v: Verdict| match v {
            Verdict::Allow => 0,
            Verdict::Log => 1,
            Verdict::Deny => 2,
        };
        for path in ["/usr/sbin/screencapture", "/usr/bin/pbpaste", "/bin/ls"] {
            let e = exec(path, None, false);
            for kind in EVERY_KIND {
                for d in earlier {
                    let got = on_top(d, &e, Some(&tag(kind)));
                    assert!(rank(got.would) >= rank(d.would), "{path} {kind:?} {d:?}");
                    if d.rule.is_some() || path == "/bin/ls" {
                        assert_eq!(got, d, "{path} {kind:?}: another rule's decision stands");
                    } else {
                        assert_eq!(got.rule, Some("R-035"), "{path} {kind:?}");
                    }
                }
            }
            for d in earlier {
                assert_eq!(on_top(d, &e, None), d, "{path}: the developer's own is not touched");
            }
        }
    }

    /// Each program and thing is told once in a session, whatever sessions it
    /// starts within it, and no more than so many in all.
    #[test]
    fn what_a_program_reached_is_told_once_for_each_session_and_program() {
        let (mut s, a) = (State::default(), tag(AgentKind::ClaudeCode));
        assert!(s.first(&a, Reached::Screen, "/Users/dev/x"));
        assert!(!s.first(&a, Reached::Screen, "/Users/dev/x"));
        assert!(s.first(&a, Reached::Clipboard, "/Users/dev/x") && s.first(&a, Reached::Screen, "/Users/dev/y"));
        let inner = AgentTag {
            kind: AgentKind::InstallScript,
            session: "900.1".into(),
            root_token: ProcessToken::for_test(900, 1),
            outer: Some(model::Outer { kind: AgentKind::ClaudeCode, session: a.session.clone(), outside: None }),
        };
        assert!(!s.first(&inner, Reached::Screen, "/Users/dev/x"), "counted as the outer session's");
        let other = AgentTag { session: "801.1".into(), ..tag(AgentKind::Codex) };
        assert!(s.first(&other, Reached::Screen, "/Users/dev/x"));
        let told = (0..200).filter(|n| s.first(&a, Reached::Keys, &format!("/Users/dev/{n}"))).count();
        assert_eq!(told + 3, policy::disguise::MAX_TOLD as usize);
    }

    /// The names a block gives them are the tools' own.
    #[test]
    fn a_block_names_the_tool_by_what_it_is() {
        assert_eq!(name(policy::input::Tool::Screencapture), "screencapture");
        assert_eq!(name(policy::input::Tool::Pbpaste), "pbpaste");
    }

    /// The late path refuses a held exec by its arguments, whoever runs it,
    /// and the developer is never refused a new rule's, so neither it nor the
    /// held-message path that calls it may name these tools. It needs
    /// Endpoint Security to run, so this reads its source.
    #[test]
    fn the_late_path_is_not_extended_to_the_screen_or_the_clipboard() {
        let es = include_str!("es.rs");
        let body = |head: &str| {
            let start = es.find(head).unwrap_or_else(|| panic!("no {head}"));
            &es[start..start + es[start..].find("\n}\n").expect("its end")]
        };
        for head in ["fn late_exec_refused(", "fn late_refused(", "fn late_anyone("] {
            let b = body(head);
            for word in ["input::", "screencapture", "pbpaste", "Screencapture", "Pbpaste"] {
                assert!(!b.contains(word), "{head} mentions {word}");
            }
        }
        // And the call is where the exec is decided.
        assert!(body("fn exec_decision(").contains("crate::input::on_top(d, e, Some(tag))"));
    }

    fn in_session(kind: AgentKind, session: &str) -> AgentTag {
        AgentTag { session: session.into(), ..tag(kind) }
    }

    const NONE: (policy::Decision, bool) = (policy::Decision::ALLOW, false);
    const BPF: (&str, u32, u32) = ("/dev/bpf0", 0o020_600, 0x1700_0000);

    #[test]
    fn a_packet_device_is_told_once_for_a_program_and_refused_to_a_script() {
        let state = Mutex::new(State::default());
        let open = |earlier, agent: Option<&AgentTag>, file, program: &str| packet(&state, &Switches::OFF, earlier, agent, file, &|| program.to_owned());
        let x = "/Users/dev/x";
        let agent = in_session(AgentKind::ClaudeCode, "800.2");
        let (d, tell) = open(NONE, Some(&agent), BPF, x);
        assert_eq!((d.would, d.rule, tell), (Verdict::Log, Some("R-102"), true));
        let (d, tell) = open(NONE, Some(&agent), ("/dev/bpf1", 0o020_600, 0x1700_0001), x);
        assert_eq!((d.would, tell), (Verdict::Log, false), "recorded, and not told again");
        assert!(open(NONE, Some(&agent), BPF, "/usr/sbin/tcpdump").1, "another program, Apple's own");
        let script = in_session(AgentKind::InstallScript, "900.2");
        for _ in 0..2 {
            let (d, tell) = open(NONE, Some(&script), BPF, x);
            assert_eq!((d.would, d.rule, tell), (Verdict::Deny, Some("R-102"), true));
        }
        let refused = (policy::Decision { would: Verdict::Deny, rule: Some("R-001"), reason: "" }, true);
        assert_eq!(open(refused, Some(&agent), BPF, x), refused, "another rule's decision stands");
    }

    /// The developer's own open, and a session's of any other file, is as it
    /// was, and the program that made it is not even read.
    #[test]
    fn no_other_open_is_touched_and_its_program_is_not_read() {
        let state = Mutex::new(State::default());
        let open = |agent: Option<&AgentTag>, file| packet(&state, &Switches::OFF, NONE, agent, file, &|| panic!("the program is read"));
        assert_eq!(open(None, BPF), NONE, "the developer's own");
        for kind in EVERY_KIND {
            assert_eq!(open(Some(&tag(kind)), ("/dev/null", 0o020_666, 0x0300_0002)), NONE, "{kind:?}: another device");
        }
    }

    /// A refusal that a session kind's setting lets through is told once for
    /// each session and program, as an agent's open is, and goes on to the
    /// switches as the refusal it was; with the setting refused or off, every
    /// one is told.
    #[test]
    fn a_refusal_a_setting_lets_through_is_told_once() {
        use policy::footholds::Setting::{Off, Refused, Told};
        for kind in [AgentKind::Remote, AgentKind::Content, AgentKind::Exposed] {
            for (setting, again) in [(Told, false), (Refused, true), (Off, true)] {
                let switches = Switches { remote: setting, content: setting, exposed: setting };
                let state = Mutex::new(State::default());
                for (n, told) in [(0, true), (1, again), (2, again)] {
                    let (d, tell) = packet(&state, &switches, NONE, Some(&tag(kind)), ("/dev/bpf0", 0o020_600, 0x1700_0000 + n), &|| "/Users/dev/x".to_owned());
                    assert_eq!((d.would, d.rule, tell), (Verdict::Deny, Some("R-102"), told), "{kind:?} {setting:?} {n}");
                }
                let script = in_session(AgentKind::InstallScript, "900.2");
                for _ in 0..2 {
                    assert!(packet(&state, &switches, NONE, Some(&script), BPF, &|| "/Users/dev/x".to_owned()).1, "{setting:?}: a script's has no setting");
                }
            }
        }
    }

    /// The open's handler hands over the session it found and carries the
    /// answer to the switches. It needs Endpoint Security, so this reads the
    /// code.
    #[test]
    fn an_open_is_judged_by_its_session() {
        let es = include_str!("es.rs");
        let open = &es[es.find("fn on_open(").expect("on_open")..];
        let open = &open[..open.find("\n}\n").expect("its end")];
        let call = "let (decision, tell) = crate::input::packet(&ctx.layers.reached, &ctx.footholds, (decision, tell), agent.as_ref(), (&path, node.st_mode.into(), node.st_rdev as u32), &|| actor.executable().path().to_string_lossy().into_owned());";
        let at = open.find(call).expect("the call");
        assert!(open.find("let node = file.stat();").expect("the opened file's own mode and number") < at);
        assert!(at < open.find("ctx.judged(decision, agent.as_ref())").expect("the switches"));
        assert!(at > open.find("others::opened(").expect("the volumes"));
    }
}
