//! One saved password asked of the Keychain through `security` (R-020), on the
//! exec path, judged by who asks (`policy::prompt::decide_saved_password`). A
//! refusal is the exec's own decision. An ask let through and told has a
//! record of its own beside the exec's, made once the exec is answered, once
//! for each session, asking program and arguments. No record keeps an argument,
//! since they name the service and the account, and the items already told of
//! are known only by a number made with keys of this run's own.

use std::hash::RandomState;

use model::{AgentKind, AgentTag, ProcessToken, Record, Verdict};
use policy::prompt::{AGENTS_LOGIN, LAST_PASSWORD, LOGIN_PASSWORD, ONE_PASSWORD};

use crate::elevate::Asker;
use crate::record::Args;

/// The decision `earlier` for the exec, with the refusal `asked` in its place
/// where no other rule refused it, and whether it is.
pub fn on_top(earlier: policy::Decision, asked: policy::Decision) -> (policy::Decision, bool) {
    match asked.would == Verdict::Deny && earlier.would != Verdict::Deny {
        true => (asked, true),
        false => (earlier, false),
    }
}

/// What a record of such a run keeps in place of its arguments.
pub fn kept() -> Vec<String> {
    vec![ONE_PASSWORD.to_owned()]
}

/// Whether an ask that was held is refused on the late path: where `asker`,
/// asked for nothing else, places the program that asks in a session it would
/// be refused to in time. One it cannot place may be the developer's, so it is
/// let through, and nothing let through here is told.
pub fn refused_late(args: &Args, by: &str, asker: &dyn Fn() -> Asker) -> bool {
    let refused = |tag: &AgentTag| policy::prompt::decide_saved_password(&args.kept, args.whole, Some(tag), by, &policy::Code::UNKNOWN).would == Verdict::Deny;
    let strictest = AgentTag { kind: AgentKind::Content, session: String::new(), root_token: ProcessToken::default(), outer: None };
    refused(&strictest) && matches!(asker(), Asker::Session(tag) if refused(&tag))
}

/// What each session was told: each item once for each asking program, and so
/// many in all.
#[derive(Default)]
pub struct State {
    once: policy::persist::Told,
    count: policy::disguise::Told,
    /// The asks taken for an agent's own login, kept apart so that one never
    /// stands for another.
    logins: policy::persist::Told,
    keys: RandomState,
}

impl State {
    /// The record that tells of the ask `exec` records, decided as `asked`
    /// with `args`, or none for an item the program was already told to have
    /// asked for in its session, or past the most a session is told. A session
    /// within another is counted as the outer one, so starting more is no way
    /// to more, and the last says that no more are told. An ask taken for the
    /// agent's own login is recorded once for each program, and counts as no
    /// telling.
    pub fn tells(&mut self, exec: &Record, asked: &policy::Decision, args: &Args) -> Option<Record> {
        let tag = exec.agent.as_ref()?;
        let session = tag.outer.as_ref().map_or(&tag.session, |o| &o.session);
        let beside = |detail: &str| Record { args: vec![detail.to_owned()], ..crate::commands::told_beside(exec, policy::prompt::KEYCHAIN_ITEMS.rule) };
        if *asked == AGENTS_LOGIN {
            return self.logins.first(session, &exec.actor.path).then(|| beside(LOGIN_PASSWORD));
        }
        let item = policy::prompt::saved_item(&args.kept, args.whole, &self.keys);
        let what = format!("{item:x} {}", exec.actor.path);
        // What a list cut short asks for is not known, so it is never taken
        // for one already told.
        if args.whole && self.once.seen(session, &what) {
            return None;
        }
        if !self.count.room(session) {
            self.count.over += 1;
            return None;
        }
        let last = self.count.spend(session);
        if last {
            model::stderr_line!(
                "guardd: {} asks of session {session} for a saved password are told ({}), the most for one session; it is told no more of them",
                policy::disguise::MAX_TOLD,
                policy::prompt::KEYCHAIN_ITEMS.rule
            );
        }
        self.once.first(session, &what);
        Some(beside(if last { LAST_PASSWORD } else { ONE_PASSWORD }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{Answer, CodeInfo, EventKind, Mode, Outer, Target};

    fn exec(kind: AgentKind, session: &str, outer: Option<&str>, by: &str) -> Record {
        use crate::record::{Outcome, Seen, Stamp, build, process_info};
        let token = ProcessToken::for_test(812, 1);
        let mut security = process_info(token, "/usr/bin/security".into(), Some("com.apple.security".into()), None);
        security.code = Some(CodeInfo { cdhash: "0".repeat(40), platform: true, cs_flags: 1 });
        let seen = Seen {
            event: EventKind::AuthExec,
            msg_version: 8,
            actor: process_info(token, by.into(), None, None),
            target: security,
            parent_token: None,
            responsible_token: None,
            args: ["security", "find-generic-password", "-s", "the-service", "-wa", "the-account"].map(String::from).into(),
            credential_env: vec!["AWS_SECRET_ACCESS_KEY".into()],
            npm_lifecycle_event: Some("install".into()),
            build_env: None,
        };
        let outer = outer.map(|s| Outer { kind: AgentKind::ClaudeCode, session: s.into(), outside: None });
        let agent = AgentTag { kind, session: session.into(), root_token: ProcessToken::for_test(800, 2), outer };
        let stamp = Stamp { run: "t", mode: Mode::Enforce, seq: 1, ts: "2026-12-28T21:32:05.000000Z".into(), mach_time: None };
        build(stamp, seen, Outcome { agent: Some(agent), would: Verdict::Allow, sent: Answer::Allow, rule: None, guard: None, latency_us: 5 })
    }

    const DENY: policy::Decision = policy::Decision { would: Verdict::Deny, rule: Some("R-020"), reason: "" };
    const TOLD: policy::Decision = policy::Decision { would: Verdict::Log, rule: Some("R-020"), reason: "" };
    const OTHER: policy::Decision = policy::Decision { would: Verdict::Deny, rule: Some("R-021"), reason: "" };
    const NOTED: policy::Decision = policy::Decision { would: Verdict::Log, rule: Some("R-037"), reason: "" };

    /// Only a refusal is the exec's decision, and never over another rule's.
    #[test]
    fn a_refused_ask_is_the_execs_decision_where_no_rule_refused_it() {
        let allow = policy::Decision::ALLOW;
        assert_eq!(on_top(allow, DENY), (DENY, true));
        assert_eq!(on_top(NOTED, DENY), (DENY, true));
        assert_eq!(on_top(OTHER, DENY), (OTHER, false));
        for earlier in [allow, NOTED, OTHER] {
            for asked in [allow, TOLD] {
                assert_eq!(on_top(earlier, asked), (earlier, false));
            }
        }
    }

    fn ask(service: &str) -> Args {
        Args { kept: ["security", "find-generic-password", "-w", "-s", service].map(String::from).into(), whole: true }
    }

    /// An ask whose arguments were cut short may be for any item, so each is
    /// told, up to the most a session is told.
    #[test]
    fn an_ask_cut_short_is_never_taken_for_one_already_told() {
        let mut st = State::default();
        let by = exec(AgentKind::ClaudeCode, "1.1", None, "/bin/zsh");
        let cut = Args { whole: false, ..ask("the-service") };
        let told: Vec<_> = (0..policy::disguise::MAX_TOLD + 5).filter_map(|_| st.tells(&by, &TOLD, &cut)).collect();
        assert_eq!(told.len(), policy::disguise::MAX_TOLD as usize);
        assert_eq!(told.last().unwrap().args, [LAST_PASSWORD]);
        assert!(st.tells(&by, &TOLD, &ask("the-service")).is_none(), "past the most");
    }

    /// An ask is told once for each session, asking program and item, a
    /// script's session counting as the one it is inside, and never for a
    /// process outside every session.
    #[test]
    fn an_ask_is_told_once_for_each_session_asking_program_and_item() {
        struct Asks(State);
        impl Asks {
            fn tells(&mut self, exec: &Record) -> Option<Record> {
                self.0.tells(exec, &TOLD, &ask("the-service"))
            }
        }
        let mut s = Asks(State::default());
        let claude = AgentKind::ClaudeCode;
        let told = s.tells(&exec(claude, "a", None, "/bin/zsh")).expect("the first");
        assert_eq!((told.would, told.sent, told.rule.as_deref()), (Verdict::Log, Answer::Allow, Some("R-020")));
        assert!(s.tells(&exec(claude, "a", None, "/bin/zsh")).is_none(), "once");
        assert!(s.tells(&exec(claude, "a", None, "/usr/bin/python3")).is_some(), "another program");
        assert!(s.tells(&exec(claude, "b", None, "/bin/zsh")).is_some(), "another session");
        let script = AgentKind::InstallScript;
        assert!(s.tells(&exec(script, "c", Some("a"), "/bin/zsh")).is_none(), "within the first session");
        assert!(s.tells(&exec(script, "c", Some("a"), "/opt/homebrew/bin/gh")).is_some());
        assert!(s.tells(&exec(script, "d", Some("a"), "/opt/homebrew/bin/gh")).is_none());
        let mut outside = exec(claude, "e", None, "/bin/zsh");
        outside.agent = None;
        assert!(s.tells(&outside).is_none(), "the developer's own");
        let shell = exec(claude, "a", None, "/bin/zsh");
        assert!(s.0.tells(&shell, &TOLD, &ask("another")).is_some(), "another item");
        assert!(s.0.tells(&shell, &TOLD, &ask("another")).is_none());
        // One chosen by any other option is an item of its own.
        for option in ["-l", "-c", "-D", "-j", "-G"] {
            for value in ["one", "two"] {
                let by = Args { kept: ["security", "find-generic-password", "-w", option, value].map(String::from).into(), whole: true };
                assert!(s.0.tells(&shell, &TOLD, &by).is_some() && s.0.tells(&shell, &TOLD, &by).is_none(), "{option} {value}");
            }
        }
    }

    /// A shell's ask for the login its session's agent keeps is recorded once
    /// in its own words, and neither counts as a telling nor silences one.
    #[test]
    fn an_ask_for_the_agents_own_login_is_recorded_and_silences_nothing() {
        let mut s = State::default();
        let shell = exec(AgentKind::ClaudeCode, "a", None, "/bin/sh");
        let own = ask("Claude Code-credentials");
        let r = s.tells(&shell, &AGENTS_LOGIN, &own).expect("recorded");
        assert_eq!((r.args.as_slice(), r.would, r.sent, r.rule.as_deref()), (&[LOGIN_PASSWORD.to_owned()][..], Verdict::Log, Answer::Allow, Some("R-020")));
        assert!(!serde_json::to_string(&r).unwrap().contains("credentials"));
        assert!(s.tells(&shell, &AGENTS_LOGIN, &own).is_none(), "once");
        assert!(s.count.room("a") && s.count.made == 0, "no telling");
        let other = s.tells(&shell, &TOLD, &ask("example")).expect("told");
        assert_eq!(other.args, kept());
        assert!(s.tells(&shell, &TOLD, &own).is_some(), "nor for the same item asked for by a program that is not its own");
    }

    /// Held, an ask is refused only to a program placed in a session it would
    /// be refused to in time, as its own kind or as one it is inside, and
    /// lineage is asked for no other run.
    #[test]
    fn a_held_ask_is_refused_only_where_a_script_is_shown_to_make_it() {
        let gh = Args { kept: ["security", "find-generic-password", "-w", "-s", "gh:github.com"].map(String::from).into(), whole: true };
        let within = |kind, outer: Option<(AgentKind, Option<AgentKind>)>| AgentTag {
            kind,
            session: "5.1".into(),
            root_token: ProcessToken::for_test(5, 1),
            outer: outer.map(|(kind, outside)| Outer { kind, session: "4.1".into(), outside }),
        };
        let late = |args: &Args, by: &str, tag: &AgentTag| refused_late(args, by, &|| Asker::Session(tag.clone()));
        let kinds = [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::Content, AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::Remote, AgentKind::SelfTest];
        let mut refused_some = 0;
        for kind in kinds {
            for outer in std::iter::once(None).chain(kinds.map(|k| Some((k, None)))).chain([Some((AgentKind::ClaudeCode, Some(AgentKind::Content)))]) {
                let tag = within(kind, outer);
                let in_time = |a: &Args, by| policy::prompt::decide_saved_password(&a.kept, true, Some(&tag), by, &policy::Code::UNKNOWN).would == Verdict::Deny;
                for (a, by) in [(&ask("x"), "/bin/sh"), (&gh, "/opt/homebrew/bin/gh")] {
                    assert_eq!(late(a, by, &tag), in_time(a, by), "{kind:?} in {outer:?}");
                    refused_some += u32::from(late(a, by, &tag));
                }
            }
        }
        assert!(refused_some > 40, "{refused_some}");
        assert!(late(&ask("x"), "/bin/sh", &within(AgentKind::ClaudeCode, Some((AgentKind::Content, None)))), "an agent's inside code from outside");
        assert!(!late(&ask("x"), "/bin/sh", &within(AgentKind::ClaudeCode, None)));
        for asker in [Asker::Outside, Asker::Unplaced] {
            assert!(!refused_late(&ask("x"), "/bin/sh", &|| asker.clone()), "{asker:?}");
        }
        let looks = ["security", "find-generic-password", "-s", "x"].map(String::from);
        assert!(!refused_late(&Args { kept: looks.into(), whole: true }, "/bin/sh", &|| panic!("asked lineage")));
    }

    /// A session that asks for ever more items is told so many times and no
    /// more, whatever sessions it starts, the last saying so, and another
    /// session still is.
    #[test]
    fn a_session_is_told_of_so_many_asks_and_no_more() {
        let mut s = State::default();
        let asks = |s: &mut State, n: u32| s.tells(&exec(AgentKind::BuildScript, &format!("s{n}"), Some("a"), "/bin/sh"), &TOLD, &ask(&n.to_string()));
        let told: Vec<_> = (0..policy::disguise::MAX_TOLD + 50).filter_map(|n| asks(&mut s, n)).collect();
        assert_eq!(told.len(), policy::disguise::MAX_TOLD as usize);
        let (last, before) = told.split_last().unwrap();
        assert!(before.iter().all(|r| r.args == kept()));
        assert_eq!(last.args, [LAST_PASSWORD]);
        assert_eq!(crate::feed::block_of(last, None, 5).unwrap().detail.as_deref(), Some(LAST_PASSWORD));
        assert!(s.tells(&exec(AgentKind::ClaudeCode, "b", None, "/bin/sh"), &TOLD, &ask("0")).is_some());
    }

    /// Neither the exec's record nor the one that tells names the service or
    /// the account, in any field, and the block says only what was asked.
    #[test]
    fn no_record_keeps_the_service_or_the_account() {
        let plain = exec(AgentKind::ClaudeCode, "a", None, "/bin/zsh");
        let told = State::default().tells(&plain, &TOLD, &ask("the-service")).unwrap();
        let mut refused = exec(AgentKind::InstallScript, "b", None, "/bin/sh");
        (refused.would, refused.sent, refused.rule, refused.args) = (Verdict::Deny, Answer::Deny, Some("R-020".into()), kept());
        for r in [&plain, &told, &refused] {
            assert_eq!(r.validate(), Ok(()));
            let text = serde_json::to_string(r).unwrap();
            assert!(!text.contains("the-service") && !text.contains("the-account"), "{text}");
            assert!(matches!(&r.target, Target::Process(p) if p.path == "/usr/bin/security"));
        }
        assert!(plain.args.is_empty() && told.credential_env.is_empty() && told.npm_lifecycle_event.is_none());
        assert_eq!((&told.args, &refused.args), (&vec![ONE_PASSWORD.to_owned()], &vec![ONE_PASSWORD.to_owned()]));
        assert!(crate::feed::block_of(&plain, None, 5).is_none());
        for (r, outcome) in [(&told, control::protocol::Outcome::Told), (&refused, control::protocol::Outcome::Denied)] {
            let b = crate::feed::block_of(r, None, 5).unwrap();
            assert_eq!((b.event.as_str(), b.rule.as_str(), b.what.as_str(), b.detail.as_deref(), b.outcome), ("security", "R-020", "Keychain items", Some(ONE_PASSWORD), outcome));
        }
    }
}
