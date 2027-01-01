//! R-042 in the handler: a session's exec of a program that would make it
//! root, read from what Endpoint Security gives of the program run, and
//! judged by `policy::elevate`. This module holds what is not Endpoint
//! Security's own, so that it is tested as functions: the facts of the
//! program, the decision the setting gives, and the record's arguments.
//!
//! The normal path judges an exec with [`judge`]. The late path, which answers
//! an exec the worker could not decide in time, judges it with
//! [`refused_late`], which has no session to go by but what lineage can say of
//! the asker ([`Asker`]): strict on doubt, as the late path is for a place
//! refused only to a session, and never for an asker shown outside every
//! session, since R-042 is never to refuse anything outside one.

use model::{AgentKind, AgentTag, ProcessToken, Verdict};
use policy::Decision;
use policy::elevate::{self, SET_USER_ID, Tool};
use policy::footholds::{Setting, Switches};

use crate::record::Args;

/// What the exec decision reads of the program an exec runs.
#[derive(Clone, Copy, Debug)]
pub struct Facts<'a> {
    pub path: &'a str,
    pub signing_id: Option<&'a str>,
    /// Whether the program is one of Apple's, as Endpoint Security reports it.
    pub platform: bool,
    /// The program's file mode, with its set-ID bits.
    pub mode: u32,
    /// The user that owns the program's file.
    pub owner: u32,
    /// The effective user of the process that calls exec, before the new
    /// image's own set-user-ID bit changes it.
    pub caller: u32,
}

impl Facts<'_> {
    /// The tool the exec runs, if it is one of those that raise a session to
    /// root, by its path or its Apple signing identifier.
    pub fn tool(&self) -> Option<Tool> {
        elevate::tool(self.path, self.signing_id, self.platform)
    }

    /// The mode the set-ID decision reads. A set-user-ID bit on a file owned
    /// by the very account that runs it changes nobody, so it is left out; a
    /// set-group-ID bit, and any set-user-ID bit of a file another account
    /// owns, root among them, is kept.
    fn mode(&self) -> u32 {
        match self.owner == self.caller {
            true => self.mode & !SET_USER_ID,
            false => self.mode,
        }
    }
}

/// The decision on a session's exec of `f`, with its arguments `args`, as
/// `setting` has it: a tool by [`elevate::decide_exec`], any other program by
/// its set-ID bits ([`elevate::decide_set_id`]); a tool is never also judged
/// by its own set-ID bit, which every one of them has. A caller outside every
/// session is left alone by both decisions for any input, and the rule off
/// leaves everything alone ([`elevate::shape`]).
pub fn judge(setting: Setting, f: &Facts<'_>, args: &Args, agent: Option<&AgentTag>) -> Decision {
    let d = match f.tool() {
        Some(t) => elevate::decide_exec(t, &args.kept, args.whole, agent),
        None => elevate::decide_set_id(f.mode(), f.platform, f.signing_id, agent),
    };
    elevate::shape(setting, d)
}

/// Who asked for a held exec, as far as lineage can tell the late path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Asker {
    /// Shown outside every session: recorded so, or with a recorded parent
    /// outside while lineage is sound.
    Outside,
    /// In this session.
    Session(AgentTag),
    /// Not placed: lineage had no record that clears it, or could not be had in
    /// time.
    Unplaced,
}

/// Whether a held exec of `f` with `args` is refused on the late path, where
/// the worker could not decide it in time. A program R-042 does not judge is
/// not refused here. One it does is refused as `setting` and the kind of
/// session say: not at all with the rule off or told, which lets a run through
/// and cannot tell it, since a late answer leaves no record; to an asker shown
/// outside every session never; to one in a session as the foothold `switches`
/// shape it, so that every kind is refused but a remote login whose switch is
/// told; and to one that cannot be placed always, since a process lineage does
/// not show to be outside might be a session's. `asker` is asked only for a
/// program R-042 refuses.
pub fn refused_late(setting: Setting, switches: &Switches, f: &Facts<'_>, args: &Args, asker: &dyn Fn() -> Asker) -> bool {
    let anyone = AgentTag { kind: AgentKind::ClaudeCode, session: String::new(), root_token: ProcessToken::default(), outer: None };
    let d = judge(setting, f, args, Some(&anyone));
    if d.would != Verdict::Deny {
        return false;
    }
    match asker() {
        Asker::Outside => false,
        Asker::Unplaced => true,
        Asker::Session(tag) => switches.shape(d, Some(&tag)).would == Verdict::Deny,
    }
}

/// The arguments a refused run's record keeps, as `policy::elevate` writes
/// them: for a tool, its name, its options' letters and a bucket, and for any
/// other program, that it was one with a set-ID bit. Never an argument's
/// value.
pub fn record_args(f: &Facts<'_>, args: &Args) -> Vec<String> {
    match f.tool() {
        Some(t) => elevate::record_args(t, &args.kept, args.whole),
        None => elevate::set_id_args(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "800.2".into(), root_token: ProcessToken::for_test(800, 2), outer: None }
    }

    fn in_session(kind: AgentKind) -> Asker {
        Asker::Session(AgentTag { kind, session: "5.1".into(), root_token: ProcessToken::default(), outer: None })
    }

    fn args(a: &[&str], whole: bool) -> Args {
        Args { kept: a.iter().map(|s| (*s).to_owned()).collect(), whole }
    }

    const KINDS: [AgentKind; 5] = [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::SelfTest];

    fn at<'a>(path: &'a str, id: Option<&'a str>, platform: bool) -> Facts<'a> {
        Facts { path, signing_id: id, platform, mode: 0o755, owner: 0, caller: 501 }
    }

    fn denied(d: Decision) -> bool {
        (d.would, d.rule) == (Verdict::Deny, Some(elevate::RULE))
    }

    /// A tool is refused to every class of session, an ordinary program is
    /// not this rule's, and the developer is never judged, whatever the
    /// setting and whatever the program.
    #[test]
    fn every_class_is_judged_and_nobody_outside_a_session() {
        let sudo = at("/usr/bin/sudo", Some("com.apple.sudo"), true);
        let su = at("/usr/bin/su", None, false);
        let ls = at("/bin/ls", Some("com.apple.ls"), true);
        for kind in KINDS {
            let s = session(kind);
            assert!(denied(judge(Setting::Refused, &sudo, &args(&["sudo", "true"], true), Some(&s))), "{kind:?}");
            assert!(denied(judge(Setting::Refused, &su, &args(&["su"], true), Some(&s))), "{kind:?}");
            assert_eq!(judge(Setting::Refused, &ls, &args(&["ls"], true), Some(&s)), Decision::ALLOW, "{kind:?}");
            assert_eq!(judge(Setting::Refused, &sudo, &args(&["sudo", "-k"], true), Some(&s)), Decision::ALLOW, "{kind:?}: sudo -k");
        }
        for setting in [Setting::Off, Setting::Told, Setting::Refused] {
            for f in [&sudo, &su, &ls] {
                for a in [args(&["sudo", "true"], true), args(&["su"], false), args(&[], false)] {
                    assert_eq!(judge(setting, f, &a, None), Decision::ALLOW, "{setting:?} {f:?}");
                }
            }
            let setuid = Facts { mode: 0o4755, platform: false, ..ls };
            assert_eq!(judge(setting, &setuid, &args(&["x"], true), None), Decision::ALLOW, "{setting:?}: a set-ID file outside a session");
        }
    }

    /// The setting: off judges nothing, told lets the run through and tells it
    /// under the rule, refused refuses.
    #[test]
    fn the_setting_decides_what_is_done() {
        let s = session(AgentKind::ClaudeCode);
        let sudo = at("/usr/bin/sudo", None, false);
        let a = args(&["sudo", "-S", "true"], true);
        assert!(denied(judge(Setting::Refused, &sudo, &a, Some(&s))));
        let told = judge(Setting::Told, &sudo, &a, Some(&s));
        assert_eq!((told.would, told.rule), (Verdict::Log, Some(elevate::RULE)));
        assert_eq!(judge(Setting::Off, &sudo, &a, Some(&s)), Decision::ALLOW);
    }

    /// An exec that is no tool is judged by its set-ID bits alone: refused
    /// when the file is not Apple's, let through when it is Apple's own, and
    /// a set-user-ID bit on a file the account owns itself is no change of
    /// who runs it.
    #[test]
    fn a_set_id_file_is_judged_by_its_bits_and_its_owner() {
        let s = session(AgentKind::Codex);
        let a = args(&["x"], true);
        let setuid = |mode, owner, caller, platform| Facts { mode, owner, caller, platform, ..at("/tmp/x", Some("com.example.x"), platform) };
        assert!(denied(judge(Setting::Refused, &setuid(0o4755, 0, 501, false), &a, Some(&s))), "root's set-user-ID file");
        assert!(denied(judge(Setting::Refused, &setuid(0o4755, 502, 501, false), &a, Some(&s))), "another account's");
        assert!(denied(judge(Setting::Refused, &setuid(0o2755, 501, 501, false), &a, Some(&s))), "a set-group-ID file the account owns");
        assert!(denied(judge(Setting::Refused, &setuid(0o2755, 0, 501, false), &a, Some(&s))), "root's set-group-ID file");
        assert!(denied(judge(Setting::Refused, &setuid(0o6755, 501, 501, false), &a, Some(&s))), "both bits, the group's kept");
        assert_eq!(judge(Setting::Refused, &setuid(0o4755, 501, 501, false), &a, Some(&s)), Decision::ALLOW, "its own account's set-user-ID file");
        assert_eq!(judge(Setting::Refused, &setuid(0o4755, 0, 0, false), &a, Some(&s)), Decision::ALLOW, "root running root's file");
        assert_eq!(judge(Setting::Refused, &setuid(0o755, 0, 501, false), &a, Some(&s)), Decision::ALLOW, "no bit");
        assert_eq!(judge(Setting::Refused, &setuid(0o4755, 0, 501, true), &a, Some(&s)), Decision::ALLOW, "Apple's own, ps and top among them");
        let ps = Facts { mode: 0o4555, ..at("/bin/ps", Some("com.apple.ps"), true) };
        assert_eq!(judge(Setting::Refused, &ps, &args(&["ps", "aux"], true), Some(&s)), Decision::ALLOW);
        let told = judge(Setting::Told, &setuid(0o4755, 0, 501, false), &a, Some(&s));
        assert_eq!((told.would, told.rule), (Verdict::Log, Some(elevate::RULE)));
    }

    /// A tool's own set-user-ID bit is never judged apart from its arguments:
    /// `sudo -k` is let through though sudo is set-user-ID root.
    #[test]
    fn a_tool_is_not_judged_by_its_own_set_id_bit() {
        let s = session(AgentKind::ClaudeCode);
        let sudo = Facts { mode: 0o4755, ..at("/usr/bin/sudo", Some("com.apple.sudo"), true) };
        assert_eq!(judge(Setting::Refused, &sudo, &args(&["sudo", "-k"], true), Some(&s)), Decision::ALLOW);
        assert_eq!(judge(Setting::Refused, &sudo, &args(&["sudo", "-l"], true), Some(&s)), Decision::ALLOW);
        assert!(denied(judge(Setting::Refused, &sudo, &args(&["sudo", "-k"], false), Some(&s))));
    }

    /// A set-ID copy of one of the tools, elsewhere, is the tool.
    #[test]
    fn a_copy_of_a_tool_is_the_tool() {
        let s = session(AgentKind::ClaudeCode);
        let copy = Facts { mode: 0o4755, ..at("/tmp/s", Some("com.apple.su"), true) };
        let d = judge(Setting::Refused, &copy, &args(&["s"], true), Some(&s));
        assert!(denied(d) && d.reason == Tool::Su.reason(), "{d:?}");
        let plain_copy = Facts { mode: 0o755, ..copy };
        let d = judge(Setting::Refused, &plain_copy, &args(&["s"], true), Some(&s));
        assert!(denied(d) && d.reason == Tool::Su.reason(), "a copy with no set-ID bit, known by its identifier: {d:?}");
        let claim = Facts { platform: false, mode: 0o755, ..copy };
        assert_eq!(judge(Setting::Refused, &claim, &args(&["s"], true), Some(&s)), Decision::ALLOW, "an ad hoc claim of the identifier, with no bit");
    }

    /// What a refused run's record keeps, whatever the arguments held.
    #[test]
    fn the_record_keeps_no_argument_value() {
        let secret = "sk-live-4f9a";
        let sudo = at("/usr/bin/sudo", None, false);
        let kept = record_args(&sudo, &args(&["sudo", "-u", secret, "-p", secret, "printf", secret], true));
        assert!(kept.iter().all(|k| !k.contains(secret)), "{kept:?}");
        assert_eq!(elevate::detail_of(&kept).as_deref(), Some("sudo with options pu, five to sixteen arguments"));
        let cut = record_args(&sudo, &args(&["sudo", "-u", secret], false));
        assert_eq!(elevate::detail_of(&cut).as_deref(), Some("sudo with options u, not read whole arguments"));
        let su = at("/usr/bin/su", None, false);
        let kept = record_args(&su, &args(&["su", "-m", secret], true));
        assert!(kept.iter().all(|k| !k.contains(secret)), "{kept:?}");
        let setuid = Facts { mode: 0o4755, ..at("/tmp/x", None, false) };
        assert_eq!(record_args(&setuid, &args(&["x", secret], true)), ["setid".to_owned()]);
    }

    const ALL_KINDS: [AgentKind; 17] = [
        AgentKind::ClaudeCode,
        AgentKind::Codex,
        AgentKind::InstallScript,
        AgentKind::SelfTest,
        AgentKind::BuildScript,
        AgentKind::GeminiCli,
        AgentKind::CopilotCli,
        AgentKind::OpenCode,
        AgentKind::CursorAgent,
        AgentKind::Aider,
        AgentKind::KiroCli,
        AgentKind::Cline,
        AgentKind::OpenClaw,
        AgentKind::CiStep,
        AgentKind::Remote,
        AgentKind::Content,
        AgentKind::Exposed,
    ];

    /// Every combination of the three foothold switches.
    fn every_switch() -> Vec<Switches> {
        let all = [Setting::Off, Setting::Told, Setting::Refused];
        all.into_iter().flat_map(|remote| all.into_iter().flat_map(move |content| all.into_iter().map(move |exposed| Switches { remote, content, exposed }))).collect()
    }

    /// The programs a held exec can be, each with whether R-042 judges it: the
    /// five tools, sudo's forms that only read what it keeps, a set-ID file
    /// that is not Apple's and one that is, and an ordinary program.
    fn programs() -> Vec<(Facts<'static>, Args, bool)> {
        let sudo = at("/usr/bin/sudo", Some("com.apple.sudo"), true);
        let set_id = |path, id, platform, mode| (Facts { mode, ..at(path, id, platform) }, args(&["x"], true), mode & 0o4000 != 0 && !platform);
        vec![
            (sudo, args(&["sudo", "-n", "true"], true), true),
            (sudo, args(&["sudo", "-s"], true), true),
            (sudo, args(&["sudo", "-k", "true"], false), true),
            (sudo, args(&["sudo", "-k"], true), false),
            (sudo, args(&["sudo", "-l"], true), false),
            (at("/usr/bin/su", Some("com.apple.su"), true), args(&["su"], true), true),
            (at("/usr/bin/login", Some("com.apple.login"), true), args(&["login"], true), true),
            (at("/usr/libexec/authopen", Some("com.apple.authopen"), true), args(&["authopen"], true), true),
            (at("/usr/libexec/security_authtrampoline", Some("com.apple.security_authtrampoline"), true), args(&["security_authtrampoline"], true), true),
            set_id("/Users/e2/work/helper", None, false, 0o4755),
            set_id("/Users/e2/work/helper", Some("com.example.helper"), false, 0o6755),
            set_id("/bin/ps", Some("com.apple.ps"), true, 0o4555),
            set_id("/bin/ls", Some("com.apple.ls"), true, 0o755),
            set_id("/Users/e2/work/tool", None, false, 0o755),
        ]
    }

    /// The late judgement over every kind of session, every setting of the
    /// rule, every combination of the foothold switches, every asker and every
    /// program, against a model written apart from it: a program R-042 judges
    /// is refused only with the rule refused, and then never to an asker shown
    /// outside every session, always to one not placed, and to one in a
    /// session unless it is a remote login whose switch is told; and the asker
    /// is asked about only when it matters.
    #[test]
    fn a_held_run_is_refused_as_the_setting_the_kind_and_the_asker_say() {
        let mut refused_some = 0;
        for (f, a, judged) in programs() {
            for setting in [Setting::Off, Setting::Told, Setting::Refused] {
                for switches in every_switch() {
                    let askers = ALL_KINDS.map(in_session).into_iter().chain([Asker::Outside, Asker::Unplaced]);
                    for asker in askers {
                        let asked = std::cell::Cell::new(0);
                        let got = refused_late(setting, &switches, &f, &a, &|| {
                            asked.set(asked.get() + 1);
                            asker.clone()
                        });
                        let want = setting == Setting::Refused
                            && judged
                            && match &asker {
                                Asker::Outside => false,
                                Asker::Unplaced => true,
                                Asker::Session(tag) => !(tag.kind == AgentKind::Remote && switches.remote == Setting::Told),
                            };
                        assert_eq!(got, want, "{} {:?} {setting:?} {switches:?} {asker:?}", f.path, a.kept);
                        assert_eq!(asked.get(), usize::from(setting == Setting::Refused && judged), "{} {setting:?}: the asker is asked only for a refusal in doubt", f.path);
                        refused_some += usize::from(got);
                    }
                }
            }
        }
        assert!(refused_some > 1_000, "{refused_some}: too little was refused to show the rule");
    }

    /// An asker shown outside every session, the developer in Terminal or a job
    /// of root's launchd, is never refused, whatever the program, its
    /// arguments, read whole or not, the rule's setting and the switches.
    #[test]
    fn a_held_run_is_never_refused_to_an_asker_shown_outside_every_session() {
        let hostile = args(&["sudo", "-s"], false);
        let long = Args { kept: std::iter::once("sudo".to_owned()).chain((0..100_000).map(|_| "-n".to_owned())).collect(), whole: false };
        let started = std::time::Instant::now();
        for (f, a, _) in programs().into_iter().chain([(at("/usr/bin/sudo", None, false), hostile, true), (at("/usr/bin/sudo", None, false), long, true)]) {
            for setting in [Setting::Off, Setting::Told, Setting::Refused] {
                for switches in every_switch() {
                    assert!(!refused_late(setting, &switches, &f, &a, &|| Asker::Outside), "{} {:?} {setting:?} {switches:?}", f.path, a.kept);
                }
            }
        }
        assert!(started.elapsed() < std::time::Duration::from_millis(500), "{:?}", started.elapsed());
    }

    /// The late judgement shapes a refusal as the normal path's does: a remote
    /// login told is let through, refused it is refused, every other kind is
    /// refused whatever the switches say, and an asker not placed is refused
    /// with the rule refused, `sudo`'s forms that only read excepted.
    #[test]
    fn a_held_run_is_told_only_to_a_remote_login_whose_switch_is_told() {
        let sudo = at("/usr/bin/sudo", Some("com.apple.sudo"), true);
        let run = args(&["sudo", "true"], true);
        let late = |switches: Switches, asker: Asker| refused_late(Setting::Refused, &switches, &sudo, &run, &|| asker.clone());
        let told = Switches { remote: Setting::Told, content: Setting::Told, exposed: Setting::Told };
        assert!(!late(told, in_session(AgentKind::Remote)), "a login's, told");
        assert!(late(Switches { remote: Setting::Refused, ..told }, in_session(AgentKind::Remote)), "a login's, refused");
        for kind in ALL_KINDS.into_iter().filter(|k| *k != AgentKind::Remote) {
            assert!(late(told, in_session(kind)), "{kind:?}");
        }
        assert!(late(told, Asker::Unplaced), "not placed");
        assert!(!late(told, Asker::Outside), "outside");
        let reads = args(&["sudo", "-k"], true);
        assert!(!refused_late(Setting::Refused, &told, &sudo, &reads, &|| Asker::Unplaced), "a form that only reduces what sudo keeps is no refusal");
    }
}
