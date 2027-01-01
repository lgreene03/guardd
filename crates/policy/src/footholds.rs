//! The roots for code from outside, each behind a switch in `guardd`'s
//! configuration, off by default: the program a remote login runs, what
//! a content handler the configuration names starts that is not its own
//! code, and what a process the listing found listening beyond loopback
//! starts. With every switch off no session of these kinds exists and nothing
//! here changes a decision.
//!
//! A switch turned on is `told` or `refused`. Told is the one to start with until
//! false refusals are measured: each refusal a rule would make in such a session is
//! let through and told instead, recorded under its rule, but for those of
//! [`ALWAYS_REFUSED`]: R-008's, since no such session has reason to stop or change
//! Guard, root inside it included, and those whose refusal keeps code from running
//! outside every session or a session from becoming root (R-013, R-016, R-017, R-018,
//! R-033, R-038, R-042), since a told session that could leave the boundary would
//! leave whatever it did there unjudged; a remote login's session alone is told R-042
//! as it is told the rest ([`TOLD_IN_REMOTE`]). Refused applies every rule as it is
//! applied to any session.

use model::{AgentKind, AgentTag, Verdict};

use crate::{Decision, Platform};

/// One kind's switch, from the least strict, off, to the most, refused.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Setting {
    /// No session of the kind starts. The default.
    #[default]
    Off,
    /// Its sessions start, and every refusal but those of
    /// [`ALWAYS_REFUSED`] is told instead.
    Told,
    /// Its sessions start, and are refused as any session is.
    Refused,
}

impl Setting {
    /// A setting as the configuration names it.
    pub fn parse(s: &str) -> Option<Setting> {
        match s {
            "off" => Some(Setting::Off),
            "told" => Some(Setting::Told),
            "refused" => Some(Setting::Refused),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Setting::Off => "off",
            Setting::Told => "told",
            Setting::Refused => "refused",
        }
    }

    /// Whether its sessions start.
    pub fn on(self) -> bool {
        self != Setting::Off
    }
}

/// Every kind's switch, as `guardd`'s configuration sets them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Switches {
    /// Remote logins: what `sshd-session` starts for whoever logged in.
    pub remote: Setting,
    /// Content handlers' children: what a handler the configuration names
    /// starts that is not its own code.
    pub content: Setting,
    /// Exposed listeners' children: what a process the listing found
    /// listening beyond loopback starts.
    pub exposed: Setting,
}

/// The rules no setting tells, each a refusal in a told session as in any
/// session: those whose refusal keeps code from running outside every
/// session, at once or later, where nothing would judge it. Told is for what
/// stays inside the session, reads and the like, whose cost can be
/// measured; a told session that could leave through one of these would not
/// be a boundary at all.
///
/// - R-008, Guard itself: stopped or changed, Guard judges nothing more.
/// - R-013, files that run code later: a startup item, login item, cron or
///   `at` spool, shell profile, hook or settings file runs its code later
///   in the developer's own processes, and a mount over such a place plants
///   them all at once. A change to an installed application is told
///   ([`crate::bundles`]).
/// - R-016, a multiplexer server the session did not start: it runs what it
///   is sent in the developer's terminal.
/// - R-017, scheduled jobs: launchd, cron or `at` runs the job, as root
///   where the session is.
/// - R-018, another application asked to act: what it runs has launchd or
///   the application as its parent. In these kinds it is a refusal, not a
///   notice (`model::Profile::asking_refused`), but for an `open` that only
///   connects to another machine, which runs nothing outside the session.
/// - R-033, another process's memory or control: a session that holds its
///   task port or attaches to it runs code in a program nothing judges.
/// - R-042, becoming root: a session that runs `sudo`, `su` or a set-ID
///   program of its own as root is no longer contained, as on Linux with
///   R-027. A remote login's session is the one exception
///   ([`TOLD_IN_REMOTE`]).
/// - R-038, a file named like Guard's command in a folder on the PATH: it
///   would run in place of Guard's own, outside every session.
pub const ALWAYS_REFUSED: [&str; 8] = [
    crate::tamper::RULE,
    crate::persist::RULE,
    crate::outside::TERMINAL_RULE,
    crate::outside::LAUNCHD_RULE,
    crate::outside::OTHER_APP_RULE,
    crate::reach::RULE,
    crate::elevate::RULE,
    crate::lookalike::RULE,
];

/// The rules of [`ALWAYS_REFUSED`] that a remote login's session follows its
/// own switch for, as it does every rule outside the list: told with the
/// switch told, refused with it refused. A login to the Mac is how the
/// developer reaches a machine with no screen, so refusing it `sudo` by
/// default would lock the developer out of their own work; the sessions an
/// agent, a script, a content handler or a listener start keep the refusal.
pub const TOLD_IN_REMOTE: [&str; 1] = [crate::elevate::RULE];

/// R-028, a session's sign-in to this machine's own SSH server, which
/// Guard's BPF programs refuse on Linux (`linux-client`'s
/// `outside/tell.rs` names it so).
pub const SIGN_IN_RULE: &str = "R-028";

/// On Linux, two more: R-027, since a session that reaches root is no
/// longer contained there, and R-028, since a sign-in to this machine
/// starts a shell outside every session. R-033 is not in this list: on
/// Linux it is judged by Guard's BPF programs alone, which do not read the
/// session's kind, so a dumping signal or an attach is refused or told alike
/// in every kind of session, by the setting `guardd-linux` is given
/// (`--signals`, `--attach`), and told in the exposed, content and remote
/// kinds' sessions too where that setting is told.
pub const ALWAYS_REFUSED_ON_LINUX: [&str; 8] = [
    crate::tamper::RULE,
    crate::persist::RULE,
    crate::outside::TERMINAL_RULE,
    crate::outside::LAUNCHD_RULE,
    crate::outside::OTHER_APP_RULE,
    crate::privilege::RULE,
    SIGN_IN_RULE,
    crate::lookalike::RULE,
];

impl Switches {
    /// Every switch off, as `guardd` starts unless its configuration says
    /// otherwise.
    pub const OFF: Switches = Switches { remote: Setting::Off, content: Setting::Off, exposed: Setting::Off };

    /// The setting of the switch for sessions of `kind`; off for every
    /// kind that has none.
    pub fn setting(&self, kind: AgentKind) -> Setting {
        match kind {
            AgentKind::Remote => self.remote,
            AgentKind::Content => self.content,
            AgentKind::Exposed => self.exposed,
            _ => Setting::Off,
        }
    }

    /// Whether any switch is on.
    pub fn any(&self) -> bool {
        self.remote.on() || self.content.on() || self.exposed.on()
    }

    /// The decision `d`, made for a process in `agent`'s session, as that
    /// session's kind is set: in a session of a kind set to told, a
    /// refusal is recorded under its rule and let through, told, but for
    /// those of [`ALWAYS_REFUSED`]. Every other decision is as it was, and
    /// so is every decision outside such a session.
    pub fn shape(&self, d: Decision, agent: Option<&AgentTag>) -> Decision {
        self.shape_on(Platform::MacOs, d, agent)
    }

    /// [`Switches::shape`] on `platform`, whose rules no setting tells are
    /// [`ALWAYS_REFUSED`] on macOS and [`ALWAYS_REFUSED_ON_LINUX`] on
    /// Linux, but for [`TOLD_IN_REMOTE`] in a remote login's session.
    pub fn shape_on(&self, platform: Platform, d: Decision, agent: Option<&AgentTag>) -> Decision {
        let always: &[&str] = match platform {
            Platform::MacOs => &ALWAYS_REFUSED,
            Platform::Linux => &ALWAYS_REFUSED_ON_LINUX,
        };
        let kept = |rule: Option<&str>, kind: AgentKind| {
            rule.is_some_and(|r| always.contains(&r) && !(kind == AgentKind::Remote && TOLD_IN_REMOTE.contains(&r)))
        };
        match agent {
            // The rule's own reason is kept, so a told decision still says
            // why its rule fired; no record carries a reason, and a told
            // one is known by its outcome, told under a rule not in
            // `ALWAYS_REFUSED`, in a session of a kind set to told.
            Some(t) if self.setting(t.kind) == Setting::Told && d.would == Verdict::Deny && !kept(d.rule, t.kind) => Decision {
                would: Verdict::Log,
                ..d
            },
            _ => d,
        }
    }
}

#[cfg(test)]
mod tests {
    use model::ProcessToken;

    use super::*;

    fn tag(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "300.2".into(), root_token: ProcessToken::for_test(300, 2), outer: None }
    }

    fn denied(rule: &'static str) -> Decision {
        Decision { would: Verdict::Deny, rule: Some(rule), reason: "a rule's refusal" }
    }

    /// Off by default, and while off no decision changes, for any session.
    #[test]
    fn every_switch_is_off_by_default_and_then_changes_nothing() {
        assert_eq!(Switches::default(), Switches::OFF);
        assert!(!Switches::OFF.any());
        let decisions = [denied("R-001"), denied("R-008"), Decision::ALLOW, Decision { would: Verdict::Log, rule: Some("R-013"), reason: "told" }];
        for kind in [AgentKind::Remote, AgentKind::Content, AgentKind::Exposed, AgentKind::ClaudeCode, AgentKind::InstallScript] {
            for d in decisions {
                assert_eq!(Switches::OFF.shape(d, Some(&tag(kind))), d, "{kind:?}");
                assert_eq!(Switches::OFF.shape(d, None), d);
            }
        }
    }

    /// Told: a refusal in a remote login's session is let through and told
    /// under its rule, but R-008's stays a refusal; nothing else changes,
    /// nor does any decision for another kind of session or for none.
    #[test]
    fn told_tells_a_refusal_but_r008s_and_only_in_its_own_kind() {
        for (kind, s) in [
            (AgentKind::Remote, Switches { remote: Setting::Told, ..Switches::OFF }),
            (AgentKind::Content, Switches { content: Setting::Told, ..Switches::OFF }),
            (AgentKind::Exposed, Switches { exposed: Setting::Told, ..Switches::OFF }),
        ] {
            let mine = tag(kind);
            for rule in ["R-001", "R-002", "R-007", "R-012", "R-014", "R-021", "R-022"] {
                let d = s.shape(denied(rule), Some(&mine));
                // The rule's own reason is kept.
                assert_eq!((d.would, d.rule, d.reason), (Verdict::Log, Some(rule), "a rule's refusal"), "{kind:?} {rule}");
            }
            assert_eq!(s.shape(denied("R-008"), Some(&mine)), denied("R-008"));
            assert_eq!(s.shape(Decision::ALLOW, Some(&mine)), Decision::ALLOW);
            for other in [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::SelfTest, AgentKind::Remote, AgentKind::Content, AgentKind::Exposed] {
                if other != kind {
                    assert_eq!(s.shape(denied("R-001"), Some(&tag(other))), denied("R-001"), "{kind:?} switch, {other:?} session");
                }
            }
            assert_eq!(s.shape(denied("R-001"), None), denied("R-001"));
        }
    }

    /// Told never lets a session leave the boundary. The rules whose refusal
    /// stops code from running outside every session, later or at once, stay
    /// refusals in every setting, as R-008's does: R-013's files and mounts
    /// that run code later, R-016's multiplexer servers, R-017's scheduled
    /// jobs, R-018's other applications, R-033's other processes' memory and
    /// control, R-042's way to root and R-038's file named like Guard's command
    /// on the PATH. The list is pinned, so a rule joins or leaves it only by a
    /// change here. A remote login's session is told R-042 and nothing else of
    /// the list, and no other kind is told any of it.
    #[test]
    fn told_never_lets_a_session_start_code_outside_every_session() {
        assert_eq!(ALWAYS_REFUSED, ["R-008", "R-013", "R-016", "R-017", "R-018", "R-033", "R-042", "R-038"]);
        assert_eq!(TOLD_IN_REMOTE, ["R-042"]);
        for (kind, s) in [
            (AgentKind::Remote, Switches { remote: Setting::Told, ..Switches::OFF }),
            (AgentKind::Content, Switches { content: Setting::Told, ..Switches::OFF }),
            (AgentKind::Exposed, Switches { exposed: Setting::Told, ..Switches::OFF }),
        ] {
            for rule in ALWAYS_REFUSED.into_iter().filter(|r| kind != AgentKind::Remote || !TOLD_IN_REMOTE.contains(r)) {
                assert_eq!(s.shape(denied(rule), Some(&tag(kind))), denied(rule), "{kind:?} {rule}");
            }
        }
    }

    /// Every kind of session there is, with a match that names each, so a
    /// kind added to the model stops this file compiling until it is judged
    /// here.
    fn every_kind() -> [AgentKind; 17] {
        use AgentKind::*;
        let all = [ClaudeCode, Codex, InstallScript, SelfTest, BuildScript, GeminiCli, CopilotCli, OpenCode, CursorAgent, Aider, KiroCli, Cline, OpenClaw, CiStep, Remote, Content, Exposed];
        for kind in all {
            match kind {
                ClaudeCode | Codex | InstallScript | SelfTest | BuildScript | GeminiCli | CopilotCli | OpenCode | CursorAgent | Aider | KiroCli | Cline | OpenClaw | CiStep | Remote | Content | Exposed => {}
            }
        }
        all
    }

    /// Every combination of the three switches.
    fn every_switch() -> Vec<Switches> {
        let all = [Setting::Off, Setting::Told, Setting::Refused];
        all.into_iter().flat_map(|remote| all.into_iter().flat_map(move |content| all.into_iter().map(move |exposed| Switches { remote, content, exposed }))).collect()
    }

    /// R-042 in a remote login's session follows the remote switch: told
    /// with it told, under its rule and with its reason, and refused with it
    /// refused, the setting the kind is given by hand or by the installer.
    #[test]
    fn a_remote_logins_root_follows_its_switch() {
        let mine = tag(AgentKind::Remote);
        let told = Switches { remote: Setting::Told, ..Switches::OFF }.shape(denied("R-042"), Some(&mine));
        assert_eq!((told.would, told.rule, told.reason), (Verdict::Log, Some("R-042"), "a rule's refusal"));
        let refused = Switches { remote: Setting::Refused, ..Switches::OFF };
        assert_eq!(refused.shape(denied("R-042"), Some(&mine)), denied("R-042"));
        for other in ["R-008", "R-013", "R-016", "R-017", "R-018", "R-033", "R-038"] {
            let s = Switches { remote: Setting::Told, ..Switches::OFF };
            assert_eq!(s.shape(denied(other), Some(&mine)), denied(other), "{other} stays a refusal in a login's session");
        }
        let s = Switches { remote: Setting::Told, ..Switches::OFF };
        assert_eq!(s.shape(Decision::ALLOW, Some(&mine)), Decision::ALLOW);
        assert_eq!(s.shape(denied("R-042"), None), denied("R-042"), "outside every session nothing is shaped");
    }

    /// An agent's, a script's, a content handler's or a listener's session
    /// is refused R-042 in every setting of every switch, told ones included.
    #[test]
    fn every_other_kind_stays_refused_root_whatever_is_set() {
        for kind in every_kind().into_iter().filter(|k| *k != AgentKind::Remote) {
            for s in every_switch() {
                assert_eq!(s.shape(denied("R-042"), Some(&tag(kind))), denied("R-042"), "{kind:?} {s:?}");
            }
        }
    }

    /// Over every kind, every combination of the switches, both platforms and
    /// every rule that matters, a refusal is told exactly where the kind's
    /// own switch is told and the rule is outside the list its platform
    /// keeps refused, or is R-042 in a remote login's session.
    #[test]
    fn a_refusal_is_told_exactly_where_the_kinds_switch_and_the_list_say() {
        let rules = ["R-001", "R-008", "R-013", "R-016", "R-017", "R-018", "R-027", "R-028", "R-033", "R-038", "R-042", "R-043"];
        for platform in [Platform::MacOs, Platform::Linux] {
            let always: &[&str] = match platform {
                Platform::MacOs => &["R-008", "R-013", "R-016", "R-017", "R-018", "R-033", "R-042", "R-038"],
                Platform::Linux => &["R-008", "R-013", "R-016", "R-017", "R-018", "R-027", "R-028", "R-038"],
            };
            for kind in every_kind() {
                for s in every_switch() {
                    let own = match kind {
                        AgentKind::Remote => s.remote,
                        AgentKind::Content => s.content,
                        AgentKind::Exposed => s.exposed,
                        _ => Setting::Off,
                    };
                    for rule in rules {
                        let told = own == Setting::Told && (!always.contains(&rule) || (kind == AgentKind::Remote && rule == "R-042"));
                        let d = s.shape_on(platform, denied(rule), Some(&tag(kind)));
                        let want = if told { Verdict::Log } else { Verdict::Deny };
                        assert_eq!((d.would, d.rule), (want, Some(rule)), "{platform:?} {kind:?} {s:?} {rule}");
                        assert_eq!(s.shape_on(platform, denied(rule), None), denied(rule), "outside every session: {platform:?} {s:?} {rule}");
                    }
                }
            }
        }
    }

    /// On Linux told keeps two more refusals in every setting, as
    /// decided: R-027's, since a session that reaches root is not
    /// contained there, and R-028's, since a sign-in to this machine
    /// starts a shell outside every session. The rest are told, as on
    /// the Mac, whose list is unchanged, but for R-033, which Guard's BPF
    /// programs judge on Linux without reading the session's kind: it is not
    /// on the Linux list, so a decision under it is told in a told kind, as
    /// the setting of `--signals` and `--attach` says it is.
    #[test]
    fn on_linux_told_keeps_r027_and_r028_refused_too() {
        assert_eq!(ALWAYS_REFUSED_ON_LINUX, ["R-008", "R-013", "R-016", "R-017", "R-018", "R-027", "R-028", "R-038"]);
        assert!(!ALWAYS_REFUSED_ON_LINUX.contains(&crate::reach::RULE) && ALWAYS_REFUSED.contains(&crate::reach::RULE), "R-033 is the Mac's alone");
        assert!(!ALWAYS_REFUSED_ON_LINUX.contains(&crate::elevate::RULE) && ALWAYS_REFUSED.contains(&crate::elevate::RULE), "R-042 is the Mac's alone, as R-027 is Linux's");
        assert!(ALWAYS_REFUSED.contains(&crate::lookalike::RULE) && ALWAYS_REFUSED_ON_LINUX.contains(&crate::lookalike::RULE), "R-038 is on both lists");
        let s = Switches { remote: Setting::Told, ..Switches::OFF };
        let mine = tag(AgentKind::Remote);
        for rule in ALWAYS_REFUSED_ON_LINUX {
            assert_eq!(s.shape_on(Platform::Linux, denied(rule), Some(&mine)), denied(rule), "{rule}");
        }
        for rule in ["R-001", "R-002", "R-007", "R-012", "R-022", "R-026", "R-029", "R-033"] {
            assert_eq!(s.shape_on(Platform::Linux, denied(rule), Some(&mine)).would, Verdict::Log, "{rule}");
        }
        // The Mac's shape is the Mac's list, R-027 and R-028 told there.
        assert_eq!(s.shape(denied("R-027"), Some(&mine)).would, Verdict::Log);
        assert_eq!(s.shape_on(Platform::MacOs, denied("R-028"), Some(&mine)).would, Verdict::Log);
        // Off, or another kind's session, or none: nothing changes.
        for d in [denied("R-001"), denied("R-027")] {
            assert_eq!(Switches::OFF.shape_on(Platform::Linux, d, Some(&mine)), d);
            assert_eq!(s.shape_on(Platform::Linux, d, Some(&tag(AgentKind::ClaudeCode))), d);
            assert_eq!(s.shape_on(Platform::Linux, d, None), d);
        }
    }

    /// R-035, R-036 and R-037 are not among those no setting tells, so a told
    /// session's refusal under one is let through and told, as for any rule
    /// outside the list.
    #[test]
    fn the_rules_for_what_a_session_watches_are_told_in_a_told_session() {
        let s = Switches { remote: Setting::Told, content: Setting::Told, exposed: Setting::Told };
        for rule in [crate::input::RULE, crate::settings::RULE, crate::volume::RULE] {
            assert!(!ALWAYS_REFUSED.contains(&rule) && !ALWAYS_REFUSED_ON_LINUX.contains(&rule), "{rule}");
            for kind in [AgentKind::Remote, AgentKind::Content, AgentKind::Exposed] {
                let d = s.shape(denied(rule), Some(&tag(kind)));
                assert_eq!((d.would, d.rule), (Verdict::Log, Some(rule)), "{kind:?} {rule}");
            }
            assert_eq!(s.shape(denied(rule), Some(&tag(AgentKind::InstallScript))), denied(rule), "a script's session is not set to told");
        }
    }

    /// Refused: every decision as for any session.
    #[test]
    fn refused_changes_nothing() {
        let s = Switches { remote: Setting::Refused, content: Setting::Refused, exposed: Setting::Refused };
        assert!(s.any());
        for kind in [AgentKind::Remote, AgentKind::Content, AgentKind::Exposed] {
            assert_eq!(s.shape(denied("R-001"), Some(&tag(kind))), denied("R-001"));
        }
    }

    #[test]
    fn a_setting_is_named_as_the_configuration_names_it() {
        for s in [Setting::Off, Setting::Told, Setting::Refused] {
            assert_eq!(Setting::parse(s.name()), Some(s));
        }
        assert_eq!(Setting::parse("on"), None);
        assert!(!Setting::Off.on() && Setting::Told.on() && Setting::Refused.on());
        assert!(Setting::Off < Setting::Told && Setting::Told < Setting::Refused, "ordered by how strict");
    }
}
