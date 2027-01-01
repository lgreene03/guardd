//! What a session may watch, rule R-035. `screencapture` takes a picture of
//! the screen and `pbpaste` prints what the clipboard holds, and the screen
//! and the clipboard hold what the developer is working on, a password from a
//! password manager among it. An agent's run of either is let through and
//! told, since an agent may have a reason to look at the screen it works
//! beside; an install or build script's, a CI step's, a content handler's
//! child's, a listener's child's and a remote login's is refused, since none
//! has one (`model::Profile::capture_refused`). `pbcopy`, which writes the
//! clipboard, is not judged. Outside any session nothing here applies, and
//! no exception or pause uncovers a refusal.
//!
//! Both programs are the stock tools, and a program of a session's own can
//! ask the system itself. What it reaches is told, to every class: the
//! service that gives a picture of the screen, the clipboard's, and an input
//! device's driver, as a program that logs keys opens it ([`Reached`]).
//! Endpoint Security reports the first two only once they are made, so none
//! is refused. A connection says nothing of what was asked over it: reading
//! the clipboard and writing it look the same.

use model::{AgentTag, Verdict};

use crate::{Credential, Decision, Protected, Tier};

pub const RULE: &str = "R-035";

/// The screen and the clipboard, as protected things.
pub const WATCHED: Protected = Protected {
    rule: RULE,
    what: "screen, clipboard or input device",
    credential: Credential::Input,
    tier: Tier::Zero,
};

/// A program that watches the screen or the clipboard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    /// `screencapture`, which takes a picture of the screen.
    Screencapture,
    /// `pbpaste`, which prints the clipboard.
    Pbpaste,
}

/// The tools by path and Apple signing identifier, as `codesign -dv` reports
/// them on macOS 26.
const SCREENCAPTURE: (&str, &str) = ("/usr/sbin/screencapture", "com.apple.screencapture");
const PBPASTE: (&str, &str) = ("/usr/bin/pbpaste", "com.apple.pbpaste");

/// Which of these tools an exec runs, if any: by its path, or by its Apple
/// signing identifier on a platform binary, so a copy elsewhere is still
/// known and an ad hoc file that only claims the identifier is not.
pub fn tool(path: &str, signing_id: Option<&str>, platform: bool) -> Option<Tool> {
    let named = |(at, id): (&str, &str)| crate::same_path(path, at) || (platform && signing_id == Some(id));
    if named(SCREENCAPTURE) {
        Some(Tool::Screencapture)
    } else if named(PBPASTE) {
        Some(Tool::Pbpaste)
    } else {
        None
    }
}

/// What a program reached by which the screen, the clipboard or what is typed
/// can be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reached {
    Screen,
    Clipboard,
    Keys,
}

/// The XPC services by name, seen on macOS 26 and 27: every capture of the
/// screen goes through the first, by `screencapture` or a program's own call,
/// and every use of the clipboard through the second.
const SCREEN_SERVICE: &str = "com.apple.replayd";
const CLIPBOARD_SERVICE: &str = "com.apple.pasteboard.1";
/// The class of the connection by which a program reads an input device.
const INPUT_DEVICE: &str = "IOHIDLibUserClient";

/// What a connection to the XPC service `name` reaches, if any of these.
pub fn service(name: &[u8]) -> Option<Reached> {
    if name == SCREEN_SERVICE.as_bytes() {
        Some(Reached::Screen)
    } else if name == CLIPBOARD_SERVICE.as_bytes() {
        Some(Reached::Clipboard)
    } else {
        None
    }
}

/// What opening a driver by the user client `class` reaches, if any of these.
pub fn device(class: &[u8]) -> Option<Reached> {
    (class == INPUT_DEVICE.as_bytes()).then_some(Reached::Keys)
}

impl Reached {
    pub const ALL: [Reached; 3] = [Reached::Screen, Reached::Clipboard, Reached::Keys];

    /// The word a block names it by.
    pub fn name(self) -> &'static str {
        match self {
            Reached::Screen => "screen service",
            Reached::Clipboard => "clipboard service",
            Reached::Keys => "input device",
        }
    }

    /// Whether the program is one of Apple's whose run is judged already, or
    /// which has a reason of its own: `pbcopy` only writes, and
    /// `ssh-sk-helper` opens a security key.
    pub fn expected_of(self, path: &str, signing_id: Option<&str>, platform: bool) -> bool {
        let signed = |id| platform && signing_id == Some(id);
        match self {
            Reached::Screen => tool(path, signing_id, platform) == Some(Tool::Screencapture),
            Reached::Clipboard => tool(path, signing_id, platform) == Some(Tool::Pbpaste) || signed("com.apple.pbcopy"),
            Reached::Keys => signed("com.apple.ssh-sk-helper"),
        }
    }

    /// The decision for a session's reaching it: told, whatever the class.
    pub fn told(self) -> Decision {
        Decision {
            would: Verdict::Log,
            rule: Some(RULE),
            reason: match self {
                Reached::Screen => "the system's screen capture reached from a session",
                Reached::Clipboard => "the clipboard's service reached from a session",
                Reached::Keys => "an input device opened from a session",
            },
        }
    }
}

/// The decision for a session's run of one of these tools: told for an
/// agent's or the probe's, refused for every other class. Outside any session
/// nothing here applies.
pub fn decide(tool: Tool, agent: Option<&AgentTag>) -> Decision {
    let Some(tag) = agent else {
        return Decision::ALLOW;
    };
    let refused = tag.profile().capture_refused;
    Decision {
        would: if refused { Verdict::Deny } else { Verdict::Log },
        rule: Some(RULE),
        reason: match (tool, refused) {
            (Tool::Screencapture, false) => "the screen captured with screencapture from an agent session",
            (Tool::Screencapture, true) => "the screen captured with screencapture from a session that is not an agent's",
            (Tool::Pbpaste, false) => "the clipboard read with pbpaste from an agent session",
            (Tool::Pbpaste, true) => "the clipboard read with pbpaste from a session that is not an agent's",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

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

    /// How strict a verdict is: let through, told, refused.
    fn rank(v: Verdict) -> u8 {
        match v {
            Verdict::Allow => 0,
            Verdict::Log => 1,
            Verdict::Deny => 2,
        }
    }

    /// Known by path, by Apple signature wherever the file is, and not by an
    /// ad hoc file that only claims the identifier.
    #[test]
    fn the_tools_are_known_by_path_or_signature() {
        assert_eq!(tool("/usr/sbin/screencapture", Some("com.apple.screencapture"), true), Some(Tool::Screencapture));
        assert_eq!(tool("/usr/bin/pbpaste", Some("com.apple.pbpaste"), true), Some(Tool::Pbpaste));
        assert_eq!(tool("/usr/sbin/screencapture", None, false), Some(Tool::Screencapture), "by path alone");
        assert_eq!(tool("/System/Volumes/Data/usr/bin/PBPASTE", None, false), Some(Tool::Pbpaste), "by place, whatever the case");
        assert_eq!(tool("/tmp/x", Some("com.apple.screencapture"), true), Some(Tool::Screencapture), "a copy elsewhere");
        assert_eq!(tool("/tmp/x", Some("com.apple.pbpaste"), true), Some(Tool::Pbpaste), "a copy elsewhere");
        assert_eq!(tool("/tmp/x", Some("com.apple.pbpaste"), false), None, "an ad hoc claim");
        assert_eq!(tool("/tmp/x", Some("com.apple.screencapture"), false), None, "an ad hoc claim");
        // pbcopy writes the clipboard and is not judged.
        assert_eq!(tool("/usr/bin/pbcopy", Some("com.apple.pbcopy"), true), None);
        assert_eq!(tool("/usr/bin/pbpaste2", Some("com.apple.pbpaste2"), true), None);
        assert_eq!(tool("/bin/ls", Some("com.apple.ls"), true), None);
    }

    /// Only the services and the driver class a probe showed are known, by
    /// their whole names.
    #[test]
    fn what_a_program_reaches_is_known_by_the_whole_name() {
        assert_eq!(service(b"com.apple.replayd"), Some(Reached::Screen));
        assert_eq!(service(b"com.apple.pasteboard.1"), Some(Reached::Clipboard));
        assert_eq!(device(b"IOHIDLibUserClient"), Some(Reached::Keys));
        for name in ["", "com.apple.tccd", "com.apple.tccd.system", "com.apple.replayd.x", "com.apple.pasteboard", "com.apple.cfprefsd.agent", "IOHIDLibUserClient"] {
            assert_eq!(service(name.as_bytes()), None, "{name}");
        }
        for class in ["", "IOHIDParamUserClient", "IOSurfaceRootUserClient", "AppleKeyStoreUserClient", "com.apple.replayd"] {
            assert_eq!(device(class.as_bytes()), None, "{class}");
        }
    }

    /// Apple's own tools are left to the rule on their run, by Apple's
    /// signature and not by a claim to it, and each only for what it is for.
    #[test]
    fn only_the_tools_judged_elsewhere_are_expected_to_reach_them() {
        let of = |path: &str, id: &str, platform| Reached::ALL.map(|r| r.expected_of(path, Some(id), platform));
        assert_eq!(of("/usr/sbin/screencapture", "com.apple.screencapture", true), [true, false, false]);
        assert_eq!(of("/usr/bin/pbpaste", "com.apple.pbpaste", true), [false, true, false]);
        assert_eq!(of("/usr/bin/pbcopy", "com.apple.pbcopy", true), [false, true, false]);
        assert_eq!(of("/usr/libexec/ssh-sk-helper", "com.apple.ssh-sk-helper", true), [false, false, true]);
        for id in ["com.apple.screencapture", "com.apple.pbcopy", "com.apple.ssh-sk-helper"] {
            assert_eq!(of("/Users/dev/x", id, false), [false; 3], "{id} claimed");
        }
        assert_eq!(of("/usr/bin/osascript", "com.apple.osascript", true), [false; 3]);
        for r in Reached::ALL {
            assert_eq!((r.told().would, r.told().rule), (Verdict::Log, Some(RULE)), "{r:?}");
        }
    }

    /// An agent's or the probe's run is told under R-035, with no word of
    /// refusal; every other class's is refused; the developer's is not ours.
    #[test]
    fn an_agent_is_told_and_every_other_class_refused() {
        for t in [Tool::Screencapture, Tool::Pbpaste] {
            for kind in EVERY_KIND {
                let d = decide(t, Some(&tag(kind)));
                let want = if kind.profile().capture_refused { Verdict::Deny } else { Verdict::Log };
                assert_eq!((d.would, d.rule), (want, Some(RULE)), "{t:?} {kind:?}");
            }
            for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::GeminiCli, AgentKind::CopilotCli, AgentKind::OpenCode, AgentKind::CursorAgent, AgentKind::Aider, AgentKind::KiroCli, AgentKind::Cline, AgentKind::OpenClaw, AgentKind::SelfTest] {
                assert_eq!(decide(t, Some(&tag(kind))).would, Verdict::Log, "{t:?} {kind:?}: told");
            }
            for kind in [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::CiStep, AgentKind::Remote, AgentKind::Content, AgentKind::Exposed] {
                assert_eq!(decide(t, Some(&tag(kind))).would, Verdict::Deny, "{t:?} {kind:?}: refused");
            }
            assert_eq!(decide(t, None), Decision::ALLOW, "{t:?}: the developer's own");
        }
    }

    /// A session of an agent kind started inside a session of code from
    /// outside, or a script inside an agent's, is held by the profile its
    /// chain gives: refused where a login's is, told only where nothing
    /// around it refuses.
    #[test]
    fn a_session_is_held_by_the_profile_of_its_chain() {
        let inside_login = AgentTag {
            kind: AgentKind::ClaudeCode,
            session: "600.2".into(),
            root_token: ProcessToken::for_test(600, 2),
            outer: Some(model::Outer { kind: AgentKind::Remote, session: "500.2".into(), outside: None }),
        };
        assert_eq!(decide(Tool::Screencapture, Some(&inside_login)).would, Verdict::Deny, "an agent inside a login");
        let script_in_agent = AgentTag {
            kind: AgentKind::InstallScript,
            session: "700.2".into(),
            root_token: ProcessToken::for_test(700, 2),
            outer: Some(model::Outer { kind: AgentKind::ClaudeCode, session: "600.2".into(), outside: None }),
        };
        assert_eq!(decide(Tool::Pbpaste, Some(&script_in_agent)).would, Verdict::Deny, "a script inside an agent's");
    }

    /// No decision is less strict than "not ours", the developer, with no
    /// session, is exactly "not ours", and every decision in a session is
    /// R-035's with a reason that says so.
    #[test]
    fn no_decision_is_less_strict_than_not_ours_and_the_developer_is_exactly_not_ours() {
        for t in [Tool::Screencapture, Tool::Pbpaste] {
            assert_eq!(decide(t, None), Decision::ALLOW);
            for kind in EVERY_KIND {
                let d = decide(t, Some(&tag(kind)));
                assert!(rank(d.would) >= rank(Decision::ALLOW.would), "{t:?} {kind:?}");
                assert_eq!(d.rule, Some(RULE));
                assert!(!d.reason.is_empty());
            }
        }
        assert_eq!((WATCHED.rule, WATCHED.tier, WATCHED.credential.name()), (RULE, Tier::Zero, "input"));
    }
}
