//! The packet devices of macOS (R-102). By `/dev/bpf0` and its siblings a
//! program reads and writes whole network frames: what a sniffer reads, a
//! forged ARP or DHCP answer is written to, and a program that waits for a
//! knock listens on. A stock Mac opens them to root alone, and Wireshark's
//! installer to a group. The other way, an `AF_NDRV` socket, is root's alone
//! and is not seen, since Endpoint Security reports no socket made.
//! So the rule adds something only where such an installer has opened them to
//! the account, or where the session is already root.
//! An agent's open is told, since a developer may have it look at a network;
//! a script's, a CI step's, a remote login's, a content handler's child's and
//! a listener's child's is refused, as a picture of the screen is (R-035),
//! but where the setting for the last three kinds of session is told
//! (`footholds::Switches`), which lets the refusal through and tells it.
//! What is judged is the open a program asks for. Whether Endpoint Security
//! asks before or after the system checks the file's own permissions has not
//! been shown, so one that is told may still have failed.

use model::{AgentTag, Verdict};

use super::{RULE, S_IFCHR, S_IFMT};
use crate::Decision;

/// The packet devices' character major (`CDEV_MAJOR` in XNU's `bsd/net/bpf.c`).
const BPF_MAJOR: u32 = 23;

/// The word a block's detail names the class by.
pub const PACKET: &str = "packet";

/// Whether the file at `path`, of this `mode` and `st_rdev`, is a packet
/// device: by its type and number, so a node made elsewhere with `mknod` is
/// one too, or by its name in `/dev`, where only the kernel makes files.
pub fn packet(path: &str, mode: u32, rdev: u32) -> bool {
    let named = path.strip_prefix("/dev/bpf").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    named || (mode & S_IFMT == S_IFCHR && rdev >> 24 == BPF_MAJOR)
}

/// The decision for `agent`'s open of a packet device, whatever the program:
/// a capture program known by name is told of by its run too (R-103), but that
/// can be turned off.
pub fn decide(agent: Option<&AgentTag>) -> Decision {
    let Some(tag) = agent else {
        return Decision::ALLOW;
    };
    if tag.profile().capture_refused {
        return Decision { would: Verdict::Deny, rule: Some(RULE), reason: "a packet device opened from a session that is not an agent's, which can read and forge the network's traffic" };
    }
    Decision { would: Verdict::Log, rule: Some(RULE), reason: "a packet device opened from an agent session, which can read and forge the network's traffic" }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

    fn tag(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "800.2".into(), root_token: ProcessToken::for_test(800, 2), outer: None }
    }

    #[test]
    fn a_packet_device_is_known_by_its_number_or_its_name() {
        let node = S_IFCHR | 0o600;
        assert!(packet("/dev/bpf0", node, 0x1700_0000) && packet("/dev/bpf255", node, 0x1700_00ff));
        assert!(packet("/private/tmp/x", node, 0x1700_0003), "a node made elsewhere");
        assert!(packet("/dev/bpf3", 0, 0), "by its name alone");
        for (path, mode, rdev) in [
            ("/dev/null", node, 0x0300_0002),
            ("/dev/bpf", 0, 0),
            ("/dev/bpfx", 0, 0),
            ("/dev/bpf1/x", 0, 0),
            ("/Users/e2/dev/bpf0", 0o100_644, 0),
            ("/private/tmp/x", 0o100_644, 0x1700_0000),
            ("/dev/disk0", super::super::S_IFBLK | 0o640, 0x1700_0000),
        ] {
            assert!(!packet(path, mode, rdev), "{path}");
        }
    }

    #[test]
    fn an_agents_open_of_a_packet_device_is_told_and_a_scripts_refused() {
        for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::GeminiCli, AgentKind::CopilotCli, AgentKind::OpenCode, AgentKind::CursorAgent, AgentKind::Aider, AgentKind::KiroCli, AgentKind::Cline, AgentKind::OpenClaw] {
            let d = decide(Some(&tag(kind)));
            assert_eq!((d.would, d.rule), (Verdict::Log, Some(RULE)), "{kind:?}");
        }
        for kind in [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::CiStep, AgentKind::Remote, AgentKind::Content, AgentKind::Exposed] {
            let d = decide(Some(&tag(kind)));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?}");
        }
        assert_eq!(decide(None), Decision::ALLOW, "the developer's own");
    }
}
