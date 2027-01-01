//! The packet devices and the disks of macOS (R-102). By `/dev/bpf0` and its
//! siblings a program reads and writes whole network frames: what a sniffer
//! reads, a forged ARP or DHCP answer is written to, and a program that waits
//! for a knock listens on. A stock Mac opens them to root alone, and
//! Wireshark's installer to a group. The other way, an `AF_NDRV` socket, is root's alone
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
//!
//! A disk's device opened for writing is refused to every session, as on
//! Linux: what is written there goes under every file's own protection, and can
//! wipe the disk. `dd`, `diskutil` and their like are refused by their
//! arguments (R-037); this is for a program that opens the device itself. What
//! Apple's own programs write to a disk image as they make it is let through.
//! A read is not judged.

use model::{AgentTag, Verdict};

use super::{RULE, S_IFBLK, S_IFCHR, S_IFMT};
use crate::Decision;

/// The packet devices' character major (`CDEV_MAJOR` in XNU's `bsd/net/bpf.c`).
const BPF_MAJOR: u32 = 23;

/// The word a block's detail names the class by.
pub const PACKET: &str = "packet";

/// The words a block's detail names a disk opened for writing by, as on Linux.
pub const DISK: &str = "raw write";

/// The disks' major, block and character alike. macOS gives it out at boot,
/// the first that is free; it is 1 on macOS 26 and 27, and no other device's.
const DISK_MAJOR: u32 = 1;

/// Whether the file at `path`, of this `mode` and `st_rdev`, is a packet
/// device: by its type and number, so a node made elsewhere with `mknod` is
/// one too, or by its name in `/dev`, where only the kernel makes files.
pub fn packet(path: &str, mode: u32, rdev: u32) -> bool {
    let named = path.strip_prefix("/dev/bpf").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    named || (mode & S_IFMT == S_IFCHR && rdev >> 24 == BPF_MAJOR)
}

/// Whether the file at `path`, of this `mode` and `st_rdev`, is a disk: any
/// block device, a disk's character device by its number, so a node or a link
/// made elsewhere is one too, or either by its name in `/dev`.
pub fn disk(path: &str, mode: u32, rdev: u32) -> bool {
    let number = path.strip_prefix("/dev/").map(|n| n.strip_prefix('r').unwrap_or(n)).and_then(|n| n.strip_prefix("disk"));
    let named = number.is_some_and(|n| n.starts_with(|c: char| c.is_ascii_digit()) && n.bytes().all(|b| b.is_ascii_digit() || b == b's'));
    named || mode & S_IFMT == S_IFBLK || (mode & S_IFMT == S_IFCHR && rdev >> 24 == DISK_MAJOR)
}

/// The decision for `agent`'s open of a disk for writing.
pub fn decide_disk(agent: Option<&AgentTag>) -> Decision {
    match agent {
        Some(_) => Decision { would: Verdict::Deny, rule: Some(RULE), reason: "a disk opened for writing from a session, which can wipe it or change what is on it unseen" },
        None => Decision::ALLOW,
    }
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
    fn a_disk_is_known_by_its_type_its_number_or_its_name() {
        let (block, character) = (S_IFBLK | 0o640, S_IFCHR | 0o640);
        for (path, mode, rdev) in [
            ("/dev/disk4", block, 0x0100_0016),
            ("/dev/rdisk4", character, 0x0100_0016),
            ("/dev/disk3s1s1", 0, 0),
            ("/dev/rdisk12s2", 0, 0),
            ("/private/tmp/x", block, 0x0100_0016),
            ("/private/tmp/x", character, 0x0100_0016),
            ("/dev/md0", block, 0),
        ] {
            assert!(disk(path, mode, rdev), "{path}");
        }
        for (path, mode, rdev) in [
            ("/dev/null", character, 0x0300_0002),
            ("/dev/ttys004", character, 0x1000_0004),
            ("/dev/disk", 0, 0),
            ("/dev/diskimage", 0, 0),
            ("/dev/disk4/x", 0, 0),
            ("/Users/e2/work/app/disk4", 0o100_644, 0),
            ("/Users/e2/work/app/x.dmg", 0o100_644, 0x0100_0016),
        ] {
            assert!(!disk(path, mode, rdev), "{path}");
        }
    }

    #[test]
    fn a_session_may_not_write_a_disk_and_the_developer_may() {
        for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::CiStep, AgentKind::Remote, AgentKind::Content, AgentKind::Exposed] {
            let d = decide_disk(Some(&tag(kind)));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?}");
        }
        assert_eq!(decide_disk(None), Decision::ALLOW);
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
