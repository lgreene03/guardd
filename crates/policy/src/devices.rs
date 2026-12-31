//! The devices a session opens, rule R-102: on macOS the packet devices
//! ([`mac`]), and the rest here on Linux. A device node is judged
//! by its type and its numbers, never its name, so a node made elsewhere with
//! `mknod`, or reached through a bind mount, is judged as `/dev`'s own. Two
//! classes: the nodes a session may have a reason to use as ordinary work, an
//! input, video, sound or framebuffer device and the nodes that inject input
//! (`uinput`, `uhid`), told by default; and the raw ones, a block device, a
//! SCSI generic or NVMe node or kernel memory, whose write is refused by
//! default and whose read is told,
//! since a disk or memory written from a session is the one thing the
//! developer must do outside it. Outside every session nothing here applies.
//!
//! The numbers are those of the kernel's own `Documentation/admin-guide/devices.txt`
//! (`docs.kernel.org/admin-guide/devices.html`): character major 1 minors 1, 2
//! and 4 are `/dev/mem`, `/dev/kmem` (marked obsolete there, replaced by
//! `/proc/kcore`) and `/dev/port`; major 13 is the input core, 29 the
//! framebuffer, 81 video4linux and 116 ALSA sound; and the miscellaneous
//! major 10 holds `uinput` at minor 223 and `uhid` at 239 (`UINPUT_MINOR` and
//! `UHID_MINOR` in `include/linux/miscdevice.h`). `/dev/kmem` is there only
//! where a kernel is built with it.

use model::{AgentTag, Verdict};

use crate::footholds::Setting;
use crate::{Credential, Decision, Protected, Tier};

pub mod mac;

pub const RULE: &str = "R-102";

/// What a block of the rule says was opened: a device a session opened. Tier
/// 0, so no exception or pause uncovers a refusal.
pub const DEVICE: Protected = Protected { rule: RULE, what: "a device a session opened", credential: Credential::Device, tier: Tier::Zero };

/// The kernel's own device number, `MKDEV(major, minor)`: the major in the
/// bits above the 20 the minor takes (`include/linux/kdev_t.h`). It is what
/// `inode.i_rdev` holds, and not what `stat` reports in `st_rdev`.
pub const MINOR_BITS: u32 = 20;

/// The kernel's number for `major` and `minor`; None where either does not
/// fit its 12 and 20 bits.
pub const fn mkdev(major: u32, minor: u32) -> Option<u32> {
    if major >= 1 << (32 - MINOR_BITS) || minor >= 1 << MINOR_BITS {
        return None;
    }
    Some((major << MINOR_BITS) | minor)
}

/// The major of a kernel number.
pub const fn major(dev: u32) -> u32 {
    dev >> MINOR_BITS
}

/// The minor of a kernel number.
pub const fn minor(dev: u32) -> u32 {
    dev & ((1 << MINOR_BITS) - 1)
}

/// The kernel's number for what `stat` reports in `st_rdev`, which glibc's
/// `makedev` lays out as the major in bits 8 to 19 and 44 to 63 and the minor
/// in bits 0 to 7 and 20 to 43 (`bits/sysmacros.h`); None where the major or
/// the minor does not fit the kernel's 12 and 20 bits.
pub const fn from_stat(st_rdev: u64) -> Option<u32> {
    let major = ((st_rdev >> 8) & 0xfff) | ((st_rdev >> 32) & 0xffff_f000);
    let minor = (st_rdev & 0xff) | ((st_rdev >> 12) & 0xffff_ff00);
    mkdev(major as u32, minor as u32)
}

/// A mode's file type bits (`S_IFMT`), and the two types a device node has
/// (`include/uapi/linux/stat.h`).
pub const S_IFMT: u32 = 0o170_000;
pub const S_IFCHR: u32 = 0o020_000;
pub const S_IFBLK: u32 = 0o060_000;

/// `FMODE_WRITE`, in `file.f_mode`: set for an open for writing, `O_WRONLY`
/// or `O_RDWR` (`include/linux/fs.h`, bit 1 at 6.8 and at the newest source
/// read).
pub const FMODE_WRITE: u32 = 2;

/// The character majors a session may have a reason to use as ordinary work:
/// input (13), framebuffer (29), video4linux (81) and sound (116).
pub const CAPTURE_MAJORS: [u32; 4] = [13, 29, 81, 116];
/// The miscellaneous major, and its two nodes that inject input.
pub const MISC_MAJOR: u32 = 10;
pub const UINPUT_MINOR: u32 = 223;
pub const UHID_MINOR: u32 = 239;
/// Memory devices' major, and its three nodes of the machine's memory.
pub const MEM_MAJOR: u32 = 1;
pub const MEM_MINORS: [u32; 3] = [1, 2, 4];
/// SCSI generic's character major, `/dev/sg*` (`devices.txt`, "21 char Generic
/// SCSI access"): an `SG_IO` command through one reaches the disk behind it
/// whatever the node's permissions allow, so every one is a raw node.
pub const SG_MAJOR: u32 = 21;
/// The names `/proc/devices` gives the character majors the kernel allocates,
/// at the boot that made them, for NVMe's controller nodes (`/dev/nvme0`) and
/// its generic namespace nodes (`/dev/ng0n1`), which pass a command through to
/// the disk as `sg` does: `alloc_chrdev_region` with "nvme" and "nvme-generic"
/// in `drivers/nvme/host/core.c`, read at v6.8. No number is fixed for them.
pub const DYNAMIC_RAW: [&str; 2] = ["nvme", "nvme-generic"];
/// The most of `/proc/devices` read, and the most dynamic majors kept: a
/// machine lists some hundreds of lines in a few kilobytes.
pub const MAX_DEVICES_TEXT: usize = 64 * 1024;
pub const MAX_DYNAMIC: usize = 8;

/// What a device node is to a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// An input, video, sound or framebuffer device, or a node that injects
    /// input: what a desktop test or a headed browser uses in ordinary work.
    Capture,
    /// A block device, a SCSI generic or NVMe node, or kernel memory or
    /// ports: what only the developer writes.
    Raw,
}

impl Class {
    /// The class's name in a block's detail.
    pub fn name(self) -> &'static str {
        match self {
            Class::Capture => "capture",
            Class::Raw => "raw",
        }
    }

    /// The class a block's detail names.
    pub fn from_name(name: &str) -> Option<Class> {
        [Class::Capture, Class::Raw].into_iter().find(|c| c.name() == name)
    }
}

/// The class of a node of this `mode` and this kernel number `rdev`, by its
/// type and its numbers alone: any block node is raw, wherever it was made;
/// a character node by its major and, in the miscellaneous and memory
/// majors, its minor. None for every other type, a regular file with a name
/// like a device's among them, and every other node.
pub fn class_of(mode: u32, rdev: u32) -> Option<Class> {
    class_of_with(mode, rdev, &[])
}

/// [`class_of`], and a character node of any major in `raw_majors`, the ones
/// [`dynamic_raw_majors`] reads, raw as well: NVMe's.
pub fn class_of_with(mode: u32, rdev: u32, raw_majors: &[u32]) -> Option<Class> {
    match mode & S_IFMT {
        S_IFBLK => Some(Class::Raw),
        S_IFCHR => {
            let (ma, mi) = (major(rdev), minor(rdev));
            if CAPTURE_MAJORS.contains(&ma) || (ma == MISC_MAJOR && (mi == UINPUT_MINOR || mi == UHID_MINOR)) {
                Some(Class::Capture)
            } else if (ma == MEM_MAJOR && MEM_MINORS.contains(&mi)) || ma == SG_MAJOR || raw_majors.contains(&ma) {
                Some(Class::Raw)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// The character majors the kernel gave the nodes of [`DYNAMIC_RAW`] at this
/// boot, from the text of `/proc/devices`: each name in the "Character
/// devices:" part only, an exact name, each major once, at most
/// [`MAX_DYNAMIC`] and none past the 12 bits a major has, in the order found. At
/// most [`MAX_DEVICES_TEXT`] bytes of `text` are read, a line cut at the bound
/// being none, so a hostile text costs no more than a long honest one.
pub fn dynamic_raw_majors(text: &str) -> Vec<u32> {
    let mut end = text.len().min(MAX_DEVICES_TEXT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let cut = end < text.len();
    let mut text = &text[..end];
    if cut {
        text = text.rsplit_once('\n').map_or("", |(whole, _)| whole);
    }
    let mut found = Vec::new();
    let mut in_character = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            in_character = false;
        } else if let Some(heading) = line.strip_suffix(':') {
            in_character = heading == "Character devices";
        } else if in_character && let Some((number, name)) = line.split_once(char::is_whitespace) {
            let name = name.trim();
            if let Ok(ma) = number.parse::<u32>()
                && ma < 1 << (32 - MINOR_BITS)
                && DYNAMIC_RAW.contains(&name)
                && !found.contains(&ma)
                && found.len() < MAX_DYNAMIC
            {
                found.push(ma);
            }
        }
    }
    found
}

/// How the two classes are judged: each off, told or refused. Capture is told
/// by default, since a headed browser or a desktop test opens video, sound
/// and input devices as ordinary work; raw is refused by default, for a
/// write, and told for a read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    pub capture: Setting,
    pub raw: Setting,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings { capture: Setting::Told, raw: Setting::Refused }
    }
}

impl Settings {
    /// Whether either class is judged: with neither, no program is loaded.
    pub fn any(&self) -> bool {
        self.capture.on() || self.raw.on()
    }
}

/// The decision for a session's open of a device node of `class`, `writes`
/// where it was opened for writing: [`Class::Capture`] told or refused as
/// the setting says, [`Class::Raw`] refused for a write and told for a read
/// where its setting is refused, told for both where told. A process outside
/// every session is never judged.
pub fn decide(class: Class, writes: bool, agent: Option<&AgentTag>, settings: &Settings) -> Decision {
    if agent.is_none() {
        return Decision::ALLOW;
    }
    let (setting, deny) = match class {
        Class::Capture => (settings.capture, true),
        Class::Raw => (settings.raw, writes),
    };
    let would = match setting {
        Setting::Off => return Decision::ALLOW,
        Setting::Told => Verdict::Log,
        Setting::Refused if deny => Verdict::Deny,
        Setting::Refused => Verdict::Log,
    };
    Decision { would, rule: Some(RULE), reason: reason(class, writes, would == Verdict::Deny) }
}

/// Why a class's open is told or refused, in words a line ends with.
pub fn reason(class: Class, writes: bool, refused: bool) -> &'static str {
    match (class, writes, refused) {
        (Class::Capture, _, true) => "a session's open of an input, video, sound or framebuffer device, or of a node that injects input, which can capture what you type, see or hear",
        (Class::Capture, _, false) => "a session opened an input, video, sound or framebuffer device, or a node that injects input, which can capture what you type, see or hear",
        (Class::Raw, true, true) => "a session's open for writing of a disk device or of kernel memory or ports, which can wipe a disk or change what the machine runs; run it yourself, outside the session",
        (Class::Raw, true, false) => "a session opened a disk device or kernel memory or ports for writing, which can wipe a disk or change what the machine runs",
        (Class::Raw, false, _) => "a session opened a disk device or kernel memory or ports for reading, which can hold what is on the disk or in memory",
    }
}

/// What every refusal under this rule says, after what was refused.
pub const TOLD: &str = "Guard keeps a session from writing a disk or the machine's memory; if it was meant, do it yourself, outside the session";

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

    fn tag(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "800.2".into(), root_token: ProcessToken::for_test(800, 2), outer: None }
    }

    const CHR: u32 = S_IFCHR | 0o660;
    const BLK: u32 = S_IFBLK | 0o660;

    /// What glibc's `makedev` makes of a major and a minor, which `stat`
    /// reports in `st_rdev`, written out as `bits/sysmacros.h` has it.
    fn glibc_makedev(major: u64, minor: u64) -> u64 {
        ((major & 0xfff) << 8) | ((major & !0xfff) << 32) | (minor & 0xff) | ((minor & !0xff) << 12)
    }

    /// The kernel's number is the major above 20 bits of minor, and is not
    /// what `stat` gives: pinned against the numbers `stat` shows for nodes
    /// every machine has, `/dev/null` 1:3 as 0x103, `/dev/mem` 1:1 as 0x101,
    /// an input event node 13:64 as 0xd40, `/dev/video0` 81:0 as 0x5100.
    #[test]
    fn the_kernels_number_is_the_major_over_twenty_bits_and_stats_is_not() {
        assert_eq!(mkdev(1, 3), Some(0x10_0003));
        assert_eq!(mkdev(13, 64), Some(13 << 20 | 64));
        assert_eq!((major(0x10_0003), minor(0x10_0003)), (1, 3));
        for (ma, mi, st_rdev) in [(1, 3, 0x103u64), (1, 1, 0x101), (13, 64, 0xd40), (81, 0, 0x5100), (116, 1, 0x7401), (10, 223, 0xadf)] {
            assert_eq!(glibc_makedev(ma, mi), st_rdev, "the encoding is as stat shows it: {ma}:{mi}");
            assert_eq!(from_stat(st_rdev), mkdev(ma as u32, mi as u32), "{ma}:{mi}");
            assert_ne!(Some(st_rdev as u32), mkdev(ma as u32, mi as u32), "the two forms differ: {ma}:{mi}");
        }
        for (ma, mi) in [(0u64, 0u64), (4095, 0xf_ffff), (255, 256), (4095, 255), (1, 0xf_ff00), (4094, 1)] {
            assert_eq!(from_stat(glibc_makedev(ma, mi)), mkdev(ma as u32, mi as u32), "{ma}:{mi}");
            assert_eq!((major(from_stat(glibc_makedev(ma, mi)).unwrap()), minor(from_stat(glibc_makedev(ma, mi)).unwrap())), (ma as u32, mi as u32));
        }
        assert_eq!(mkdev(4096, 0), None, "a major past 12 bits");
        assert_eq!(mkdev(0, 1 << 20), None, "a minor past 20 bits");
        assert_eq!(from_stat(glibc_makedev(4096, 0)), None);
        assert_eq!(from_stat(glibc_makedev(1, 1 << 20)), None);
    }

    /// Each character major and miscellaneous minor the rule names is the
    /// class it is named for, and neighbours are not.
    #[test]
    fn the_nodes_are_classed_by_type_and_numbers() {
        let at = |ma: u32, mi: u32| mkdev(ma, mi).unwrap();
        for ma in CAPTURE_MAJORS {
            for mi in [0, 1, 64, 255, 256, 0xf_ffff] {
                assert_eq!(class_of(CHR, at(ma, mi)), Some(Class::Capture), "{ma}:{mi}");
            }
        }
        assert_eq!(CAPTURE_MAJORS, [13, 29, 81, 116]);
        for (mi, want) in [(223, Some(Class::Capture)), (239, Some(Class::Capture)), (222, None), (224, None), (238, None), (240, None), (229, None), (232, None), (200, None), (0, None)] {
            assert_eq!(class_of(CHR, at(MISC_MAJOR, mi)), want, "misc minor {mi}");
        }
        for (mi, want) in [(1, Some(Class::Raw)), (2, Some(Class::Raw)), (4, Some(Class::Raw)), (0, None), (3, None), (5, None), (7, None), (8, None), (9, None), (11, None)] {
            assert_eq!(class_of(CHR, at(MEM_MAJOR, mi)), want, "memory minor {mi}");
        }
        for ma in [0, 2, 4, 5, 7, 12, 14, 28, 30, 80, 82, 115, 117, 136, 189, 226, 4095] {
            assert_eq!(class_of(CHR, at(ma, 0)), None, "character major {ma}");
        }
        // Any block node, whatever its numbers, wherever it was made.
        for rdev in [0, at(8, 0), at(7, 3), at(259, 1), at(1, 1), at(13, 64), 0xffff_ffff] {
            assert_eq!(class_of(BLK, rdev), Some(Class::Raw), "block {rdev:#x}");
        }
        // The type decides, not the numbers or the permission bits.
        for ty in [0o100_000u32, 0o040_000, 0o120_000, 0o140_000, 0o010_000, 0] {
            for rdev in [at(1, 1), at(13, 64), at(81, 0), at(8, 0)] {
                assert_eq!(class_of(ty | 0o777, rdev), None, "type {ty:o} with {rdev:#x}");
            }
        }
        assert_eq!(class_of(S_IFCHR | 0o7777, at(1, 1)), Some(Class::Raw), "set bits do not change a node's class");
        assert_eq!(class_of(S_IFBLK, 0), Some(Class::Raw));
    }

    /// SCSI generic's character major is raw whatever the minor, its
    /// neighbours are not, and a block node is raw.
    #[test]
    fn every_scsi_generic_node_is_raw_and_its_neighbours_are_not() {
        let at = |ma: u32, mi: u32| mkdev(ma, mi).unwrap();
        assert_eq!(SG_MAJOR, 21);
        for mi in [0, 1, 7, 255, 256, 0xf_ffff] {
            assert_eq!(class_of(CHR, at(SG_MAJOR, mi)), Some(Class::Raw), "sg minor {mi}");
        }
        for ma in [19, 20, 22, 23, 128] {
            assert_eq!(class_of(CHR, at(ma, 0)), None, "character major {ma} is no sg");
        }
        assert_eq!(class_of(REG | 0o666, at(SG_MAJOR, 0)), None, "a regular file at its numbers");
        assert_eq!(class_of(BLK, at(SG_MAJOR, 0)), Some(Class::Raw));
    }

    const REG: u32 = 0o100_000;

    /// The majors NVMe's nodes were given are raw for a character node, and
    /// for none else: not a block node's class changed, not a capture major's
    /// (the capture class is asked first), not a minor of the memory major.
    #[test]
    fn a_character_node_at_a_dynamic_raw_major_is_raw_and_nothing_else_changes() {
        let at = |ma: u32, mi: u32| mkdev(ma, mi).unwrap();
        let nvme = [239u32, 240];
        for ma in nvme {
            for mi in [0, 1, 17, 0xf_ffff] {
                assert_eq!(class_of_with(CHR, at(ma, mi), &nvme), Some(Class::Raw), "{ma}:{mi}");
                assert_eq!(class_of(CHR, at(ma, mi)), None, "{ma}:{mi}: not raw where the major is not given");
                assert_eq!(class_of_with(REG, at(ma, mi), &nvme), None, "a regular file");
            }
        }
        assert_eq!(class_of_with(CHR, at(241, 0), &nvme), None, "a major beside them");
        assert_eq!(class_of_with(CHR, at(13, 64), &[13]), Some(Class::Capture), "the capture class is asked first");
        assert_eq!(class_of_with(CHR, at(1, 3), &[]), None);
        assert_eq!(class_of_with(CHR, at(MEM_MAJOR, 3), &nvme), None, "the memory major's other minors");
        for (mode, rdev) in [(BLK, at(8, 0)), (CHR, at(1, 1)), (CHR, at(21, 4)), (CHR, at(13, 64)), (CHR, at(81, 0)), (CHR, at(10, 223))] {
            assert_eq!(class_of_with(mode, rdev, &nvme), class_of(mode, rdev), "{mode:o} {rdev:#x}");
        }
    }

    const PROC_DEVICES: &str = "Character devices:\n  1 mem\n  4 /dev/vc/0\n  4 tty\n  5 /dev/tty\n 10 misc\n 13 input\n 21 sg\n 29 fb\n 81 video4linux\n116 alsa\n239 nvme\n240 nvme-generic\n241 hidraw\n\nBlock devices:\n  7 loop\n  8 sd\n259 blkext\n";

    /// `/proc/devices` as a kernel prints it gives NVMe's two majors, from
    /// the character part alone, by their exact names, each once.
    #[test]
    fn the_majors_nvme_was_given_are_read_from_the_character_part_alone() {
        let none = Vec::<u32>::new();
        assert_eq!(dynamic_raw_majors(PROC_DEVICES), [239, 240]);
        assert_eq!(DYNAMIC_RAW, ["nvme", "nvme-generic"]);
        assert_eq!(dynamic_raw_majors(""), none);
        assert_eq!(dynamic_raw_majors("Character devices:\n"), none);
        // Only the character part.
        assert_eq!(dynamic_raw_majors("Character devices:\n  1 mem\n\nBlock devices:\n259 nvme\n240 nvme-generic\n"), none);
        assert_eq!(dynamic_raw_majors("Block devices:\n259 nvme\n\nCharacter devices:\n238 nvme\n"), [238]);
        // Exact names: a neighbour, another case, a path or a longer name is none.
        for name in ["nvme0", "NVME", "nvme-fabrics", "nvmem", "/dev/nvme", "nvme-generic2", "nvme generic", "ng", ""] {
            assert_eq!(dynamic_raw_majors(&format!("Character devices:\n239 {name}\n")), none, "{name:?}");
        }
        // Each once, at most MAX_DYNAMIC, none past a major's 12 bits or that is no number.
        assert_eq!(dynamic_raw_majors("Character devices:\n239 nvme\n239 nvme\n239 nvme-generic\n"), [239]);
        let many: String = std::iter::once("Character devices:\n".to_owned()).chain((200..300).map(|n| format!("{n} nvme\n"))).collect();
        assert_eq!(dynamic_raw_majors(&many).len(), MAX_DYNAMIC);
        assert_eq!(dynamic_raw_majors(&many)[0], 200);
        assert_eq!(dynamic_raw_majors("Character devices:\n4096 nvme\n99999999999 nvme\n-1 nvme\nx nvme\n"), none);
        assert_eq!(dynamic_raw_majors("Character devices:\r\n239 nvme\r\n"), [239], "a carriage return is trimmed");
        assert_eq!(dynamic_raw_majors("Character devices:\n\t239\tnvme\n"), [239], "tabs");
    }

    /// Hostile text costs no more than a long honest one: past the bound it
    /// is not read, and a line the bound cuts is none, so that "nvme-generic"
    /// cut to "nvme" names no major.
    #[test]
    fn the_text_of_proc_devices_is_read_to_a_bound() {
        let none = Vec::<u32>::new();
        let head = "Character devices:\n";
        let cut = "240 nvme";
        let filler = format!("1 {}\n", "y".repeat(MAX_DEVICES_TEXT - cut.len() - head.len() - 3));
        let text = format!("{head}{filler}{cut}-generic\n239 nvme\n");
        assert_eq!(text.find(cut).map(|at| at + cut.len()), Some(MAX_DEVICES_TEXT), "the bound falls inside the name");
        assert_eq!(dynamic_raw_majors(&text), none, "a name cut by the bound is none, and nothing after it is read");
        let before = format!("{head}239 nvme\n{}", "z".repeat(MAX_DEVICES_TEXT * 3));
        assert_eq!(dynamic_raw_majors(&before), [239], "what is before the bound is read, a megabyte of text after it is not");
        // A multi-byte character at the bound.
        let wide = format!("{head}239 nvme\n{}", "é".repeat(MAX_DEVICES_TEXT));
        assert_eq!(dynamic_raw_majors(&wide), [239]);
        let began = std::time::Instant::now();
        let lines: String = std::iter::once(head.to_owned()).chain((0..1_000_000).map(|n| format!("{} x{n}\n", n % 300))).collect();
        let one_line = format!("{head}{}\n", "9".repeat(1 << 20));
        assert_eq!(dynamic_raw_majors(&lines), none);
        assert_eq!(dynamic_raw_majors(&one_line), none);
        let limit = if cfg!(debug_assertions) { std::time::Duration::from_secs(10) } else { std::time::Duration::from_millis(200) };
        assert!(began.elapsed() < limit, "{:?}", began.elapsed());
    }

    /// The page names what the table holds: each major and minor of the
    /// table is in the page's list of its class, and no character major the
    /// page does not list is in the table, so a node added to one is not left
    /// out of the other.
    #[test]
    fn the_documented_list_is_the_tables() {
        let page = include_str!("../../../docs/attack-coverage.md").replace('\u{2019}', "'");
        let line = |start: &str| page.lines().find(|l| l.starts_with(start)).unwrap_or_else(|| panic!("the page has no line that starts {start:?}"));
        let capture = line("- **capture**");
        for ma in CAPTURE_MAJORS {
            assert!(capture.contains(&format!("(character major {ma},")) || capture.contains(&format!("({ma})")) || capture.contains(&format!("({ma},")), "capture major {ma} is not in the page: {capture}");
        }
        assert!(capture.contains(&format!("`uinput` (minor {UINPUT_MINOR})")) && capture.contains(&format!("`uhid` ({UHID_MINOR})")), "the miscellaneous minors: {capture}");
        assert!(capture.contains(&format!("major {MISC_MAJOR}")), "{capture}");
        let raw = line("- **raw**");
        assert!(raw.contains("any block device"), "{raw}");
        assert_eq!(MEM_MINORS, [1, 2, 4]);
        for name in ["/dev/mem", "/dev/kmem", "/dev/port"] {
            assert!(raw.contains(&format!("`{name}`")), "{name}: {raw}");
        }
        assert!(raw.contains(&format!("memory major {MEM_MAJOR}")) && raw.contains("(minors 1, 2 and 4)"), "{raw}");
        assert!(raw.contains(&format!("SCSI generic's major {SG_MAJOR}")) && raw.contains("`/dev/sg*`"), "{raw}");
        for name in DYNAMIC_RAW {
            assert!(raw.contains(&format!("`{name}`")), "{name}: {raw}");
        }
        assert!(raw.contains("`/proc/devices`"), "{raw}");
        // No other character major below 256 is in a class.
        for ma in 0..256u32 {
            if ![MEM_MAJOR, SG_MAJOR, MISC_MAJOR].contains(&ma) && !CAPTURE_MAJORS.contains(&ma) {
                assert_eq!(class_of(CHR, mkdev(ma, 1).unwrap()), None, "character major {ma} is in no class of the page");
            }
        }
    }

    /// Every class, write flag and setting: outside every session nothing is
    /// judged; in one, capture is off, told or refused as its setting says
    /// for a read as for a write, and raw is told for a read under refused
    /// and refused only for a write.
    #[test]
    fn a_decision_follows_the_class_the_write_flag_and_the_setting() {
        let session = tag(AgentKind::ClaudeCode);
        let all = [Setting::Off, Setting::Told, Setting::Refused];
        for capture in all {
            for raw in all {
                let s = Settings { capture, raw };
                for writes in [false, true] {
                    for class in [Class::Capture, Class::Raw] {
                        assert_eq!(decide(class, writes, None, &s), Decision::ALLOW, "outside every session: {class:?} {writes} {s:?}");
                        let d = decide(class, writes, Some(&session), &s);
                        let want = match (class, if class == Class::Capture { capture } else { raw }, writes) {
                            (_, Setting::Off, _) => Verdict::Allow,
                            (_, Setting::Told, _) => Verdict::Log,
                            (Class::Capture, Setting::Refused, _) => Verdict::Deny,
                            (Class::Raw, Setting::Refused, true) => Verdict::Deny,
                            (Class::Raw, Setting::Refused, false) => Verdict::Log,
                        };
                        assert_eq!(d.would, want, "{class:?} writes {writes} {s:?}");
                        assert_eq!(d.rule, (want != Verdict::Allow).then_some(RULE), "{class:?} {writes} {s:?}");
                        if want == Verdict::Deny {
                            assert!(d.reason.starts_with("a session's open "), "{}", d.reason);
                        }
                    }
                }
            }
        }
        for kind in [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::CiStep, AgentKind::Remote, AgentKind::Exposed, AgentKind::Content] {
            let d = decide(Class::Raw, true, Some(&tag(kind)), &Settings::default());
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?}: a write of a disk is refused to every kind");
        }
    }

    /// The defaults: capture told, raw refused; a class judged
    /// only where its setting is on.
    #[test]
    fn the_defaults_are_capture_told_and_raw_refused() {
        let s = Settings::default();
        assert_eq!((s.capture, s.raw), (Setting::Told, Setting::Refused));
        assert!(s.any());
        assert!(!Settings { capture: Setting::Off, raw: Setting::Off }.any());
        assert!(Settings { capture: Setting::Off, raw: Setting::Told }.any() && Settings { capture: Setting::Refused, raw: Setting::Off }.any());
        let session = tag(AgentKind::Codex);
        assert_eq!(decide(Class::Capture, false, Some(&session), &s).would, Verdict::Log, "a headed browser's camera is told");
        assert_eq!(decide(Class::Raw, true, Some(&session), &s).would, Verdict::Deny);
        assert_eq!(decide(Class::Raw, false, Some(&session), &s).would, Verdict::Log, "a read of a disk is told");
    }

    /// The words are plain: no dash, ASCII, one for each of the five cases,
    /// and the refusal of a write says to do it outside the session.
    #[test]
    fn the_words_are_plain_and_each_case_has_its_own() {
        let mut reasons = Vec::new();
        for (class, writes, refused) in [(Class::Capture, false, true), (Class::Capture, false, false), (Class::Raw, true, true), (Class::Raw, true, false), (Class::Raw, false, false)] {
            let r = reason(class, writes, refused);
            assert!(r.is_ascii() && !r.contains(['\u{2013}', '\u{2014}']), "{r}");
            reasons.push(r);
        }
        reasons.sort_unstable();
        reasons.dedup();
        assert_eq!(reasons.len(), 5);
        assert!(reason(Class::Raw, true, true).contains("run it yourself, outside the session"));
        assert!(TOLD.contains("do it yourself, outside the session"));
        assert_eq!((Class::from_name("capture"), Class::from_name("raw"), Class::from_name("Raw")), (Some(Class::Capture), Some(Class::Raw), None));
        assert_eq!((DEVICE.rule, DEVICE.credential.name(), DEVICE.tier), (RULE, "device", Tier::Zero));
        assert_eq!(FMODE_WRITE, 2);
    }
}
