//! A name or a program made to look like something else, or to stay out of
//! sight, rule R-045. A session that makes a file whose name reverses its own
//! display, hides a character, ends in a space or sits in a shared temporary
//! folder as a dot name, or that runs a program with a document's name, from
//! memory-backed storage, under a system program's name, as a copy of one, or
//! packed, is let through and told. Nothing is refused: a build also makes a
//! file with a Unicode name, runs a packed tool or a script called `run.txt`.
//!
//! This module is the decision alone, over the bytes of a path and the first
//! bytes of a file, so that both hosts' tests and the daemon's judge the same
//! tables. It never judges a process outside every session. Every table is a
//! constant, sorted, searched in time that does not grow with the input, and
//! every input is cut to a fixed size before it is read: a path past
//! [`MAX_PATH`] is not judged, a name is read to [`MAX_NAME`] bytes, and a
//! head to [`MAX_HEAD`].

use std::collections::{HashMap, VecDeque};

use model::{AgentTag, Verdict};

use crate::Decision;

pub mod mac;

/// The rule's number.
pub const RULE: &str = "R-045";

/// The longest path judged, in bytes: Linux's `PATH_MAX`. A longer path gets
/// no tell and is never normalised.
pub const MAX_PATH: usize = 4096;
/// The longest final name judged: Linux's `NAME_MAX`. A longer one is no name
/// a file system holds.
pub const MAX_NAME: usize = 255;
/// How much of a file's start is read, in bytes.
pub const MAX_HEAD: usize = 4096;
/// The most system programs whose build identifiers are kept.
pub const MAX_PROGRAMS: usize = 64;
/// The longest and the shortest build identifier kept, in bytes. GNU's are 20
/// bytes (SHA-1) or 16 (MD5 or UUID); a shorter one would match by chance.
pub const MAX_ID: usize = 64;
pub const MIN_ID: usize = 8;
/// The most program headers read, and the most notes read in one segment.
const MAX_HEADERS: usize = 64;
const MAX_NOTES: usize = 16;
/// The most told records one session has under this rule; the rest are
/// counted, not recorded.
pub const MAX_TOLD: u32 = 50;

/// What a session's name or program is told for, in the order the words list
/// them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tell {
    /// A bidirectional embedding, override or isolate in the name.
    BidiControl,
    /// A character that does not show, in the name.
    InvisibleCharacter,
    /// The name ends in a space.
    TrailingSpace,
    /// Letters of another alphabet that look like Latin ones, in a Latin word.
    MixedLetters,
    /// A program run with the name of a document.
    DocumentName,
    /// A program named like a system program, where anyone can write.
    SystemNameInTemp,
    /// A name, or a folder above it, that is a dot name in a shared
    /// temporary folder.
    HiddenInTemp,
    /// A program run from memory-backed storage.
    MemoryBacked,
    /// A copy of a system program under another name.
    SystemCopy,
    /// A program signed ad hoc, or by another maker, under an identifier of
    /// Apple's.
    ClaimsApple,
    /// A program whose signature is not valid.
    InvalidSignature,
    /// A program packed by UPX.
    Packed,
    /// The file macOS's loader puts code in that a program held in its memory.
    LoadedFromMemory,
    /// A tool that starts a program that outlives its parent.
    DetachingTool,
    /// A tool that hides a window.
    ConcealingTool,
}

/// Every tell, in the order of [`Tell`].
pub const TELLS: [Tell; 15] = [
    Tell::BidiControl,
    Tell::InvisibleCharacter,
    Tell::TrailingSpace,
    Tell::MixedLetters,
    Tell::DocumentName,
    Tell::SystemNameInTemp,
    Tell::HiddenInTemp,
    Tell::MemoryBacked,
    Tell::SystemCopy,
    Tell::ClaimsApple,
    Tell::InvalidSignature,
    Tell::Packed,
    Tell::LoadedFromMemory,
    Tell::DetachingTool,
    Tell::ConcealingTool,
];

impl Tell {
    /// Why it is told, in words a line ends with.
    pub fn reason(self) -> &'static str {
        match self {
            Tell::BidiControl => "the name holds a character that changes how it is shown",
            Tell::InvisibleCharacter => "the name holds a character that does not show",
            Tell::TrailingSpace => "the name ends in a space",
            Tell::MixedLetters => "the name holds letters of another alphabet that look like Latin ones",
            Tell::DocumentName => "the program has the name of a document",
            Tell::SystemNameInTemp => "it is named like a system program but sits where anyone can write",
            Tell::HiddenInTemp => "it is hidden in a shared temporary folder",
            Tell::MemoryBacked => "it is kept in memory-backed storage",
            Tell::SystemCopy => "it is a copy of a system program under another name",
            Tell::ClaimsApple => "its signature names it as one of Apple's programs and is not Apple's",
            Tell::InvalidSignature => "its signature is not valid, so it may have been changed since it was signed",
            Tell::Packed => "it is packed with UPX, which hides what it holds until it runs, so check where it came from",
            Tell::LoadedFromMemory => "it holds code that a program had in its memory alone and loads from there",
            Tell::DetachingTool => "it starts a program that outlives its parent",
            Tell::ConcealingTool => "it hides a window",
        }
    }

    /// Its name in a record's arguments.
    pub fn name(self) -> &'static str {
        match self {
            Tell::BidiControl => "bidi_control",
            Tell::InvisibleCharacter => "invisible_character",
            Tell::TrailingSpace => "trailing_space",
            Tell::MixedLetters => "mixed_letters",
            Tell::DocumentName => "document_name",
            Tell::SystemNameInTemp => "system_name_in_temp",
            Tell::HiddenInTemp => "hidden_in_temp",
            Tell::MemoryBacked => "memory_backed",
            Tell::SystemCopy => "system_copy",
            Tell::ClaimsApple => "claims_apple",
            Tell::InvalidSignature => "invalid_signature",
            Tell::Packed => "packed",
            Tell::LoadedFromMemory => "loaded_from_memory",
            Tell::DetachingTool => "detaching_tool",
            Tell::ConcealingTool => "concealing_tool",
        }
    }

    /// The tell a record's argument names.
    pub fn from_name(name: &str) -> Option<Tell> {
        TELLS.into_iter().find(|t| t.name() == name)
    }
}

/// The tell a decision of this rule was made for.
pub fn tell_of(d: &Decision) -> Option<Tell> {
    if d.rule != Some(RULE) {
        return None;
    }
    TELLS.into_iter().find(|t| t.reason() == d.reason)
}

/// What a block of the rule says it is about, and the title of its
/// notification.
pub const WHAT: &str = "a disguised name or program";
pub const TITLE: &str = "Told of a Disguised Name or Program";

/// The line the journal carries for a record of the rule, which names no path
/// and no program.
pub fn log_line() -> String {
    format!("Told of a disguised name or program (rule {RULE}).")
}

/// How the rule is set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Setting {
    /// Nothing is judged.
    Off,
    /// A session's tell is let through and told.
    #[default]
    Told,
}

impl Setting {
    pub fn parse(s: &str) -> Option<Setting> {
        match s {
            "off" => Some(Setting::Off),
            "told" => Some(Setting::Told),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Setting::Off => "off",
            Setting::Told => "told",
        }
    }

    pub fn on(self) -> bool {
        self != Setting::Off
    }
}

/// A decision under `setting`: this rule's, removed when it is off.
pub fn shape(setting: Setting, d: Decision) -> Decision {
    if d.rule == Some(RULE) && setting == Setting::Off { Decision::ALLOW } else { d }
}

/// Bidirectional controls that make a name display other than it reads:
/// U+202A to U+202E (embeddings, override and pop) and U+2066 to U+2069
/// (isolates).
const BIDI: [(u32, u32); 2] = [(0x202A, 0x202E), (0x2066, 0x2069)];

/// Characters that do not show as themselves, draw as blank, or reorder what
/// is around them: the one list that Guard's words, the analyser's cuts, the
/// control channel's checks and the decision log's lines hold a name to. It is
/// every format character (Unicode category Cf), every default-ignorable code
/// point and the blank braille pattern. Its sources are held in the tests,
/// written out apart from this table: the Cf set from Python's `unicodedata`
/// (Unicode 16.0), the default-ignorable set from Perl's
/// `\p{Default_Ignorable_Code_Point}` (Unicode 13.0), U+180F, the Mongolian
/// free variation selector four, which Unicode 14 made default-ignorable
/// (unverified, since the data read is older), and U+2800, which
/// no property marks and which draws blank. The bidirectional controls are
/// among them, and [`invisible`] leaves them out, since R-045 tells them as a
/// tell of their own.
const HIDDEN: [(u32, u32); 26] = [
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x2800, 0x2800),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
];

/// Whether `c` is in one of the sorted, disjoint ranges of `table`.
fn in_ranges(table: &[(u32, u32)], c: u32) -> bool {
    table
        .binary_search_by(|&(lo, hi)| {
            if hi < c {
                std::cmp::Ordering::Less
            } else if lo > c {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Whether `c` is a bidirectional control of [`BIDI`].
pub fn bidi(c: char) -> bool {
    in_ranges(&BIDI, c as u32)
}

/// Whether `c` does not show as itself, draws as blank or reorders what is
/// around it, a bidirectional control among them ([`HIDDEN`]).
pub fn hidden(c: char) -> bool {
    in_ranges(&HIDDEN, c as u32)
}

/// Whether `c` is a [`hidden`] character that is no bidirectional control.
pub fn invisible(c: char) -> bool {
    hidden(c) && !bidi(c)
}

/// What a document is called, as the end of a name after its last dot,
/// lower case.
const DOCUMENT_EXTENSIONS: [&str; 29] = [
    "7z", "avi", "bmp", "doc", "docx", "gif", "ico", "jpeg", "jpg", "mkv", "mov", "mp3", "mp4", "odp", "ods", "odt", "pdf", "png", "ppt", "pptx", "rar", "rtf",
    "tiff", "txt", "wav", "webp", "xls", "xlsx", "zip",
];

/// The longest of [`DOCUMENT_EXTENSIONS`], in bytes.
const LONGEST_EXTENSION: usize = 4;

/// What system programs and kernel threads are called, as a name looked like
/// where a masquerade would use one. Shells and interpreters are not here: a
/// test fixture may be called `bash`. A name in square brackets is one too
/// ([`system_name`]).
const SYSTEM_NAMES: [&str; 26] = [
    "NetworkManager",
    "Xorg",
    "agetty",
    "auditd",
    "containerd",
    "cron",
    "crond",
    "dbus-daemon",
    "dockerd",
    "gdm",
    "gnome-shell",
    "init",
    "ksoftirqd",
    "kswapd0",
    "kthreadd",
    "kworker",
    "login",
    "migration",
    "polkitd",
    "rsyslogd",
    "snapd",
    "sshd",
    "systemd",
    "systemd-logind",
    "systemd-udevd",
    "watchdog",
];

/// The shared folders a hiding place or a masquerade is told in.
const TEMP: [&[u8]; 3] = [b"/dev/shm/", b"/tmp/", b"/var/tmp/"];

/// The folders whose file systems are marked for program runs, so that a
/// program run from one is judged by its place: those [`TEMP`] names.
pub const TEMP_FOLDERS: [&str; 3] = ["/dev/shm", "/tmp", "/var/tmp"];

/// Dot names that tools make in a shared temporary folder, as they are
/// documented: the X server's, the session manager's, the input method's and
/// the font server's sockets, and the test sockets of X. Others are by prefix
/// and suffix ([`exempt`]).
const EXEMPT: [&[u8]; 5] = [b".ICE-unix", b".Test-unix", b".X11-unix", b".XIM-unix", b".font-unix"];

/// The folders a system's own programs are in, and a build identifier is not
/// judged below.
const SYSTEM_FOLDERS: [&[u8]; 9] = [b"/bin/", b"/lib", b"/nix/", b"/opt/", b"/sbin/", b"/snap/", b"/usr/", b"/var/lib/flatpak/", b"/var/lib/snapd/"];

/// Tools by their exact paths: those that start a program that outlives its
/// parent, and those that hide a window. A copy elsewhere is not known. Each
/// is as the distribution's packages place it (unverified against a package
/// index here), and ATT&CK's own Linux examples of hiding a window were not
/// read: the table is the builder's.
const DETACHING: [&[u8]; 2] = [b"/usr/bin/nohup", b"/usr/bin/setsid"];
const CONCEALING: [&[u8]; 5] = [b"/usr/bin/Xvfb", b"/usr/bin/Xvnc", b"/usr/bin/wmctrl", b"/usr/bin/xdotool", b"/usr/bin/xvfb-run"];

/// The name at the end of `path`.
fn final_component(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|b| *b == b'/') {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

/// Whether a component of a path is a dot name: one that starts with a dot,
/// but neither `.` nor `..`, which name no file.
fn dot_name(c: &[u8]) -> bool {
    c.first() == Some(&b'.') && c != b"." && c != b".."
}

/// Whether a dot name is one a tool makes: [`EXEMPT`], PostgreSQL's sockets
/// (`.s.PGSQL.` and the port) and X's lock files (`.X`, the display, `-lock`).
fn exempt(c: &[u8]) -> bool {
    EXEMPT.contains(&c) || c.starts_with(b".s.PGSQL.") || (c.starts_with(b".X") && c.ends_with(b"-lock"))
}

/// What is below a shared temporary folder in `path`, if it is.
fn below_temp(path: &[u8]) -> Option<&[u8]> {
    TEMP.iter().find_map(|p| path.strip_prefix(*p))
}

/// Whether a component of `path` but its last is a dot name.
fn hidden_folder(path: &[u8]) -> bool {
    let mut parts = path.split(|b| *b == b'/');
    parts.next_back();
    parts.any(dot_name)
}

/// Whether `name` is a system program's or a kernel thread's, as a
/// masquerade names one.
fn system_name(name: &[u8]) -> bool {
    let Ok(name) = std::str::from_utf8(name) else { return false };
    let bracketed = name.len() > 2 && name.starts_with('[') && name.ends_with(']');
    bracketed || SYSTEM_NAMES.binary_search(&name).is_ok()
}

/// Whether the end of `name`, after its last dot and a stem, is a document's.
fn document_name(name: &[u8]) -> bool {
    let Some(dot) = name.iter().rposition(|b| *b == b'.') else { return false };
    let ext = &name[dot + 1..];
    if dot == 0 || ext.is_empty() || ext.len() > LONGEST_EXTENSION {
        return false;
    }
    let mut lower = [0u8; LONGEST_EXTENSION];
    for (to, from) in lower.iter_mut().zip(ext) {
        *to = from.to_ascii_lowercase();
    }
    std::str::from_utf8(&lower[..ext.len()]).is_ok_and(|e| DOCUMENT_EXTENSIONS.binary_search(&e).is_ok())
}

/// Whether `path` is below a folder a system's own programs are in.
pub fn under_system(path: &[u8]) -> bool {
    SYSTEM_FOLDERS.iter().any(|p| path.starts_with(p))
}

/// Whether a program's start is worth reading the head of a file for: a path
/// that can be judged, and not in a system folder.
pub fn wants_head(path: &[u8]) -> bool {
    path.len() <= MAX_PATH && !under_system(path)
}

/// Whether `c` is a pictograph, as an emoji is made of.
fn pictograph(c: char) -> bool {
    matches!(c as u32, 0x2190..=0x2BFF | 0x1F000..=0x1FAFF)
}

/// Whether the character between `before` and `after` only joins or styles an
/// emoji, which shows it: a joiner between two, or a variation selector after
/// one or in a keycap.
fn styles_emoji(before: Option<char>, c: char, after: Option<char>) -> bool {
    match c {
        '\u{200d}' => before.is_some_and(|b| b == '\u{fe0f}' || pictograph(b)) && after.is_some_and(pictograph),
        '\u{fe0e}' | '\u{fe0f}' => before.is_some_and(|b| pictograph(b) || (matches!(b, '0'..='9' | '#' | '*') && after == Some('\u{20e3}'))),
        _ => false,
    }
}

/// A bidirectional control in `text`, or else a character that does not show.
fn unseen_tell(text: &str) -> Option<Tell> {
    // None of either is ASCII, which nearly every path is.
    if text.is_ascii() {
        return None;
    }
    let (mut before, mut found) = (None, None);
    let mut rest = text.chars();
    while let Some(c) = rest.next() {
        if bidi(c) {
            return Some(Tell::BidiControl);
        }
        if invisible(c) && !styles_emoji(before, c, rest.clone().next()) {
            found = Some(Tell::InvisibleCharacter);
        }
        before = Some(c);
    }
    found
}

/// Letters that look like Latin ones: Cyrillic's and Greek's. The micro sign's
/// letter, and alpha and beta, which names of things are written with, are not.
const LOOKALIKES: &str = "\u{391}\u{392}\u{395}\u{396}\u{397}\u{399}\u{39a}\u{39c}\u{39d}\u{39f}\u{3a1}\u{3a4}\u{3a5}\u{3a7}\u{3bd}\u{3bf}\u{405}\u{406}\u{408}\u{410}\u{412}\u{415}\u{41a}\u{41c}\u{41d}\u{41e}\u{420}\u{421}\u{422}\u{425}\u{430}\u{435}\u{43e}\u{440}\u{441}\u{443}\u{445}\u{455}\u{456}\u{458}\u{4bb}\u{4cf}\u{501}\u{51b}\u{51d}";

/// Whether a word of `text` is Latin but for lookalikes of Latin letters. One
/// with any other letter of theirs is a word of that alphabet's, or of both.
fn mixed_letters(text: &str) -> bool {
    text.split(|c: char| !c.is_alphabetic())
        .any(|w| w.chars().any(|c| c.is_ascii_alphabetic()) && !w.is_ascii() && w.chars().all(|c| c.is_ascii_alphabetic() || LOOKALIKES.contains(c)))
}

/// What a run is told for by the letters of its final name, and by the folders
/// above it, where a character that hides changes how the whole path reads.
fn run_letters(path: &[u8], name: &[u8]) -> Option<Tell> {
    if let Some(t) = char_tell(name) {
        return Some(t);
    }
    let above = std::str::from_utf8(&path[..path.len() - name.len()]).ok().and_then(unseen_tell);
    above.or_else(|| std::str::from_utf8(name).is_ok_and(mixed_letters).then_some(Tell::MixedLetters))
}

/// What the characters of a final name say: a bidirectional control first,
/// then a character that does not show, then a trailing space. A name that is
/// not UTF-8 gets none.
fn char_tell(name: &[u8]) -> Option<Tell> {
    let text = std::str::from_utf8(name).ok()?;
    if let Some(t) = unseen_tell(text) {
        return Some(t);
    }
    (name.last() == Some(&b' ')).then_some(Tell::TrailingSpace)
}

/// Whether `path`, below a shared temporary folder, holds a dot name that no
/// tool makes.
fn hidden_in_temp(path: &[u8]) -> bool {
    hidden_at(path).is_some()
}

/// `path` as far as the first such dot name in it.
fn hidden_at(path: &[u8]) -> Option<&[u8]> {
    let rest = below_temp(path)?;
    let mut end = path.len() - rest.len();
    for c in rest.split(|b| *b == b'/') {
        end += c.len();
        if dot_name(c) && !exempt(c) {
            return Some(&path[..end]);
        }
        end += 1;
    }
    None
}

/// What a session's creation, move or write of the file at `path` is told
/// for, by the name alone: the final name's characters and a hiding place. A
/// path over [`MAX_PATH`] bytes, or a final name over [`MAX_NAME`], gets none.
pub fn name_tell(path: &[u8]) -> Option<Tell> {
    if path.len() > MAX_PATH {
        return None;
    }
    let name = final_component(path);
    if name.is_empty() || name.len() > MAX_NAME {
        return None;
    }
    char_tell(name).or_else(|| hidden_in_temp(path).then_some(Tell::HiddenInTemp))
}

/// The tools that detach a process from its session or conceal a file, by their
/// exact paths.
pub fn tool_tell(path: &[u8]) -> Option<Tell> {
    if DETACHING.contains(&path) {
        Some(Tell::DetachingTool)
    } else if CONCEALING.contains(&path) {
        Some(Tell::ConcealingTool)
    } else {
        None
    }
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

/// The ELF magic, class 2 (64 bits) and data 1 (little endian): the one
/// layout x86_64 and aarch64 Linux share.
fn elf64(head: &[u8]) -> bool {
    head.get(..6) == Some(&[0x7f, b'E', b'L', b'F', 2, 1])
}

/// The GNU build identifier a head holds, from the note segment of an ELF64
/// little-endian file whose program headers and note both lie within it, and
/// whose length is [`MIN_ID`] to [`MAX_ID`]. A header, a segment or a note
/// that runs past the head is no identifier, so is a count or a size past its
/// bound.
pub fn build_id(head: &[u8]) -> Option<&[u8]> {
    let head = &head[..head.len().min(MAX_HEAD)];
    if !elf64(head) {
        return None;
    }
    let phoff = usize::try_from(u64_at(head, 0x20)?).ok()?;
    let (phentsize, phnum) = (usize::from(u16_at(head, 0x36)?), usize::from(u16_at(head, 0x38)?));
    if phentsize != 56 || phnum == 0 || phnum > MAX_HEADERS {
        return None;
    }
    for i in 0..phnum {
        let ph = head.get(phoff.checked_add(i * 56)?..)?.get(..56)?;
        if u32_at(ph, 0)? != 4 {
            continue;
        }
        let (Ok(off), Ok(len)) = (usize::try_from(u64_at(ph, 8)?), usize::try_from(u64_at(ph, 32)?)) else { continue };
        let Some(seg) = off.checked_add(len).and_then(|end| head.get(off..end)) else { continue };
        if let Some(id) = note_build_id(seg) {
            return Some(id);
        }
    }
    None
}

/// The build identifier among the notes of one segment.
fn note_build_id(seg: &[u8]) -> Option<&[u8]> {
    let align = |n: usize| n.checked_add(3).map(|n| n & !3);
    let mut at = 0usize;
    for _ in 0..MAX_NOTES {
        if at.checked_add(12)? > seg.len() {
            return None;
        }
        let (namesz, descsz, kind) = (usize::try_from(u32_at(seg, at)?).ok()?, usize::try_from(u32_at(seg, at + 4)?).ok()?, u32_at(seg, at + 8)?);
        let name_at = at + 12;
        let desc_at = name_at.checked_add(align(namesz)?)?;
        let end = desc_at.checked_add(descsz)?;
        if end > seg.len() {
            return None;
        }
        if kind == 3 && seg.get(name_at..name_at + namesz) == Some(b"GNU\0") && (MIN_ID..=MAX_ID).contains(&descsz) {
            return Some(&seg[desc_at..end]);
        }
        at = desc_at.checked_add(align(descsz)?)?;
    }
    None
}

/// Whether a head is an ELF file packed by UPX: its magic, and UPX's own
/// within the first [`MAX_HEAD`] bytes. The layout of a real packed file is
/// not checked here (no packed file was available): a synthetic head is what
/// the tests use.
pub fn packed(head: &[u8]) -> bool {
    head.get(..4) == Some(b"\x7fELF") && marked_by_upx(head)
}

/// Whether the first [`MAX_HEAD`] bytes of a program hold the marker UPX
/// leaves in what it packs. A program that only looks for it, as UPX itself
/// does, has it further in.
fn marked_by_upx(head: &[u8]) -> bool {
    head[..head.len().min(MAX_HEAD)].windows(4).any(|w| w == b"UPX!")
}

/// The build identifiers of system programs, each with the names that
/// program has, read at start.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BuildIds {
    programs: Vec<(Vec<u8>, Vec<String>)>,
}

impl BuildIds {
    pub const EMPTY: BuildIds = BuildIds { programs: Vec::new() };

    /// The identifiers of `heads`, each the names of a program and the start
    /// of its file: at most [`MAX_PROGRAMS`] programs, a program whose
    /// identifier another has taken given as another name for it, and a head
    /// with no identifier passed over.
    pub fn from_heads(heads: &[(Vec<String>, Vec<u8>)]) -> BuildIds {
        let mut programs: Vec<(Vec<u8>, Vec<String>)> = Vec::new();
        for (names, head) in heads {
            let Some(id) = build_id(head) else { continue };
            if let Some((_, have)) = programs.iter_mut().find(|(known, _)| known == id) {
                for n in names {
                    if !have.contains(n) {
                        have.push(n.clone());
                    }
                }
            } else if programs.len() < MAX_PROGRAMS {
                programs.push((id.to_vec(), names.clone()));
            }
        }
        BuildIds { programs }
    }

    pub fn len(&self) -> usize {
        self.programs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.programs.is_empty()
    }

    /// The names the program with identifier `id` has.
    fn names_of(&self, id: &[u8]) -> Option<&[String]> {
        self.programs.iter().find(|(known, _)| known == id).map(|(_, names)| names.as_slice())
    }
}

/// Whether the file at `path` with start `head` is a copy of a system
/// program under another name, outside the system's folders.
fn system_copy(path: &[u8], head: &[u8], ids: &BuildIds) -> bool {
    if ids.is_empty() || under_system(path) {
        return false;
    }
    let Some(names) = build_id(head).and_then(|id| ids.names_of(id)) else { return false };
    let name = final_component(path);
    !names.iter().any(|n| n.as_bytes() == name)
}

/// What a session's run of the file at `path`, whose start is `head` (empty
/// where it was not read), is told for: the name's characters, a document's
/// name, a system name where anyone can write, a hiding place, memory-backed
/// storage, a copy of a system program, a packed file. The first, in the
/// order of [`Tell`]. A path over [`MAX_PATH`] bytes gets none.
pub fn exec_tell(path: &[u8], head: &[u8], ids: &BuildIds) -> Option<Tell> {
    if path.len() > MAX_PATH {
        return None;
    }
    let name = final_component(path);
    if name.is_empty() || name.len() > MAX_NAME {
        return None;
    }
    if let Some(t) = run_letters(path, name) {
        return Some(t);
    }
    if document_name(name) {
        return Some(Tell::DocumentName);
    }
    if system_name(name) && (below_temp(path).is_some() || hidden_folder(path)) {
        return Some(Tell::SystemNameInTemp);
    }
    if hidden_in_temp(path) {
        return Some(Tell::HiddenInTemp);
    }
    if path.starts_with(b"/dev/shm/") {
        return Some(Tell::MemoryBacked);
    }
    if system_copy(path, head, ids) {
        return Some(Tell::SystemCopy);
    }
    packed(head).then_some(Tell::Packed)
}

/// The decision that tells `t`.
pub fn told(t: Tell) -> Decision {
    Decision { would: Verdict::Log, rule: Some(RULE), reason: t.reason() }
}

/// The decision for a session's creation, move or write of the file at
/// `path`: let through and told if its name tells. A process outside every
/// session is never judged.
pub fn decide_name_on(agent: Option<&AgentTag>, path: &[u8]) -> Decision {
    match (agent, name_tell(path)) {
        (Some(_), Some(t)) => told(t),
        _ => Decision::ALLOW,
    }
}

/// The decision for a session's run of the file at `path`, whose start is
/// `head`: let through and told if it tells. A process outside every session
/// is never judged.
pub fn decide_exec_on(agent: Option<&AgentTag>, path: &[u8], head: &[u8], ids: &BuildIds) -> Decision {
    match (agent, exec_tell(path, head, ids)) {
        (Some(_), Some(t)) => told(t),
        _ => Decision::ALLOW,
    }
}

/// The most sessions whose count is kept at once: the oldest is forgotten
/// first, and its session may then have as many records again.
pub const SESSIONS: usize = 1024;

/// How many records each session has had, and what was not recorded.
#[derive(Debug, Default)]
pub struct Told {
    /// Each session's records so far, and the hidden names it was told of
    /// ([`Told::again`]), by hash: no more of them than records.
    sessions: HashMap<String, (u32, Vec<u64>)>,
    hash: std::hash::RandomState,
    order: VecDeque<String>,
    /// Records made.
    pub made: u64,
    /// Tells not recorded, for a session past its cap.
    pub over: u64,
    /// Tells of a name made by a writer no session could be named for,
    /// counted and not recorded.
    pub unknown: u64,
}

impl Told {
    /// Whether `session` may have another record.
    pub fn room(&self, session: &str) -> bool {
        self.sessions.get(session).is_none_or(|(n, _)| *n < MAX_TOLD)
    }

    /// Whether `t`, what the name of `path` tells, is of a hidden folder
    /// `session` was told of already: a repository or an environment there
    /// is one telling, not one for each file in it. No other tell is, nor a
    /// run of what the folder holds, which the caller does not ask of. What
    /// is `shown` to the developer is quieted only by what was.
    pub fn again(&self, session: &str, t: Option<Tell>, path: &[u8], shown: bool) -> bool {
        self.sessions.get(session).is_some_and(|(_, told)| {
            let before = |shown| self.hidden(t, path, shown).is_some_and(|at| told.contains(&at));
            before(true) || (!shown && before(false))
        })
    }

    /// [`Told::spend`] for what the name of `path` tells.
    pub fn spend_name(&mut self, session: &str, t: Option<Tell>, path: &[u8], shown: bool) -> bool {
        let last = self.spend(session);
        if let (Some(at), Some((_, told))) = (self.hidden(t, path, shown), self.sessions.get_mut(session)) {
            told.push(at);
        }
        last
    }

    fn hidden(&self, t: Option<Tell>, path: &[u8], shown: bool) -> Option<u64> {
        let at = hidden_at(path).filter(|_| t == Some(Tell::HiddenInTemp))?;
        Some(std::hash::BuildHasher::hash_one(&self.hash, (at, shown)))
    }

    /// Counts one record for `session`; true if it is the last it may have.
    pub fn spend(&mut self, session: &str) -> bool {
        if !self.sessions.contains_key(session) {
            if self.order.len() >= SESSIONS
                && let Some(old) = self.order.pop_front()
            {
                self.sessions.remove(&old);
            }
            self.order.push_back(session.to_owned());
        }
        let (n, _) = self.sessions.entry(session.to_owned()).or_default();
        *n += 1;
        self.made += 1;
        *n == MAX_TOLD
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

    fn tag() -> AgentTag {
        AgentTag { kind: AgentKind::ClaudeCode, session: "7.1".into(), root_token: ProcessToken::for_test(7, 1), outer: None }
    }

    #[test]
    fn a_hidden_folder_is_told_once_a_session_and_nothing_else_is() {
        let mut told = Told::default();
        let hidden = Some(Tell::HiddenInTemp);
        assert!(!told.again("1.1", hidden, b"/tmp/x/.venv/a", true));
        assert!(!told.spend_name("1.1", hidden, b"/tmp/x/.venv/a", true));
        for p in ["/tmp/x/.venv", "/tmp/x/.venv/a", "/tmp/x/.venv/lib/.hid/b"] {
            assert!(told.again("1.1", hidden, p.as_bytes(), true), "{p}");
            assert!(!told.again("2.1", hidden, p.as_bytes(), true), "{p}: another session's");
            assert!(!told.again("1.1", name_tell(format!("{p}/a\u{202e}").as_bytes()), format!("{p}/a\u{202e}").as_bytes(), true), "{p}: another tell");
        }
        for p in ["/tmp/x/.git/a", "/tmp/.venv/a", "/tmp/x/.venv2/a", "/tmp/y/.venv/a", "/var/tmp/x/.venv/a", "/tmp/.x/.venv"] {
            assert!(!told.again("1.1", hidden, p.as_bytes(), true), "{p}");
        }
        // One that is not shown quiets only another that is not.
        told.spend_name("4.1", hidden, b"/tmp/.n", false);
        assert_eq!((told.again("4.1", hidden, b"/tmp/.n/a", false), told.again("4.1", hidden, b"/tmp/.n/a", true)), (true, false));
        assert!(told.again("1.1", hidden, b"/tmp/x/.venv/a", false));
        // A tell of another kind marks no folder.
        told.spend_name("1.1", Some(Tell::TrailingSpace), b"/tmp/.z/a ", true);
        assert!(!told.again("1.1", hidden, b"/tmp/.z/b", true));
        assert_eq!(told.made, 3);
        // What is kept is no more than the records a session may have.
        for i in 0..200 {
            let p = format!("/tmp/.{i}/a");
            if told.room("3.1") && !told.again("3.1", hidden, p.as_bytes(), true) {
                told.spend_name("3.1", hidden, p.as_bytes(), true);
            }
        }
        assert_eq!(told.sessions["3.1"].1.len(), MAX_TOLD as usize);
    }

    fn name_of(path: &str) -> Option<Tell> {
        name_tell(path.as_bytes())
    }

    fn run_of(path: &str) -> Option<Tell> {
        exec_tell(path.as_bytes(), &[], &BuildIds::EMPTY)
    }

    /// A 64-bit little-endian ELF head with a note segment holding a build
    /// identifier `id`, and `extra` bytes after it.
    fn elf_with(id: &[u8], extra: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 0x200];
        b[..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1]);
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3a].copy_from_slice(&2u16.to_le_bytes());
        // a load segment, then the note segment
        b[64..68].copy_from_slice(&1u32.to_le_bytes());
        let ph = 64 + 56;
        b[ph..ph + 4].copy_from_slice(&4u32.to_le_bytes());
        let note_len = 12 + 4 + id.len().div_ceil(4) * 4;
        b[ph + 8..ph + 16].copy_from_slice(&0x180u64.to_le_bytes());
        b[ph + 32..ph + 40].copy_from_slice(&(note_len as u64).to_le_bytes());
        let n = 0x180;
        b[n..n + 4].copy_from_slice(&4u32.to_le_bytes());
        b[n + 4..n + 8].copy_from_slice(&(id.len() as u32).to_le_bytes());
        b[n + 8..n + 12].copy_from_slice(&3u32.to_le_bytes());
        b[n + 12..n + 16].copy_from_slice(b"GNU\0");
        b.truncate(n + 16);
        b.extend_from_slice(id);
        b.resize(n + note_len, 0);
        b.extend_from_slice(extra);
        b
    }

    fn id(n: u8) -> Vec<u8> {
        (0..20).map(|i| n.wrapping_add(i)).collect()
    }

    fn ids_of(names: &[&str], n: u8) -> BuildIds {
        BuildIds::from_heads(&[(names.iter().map(|s| (*s).to_owned()).collect(), elf_with(&id(n), b""))])
    }

    fn strictly_ascending_ranges(t: &[(u32, u32)]) -> bool {
        t.iter().all(|(lo, hi)| lo <= hi) && t.windows(2).all(|w| w[0].1 < w[1].0)
    }

    fn strictly_ascending<T: Ord>(t: &[T]) -> bool {
        t.windows(2).all(|w| w[0] < w[1])
    }

    #[test]
    fn a_session_has_the_cap_and_no_more() {
        let mut t = Told::default();
        assert!(t.room("7.1"));
        for i in 1..=MAX_TOLD {
            assert!(t.room("7.1"), "{i}");
            assert_eq!(t.spend("7.1"), i == MAX_TOLD, "the last one says so, once");
        }
        assert!(!t.room("7.1"));
        assert!(t.room("8.1"), "another session has its own");
        assert_eq!((t.made, MAX_TOLD), (u64::from(MAX_TOLD), 50));
    }

    #[test]
    fn the_sessions_counted_are_bounded_and_the_oldest_goes_first() {
        let mut t = Told::default();
        for i in 0..SESSIONS + 10 {
            t.spend(&format!("{i}.1"));
        }
        assert_eq!(t.sessions.len(), SESSIONS);
        assert!(t.sessions.contains_key(&format!("{}.1", SESSIONS + 9)) && !t.sessions.contains_key("0.1"));
        for _ in 0..MAX_TOLD {
            t.spend("0.1");
        }
        assert!(!t.room("0.1"));
        assert!(t.sessions.len() <= SESSIONS);
    }

    #[test]
    fn every_table_is_sorted_and_holds_no_entry_twice() {
        assert!(strictly_ascending_ranges(&BIDI) && strictly_ascending_ranges(&HIDDEN));
        assert!(strictly_ascending(&DOCUMENT_EXTENSIONS) && strictly_ascending(&SYSTEM_NAMES));
        assert!(DOCUMENT_EXTENSIONS.iter().all(|e| e.len() <= LONGEST_EXTENSION && e.bytes().all(|b| !b.is_ascii_uppercase())));
        assert!(DOCUMENT_EXTENSIONS.iter().any(|e| e.len() == LONGEST_EXTENSION));
        for t in [&EXEMPT[..], &TEMP[..], &SYSTEM_FOLDERS[..], &DETACHING[..], &CONCEALING[..]] {
            let mut sorted = t.to_vec();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(sorted.len(), t.len(), "{t:?}");
        }
        for (b_lo, b_hi) in BIDI {
            for c in b_lo..=b_hi {
                assert!(in_ranges(&HIDDEN, c) && !invisible(char::from_u32(c).unwrap()), "U+{c:04X}: a bidi control is hidden and is not invisible");
            }
        }
        assert_eq!(TELLS.len(), 15);
        let mut reasons: Vec<&str> = TELLS.iter().map(|t| t.reason()).collect();
        let mut names: Vec<&str> = TELLS.iter().map(|t| t.name()).collect();
        reasons.sort_unstable();
        names.sort_unstable();
        reasons.dedup();
        names.dedup();
        assert_eq!((reasons.len(), names.len()), (15, 15));
    }

    #[test]
    fn the_words_of_each_tell_are_plain_ascii_without_dashes() {
        for t in TELLS {
            let r = t.reason();
            assert!(r.is_ascii() && !r.contains(['\u{2013}', '\u{2014}', '.', ':']) && !r.ends_with(' ') && !r.is_empty(), "{r}");
            assert_eq!(Tell::from_name(t.name()), Some(t));
        }
        assert_eq!(Tell::from_name("bidi"), None);
        assert_eq!(TELLS[0].reason(), "the name holds a character that changes how it is shown");
        assert_eq!(TELLS[14].reason(), "it hides a window");
    }

    #[test]
    fn each_bidirectional_control_in_a_name_is_told() {
        let controls = [0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069];
        for c in controls {
            let c = char::from_u32(c).unwrap();
            for path in [format!("/home/dev/invoice{c}gpj.sh"), format!("{c}x"), format!("/a/x{c}")] {
                assert_eq!(name_of(&path), Some(Tell::BidiControl), "U+{:04X} in {path}", c as u32);
                assert_eq!(run_of(&path), Some(Tell::BidiControl), "U+{:04X} in {path}", c as u32);
            }
        }
        for c in [0x2029, 0x202F, 0x2065, 0x206A] {
            assert!(!bidi(char::from_u32(c).unwrap()), "U+{c:04X}");
        }
        assert_eq!(BIDI.iter().map(|(lo, hi)| hi - lo + 1).sum::<u32>() as usize, controls.len());
    }

    #[test]
    fn each_invisible_character_in_a_name_is_told() {
        let expected: [(u32, u32); 26] = [
            (0xAD, 0xAD),
            (0x34F, 0x34F),
            (0x600, 0x605),
            (0x61C, 0x61C),
            (0x6DD, 0x6DD),
            (0x70F, 0x70F),
            (0x890, 0x891),
            (0x8E2, 0x8E2),
            (0x115F, 0x1160),
            (0x17B4, 0x17B5),
            (0x180B, 0x180F),
            (0x200B, 0x200F),
            (0x2060, 0x2065),
            (0x206A, 0x206F),
            (0x2800, 0x2800),
            (0x3164, 0x3164),
            (0xFE00, 0xFE0F),
            (0xFEFF, 0xFEFF),
            (0xFFA0, 0xFFA0),
            (0xFFF0, 0xFFFB),
            (0x110BD, 0x110BD),
            (0x110CD, 0x110CD),
            (0x13430, 0x1343F),
            (0x1BCA0, 0x1BCA3),
            (0x1D173, 0x1D17A),
            (0xE0000, 0xE0FFF),
        ];
        for (lo, hi) in expected {
            for c in lo..=hi {
                let c = char::from_u32(c).unwrap();
                let path = format!("/home/dev/rep{c}ort");
                assert_eq!(name_of(&path), Some(Tell::InvisibleCharacter), "U+{:04X}", c as u32);
                assert_eq!(run_of(&path), Some(Tell::InvisibleCharacter), "U+{:04X}", c as u32);
            }
            for edge in [char::from_u32(lo - 1), char::from_u32(hi + 1)].into_iter().flatten() {
                let neighbour = expected.iter().any(|(l, h)| (*l..=*h).contains(&(edge as u32)));
                assert_eq!(invisible(edge), neighbour, "U+{:04X} beside U+{lo:04X}", edge as u32);
            }
        }
    }

    /// The Unicode sets the table is made from, written out apart from it,
    /// as the tools listed them: category Cf from Python's `unicodedata`
    /// (Unicode 16.0), and Default_Ignorable_Code_Point from Perl's Unicode
    /// database (13.0). Every code point agrees, so the table cannot drift
    /// from them, and a newer Unicode is taken by listing both again.
    #[test]
    fn the_hidden_list_is_the_unicode_format_and_default_ignorable_sets_and_the_braille_blank() {
        const CF_16_0: &str = "AD 600-605 61C 6DD 70F 890-891 8E2 180E 200B-200F 202A-202E 2060-2064 2066-206F FEFF FFF9-FFFB 110BD 110CD 13430-1343F 1BCA0-1BCA3 1D173-1D17A E0001 E0020-E007F";
        const DEFAULT_IGNORABLE_13_0: &str = "AD 34F 61C 115F-1160 17B4-17B5 180B-180E 200B-200F 202A-202E 2060-206F 3164 FE00-FE0F FEFF FFA0 FFF0-FFF8 1BCA0-1BCA3 1D173-1D17A E0000-E0FFF";
        const ADDED: &str = "180F 2800";
        fn parse(list: &str) -> Vec<(u32, u32)> {
            list.split(' ')
                .map(|r| match r.split_once('-') {
                    Some((lo, hi)) => (u32::from_str_radix(lo, 16).unwrap(), u32::from_str_radix(hi, 16).unwrap()),
                    None => (u32::from_str_radix(r, 16).unwrap(), u32::from_str_radix(r, 16).unwrap()),
                })
                .collect()
        }
        let sources: Vec<(u32, u32)> = [CF_16_0, DEFAULT_IGNORABLE_13_0, ADDED].iter().flat_map(|l| parse(l)).collect();
        let mut hidden_count = 0;
        for cp in 0..=0x10FFFFu32 {
            let Some(c) = char::from_u32(cp) else { continue };
            let want = sources.iter().any(|&(lo, hi)| (lo..=hi).contains(&cp));
            assert_eq!(hidden(c), want, "U+{cp:04X}");
            hidden_count += usize::from(want);
        }
        assert_eq!(hidden_count, 4207);
        for c in ['\u{3164}', '\u{2800}', '\u{115f}', '\u{1160}', '\u{ffa0}', '\u{34f}', '\u{17b4}', '\u{17b5}', '\u{180b}', '\u{180c}', '\u{180d}', '\u{180e}', '\u{180f}'] {
            assert!(hidden(c) && (invisible(c)), "U+{:04X}", c as u32);
        }
        for c in ['a', ' ', '.', '/', '\u{e9}', '\u{4e2d}', '\u{1f600}', '\u{3000}', '\u{a0}', '\u{2028}'] {
            assert!(!hidden(c), "U+{:04X}", c as u32);
        }
    }

    #[test]
    fn a_name_with_a_bidirectional_control_is_told_as_that_before_an_invisible_character() {
        assert_eq!(name_of("/a/\u{200b}x\u{202e}y"), Some(Tell::BidiControl));
        assert_eq!(name_of("/a/\u{202e}x\u{200b}y"), Some(Tell::BidiControl));
    }

    /// An emoji that joins others or is styled shows what it holds; the same
    /// characters anywhere else do not.
    #[test]
    fn what_joins_or_styles_an_emoji_is_not_hidden() {
        assert!((0..128u8).all(|c| !hidden(char::from(c))), "an ASCII name is not looked through");
        for p in ["/d/\u{1f468}\u{200d}\u{1f4bb}", "/d/\u{2764}\u{fe0f}.md", "/d/\u{1f3f3}\u{fe0f}\u{200d}\u{1f308}", "/d/1\u{fe0f}\u{20e3}"] {
            assert_eq!((name_of(p), run_of(p)), (None, None), "{p:?}");
        }
        for p in ["/d/a\u{200d}b", "/d/a\u{fe0f}", "/d/1\u{fe0f}", "/d/\u{1f468}\u{200d}", "/d/\u{1f468}\u{200d}a", "/d/\u{1f468}\u{200b}\u{1f4bb}", "/d/\u{200d}\u{1f468}", "/d/\u{2764}\u{fe0f}\u{fe0f}"] {
            assert_eq!(name_of(p), Some(Tell::InvisibleCharacter), "{p:?}");
        }
    }

    #[test]
    fn letters_that_look_latin_are_told_in_a_latin_word_that_is_run() {
        for p in ["/d/ss\u{4bb}d", "/d/cur\u{4cf}", "/d/\u{3bd}im", "/d/Wind\u{43e}wServer", "/d/gr\u{3bf}up-tool", "/d/my-\u{441}url.sh"] {
            assert_eq!((run_of(p), name_of(p)), (Some(Tell::MixedLetters), None), "{p}");
        }
        for p in ["/d/\u{441}\u{435}\u{440}\u{432}\u{435}\u{440}", "/d/\u{430}-b", "/d/USB\u{448}\u{43d}\u{44b}\u{439}", "/d/caf\u{e9}", "/d/\u{3bc}Torrent", "/d/\u{394}x", "/d/TNF\u{3b1}", "/d/curl"] {
            assert_eq!(run_of(p), None, "{p}");
        }
        assert!(LOOKALIKES.chars().all(|c| c.is_alphabetic() && !c.is_ascii()));
    }

    /// A folder's name is read when something in it is run, and not when a
    /// file is made there.
    #[test]
    fn a_character_that_hides_in_a_folders_name_is_told_when_run() {
        assert_eq!(run_of("/d/a\u{202e}b/tool"), Some(Tell::BidiControl));
        assert_eq!(run_of("/d/a\u{200b}b/c/tool"), Some(Tell::InvisibleCharacter));
        assert_eq!((name_of("/d/a\u{202e}b/tool"), run_of("/d/a b /tool"), run_of("/d/\u{2764}\u{fe0f}/tool")), (None, None, None));
    }

    #[test]
    fn a_plain_unicode_name_is_not_told() {
        for p in ["/home/dev/caf\u{e9}.rs", "/home/dev/\u{4e2d}\u{6587}.rs", "/home/dev/\u{1f600}", "/home/dev/e\u{301}", "/home/dev/a b", "/home/dev/\u{5d0}\u{5d1}"] {
            assert_eq!(name_of(p), None, "{p}");
            assert_eq!(run_of(p), None, "{p}");
        }
        assert_eq!(name_of("/home/dev/x\u{2064}y"), Some(Tell::InvisibleCharacter));
        assert_eq!(name_of("/home/dev/work/main.rs"), None);
        assert_eq!(name_of(""), None);
        assert_eq!(name_of("/"), None);
        assert_eq!(name_of("/home/dev/"), None);
    }

    #[test]
    fn a_name_that_is_not_utf_8_is_not_told_for_its_characters() {
        assert_eq!(name_tell(b"/home/dev/ab\xffcd\xe2\x80\xae"), None);
        assert_eq!(name_tell(b"/home/dev/ab\xffcd "), None);
        assert_eq!(exec_tell(b"/home/dev/ab\xffcd\xe2\x80\xae", &[], &BuildIds::EMPTY), None);
        assert_eq!(name_tell(b"/home/dev/ab\xe2\x80\xae"), Some(Tell::BidiControl));
    }

    #[test]
    fn a_name_ending_in_a_space_is_told_and_one_with_a_space_inside_or_before_is_not() {
        assert_eq!(name_of("/home/dev/name "), Some(Tell::TrailingSpace));
        assert_eq!(name_of("/home/dev/   "), Some(Tell::TrailingSpace));
        assert_eq!(name_of("/home/dev/ "), Some(Tell::TrailingSpace));
        assert_eq!(run_of("/home/dev/run.sh "), Some(Tell::TrailingSpace));
        assert_eq!(name_of("/home/dev/na me"), None);
        assert_eq!(name_of("/home/dev/ name"), None);
        assert_eq!(name_of("/home/dev /name"), None);
        assert_eq!(name_of("/home/dev/name\t"), None);
    }

    #[test]
    fn a_dot_name_in_a_shared_temporary_folder_is_told_and_a_tools_own_is_not() {
        for p in [
            "/tmp/.hidden",
            "/var/tmp/.hidden",
            "/dev/shm/.hidden",
            "/tmp/.hidden/x",
            "/tmp/work/.cache/x",
            "/var/tmp/a/b/.c",
            "/tmp/.X",
            "/tmp/.s.PGSQL",
            "/tmp/.X11-unix2",
            "/tmp/.Xlock",
        ] {
            assert_eq!(name_of(p), Some(Tell::HiddenInTemp), "{p}");
        }
        for p in [
            "/tmp/.X11-unix",
            "/tmp/.X11-unix/X0",
            "/tmp/.ICE-unix/1234",
            "/tmp/.XIM-unix/x",
            "/tmp/.font-unix/fs",
            "/tmp/.Test-unix/x",
            "/tmp/.s.PGSQL.5432",
            "/tmp/.s.PGSQL.5432.lock",
            "/tmp/.X0-lock",
            "/tmp/.X11-lock",
            "/tmp/.X-lock",
            "/home/dev/.hidden",
            "/home/dev/.cache/bin/tool",
            "/tmpx/.hidden",
            "/tmp",
            "/tmp/",
            "/tmp/./x",
            "/tmp/../x",
            "/tmp/x.y",
            "/etc/tmp/.x",
        ] {
            assert_eq!(name_of(p), None, "{p}");
        }
        assert_eq!(name_of("/tmp/.X11-unix/.hid"), Some(Tell::HiddenInTemp));
        assert_eq!(run_of("/tmp/.hidden"), Some(Tell::HiddenInTemp));
        assert_eq!(run_of("/tmp/.X11-unix/X0"), None);
    }

    #[test]
    fn a_run_with_a_documents_name_is_told_and_a_script_is_not() {
        let documents = [
            "txt", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "rtf", "jpg", "jpeg", "png", "gif", "bmp", "tiff", "webp", "ico", "mp3", "mp4", "wav", "mkv", "avi",
            "mov", "zip", "rar", "7z",
        ];
        assert_eq!(documents.len(), DOCUMENT_EXTENSIONS.len());
        for ext in documents {
            for p in [format!("/home/dev/work/report.{ext}"), format!("/home/dev/work/REPORT.{}", ext.to_ascii_uppercase())] {
                assert_eq!(run_of(&p), Some(Tell::DocumentName), "{p}");
            }
        }
        for p in [
            "/home/dev/work/report.pdf.sh",
            "/home/dev/work/run.sh",
            "/home/dev/work/pdf",
            "/home/dev/work/.pdf",
            "/home/dev/work/report.pdfx",
            "/home/dev/work/report.p",
            "/home/dev/work/report.",
            "/home/dev/work/report.docxx",
            "/home/dev/work/report.tar.gz",
        ] {
            assert_eq!(run_of(p), None, "{p}");
        }
        assert_eq!(name_of("/home/dev/work/report.pdf"), None, "a document's name is told only at a run");
        assert_eq!(run_of("/home/dev/work/Report.Pdf"), Some(Tell::DocumentName));
    }

    #[test]
    fn a_system_name_is_told_where_anyone_can_write_and_not_in_a_system_folder() {
        let names = [
            "systemd", "systemd-logind", "systemd-udevd", "sshd", "cron", "crond", "dbus-daemon", "rsyslogd", "auditd", "polkitd", "NetworkManager", "gdm", "gnome-shell", "Xorg", "snapd",
            "containerd", "dockerd", "kthreadd", "ksoftirqd", "kswapd0", "kworker", "migration", "watchdog", "init", "login", "agetty",
        ];
        assert_eq!(names.len(), SYSTEM_NAMES.len());
        for name in names {
            for dir in ["/tmp", "/var/tmp", "/dev/shm", "/tmp/a/b", "/home/dev/.cache/bin", "/home/dev/.local/share/x/y"] {
                let p = format!("{dir}/{name}");
                assert_eq!(run_of(&p), Some(Tell::SystemNameInTemp), "{p}");
            }
            for dir in ["/usr/sbin", "/usr/bin", "/home/dev/work", "/opt/x", "/home/dev/bin"] {
                assert_eq!(run_of(&format!("{dir}/{name}")), None, "{dir}/{name}");
            }
        }
        for name in ["[kworker]", "[kthreadd]", "[ksoftirqd_0]", "[x]"] {
            assert_eq!(run_of(&format!("/tmp/{name}")), Some(Tell::SystemNameInTemp), "{name}");
        }
        for name in ["sshd2", "ssh", "sshdd", "Sshd", "systemd-x", "[]", "[", "]", "bash", "sh", "python3", "login.sh"] {
            assert_eq!(run_of(&format!("/tmp/{name}")), None, "{name}");
        }
        assert_eq!(run_of("/usr/sbin/sshd"), None);
        assert_eq!(run_of("/home/dev/.cache/bin/tool"), None);
        assert_eq!(name_of("/tmp/sshd"), None, "a system name is told only at a run");
    }

    #[test]
    fn a_run_from_memory_backed_storage_is_told_and_one_from_a_home_is_not() {
        assert_eq!(run_of("/dev/shm/x"), Some(Tell::MemoryBacked));
        assert_eq!(run_of("/dev/shm/a/b/c"), Some(Tell::MemoryBacked));
        assert_eq!(run_of("/dev/shm"), None);
        assert_eq!(run_of("/dev/shm/"), None);
        assert_eq!(run_of("/dev/shmx/x"), None);
        assert_eq!(run_of("/home/dev/work/run.sh"), None);
        assert_eq!(run_of("/tmp/x"), None);
        assert_eq!(run_of("/var/tmp/x"), None);
        assert_eq!(run_of("/run/user/1000/x"), None);
    }

    #[test]
    fn the_first_tell_of_a_run_is_the_one_the_list_puts_first() {
        assert_eq!(run_of("/dev/shm/report.pdf"), Some(Tell::DocumentName));
        assert_eq!(run_of("/dev/shm/sshd"), Some(Tell::SystemNameInTemp));
        assert_eq!(run_of("/dev/shm/.x"), Some(Tell::HiddenInTemp));
        assert_eq!(run_of("/tmp/.x/sshd"), Some(Tell::SystemNameInTemp));
        assert_eq!(run_of("/dev/shm/x\u{202e}"), Some(Tell::BidiControl));
        assert_eq!(run_of("/dev/shm/x "), Some(Tell::TrailingSpace));
    }

    #[test]
    fn a_copy_of_a_system_program_under_another_name_is_told_outside_the_system_folders() {
        let ids = ids_of(&["curl"], 1);
        let head = elf_with(&id(1), b"");
        let copy = |p: &str| exec_tell(p.as_bytes(), &head, &ids);
        assert_eq!(copy("/home/dev/work/update"), Some(Tell::SystemCopy));
        assert_eq!(copy("/tmp/x"), Some(Tell::SystemCopy));
        assert_eq!(copy("/home/dev/work/curl"), None, "the same name");
        assert_eq!(copy("/usr/local/bin/update"), None, "a system folder");
        for dir in ["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/", "/nix/", "/var/lib/snapd/", "/var/lib/flatpak/"] {
            assert_eq!(copy(&format!("{dir}update")), None, "{dir}");
        }
        assert_eq!(copy("/var/lib/other/update"), Some(Tell::SystemCopy));
        assert_eq!(exec_tell(b"/home/dev/work/update", &elf_with(&id(2), b""), &ids), None, "a different identifier");
        assert_eq!(exec_tell(b"/home/dev/work/update", &[], &ids), None, "no head");
        assert_eq!(exec_tell(b"/home/dev/work/update", &head, &BuildIds::EMPTY), None, "no system program known");
    }

    #[test]
    fn a_program_known_by_several_names_is_not_a_copy_under_any_of_them() {
        let ids = BuildIds::from_heads(&[
            (vec!["python3".into(), "python3.12".into()], elf_with(&id(1), b"")),
            (vec!["python".into()], elf_with(&id(1), b"")),
            (vec!["python".into()], elf_with(&id(1), b"")),
        ]);
        assert_eq!(ids.len(), 1);
        let head = elf_with(&id(1), b"");
        for n in ["python", "python3", "python3.12"] {
            assert_eq!(exec_tell(format!("/home/dev/venv/bin/{n}").as_bytes(), &head, &ids), None, "{n}");
        }
        assert_eq!(exec_tell(b"/home/dev/venv/bin/py", &head, &ids), Some(Tell::SystemCopy));
    }

    #[test]
    fn build_identifiers_are_kept_within_their_bounds() {
        let many: Vec<(Vec<String>, Vec<u8>)> = (0..100u8).map(|n| (vec![format!("p{n}")], elf_with(&id(n.wrapping_mul(3)), b""))).collect();
        assert_eq!(BuildIds::from_heads(&many).len(), MAX_PROGRAMS);
        assert_eq!((MIN_ID, MAX_ID, MAX_PROGRAMS), (8, 64, 64));
        assert_eq!(build_id(&elf_with(&[7u8; 64], b"")).map(<[u8]>::len), Some(64));
        assert_eq!(build_id(&elf_with(&[7u8; 65], b"")), None);
        assert_eq!(build_id(&elf_with(&[7u8; 8], b"")).map(<[u8]>::len), Some(8));
        assert_eq!(build_id(&elf_with(&[7u8; 7], b"")), None);
        assert_eq!(build_id(&elf_with(&id(1), b"")), Some(&id(1)[..]));
        assert!(BuildIds::from_heads(&[(vec!["x".into()], vec![0u8; 100])]).is_empty());
    }

    #[test]
    fn a_head_that_is_no_whole_elf_holds_no_identifier_and_nothing_panics() {
        let good = elf_with(&id(1), b"");
        assert!(build_id(&good).is_some());
        for cut in 0..good.len() {
            assert_eq!(build_id(&good[..cut]), None, "cut at {cut}");
        }
        let mut b = good.clone();
        b[4] = 1;
        assert_eq!(build_id(&b), None, "32 bits");
        b = good.clone();
        b[5] = 2;
        assert_eq!(build_id(&b), None, "big endian");
        b = good.clone();
        b[0x38..0x3a].copy_from_slice(&(MAX_HEADERS as u16 + 1).to_le_bytes());
        assert_eq!(build_id(&b), None, "too many headers");
        b = good.clone();
        b[0x38..0x3a].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(build_id(&b), None, "no headers");
        b = good.clone();
        b[0x36..0x38].copy_from_slice(&57u16.to_le_bytes());
        assert_eq!(build_id(&b), None, "a header's size that is not ELF64's");
        b = good.clone();
        b[0x20..0x28].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(build_id(&b), None, "a table past the head");
        b = good.clone();
        let ph = 64 + 56;
        b[ph + 8..ph + 16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(build_id(&b), None, "a note past the head");
        b = good.clone();
        b[ph + 32..ph + 40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(build_id(&b), None, "a note's size past the head");
        b = good.clone();
        b[0x180 + 4..0x180 + 8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(build_id(&b), None, "a descriptor past the note");
        b = good.clone();
        b[0x180..0x184].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(build_id(&b), None, "a name past the note");
        b = good.clone();
        b[0x180 + 12] = b'X';
        assert_eq!(build_id(&b), None, "another owner's note");
        b = good.clone();
        b[0x180 + 8..0x180 + 12].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(build_id(&b), None, "another kind of note");
        assert_eq!(build_id(&[0xffu8; 5000]), None);
    }

    #[test]
    fn a_head_past_the_bound_is_read_to_the_bound_alone() {
        let mut head = vec![0u8; MAX_HEAD];
        head[..4].copy_from_slice(b"\x7fELF");
        head[MAX_HEAD - 4..].copy_from_slice(b"UPX!");
        assert!(packed(&head));
        head[MAX_HEAD - 4..].copy_from_slice(b"\0\0\0\0");
        head[MAX_HEAD - 3..].copy_from_slice(b"UPX");
        assert!(!packed(&head));
        let mut long = vec![0u8; 1 << 20];
        long[..4].copy_from_slice(b"\x7fELF");
        long[MAX_HEAD..MAX_HEAD + 4].copy_from_slice(b"UPX!");
        assert!(!packed(&long), "UPX! past the head is not read");
        long[100..104].copy_from_slice(b"UPX!");
        assert!(packed(&long));
        let note_late = elf_with(&id(1), &vec![0u8; 1 << 20]);
        assert_eq!(build_id(&note_late), Some(&id(1)[..]));
    }

    #[test]
    fn a_synthetic_packed_head_is_told_and_a_plain_elf_is_not() {
        let mut upx = elf_with(&id(9), b"");
        upx.extend_from_slice(b"..UPX!..");
        let plain = elf_with(&id(9), b"");
        assert_eq!(exec_tell(b"/home/dev/work/tool", &upx, &BuildIds::EMPTY), Some(Tell::Packed));
        assert_eq!(exec_tell(b"/home/dev/work/tool", &plain, &BuildIds::EMPTY), None);
        let mut script = b"#!/bin/sh\n".to_vec();
        script.extend_from_slice(b"UPX!");
        assert_eq!(exec_tell(b"/home/dev/work/tool", &script, &BuildIds::EMPTY), None, "not an ELF file");
        assert!(!packed(b"\x7fEL"));
        assert!(!packed(b""));
        let copy = BuildIds::from_heads(&[(vec!["curl".into()], plain.clone())]);
        assert_eq!(exec_tell(b"/home/dev/work/update", &upx, &copy), Some(Tell::SystemCopy), "a copy is told before a packed file is");
    }

    #[test]
    fn the_tools_are_told_by_their_exact_paths_alone() {
        for p in ["/usr/bin/nohup", "/usr/bin/setsid"] {
            assert_eq!(tool_tell(p.as_bytes()), Some(Tell::DetachingTool), "{p}");
        }
        for p in ["/usr/bin/xdotool", "/usr/bin/wmctrl", "/usr/bin/Xvfb", "/usr/bin/xvfb-run", "/usr/bin/Xvnc"] {
            assert_eq!(tool_tell(p.as_bytes()), Some(Tell::ConcealingTool), "{p}");
        }
        assert_eq!((DETACHING.len(), CONCEALING.len()), (2, 5));
        for p in ["/home/dev/bin/nohup", "/usr/bin/nohup2", "/usr/sbin/nohup", "nohup", "/usr/bin/xdotool ", "/usr/bin/", "/usr/bin/xvfb"] {
            assert_eq!(tool_tell(p.as_bytes()), None, "{p}");
        }
        assert_eq!(run_of("/usr/bin/nohup"), None, "the decision does not use the tools until the daemon asks");
    }

    #[test]
    fn a_process_outside_every_session_is_never_judged() {
        let ids = ids_of(&["curl"], 1);
        let upx = {
            let mut h = elf_with(&id(9), b"");
            h.extend_from_slice(b"UPX!");
            h
        };
        let copy = elf_with(&id(1), b"");
        let t = tag();
        let cases: Vec<(&str, &[u8])> = vec![
            ("/home/dev/invoice\u{202e}gpj.sh", &[]),
            ("/home/dev/rep\u{200b}ort", &[]),
            ("/home/dev/name ", &[]),
            ("/home/dev/report.pdf", &[]),
            ("/tmp/sshd", &[]),
            ("/tmp/.hidden", &[]),
            ("/dev/shm/x", &[]),
            ("/home/dev/update", &copy),
            ("/home/dev/tool", &upx),
        ];
        for (p, head) in cases {
            let d = decide_exec_on(Some(&t), p.as_bytes(), head, &ids);
            assert_eq!((d.would, d.rule), (Verdict::Log, Some(RULE)), "{p}");
            let outside = decide_exec_on(None, p.as_bytes(), head, &ids);
            assert_eq!(outside, Decision::ALLOW, "{p}");
        }
        for p in ["/home/dev/invoice\u{202e}gpj.sh", "/home/dev/rep\u{200b}ort", "/home/dev/name ", "/tmp/.hidden"] {
            let d = decide_name_on(Some(&t), p.as_bytes());
            assert_eq!((d.would, d.rule, tell_of(&d).is_some()), (Verdict::Log, Some(RULE), true), "{p}");
            assert_eq!(decide_name_on(None, p.as_bytes()), Decision::ALLOW, "{p}");
        }
    }

    #[test]
    fn a_decision_names_its_tell_and_never_refuses() {
        let t = tag();
        for (p, want) in [("/a/x\u{202e}", Tell::BidiControl), ("/a/x\u{200b}", Tell::InvisibleCharacter), ("/a/x ", Tell::TrailingSpace), ("/tmp/.x", Tell::HiddenInTemp)] {
            let d = decide_name_on(Some(&t), p.as_bytes());
            assert_eq!(tell_of(&d), Some(want));
            assert_eq!((d.would, d.reason), (Verdict::Log, want.reason()));
        }
        assert_eq!(tell_of(&Decision::ALLOW), None);
        assert_eq!(tell_of(&Decision { would: Verdict::Deny, rule: Some("R-013"), reason: Tell::Packed.reason() }), None);
        assert_eq!(decide_name_on(Some(&t), b"/home/dev/main.rs"), Decision::ALLOW);
        assert_eq!(decide_exec_on(Some(&t), b"/home/dev/main", &[], &BuildIds::EMPTY), Decision::ALLOW);
    }

    #[test]
    fn the_folders_marked_are_the_folders_judged() {
        let judged: Vec<String> = TEMP.iter().map(|p| String::from_utf8_lossy(p).trim_end_matches('/').to_owned()).collect();
        let mut marked: Vec<String> = TEMP_FOLDERS.iter().map(|s| (*s).to_owned()).collect();
        marked.sort();
        let mut judged = judged;
        judged.sort();
        assert_eq!(marked, judged);
        assert_eq!(TEMP_FOLDERS, ["/dev/shm", "/tmp", "/var/tmp"]);
    }

    #[test]
    fn the_rules_words_are_the_ones_the_developer_is_given() {
        assert_eq!(TITLE, "Told of a Disguised Name or Program");
        assert_eq!(WHAT, "a disguised name or program");
        assert_eq!(log_line(), format!("Told of a disguised name or program (rule {RULE})."));
        assert!(log_line().is_ascii() && !log_line().contains(['\u{2013}', '\u{2014}']));
    }

    #[test]
    fn the_setting_off_removes_the_rule_and_told_keeps_it() {
        let t = tag();
        let d = decide_name_on(Some(&t), "/a/x\u{202e}".as_bytes());
        assert_eq!(shape(Setting::Told, d), d);
        assert_eq!(shape(Setting::Off, d), Decision::ALLOW);
        let other = Decision { would: Verdict::Deny, rule: Some("R-013"), reason: "x" };
        assert_eq!(shape(Setting::Off, other), other);
        assert_eq!(shape(Setting::Told, other), other);
        assert_eq!(Setting::default(), Setting::Told);
        assert_eq!((Setting::parse("off"), Setting::parse("told"), Setting::parse("refused"), Setting::parse("")), (Some(Setting::Off), Some(Setting::Told), None, None));
        assert!(Setting::Told.on() && !Setting::Off.on());
        assert_eq!((Setting::Off.name(), Setting::Told.name()), ("off", "told"));
    }

    #[test]
    fn the_bounds_on_a_path_and_a_name_are_exact() {
        // A path of exactly `n` bytes, folders of one letter, its name ending
        // in a bidirectional control.
        let with_len = |n: usize| {
            let tail = "/x\u{202e}";
            let fill = n - tail.len();
            let mut s = "/a".repeat(fill / 2);
            if fill % 2 == 1 {
                s.push('b');
            }
            s.push_str(tail);
            assert_eq!(s.len(), n);
            s
        };
        for (n, want) in [(MAX_PATH - 1, Some(Tell::BidiControl)), (MAX_PATH, Some(Tell::BidiControl)), (MAX_PATH + 1, None), (MAX_PATH + 100, None)] {
            let p = with_len(n);
            assert_eq!(name_tell(p.as_bytes()), want, "{n}");
            assert_eq!(exec_tell(p.as_bytes(), &[], &BuildIds::EMPTY), want, "{n}");
        }
        let named = |n: usize| format!("/{}\u{202e}", "a".repeat(n - 3));
        assert_eq!(name_tell(named(MAX_NAME).as_bytes()), Some(Tell::BidiControl));
        assert_eq!(name_tell(named(MAX_NAME + 1).as_bytes()), None);
        assert_eq!(exec_tell(named(MAX_NAME).as_bytes(), &[], &BuildIds::EMPTY), Some(Tell::BidiControl));
        assert_eq!(exec_tell(named(MAX_NAME + 1).as_bytes(), &[], &BuildIds::EMPTY), None);
    }

    #[test]
    fn hostile_input_costs_no_more_than_a_small_bound() {
        let ids = ids_of(&["curl"], 1);
        let mib = vec![b'a'; 1 << 20];
        let comps: Vec<u8> = b"/.a".iter().copied().cycle().take(3 << 20).collect();
        let combining: Vec<u8> = std::iter::once(b'/').chain("\u{301}".bytes().cycle().take(2 << 20)).collect();
        let bidi: Vec<u8> = std::iter::once(b'/').chain("\u{202e}".bytes().cycle().take(1 << 20)).collect();
        // The longest a path is judged: every folder a dot name, below a temporary one.
        let deep: Vec<u8> = b"/tmp/".iter().copied().chain(b".x/".iter().copied().cycle().take(MAX_PATH - 6)).chain(*b"y").collect();
        assert!(deep.len() <= MAX_PATH);
        let name_max: Vec<u8> = b"/tmp/".iter().copied().chain(std::iter::repeat_n(b'a', MAX_NAME - 3)).chain("\u{301}".bytes()).collect();
        let upx_late: Vec<u8> = b"\x7fELF".iter().copied().chain(std::iter::repeat_n(b'U', 1 << 20)).collect();
        let t = tag();
        let began = crate::cputime::thread_time();
        for p in [&mib[..], &comps, &combining, &bidi] {
            assert_eq!(name_tell(p), None);
            assert_eq!(exec_tell(p, &mib, &ids), None);
            assert_eq!(decide_exec_on(Some(&t), p, &mib, &ids), Decision::ALLOW);
        }
        for _ in 0..50 {
            assert_eq!(name_tell(&deep), Some(Tell::HiddenInTemp));
            assert_eq!(exec_tell(&deep, &mib, &ids), Some(Tell::HiddenInTemp));
            assert_eq!(exec_tell(&name_max, &mib, &ids), None);
        }
        assert!(!packed(&upx_late));
        assert_eq!(build_id(&mib), None);
        let took = crate::cputime::thread_time() - began;
        assert!(took < std::time::Duration::from_millis(200), "{took:?}");
    }
}
