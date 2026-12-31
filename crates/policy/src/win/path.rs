//! A Windows name as the place it names.
//!
//! Sources, from Microsoft Learn: "Naming Files, Paths, and Namespaces",
//! "Maximum Path Length Limitation" (`windows/win32/fileio/`), "File Streams",
//! "File path formats on Windows systems" (`dotnet/standard/io/`),
//! "Working across file systems" (`windows/wsl/filesystems`), "DOS to NT: A
//! Path's Journey" (`archive/blogs/jeremykuhne/`, for the forms of one file
//! behind `\\?\`, `\\.\`, `\??\` and `\\?\GLOBALROOT`), "Local and Global
//! MS-DOS Device Names" (`windows-hardware/drivers/kernel/`, for
//! `\DosDevices\Global`), "Special shared resources"
//! (`previous-versions/windows/it-pro/windows-server-2003/cc775533`, for
//! `ADMIN$`, `IPC$`, `PRINT$` and a drive's `$` share) and "Application
//! Compatibility: Junction Points and Backup Applications"
//! (`previous-versions/bb756982`, for the legacy folders that are links). What
//! those pages do not say is marked unverified.
//!
//! A name arrives in many spellings: either slash, any case, `.` and `..`,
//! trailing periods and spaces, a stream, an 8.3 alias, and a prefix that
//! turns normalisation off or names the device the volume is on. Every one is
//! read as the place Windows would open, and where a spelling could be read
//! more than one way, as all of them: a name is never read as fewer places
//! than the file system could take it for (superset matching).
//!
//! The order a string is resolved in, which [`resolve_all`] follows and no
//! other function repeats:
//!
//! 1. The prefix kind is read off the string as written: `\\?\` and `\\.\`
//!    (Win32 device paths), `\??\`, `\GLOBAL??\`, `\DosDevices\`, `\Device\`
//!    and `\SystemRoot\` (NT names), a drive, a UNC share, `\\wsl$`.
//! 2. A string that starts with one separator is read as a folder on the
//!    current drive, `..` applied lexically first, and also, where it starts
//!    with an NT name, as that NT name (the object manager applies `..` to the
//!    name as a whole, so it is applied before and after the first component).
//!    A device path has its `..` applied below its first component before any
//!    link is followed.
//! 3. The links are followed: `Global`, `GLOBALROOT`, `??`, `DosDevices`, then
//!    a device, a drive, a volume, a pipe or `UNC`. A link or device this
//!    model does not know is read as itself and as each count of its leading
//!    components, none to [`LINK_SKIP`], that may belong to it.
//! 4. Each component then has its stream cut, its trailing periods and spaces
//!    trimmed and its 8.3 shape noted; an alias is expanded when the name is
//!    judged ([`Located::readings`]).
//! 5. Legacy junctions below a profile are followed by [`super::profile`].
//!
//! What Windows does at a step that the pages cited do not say is read both
//! ways, and the reading that would narrow a place is never the only one.
//! Names too many or too long to read are [`Resolution::cut`] and are judged
//! as the strictest there is.
//!
//! What a string does not say is the caller's: a name relative to the current
//! directory or to a drive's (`C:name`), a name with a variable in it
//! (`%USERPROFILE%`, `$env:APPDATA`), a DNS name that resolves to this machine
//! (`localtest.me`, `127.0.0.1.nip.io`), a share this machine makes of a folder
//! under a name of its own, and a drive made by `subst` or by mapping a share.
//! None is read as a place here; the sensor gives the full name the file system
//! has for the file.
//!
//! Two things a string cannot show are left to the sensor: a junction, a
//! symbolic link or a hard link, for which it passes every name a file is
//! known by and the strictest decides; and which long name an alias stands
//! for, which the sensor expands where it can, by asking for the normalised
//! name.

use super::names::{self, Short};
use super::ports::{Dest, This, parse_dest};

/// How many leading components below the root an 8.3 alias is expanded in. No
/// place in any table names a component deeper than this.
pub const EXPANDED_DEPTH: usize = 16;

/// How many long names one alias is expanded to: the caller's own first. An
/// alias of fewer than three letters or digits, or a hashed one, can stand for
/// more known names than this, and then the name is cut ([`Readings::cut`]).
pub const PER_ALIAS: usize = 16;

/// How many readings of one name are made: the product of the expansions
/// above, at most this many. A name that would make more is cut.
pub const MAX_READINGS: usize = 128;

/// The most work the readings of all the forms of one string may come to together
/// (each form's is [`WORK`]).
pub const FORMS_WORK: usize = 1 << 21;

/// The most components a name may have: no tree of folders on Windows nears it
/// (a path is at most 32,767 characters, and a registry tree 512 levels deep),
/// and none of the tables names a place deeper than a few. A name with more is
/// not read, and is cut ([`Resolution::cut`]): its work, which is a copy of each
/// component for each form it may be read as, is bounded by this and not by its length.
pub const MAX_DEPTH: usize = 512;

/// The most work the readings of one name may come to: their number times the
/// characters of the name. A name that would take more is cut
/// ([`Readings::cut`]); no name Windows takes is near it, since the longest is
/// 32,767 characters and has a few readings.
pub const WORK: usize = 1 << 20;

/// The longest string read as a name, in bytes: a name is at most 32,767
/// characters, which a character takes at most three bytes of in UTF-8. A
/// longer one names nothing Windows has, and is judged as the strictest name
/// there is, without being read.
pub const MAX_INPUT: usize = 3 * 32_767 + 64;

/// What the machine tells that a string does not. A drive letter that `subst`
/// or a mapped network drive made is no fact it knows: the sensor gives the
/// name of the volume or the share, as it gives every name a file has.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    /// The NT device of each volume, in lower case (`harddiskvolume3`,
    /// `volume{guid}`), and the drive letter it is mounted as, in lower case.
    pub volumes: Vec<(String, char)>,
    /// The names this machine is reached by in a UNC path, in lower case: its
    /// host name, its full name and its addresses. The loopback range, the
    /// unspecified address and `localhost` always are, in every form an
    /// address is written in ([`super::ports`]); and so is any name that
    /// starts with a listed host name that has no dot, then a dot.
    pub machine: Vec<String>,
}

impl Facts {
    fn drive_of(&self, device: &str) -> Option<char> {
        self.volumes.iter().find(|(d, _)| d == device).map(|(_, c)| *c)
    }

    /// Whether `server`, as a UNC path gives it, is this machine.
    fn is_this_machine(&self, server: &str) -> bool {
        let mut this = This::default();
        for m in &self.machine {
            match parse_dest(m) {
                Dest::Addr(a) => this.addresses.push(a),
                Dest::Name(n) => this.names.push(n),
            }
        }
        let dest = parse_dest(server);
        if this.is(&dest) {
            return true;
        }
        let Dest::Name(name) = dest else { return false };
        let name = crate::net::canonical(&name);
        // Its host name, in the domain it is in or another it is reached in.
        this.names.iter().map(|m| crate::net::canonical(m)).filter(|m| !m.contains('.')).any(|m| name.strip_prefix(m.as_str()).is_some_and(|rest| rest.starts_with('.')))
    }
}

/// Where a name starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Root {
    /// A drive, `c`.
    Drive(char),
    /// No drive: the root of the current drive, or any volume's, which a
    /// shadow copy's name or a device not mapped to a drive also gives.
    Rooted,
    /// A share on another machine, both folded.
    Unc { server: String, share: String },
    /// A volume by its GUID, `volume{...}`, not mapped to a drive.
    Volume(String),
}

impl Root {
    /// Whether a name from this root could be a name from `other`: the same
    /// root, or one that does not say which volume.
    pub fn could_be(&self, other: &Root) -> bool {
        self == other
            || matches!((self, other), (Root::Rooted, _) | (_, Root::Rooted))
            || matches!((self, other), (Root::Volume(_), Root::Drive(_)) | (Root::Drive(_), Root::Volume(_)))
    }
}

/// One component of a name, folded and with its trailing periods and spaces
/// and its stream taken off.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub name: String,
    /// Its 8.3 alias shape, if it has one.
    pub short: Option<Short>,
}

/// A name in the file namespace, not yet expanded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Located {
    pub root: Root,
    pub parts: Vec<Part>,
    /// The legacy device a component names, in upper case: the name opens the
    /// device, or a file of that name where Windows allows one, so it is
    /// judged as both.
    pub device: Option<String>,
    /// The other names the same string could be read as, where it does not say
    /// which: a name below a device this model does not know the name of, which
    /// may be more than one component; a name with a NUL in it, which one layer
    /// of Windows reads to its end and another reads whole. Each is judged as
    /// the first is. They have none of their own.
    pub others: Vec<Located>,
    /// The string was longer than [`MAX_INPUT`] and was not read: it has no
    /// components, and its readings are cut.
    pub oversize: bool,
}

impl Located {
    /// This name and every other it could be read as.
    pub fn each(&self) -> impl Iterator<Item = &Located> {
        std::iter::once(self).chain(&self.others)
    }
}

/// Why no place can be named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    Empty,
    /// It starts with neither a drive, a share nor a separator: it is
    /// relative to a directory this string does not give.
    Relative,
    /// `C:name`: relative to the current directory on drive C.
    DriveRelative,
    /// An NT device this model does not know the namespace of.
    UnknownDevice,
}

/// What a string names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Parsed {
    Located(Located),
    /// A Linux path inside a distribution, reached by `\\wsl$\DISTRO\...`. It
    /// is judged by Linux's own rules, case and all.
    Wsl { distro: String, linux: String },
    /// A device, not a file: `CON`, `\\.\COM1`, `\\.\PhysicalDrive0`.
    Device(String),
    /// A named pipe, `\\.\pipe\NAME`, by its folded name.
    Pipe(String),
    Unplaced(Why),
}

/// One reading of a name: exactly the components Windows could open it as.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name {
    pub root: Root,
    pub parts: Vec<String>,
    pub device: Option<String>,
}

impl Name {
    /// The components below `prefix`, if the name lies there: compared as
    /// folded names.
    pub fn below(&self, prefix: &[&str]) -> Option<&[String]> {
        let n = prefix.len();
        (self.parts.len() >= n && self.parts.iter().zip(prefix).all(|(a, b)| a.as_str() == *b)).then(|| &self.parts[n..])
    }

    /// The name written once, in its own canonical form. Read again, it is
    /// the same name.
    pub fn render(&self) -> String {
        let mut out = match &self.root {
            Root::Drive(c) => format!("{c}:\\"),
            // A first component that is an NT prefix would be read as one.
            Root::Rooted if self.parts.first().is_some_and(|p| nt_root(p)) => "\\\\.\\root\\".to_owned(),
            Root::Rooted => "\\".to_owned(),
            Root::Unc { server, share } => format!("\\\\{server}\\{share}\\"),
            Root::Volume(guid) => format!("\\\\?\\{guid}\\"),
        };
        for (i, p) in self.parts.iter().enumerate() {
            if i > 0 {
                out.push('\\');
            }
            out.push_str(p);
        }
        // A last component of periods and spaces is only kept before a
        // separator.
        if self.parts.last().is_some_and(|p| only_periods_and_spaces(p)) {
            out.push('\\');
        }
        out
    }
}

fn is_sep(c: char) -> bool {
    c == '\\' || c == '/'
}

/// The pieces of a string between separators, either kind, none empty.
fn tokens(s: &str) -> Vec<&str> {
    s.split(is_sep).filter(|t| !t.is_empty()).collect()
}

/// `toks` with `.` dropped and `..` taken to remove the one before it, never
/// one of the first `floor`, as Win32 does lexically before it forms an NT name.
/// A `..` that removes nothing is dropped.
fn normalise<'a>(toks: &[&'a str], floor: usize) -> Vec<&'a str> {
    let mut out: Vec<&str> = Vec::with_capacity(toks.len());
    for t in toks {
        match names::split_stream(t).0 {
            "." => {}
            ".." => {
                if out.len() > floor {
                    out.pop();
                }
            }
            _ => out.push(t),
        }
    }
    out
}

/// The components of `toks`, each with its stream cut off, folded, with its
/// trailing periods and spaces taken off. `trailing` says the name ended in a
/// separator, which keeps a last component of nothing else but periods and spaces.
fn components_from(toks: &[&str], trailing: bool) -> (Vec<Part>, Option<String>) {
    let mut parts: Vec<Part> = Vec::new();
    let mut device = None;
    for raw in toks {
        let (name, _stream) = names::split_stream(raw);
        match name {
            "" | "." => continue,
            ".." => {
                parts.pop();
                continue;
            }
            _ => {}
        }
        if device.is_none() {
            device = names::reserved_device(name);
        }
        let folded = names::fold(names::trim_end(name));
        parts.push(Part { short: names::short_form(&folded), name: folded });
    }
    // A path that does not end in a separator loses every trailing period and
    // space once its relative components are evaluated, so a last component
    // of nothing else is gone (one in the middle of a path is a name).
    if !trailing && parts.last().is_some_and(|p| only_periods_and_spaces(&p.name)) {
        parts.pop();
    }
    (parts, device)
}

fn only_periods_and_spaces(name: &str) -> bool {
    name.chars().all(|c| c == '.' || c == ' ')
}

/// A drive letter and its colon, as a root: `C:`.
fn drive_letter(s: &str) -> Option<char> {
    let mut it = s.chars();
    match (it.next(), it.next(), it.next()) {
        (Some(c), Some(':'), None) if c.is_ascii_alphabetic() => Some(c.to_ascii_lowercase()),
        _ => None,
    }
}

/// What a name in the object manager's chain of links is, by one component.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Word {
    /// A link back to a directory the name is already in, or to the root of
    /// the namespace, or a directory of the root that holds links of its own:
    /// `Global`, `GLOBALROOT`, `??`, `GLOBAL??`, `DosDevices`, `ArcName`,
    /// `Sessions` (the last two unverified).
    Link,
    Device,
    SystemRoot,
    Unc,
    Pipe,
    Drive(char),
    Volume(String),
    HardDisk(String),
    Other,
}

/// The word a component is, read as written and with its trailing periods and
/// spaces taken off, since whether Win32 trims a root segment of a device path
/// is unverified: either reading that is a word is it.
fn word(token: &str) -> Word {
    let plain = names::fold(token);
    let trimmed = names::fold(names::trim_end(token));
    for cand in [&plain, &trimmed] {
        match cand.as_str() {
            "global" | "global??" | "??" | "dosdevices" | "globalroot" | "arcname" | "sessions" => return Word::Link,
            "device" => return Word::Device,
            "systemroot" => return Word::SystemRoot,
            "unc" => return Word::Unc,
            "pipe" => return Word::Pipe,
            _ => {}
        }
        if let Some(d) = drive_letter(cand) {
            return Word::Drive(d);
        }
        if cand.starts_with("volume{") && cand.ends_with('}') {
            return Word::Volume(cand.clone());
        }
        if cand.starts_with("harddiskvolume") {
            return Word::HardDisk(cand.clone());
        }
    }
    Word::Other
}

/// Whether a component at the start of a rooted name is one the object
/// manager's own names begin with.
fn nt_root(token: &str) -> bool {
    matches!(names::fold(token).as_str(), "??" | "global??" | "dosdevices" | "device" | "systemroot" | "arcname" | "sessions")
}

/// How many readings one string may have: past this many it is cut.
const MAX_FORMS: usize = 48;

/// How many leading components of a name below a link this model does not know
/// may be the link's own. Such a name is read as each count from none to this
/// many, so that a place below a directory of links (`ArcName\...`,
/// `Sessions\N\DosDevices\LUID\...`) is found whatever the depth of the
/// directory, never as one component.
pub const LINK_SKIP: usize = 4;

/// How many steps the chain of links is followed in, and how many characters of
/// components all the readings of one string may come to.
const FORM_STEPS: usize = 512;
const FORM_WORK: usize = 1 << 21;

/// What the readings of a string are, in the order Win32 and the object manager
/// apply their rules, each ambiguity read both ways.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolution {
    pub forms: Vec<Parsed>,
    /// More readings than are kept, or a string too long to read: the name is judged as the strictest there is.
    pub cut: bool,
}

struct Resolver<'f> {
    facts: &'f Facts,
    out: Vec<Parsed>,
    cut: bool,
    steps: usize,
    work: usize,
    trailing: bool,
}

impl Resolver<'_> {
    fn push(&mut self, p: Parsed) {
        if self.out.contains(&p) {
            return;
        }
        if self.out.len() >= MAX_FORMS {
            self.cut = true;
            return;
        }
        self.out.push(p);
    }

    fn located(&mut self, root: Root, toks: &[&str]) {
        if toks.len() > MAX_DEPTH {
            self.cut = true;
            return;
        }
        self.work = self.work.saturating_add(toks.iter().map(|t| t.len() + 1).sum::<usize>());
        if self.work > FORM_WORK {
            self.cut = true;
            return;
        }
        let (parts, device) = components_from(toks, self.trailing);
        self.push(Parsed::Located(Located { root, parts, device, others: Vec::new(), oversize: false }));
    }

    fn system_root(&mut self, tail: &[&str]) {
        let mut all: Vec<&str> = Vec::with_capacity(tail.len() + 1);
        all.push("windows");
        all.extend_from_slice(tail);
        self.located(Root::Rooted, &all);
    }

    fn spent(&mut self) -> bool {
        self.steps += 1;
        if self.steps > FORM_STEPS {
            self.cut = true;
        }
        self.cut
    }

    /// What the object manager makes of `toks`, from the links of its namespace.
    /// `after_link` says a link or a device has been named already, so that a
    /// first component this model does not know is that link's name.
    fn follow(&mut self, toks: &[&str], after_link: bool) {
        let mut toks = toks;
        let mut after_link = after_link;
        loop {
            if self.spent() {
                return;
            }
            let Some((first, tail)) = toks.split_first() else {
                self.push(Parsed::Unplaced(Why::Empty));
                return;
            };
            match word(first) {
                Word::Link => {
                    toks = tail;
                    after_link = true;
                }
                Word::Device => return self.device(tail),
                Word::SystemRoot => return self.system_root(tail),
                Word::Unc => return self.unc(tail),
                Word::Pipe => return self.push(Parsed::Pipe(pipe_name(tail))),
                Word::Drive(c) => return self.located(Root::Drive(c), tail),
                Word::Volume(f) => {
                    let root = self.facts.drive_of(&f).map_or(Root::Volume(f), Root::Drive);
                    return self.located(root, tail);
                }
                Word::HardDisk(d) => {
                    let root = self.facts.drive_of(&d).map_or(Root::Rooted, Root::Drive);
                    return self.located(root, tail);
                }
                Word::Other => return self.unknown(toks, after_link),
            }
        }
    }

    /// A name that begins with a link or a device this model does not know. It
    /// is read as having none, one, two, three or four components of its own
    /// before the place, each count read on from where it stops: the place may
    /// be below any of them. The first is the link's name alone, where one was
    /// named.
    fn unknown(&mut self, toks: &[&str], after_link: bool) {
        if self.spent() {
            return;
        }
        if toks.len() == 1 && after_link {
            // A device by a name of its own: `\\.\COM1`, `\\.\PhysicalDrive0`.
            self.push(Parsed::Device(names::reserved_device(toks[0]).unwrap_or_else(|| names::fold(toks[0]).to_uppercase())));
            return;
        }
        let order: [usize; LINK_SKIP + 1] = if after_link { [1, 0, 2, 3, 4] } else { [0, 1, 2, 3, 4] };
        for k in order {
            let Some(rest) = toks.get(k..).filter(|r| !r.is_empty()) else { continue };
            // A name that is a place by the links is that first; one that is only a folder of NT's own names is
            // that first, so that what is written out as a folder is read as one.
            let known = k > 0 && word(rest[0]) != Word::Other;
            if known && !nt_root(rest[0]) {
                self.follow(rest, true);
            }
            self.located(Root::Rooted, rest);
            if known && nt_root(rest[0]) {
                self.follow(rest, true);
            }
        }
    }

    /// What follows `\Device\`. The device of a volume is a drive if the machine
    /// says which, and any volume's root if it does not: a shadow copy of a
    /// volume is judged as the live volume, whichever it is (the form of its
    /// name is unverified here). The UNC providers' devices are followed to the
    /// server and share (unverified); any other device is unknown.
    fn device(&mut self, toks: &[&str]) {
        let Some((d, tail)) = toks.split_first() else {
            self.push(Parsed::Unplaced(Why::Empty));
            return;
        };
        let f = names::fold(d);
        match f.as_str() {
            "namedpipe" => return self.push(Parsed::Pipe(pipe_name(tail))),
            "mup" | "lanmanredirector" => return self.unc(after_redirector(tail)),
            _ => {}
        }
        if f.starts_with("harddiskvolume") {
            let root = self.facts.drive_of(&f).map_or(Root::Rooted, Root::Drive);
            return self.located(root, tail);
        }
        if tail.is_empty() {
            return self.push(Parsed::Device(f.to_uppercase()));
        }
        self.unknown(toks, true);
    }

    /// What follows the two separators of a UNC path, or `UNC\`: the server, the
    /// share, and the names below it, which `..` cannot climb out of.
    fn unc(&mut self, toks: &[&str]) {
        let Some((server, after)) = toks.split_first() else {
            self.push(Parsed::Unplaced(Why::Empty));
            return;
        };
        let s = names::fold(names::trim_end(server));
        // `.` and `?` after two separators are a device path's, not a server's.
        if matches!(s.as_str(), "." | "?") {
            self.push(Parsed::Unplaced(Why::UnknownDevice));
            return;
        }
        let (share, tail) = after.split_first().map_or(("", &[][..]), |(s, t)| (*s, t));
        let tail = normalise(tail, 0);
        // A distribution's files, from Windows (`\\wsl$`; `\\wsl.localhost` is unverified here).
        if s == "wsl$" || s == "wsl.localhost" {
            return self.wsl(share, &tail);
        }
        let mut special = false;
        if self.facts.is_this_machine(&s) {
            // `\\localhost\c$\` is this machine's drive C: ("Ways to refer to the same file"), `ADMIN$` its Windows
            // folder and `IPC$` its named pipes ("Special shared resources"; the pipe's name below `IPC$` and as
            // `\\host\pipe\NAME` are unverified). A share with its trailing periods and spaces off is read too.
            for cand in [names::fold(share), names::fold(names::trim_end(share))] {
                if let Some(drive) = cand.strip_suffix('$').and_then(|d| drive_letter(&format!("{d}:"))) {
                    self.located(Root::Drive(drive), &tail);
                    special = true;
                    continue;
                }
                match cand.as_str() {
                    "admin$" => {
                        self.system_root(&tail);
                        special = true;
                    }
                    "pipe" => {
                        self.push(Parsed::Pipe(pipe_name(&tail)));
                        special = true;
                    }
                    "ipc$" => {
                        let below = tail.split_first().filter(|(f, _)| names::fold(f) == "pipe").map_or(&tail[..], |(_, b)| b);
                        self.push(Parsed::Pipe(pipe_name(below)));
                        special = true;
                    }
                    _ => {}
                }
            }
        }
        if !special {
            self.located(Root::Unc { server: s, share: names::fold(share) }, &tail);
        }
    }

    /// A Linux path inside a distribution, as Win32 trims it (each component of
    /// its trailing periods and spaces) and as it is written, which is how a
    /// verbatim name keeps it: both are judged.
    fn wsl(&mut self, share: &str, tail: &[&str]) {
        let distro = names::fold(share);
        for trim in [true, false] {
            let comps: Vec<&str> = tail.iter().map(|c| if trim { names::trim_end(c) } else { c }).filter(|c| !c.is_empty()).collect();
            self.push(Parsed::Wsl { distro: distro.clone(), linux: format!("/{}", comps.join("/")) });
        }
    }
}

/// A named pipe's name: its components, folded, joined by backslashes.
fn pipe_name(toks: &[&str]) -> String {
    let (parts, _) = components_from(&normalise(toks, 0), true);
    parts.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join("\\")
}

/// A name below the redirector's device starts with its own components,
/// `;LanmanRedirector` and `;X:` and a logon number, before the server
/// (unverified): each that begins with a semicolon is skipped.
fn after_redirector<'a, 'b>(toks: &'b [&'a str]) -> &'b [&'a str] {
    let at = toks.iter().position(|t| !t.starts_with(';')).unwrap_or(toks.len());
    &toks[at..]
}

/// The readings of a string, in the order Win32 and the object manager apply
/// their rules: the prefix kind is read off the string as written; for a name
/// that is NT's, `..` is applied first lexically as Win32 does (to the whole name,
/// and to the name below its first component, since which is unverified for a
/// device path) before the links are followed; the links are followed, a link
/// not known read as consuming from none to [`LINK_SKIP`] components; and each
/// component then has its stream cut, its trailing periods and spaces trimmed
/// and its 8.3 shape noted. A name that begins with an NT name is read as the
/// Win32 path on the current drive that it also is. A NUL ends a name for the
/// Win32 layer and is a character in one for the native layer, so a name with
/// one is read both ways, the second with the NUL as the replacement character.
/// Pure, bounded in readings and work, and never panics.
pub fn resolve_all(input: &str, facts: &Facts) -> Resolution {
    if input.len() > MAX_INPUT {
        return Resolution { forms: vec![Parsed::Located(Located { root: Root::Rooted, parts: Vec::new(), device: None, others: Vec::new(), oversize: true })], cut: true };
    }
    let mut r = Resolver { facts, out: Vec::new(), cut: false, steps: 0, work: 0, trailing: false };
    match input.find('\0') {
        None => resolve_one(input, &mut r),
        Some(nul) => {
            resolve_one(&input[..nul], &mut r);
            resolve_one(&input.replace('\0', "\u{FFFD}"), &mut r);
        }
    }
    // What names no place is only said where nothing else is read, and then the last way said (of the whole name).
    if r.out.iter().any(|f| !matches!(f, Parsed::Unplaced(_))) {
        r.out.retain(|f| !matches!(f, Parsed::Unplaced(_)));
    } else if let Some(last) = r.out.pop() {
        r.out = vec![last];
    }
    if r.out.is_empty() {
        r.out.push(Parsed::Unplaced(Why::Empty));
    }
    Resolution { forms: r.out, cut: r.cut }
}

fn resolve_one(input: &str, r: &mut Resolver<'_>) {
    if input.is_empty() {
        r.push(Parsed::Unplaced(Why::Empty));
        return;
    }
    r.trailing = input.ends_with(is_sep);
    let b = input.as_bytes();
    let sep = |i: usize| b.get(i).is_some_and(|&c| c == b'\\' || c == b'/');
    if sep(0) && sep(1) {
        // `\\?\` and `\\.\`: the DOS device path. The first skips normalisation and the second does not; both are
        // read as normalised, which only ever reads more places, and the first component after the prefix as a
        // link, with `..` stopping at it and not.
        if matches!(b.get(2), Some(b'?' | b'.')) && (sep(3) || b.len() == 3) {
            let toks = tokens(input.get(4..).unwrap_or(""));
            let (deep, shallow) = (normalise(&toks, 0), normalise(&toks, 1));
            r.follow(&deep, true);
            if deep != shallow {
                r.follow(&shallow, true);
            }
            if toks.is_empty() {
                r.push(Parsed::Unplaced(Why::Empty));
            }
            return;
        }
        r.unc(&tokens(&input[2..]));
        return;
    }
    if sep(0) {
        // A name that starts with one separator is the root of the current drive, and where it starts with one of
        // NT's names, also that name: `\??\`, `\GLOBAL??\` and `\DosDevices\` are the NT names of the DOS device
        // directory, `\Device\` of the devices themselves and `\SystemRoot\` of the Windows folder (the first three's
        // spelling and the last are unverified).
        let toks = tokens(input);
        let rooted = normalise(&toks, 0);
        let shallow = normalise(&toks, 1);
        let chain_first = rooted.first().is_some_and(|t| nt_root(t));
        if !chain_first {
            r.located(Root::Rooted, &rooted);
        }
        for variant in [&rooted, &shallow] {
            if variant.first().is_some_and(|t| nt_root(t)) && (std::ptr::eq(variant, &rooted) || rooted != shallow) {
                r.follow(variant, false);
            }
        }
        if chain_first {
            r.located(Root::Rooted, &rooted);
        }
        return;
    }
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        if sep(2) {
            r.located(Root::Drive(b[0].to_ascii_lowercase() as char), &normalise(&tokens(&input[3..]), 0));
        } else {
            r.push(Parsed::Unplaced(Why::DriveRelative));
        }
        return;
    }
    let first = input.split(is_sep).next().unwrap_or("");
    match names::reserved_device(names::split_stream(first).0) {
        Some(device) => r.push(Parsed::Device(device)),
        None => r.push(Parsed::Unplaced(Why::Relative)),
    }
}

/// The name a string gives, with nothing known of the machine.
pub fn parse(input: &str) -> Parsed {
    parse_with(input, &Facts::default())
}

/// The first reading of a string, the other readings that are names in it
/// ([`Located::others`]), and whether they are all there are ([`Located::oversize`]
/// is set where they are not). Every reading is [`resolve_all`]'s.
pub fn parse_with(input: &str, facts: &Facts) -> Parsed {
    let Resolution { mut forms, cut } = resolve_all(input, facts);
    let rest: Vec<Located> = forms
        .iter()
        .skip(1)
        .filter_map(|f| match f {
            Parsed::Located(l) => Some(l.clone()),
            _ => None,
        })
        .collect();
    match forms.swap_remove(0) {
        Parsed::Located(mut l) => {
            l.others = rest;
            l.oversize |= cut;
            Parsed::Located(l)
        }
        // A string cut before any form of it was made is still a name that was not read, not one that names no place.
        _ if cut => Parsed::Located(Located { root: Root::Rooted, parts: Vec::new(), device: None, others: Vec::new(), oversize: true }),
        other => other,
    }
}

impl Located {
    /// Every name this could be read as. An 8.3 alias in the first
    /// [`EXPANDED_DEPTH`] components is read as each name in `extra` or
    /// [`names::KNOWN`] it could stand for, and as itself only where it stands
    /// for none, since no table holds a name with a tilde in it. At most
    /// [`MAX_READINGS`] readings are made. Where an alias could stand for more
    /// than [`PER_ALIAS`] names, the product of the aliases' names is more
    /// than the readings made, or the readings would come to more than [`WORK`]
    /// characters, the readings are not all there are:
    /// [`Readings::cut`] says so, and the caller judges the name as the
    /// strictest it could be.
    pub fn readings<'a>(&'a self, extra: &[&str]) -> Readings<'a> {
        let mut cut = false;
        let alts: Vec<Vec<String>> = self
            .parts
            .iter()
            .take(EXPANDED_DEPTH)
            .map(|p| {
                let mut v: Vec<String> = Vec::new();
                if let Some(short) = &p.short {
                    let (names, more) = short.stands_for(extra, PER_ALIAS);
                    cut |= more;
                    v = names;
                }
                if v.is_empty() {
                    v.push(p.name.clone());
                }
                v
            })
            .collect();
        cut |= self.oversize;
        let product = alts.iter().fold(1usize, |n, v| n.saturating_mul(v.len()));
        let weight: usize = self.parts.iter().map(|p| p.name.len() + 1).sum();
        cut |= product > MAX_READINGS || product.saturating_mul(weight) > WORK;
        Readings { located: self, counter: vec![0; alts.len()], alts, emitted: 0, done: false, cut }
    }
}

/// The readings of a name, made one at a time.
pub struct Readings<'a> {
    located: &'a Located,
    alts: Vec<Vec<String>>,
    counter: Vec<usize>,
    emitted: usize,
    done: bool,
    cut: bool,
}

impl Readings<'_> {
    /// The characters the readings come to: how many are made times the characters of the name.
    pub fn work(&self) -> usize {
        let product = self.alts.iter().fold(1usize, |n, v| n.saturating_mul(v.len())).min(MAX_READINGS);
        product.saturating_mul(self.located.parts.iter().map(|p| p.name.len() + 1).sum::<usize>())
    }

    /// Whether the name could be read as more than the readings made.
    pub fn cut(&self) -> bool {
        self.cut
    }
}

impl Iterator for Readings<'_> {
    type Item = Name;

    fn next(&mut self) -> Option<Name> {
        if self.done || self.emitted >= MAX_READINGS {
            return None;
        }
        let parts = self
            .located
            .parts
            .iter()
            .enumerate()
            .map(|(i, p)| match self.alts.get(i) {
                Some(alts) => alts[self.counter[i]].clone(),
                None => p.name.clone(),
            })
            .collect();
        // The last component changes fastest.
        let mut at = self.counter.len();
        loop {
            if at == 0 {
                self.done = true;
                break;
            }
            at -= 1;
            self.counter[at] += 1;
            if self.counter[at] < self.alts[at].len() {
                break;
            }
            self.counter[at] = 0;
        }
        self.emitted += 1;
        Some(Name { root: self.located.root.clone(), parts, device: self.located.device.clone() })
    }
}

/// Whether `a` and `b` could name one place: some reading of each, with the
/// other's names to expand aliases against, has a root that could be the
/// other's and the same components. A name that is cut ([`Resolution::cut`]) is
/// the same place as nothing: what trusts a name must not trust one that cannot
/// be read, and what refuses one judges it by [`super::places`], which refuses
/// a cut name whole.
pub fn same_place(a: &str, b: &str, facts: &Facts) -> bool {
    let (ra, rb) = (resolve_all(a, facts), resolve_all(b, facts));
    if ra.cut || rb.cut {
        return false;
    }
    let located = |r: &Resolution| -> Vec<Located> {
        r.forms
            .iter()
            .filter_map(|f| match f {
                Parsed::Located(l) => Some(l.clone()),
                _ => None,
            })
            .collect()
    };
    let names_of = |l: &Located| l.parts.iter().map(|p| p.name.clone()).collect::<Vec<_>>();
    let (la, lb) = (located(&ra), located(&rb));
    let (mut found, mut cut) = (false, false);
    for a in &la {
        for b in &lb {
            let (na, nb) = (names_of(a), names_of(b));
            let (va, vb): (Vec<&str>, Vec<&str>) = (na.iter().map(String::as_str).collect(), nb.iter().map(String::as_str).collect());
            let (mut ras, rbs) = (a.readings(&vb), b.readings(&va));
            cut |= ras.cut() || rbs.cut();
            if !found {
                let others: Vec<Name> = rbs.collect();
                found = ras.any(|ra| others.iter().any(|rb| ra.root.could_be(&rb.root) && ra.parts == rb.parts));
            }
        }
    }
    found && !cut
}
