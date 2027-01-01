//! R-045 on macOS: the same tells by its own places and names. A copy of a
//! system program is known by Apple's signing identifier, which a copy keeps;
//! of a program's file only the start is read, for a packer's marker and the
//! identifier its linker gave it, which a copy signed again keeps.

use std::borrow::Cow;

use super::{MAX_NAME, MAX_PATH, Tell, char_tell, document_name, dot_name, exempt, final_component, hidden_folder, marked_by_upx, run_letters};

/// The folders every account can write to, by their real paths.
const SHARED: [&[u8]; 3] = [b"/Users/Shared/", b"/private/tmp/", b"/private/var/tmp/"];

/// Dot names macOS itself makes in them, besides those [`exempt`] knows.
const OWN: [&[u8]; 2] = [b".DS_Store", b".localized"];

/// What macOS's own background programs are called, as a masquerade names one.
const SYSTEM_NAMES: [&str; 28] = [
    "Dock",
    "Finder",
    "WindowServer",
    "cfprefsd",
    "configd",
    "coreaudiod",
    "distnoted",
    "kernel_task",
    "launchd",
    "logd",
    "loginwindow",
    "mDNSResponder",
    "mds",
    "mds_stores",
    "mdworker",
    "mdworker_shared",
    "notifyd",
    "opendirectoryd",
    "powerd",
    "secd",
    "securityd",
    "softwareupdated",
    "sshd",
    "syslogd",
    "tccd",
    "trustd",
    "usernoted",
    "xpcproxy",
];

/// Programs an intruder copies to run under another name, by Apple's signing
/// identifier, and the names macOS gives each.
const SIGNED: [(&str, &[&str]); 39] = [
    ("com.apple.awk", &["awk"]),
    ("com.apple.b64decode", &["b64decode", "uudecode", "uuencode"]),
    ("com.apple.b64encode", &["b64encode", "base64"]),
    ("com.apple.bash", &["bash"]),
    ("com.apple.bsdtar", &["bsdtar", "tar"]),
    ("com.apple.cat", &["cat"]),
    ("com.apple.cp", &["cp"]),
    ("com.apple.curl", &["curl"]),
    ("com.apple.dash", &["dash"]),
    ("com.apple.dig", &["dig"]),
    ("com.apple.find", &["find"]),
    ("com.apple.grep", &["bzegrep", "bzfgrep", "bzgrep", "egrep", "fgrep", "grep", "rgrep", "zegrep", "zfgrep", "zgrep"]),
    ("com.apple.gzip", &["gzip"]),
    ("com.apple.id", &["id"]),
    ("com.apple.ls", &["ls"]),
    ("com.apple.nc", &["nc"]),
    ("com.apple.nslookup", &["nslookup"]),
    ("com.apple.openssl", &["openssl"]),
    ("com.apple.osascript", &["osascript"]),
    ("com.apple.perl", &["perl"]),
    ("com.apple.perl5", &["perl", "perl5.30", "perl5.34"]),
    ("com.apple.ps", &["ps"]),
    ("com.apple.rsync", &["rsync"]),
    ("com.apple.ruby", &["ruby"]),
    ("com.apple.scp", &["scp"]),
    ("com.apple.screencapture", &["screencapture"]),
    ("com.apple.security", &["security"]),
    ("com.apple.sed", &["sed"]),
    ("com.apple.sftp", &["sftp"]),
    ("com.apple.sh", &["sh"]),
    ("com.apple.sqlite3", &["sqlite3"]),
    ("com.apple.ssh", &["ssh", "slogin"]),
    ("com.apple.uname", &["uname"]),
    ("com.apple.unzip", &["unzip", "zipinfo"]),
    ("com.apple.xxd", &["xxd"]),
    ("com.apple.zcat", &["gunzip", "gzcat", "zcat"]),
    ("com.apple.zegrep", &["zegrep", "zfgrep", "zgrep"]),
    ("com.apple.zip", &["zip"]),
    ("com.apple.zsh", &["zsh"]),
];

/// Where Apple's own copies are.
const SYSTEM_FOLDERS: [&[u8]; 8] =
    [b"/Library/Apple/", b"/Library/Developer/", b"/System/", b"/bin/", b"/sbin/", b"/usr/bin/", b"/usr/libexec/", b"/usr/sbin/"];

/// The most programs read of one file that holds one for each kind of
/// processor. Such a file has two or three.
pub const MAX_PROGRAMS: usize = 16;

/// What `dyld` calls the file it writes a bundle to that a program gives it
/// from its own memory, before a random end, as `/usr/lib/dyld` holds it on
/// macOS 26. It puts it in `TMPDIR`, or in `/tmp`.
const FROM_MEMORY: &[u8] = b"NSCreateObjectFileImageFromMemory-";

/// The shortest end of an identifier taken for a hash: cargo's, where
/// `codesign`'s own is longer.
const HASH: usize = 16;

/// `path` as it would be under the name its program was signed by, where that
/// is another: a copy keeps its identifier whatever it is called, until it is
/// signed again under another. An ad hoc signature's identifier is the name the
/// file was built or signed under, with a hash after it or none; Apple's is its
/// own name for the program, asked only of a copy, since one of its files can
/// have several names. macOS ends most copies of Apple's programs unless they
/// are signed again, so an Apple identifier here need not be Apple's signature.
/// Anyone can sign a file as what it is not: this is only for what is told.
pub fn signed_path(path: &str, id: &str) -> Option<String> {
    let (folder, called) = path.rsplit_once('/')?;
    let name = match id.strip_prefix("com.apple.") {
        Some(_) if SYSTEM_FOLDERS.iter().any(|f| path.as_bytes().starts_with(f)) => return None,
        Some(name) => name,
        None => match id.rsplit_once('-') {
            Some((name, hash)) if hash.len() >= HASH && hash.bytes().all(|b| b.is_ascii_hexdigit()) => name,
            _ => id,
        },
    };
    (!name.is_empty() && !name.contains('/') && ![name, id].contains(&called)).then(|| format!("{folder}/{name}"))
}

/// The dot name directly in a shared folder that `path` is, or is under, as a
/// path. One deeper, a project's own `.git` or `.venv`, is not a hiding place.
fn hidden_at(path: &[u8]) -> Option<&[u8]> {
    let shared = SHARED.iter().find(|s| path.starts_with(s))?;
    let first = path[shared.len()..].split(|b| *b == b'/').next()?;
    (dot_name(first) && !exempt(first) && !OWN.contains(&first)).then(|| &path[..shared.len() + first.len()])
}

/// `path` with macOS's own links at the root resolved by name, as Endpoint
/// Security gives it: a script's path is read as it was typed.
pub fn real_place(path: &str) -> Cow<'_, str> {
    let linked = ["/tmp/", "/var/", "/etc/"].iter().any(|l| path.starts_with(l));
    if linked { Cow::Owned(format!("/private{path}")) } else { Cow::Borrowed(path) }
}

/// A program that runs the script it is given, and whose arguments lineage
/// does not read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Runner {
    Shell,
    Perl,
    Ruby,
    Osascript,
}

impl Runner {
    pub fn of(path: &str) -> Option<Runner> {
        match path.rsplit('/').next()? {
            "bash" | "dash" | "ksh" | "sh" | "zsh" => Some(Runner::Shell),
            "osascript" => Some(Runner::Osascript),
            "ruby" => Some(Runner::Ruby),
            n if n.strip_prefix("perl").is_some_and(|v| v.bytes().all(|b| b.is_ascii_digit() || b == b'.')) => Some(Runner::Perl),
            _ => None,
        }
    }

    /// The script among the arguments after the program's own name: the first
    /// that is no option and no option's value, and none where the program is
    /// given its text or reads it from its standard input.
    pub fn script(self, args: &[String]) -> Option<&str> {
        let mut it = args.iter().map(String::as_str);
        while let Some(a) = it.next() {
            if a == "--" {
                return it.next();
            }
            if a == "-" {
                return if self == Runner::Shell { it.next() } else { None };
            }
            let long = a.starts_with("--");
            let Some(letters) = a.strip_prefix('-').or_else(|| a.strip_prefix('+').filter(|_| self == Runner::Shell)) else {
                return Some(a);
            };
            // An option whose value is joined to it holds no other letter.
            let joined = matches!((self, letters.as_bytes()[0]), (Runner::Perl, b'I' | b'M' | b'm' | b'i' | b'x' | b'F' | b'0' | b'D' | b'C' | b'd') | (Runner::Ruby, b'I' | b'r' | b'i' | b'x' | b'F' | b'0' | b'E' | b'K' | b'C' | b'T' | b'W'));
            let holds = |of: &[char]| !long && !joined && letters.contains(of);
            let (text, valued) = match self {
                Runner::Shell => (holds(&['c', 's']), matches!(a, "--rcfile" | "--init-file") || (!long && letters.ends_with(['o', 'O']))),
                Runner::Perl => (holds(&['e', 'E']), a == "-I"),
                Runner::Ruby => (holds(&['e']), matches!(a, "-I" | "-r" | "-C" | "-E")),
                Runner::Osascript => (holds(&['e']), matches!(a, "-l" | "-s")),
            };
            if text {
                return None;
            }
            if valued {
                it.next();
            }
        }
        None
    }
}

/// Whether `name` is one a system tool gives the file it writes beside another
/// before it takes its place: `sed -i`'s `.!PID!name`, and rsync's
/// `.name.` and six or ten letters and digits of mixed case.
fn working_copy(name: &[u8]) -> bool {
    if let Some(rest) = name.strip_prefix(b".!") {
        let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        return digits > 0 && rest.get(digits) == Some(&b'!') && rest.len() > digits + 1;
    }
    let Some(dot) = name.iter().rposition(|b| *b == b'.').filter(|d| *d > 1) else { return false };
    let end = &name[dot + 1..];
    matches!(end.len(), 6 | 10) && end.iter().all(u8::is_ascii_alphanumeric) && end.iter().any(u8::is_ascii_uppercase) && end.iter().any(u8::is_ascii_lowercase)
}

/// Whether `path` is an application's own program and the application is named
/// like a document: Finder shows `invoice.pdf.app` as `invoice.pdf`.
fn document_app(path: &[u8]) -> bool {
    const INSIDE: &[u8] = b"/Contents/MacOS/";
    let Some(at) = path.windows(INSIDE.len()).rposition(|w| w == INSIDE) else { return false };
    let bundle = final_component(&path[..at]);
    bundle.len() > 4 && bundle[bundle.len() - 4..].eq_ignore_ascii_case(b".app") && document_name(&bundle[..bundle.len() - 4])
}

/// Whether `name` is a background program's, in any case, as the volume finds
/// it; the Dock's and Finder's, which are words, only as macOS writes them.
fn system_name(name: &str) -> bool {
    SYSTEM_NAMES.iter().any(|n| *n == name || (!["Dock", "Finder"].contains(n) && n.eq_ignore_ascii_case(name)))
}

/// Apple's own teams, which sign the applications it gives through its store.
const APPLE_TEAMS: [&str; 4] = ["59GAB85EFG", "74J34U3R6X", "F3LWYJ7GM7", "PTN9T2S29T"];

/// Whether `path` is where Apple's `container` is installed, by its own package
/// or by Homebrew, which builds it. It is given outside the store, so its
/// signature is another's or no one's.
fn containers_place(path: &str) -> bool {
    matches!(path, "/usr/local/bin/container" | "/usr/local/bin/container-apiserver") || ["/usr/local/libexec/container/", "/opt/homebrew/Cellar/container/"].iter().any(|at| path.starts_with(at))
}

/// A program's signature, as the kernel gives it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Signature<'a> {
    pub id: &'a str,
    /// The signer's team, or empty.
    pub team: &'a str,
    /// Apple's platform vouches for it.
    pub platform: bool,
    /// It names no signer, which Apple's always does.
    pub adhoc: bool,
}

impl Signature<'_> {
    /// What the signature of the program at `path` is told for. An ordinary ad
    /// hoc one is told for nothing. One with a certificate that names no team
    /// is not told, since a copy of Apple's own that the platform does not
    /// vouch for names none either.
    pub fn tell(&self, path: &str) -> Option<Tell> {
        let another = self.adhoc || !(self.team.is_empty() || APPLE_TEAMS.contains(&self.team));
        let container = self.id.starts_with("com.apple.container.") && containers_place(path);
        (!self.platform && another && self.id.starts_with("com.apple.") && !container).then_some(Tell::ClaimsApple)
    }
}

/// The final name of `path`, where both are of a length that is judged.
fn judged(path: &[u8]) -> Option<&[u8]> {
    let name = final_component(path);
    (path.len() <= MAX_PATH && !name.is_empty() && name.len() <= MAX_NAME).then_some(name)
}

/// What a session's creation or move of the file at `path` is told for, and
/// the path it is told once for: the hidden folder's, for all that is in one,
/// and the loader's own name without its random end, for all it loads there.
pub fn name_tell(path: &[u8]) -> Option<(Tell, &[u8])> {
    let name = judged(path)?;
    if let Some(t) = char_tell(name) {
        return Some((t, path));
    }
    if name.strip_prefix(FROM_MEMORY).is_some_and(|end| !end.is_empty() && end.iter().all(u8::is_ascii_alphanumeric)) {
        return Some((Tell::LoadedFromMemory, &path[..path.len() - name.len() + FROM_MEMORY.len()]));
    }
    hidden_at(path).filter(|at| at.len() < path.len() || !working_copy(final_component(at))).map(|at| (Tell::HiddenInTemp, at))
}

/// What a session's run of the program at `path`, or of the script there, is
/// told for, the first in the order of [`Tell`]; `signed` is the signing
/// identifier of a program Apple's platform vouches for, and no other's, and
/// `signature` is what its signature is told for ([`Signature::tell`]).
pub fn exec_tell(path: &[u8], signed: Option<&str>, signature: Option<Tell>) -> Option<Tell> {
    let name = judged(path)?;
    if let Some(t) = run_letters(path, name) {
        return Some(t);
    }
    if document_name(name) || document_app(path) {
        return Some(Tell::DocumentName);
    }
    let system = std::str::from_utf8(name).is_ok_and(system_name);
    if system && (SHARED.iter().any(|s| path.starts_with(s)) || hidden_folder(path)) {
        return Some(Tell::SystemNameInTemp);
    }
    if hidden_at(path).is_some() {
        return Some(Tell::HiddenInTemp);
    }
    if signature.is_some() {
        return signature;
    }
    let i = SIGNED.binary_search_by_key(&signed?, |(id, _)| id).ok()?;
    let elsewhere = !SYSTEM_FOLDERS.iter().any(|f| path.starts_with(f));
    (elsewhere && !SIGNED[i].1.iter().any(|n| n.as_bytes() == name)).then_some(Tell::SystemCopy)
}

/// The identifier a program's linker gave it, which signing it again leaves.
pub type Uuid = [u8; 16];

/// The load command that holds it, and the most commands read for it.
const LC_UUID: u32 = 0x1b;
const MAX_COMMANDS: usize = 64;

/// The identifier in `head`, the start of one 64-bit Mach-O program.
pub fn uuid(head: &[u8]) -> Option<Uuid> {
    let word = |at: usize| head.get(at..at.checked_add(4)?).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    if word(0)? != 0xfeed_facf {
        return None;
    }
    let mut at = 32usize;
    for _ in 0..usize::try_from(word(16)?).ok()?.min(MAX_COMMANDS) {
        if word(at)? == LC_UUID {
            let id: Uuid = head.get(at + 8..at + 24)?.try_into().ok()?;
            return (id != Uuid::default()).then_some(id);
        }
        at = at.checked_add(usize::try_from(word(at + 4)?).ok()?.max(8))?;
    }
    None
}

/// The programs of [`SIGNED`] on this Mac, by the identifiers their linker
/// gave them: one for each kind of processor a program is built for.
#[derive(Debug, Default)]
pub struct Programs(Vec<(Uuid, Vec<&'static str>)>);

impl Programs {
    /// Those whose identifiers `read` finds in the file at a path.
    pub fn survey(read: impl Fn(&str) -> Vec<Uuid>) -> Programs {
        let mut found: Vec<(Uuid, Vec<&'static str>)> = Vec::new();
        for (_, names) in SIGNED {
            for id in names.iter().flat_map(|n| ["/bin/", "/usr/bin/"].map(|f| format!("{f}{n}"))).flat_map(|p| read(&p)) {
                match found.iter_mut().find(|(known, _)| *known == id) {
                    Some((_, have)) => have.extend(names.iter().filter(|n| !have.contains(n)).collect::<Vec<_>>()),
                    None => found.push((id, names.to_vec())),
                }
            }
        }
        Programs(found)
    }

    /// The first of them that a file holding the programs `ids` is a copy of.
    pub fn copied(&self, ids: &[Uuid]) -> Option<usize> {
        self.0.iter().position(|(known, _)| ids.contains(known))
    }

    /// Whether `path` is under a name macOS does not give the program at
    /// `copied`, outside Apple's folders.
    pub fn renamed(&self, copied: usize, path: &[u8]) -> bool {
        wants_head(path) && self.0.get(copied).is_some_and(|(_, names)| !names.iter().any(|n| n.as_bytes() == final_component(path)))
    }
}

/// Whether a run of the program at `path` is worth reading the start of its
/// file for: a path that is judged, and not in one of Apple's folders.
pub fn wants_head(path: &[u8]) -> bool {
    judged(path).is_some() && !SYSTEM_FOLDERS.iter().any(|f| path.starts_with(f))
}

/// Where in a file the programs it holds begin, by the file's start: at 0, or
/// where the header of a file that holds one for each kind of processor says,
/// the first [`MAX_PROGRAMS`] of them. A Java class starts as such a file does,
/// and what is read where it seems to say is no program.
pub fn programs(head: &[u8]) -> Vec<u64> {
    let word = |at: usize| head.get(at..at + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
    // How long each program's entry is, and where in it the place's low word
    // stands: the later form of header has places of two words.
    let (each, at, high) = match word(0) {
        Some(0xcafe_babe) => (20, 8, None),
        Some(0xcafe_babf) => (32, 12, Some(8)),
        _ => return vec![0],
    };
    let count = word(4).map_or(0, |n| usize::try_from(n).unwrap_or(MAX_PROGRAMS).min(MAX_PROGRAMS));
    let part = |i: usize, at: usize| word(8 + i * each + at).map(u64::from);
    (0..count).filter_map(|i| Some(high.map_or(Some(0), |h| part(i, h))? << 32 | part(i, at)?)).collect()
}

/// Whether `head`, the start of one program, is a 64-bit Mach-O that UPX
/// packed ([`super::packed`]'s own test, on macOS's kind of file).
pub fn packed(head: &[u8]) -> bool {
    head.get(..4) == Some(&[0xcf, 0xfa, 0xed, 0xfe]) && marked_by_upx(head)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disguise::MAX_HEAD;

    fn name(path: &str) -> Option<(Tell, &str)> {
        name_tell(path.as_bytes()).map(|(t, at)| (t, std::str::from_utf8(at).unwrap()))
    }

    fn run(path: &str) -> Option<Tell> {
        exec_tell(path.as_bytes(), None, None)
    }

    #[test]
    fn an_application_named_like_a_document_is_told_when_run() {
        for path in ["/Users/dev/Downloads/invoice.pdf.app/Contents/MacOS/run", "/Users/dev/Photo.JPG.APP/Contents/MacOS/x"] {
            assert_eq!((run(path), name(path)), (Some(Tell::DocumentName), None), "{path}");
        }
        for path in ["/Applications/Preview.app/Contents/MacOS/Preview", "/Users/dev/a.pdf/Contents/MacOS/x", "/Users/dev/a.pdf.app/x", "/Users/dev/.app/Contents/MacOS/x", "/Applications/draw.io.app/Contents/MacOS/draw.io"] {
            assert_eq!(run(path), None, "{path}");
        }
    }

    /// T1036.001: a signature, ad hoc or another maker's, that names one of
    /// Apple's programs.
    #[test]
    fn a_signature_that_claims_to_be_apples_is_told() {
        let sound = Signature::default();
        let adhoc = |id| Signature { id, adhoc: true, ..sound };
        let team = |id, team| Signature { id, team, ..sound };
        for (s, want) in [
            (adhoc("com.apple.curl"), Some(Tell::ClaimsApple)),
            (team("com.apple.curl", "ABCDE12345"), Some(Tell::ClaimsApple)),
            // What is built here, by hand or by a linker, and what is no one's.
            (adhoc("tool-5555494467b2"), None),
            (adhoc("com.applesauce"), None),
            (adhoc("com.example.tool"), None),
            (sound, None),
            (team("com.example.tool", "ABCDE12345"), None),
            // Apple's own, from its store, of the system, and a copy.
            (team("com.apple.dt.Xcode", "59GAB85EFG"), None),
            (Signature { platform: true, ..adhoc("com.apple.curl") }, None),
            (team("com.apple.ssh", ""), None),
        ] {
            assert_eq!(s.tell("/Users/dev/tool"), want, "{s:?}");
        }
        for (path, by_homebrew) in [
            ("/usr/local/bin/container", false),
            ("/usr/local/bin/container-apiserver", false),
            ("/usr/local/libexec/container/plugins/container-runtime-linux/bin/container-runtime-linux", false),
            ("/opt/homebrew/Cellar/container/1.0.0/bin/container", true),
        ] {
            let s = |id| if by_homebrew { adhoc(id) } else { team(id, "ABCDE12345") };
            assert_eq!(s("com.apple.container.cli").tell(path), None, "{path}");
            assert_eq!(s("com.apple.curl").tell(path), Some(Tell::ClaimsApple), "{path}");
            assert_eq!(s("com.apple.container.cli").tell("/Users/dev/container"), Some(Tell::ClaimsApple));
        }
        assert_eq!(exec_tell(b"/Users/dev/curl", None, Some(Tell::ClaimsApple)), Some(Tell::ClaimsApple));
        assert_eq!(exec_tell(b"/Users/dev/a.pdf", None, Some(Tell::ClaimsApple)), Some(Tell::DocumentName), "the first of two");
    }

    /// A 64-bit program with the load commands `cmds`, each its kind and what
    /// follows its length.
    fn macho(cmds: &[(u32, &[u8])]) -> Vec<u8> {
        let count = u32::try_from(cmds.len()).unwrap();
        let mut out = [0xfeed_facf_u32, 0, 0, 2, count, 0, 0, 0].map(u32::to_le_bytes).concat();
        for (kind, rest) in cmds {
            out.extend(kind.to_le_bytes());
            out.extend(u32::try_from(8 + rest.len()).unwrap().to_le_bytes());
            out.extend(*rest);
        }
        out
    }

    #[test]
    fn a_programs_own_identifier_is_read_from_its_start() {
        let id = [7u8; 16];
        assert_eq!(uuid(&macho(&[(0x19, &[0; 64]), (LC_UUID, &id), (0x1d, &[0; 8])])), Some(id));
        let whole = macho(&[(0x19, &[0; 64]), (LC_UUID, &id)]);
        for n in 0..whole.len() {
            assert_eq!(uuid(&whole[..n]), None, "cut at {n}");
        }
        for other in [macho(&[]), macho(&[(0x19, &[0; 64])]), macho(&[(LC_UUID, &[0; 16])]), b"\x7fELF".to_vec(), vec![0xff; 400]] {
            assert_eq!(uuid(&other), None);
        }
        // A command that gives no length, and more commands than are read.
        let mut stuck = macho(&[(0x19, &[0; 8]), (LC_UUID, &id)]);
        stuck[36..40].fill(0);
        assert_eq!(uuid(&stuck), None);
        let many: Vec<(u32, &[u8])> = std::iter::repeat_n((0x19, &[0u8; 8][..]), MAX_COMMANDS).chain([(LC_UUID, &id[..])]).collect();
        assert_eq!(uuid(&macho(&many)), None);
    }

    /// T1036.003: a copy signed again keeps what its linker gave it, and not
    /// its identifier.
    #[test]
    fn a_copy_signed_again_under_another_name_is_known_by_its_own_identifier() {
        let of = |n: u8| [n; 16];
        let programs = Programs::survey(|p| match p {
            "/usr/bin/curl" => vec![of(1), of(2)],
            // One file with two identifiers of Apple's.
            "/usr/bin/gzip" | "/usr/bin/zcat" => vec![of(3)],
            _ => vec![],
        });
        let told = |ids: &[Uuid], path: &str| programs.copied(ids).is_some_and(|c| programs.renamed(c, path.as_bytes()));
        assert!(told(&[of(1)], "/Users/dev/bin/updater") && told(&[of(9), of(2)], "/private/tmp/x") && told(&[of(3)], "/Users/dev/curl"));
        for (ids, path) in [
            (&[of(1)][..], "/Users/dev/bin/curl"),
            (&[of(1)], "/usr/bin/updater"),
            (&[of(1)], "/Library/Developer/CommandLineTools/usr/bin/updater"),
            (&[of(3)], "/Users/dev/gzip"),
            (&[of(3)], "/Users/dev/zcat"),
            (&[of(8)], "/Users/dev/bin/updater"),
            (&[], "/Users/dev/bin/updater"),
        ] {
            assert!(!told(ids, path), "{ids:?} {path}");
        }
    }

    #[test]
    fn a_copy_is_asked_by_the_name_it_was_signed_under() {
        let hash = "55554944d45b3568a42e3ed396329f1a6468f94b";
        for (path, id, want) in [
            ("/tmp/x", "xmrig", Some("/tmp/xmrig")),
            ("/tmp/x", &*format!("ffmpeg-{hash}"), Some("/tmp/ffmpeg")),
            ("/tmp/x", "t-rex", Some("/tmp/t-rex")),
            ("/tmp/x", "com.apple.curl", Some("/tmp/curl")),
            ("/usr/bin/atrm", "com.apple.at", None),
            ("/tmp/xmrig", &*format!("xmrig-{hash}"), None),
            ("/target/debug/deps/mail-0123456789abcdef", "mail-0123456789abcdef", None),
            ("/tmp/x", "../../bin/sh", None),
            ("/tmp/x", "", None),
            ("/tmp/x", "my-cafe", Some("/tmp/my-cafe")),
        ] {
            assert_eq!(signed_path(path, id).as_deref(), want, "{path} {id}");
        }
    }

    #[test]
    fn every_table_is_sorted_and_holds_no_entry_twice() {
        assert!(SYSTEM_NAMES.is_sorted_by(|a, b| a < b) && SIGNED.is_sorted_by(|a, b| a.0 < b.0));
        assert!(SHARED.is_sorted_by(|a, b| a < b) && SYSTEM_FOLDERS.is_sorted_by(|a, b| a < b));
        assert!(SHARED.iter().chain(&SYSTEM_FOLDERS).all(|f| f.starts_with(b"/") && f.ends_with(b"/")));
    }

    /// T1036.002: a name that reads other than it is, made or run.
    #[test]
    fn a_name_that_reverses_or_hides_a_character_is_told() {
        for (path, tell) in [("/Users/dev/invoice\u{202e}gpj.sh", Tell::BidiControl), ("/Users/dev/a\u{200b}b", Tell::InvisibleCharacter)] {
            assert_eq!(name(path), Some((tell, path)));
            assert_eq!(run(path), Some(tell));
        }
    }

    /// T1036.006: a space at a name's end, which hides what opens the file.
    #[test]
    fn a_name_that_ends_in_a_space_is_told() {
        assert_eq!(name("/Users/dev/report.txt "), Some((Tell::TrailingSpace, "/Users/dev/report.txt ")));
        assert_eq!(run("/Users/dev/report.txt "), Some(Tell::TrailingSpace));
        assert_eq!((name("/Users/dev/my report.txt"), name("/Users/dev/folder /x")), (None, None));
    }

    /// T1036.008: a program run under a document's name; making one is not told.
    #[test]
    fn a_program_with_a_documents_name_is_told_when_run() {
        for path in ["/Users/dev/Downloads/invoice.pdf", "/private/tmp/photo.JPG", "/Users/dev/notes.txt"] {
            assert_eq!((run(path), name(path)), (Some(Tell::DocumentName), None), "{path}");
        }
        assert_eq!((run("/Users/dev/build.sh"), run("/Users/dev/.pdf")), (None, None));
    }

    #[test]
    fn a_system_programs_name_is_told_only_where_it_could_be_put() {
        for path in ["/private/tmp/launchd", "/Users/Shared/x/WindowServer", "/Users/dev/.cache/mdworker", "/private/tmp/Launchd", "/private/tmp/MDS"] {
            assert_eq!(run(path), Some(Tell::SystemNameInTemp), "{path}");
        }
        for path in ["/sbin/launchd", "/usr/sbin/sshd", "/opt/homebrew/sbin/sshd", "/Users/dev/src/launchd", "/private/tmp/bash", "/private/tmp/finder"] {
            assert_eq!(run(path), None, "{path}");
        }
    }

    /// T1564.001: a dot name directly in a folder everyone can write to, and
    /// all under it by that one name; a project's own dot folders are not.
    #[test]
    fn a_hiding_place_in_a_shared_folder_is_told_by_its_own_name() {
        for (path, at) in [
            ("/private/tmp/.x", "/private/tmp/.x"),
            ("/private/tmp/.x/a/b", "/private/tmp/.x"),
            ("/Users/Shared/.cache/agent", "/Users/Shared/.cache"),
            ("/private/var/tmp/...", "/private/var/tmp/..."),
        ] {
            assert_eq!(name(path), Some((Tell::HiddenInTemp, at)));
            assert_eq!(run(path), Some(Tell::HiddenInTemp), "{path}");
        }
        for path in [
            "/private/tmp/project/.git/HEAD",
            "/private/tmp/.X11-unix/X0",
            "/private/tmp/.s.PGSQL.5432",
            "/Users/Shared/.localized",
            "/private/tmp/.DS_Store",
            "/Users/dev/.zshrc",
            "/private/var/folders/a/b/T/.x",
            "/private/tmp/..",
        ] {
            assert_eq!((name(path), run(path)), (None, None), "{path}");
        }
    }

    #[test]
    fn a_tools_own_working_copy_is_not_told_when_made_and_is_when_run() {
        for p in ["/private/tmp/.!72118!big.c", "/private/tmp/.big.c.fFVoYMeR6E", "/private/tmp/.big.c.aB3xYz"] {
            assert_eq!((name(p), run(p)), (None, Some(Tell::HiddenInTemp)), "{p}");
        }
        for p in ["/private/tmp/.!x!y", "/private/tmp/.!12!", "/private/tmp/.!12", "/private/tmp/.conf.backup", "/private/tmp/.fFVoYMeR6E", "/private/tmp/.a.fFVoYMeR6E/b"] {
            assert_eq!(name(p).map(|t| t.0), Some(Tell::HiddenInTemp), "{p}");
        }
    }

    #[test]
    fn a_scripts_path_as_typed_is_read_as_the_folder_it_leads_to() {
        for (typed, real) in [("/tmp/.x/a", "/private/tmp/.x/a"), ("/var/tmp/.x", "/private/var/tmp/.x"), ("/private/tmp/a", "/private/tmp/a"), ("/tmpx/a", "/tmpx/a"), ("/Users/dev/tmp/a", "/Users/dev/tmp/a")] {
            assert_eq!(real_place(typed), real);
        }
    }

    #[test]
    fn the_script_a_shell_or_another_runner_is_given_is_found() {
        let of = |line: &str| {
            let a: Vec<String> = line.split(' ').map(str::to_owned).collect();
            Runner::of(&a[0]).and_then(|r| r.script(&a[1..]).map(str::to_owned))
        };
        for (line, script) in [
            ("/bin/sh a.txt", "a.txt"),
            ("/bin/bash -eu -o pipefail a.txt b", "a.txt"),
            ("/bin/bash --rcfile r a.txt", "a.txt"),
            ("/bin/zsh +x -- -a.txt", "-a.txt"),
            ("/bin/sh - a.txt", "a.txt"),
            ("/usr/bin/perl -w -Mre -I lib a.txt", "a.txt"),
            ("/usr/bin/perl5.34 -Ilibe a.txt", "a.txt"),
            ("/usr/bin/ruby -r set --verbose a.txt", "a.txt"),
            ("/usr/bin/osascript -l JavaScript a.txt", "a.txt"),
        ] {
            assert_eq!(of(line).as_deref(), Some(script), "{line}");
        }
        for line in ["/bin/sh -c a.txt", "/bin/bash -lc a.txt", "/bin/sh -s a.txt", "/bin/sh", "/bin/zsh -l", "/usr/bin/perl -ne a.txt", "/usr/bin/perl - a.txt", "/usr/bin/ruby -e a.txt", "/usr/bin/osascript -e a.txt", "/bin/cat a.txt", "/usr/bin/perldoc a.txt"] {
            assert_eq!(of(line), None, "{line}");
        }
    }

    /// T1027.002: UPX's marker in the start of a Mach-O, and nowhere else.
    #[test]
    fn a_packed_program_is_known_by_the_marker_in_its_start() {
        let macho = |marker: &[u8], at: usize| {
            let mut head = vec![0u8; MAX_HEAD * 2];
            head[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
            head[at..at + marker.len()].copy_from_slice(marker);
            head
        };
        assert!(packed(&macho(b"UPX!", 900)) && packed(&macho(b"UPX!", MAX_HEAD - 4)));
        for (what, head) in [
            ("an ordinary program", macho(b"", 900)),
            ("UPX itself, which looks for the marker and holds it further in", macho(b"UPX!", MAX_HEAD - 3)),
            ("a name that is nearly the marker", macho(b"UPX0", 900)),
            ("a script that writes the marker", b"#!/bin/sh\necho UPX!\n".to_vec()),
            ("Linux's kind of file", [b"\x7fELF".as_slice(), b"UPX!"].concat()),
            ("nothing", Vec::new()),
            ("too little to say", vec![0xcf, 0xfa]),
        ] {
            assert!(!packed(&head), "{what}");
        }
    }

    #[test]
    fn the_programs_of_a_universal_file_are_found_and_no_more_than_the_bound() {
        let fat = |count: u32, places: &[u32]| {
            let mut head = [0xcafe_babe_u32, count].map(u32::to_be_bytes).concat();
            for place in places {
                head.extend([0x0100_000c, 0, *place, 0x4000, 14].map(u32::to_be_bytes).concat());
            }
            head
        };
        assert_eq!(programs(&fat(2, &[0x4000, 0x1_0000])), [0x4000, 0x1_0000]);
        assert_eq!(programs(&fat(9, &[0x4000])), [0x4000], "what the head does not hold is not made up");
        assert_eq!(programs(&fat(u32::MAX, &[7; 100])).len(), MAX_PROGRAMS);
        // The later header, whose places may be past four gigabytes.
        let mut wide = [0xcafe_babf_u32, 9].map(u32::to_be_bytes).concat();
        for place in [0x4000_u64, 0x1_0000_8000] {
            wide.extend([0x0100_000c, 0, (place >> 32) as u32, place as u32, 0, 0x4000, 14, 0].map(u32::to_be_bytes).concat());
        }
        assert_eq!((programs(&wide), programs(&wide[..8 + 32 + 12])), (vec![0x4000, 0x1_0000_8000], vec![0x4000]));
        assert_eq!((programs(&fat(0, &[])), programs(&[0xca, 0xfe, 0xba, 0xbe])), (vec![], vec![]));
        assert_eq!((programs(&[0xcf, 0xfa, 0xed, 0xfe]), programs(b"")), (vec![0], vec![0]));
    }

    #[test]
    fn only_a_program_outside_apples_folders_has_its_start_read() {
        for path in ["/Users/dev/x", "/private/tmp/x", "/opt/homebrew/bin/node", "/usr/local/bin/x", "/Applications/X.app/Contents/MacOS/X"] {
            assert!(wants_head(path.as_bytes()), "{path}");
        }
        for path in ["/usr/bin/git", "/bin/sh", "/usr/libexec/x", "/System/Library/x", "/Library/Developer/CommandLineTools/usr/bin/git", "", "/"] {
            assert!(!wants_head(path.as_bytes()), "{path}");
        }
        assert!(!wants_head(format!("/Users/{}", "a/".repeat(MAX_PATH)).as_bytes()));
    }

    /// T1620: the file `dyld` writes for a bundle given to it from memory, told
    /// once for a folder whatever its random end.
    #[test]
    fn a_bundle_loaded_from_memory_is_told_by_the_file_the_loader_makes() {
        for folder in ["/private/var/folders/a/b/T/", "/private/tmp/", "/Users/dev/work/"] {
            let at = format!("{folder}NSCreateObjectFileImageFromMemory-");
            for end in ["Xk3f9Zq1", "a"] {
                assert_eq!(name(&format!("{at}{end}")), Some((Tell::LoadedFromMemory, at.as_str())));
            }
            assert_eq!(name(&at), None, "no random end");
        }
        for ordinary in [
            "/Users/dev/dyld/NSCreateObjectFileImageFromMemory.c",
            "/Users/dev/dyld/testNSCreateObjectFileImageFromMemory-basic",
            "/Users/dev/dyld/NSCreateObjectFileImageFromMemory-basic.dtest",
            "/Users/dev/NSCreateObjectFileImageFromMemory-x/main.c",
            "/private/var/folders/a/b/T/NSCreateObjectFileImageFromFile-Xk3f9Zq1",
            "/private/var/folders/a/b/T/tmpXk3f9Zq1.so",
        ] {
            assert_eq!(name(ordinary), None, "{ordinary}");
        }
    }

    /// T1036.003: a copy of a system program under another name, by the
    /// identifier Apple signed it with.
    #[test]
    fn a_renamed_copy_of_a_system_program_is_told() {
        let copy = |path: &str, id| exec_tell(path.as_bytes(), id, None);
        assert_eq!(copy("/Users/dev/bin/updater", Some("com.apple.curl")), Some(Tell::SystemCopy));
        assert_eq!(copy("/private/tmp/x", Some("com.apple.osascript")), Some(Tell::SystemCopy));
        for (path, id) in [
            ("/Users/dev/bin/curl", Some("com.apple.curl")),
            ("/Users/dev/bin/updater", None),
            ("/Users/dev/bin/updater", Some("com.apple.true")),
            ("/usr/bin/base64", Some("com.apple.b64encode")),
            ("/usr/bin/anything", Some("com.apple.curl")),
        ] {
            assert_eq!(copy(path, id), None, "{path} {id:?}");
        }
        for (id, names) in SIGNED {
            assert!(names.iter().all(|n| copy(&format!("/Users/dev/{n}"), Some(id)).is_none()), "{id}");
            assert_eq!(copy("/Users/dev/other", Some(id)), Some(Tell::SystemCopy), "{id}");
        }
    }

    #[test]
    fn what_is_too_long_or_no_text_is_not_judged_by_its_characters() {
        let long = format!("/private/tmp/.x/{}", "a/".repeat(MAX_PATH));
        assert_eq!((name(&long), run(&long)), (None, None));
        assert_eq!(name(&format!("/private/tmp/.x/{}", "a".repeat(MAX_NAME + 1))), None);
        assert_eq!((name_tell(b"/Users/dev/\xff "), exec_tell(b"", None, None), name_tell(b"/")), (None, None, None));
    }
}
