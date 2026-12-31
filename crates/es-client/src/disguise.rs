//! A disguised name or program, told and never refused (R-045): what a
//! session makes, moves into place or runs, judged by `policy::disguise::mac`
//! once the event is answered, so no answer waits for it, and only where no
//! other rule decided it.

use std::collections::HashMap;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};

use model::{AgentKind, AgentTag, ProcessToken, Record, Target};
use policy::disguise::{self, Tell, mac};

/// A session's exec, as this rule reads it.
pub struct Ran<'a> {
    pub token: ProcessToken,
    pub path: &'a str,
    /// The script its first line had run, or an interpreter was given.
    pub script: Option<&'a str>,
    /// The signing identifier, for a program Apple's platform vouches for.
    pub signed: Option<&'a str>,
    /// Its signature claims to be Apple's and is not (`mac::claims_apple`).
    pub claims: bool,
}

/// What each session was told: each name and program once, and so many in all.
#[derive(Default)]
pub struct State {
    once: policy::persist::Told,
    /// Names made, and programs and scripts run, each with its own cap, so
    /// that a session cannot use up the one to hide the other.
    made: disguise::Told,
    ran: disguise::Told,
    packed: HashMap<Version, bool>,
}

const VERSIONS: usize = 4096;

/// One content of one file: its volume and inode, its size, and when anything
/// of it last changed, which no program can set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Version {
    pub dev: u64,
    pub ino: u64,
    pub size: i64,
    pub changed: (i64, i64),
}

impl Version {
    pub fn of(st: &libc::stat) -> Version {
        Version { dev: st.st_dev as u64, ino: st.st_ino, size: st.st_size, changed: (st.st_ctime, st.st_ctime_nsec) }
    }
}

/// What a run is told for, with the file it is told of: the script, or the
/// program, whose file `packed` reads where nothing else tells. The program
/// that starts a session outside every other is the developer's own run, and is
/// not judged, but for a kind of session that something the developer did not
/// start begins.
pub fn judge(tag: &AgentTag, ran: &Ran<'_>, packed: impl FnOnce() -> bool) -> Option<(Tell, String)> {
    let foreign = matches!(tag.kind, AgentKind::Remote | AgentKind::Content | AgentKind::Exposed);
    if tag.root_token == ran.token && tag.outer.is_none() && !foreign {
        return None;
    }
    let script = ran.script.map(mac::real_place).and_then(|s| Some((mac::exec_tell(s.as_bytes(), None, false)?, s.into_owned())));
    let program = || {
        let path = ran.path.as_bytes();
        let tell = mac::exec_tell(path, ran.signed, ran.claims).or_else(|| (mac::wants_head(path) && packed()).then_some(Tell::Packed))?;
        Some((tell, ran.path.to_owned()))
    };
    script.or_else(program)
}

/// Whether the program at `path` is packed, by the start of each program its
/// file holds; None where the file cannot be read, or is not `file` any more.
pub fn read_packed(path: &str, file: &Version) -> Option<bool> {
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path).ok()?;
    let m = f.metadata().ok()?;
    let now = Version { dev: m.dev(), ino: m.ino(), size: m.size().try_into().ok()?, changed: (m.ctime(), m.ctime_nsec()) };
    if !m.is_file() || now != *file {
        return None;
    }
    let start = |at: u64| -> Option<Vec<u8>> {
        let mut head = vec![0; disguise::MAX_HEAD];
        let mut got = 0;
        while got < head.len() {
            match f.read_at(&mut head[got..], at + got as u64).ok()? {
                0 => break,
                n => got += n,
            }
        }
        head.truncate(got);
        Some(head)
    };
    let first = start(0)?;
    for at in mac::programs(&first) {
        if mac::packed(&start(at)?) {
            return Some(true);
        }
    }
    Some(false)
}

/// Which of the two a tell is counted under.
#[derive(Clone, Copy, PartialEq, Eq)]
enum What {
    Name,
    Run,
}

impl State {
    /// What the name `path` is told for, which `tag`'s session made or moved a
    /// file to.
    pub fn made(&mut self, tag: &AgentTag, path: &str) -> Option<Tell> {
        let (tell, at) = mac::name_tell(path.as_bytes())?;
        self.first(tag, tell, What::Name, &String::from_utf8_lossy(at)).then_some(tell)
    }

    /// Whether a run found to tell (`judge`) is told: once for its file.
    pub fn ran(&mut self, tag: &AgentTag, (tell, file): (Tell, String)) -> Option<(Tell, String)> {
        self.first(tag, tell, What::Run, &file).then_some((tell, file))
    }

    /// Whether the program of `file` was packed when it was last read.
    pub fn known(&self, file: &Version) -> Option<bool> {
        self.packed.get(file).copied()
    }

    /// Keeps what was read of `file`, and of so many files that no build reads
    /// its tools again; past that all are forgotten and read once more.
    pub fn learn(&mut self, file: Version, packed: bool) {
        if self.packed.len() >= VERSIONS {
            self.packed.clear();
        }
        self.packed.insert(file, packed);
    }

    /// Whether this is the first telling of `what`, and there is room for it.
    /// What a session starts within it, a script's session by a variable among
    /// them, is counted as its own, so none is a way to more.
    /// The last one there is room for is said in the daemon's log.
    fn first(&mut self, tag: &AgentTag, tell: Tell, kind: What, file: &str) -> bool {
        let session = tag.outer.as_ref().map_or(&tag.session, |o| &o.session);
        let (told, run, of) = match kind {
            What::Name => (&mut self.made, "", "names made"),
            What::Run => (&mut self.ran, "run ", "programs and scripts run"),
        };
        let key = format!("{} {run}{file}", tell.name());
        if self.once.seen(session, &key) {
            return false;
        }
        if !told.room(session) {
            told.over += 1;
            return false;
        }
        if told.spend(session) {
            model::stderr_line!("guardd: {} disguised {of} in session {session} are told ({}), the most for one session; it is told no more of them", disguise::MAX_TOLD, disguise::RULE);
        }
        self.once.first(session, &key)
    }
}

/// The record of a run told for `tell`, beside the exec's own: the tell and
/// the file it is told of, and none of the arguments.
pub fn run_record(exec: &Record, tell: Tell, file: &str) -> Record {
    Record { args: vec![tell.name().to_owned(), file.to_owned()], ..crate::commands::told_beside(exec, disguise::RULE) }
}

/// The record of a name told for `tell` beside `rec`, another rule's record of
/// the same event: `at` is the file's path, where that record names another.
pub fn name_record(rec: &Record, tell: Tell, at: Option<&str>) -> Record {
    let mut told = Record { args: vec![tell.name().to_owned()], ..crate::commands::told_beside(rec, disguise::RULE) };
    if let (Some(at), Target::File { path, alias_of }) = (at, &mut told.target) {
        *path = at.to_owned();
        *alias_of = None;
    }
    told
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::Outer;

    fn tag(session: &str, outer: Option<&str>) -> AgentTag {
        AgentTag {
            kind: AgentKind::ClaudeCode,
            session: session.into(),
            root_token: ProcessToken::for_test(7, 1),
            outer: outer.map(|o| Outer { kind: AgentKind::ClaudeCode, session: o.into(), outside: None }),
        }
    }

    /// What a run is told for, of a file that is packed or not.
    fn runs(s: &mut State, tag: &AgentTag, ran: &Ran<'_>, packed: bool) -> Option<(Tell, String)> {
        judge(tag, ran, || packed).and_then(|found| s.ran(tag, found))
    }

    fn ran<'a>(pid: u32, path: &'a str, script: Option<&'a str>, signed: Option<&'a str>) -> Ran<'a> {
        Ran { token: ProcessToken::for_test(pid, 1), path, script, signed, claims: false }
    }

    #[test]
    fn a_name_is_told_once_for_each_session_and_a_hiding_place_once_for_all_in_it() {
        let (mut s, a, b) = (State::default(), tag("7.1", None), tag("8.1", None));
        assert_eq!(s.made(&a, "/Users/dev/x "), Some(Tell::TrailingSpace));
        assert_eq!((s.made(&a, "/Users/dev/x "), s.made(&b, "/Users/dev/x ")), (None, Some(Tell::TrailingSpace)));
        assert_eq!(s.made(&a, "/private/tmp/.x"), Some(Tell::HiddenInTemp));
        assert_eq!((s.made(&a, "/private/tmp/.x/a"), s.made(&a, "/private/tmp/.y/a")), (None, Some(Tell::HiddenInTemp)));
        assert_eq!(s.made(&a, "/Users/dev/x"), None);
    }

    #[test]
    fn a_run_is_told_by_its_script_or_its_program() {
        let (mut s, a) = (State::default(), tag("7.1", None));
        assert_eq!(runs(&mut s, &a, &ran(9, "/bin/sh", Some("/Users/dev/invoice.pdf"), Some("com.apple.sh")), false), Some((Tell::DocumentName, "/Users/dev/invoice.pdf".into())));
        assert_eq!(runs(&mut s, &a, &ran(9, "/Users/dev/helper", None, Some("com.apple.curl")), false), Some((Tell::SystemCopy, "/Users/dev/helper".into())));
        assert_eq!(runs(&mut s, &a, &ran(9, "/usr/bin/python3", Some("/tmp/.x/a.py"), None), false), Some((Tell::HiddenInTemp, "/private/tmp/.x/a.py".into())), "/tmp as typed");
        assert_eq!(runs(&mut s, &a, &ran(9, "/Users/dev/helper", None, Some("com.apple.curl")), false), None, "told once");
        assert_eq!(runs(&mut s, &a, &ran(9, "/usr/bin/curl", None, Some("com.apple.curl")), false), None);
        let claims = Ran { claims: true, ..ran(9, "/Users/dev/curl", None, None) };
        assert_eq!(runs(&mut s, &a, &claims, false), Some((Tell::ClaimsApple, "/Users/dev/curl".into())));
    }

    /// T1027.002: a packed program is told by its own file, where nothing else
    /// of the run tells, and no file of Apple's is read for it.
    #[test]
    fn a_packed_program_is_told_and_only_a_file_worth_reading_is_read() {
        let (mut s, a) = (State::default(), tag("7.1", None));
        assert_eq!(runs(&mut s, &a, &ran(9, "/Users/dev/x", None, None), true), Some((Tell::Packed, "/Users/dev/x".into())));
        assert_eq!(runs(&mut s, &a, &ran(9, "/Users/dev/x", None, None), true), None, "told once");
        assert_eq!(runs(&mut s, &a, &ran(9, "/Users/dev/y", None, None), false), None);
        assert_eq!(runs(&mut s, &a, &ran(9, "/Users/dev/py", Some("/Users/dev/a.py"), None), true), Some((Tell::Packed, "/Users/dev/py".into())), "a script's own runner");
        let unread = |tag: &AgentTag, ran: &Ran<'_>| judge(tag, ran, || panic!("read"));
        assert_eq!(unread(&a, &ran(7, "/Users/dev/agent", None, None)), None, "the developer's own start");
        assert_eq!(unread(&a, &ran(9, "/usr/bin/git", None, Some("com.apple.git"))), None);
        assert_eq!(unread(&a, &ran(9, "/Users/dev/helper", None, Some("com.apple.curl"))).map(|t| t.0), Some(Tell::SystemCopy));
        assert_eq!(unread(&a, &ran(9, "/private/tmp/.x/a", None, None)).map(|t| t.0), Some(Tell::HiddenInTemp));
    }

    /// The start of each program in a file is read, to the bound, and only of
    /// the very file and content that was run.
    #[test]
    fn the_file_that_was_run_is_read_for_the_marker_and_no_other() {
        let dir = std::env::temp_dir().join(format!("guard-packed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let version = |p: &std::path::Path| {
            let m = std::fs::symlink_metadata(p).unwrap();
            Version { dev: m.dev(), ino: m.ino(), size: m.size() as i64, changed: (m.ctime(), m.ctime_nsec()) }
        };
        let put = |name: &str, bytes: &[u8]| {
            let p = dir.join(name);
            std::fs::write(&p, bytes).unwrap();
            (p.to_str().unwrap().to_owned(), version(&p))
        };
        let macho = |marker: &[u8]| [&[0xcf, 0xfa, 0xed, 0xfe][..], &[0; 200], marker, &[0; 9000]].concat();
        let read = |(path, file): &(String, Version)| read_packed(path, file);
        let packed = put("packed", &macho(b"UPX!"));
        assert_eq!((read(&packed), read(&put("plain", &macho(b"")))), (Some(true), Some(false)));
        // One for each kind of processor, the second of them packed.
        let fat = |second: &[u8]| {
            let places = [0xcafe_babe_u32, 2, 7, 3, 0x1000, 9000, 12, 0x0100_000c, 0, 0x4000, 9000, 14].map(u32::to_be_bytes).concat();
            let mut file = vec![0; 0x4000];
            file[..places.len()].copy_from_slice(&places);
            file[0x1000..0x1000 + 9204].copy_from_slice(&macho(b""));
            [file, macho(second)].concat()
        };
        assert_eq!((read(&put("both", &fat(b"UPX!"))), read(&put("neither", &fat(b"")))), (Some(true), Some(false)));
        // A Java class, a script and an empty file are no programs of macOS's.
        for (name, bytes) in [("A.class", &[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 65, 0, 10][..]), ("x.sh", b"#!/bin/sh\necho UPX!\n"), ("empty", b"")] {
            assert_eq!(read(&put(name, bytes)), Some(false), "{name}");
        }
        // Another file, one changed since, a link and a folder are not read.
        assert_eq!(read_packed(&packed.0, &Version { ino: packed.1.ino + 1, ..packed.1 }), None);
        assert_eq!(read_packed(&packed.0, &Version { size: packed.1.size + 1, ..packed.1 }), None);
        assert_eq!(read_packed(&packed.0, &Version { changed: (packed.1.changed.0 - 1, 0), ..packed.1 }), None);
        std::os::unix::fs::symlink(&packed.0, dir.join("link")).unwrap();
        assert_eq!(read_packed(dir.join("link").to_str().unwrap(), &packed.1), None);
        assert_eq!((read_packed(dir.to_str().unwrap(), &version(&dir)), read_packed("/nowhere/x", &packed.1)), (None, None));
        let null = std::path::Path::new("/dev/null");
        assert_eq!(read_packed("/dev/null", &version(null)), None, "a device");
        // A pipe with no writer, which a plain open waits for.
        let pipe = dir.join("pipe");
        let name = std::ffi::CString::new(pipe.to_str().unwrap()).unwrap();
        // SAFETY: `name` is a C string that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let (asked, (tx, rx)) = ((pipe.to_str().unwrap().to_owned(), version(&pipe)), std::sync::mpsc::channel());
        std::thread::spawn(move || tx.send(read_packed(&asked.0, &asked.1)));
        assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(20)), Ok(None), "a pipe");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// By when anything of the file changed, which a program cannot set, and not
    /// by when its content did, which one can.
    #[test]
    fn a_files_version_is_what_the_system_says_of_it() {
        let path = std::env::temp_dir().join(format!("guard-version-{}", std::process::id()));
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(77).unwrap();
        f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000)).unwrap();
        // SAFETY: `st` is written whole by a call that says it was.
        let st = unsafe {
            let mut st = std::mem::zeroed();
            assert_eq!(libc::fstat(std::os::fd::AsRawFd::as_raw_fd(&f), &raw mut st), 0);
            st
        };
        let m = f.metadata().unwrap();
        assert_ne!((m.mtime(), m.mtime_nsec()), (m.ctime(), m.ctime_nsec()));
        assert_eq!(Version::of(&st), Version { dev: m.dev(), ino: m.ino(), size: 77, changed: (m.ctime(), m.ctime_nsec()) });
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn what_was_read_of_a_file_is_kept_until_it_changes_and_within_a_bound() {
        let mut s = State::default();
        let of = |ino: u64, at: i64| Version { dev: 1, ino, size: 9, changed: (at, 0) };
        s.learn(of(1, 5), true);
        assert_eq!((s.known(&of(1, 5)), s.known(&of(1, 6)), s.known(&of(2, 5))), (Some(true), None, None));
        for ino in 0..2 * VERSIONS as u64 {
            s.learn(of(10 + ino, 5), false);
            assert!(s.packed.len() <= VERSIONS);
        }
        assert_eq!(s.known(&of(9 + 2 * VERSIONS as u64, 5)), Some(false));
    }

    /// The developer's own start of a session is not judged. One started in
    /// another session is, or a variable would hide it.
    #[test]
    fn only_a_session_started_outside_every_other_has_its_start_let_be() {
        let mut s = State::default();
        let start = ran(7, "/Users/dev/agent", None, Some("com.apple.sh"));
        assert_eq!(runs(&mut s, &tag("7.1", None), &start, false), None);
        assert_eq!(runs(&mut s, &tag("7.1", Some("5.1")), &start, false), Some((Tell::SystemCopy, "/Users/dev/agent".into())));
        for kind in [AgentKind::Remote, AgentKind::Content, AgentKind::Exposed] {
            let t = AgentTag { kind, ..tag(&format!("9.{kind:?}"), None) };
            assert_eq!(runs(&mut s, &t, &start, false).map(|t| t.0), Some(Tell::SystemCopy), "{kind:?}: not the developer's own start");
        }
    }

    #[test]
    fn a_session_and_all_it_starts_have_one_cap() {
        let mut s = State::default();
        let told = (0..disguise::MAX_TOLD + 20).filter(|n| s.made(&tag(&format!("{n}.1"), Some("5.1")), &format!("/Users/dev/{n} ")).is_some()).count();
        assert_eq!((told, s.made.over), (disguise::MAX_TOLD as usize, 20));
        assert_eq!(s.made(&tag("5.1", None), "/Users/dev/more "), None);
        assert!(runs(&mut s, &tag("5.1", None), &ran(9, "/Users/dev/more ", None, None), false).is_some(), "runs have their own room");
        assert!(s.made(&tag("6.1", None), "/Users/dev/more ").is_some());
    }

    /// The handler asks for these after its answer; it needs Endpoint
    /// Security's messages, so its source is what is held here.
    #[test]
    fn the_daemon_asks_after_every_kind_of_name_and_run() {
        let es = include_str!("es.rs").split("\nmod tests {").next().unwrap();
        assert!(es.contains("disguise: config.disguise.then(Mutex::default),"));
        assert_eq!(es.matches("odd_name(ctx, agent.as_ref(), &decision, &path)").count(), 1, "a file made");
        assert_eq!(es.matches("odd_name(ctx, agent.as_ref(), &decision, &destination)").count(), 1, "one moved, by where it goes");
        assert_eq!(es.matches("odd_name(ctx, ").count(), 2);
        assert_eq!(es.matches("            odd_decoy(ctx, &rec, t, ").count(), 2, "a decoy given such a name leaves the record any file would");
        assert!(!es.contains("decoy.is_some() { None } else { odd_name") && !es.contains("decoy.is_none() && matches!(event, EventKind::AuthCreate"));
        assert!(es.contains("signed: e.signing_id.filter(|_| platform), claims }"), "an identifier Apple does not vouch for says nothing of a copy");
        assert!(es.contains("claims_apple(id, platform, target.codesigning_flags() & sockets::CS_ADHOC != 0)"));
        assert_eq!(es.matches("odd_run(ctx, ").count(), 1);
        for part in [
            "crate::disguise::judge(tag, ran, || packed(ctx, state, ran.path, file))?",
            "if let Some(known) = lock(state).known(&version) {",
            "    let read = ctx.fs().packed(ran, version);\n    if let Some(is) = read {\n        lock(state).learn(version, is);\n    }\n    read == Some(true)\n}",
        ] {
            assert!(es.contains(part), "no {part}");
        }
        let exec = &es[es.find("fn on_exec(").unwrap()..];
        assert!(exec.find("!reply_auth(").unwrap() < exec.find("odd_run(ctx, ").unwrap(), "no answer waits for a read");
    }
}
