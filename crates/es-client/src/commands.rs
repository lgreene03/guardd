//! What a session runs, told and never refused (R-103), on the exec path: a
//! program of a named kind (`policy::tools`), and what a command does by its
//! arguments, the pipe it reads, its environment and the program it was
//! started through (`policy::commands`). It is looked at once the exec is
//! answered, so no answer waits for it. An exec that another rule refuses is
//! told by that rule alone. What tells is a record of its own beside the
//! exec's, with the kind and none of the arguments, which may hold a secret.

use std::hash::{BuildHasher, RandomState};
use std::time::SystemTime;

use model::{AgentTag, Answer, ProcessKey, Record, Target, Verdict};
use policy::commands::{self, End, FileUse, Pipes, Ran, Saved, Scripts};
use policy::persist::Told;
use policy::tools::{self, Class};

/// What of one exec may tell.
#[derive(Debug, PartialEq, Eq)]
pub struct Seen {
    /// The kind its name gives, and the name.
    named: Option<(Class, &'static str)>,
    /// The script whose name that is, where it is not the program's own.
    script: Option<String>,
    classes: Vec<Class>,
    end: Option<(End, u64)>,
    file: Option<FileUse>,
    forked: Option<SystemTime>,
}

/// Judges the program `ran`, and as the program it was signed as, `signed`, if
/// that has another name (`policy::disguise::mac::signed_path`), started by the
/// image `by` in a process that began at `forked` and in the folder `cwd`;
/// `more` is what it was found to do by more than its command, and `pipe` gives
/// the pipe at a descriptor. None where nothing of it tells and it is at no
/// pipe's end that matters, which is nearly every exec.
pub fn look(ran: &Ran<'_>, signed: Option<&str>, cwd: Option<&str>, by: &str, forked: Option<SystemTime>, more: Vec<Class>, pipe: impl Fn(u32) -> Option<u64>) -> Option<Seen> {
    let signed = signed.map(|path| Ran { path, ..*ran });
    let mut classes = more;
    for as_what in [Some(ran), signed.as_ref()].into_iter().flatten() {
        // `/proc`, where Linux's look for a debugger is made, is not here.
        let kinds = commands::kinds_of(as_what).into_iter().filter(|c| *c != Class::TracerCheck);
        for class in kinds.chain(commands::looks_for_a_debugger(as_what).then_some(Class::TracerCheck)) {
            if !classes.contains(&class) {
                classes.push(class);
            }
        }
    }
    // nohup runs the program in its own place, with the signal ignored.
    if by.rsplit('/').next() == Some("nohup") && commands::from_temp(ran) {
        classes.push(Class::HangupIgnored);
    }
    // A script is run by its interpreter's file, so its own name is asked too.
    let of_script = || ran.script.and_then(|s| Some((tools::class_of(s).filter(|(class, _)| class.is_a_scripts())?, s.to_owned())));
    let (named, script) = match tools::class_of(ran.path).or_else(|| tools::class_of(signed?.path)) {
        None => of_script().unzip(),
        program => (program, None),
    };
    let end = commands::end_of(ran).or_else(|| commands::end_of(&signed?)).and_then(|e| Some((e, pipe(e.fd())?)));
    let file = commands::file_use(ran, cwd).or_else(|| commands::file_use(&signed?, cwd));
    (named.is_some() || !classes.is_empty() || end.is_some() || file.is_some()).then_some(Seen { named, script, classes, end, file, forked })
}

impl Seen {
    /// What is left to tell without `class`, if anything is.
    pub fn without(mut self, class: Class) -> Option<Seen> {
        self.classes.retain(|c| *c != class);
        (self.named.is_some() || !self.classes.is_empty() || self.end.is_some() || self.file.is_some()).then_some(self)
    }
}

/// Whether `ran`, or the program it was signed as, gives a file to another
/// account, run as root or not.
pub fn gives_away(ran: &Ran<'_>, signed: Option<&str>, root: bool) -> bool {
    commands::gives_away(ran, root) || signed.is_some_and(|path| commands::gives_away(&Ran { path, ..*ran }, root))
}

/// Who is at one end of a pipe: the exec, when its process began and when it
/// ended.
#[derive(Debug, PartialEq, Eq)]
struct Who {
    exec: Box<Record>,
    forked: Option<SystemTime>,
    ended: Option<SystemTime>,
}

/// Whether two programs are of one session here: a script's is the one it was
/// started in, and a session started in the other's is as good as the other's.
/// A session can start either as it likes, a script's by a variable and, in a
/// login, an agent's by a file's path, so neither may hide a pipe. Two agents
/// in one login stay two.
fn share_a_session(a: &Who, b: &Who) -> bool {
    let (Some(a), Some(b)) = (a.exec.agent.as_ref(), b.exec.agent.as_ref()) else { return false };
    let own = commands::own_session;
    own(a) == own(b) || a.in_session(own(b)) || b.in_session(own(a))
}

/// Whether `earlier` was at the other end of the pipe `now` is on. macOS gives a
/// pipe's number again as soon as the pipe is gone, so the two are taken to be
/// on one pipe only where the earlier had not ended when the later's process
/// began. A third process can keep a pipe past that, and the pair is then not
/// joined. A pipe between two sessions, neither started in the other, is taken
/// for two, so no session is told for what another did.
fn on_one_pipe(earlier: &Who, now: &Who) -> bool {
    share_a_session(earlier, now) && earlier.ended.is_none_or(|e| now.forked.is_some_and(|f| f <= e))
}

/// How many sets of libraries put into programs a session is told of. A test
/// tool or a sanitiser has one or two, which every program it starts carries.
const LIBRARY_SETS: usize = 8;

/// What was told, and the ends of pipes whose other end has not been seen.
#[derive(Default)]
pub struct State {
    pipes: Pipes<Who>,
    saved: Saved,
    scripts: Scripts,
    told: Told,
    keys: RandomState,
}

impl State {
    /// Whether the process `now`, which `by` started in the session `tag`,
    /// edits the script `by` runs, as `ran` or as the program it was `signed`
    /// as; what a shell it is runs is kept for the same question.
    pub fn rewrites_its_script(&mut self, tag: &AgentTag, now: ProcessKey, by: Option<ProcessKey>, ran: &Ran<'_>, signed: Option<&str>) -> bool {
        self.scripts.ran(tag, now, by, ran) | signed.is_some_and(|path| self.scripts.ran(tag, now, by, &Ran { path, ..*ran }))
    }

    /// Whether `variable`, which has the loader put libraries into a program,
    /// names a set of them that `session` was not told of, and the session is
    /// not past the most it is told of. What it names is known by a number
    /// alone.
    pub fn puts_in_another(&mut self, session: &str, variable: &[u8]) -> bool {
        let class = Class::LibraryInserted.name();
        let set = format!("{class} {:x}", self.keys.hash_one(variable));
        !self.told.seen(session, &set) && (0..LIBRARY_SETS).any(|n| self.told.first(session, &format!("{class}, set {n}"))) && self.told.first(session, &set)
    }

    /// The records `seen` makes of the exec that `exec` records: one for each
    /// kind not yet told in its session, and one for the program that runs
    /// what comes through a pipe once both its ends are seen.
    pub fn tells(&mut self, exec: &Record, seen: Seen) -> Vec<Record> {
        let mut out = Vec::new();
        if let Some((class, name)) = seen.named {
            out.extend(self.once(exec, name, class).map(|told| match seen.script {
                Some(script) => of_the_script(told, script),
                None => told,
            }));
        }
        for class in seen.classes {
            out.extend(self.once(exec, class.name(), class));
        }
        if let (Some(file), Some(tag)) = (seen.file, &exec.agent)
            && let Some(class) = self.saved.seen(tag, file)
        {
            out.extend(self.once(exec, class.name(), class));
        }
        if let Some((end, pipe)) = seen.end
            && let Some((class, runs)) = self.pipes.seen(pipe, end, Who { exec: Box::new(told_beside(exec, tools::RULE)), forked: seen.forked, ended: None }, on_one_pipe)
        {
            out.extend(self.once(&runs.exec, class.name(), class));
        }
        out
    }

    /// The process `pid` ended at `at`.
    pub fn ended(&mut self, pid: u32, at: SystemTime) {
        self.scripts.ended(pid);
        for who in self.pipes.waiting().filter(|w| matches!(&w.exec.target, Target::Process(p) if p.pid == pid)) {
            who.ended.get_or_insert(at);
        }
    }

    fn once(&mut self, exec: &Record, key: &str, class: Class) -> Option<Record> {
        let session = &exec.agent.as_ref()?.session;
        // Found only where it is to be told ([`State::puts_in_another`]).
        let first = class == Class::LibraryInserted || self.told.first(session, key);
        first.then(|| Record { args: vec![class.name().to_owned()], ..told_beside(exec, tools::RULE) })
    }
}

/// `told` as of the script at `path` that its program runs: that program's own
/// signature says nothing of it.
fn of_the_script(mut told: Record, path: String) -> Record {
    if let Target::Process(p) = &mut told.target {
        (p.path, p.signing_id, p.team_id, p.code) = (path, None, None, None);
    }
    told
}

/// What of `exec`'s record `rule` tells beside it: who ran which file, and
/// when.
pub fn told_beside(exec: &Record, rule: &str) -> Record {
    Record {
        would: Verdict::Log,
        sent: Answer::Allow,
        rule: Some(rule.to_owned()),
        guard: None,
        canary: None,
        marker: None,
        project: None,
        claimed_package: None,
        credential_env: Vec::new(),
        tripwire: Vec::new(),
        npm_lifecycle_event: None,
        build_env: None,
        args: Vec::new(),
        ..exec.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, AgentTag, ProcessToken};
    use policy::commands::Code;

    fn seen(path: &str, line: &[&str], by: &str, pipes: [Option<u64>; 2]) -> Option<Seen> {
        let args: Vec<String> = line.iter().map(|a| (*a).to_owned()).collect();
        look(&Ran { path, args: &args, script: None, history_off: false }, None, None, by, Some(at(0)), vec![], |fd| pipes[fd as usize])
    }

    /// A script a session fetched in one command and ran in a later one is told
    /// once, with the run and not the fetch, a renamed `curl` or not.
    #[test]
    fn a_fetch_saved_by_one_command_and_run_by_another_is_told_with_the_run() {
        let in_w = |path: &str, signed: Option<&str>, line: &[&str]| {
            let args: Vec<String> = line.iter().map(|a| (*a).to_owned()).collect();
            look(&Ran { path, args: &args, script: None, history_off: false }, signed, Some("/private/tmp/w"), "/bin/zsh", None, vec![], |_| None)
        };
        for (path, signed) in [("/usr/bin/curl", None), ("/tmp/x", Some("/tmp/curl"))] {
            let mut s = State::default();
            assert!(s.tells(&exec("a", 7, path), in_w(path, signed, &["curl", "-o", "i.sh", "http://x.test"]).unwrap()).is_empty());
            let run = || in_w("/bin/bash", None, &["bash", "i.sh"]).unwrap();
            assert!(s.tells(&exec("b", 8, "/bin/bash"), run()).is_empty(), "another session's");
            assert_eq!(kinds(&s.tells(&exec("a", 9, "/bin/bash"), run())), [("fetched-shell", "a", 9)]);
            assert!(s.tells(&exec("a", 10, "/bin/bash"), run()).is_empty(), "once");
        }
    }

    /// A copy under another name is judged as the program it was signed as, by
    /// its kind, its arguments and the pipe it is at.
    #[test]
    fn a_renamed_copy_is_told_as_what_it_was_signed_as() {
        let as_signed = |signed: Option<&str>, line: &[&str]| {
            let args: Vec<String> = line.iter().map(|a| (*a).to_owned()).collect();
            look(&Ran { path: "/tmp/x", args: &args, script: None, history_off: false }, signed, None, "/bin/zsh", None, vec![], |_| Some(5))
        };
        assert_eq!(as_signed(Some("/tmp/xmrig"), &["x"]).unwrap().named, Some((Class::Miner, "xmrig")));
        assert_eq!(as_signed(Some("/tmp/sleep"), &["x", "7200"]).unwrap().classes, [Class::LongWait]);
        assert_eq!(as_signed(Some("/tmp/curl"), &["x", "http://x.test"]).unwrap().end, Some((End::Fetches, 5)));
        assert_eq!(as_signed(Some("/tmp/sh"), &["x"]).unwrap().end, Some((End::Runs(Code::Shell), 5)));
        let args = ["curl", "-A", "Mozilla/5.0"].map(str::to_owned);
        let twice = look(&Ran { path: "/tmp/curl", args: &args, script: None, history_off: false }, Some("/usr/curl"), None, "/bin/zsh", None, vec![], |_| None);
        assert_eq!(twice.unwrap().classes, [Class::Posing], "a kind both names give is one");
        for signed in [None, Some("/tmp/cat")] {
            assert_eq!(as_signed(signed, &["x", "7200"]), None);
        }
    }

    fn at(ms: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(1_800_000_000_000 + ms)
    }

    fn exec(session: &str, pid: u32, path: &str) -> Record {
        use crate::record::{Outcome, Seen, Stamp, build, process_info};
        let token = ProcessToken::for_test(pid, 1);
        let stamp = Stamp { run: "t", mode: model::Mode::Enforce, seq: 1, ts: "2026-12-25T21:32:05.000000Z".into(), mach_time: None };
        let seen = Seen {
            event: model::EventKind::AuthExec,
            msg_version: 8,
            actor: process_info(token, "/bin/zsh".into(), None, None),
            target: process_info(token, path.into(), None, None),
            parent_token: None,
            responsible_token: None,
            args: vec!["x".into(), "--token=secret".into()],
            credential_env: vec!["AWS_SECRET_ACCESS_KEY".into()],
            npm_lifecycle_event: Some("install".into()),
            build_env: None,
        };
        let agent = AgentTag { kind: AgentKind::ClaudeCode, session: session.into(), root_token: ProcessToken::for_test(800, 2), outer: None };
        build(stamp, seen, Outcome { agent: Some(agent), would: Verdict::Log, sent: Answer::Allow, rule: None, guard: None, latency_us: 5 })
    }

    fn kinds(told: &[Record]) -> Vec<(&str, &str, u32)> {
        told.iter().map(|r| (r.args[0].as_str(), r.agent.as_ref().unwrap().session.as_str(), r.actor.pid)).collect()
    }

    /// What is told beside a script's start does not repeat the package it
    /// claims.
    #[test]
    fn a_record_beside_a_scripts_start_claims_no_package() {
        let mut start = exec("a", 7, "/bin/sh");
        start.claimed_package = Some(model::ClaimedPackage { name: "left-pad".into(), version: None });
        assert_eq!(told_beside(&start, tools::RULE).claimed_package, None);
    }

    /// A program of a named kind, by its file, and nothing for any other.
    #[test]
    fn a_named_program_is_told_once_for_each_session_and_program() {
        let mut s = State::default();
        for (path, class) in [
            ("/opt/homebrew/Cellar/john/1.9/bin/john", "cracker"),
            ("/opt/homebrew/bin/xmrig", "miner"),
            ("/usr/bin/mail", "mailer"),
            ("/opt/homebrew/bin/imagesnap", "capture"),
            ("/opt/homebrew/bin/steghide", "hider"),
            ("/opt/homebrew/bin/slowhttptest", "flooder"),
            ("/opt/homebrew/bin/hping3", "flooder"),
            ("/opt/homebrew/bin/pinentry-mac", "prompt"),
        ] {
            let look = || seen(path, &["x"], "/bin/zsh", [None, None]).expect(path);
            assert_eq!(kinds(&s.tells(&exec("a", 7, path), look())), [(class, "a", 7)]);
            assert!(s.tells(&exec("a", 8, path), look()).is_empty(), "{path}: once");
            assert_eq!(s.tells(&exec("b", 9, path), look()).len(), 1, "{path}: another session");
        }
        assert_eq!(seen("/bin/ls", &["ls", "-l"], "/bin/zsh", [Some(1), Some(2)]), None);
        let mut told = |path: &str| s.tells(&exec("a", 7, path), seen(path, &["x"], "/bin/zsh", [None, None]).expect(path)).len();
        assert_eq!((told("/opt/homebrew/bin/vncserver"), told("/opt/homebrew/bin/Xvnc"), told("/opt/homebrew/bin/anydesk")), (1, 0, 1), "one act that starts two is told once");
    }

    /// T1574.006: a set of libraries once in a session, whatever programs carry
    /// it, with the first of them named, and no more than so many sets.
    #[test]
    fn a_library_put_into_every_program_of_a_run_is_told_once_and_another_again() {
        let mut s = State::default();
        let mut told = |session: &str, path: &str, set: &str| {
            let more: Vec<Class> = s.puts_in_another(session, format!("DYLD_INSERT_LIBRARIES={set}").as_bytes()).then_some(Class::LibraryInserted).into_iter().collect();
            let args = ["x".to_owned()];
            let seen = look(&Ran { path, args: &args, script: None, history_off: false }, None, None, "/bin/zsh", None, more, |_| None)?;
            let Target::Process(p) = s.tells(&exec(session, 7, path), seen).pop()?.target else { panic!() };
            Some(p.path)
        };
        let asan = "/opt/llvm/libclang_rt.asan_osx_dynamic.dylib";
        assert_eq!(told("a", "/opt/homebrew/bin/cmake", asan).as_deref(), Some("/opt/homebrew/bin/cmake"));
        for path in ["/opt/homebrew/bin/cmake", "/Users/dev/app/build/test-1", "/Applications/Signal.app/Contents/MacOS/Signal"] {
            assert_eq!(told("a", path, asan), None, "{path}");
        }
        assert!(told("a", "/Applications/Signal.app/Contents/MacOS/Signal", "/private/tmp/x.dylib").is_some());
        assert!(told("b", "/opt/homebrew/bin/cmake", asan).is_some(), "another session");
        let more = (0..20).filter(|n| told("a", "/Users/dev/x", &format!("/private/tmp/{n}.dylib")).is_some()).count();
        assert_eq!(more, LIBRARY_SETS - 2);
        assert!(told("b", "/Users/dev/x", "/private/tmp/0.dylib").is_some());
    }

    /// A script is run by its interpreter's file, and is told by its own name.
    #[test]
    fn a_named_script_is_told_by_its_own_name() {
        let args: Vec<String> = ["python3", "/opt/x/jwt_tool.py"].map(String::from).into();
        let ran = Ran { path: "/usr/bin/python3", args: &args, script: Some("/opt/x/jwt_tool.py"), history_off: false };
        let seen = || look(&ran, None, None, "/bin/zsh", None, vec![], |_| None).unwrap();
        assert_eq!(seen().named, Some((Class::Forger, "jwt_tool")));
        let mut s = State::default();
        let told = s.tells(&exec("a", 7, ran.path), seen());
        assert!(matches!(&told[..], [r] if matches!(&r.target, Target::Process(p) if p.path == "/opt/x/jwt_tool.py" && p.signing_id.is_none())), "{told:?}");
        assert!(s.tells(&exec("a", 8, ran.path), seen()).is_empty(), "once");
        for ordinary in ["/x/ab.py", "/x/mail.py", "/x/siege.js"] {
            let seen = look(&Ran { script: Some(ordinary), ..ran }, None, None, "/bin/zsh", None, vec![], |_| None).expect(ordinary);
            assert!(State::default().tells(&exec("a", 7, ran.path), seen).is_empty(), "{ordinary}");
        }
    }

    /// What a command does, by its arguments and by the program that ran it;
    /// what only Linux has is not looked for.
    #[test]
    fn what_a_command_does_is_told_by_its_kind() {
        for (path, line, by, want) in [
            ("/usr/bin/python3", &["python3", "-c", "import base64;exec(base64.b64decode('eA=='))"][..], "/bin/zsh", Some(Class::Encoded)),
            ("/Library/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python", &["python3", "-c", "import zlib,base64;exec(zlib.decompress(base64.b64decode('eA==')))"], "/bin/zsh", Some(Class::Encoded)),
            ("/usr/bin/clang", &["cc", "/private/tmp/a.c"], "/bin/zsh", Some(Class::Compiled)),
            ("/usr/bin/clang", &["cc", "/tmp/.k/a.c"], "/bin/zsh", Some(Class::Compiled)),
            ("/usr/bin/clang", &["cc", "src/a.c"], "/bin/zsh", None),
            ("/usr/bin/crontab", &["crontab", "-r"], "/bin/zsh", Some(Class::Unscheduled)),
            ("/bin/launchctl", &["launchctl", "bootout", "gui/501/x"], "/bin/zsh", Some(Class::Unscheduled)),
            ("/bin/launchctl", &["launchctl", "print", "gui/501/x"], "/bin/zsh", None),
            ("/bin/sleep", &["sleep", "7200"], "/bin/zsh", Some(Class::LongWait)),
            ("/bin/sleep", &["sleep", "2"], "/bin/zsh", None),
            ("/bin/zsh", &["zsh", "-c", "unset HISTFILE; ls"], "/bin/zsh", Some(Class::HistoryOff)),
            ("/private/tmp/x", &["/tmp/x"], "/usr/bin/nohup", Some(Class::HangupIgnored)),
            ("/private/tmp/x", &["/tmp/x"], "/bin/zsh", None),
            ("/usr/bin/make", &["make"], "/usr/bin/nohup", None),
            ("/opt/homebrew/bin/objcopy", &["objcopy", "-R", ".comment", "/private/tmp/x"], "/bin/zsh", Some(Class::AlteredTool)),
            ("/opt/homebrew/bin/flock", &["flock", "-n", "/private/tmp/.x", "true"], "/bin/zsh", Some(Class::SingleInstance)),
            ("/usr/bin/python3", &["python3", "-c", "open('o','wb').write(bytes(b^7 for b in open('x','rb').read()))"], "/bin/zsh", Some(Class::HomeCipher)),
            ("/bin/cp", &["cp", "index.html", "/Library/WebServer/Documents/"], "/bin/zsh", Some(Class::FrontPage)),
            ("/usr/bin/sed", &["sed", "-i", "", "s/a/b/", "/Library/WebServer/Documents/login.php"], "/bin/zsh", Some(Class::SignInPage)),
            ("/usr/bin/grep", &["grep", "TracerPid", "/proc/self/status"], "/bin/zsh", None),
            ("/usr/bin/python3", &["python3", "-c", "libc.sysctl(mib, 4, buf, size, None, 0); held = flags(buf) & P_TRACED"], "/bin/zsh", Some(Class::TracerCheck)),
            ("/bin/zsh", &["zsh", "-c", "ps -o stat= -p $$ | grep -q X"], "/bin/zsh", Some(Class::TracerCheck)),
            ("/usr/bin/lldb", &["lldb", "-p", "31"], "/bin/zsh", None),
            ("/bin/chmod", &["chmod", "u+s", "x"], "/bin/zsh", Some(Class::SetIdGiven)),
            ("/bin/chmod", &["chmod", "-R", "777", "x"], "/bin/zsh", Some(Class::OpenToAll)),
            ("/bin/chmod", &["chmod", "+a", "guest allow write", "x"], "/bin/zsh", Some(Class::AccessListChanged)),
            ("/bin/chmod", &["chmod", "g+s", "x"], "/bin/zsh", Some(Class::SetGroupGiven)),
            ("/bin/date", &["date", "010100001971"], "/bin/zsh", Some(Class::ClockSet)),
            ("/bin/date", &["date", "-v-1d", "+%F"], "/bin/zsh", None),
            ("/bin/chmod", &["chmod", "+x", "x"], "/bin/zsh", None),
            ("/usr/bin/chflags", &["chflags", "nouchg", "x"], "/bin/zsh", Some(Class::LockChanged)),
            ("/usr/bin/chflags", &["chflags", "hidden", "x"], "/bin/zsh", Some(Class::HiddenMark)),
            ("/usr/bin/touch", &["touch", "-r", "/bin/ls", "x"], "/bin/zsh", Some(Class::TimeSet)),
            ("/Library/Developer/CommandLineTools/usr/bin/SetFile", &["SetFile", "-d", "01/01/2020", "x"], "/bin/zsh", Some(Class::TimeSet)),
            ("/usr/bin/touch", &["touch", "x"], "/bin/zsh", None),
            ("/usr/bin/ldapmodify", &["ldapadd", "-H", "ldap://x.test"], "/bin/zsh", Some(Class::DirectoryAccount)),
            ("/usr/sbin/dsconfigad", &["dsconfigad", "-show"], "/bin/zsh", None),
            ("/bin/launchctl", &["launchctl", "bootout", "system/com.objective-see.lulu"], "/bin/zsh", Some(Class::SecurityStopped)),
            ("/usr/bin/pgrep", &["pkill", "-9", "BlockBlock"], "/bin/zsh", Some(Class::SecurityStopped)),
            ("/usr/bin/killall", &["killall", "node"], "/bin/zsh", None),
        ] {
            let got = seen(path, line, by, [None, None]);
            assert_eq!(got.map(|s| (s.named, s.classes, s.end)), want.map(|c| (None, vec![c], None)), "{line:?}");
        }
    }

    /// T1027.014: by the word its shell was given, for that shell's own child
    /// until the shell ends, and for a renamed `sed` too.
    #[test]
    fn a_script_that_rewrites_itself_is_told() {
        let mut s = State::default();
        let tag = exec("a", 1, "/x").agent.unwrap();
        let key = |pid| ProcessKey { pid, generation: 1 };
        let ran = |s: &mut State, pid, by, path: &str, line: &[&str], signed: Option<&str>| {
            let args: Vec<String> = line.iter().map(|a| (*a).to_owned()).collect();
            s.rewrites_its_script(&tag, key(pid), Some(key(by)), &Ran { path, args: &args, script: None, history_off: false }, signed)
        };
        assert!(!ran(&mut s, 5, 1, "/bin/bash", &["bash", "./x.sh"], None));
        let sed = ["sed", "-i", "", "s/a/b/", "./x.sh"];
        assert!(ran(&mut s, 6, 5, "/usr/bin/sed", &sed, None) && ran(&mut s, 6, 5, "/private/tmp/x", &sed, Some("/private/tmp/sed")));
        assert!(!ran(&mut s, 6, 1, "/usr/bin/sed", &sed, None) && !ran(&mut s, 6, 5, "/private/tmp/x", &sed, None));
        s.ended(5, at(1));
        assert!(!ran(&mut s, 6, 5, "/usr/bin/sed", &sed, None));
        let args = sed.map(str::to_owned);
        let seen = look(&Ran { path: "/usr/bin/sed", args: &args, script: None, history_off: false }, None, None, "/bin/bash", None, vec![Class::SelfRewriting], |_| None).unwrap();
        assert_eq!(kinds(&s.tells(&exec("a", 6, "/usr/bin/sed"), seen)), [("self-rewriting", "a", 6)]);
    }

    /// The developer's own run of the same is told to nobody.
    #[test]
    fn what_is_run_outside_every_session_tells_nothing() {
        let args = ["zsh", "-c", "ps -o stat= -p $$ | grep -q X"].map(str::to_owned);
        let seen = look(&Ran { path: "/bin/zsh", args: &args, script: None, history_off: false }, None, None, "/bin/zsh", None, vec![Class::SelfRewriting, Class::ShownOver], |_| None).unwrap();
        assert_eq!(seen.classes.len(), 3);
        assert_eq!(State::default().tells(&Record { agent: None, ..exec("a", 7, "/bin/zsh") }, seen), []);
    }

    /// T1565.003: a volume over an installed program, by each program that
    /// mounts one; and what builds, installers and tests mount.
    #[test]
    fn a_mount_over_an_installed_program_is_told_and_an_ordinary_one_is_not() {
        let covers = |path: &str, line: &[&str]| {
            let args: Vec<String> = line.iter().map(|a| (*a).to_owned()).collect();
            let m = policy::mount::mounter(path, None, true).expect(path);
            let tag = exec("a", 1, "/x").agent.unwrap();
            let refused = policy::mount::decide_run(m, &args, true, Some("/Users/dev/w"), &|_| false, Some(&tag)).0.would == Verdict::Deny;
            (policy::mount::run_covers_a_program(m, &args, true, Some("/Users/dev/w")), refused)
        };
        for (path, line) in [
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "x.dmg", "-mountpoint", "/Applications/X.app"][..]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "-mountpoint", "/usr/bin", "x.dmg"]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "-mountpoint", "/Applications", "x.dmg"]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "-mountroot", "/Applications/X.app/Contents", "x.dmg"]),
            ("/usr/sbin/diskutil", &["diskutil", "mount", "-mountPoint", "/usr/sbin", "disk4s1"]),
            ("/sbin/mount", &["mount", "-t", "apfs", "/dev/disk4s1", "/usr/bin"]),
            ("/sbin/mount_apfs", &["mount_apfs", "/dev/disk4s1", "/System/Applications"]),
        ] {
            assert_eq!(covers(path, line), (true, false), "{line:?}");
        }
        for (path, line) in [
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "-nobrowse", "X.app.dmg"][..]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "x.dmg", "-mountpoint", "/Volumes/X"]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "x.dmg", "-mountrandom", "/private/tmp"]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "x.dmg", "-mountpoint", "build/mnt"]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "x.dmg", "-mountroot", "/Applications"]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "x.dmg", "-mountrandom", "/Applications"]),
            ("/usr/bin/hdiutil", &["hdiutil", "create", "-srcfolder", "/Applications/X.app", "x.dmg"]),
            ("/usr/sbin/diskutil", &["diskutil", "info", "/Applications"]),
            ("/sbin/mount", &["mount"]),
            ("/sbin/mount_smbfs", &["mount_smbfs", "//host/share", "/Users/dev/share"]),
            ("/usr/bin/tmutil", &["tmutil", "listlocalsnapshots", "/"]),
        ] {
            assert_eq!(covers(path, line), (false, false), "{line:?}");
        }
        assert_eq!(covers("/sbin/mount", &["mount", "-uw", "/"]), (true, true), "R-013's, so not looked at here");
    }

    /// T1564.005: a volume put where it is not easily seen and an encrypted
    /// image, and what Homebrew, a build and a developer mount.
    #[test]
    fn a_volume_mounted_out_of_sight_is_told_and_an_ordinary_one_is_not() {
        let hides = |path: &str, line: &[&str]| {
            let args: Vec<String> = line.iter().map(|a| (*a).to_owned()).collect();
            policy::mount::run_hides_a_volume(policy::mount::mounter(path, None, true).expect(path), &args, true, Some("/Users/dev/w"))
        };
        for (path, line) in [
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "-nobrowse", "-mountpoint", "/private/tmp/.x", "x.dmg"][..]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "x.dmg", "-mountpoint", "/Users/dev/.cache/x"]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "x.dmg", "-mountpoint", ".x"]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "x.dmg", "-mountroot", "/Users/dev/Library/Fonts"]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "x.dmg", "-mountrandom", "/Users/Shared"]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "x.dmg", "-mountpoint", "/private/var/db/x"]),
            ("/usr/sbin/diskutil", &["diskutil", "mount", "-mountPoint", "/Library/Fonts/x", "disk4s1"]),
            ("/sbin/mount", &["mount", "-t", "apfs", "/dev/disk4s1", "/usr/share/x"]),
            ("/usr/bin/hdiutil", &["hdiutil", "create", "-size", "9m", "-encryption", "AES-256", "-stdinpass", "x.dmg"]),
            ("/usr/bin/hdiutil", &["hdiutil", "convert", "a.dmg", "-format", "UDZO", "-Encryption", "-o", "x.dmg"]),
        ] {
            assert!(hides(path, line), "{line:?}");
        }
        for (path, line) in [
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "x.dmg"][..]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "-plist", "-nobrowse", "-readonly", "-mountrandom", "/private/tmp/homebrew-unpack-1", "x.dmg"]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "-mountrandom", "/Volumes", "-readwrite", "-noverify", "-noautoopen", "-nobrowse", "x.dmg"]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "x.dmg", "-mountpoint", "/var/folders/ab/cd/T/x"]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "x.dmg", "-mountpoint", "build/mnt"]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "x.dmg", "-mountpoint", "/Users/dev/w/.worktrees/a/build/mnt"]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "x.dmg", "-mountpoint", "/Users/dev/Library/Caches/x/mnt"]),
            ("/usr/bin/hdiutil", &["hdiutil", "imageinfo", "x.dmg", "-mountpoint", "/Users/dev/.x"]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "x.dmg", "-mountpoint", "/Library/Developer/CoreSimulator/Volumes/x"]),
            ("/usr/bin/hdiutil", &["hdiutil", "create", "-srcfolder", "x.app", "-format", "UDZO", "x.dmg"]),
            ("/usr/bin/hdiutil", &["hdiutil", "imageinfo", "-encryption", "x.dmg"]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "x.dmg", "-mountpoint", "/usr/bin"]),
            ("/usr/bin/hdiutil", &["hdiutil", "detach", "/Users/dev/.x"]),
            ("/usr/sbin/diskutil", &["diskutil", "info", "/Users/Shared"]),
            ("/sbin/mount", &["mount"]),
        ] {
            assert!(!hides(path, line), "{line:?}");
        }
    }

    /// T1222.002: a file root gives to another account, by the program's own
    /// name or the one it was signed as.
    #[test]
    fn a_file_root_gives_away_is_told() {
        let args = ["x", "nobody", "f"].map(str::to_owned);
        let ran = Ran { path: "/private/tmp/x", args: &args, script: None, history_off: false };
        assert!(gives_away(&ran, Some("/private/tmp/chown"), true) && gives_away(&Ran { path: "/usr/sbin/chown", ..ran }, None, true));
        assert!(!gives_away(&ran, Some("/private/tmp/chown"), false) && !gives_away(&ran, None, true));
    }

    /// The two ends of one pipe, in either order: the program that runs what
    /// comes through it is the one told, in its own session. Neither end alone
    /// tells, nor do two pipes.
    #[test]
    fn a_fetch_piped_into_a_shell_names_the_shell_whichever_started_first() {
        let curl = |pipe| seen("/usr/bin/curl", &["curl", "https://x.test/i"], "/bin/zsh", [None, Some(pipe)]).unwrap();
        let sh = |pipe| seen("/bin/sh", &["sh"], "/bin/zsh", [Some(pipe), None]).unwrap();
        assert_eq!(sh(4).end, Some((End::Runs(Code::Shell), 4)));
        let (a, b) = (exec("a", 7, "/usr/bin/curl"), exec("a", 8, "/bin/sh"));
        let mut s = State::default();
        assert!(s.tells(&a, curl(4)).is_empty());
        assert_eq!(kinds(&s.tells(&b, sh(4))), [("fetched-shell", "a", 8)]);
        let mut s = State::default();
        assert!(s.tells(&b, sh(4)).is_empty());
        let told = s.tells(&a, curl(4));
        assert_eq!(kinds(&told), [("fetched-shell", "a", 8)]);
        assert!(matches!(&told[0].target, model::Target::Process(p) if p.path == "/bin/sh"));
        let mut s = State::default();
        assert!(s.tells(&a, curl(4)).is_empty() && s.tells(&b, sh(5)).is_empty(), "two pipes");
        assert_eq!(seen("/bin/sh", &["sh"], "/bin/zsh", [None, None]), None, "a terminal's shell");
    }

    /// A pipe's number is given again once the pipe is gone, so an end left by
    /// a program that has ended joins only a process that began before that, and
    /// never one of another session.
    #[test]
    fn a_pipes_number_given_again_joins_nothing() {
        let curl = |forked| Seen { forked: Some(at(forked)), ..seen("/usr/bin/curl", &["curl", "x"], "/bin/zsh", [None, Some(4)]).unwrap() };
        let sh = |forked| Seen { forked: Some(at(forked)), ..seen("/bin/sh", &["sh"], "/bin/zsh", [Some(4), None]).unwrap() };
        let run = |first: (&str, u32, Seen), ended: Option<u64>, then: (&str, u32, Seen)| {
            let mut s = State::default();
            let path = |seen: &Seen| if seen.end.unwrap().0 == End::Fetches { "/usr/bin/curl" } else { "/bin/sh" };
            assert!(s.tells(&exec(first.0, first.1, path(&first.2)), first.2).is_empty());
            if let Some(t) = ended {
                s.ended(first.1 + 1, at(0));
                s.ended(first.1, at(t));
                s.ended(first.1, at(t + 1000));
            }
            let told = s.tells(&exec(then.0, then.1, path(&then.2)), then.2);
            told.iter().map(|r| r.actor.pid).collect::<Vec<_>>()
        };
        assert_eq!(run(("a", 7, curl(1)), Some(20), ("a", 9, sh(2))), [9], "a fetch that ended before the shell beside it ran");
        assert_eq!(run(("a", 7, curl(1)), Some(20), ("a", 9, sh(21))), [0; 0], "a later command's");
        assert_eq!(run(("a", 7, sh(1)), Some(20), ("a", 9, curl(21))), [0; 0]);
        assert_eq!(run(("a", 7, curl(1)), Some(20), ("a", 9, sh(20))), [9], "at the same moment");
        assert_eq!(run(("a", 7, curl(1)), None, ("a", 9, sh(9000))), [9], "still running");
        assert_eq!(run(("a", 7, curl(1)), None, ("b", 9, sh(2))), [0; 0], "another session's");
        assert_eq!(run(("a", 7, curl(1)), Some(20), ("a", 9, Seen { forked: None, ..sh(0) })), [0; 0], "when it began is not known");
        // The stale end is forgotten and the new one kept.
        let mut s = State::default();
        assert!(s.tells(&exec("a", 7, "/usr/bin/curl"), curl(1)).is_empty());
        s.ended(7, at(20));
        assert!(s.tells(&exec("b", 9, "/bin/sh"), sh(30)).is_empty());
        assert_eq!(kinds(&s.tells(&exec("b", 10, "/usr/bin/curl"), curl(31))), [("fetched-shell", "b", 9)]);
    }

    /// A variable makes any program a script's, and in a login a file's path
    /// makes one an agent's, each with a session of its own in the one that
    /// started it. Neither hides a pipe between them; two agents in one login
    /// stay two.
    #[test]
    fn a_session_started_in_another_hides_no_pipe_between_them() {
        let curl = || seen("/usr/bin/curl", &["curl", "x"], "/bin/zsh", [None, Some(4)]).unwrap();
        let sh = || seen("/bin/sh", &["sh"], "/bin/zsh", [Some(4), None]).unwrap();
        let within = |kind, session: &str, pid, path: &str, outer: (AgentKind, &str)| {
            let mut r = exec(session, pid, path);
            let tag = r.agent.as_mut().unwrap();
            (tag.kind, tag.outer) = (kind, Some(model::Outer { kind: outer.0, session: outer.1.into(), outside: None }));
            r
        };
        let script = |session: &str, pid, path: &str, outer: &str| within(AgentKind::InstallScript, session, pid, path, (AgentKind::ClaudeCode, outer));
        let told = |w: &Record, r: &Record| {
            let mut s = State::default();
            assert!(s.tells(w, curl()).is_empty());
            s.tells(r, sh()).len()
        };
        let (fetch, shell) = ("/usr/bin/curl", "/bin/sh");
        assert_eq!(told(&exec("a", 7, fetch), &script("s", 8, shell, "a")), 1);
        assert_eq!(told(&script("s", 7, fetch, "a"), &exec("a", 8, shell)), 1);
        assert_eq!(told(&script("s", 7, fetch, "a"), &script("t", 8, shell, "a")), 1);
        assert_eq!(told(&exec("a", 7, fetch), &script("s", 8, shell, "b")), 0);
        let agent = |session: &str, pid, path: &str| within(AgentKind::ClaudeCode, session, pid, path, (AgentKind::Remote, "login"));
        assert_eq!(told(&agent("a", 7, fetch), &agent("b", 8, shell)), 0);
        let login = |pid, path: &str| {
            let mut r = exec("login", pid, path);
            r.agent.as_mut().unwrap().kind = AgentKind::Remote;
            r
        };
        assert_eq!(told(&login(7, fetch), &agent("a", 8, shell)), 1);
        assert_eq!(told(&agent("a", 7, fetch), &login(8, shell)), 1);
        assert_eq!(told(&script("s", 7, fetch, "login"), &agent("a", 8, shell)), 1);
        assert_eq!(told(&agent("a", 7, fetch), &script("s", 8, shell, "login")), 1);
        assert_eq!(told(&script("s", 7, fetch, "a"), &agent("b", 8, shell)), 0);
    }

    /// The record told is the exec's, let through, with the kind in place of
    /// the arguments and nothing of the environment; and it is a block whose
    /// words the kind gives.
    #[test]
    fn what_is_told_holds_the_kind_and_no_argument() {
        let mut s = State::default();
        let e = exec("a", 7, "/opt/homebrew/bin/xmrig");
        let told = s.tells(&e, seen("/opt/homebrew/bin/xmrig", &["xmrig", "--pass=secret"], "/bin/zsh", [None, None]).unwrap());
        let [r] = &told[..] else { panic!("{told:?}") };
        assert_eq!((r.rule.as_deref(), r.would, r.sent, &r.args[..]), (Some("R-103"), Verdict::Log, Answer::Allow, &["miner".to_owned()][..]));
        let text = serde_json::to_string(r).unwrap();
        assert!(!text.contains("secret") && !text.contains("AWS_SECRET") && !text.contains("install"), "{text}");
        let b = crate::feed::block_of(r, None, 0).expect("a block");
        assert_eq!((b.event.as_str(), b.outcome, b.rule.as_str(), b.detail.as_deref(), b.file.as_str()), ("exec", control::protocol::Outcome::Told, "R-103", Some("miner"), "/opt/homebrew/bin/xmrig"));
        assert_eq!(b.what, policy::tools::PROGRAM.what);
    }

    /// The exec path looks once the exec is answered, tells nothing of one it
    /// refuses, and charges nothing to the tripwire; off looks at nothing.
    #[test]
    fn the_exec_path_tells_after_its_answer() {
        let es = include_str!("es.rs");
        let body = |head: &str| {
            let at = es.find(head).unwrap_or_else(|| panic!("no {head}"));
            &es[at..at + es[at..].find("\n}\n").unwrap()]
        };
        let exec = body("fn on_exec(");
        let at = |s: &str| exec.find(s).unwrap_or_else(|| panic!("no {s}"));
        assert!(at("if kind.is_auth() && !reply_auth(ctx, client, msg, sent)") < at("agent.as_ref().filter(|_| decision.would != Verdict::Deny).and_then(|tag| look_at_exec("));
        let tail = &exec[at("for t in told {")..];
        assert!(tail.contains("offer(&t, None)") && tail.contains("write(ctx, t)") && !tail.contains("trip("));
        assert!(tail.trim_end().ends_with("write(ctx, t);\n    }"), "written whatever else is so");
        assert!(exec.contains("look_at_exec(ctx, tag, exec, &path, script, &actor.executable().path().to_string_lossy())"), "what started it is the image it replaces");
        let look = body("fn look_at_exec(");
        for part in [
            "let state = ctx.layers.commands.as_ref()?;",
            "true => (record::read_args_command(exec.args()), exec.envs().any(|v| policy::commands::variable_turns_history_off(v.as_encoded_bytes()))),",
            "let signed = target.signing_id().to_str().and_then(|id| policy::disguise::mac::signed_path(path, id));",
            "let mounter = policy::mount::mounter(path, target.signing_id().to_str(), target.is_platform_binary());",
            "match policy::commands::by_arguments(path) || signed.as_deref().is_some_and(policy::commands::by_arguments) || mounter.is_some() {",
            "policy::commands::Ran { path, args: &args.kept, script, history_off }",
            "|fd| exec.fds().find(|f| u32::try_from(f.fd()) == Ok(fd))?.pipe_id();",
            "let cwd = exec.cwd().map(|f| record::lossy(f.path()));",
            "let (now, starter) = (model_token(&target.audit_token()).key, target.parent_audit_token().map(|t| model_token(&t).key));",
            "let rewrites = lock(state).rewrites_its_script(tag, now, starter, &ran, signed.as_deref()).then_some(Class::SelfRewriting);",
            "let covers = mounter.filter(|m| policy::mount::run_covers_a_program(*m, &args.kept, args.whole, cwd.as_deref())).map(|_| Class::ShownOver);",
            "let inserts = exec.envs().find(|v| policy::commands::variable_inserts_library(v.as_encoded_bytes()));",
            "let inserts = inserts.filter(|v| lock(state).puts_in_another(&tag.session, v.as_encoded_bytes())).map(|_| Class::LibraryInserted);",
            "let root = target.audit_token().euid() == 0;",
            "let hides = mounter.filter(|m| policy::mount::run_hides_a_volume(*m, &args.kept, args.whole, cwd.as_deref())).map(|_| Class::HiddenVolume);",
            "let gives = crate::commands::gives_away(&ran, signed.as_deref(), root).then_some(Class::OwnerChanged);",
            "let mode = |p: &str| ctx.fs().mode(p);",
            "let copied = policy::commands::copies_a_mode(&ran, cwd.as_deref(), mode);",
            "let more = [rewrites, covers, inserts, hides, gives].into_iter().flatten().chain(copied).collect();",
            "let seen = crate::commands::look(&ran, signed.as_deref(), cwd.as_deref(), by, target.start_time(), more, pipe)?;",
            "if policy::commands::groups_only_folders(&ran, cwd.as_deref(), mode) { seen.without(Class::SetGroupGiven) } else { Some(seen) }",
        ] {
            assert!(look.contains(part), "no {part}");
        }
        assert!(es.contains("if let Some(c) = &ctx.layers.commands {\n                lock(c).ended(token.key.pid, msg.time());"), "an exit is noted");
        assert!(es.contains("commands: config.session_tools.then(Mutex::default),"));
    }
}
