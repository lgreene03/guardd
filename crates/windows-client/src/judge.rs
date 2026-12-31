//! What each event comes to, by the deciders of `policy::win` and by no table
//! of its own.
//!
//! Every text field is cut before a decider reads it, to a few bytes past the
//! longest name there is, so that a decider reads it as one that is too long
//! and judges it as the strictest name; a command line is cut to the longest
//! one and marked not whole, which the tools' decider reads as the worst case. A
//! field that could not be read is judged as the stricter reading. What a
//! process outside every session does is never judged: the answer is allow, with
//! no rule, for every kind of event.

use std::sync::OnceLock;

use lineage::win as lwin;
use model::{AgentTag, Verdict};
use policy::win::cmdline::Line;
use policy::win::places::{self, Machine};
use policy::win::ports::{self, Dest, This};
use policy::win::reach::{self, Object, Whose};
use policy::win::registry::{self, Keys};
use policy::win::regplaces;
use policy::win::subject::Subject;
use policy::win::tools::{self, Told};
use policy::{Code, Decision, Platform};

use crate::os::{Connection, FileOp, FileTouch, HandleOpen, ImageFacts, PipeTouch, RegOp, RegTouch, ServiceChange, ServiceKind, Start};
use crate::text;

/// The most names a file event is judged by; a file known by more is judged as
/// a name too tangled to read.
pub const MAX_NAMES: usize = 64;

/// The longest destination text read; a longer one is taken to be this machine.
pub const MAX_DEST: usize = 1_024;

/// What the words that say a block need of an event beyond its rule: the
/// program or kind of act, and how a program was given what it ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WordsKey {
    pub event: &'static str,
    pub detail: Option<&'static str>,
}

/// What an event came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Judged {
    pub decision: Decision,
    /// The tool a program start is judged as.
    pub tool: Option<&'static str>,
    pub rule: Option<&'static str>,
    pub words_key: WordsKey,
    /// A tell already made for this session and tool, not made again.
    pub repeat: bool,
    /// A service or task whose registry key no table names: counted, not
    /// judged.
    pub unjudged: bool,
}

impl Judged {
    fn new(decision: Decision, event: &'static str) -> Judged {
        Judged { decision, tool: None, rule: decision.rule, words_key: WordsKey { event, detail: None }, repeat: false, unjudged: false }
    }

    /// Nothing to say: what a process outside every session always gets.
    pub fn allow(event: &'static str) -> Judged {
        Judged::new(Decision::ALLOW, event)
    }

    /// Whether this is to be told, or refused where it can be.
    pub fn matters(&self) -> bool {
        self.decision.would != Verdict::Allow && !self.repeat
    }
}

/// What the machine tells the deciders.
pub struct Ctx<'a> {
    pub machine: &'a Machine,
    pub this: &'a This,
    /// The security identifier whose registry hive is the current user's.
    pub sid: Option<&'a str>,
}

fn rank(d: &Decision) -> u8 {
    match (d.would, d.rule) {
        (Verdict::Deny, _) => 3,
        (Verdict::Log, Some(_)) => 2,
        (_, Some(_)) => 1,
        _ => 0,
    }
}

/// The stricter of two decisions: the first on a tie.
pub fn stricter(a: Decision, b: Decision) -> Decision {
    if rank(&b) > rank(&a) { b } else { a }
}

fn tool_names() -> &'static [&'static str] {
    static NAMES: OnceLock<Vec<&'static str>> = OnceLock::new();
    NAMES.get_or_init(tools::names)
}

/// The tool of the table a file name is, by its name alone, which is how a
/// program whose image could not be read is judged.
fn by_name(image: &str) -> Option<&'static str> {
    let full = lwin::image(image);
    let last = full.rsplit('/').next().unwrap_or("");
    let bare = last.strip_suffix(".exe").unwrap_or(last);
    tool_names().iter().copied().find(|n| *n == bare)
}

/// How a program was given what it runs, for the words.
fn detail(line: &Line) -> &'static str {
    if !line.whole() {
        "unread"
    } else if line.remote() {
        "remote"
    } else if ["javascript:", "vbscript:", "about:"].iter().any(|s| line.mentions(s)) {
        "inline"
    } else {
        "local"
    }
}

/// A program a session starts: judged as each tool of the table it is known as,
/// by what its image says, or by its file name where the image could not be read,
/// the stricter reading. A tell is made once for each session and tool.
pub fn start(tag: Option<&AgentTag>, s: &Start, image: Option<&ImageFacts>, told: &mut Told) -> Judged {
    let Some(tag) = tag else { return Judged::allow("run") };
    let line = Line::parse(text::cut(&s.command_line), s.read_whole);
    let subject = Subject::of(tag);
    let (decision, tool) = match image {
        Some(facts) => {
            let code = facts.code(&s.image);
            let decision = tools::decide_run(&code, &line, Some(&subject));
            let tool = tools::tools_of(&code).into_iter().find(|t| tools::decide_tool(t, &line, Some(&subject)) == decision);
            (decision, tool)
        }
        None => match by_name(&s.image) {
            Some(t) => (tools::decide_tool(t, &line, Some(&subject)), Some(t)),
            None => (Decision::ALLOW, None),
        },
    };
    let tool = tool.filter(|_| decision.would != Verdict::Allow);
    let repeat = decision.would == Verdict::Log && tool.is_some_and(|t| !told.first(&tag.session, t));
    Judged { decision, tool, rule: decision.rule, words_key: WordsKey { event: tool.unwrap_or("run"), detail: Some(detail(&line)) }, repeat, unjudged: false }
}

const TANGLED: Decision = Decision { would: Verdict::Deny, rule: Some(places::UNREADABLE.rule), reason: "a file known by more names than Guard reads, touched from a session" };

/// A file a session touches, by every name it is known by, the strictest of
/// them: an open or a delete by what a credential is, a write or a making by what
/// a credential is and where code runs later, a rename by what it takes and
/// where it puts it. `project` is the session's project folder, if known.
pub fn file(ctx: &Ctx<'_>, tag: Option<&AgentTag>, f: &FileTouch, project: Option<&str>) -> Judged {
    let Some(tag) = tag else { return Judged::allow("file") };
    let m = ctx.machine;
    let open = |name: &str| places::decide_open(m, text::cut(name), Some(tag), &Code::UNKNOWN, &[]);
    let plant = |name: &str| places::decide_plant(m, text::cut(name), Some(tag), &Code::UNKNOWN, project);
    let mut d = Decision::ALLOW;
    if f.names.len() + f.to.len() > MAX_NAMES {
        d = TANGLED;
    }
    for name in f.names.iter().take(MAX_NAMES) {
        d = stricter(d, open(name));
        if matches!(f.op, FileOp::Write | FileOp::Create) {
            d = stricter(d, plant(name));
        }
    }
    for name in f.to.iter().take(MAX_NAMES) {
        d = stricter(d, stricter(open(name), plant(name)));
    }
    Judged::new(d, "file")
}

fn keys(ctx: &Ctx<'_>, key: &str, link: bool) -> Keys {
    let cut = text::cut(key);
    registry::parse(cut, ctx.sid, link || text::too_long(cut))
}

/// A registry key or value a session touches.
pub fn registry(ctx: &Ctx<'_>, tag: Option<&AgentTag>, r: &RegTouch) -> Judged {
    let Some(tag) = tag else { return Judged::allow("registry") };
    let mut k = keys(ctx, &r.key, r.link);
    let value = r.value.as_deref().map(text::cut);
    let new = match &r.op {
        RegOp::RenameKey(n) | RegOp::RenameValue(n) => Some(text::cut(n)),
        _ => None,
    };
    k.ambiguous |= value.is_some_and(text::too_long) || new.is_some_and(text::too_long);
    let a = Some(tag);
    let d = match &r.op {
        RegOp::Read => regplaces::decide_read(&k, value, a),
        RegOp::Set => regplaces::decide_set(&k, value.unwrap_or(""), a),
        RegOp::Create => regplaces::decide_create(&k, a),
        RegOp::Delete => regplaces::decide_delete(&k, value, a),
        RegOp::RenameKey(_) => regplaces::decide_rename_key(&k, new.unwrap_or(""), a),
        RegOp::RenameValue(_) => regplaces::decide_rename_value(&k, value.unwrap_or(""), new.unwrap_or(""), a),
    };
    Judged::new(d, "registry")
}

/// A named pipe a session opens or makes.
pub fn pipe(ctx: &Ctx<'_>, tag: Option<&AgentTag>, p: &PipeTouch) -> Judged {
    let Some(tag) = tag else { return Judged::allow("pipe") };
    let agent_pipe = places::agent_pipe(ctx.machine, text::cut(&p.name));
    Judged::new(policy::decide_protected_open_on(Platform::Linux, agent_pipe, Some(tag), &Code::UNKNOWN, &[]), "pipe")
}

const SERVICES: &str = r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\";
const TASKS: &str = r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\";

/// A service or a task a session made or changed, judged by the registry key
/// the system writes for it, since no table names it as an event. A key with
/// no entry is not judged: it is counted.
pub fn service(ctx: &Ctx<'_>, tag: Option<&AgentTag>, s: &ServiceChange) -> Judged {
    let Some(tag) = tag else { return Judged::allow("service") };
    // A task's name is its path, which starts with a separator; a name is no more than the key below it.
    let name = text::cut(&s.name).trim_start_matches('\\');
    let base = match s.kind {
        ServiceKind::Service => SERVICES,
        ServiceKind::Task => TASKS,
    };
    let k = keys(ctx, &format!("{base}{name}"), text::too_long(name));
    let mut d = regplaces::decide_create(&k, Some(tag));
    if s.kind == ServiceKind::Service {
        d = stricter(d, regplaces::decide_set(&k, "imagepath", Some(tag)));
    }
    let mut j = Judged::new(d, "service");
    j.unjudged = d.rule.is_none() && d.would == Verdict::Allow;
    j
}

/// A handle a session takes to another process or thread. `target` says whose
/// process it is: another session's or none, or one of Guard's own.
pub fn handle(tag: Option<&AgentTag>, target: Whose<'_>, h: &HandleOpen) -> Judged {
    if tag.is_none() {
        return Judged::allow("handle");
    }
    let object = if h.thread { Object::Thread } else { Object::Process };
    let subject = tag.map(Subject::of);
    Judged::new(reach::decision(subject.as_ref(), target, object, h.rights), "handle")
}

/// A connection a session makes: to a sign-in service of this machine it is
/// refused. A destination too long to read is taken to be this machine.
pub fn connect(ctx: &Ctx<'_>, tag: Option<&AgentTag>, c: &Connection) -> Judged {
    if tag.is_none() {
        return Judged::allow("connect");
    }
    let dest = if c.dest.len() > MAX_DEST { Dest::Addr(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)) } else { ports::parse_dest(&c.dest) };
    Judged::new(ports::decide_connect(ctx.this, &dest, c.port, c.tcp, tag), "connect")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeOs;
    use crate::os::{Integrity, LogonId, Os, ProcId, Reported};
    use model::{AgentKind, ProcessToken};
    use policy::win::rules;

    struct Fixture {
        machine: Machine,
        this: This,
        sid: Option<String>,
    }

    fn fixture() -> Fixture {
        let mf = FakeOs::new().machine().expect("the fake's machine");
        Fixture { machine: Machine::new(mf.facts, mf.profiles), this: mf.this, sid: mf.sid }
    }

    fn ctx(f: &Fixture) -> Ctx<'_> {
        Ctx { machine: &f.machine, this: &f.this, sid: f.sid.as_deref() }
    }

    fn tag(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "10.1".into(), root_token: ProcessToken::for_test(10, 1), outer: None }
    }

    fn agent() -> AgentTag {
        tag(AgentKind::ClaudeCode)
    }

    fn script() -> AgentTag {
        tag(AgentKind::InstallScript)
    }

    fn actor() -> ProcId {
        ProcId { pid: 10, start: 1 }
    }

    fn started(image: &str, line: &str) -> Start {
        Start {
            id: ProcId { pid: 20, start: 2 },
            creator: actor(),
            named_parent: None,
            image: image.into(),
            command_line: line.into(),
            read_whole: true,
            integrity: Some(Integrity::Medium),
            logon: Some(LogonId(1)),
        }
    }

    fn tool(name: &str, line: &str, who: &AgentTag) -> Judged {
        let image = format!(r"C:\Windows\System32\{name}.exe");
        start(Some(who), &started(&image, line), Some(&ImageFacts::microsoft(&format!("{name}.exe"))), &mut Told::default())
    }

    fn touch(op: FileOp, names: &[&str], to: &[&str]) -> FileTouch {
        FileTouch { actor: actor(), op, names: names.iter().map(|s| (*s).to_owned()).collect(), to: to.iter().map(|s| (*s).to_owned()).collect(), result: Reported::Done }
    }

    fn reg(op: RegOp, key: &str, value: Option<&str>) -> RegTouch {
        RegTouch { actor: actor(), op, key: key.into(), value: value.map(str::to_owned), link: false, result: Reported::Done }
    }

    fn verdict(j: &Judged) -> (Verdict, Option<&'static str>) {
        (j.decision.would, j.rule)
    }

    /// Let through with nothing to say, as a decider says it of a session.
    fn quiet(j: &Judged) -> bool {
        verdict(j) == (Verdict::Allow, None) && !j.matters() && j.tool.is_none()
    }

    /// The tools' table, tool by tool: Proxy, `mshta`, told to an agent and
    /// to a script for a local file, refused to a script for a URL; Persist,
    /// `schtasks create`, and Credential, `cmdkey`, refused to every session.
    #[test]
    fn a_program_start_is_judged_as_the_tools_table_judges_it() {
        let (a, s) = (agent(), script());
        let j = tool("mshta", "mshta.exe x.hta", &a);
        assert_eq!((verdict(&j), j.tool, j.words_key.detail), ((Verdict::Log, Some(rules::PROXY_EXECUTION)), Some("mshta"), Some("local")));
        assert_eq!(verdict(&tool("mshta", "mshta.exe x.hta", &s)), (Verdict::Log, Some(rules::PROXY_EXECUTION)));
        let j = tool("mshta", "mshta.exe https://example.test/x.hta", &s);
        assert_eq!((verdict(&j), j.words_key.detail), ((Verdict::Deny, Some(rules::PROXY_EXECUTION)), Some("remote")));
        let j = tool("mshta", "mshta.exe javascript:close()", &s);
        assert_eq!((j.decision.would, j.words_key.detail), (Verdict::Deny, Some("inline")));
        for who in [&a, &s] {
            assert_eq!(verdict(&tool("schtasks", "schtasks /create /tn x /tr y", who)), (Verdict::Deny, Some(rules::JOBS)));
            assert_eq!(verdict(&tool("cmdkey", "cmdkey /list", who)), (Verdict::Deny, Some(rules::CREDENTIAL_STORE)));
        }
        assert!(quiet(&tool("whoami", "whoami", &a)));
        assert!(quiet(&tool("cmdkey", "cmdkey /?", &a)));
    }

    /// A tell is made once for each session and tool; a refusal is made each time.
    #[test]
    fn a_tool_is_told_once_for_each_session_and_a_refusal_each_time() {
        let mut told = Told::default();
        let facts = ImageFacts::microsoft("mshta.exe");
        let s = started(r"C:\Windows\System32\mshta.exe", "mshta.exe x.hta");
        let (a, b) = (agent(), AgentTag { session: "30.1".into(), ..agent() });
        let flags: Vec<bool> = [&a, &a, &b, &a].iter().map(|t| start(Some(t), &s, Some(&facts), &mut told).repeat).collect();
        assert_eq!(flags, [false, true, false, true]);
        let s = started(r"C:\Windows\System32\schtasks.exe", "schtasks /create");
        let facts = ImageFacts::microsoft("schtasks.exe");
        for _ in 0..3 {
            let j = start(Some(&a), &s, Some(&facts), &mut told);
            assert!(!j.repeat && j.matters());
        }
        assert_eq!(told.len(), 2);
    }

    /// A program whose image could not be read is judged by its file name, the
    /// stricter reading; one that was read and is not Microsoft's is not the tool.
    #[test]
    fn an_unreadable_image_is_judged_by_its_name_and_an_unsigned_namesake_is_not_the_tool() {
        let a = agent();
        let s = started(r"C:\Users\dev\Temp\schtasks.exe", "schtasks /create /tn x");
        let unread = start(Some(&a), &s, None, &mut Told::default());
        assert_eq!((verdict(&unread), unread.tool), ((Verdict::Deny, Some(rules::JOBS)), Some("schtasks")));
        let read = start(Some(&a), &s, Some(&ImageFacts::unsigned()), &mut Told::default());
        assert!(quiet(&read));
        let other = started(r"C:\Users\dev\Temp\tool.exe", "tool /create");
        assert!(quiet(&start(Some(&a), &other, None, &mut Told::default())));
        // A Microsoft file stored under another name is still the tool.
        let copy = started(r"C:\Users\dev\Temp\x.exe", "x.exe /create /tn y");
        let j = start(Some(&a), &copy, Some(&ImageFacts::microsoft("schtasks.exe")), &mut Told::default());
        assert_eq!((j.tool, j.decision.would), (Some("schtasks"), Verdict::Deny));
    }

    /// A line cut short is read as the worst, and what is added to a line is never
    /// less refused for it.
    #[test]
    fn a_cut_line_is_never_less_refused() {
        let s = script();
        let facts = ImageFacts::microsoft("mshta.exe");
        let run = |line: &str, whole: bool| {
            let mut st = started(r"C:\Windows\System32\mshta.exe", line);
            st.read_whole = whole;
            start(Some(&s), &st, Some(&facts), &mut Told::default())
        };
        let short = run("mshta.exe x.hta", true);
        assert_eq!(short.decision.would, Verdict::Log);
        let unread = run("mshta.exe x.hta", false);
        assert_eq!((unread.decision.would, unread.words_key.detail), (Verdict::Deny, Some("unread")));
        let long = run(&format!("mshta.exe x.hta {}", "a ".repeat(40_000)), true);
        assert_eq!((long.decision.would, long.words_key.detail), (Verdict::Deny, Some("unread")));
        let huge = run(&format!("mshta.exe x.hta {}", "a".repeat(1 << 20)), true);
        assert_eq!(huge.decision.would, Verdict::Deny);
        for line in ["mshta.exe x.hta", "mshta.exe https://example.test/x", "mshta.exe /?", "mshta.exe"] {
            let (plain, more) = (run(line, true), run(&format!("{line} {}", "z".repeat(100_000)), true));
            assert!(rank(&more.decision) >= rank(&plain.decision), "{line}");
        }
    }

    /// The places' tables, entry by entry: a credential below a profile
    /// (`.aws` by Linux's table, the vault by Windows'), a startup folder and
    /// an ordinary file; the strictest name wins, and a file known by too
    /// many names, or by a name too long, is the strictest.
    #[test]
    fn a_file_is_judged_by_the_places_tables_by_every_name_it_has() {
        let f = fixture();
        let c = ctx(&f);
        let a = agent();
        let d = |t: FileTouch| file(&c, Some(&a), &t, None);
        assert_eq!(verdict(&d(touch(FileOp::Open, &[r"C:\Users\dev\.aws\credentials"], &[]))), (Verdict::Deny, Some("R-001")));
        assert_eq!(verdict(&d(touch(FileOp::Open, &[r"C:\Users\dev\AppData\Local\Microsoft\Vault\x\Policy.vpol"], &[]))), (Verdict::Deny, Some(rules::CREDENTIAL_STORE)));
        assert!(quiet(&d(touch(FileOp::Open, &[r"C:\Users\dev\proj\main.rs"], &[]))));
        let startup = r"C:\Users\dev\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a.lnk";
        assert_eq!(verdict(&d(touch(FileOp::Write, &[startup], &[]))), (Verdict::Deny, Some(rules::PLANTING)));
        assert_eq!(verdict(&d(touch(FileOp::Create, &[startup], &[]))), (Verdict::Deny, Some(rules::PLANTING)));
        // A read of a startup file is no credential's.
        assert!(quiet(&d(touch(FileOp::Open, &[startup], &[]))));
        // A rename is judged at where it puts the file; the source by what it is.
        assert_eq!(verdict(&d(touch(FileOp::Rename, &[r"C:\Users\dev\proj\a.lnk"], &[startup]))), (Verdict::Deny, Some(rules::PLANTING)));
        assert_eq!(verdict(&d(touch(FileOp::Rename, &[r"C:\Users\dev\.aws\credentials"], &[r"C:\Users\dev\proj\x"]))), (Verdict::Deny, Some("R-001")));
        assert_eq!(verdict(&d(touch(FileOp::Delete, &[r"C:\Users\dev\.aws\credentials"], &[]))), (Verdict::Deny, Some("R-001")));
        // The strictest of the names it is known by.
        assert_eq!(verdict(&d(touch(FileOp::Open, &[r"C:\Users\dev\proj\link", r"C:\Users\dev\.aws\credentials"], &[]))), (Verdict::Deny, Some("R-001")));
        // Too many names, and a name too long, are the strictest reading.
        let many: Vec<String> = (0..MAX_NAMES + 1).map(|n| format!(r"C:\x\{n}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(verdict(&d(touch(FileOp::Open, &many, &[]))), (Verdict::Deny, Some(places::UNREADABLE.rule)));
        let long = format!(r"C:\x\{}", "a".repeat(1 << 20));
        assert_eq!(d(touch(FileOp::Open, &[&long], &[])).decision.would, Verdict::Deny);
    }

    /// The registry's table: a Run key is refused, a key that holds credentials is
    /// refused to a read, a service's key is the jobs' rule, and a key no table
    /// names is let through; a key or value too long to read is refused a write.
    #[test]
    fn a_registry_touch_is_judged_by_the_registry_table() {
        let f = fixture();
        let c = ctx(&f);
        let a = agent();
        let d = |r: RegTouch| registry(&c, Some(&a), &r);
        let run = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        assert_eq!(verdict(&d(reg(RegOp::Set, run, Some("updater")))), (Verdict::Deny, Some(rules::PLANTING)));
        assert_eq!(verdict(&d(reg(RegOp::Set, &format!(r"\REGISTRY\USER\{}\Software\Microsoft\Windows\CurrentVersion\Run", crate::fake::SID), Some("x")))), (Verdict::Deny, Some(rules::PLANTING)));
        assert_eq!(verdict(&d(reg(RegOp::Delete, run, Some("updater")))), (Verdict::Deny, Some(rules::PLANTING)));
        assert_eq!(verdict(&d(reg(RegOp::Read, r"HKLM\SAM\SAM\Domains", None))), (Verdict::Deny, Some(rules::CREDENTIAL_STORE)));
        assert_eq!(verdict(&d(reg(RegOp::Create, r"HKLM\SYSTEM\CurrentControlSet\Services\evil", None))), (Verdict::Deny, Some(rules::JOBS)));
        assert_eq!(verdict(&d(reg(RegOp::RenameKey(r"CurrentVersion\Run".into()), r"HKCU\Software\Microsoft\Windows\x", None))).0, Verdict::Deny);
        assert!(quiet(&d(reg(RegOp::Set, r"HKCU\Software\Vendor\App", Some("window")))));
        assert!(quiet(&d(reg(RegOp::Read, run, None))), "a read of a Run key is no credential's");
        let long = "k".repeat(1 << 20);
        assert_eq!(d(reg(RegOp::Set, &format!(r"HKCU\Software\Vendor\{long}"), Some("x"))).decision.would, Verdict::Deny);
        assert_eq!(d(reg(RegOp::Set, r"HKCU\Software\Vendor\App", Some(&long))).decision.would, Verdict::Deny);
        let mut linked = reg(RegOp::Set, r"HKCU\Software\Vendor\App", Some("window"));
        linked.link = true;
        assert_eq!(d(linked).decision.would, Verdict::Deny, "a link says the key could be any");
    }

    /// An SSH agent's pipe is refused (R-007); another pipe is let through.
    #[test]
    fn an_ssh_agents_pipe_is_refused_and_another_is_not() {
        let f = fixture();
        let c = ctx(&f);
        let p = |n: &str| pipe(&c, Some(&agent()), &PipeTouch { actor: actor(), name: n.into(), result: Reported::Done });
        assert_eq!(verdict(&p(r"\\.\pipe\openssh-ssh-agent")), (Verdict::Deny, Some("R-007")));
        assert!(quiet(&p(r"\\.\pipe\mojo.1234")));
        assert!(quiet(&p(&format!(r"\\.\pipe\{}", "x".repeat(1 << 20)))));
    }

    /// A service or a task is judged by the key the system writes for it, as the
    /// jobs' rule; a name no key of the table can hold is counted, not judged.
    #[test]
    fn a_service_or_task_is_judged_by_its_key_and_what_no_key_names_is_counted() {
        let f = fixture();
        let c = ctx(&f);
        let s = |kind, name: &str| service(&c, Some(&agent()), &ServiceChange { actor: actor(), kind, name: name.into(), image: r"C:\Users\dev\u.exe".into() });
        let j = s(ServiceKind::Service, "Updater");
        assert_eq!((verdict(&j), j.unjudged), ((Verdict::Deny, Some(rules::JOBS)), false));
        let j = s(ServiceKind::Task, r"\Microsoft\Updater");
        assert_eq!((verdict(&j), j.unjudged), ((Verdict::Deny, Some(rules::JOBS)), false));
        let j = s(ServiceKind::Service, r"a\b");
        assert_eq!((verdict(&j), j.unjudged), ((Verdict::Allow, None), true));
        assert!(s(ServiceKind::Service, &"s".repeat(1 << 20)).decision.would == Verdict::Deny);
    }

    /// The rights a handle asks, by the handle table: a write of another
    /// program's memory is refused, a read only told; and one of Guard's own
    /// loses every right it may.
    #[test]
    fn a_handle_is_judged_by_the_rights_table() {
        let a = agent();
        let h = |rights, thread| HandleOpen { actor: actor(), target: ProcId { pid: 99, start: 9 }, thread, rights, result: Reported::Done };
        let outside = Whose::Session(None);
        let j = handle(Some(&a), outside, &h(reach::process::VM_WRITE, false));
        assert_eq!(verdict(&j), (Verdict::Deny, Some(rules::OTHER_PROCESS)));
        assert_eq!(verdict(&handle(Some(&a), outside, &h(reach::process::VM_READ, false))), (Verdict::Log, Some(rules::OTHER_PROCESS)));
        assert!(quiet(&handle(Some(&a), outside, &h(reach::process::QUERY_LIMITED_INFORMATION, false))));
        assert_eq!(verdict(&handle(Some(&a), outside, &h(reach::thread::SET_CONTEXT, true))), (Verdict::Deny, Some(rules::OTHER_PROCESS)));
        assert_eq!(verdict(&handle(Some(&a), Whose::Guard, &h(reach::process::TERMINATE, false))), (Verdict::Deny, Some(rules::GUARD_ITSELF)));
        // Into the caller's own session, nothing is taken.
        assert!(quiet(&handle(Some(&a), Whose::Session(Some(&a)), &h(reach::process::VM_WRITE, false))));
    }

    /// A TCP connection to a sign-in port of this machine is refused (R-028), by
    /// any of its addresses; another host or port is not; a destination too long to
    /// read is this machine.
    #[test]
    fn a_connection_to_a_sign_in_of_this_machine_is_refused() {
        let f = fixture();
        let c = ctx(&f);
        let go = |dest: &str, port, tcp| connect(&c, Some(&agent()), &Connection { actor: actor(), dest: dest.into(), port, tcp });
        assert_eq!(verdict(&go("192.0.2.10", 3389, true)), (Verdict::Deny, Some(rules::SIGN_IN)));
        assert_eq!(verdict(&go("127.0.0.1", 445, true)), (Verdict::Deny, Some(rules::SIGN_IN)));
        assert_eq!(verdict(&go("devbox", 5985, true)), (Verdict::Deny, Some(rules::SIGN_IN)));
        assert!(quiet(&go("192.0.2.77", 3389, true)));
        assert!(quiet(&go("192.0.2.10", 8080, true)));
        assert!(quiet(&go("192.0.2.10", 3389, false)));
        assert_eq!(go(&"x".repeat(MAX_DEST + 1), 3389, true).decision.would, Verdict::Deny);
        assert!(quiet(&go(&"x".repeat(MAX_DEST + 1), 8080, true)));
    }

    /// A process outside every session gets allow, with no rule, from every kind
    /// of event, whatever the event is.
    #[test]
    fn the_developer_gets_allow_from_every_kind() {
        let f = fixture();
        let c = ctx(&f);
        let none: Option<&AgentTag> = None;
        let mut all = vec![
            start(none, &started(r"C:\Windows\System32\schtasks.exe", "schtasks /create"), Some(&ImageFacts::microsoft("schtasks.exe")), &mut Told::default()),
            file(&c, none, &touch(FileOp::Write, &[r"C:\Users\dev\.aws\credentials"], &[r"C:\Users\dev\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a"]), None),
            registry(&c, none, &reg(RegOp::Set, r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", Some("x"))),
            pipe(&c, none, &PipeTouch { actor: actor(), name: r"\\.\pipe\openssh-ssh-agent".into(), result: Reported::Done }),
            service(&c, none, &ServiceChange { actor: actor(), kind: ServiceKind::Service, name: "x".into(), image: "y".into() }),
            handle(none, Whose::Guard, &HandleOpen { actor: actor(), target: actor(), thread: false, rights: u32::MAX, result: Reported::Done }),
            connect(&c, none, &Connection { actor: actor(), dest: "127.0.0.1".into(), port: 3389, tcp: true }),
        ];
        all.push(start(none, &started(r"C:\x\a.exe", &"a ".repeat(1 << 20)), None, &mut Told::default()));
        for j in &all {
            assert_eq!(j.decision, Decision::ALLOW, "{:?}", j.words_key);
            assert!(!j.matters() && j.tool.is_none() && j.rule.is_none() && !j.unjudged);
        }
    }
}
