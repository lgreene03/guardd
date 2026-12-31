//! What the simulations share: an observer over a fake Windows with the
//! developer's own shell in it, and the ways a session is made.

#![allow(dead_code)]

use model::{AgentKind, Record};
use windows_client::config::Config;
use windows_client::fake::FakeOs;
use windows_client::observer::Observer;
use windows_client::os::{Event, ImageFacts, Integrity, LaunchSpec, LogonId, ProcId, ProcRow, Start};
use windows_client::records::MemoryLog;

pub type Rig = Observer<FakeOs, MemoryLog>;

pub const CLAUDE: &str = r"C:\Users\dev\.local\bin\claude.exe";
pub const NODE: &str = r"C:\Program Files\nodejs\node.exe";
pub const SHIM: &str = r"C:\Program Files\nodejs\node_modules\npm\bin\npm-shim.js";
pub const CMD: &str = r"C:\Windows\System32\cmd.exe";

/// The developer's own explorer and shell, outside every session.
pub const EXPLORER: ProcId = ProcId { pid: 100, start: 1_100 };
pub const SHELL: ProcId = ProcId { pid: 101, start: 1_101 };

pub fn id(pid: u32) -> ProcId {
    ProcId { pid, start: 1_000 + u64::from(pid) }
}

fn row(id: ProcId, ppid: u32, image: &str) -> ProcRow {
    ProcRow { id, ppid, image: image.into(), command_line: String::new(), read_whole: true, integrity: Some(Integrity::Medium), logon: Some(LogonId(7)) }
}

/// A fake Windows with the developer's processes in it, and the system's tools
/// and the agent's program known by what they are.
pub fn fake() -> FakeOs {
    let mut os = FakeOs::new();
    os.set_table(vec![row(EXPLORER, 4, r"C:\Windows\explorer.exe"), row(SHELL, 100, CMD)]);
    os.set_image(CLAUDE, ImageFacts::signed("Anthropic, PBC", "claude.exe"));
    for tool in ["schtasks", "sc", "cmdkey", "mshta", "certutil", "reg", "netsh", "regsvr32", "rundll32", "wevtutil", "net", "runas", "whoami"] {
        os.set_image(&format!(r"C:\Windows\System32\{tool}.exe"), ImageFacts::microsoft(&format!("{tool}.exe")));
    }
    os
}

pub fn observer(os: FakeOs, remote_logons: bool) -> Rig {
    let mut o = Observer::new(os, MemoryLog::with_cap(1 << 20), Config { remote_logons, ..Config::default() });
    o.start().expect("starts");
    o
}

pub fn start_from(pid: u32, creator: ProcId, image: &str, line: &str) -> Event {
    Event::Start(Start {
        id: id(pid),
        creator,
        named_parent: Some(creator),
        image: image.into(),
        command_line: line.into(),
        read_whole: true,
        integrity: Some(Integrity::Medium),
        logon: Some(LogonId(7)),
    })
}

/// Feeds the events and reads until the sensor has nothing more; the records the
/// observer wrote meanwhile.
pub fn feed(o: &mut Rig, events: Vec<Event>) -> Vec<Record> {
    let before = o.log().records().len();
    for e in events {
        o.os_mut().push(e).expect("fits");
    }
    while !o.pump(256).drained {}
    o.log().records()[before..].to_vec()
}

/// A coding agent's session, by its publisher and file name, which Guard did not
/// start. The process that is its root.
pub fn agent_session(o: &mut Rig) -> ProcId {
    let rs = feed(o, vec![start_from(200, SHELL, CLAUDE, "claude")]);
    assert!(rs.is_empty());
    assert!(o.claim_of(id(200)).is_some(), "in a session");
    id(200)
}

/// An install script's session, by the chain npm makes: its `cmd.exe` is the root
/// of it. The package manager's own process is in no session.
pub fn install_session(o: &mut Rig) -> ProcId {
    let line = format!("\"{NODE}\" \"{SHIM}\" npm install");
    feed(o, vec![start_from(300, SHELL, NODE, &line), start_from(301, id(300), CMD, "cmd.exe /d /s /c \"node postinstall.js\"")]);
    assert!(o.claim_of(id(300)).is_none() && o.claim_of(id(301)).is_some());
    id(301)
}

pub fn spec(kind: AgentKind, files: &[&str], keys: &[&str]) -> LaunchSpec {
    LaunchSpec {
        image: r"C:\agent\runner.exe".into(),
        command_line: "runner".into(),
        kind,
        covered_files: files.iter().map(|s| (*s).to_owned()).collect(),
        covered_keys: keys.iter().map(|s| (*s).to_owned()).collect(),
    }
}
