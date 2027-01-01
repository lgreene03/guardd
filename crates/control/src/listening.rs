//! A listing of what listens to the network: every process's sockets
//! (`sockets`), each listener's process read once, and each classified by
//! `policy::listen`. It is made the same way in `guardd`, which lists
//! every account's processes as root, and in `guard`, which lists only
//! the developer's own when `guardd` is not answering. It tells only.
//!
//! A listener's arguments are read to classify it and then dropped: they
//! can carry a token, so no listing holds them.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use model::AgentKind;
use policy::listen::{self, Class, Listener, Patterns};
use sockets::{Held, Holder, Proto, Scan, Whose};

use crate::protocol::{Listening, Listing, REPLY_ROOM};

/// How long a listing may take to read the sockets and their holders: the
/// control socket's caller waits a few seconds in all.
pub const BUDGET: Duration = Duration::from_millis(1500);

/// The most listeners one account is shown, in turn from each account's
/// and each place's of those it may see, the rest counted: at most about
/// five kilobytes each, so that a reply stays well within the client's
/// limit.
pub const MAX_LISTED: usize = 512;
/// The most bytes of a path a listing keeps.
const MAX_PATH: usize = 1024;

/// The highest user ID of macOS's own service accounts, such as
/// `_mdnsresponder`; people's accounts start above it. `nobody`, -2, is
/// one of macOS's too.
const LAST_SYSTEM_UID: u32 = 499;

/// Whether `uid` is one of macOS's own accounts, root among them, whose
/// listeners any account may see.
pub fn system_account(uid: u32) -> bool {
    uid <= LAST_SYSTEM_UID || uid >= 0x8000_0000
}

fn cut(mut s: String) -> String {
    let mut end = s.len().min(MAX_PATH);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s
}

/// The script an interpreter runs, as lineage finds it for a session's root,
/// by the executable or, as for Homebrew's Python, whose executable is a
/// `Python` in an application bundle, by the name it was started as.
fn script_of(h: &Holder) -> Option<String> {
    lineage::script_argument(&h.path, &h.args)
        .or_else(|| h.args.first().and_then(|first| lineage::script_argument(first, &h.args)))
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Where an entry goes: risky ones beyond loopback first, then the rest
/// beyond loopback, the developer's own kinds before Apple's, then the
/// risky ones on loopback.
fn order(l: &Listening) -> (u8, u8, u16, String) {
    let place = match (l.exposed, l.risk.is_some()) {
        (true, true) => 0,
        (true, false) => 1,
        (false, _) => 2,
    };
    let origin = match l.origin.as_str() {
        "no_team" => 0,
        "third_party" => 1,
        "launchd" => 2,
        _ => 3,
    };
    (place, origin, l.port, l.proto.clone())
}

/// The listing a scan makes. Each process that holds a listener is read
/// once with `read`, its parent's executable with `parent`, and its session,
/// which only `guardd` knows, with `session`. A process that cannot be
/// read, or that changed since it was listed, is left out and the listing
/// is not whole; so is one past `stop`.
#[allow(clippy::too_many_arguments)]
pub fn build(
    scan: &Scan,
    whose: Whose,
    read: &dyn Fn(i32) -> Option<Holder>,
    parent: &dyn Fn(u32) -> Option<String>,
    session: &dyn Fn(&Holder) -> Option<(String, AgentKind)>,
    stop: Instant,
    listed_unix: u64,
    took: Duration,
) -> Listing {
    let mut whole = scan.whole();
    let mut seen = HashSet::new();
    let mut listeners = Vec::new();
    // Each process, the script it runs and what its arguments say, read once.
    type Known = Rc<(Holder, Option<String>, Patterns)>;
    let mut holders: HashMap<i32, Option<Known>> = HashMap::new();
    for Held { pid, socket } in &scan.held {
        if !socket.waits() {
            continue;
        }
        if !seen.insert((*pid, socket.proto, socket.local)) {
            continue;
        }
        let h = match holders.get(pid) {
            Some(h) => h.clone(),
            None if Instant::now() >= stop => {
                whole = false;
                None
            }
            None => {
                let h = read(*pid).map(|h| {
                    let script = script_of(&h);
                    let patterns = Patterns::read(&h.path, &h.args, script.as_deref());
                    Rc::new((h, script, patterns))
                });
                holders.insert(*pid, h.clone());
                h
            }
        };
        let Some(known) = h else {
            whole = false;
            continue;
        };
        let (h, script, patterns) = &*known;
        let listener = Listener {
            pid: h.token.key.pid,
            path: &h.path,
            signing_id: h.signing_id.as_deref(),
            team_id: h.team_id.as_deref(),
            platform: h.platform(),
            args: &h.args,
            script: script.as_deref(),
            tcp: socket.proto == Proto::Tcp,
            local: socket.local,
        };
        let class: Class = listen::classify(&listener, patterns);
        if !class.listed() && !class.listed_on_loopback() {
            continue;
        }
        let in_session = session(h);
        listeners.push(Listening {
            pid: h.token.key.pid,
            pidversion: h.token.key.generation,
            uid: h.token.users.euid,
            ppid: h.ppid,
            parent: parent(h.ppid).map(cut),
            path: cut(h.path.clone()),
            script: script.clone().map(cut),
            signing_id: h.signing_id.clone().map(cut),
            team_id: h.team_id.clone().map(cut),
            platform: h.platform(),
            proto: match socket.proto {
                Proto::Tcp => "tcp",
                Proto::Udp => "udp",
            }
            .to_owned(),
            address: socket.local.ip().to_string(),
            port: socket.local.port(),
            exposed: class.exposed,
            origin: class.origin.name().to_owned(),
            origin_says: listen::origin_says(&class, h.team_id.as_deref()),
            service: class.service.map(|s| s.name().to_owned()),
            risk: class.risk.map(|r| r.name().to_owned()),
            says: class.risk.map(|r| r.says(class.exposed).to_owned()),
            session: in_session.as_ref().map(|(s, _)| s.clone()),
            kind: in_session.map(|(_, k)| k),
            unit: None,
            unit_kind: None,
            inode: None,
            net_ns: None,
        });
    }
    listeners.sort_by_key(order);
    Listing {
        listed_unix,
        took_ms: u64::try_from(took.as_millis()).unwrap_or(u64::MAX),
        whose: match whose {
            Whose::All => "all",
            Whose::User(_) => "own",
        }
        .to_owned(),
        whole,
        processes: scan.processes,
        listeners,
        hidden: 0,
        notes: Vec::new(),
    }
}

/// List now: `whose` processes' sockets, each listener's process read from
/// the kernel, with its session from `session`. None if the processes
/// cannot be listed at all.
pub fn list(whose: Whose, session: &dyn Fn(&Holder) -> Option<(String, AgentKind)>) -> Option<Listing> {
    let started = Instant::now();
    let stop = started + BUDGET;
    let scan = sockets::internet(whose, stop)?;
    let parent = |ppid: u32| i32::try_from(ppid).ok().and_then(sockets::exec_path);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    Some(build(&scan, whose, &sockets::holder, &parent, session, stop, now, started.elapsed()))
}

/// The listing as the account `uid` may see it: root sees every listener;
/// any other account its own and those of macOS's own accounts, root's
/// among them, and is told how many others there were.
pub fn visible_to(listing: &Listing, uid: u32) -> Listing {
    if uid == 0 {
        return listing.clone();
    }
    let (shown, hidden): (Vec<Listening>, Vec<Listening>) =
        listing.listeners.iter().cloned().partition(|l| l.uid == uid || system_account(l.uid));
    Listing {
        listeners: shown,
        hidden: listing.hidden + hidden.len(),
        ..listing.clone()
    }
}

/// `items` in turn from each bucket, the first of each before the second
/// of any, each bucket's in the order `key` gives, at most `max` of them:
/// so that no bucket's many leave another's few out.
pub fn in_turn<T, B: Ord + Copy, K: Ord>(mut items: Vec<T>, max: usize, bucket: impl Fn(&T) -> B, key: impl Fn(&T) -> K) -> Vec<T> {
    items.sort_by_cached_key(|t| (bucket(t), key(t)));
    let mut ranks = Vec::with_capacity(items.len());
    let mut at: Option<(B, usize)> = None;
    for t in &items {
        let b = bucket(t);
        let r = match at {
            Some((last, r)) if last == b => r + 1,
            _ => 0,
        };
        at = Some((b, r));
        ranks.push((r, b));
    }
    let mut ranked: Vec<((usize, B), T)> = ranks.into_iter().zip(items).collect();
    ranked.sort_by_key(|x| x.0);
    ranked.into_iter().take(max).map(|(_, t)| t).collect()
}

/// The listing cut, from its end, so that the reply holding it is at most
/// `max` bytes, saying how many it left out.
pub fn fit(mut l: Listing, max: usize) -> Listing {
    let size = |l: &Listing| serde_json::to_string(&crate::protocol::Reply::Exposure(l.clone())).map_or(usize::MAX, |s| s.len());
    if size(&l) <= max {
        return l;
    }
    let listeners = std::mem::take(&mut l.listeners);
    let n = listeners.len();
    l.whole = false;
    // Room for the note at its longest, then each listener while it fits.
    l.notes.push(format!("{n} more listeners are not shown, to keep the reply within its size."));
    let mut used = size(&l).saturating_add(16);
    let mut kept = Vec::new();
    for x in listeners {
        let one = serde_json::to_string(&x).map_or(usize::MAX, |s| s.len().saturating_add(1));
        if used.saturating_add(one) > max {
            break;
        }
        used += one;
        kept.push(x);
    }
    let dropped = n - kept.len();
    if let Some(last) = l.notes.last_mut() {
        *last = format!("{dropped} more listeners are not shown, to keep the reply within its size.");
    }
    l.listeners = kept;
    l
}

/// `visible`, what an account may see of `listing`, as one reply gives it:
/// at most [`MAX_LISTED`] in turn from each account's and each place's, so
/// that no account's many leave the system's or another's few out, then cut
/// to fit, each cut said, in the order `key` gives.
pub fn in_one_reply<K: Ord>(listing: &Listing, visible: Vec<&Listening>, key: impl Fn(&Listening) -> K) -> Listing {
    let n = visible.len();
    let chosen = in_turn(visible, MAX_LISTED, |l| (u8::from(l.exposed), l.uid), |l| key(l));
    let mut out = Listing {
        listed_unix: listing.listed_unix,
        took_ms: listing.took_ms,
        whose: listing.whose.clone(),
        whole: listing.whole,
        processes: listing.processes,
        listeners: chosen.into_iter().cloned().collect(),
        hidden: listing.hidden + (listing.listeners.len() - n),
        notes: listing.notes.clone(),
    };
    if out.listeners.len() < n {
        out.whole = false;
        out.notes.push(format!("{} more listeners are not shown: a reply shows at most {MAX_LISTED}, in turn from each account's.", n - out.listeners.len()));
    }
    let mut out = fit(out, REPLY_ROOM);
    out.listeners.sort_by_key(key);
    out
}

/// The listing as `uid`'s reply gives it.
pub fn shown(listing: &Listing, uid: u32) -> Listing {
    let visible = listing.listeners.iter().filter(|l| uid == 0 || l.uid == uid || system_account(l.uid)).collect();
    in_one_reply(listing, visible, order)
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::ProcessToken;
    use sockets::Inet;

    fn token(pid: u32, uid: u32) -> ProcessToken {
        ProcessToken::from_fields([uid, uid, 20, uid, 20, pid, 100, 7])
    }

    fn holder(pid: u32, uid: u32, path: &str, args: &[&str], team: Option<&str>, flags: u32) -> Holder {
        Holder {
            token: token(pid, uid),
            ppid: 1,
            path: path.to_owned(),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            signing_id: None,
            team_id: team.map(str::to_owned),
            cs_flags: Some(flags),
            cdhash: None,
        }
    }

    fn held(pid: i32, proto: Proto, local: &str, foreign: &str, listening: bool) -> Held {
        Held {
            pid,
            socket: Inet { proto, local: local.parse().unwrap(), foreign: foreign.parse().unwrap(), listening, dual: false },
        }
    }

    /// A hand-built process table: launchd on Remote Login's port, a Node.js
    /// server with its inspector on every address, the same process's
    /// connection, a developer's server on loopback, Docker's backend
    /// publishing a port, mDNSResponder's UDP socket, and another account's
    /// listener.
    fn table() -> (Scan, Vec<Holder>) {
        let scan = Scan {
            held: vec![
                held(1, Proto::Tcp, "[::]:22", "[::]:0", true),
                held(700, Proto::Tcp, "0.0.0.0:9229", "0.0.0.0:0", true),
                held(700, Proto::Tcp, "0.0.0.0:3000", "0.0.0.0:0", true),
                held(700, Proto::Tcp, "192.168.1.2:50000", "17.0.0.1:443", false),
                held(701, Proto::Tcp, "127.0.0.1:7000", "0.0.0.0:0", true),
                held(702, Proto::Tcp, "127.0.0.1:9230", "0.0.0.0:0", true),
                held(800, Proto::Tcp, "[::]:5432", "[::]:0", true),
                held(90, Proto::Udp, "0.0.0.0:5353", "0.0.0.0:0", false),
                held(900, Proto::Tcp, "0.0.0.0:8080", "0.0.0.0:0", true),
            ],
            processes: 9,
            unread: 0,
            finished: true,
        };
        let platform = sockets::CS_VALID | sockets::CS_PLATFORM_BINARY;
        let linker = sockets::CS_VALID | sockets::CS_LINKER_SIGNED;
        let holders = vec![
            holder(1, 0, "/sbin/launchd", &["/sbin/launchd"], None, platform),
            holder(700, 501, "/opt/homebrew/bin/node", &["node", "--inspect=0.0.0.0", "/Users/e2/app/server.js", "--token", "SECRETVALUE"], None, linker),
            holder(701, 501, "/Users/e2/bin/api", &["api"], None, linker),
            holder(702, 501, "/opt/homebrew/bin/node", &["node", "--inspect=9230", "x.js"], None, linker),
            holder(800, 501, "/Applications/Docker.app/Contents/MacOS/com.docker.backend", &["com.docker.backend"], Some("9BNSXJN65R"), sockets::CS_VALID),
            holder(90, 65, "/usr/sbin/mDNSResponder", &["/usr/sbin/mDNSResponder"], None, platform),
            holder(900, 502, "/Users/other/bin/srv", &["srv"], None, linker),
        ];
        (scan, holders)
    }

    fn listing(scan: &Scan, holders: &[Holder]) -> Listing {
        let read = |pid: i32| holders.iter().find(|h| h.token.key.pid == pid as u32).cloned();
        let parent = |_| Some("/sbin/launchd".to_owned());
        let session = |h: &Holder| (h.token.key.pid == 700).then(|| ("700.7".to_owned(), AgentKind::ClaudeCode));
        build(scan, Whose::All, &read, &parent, &session, Instant::now() + Duration::from_secs(60), 1_000, Duration::from_millis(12))
    }

    #[test]
    fn a_listing_holds_what_listens_beyond_loopback_and_risky_loopback_listeners() {
        let (scan, holders) = table();
        let l = listing(&scan, &holders);
        let got: Vec<(u32, &str, u16, bool, Option<&str>)> =
            l.listeners.iter().map(|x| (x.pid, x.proto.as_str(), x.port, x.exposed, x.risk.as_deref())).collect();
        assert_eq!(
            got,
            [
                // Risky beyond loopback first.
                (700, "tcp", 9229, true, Some("node_inspector")),
                (800, "tcp", 5432, true, Some("docker_published_port")),
                // Then the rest beyond loopback: no team, then launchd, then Apple's.
                (700, "tcp", 3000, true, None),
                (900, "tcp", 8080, true, None),
                (1, "tcp", 22, true, None),
                (90, "udp", 5353, true, None),
                // Then the risky ones on loopback.
                (702, "tcp", 9230, false, Some("node_inspector")),
            ]
        );
        assert!(l.whole && l.whose == "all" && l.took_ms == 12 && l.processes == 9);
        let ssh = l.listeners.iter().find(|x| x.port == 22).unwrap();
        assert_eq!((ssh.origin.as_str(), ssh.service.as_deref()), ("launchd", Some("Remote Login")));
        let inspector = &l.listeners[0];
        assert_eq!(inspector.script.as_deref(), Some("/Users/e2/app/server.js"));
        assert_eq!((inspector.session.as_deref(), inspector.kind), (Some("700.7"), Some(AgentKind::ClaudeCode)));
        assert!(inspector.says.as_deref().is_some_and(|s| s.contains("run code")));
        assert_eq!(inspector.parent.as_deref(), Some("/sbin/launchd"));
        // No argument is kept: they can carry a token.
        let json = serde_json::to_string(&l).unwrap();
        assert!(!json.contains("SECRETVALUE") && !json.contains("--inspect=0.0.0.0") && !json.contains("--token"), "{json}");
        let s = l.summary();
        assert_eq!((s.exposed, s.loopback_risky, s.whole), (6, 1, true));
    }

    #[test]
    fn each_account_sees_its_own_and_macoss_listeners() {
        let (scan, holders) = table();
        let all = listing(&scan, &holders);
        assert_eq!(visible_to(&all, 0), all, "root sees every one");
        let mine = visible_to(&all, 501);
        assert!(mine.listeners.iter().all(|l| l.uid == 501 || l.uid == 0 || l.uid == 65));
        assert!(mine.listeners.iter().any(|l| l.port == 22) && mine.listeners.iter().any(|l| l.port == 5353));
        assert_eq!(mine.hidden, 1);
        let theirs = visible_to(&all, 502);
        assert_eq!(theirs.listeners.iter().filter(|l| l.uid == 501).count(), 0);
        assert_eq!(theirs.hidden, 4);
        assert!(system_account(0) && system_account(65) && system_account(4_294_967_294) && !system_account(501));
    }

    #[test]
    fn a_programs_arguments_are_read_once_for_all_its_listeners() {
        let args: Vec<String> = std::iter::once("srv").chain(std::iter::repeat_n("x", 20_000)).map(str::to_owned).collect();
        let one = Holder { args, ..holder(700, 501, "/Users/e2/bin/srv", &[], None, sockets::CS_VALID) };
        let addresses: Vec<String> = (10_000..12_000).map(|port| format!("0.0.0.0:{port}")).collect();
        let held = addresses.iter().map(|a| held(700, Proto::Tcp, a, "0.0.0.0:0", true)).collect();
        let scan = Scan { held, processes: 1, unread: 0, finished: true };
        let start = Instant::now();
        assert_eq!(listing(&scan, &[one]).listeners.len(), 2_000);
        assert!(start.elapsed() < Duration::from_secs(3), "{:?}", start.elapsed());
    }

    /// One program that listens on thousands of ports, each entry at its
    /// longest: every account's reply is one its reader reads, says it was
    /// cut, and still shows the others'.
    #[test]
    fn one_programs_thousands_of_listeners_leave_the_others_shown() {
        let (scan, holders) = table();
        let mut all = listing(&scan, &holders);
        let mut many = all.listeners.iter().find(|l| l.uid == 501).expect("the developer's").clone();
        many.path = "\u{1}".repeat(MAX_PATH);
        many.script = Some(many.path.clone());
        many.parent = Some(many.path.clone());
        all.listeners.extend((10_000..15_000).map(|port| Listening { port, ..many.clone() }));
        for uid in [0, 501] {
            let reply = shown(&all, uid);
            assert!(reply.listeners.len() <= MAX_LISTED && !reply.whole && !reply.notes.is_empty(), "{} for {uid}", reply.listeners.len());
            for port in [22, 5353] {
                assert!(reply.listeners.iter().any(|l| l.port == port), "macOS's own on {port}, for {uid}");
            }
            let line = crate::protocol::reply_line(crate::protocol::Reply::Exposure(reply));
            assert!(line.len() <= crate::protocol::MAX_REPLY, "{} bytes", line.len());
        }
    }

    #[test]
    fn a_process_that_cannot_be_read_leaves_the_listing_not_whole() {
        let (scan, mut holders) = table();
        holders.retain(|h| h.token.key.pid != 800);
        let l = listing(&scan, &holders);
        assert!(!l.whole);
        assert!(l.listeners.iter().all(|x| x.pid != 800));
        // Past its time, nothing more is read.
        let read = |pid: i32| holders.iter().find(|h| h.token.key.pid == pid as u32).cloned();
        let late = build(&scan, Whose::User(501), &read, &|_| None, &|_| None, Instant::now(), 0, Duration::ZERO);
        assert!(!late.whole && late.listeners.is_empty() && late.whose == "own");
        // A scan that ran out of time is not whole either.
        let short = Scan { finished: false, ..table().0 };
        assert!(!listing(&short, &table().1).whole);
    }

    /// Homebrew's Python runs as `Python` in an application bundle: its
    /// script is found by the name it was started as.
    #[test]
    fn an_interpreters_script_is_found_by_the_name_it_was_started_as() {
        let h = holder(
            5,
            501,
            "/opt/homebrew/Cellar/python@3.13/3.13.5/Frameworks/Python.framework/Versions/3.13/Resources/Python.app/Contents/MacOS/Python",
            &["/Users/e2/.venv/bin/python3.13", "/Users/e2/.venv/bin/jupyter-lab", "--ip=0.0.0.0"],
            None,
            sockets::CS_VALID | sockets::CS_ADHOC,
        );
        assert_eq!(script_of(&h).as_deref(), Some("/Users/e2/.venv/bin/jupyter-lab"));
        // An empty argument where the script would be names none.
        let blank = holder(6, 501, "/opt/homebrew/bin/node", &["node", ""], None, sockets::CS_VALID);
        assert_eq!(script_of(&blank), None);
        let scan = Scan { held: vec![held(5, Proto::Tcp, "0.0.0.0:8888", "0.0.0.0:0", true)], processes: 1, unread: 0, finished: true };
        let l = listing(&scan, &[h]);
        assert_eq!(l.listeners[0].risk.as_deref(), Some("jupyter"));
    }

    /// On this Mac, as this account: the test process's own listener on
    /// every address is listed, and its loopback one is not.
    #[cfg(target_os = "macos")]
    #[test]
    fn this_accounts_own_listing_finds_this_process() {
        let uid = sockets::pid_token(std::process::id() as i32).expect("own token").users.euid;
        let wide = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
        let local = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let l = list(Whose::User(uid), &|_| None).expect("listed");
        let me = std::process::id();
        let mine: Vec<u16> = l.listeners.iter().filter(|x| x.pid == me).map(|x| x.port).collect();
        assert!(mine.contains(&wide.local_addr().unwrap().port()), "{l:?}");
        assert!(!mine.contains(&local.local_addr().unwrap().port()));
        assert_eq!(l.whose, "own");
    }
}
