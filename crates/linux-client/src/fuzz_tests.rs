//! What `guardd-linux` reads on its sockets fed mutated input: the SSH
//! agent proxy's and the bus proxy's asks, polkit's, `guard-session`'s
//! requests, the account socket's requests and `guard-dns`'s lines, and the
//! answers each peer reads back; and the rules and consumers its
//! configuration names.

use std::net::IpAddr;
use std::os::unix::ffi::OsStrExt;

use crate::fuzz::{self, Rng, Target};
use crate::{account, agent_wire, bus_wire, config, dns_wire, polkit, procfs, session_args, wire};

fn corpus(items: &[&[u8]]) -> Vec<Vec<u8>> {
    items.iter().map(|i| i.to_vec()).collect()
}

#[test]
fn the_agent_proxys_ask_and_answer_are_taken_only_in_their_forms() {
    let answers = [agent_wire::Answer::Outside, agent_wire::Answer::Bound { session: "812.3".into() }, agent_wire::Answer::Refused { why: "a session\u{2019}s ssh".into() }, agent_wire::Answer::Recorded];
    let mut c: Vec<Vec<u8>> = answers.iter().map(agent_wire::encode_answer).collect();
    c.push(agent_wire::encode_ask(1_234_567));
    c.push(agent_wire::encode_signin(7, &policy::hosts::Fingerprint::of_digest(&[3; 32]), Some("812.3")));
    c.push(b"signin 5 not a fingerprint\n".to_vec());
    c.push(agent_wire::error_answer("stopping"));
    fuzz::run(Target::new("linux-agent-wire", c), |bytes| {
        match agent_wire::parse_ask(bytes) {
            Ok(agent_wire::Ask::Connection { peer_ino }) => assert_eq!(agent_wire::encode_ask(peer_ino), bytes, "an ask has one spelling"),
            Ok(agent_wire::Ask::SignIn { peer_ino, fingerprint: Some(f), session }) => {
                let again = agent_wire::parse_ask(&agent_wire::encode_signin(peer_ino, &f, session.as_deref()));
                assert_eq!(again, Ok(agent_wire::Ask::SignIn { peer_ino, fingerprint: Some(f), session }), "a sign-in reads back as it was read");
            }
            Ok(agent_wire::Ask::SignIn { fingerprint: None, .. }) | Err(_) => {}
        }
        match agent_wire::parse_answer(bytes) {
            Ok(agent_wire::Answer::Bound { session }) => assert!(wire::session_ok(&session)),
            Ok(agent_wire::Answer::Refused { why }) => assert!(!why.is_empty() && !why.contains('\n')),
            Ok(agent_wire::Answer::Outside) => assert_eq!(bytes, b"outside\n"),
            Ok(agent_wire::Answer::Recorded) => assert_eq!(bytes, b"recorded\n"),
            Err(_) => {}
        }
    });
}

fn bus_asks() -> Vec<bus_wire::Ask> {
    let set = |pairs: &[(&str, &str)]| pairs.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect::<bus_wire::Attributes>();
    vec![
        bus_wire::Ask::SecretAny { peer_ino: 77 },
        bus_wire::Ask::Secret { peer_ino: 77, sets: vec![set(&[("xdg:schema", "org.gnome.keyring.NetworkPassword"), ("server", "github.com")]), Vec::new()] },
        bus_wire::Ask::Told { peer_ino: 9, refusal: bus_wire::Refusal { kind: bus_wire::Refused::Own, name: "org.freedesktop.secrets".into(), interface: String::new(), member: "RequestName".into() } },
    ]
}

/// The bus proxy's ask: what is taken reads back written again, and an ask
/// the proxy writes, from any attributes, is one `guardd-linux` takes.
#[test]
fn the_bus_proxys_ask_is_taken_as_it_is_written() {
    let mut c: Vec<Vec<u8>> = bus_asks().iter().map(|a| bus_wire::encode_ask(a).unwrap()).collect();
    c.push(bus_wire::encode_answer(&bus_wire::Answer::Allowed { consumer: "secret-tool".into() }));
    fuzz::run(Target::new("linux-bus-wire", c), |bytes| {
        if let Ok(a) = bus_wire::parse_ask(bytes) {
            let again = bus_wire::encode_ask(&a).expect("taken, so it can be written");
            assert_eq!(bus_wire::parse_ask(&again), Ok(a));
        }
        if let Ok(bus_wire::Answer::Allowed { consumer }) = bus_wire::parse_answer(bytes) {
            assert!(!consumer.is_empty() && consumer.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'));
        }
        // An ask made from the bytes, as the proxy makes one from a call.
        let mut rng = Rng::new(bytes.len() as u64);
        let text = String::from_utf8_lossy(&bytes[..bytes.len().min(bus_wire::MAX_ASK)]);
        let words: Vec<&str> = text.split(['\u{fffd}', '\u{1}']).collect();
        let sets: Vec<bus_wire::Attributes> = words.chunks(1 + rng.below(4)).map(|c| c.chunks(2).map(|p| (p[0].to_owned(), p.get(1).copied().unwrap_or_default().to_owned())).collect()).collect();
        let made = bus_wire::Ask::Secret { peer_ino: rng.next(), sets };
        if let Ok(line) = bus_wire::encode_ask(&made) {
            assert_eq!(bus_wire::parse_ask(&line), Ok(made), "written by the proxy, refused by the daemon: {}", fuzz::show(&line, 256));
        }
    });
}

/// polkit's request is `pid` and decimal digits alone, a leading zero
/// among them as its reader documents, and its reply has one spelling.
#[test]
fn polkits_request_and_reply_are_taken_only_in_their_forms() {
    fuzz::run(Target::new("linux-polkit", corpus(&[b"pid 4242\n", b"session\n", b"none\n"])), |bytes| {
        if let Some(pid) = polkit::parse_request(bytes) {
            let digits = bytes.strip_prefix(b"pid ").and_then(|d| d.strip_suffix(b"\n"));
            assert!(digits.is_some_and(|d| !d.is_empty() && d.iter().all(u8::is_ascii_digit)), "{}", fuzz::show(bytes, 64));
            assert_eq!(polkit::parse_request(&polkit::request(pid)), Some(pid));
        }
        if let Some(s) = polkit::parse_reply(bytes) {
            assert_eq!(polkit::reply(s), bytes);
        }
    });
}

/// `guard-session`'s request, on the control socket a session's own
/// process reaches: taken only in its forms, within its caps, and the same
/// once written again.
#[test]
fn a_session_request_is_taken_only_in_its_forms() {
    let requests = [
        wire::Request::Open {
            pid: 4242,
            job: wire::Job { runner: "runner-1".into(), job: "17.1.build".into() },
            readable: vec![b"/home/runner/work/x".to_vec()],
            located: vec![wire::LocatedFile { path: b"/home/runner/.aws/credentials".to_vec(), ident: Some((2049, 77)) }, wire::LocatedFile { path: b"/tmp/key".to_vec(), ident: None }],
            agents: true,
        },
        wire::Request::Open { pid: 7, job: wire::Job::default(), readable: Vec::new(), located: Vec::new(), agents: false },
        wire::Request::Refusals { session: "4242.17".into() },
        wire::Request::End { session: "4242.17".into() },
    ];
    let c = requests.iter().map(|r| wire::encode_request(r).unwrap()).collect();
    fuzz::run(Target::new("linux-session-request", c), |bytes| {
        let Ok(r) = wire::parse_request(bytes) else { return };
        assert!(bytes.len() <= wire::MAX_REQUEST);
        if let wire::Request::Open { pid, readable, located, .. } = &r {
            assert!(*pid >= 2 && readable.len() <= wire::MAX_READABLE && located.len() <= wire::MAX_LOCATED);
            assert!(readable.iter().chain(located.iter().map(|l| &l.path)).all(|p| wire::readable_ok(p)));
        }
        let again = wire::encode_request(&r).expect("taken, so it can be written");
        assert_eq!(wire::parse_request(&again), Ok(r));
    });
}

/// The account socket's request, as any account that is not root sends it:
/// its end found the same however its bytes are split across reads, taken
/// only in its forms and within its caps, and read back once written;
/// guard-session's arguments passed on only as guard-session reads them,
/// after the asking account's own; each variable split at its first `=`
/// after its first byte; and a peer's cgroup, status and signal lines read
/// only in their forms.
#[test]
fn an_account_request_is_read_only_in_its_forms() {
    let requests = [
        wire::AccountRequest::Run { args: ["--secret", "AWS_SECRET_ACCESS_KEY", "--closed", "/home/runner/.ssh", "--", "make", "test"].map(|a| a.as_bytes().to_vec()).to_vec(), env: vec![b"PATH=/usr/bin".to_vec(), b"HOME=/home/runner".to_vec(), b"A==b".to_vec()] },
        wire::AccountRequest::Run { args: vec![b"--on-block".to_vec(), b"tell".to_vec(), b"sh".to_vec(), b"-c".to_vec(), b"echo \xff".to_vec()], env: Vec::new() },
        wire::AccountRequest::JobStart { runner: "runner-1".into(), job: "17.1.build".into() },
        wire::AccountRequest::JobEnd { runner: "runner-1".into(), job: "17.1.build".into() },
    ];
    let mut c: Vec<Vec<u8>> = requests.iter().map(|r| wire::encode_account_request(r).unwrap()).collect();
    c.extend([b"0::/user.slice/user-1000.slice/session-2.scope\n".to_vec(), b"1:name=guard-linux:/s\n0::/\n".to_vec(), b"Name:\tsh\nNoNewPrivs:\t0\nSeccomp:\t0\nSigIgn:\t0000000000000004\n".to_vec(), b"signal TERM".to_vec()]);
    fuzz::run(Target::new("linux-account-request", c), |bytes| {
        // The end of the request, looked for as each read comes: its first
        // byte alone, with any descriptors, then reads of any size.
        let mut rng = Rng::new(bytes.len() as u64);
        let mut got: Vec<u8> = bytes.iter().take(1).copied().collect();
        let (mut seen, mut fed) = (0, got.len());
        let found = loop {
            if let Some(end) = wire::account_request_end_from(&got, seen) {
                break Some(end);
            }
            seen = got.len();
            if got.len() > wire::MAX_ACCOUNT_REQUEST || fed == bytes.len() {
                break None;
            }
            let most = if rng.chance(8) { 1 << 16 } else { 8 };
            let n = 1 + rng.below(most);
            let next = &bytes[fed..(fed + n).min(bytes.len())];
            got.extend_from_slice(next);
            fed += next.len();
        };
        match found {
            Some(end) => assert_eq!(wire::account_request_end(bytes), Some(end)),
            None => assert_eq!(wire::account_request_end(&bytes[..fed]), None),
        }
        if let Ok(r) = wire::parse_account_request(&bytes[..found.unwrap_or(bytes.len())]) {
            match &r {
                wire::AccountRequest::Run { args, env } => {
                    assert!(!args.is_empty() && args.len() <= wire::MAX_RUN_ARGS && env.len() <= wire::MAX_RUN_ENV && args.iter().all(|a| !a.contains(&0)));
                    let pairs = account::env_pairs(env);
                    assert_eq!(pairs.len(), env.len(), "each variable is NAME=VALUE");
                    for ((name, value), v) in pairs.iter().zip(env) {
                        assert!(!name.is_empty() && [name.as_bytes(), b"=", value.as_bytes()].concat() == *v && !v.contains(&0));
                    }
                    if let Ok(out) = account::session_args(1000, 1001, args) {
                        assert_eq!(out[..2], ["--from-guardd".into(), std::ffi::OsString::from("1000:1001")]);
                        let tail: Vec<Vec<u8>> = out[2..].iter().map(|a| a.as_bytes().to_vec()).collect();
                        assert_eq!(account::session_args(1000, 1001, &tail).as_ref(), Ok(&out), "written again from what it read");
                        match session_args::parse(out.clone()) {
                            Ok(session_args::Parsed::Run(o)) => assert!(o.from_guardd == Some((1000, 1001)) && o.user.is_none() && !o.allow_missing),
                            other => panic!("guard-session would not read {out:?}: {other:?}"),
                        }
                    }
                }
                wire::AccountRequest::JobStart { runner, job } | wire::AccountRequest::JobEnd { runner, job } => assert!(wire::job_word_ok(runner) && wire::job_word_ok(job)),
            }
            if let Ok(again) = wire::encode_account_request(&r) {
                assert_eq!(wire::parse_account_request(&again), Ok(r));
            }
        }
        if let Ok(p) = account::cgroup_procs(bytes) {
            // Every part below the root a plain name, none empty, the last
            // the procs file, and no removed group's.
            let below = account::below_root(&p).expect("below the cgroup hierarchy");
            let raw = below.as_os_str().as_bytes();
            assert!(below.ends_with("cgroup.procs") && below.components().all(|c| matches!(c, std::path::Component::Normal(_))), "{}", p.display());
            assert!(!raw.contains(&0) && raw.split(|b| *b == b'/').all(|c| !c.is_empty()), "{}", p.display());
            assert!(!raw.strip_suffix(b"/cgroup.procs").unwrap_or_default().ends_with(b" (deleted)"), "{}", p.display());
        }
        if account::judge_status(bytes).is_ok() {
            assert!(procfs::status_field(bytes, "NoNewPrivs") == Some("0") && procfs::status_field(bytes, "Seccomp") == Some("0"));
        }
        let _ = account::ignored_signals(bytes);
        let line = bytes.split(|b| *b == b'\n').next().unwrap_or_default();
        if let Some(n) = wire::parse_signal_line(line) {
            assert_eq!(wire::signal_line(n), Some([line, b"\n"].concat()));
        }
    });
}

/// `guard-dns`'s lines and the table it is given: taken only in their
/// forms, every host a name and every line within its bound.
#[test]
fn the_forwarders_lines_are_taken_only_in_their_forms() {
    let table = dns_wire::Table { ports: vec![(890, policy::net::Dns::Lists, policy::net::Lists::of(&[policy::net::List::Npm]), dns_wire::Refusals::LetThrough)], lists: vec![(policy::net::List::Npm, vec!["registry.npmjs.org".into()])] };
    let addresses: Vec<IpAddr> = vec!["104.16.0.1".parse().unwrap(), "2606:4700::1".parse().unwrap()];
    let c = vec![
        dns_wire::table_lines(&table).into_bytes(),
        dns_wire::admit_line(policy::net::List::Npm, 300, &addresses).into_bytes(),
        dns_wire::name_line("registry.npmjs.org", &addresses).unwrap().into_bytes(),
        dns_wire::refused_line(890, "exfil.example").into_bytes(),
        dns_wire::told_line(890, "exfil.example").into_bytes(),
        b"HELLO".to_vec(),
        b"ALIVE".to_vec(),
    ];
    fuzz::run(Target::new("linux-dns-wire", c), |bytes| {
        let text = String::from_utf8_lossy(bytes);
        if let Ok(t) = dns_wire::parse_table(&text) {
            assert!(t.lists.iter().all(|(_, hosts)| hosts.iter().all(|h| dns_wire::is_name(h))));
            assert_eq!(dns_wire::parse_table(&dns_wire::table_lines(&t)), Ok(t));
        }
        let line = text.strip_suffix('\n').unwrap_or(&text);
        match dns_wire::parse(line) {
            Ok(dns_wire::Said::Admit { list, ttl, addresses }) => {
                assert!(addresses.len() <= dns_wire::ADDRESSES_MAX);
                let again = dns_wire::admit_line(list, ttl, &addresses);
                assert_eq!(dns_wire::parse(again.trim_end()), Ok(dns_wire::Said::Admit { list, ttl, addresses }));
            }
            Ok(dns_wire::Said::Name { name, addresses }) => assert!(dns_wire::is_name(&name) && addresses.len() <= dns_wire::ADDRESSES_MAX),
            Ok(_) => assert!(line.len() <= dns_wire::LINE_MAX),
            Err(_) => {}
        }
    });
}

/// The root rules and consumers a configuration names are taken only in
/// their forms.
#[test]
fn a_root_rule_or_consumer_is_taken_only_in_its_forms() {
    let c = corpus(&[b"claude_code:path:/usr/local/bin/claude", b"git:file:/usr/bin/git:sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", b"ssh:file:/usr/bin/ssh", b"/home/runner/work", b"install_script:npm", b"aider:packaged:/usr/bin/aider"]);
    fuzz::run(Target::new("linux-config", c), |bytes| {
        let s = String::from_utf8_lossy(bytes);
        let _ = config::parse_root(&s);
        if let Ok(c) = config::parse_consumer(&s) {
            assert!(!c.name.is_empty());
        }
        let _ = config::parse_agent_client(&s);
        // A NUL cannot come in an argument, so only the path's form is held.
        if let Ok(p) = config::parse_closed(&s) {
            assert!(p.len() > 1 && p.strip_prefix('/').is_some_and(|r| r.split('/').all(|c| !c.is_empty() && c != "." && c != "..")), "{p:?}");
        }
    });
}

/// The readers of what `/proc` says about a process and of the ELF files it
/// runs (`procfs.rs`): a session names its own `comm`, arguments and
/// environment, and the bytes of the file it runs.
mod proc_readers {
    use std::time::Duration;

    use super::*;

    /// A seed from the input's own bytes, so each input makes a case of its
    /// own whose every value is known.
    pub(super) fn seed_of(bytes: &[u8]) -> u64 {
        bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3))
    }

    /// Command names as a process may give itself one: spaces, brackets,
    /// text that looks like the fields after it, bytes that are not UTF-8.
    const COMMS: &[&[u8]] = &[b"bash", b"a b", b"a) S 1 2", b")(", b"(((", b"\xff\xfe", b"", b" ", b"x) R 4294967295 7 (y", b"sh\t", b"0123456789abcde", b"Uid:\t1 2", b"NSpid:\t9"];

    /// The fields of a real `/proc/PID/stat` after its command name.
    const STAT_TAIL: &str = "S 1000 1234 1234 34816 1234 4194304 2154 5987 0 0 5 3 12 6 20 0 1 0 1693 12238848 1578 18446744073709551615 94881 94882 140732 140731 0 0 65536 3670020 1266777851 0 0 0 17 3 0 0 0 0 0 0 0 0 0 0 0 0 0";

    /// What a `stat` is made to say.
    struct Stat {
        comm: Vec<u8>,
        state: u8,
        ppid: u32,
        nice: i32,
        start: u64,
    }

    /// A `/proc/PID/stat` as the kernel writes one: the pid, the name in
    /// brackets as given, then fields 3 to 52, the state, the parent, the
    /// nice value (the 19th) and the start (the 22nd) the ones named.
    fn stat_bytes(s: &Stat, rng: &mut Rng) -> Vec<u8> {
        let mut out = format!("{} (", 1 + rng.below(4_000_000)).into_bytes();
        out.extend_from_slice(&s.comm);
        out.extend_from_slice(b") ");
        let fields: Vec<String> = (0..50)
            .map(|i| match i {
                0 => char::from(s.state).to_string(),
                1 => s.ppid.to_string(),
                16 => s.nice.to_string(),
                19 => s.start.to_string(),
                2..=15 | 17 | 18 => rng.below(1 << 30).to_string(),
                _ => rng.next().to_string(),
            })
            .collect();
        out.extend_from_slice(fields.join(" ").as_bytes());
        out.push(b'\n');
        out
    }

    fn a_comm(rng: &mut Rng) -> Vec<u8> {
        if rng.chance(2) { rng.pick(COMMS).to_vec() } else { (0..rng.below(40)).map(|_| rng.byte()).collect() }
    }

    /// The fields after the last closing bracket, read by plain byte work:
    /// none where they are not UTF-8.
    fn plain_fields(stat: &[u8]) -> Option<Vec<&[u8]>> {
        let close = stat.len().checked_sub(1 + stat.iter().rev().position(|b| *b == b')')?)?;
        let tail = &stat[close + 1..];
        std::str::from_utf8(tail).ok()?;
        Some(tail.split(|b| b.is_ascii_whitespace()).filter(|f| !f.is_empty()).collect())
    }

    fn plain_number<T: std::str::FromStr>(field: Option<&&[u8]>) -> Option<T> {
        std::str::from_utf8(field?).ok()?.parse().ok()
    }

    #[test]
    fn a_proc_stat_is_read_as_a_plain_reading_of_its_fields_reads_it() {
        let mut c = corpus(&[]);
        for comm in ["bash", "a b", "a) S 1 2 (b", "\u{fffd}"] {
            c.push(format!("1234 ({comm}) {STAT_TAIL}\n").into_bytes());
        }
        c.push(format!("77 (sh) Z{}\n", &STAT_TAIL[1..]).into_bytes());
        c.push(b"1234 (bash) S 1000".to_vec());
        c.push(b"1234 (bash".to_vec());
        c.push(b")".to_vec());
        fuzz::run(Target::new("linux-proc-stat", c), |bytes| {
            // A case whose every value is known: all the readers give them.
            let mut rng = Rng::new(seed_of(bytes));
            let want = Stat { comm: a_comm(&mut rng), state: *rng.pick(b"RSDZTtXxIWK"), ppid: rng.next() as u32, nice: rng.below(40) as i32 - 20, start: rng.next() };
            let made = stat_bytes(&want, &mut rng);
            let alive = procfs::Alive { ppid: want.ppid, start: want.start };
            assert_eq!(procfs::parse_stat_any(&made), Some(alive), "{}", fuzz::show(&made, 200));
            assert_eq!(procfs::parse_stat_ppid(&made), Some(want.ppid));
            assert_eq!(procfs::parse_stat_nice(&made), Some(want.nice));
            let ended = matches!(want.state, b'Z' | b'X' | b'x');
            assert_eq!(procfs::parse_stat_alive(&made), (!ended).then_some(alive));
            assert_eq!(procfs::first_thread_ended(&made), ended);
            // Any bytes: each reader agrees with a plain reading of the fields.
            let fields = plain_fields(bytes);
            let at = |n: usize| fields.as_ref().and_then(|f| f.get(n));
            let any = fields.as_ref().and_then(|_| Some(procfs::Alive { ppid: plain_number(at(1))?, start: plain_number(at(19))? }));
            assert_eq!(procfs::parse_stat_any(bytes), any, "{}", fuzz::show(bytes, 200));
            assert_eq!(procfs::parse_stat_ppid(bytes), plain_number::<u32>(at(1)));
            assert_eq!(procfs::parse_stat_nice(bytes), plain_number::<i32>(at(16)));
            let gone = at(0).is_some_and(|s| matches!(s[..], [b'Z'] | [b'X'] | [b'x']));
            assert_eq!(procfs::parse_stat_alive(bytes), if gone { None } else { any });
            assert_eq!(procfs::first_thread_ended(bytes), gone);
        });
    }

    /// The fields of a real `/proc/PID/status` that Guard reads, in the
    /// kernel's order.
    const STATUS: &str = "Name:\tbash\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t1234\nNgid:\t0\nPid:\t1234\nPPid:\t1000\nTracerPid:\t0\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nFDSize:\t256\nGroups:\t4 24 27 30 46 100 1000 \nNStgid:\t1234\nNSpid:\t1234\nNSpgid:\t1234\nNSsid:\t1234\nKthread:\t0\nThreads:\t1\nSigQ:\t0/62406\nSigPnd:\t0000000000000000\nShdPnd:\t0000000000000000\nSigBlk:\t0000000000010000\nSigIgn:\t0000000000384004\nSigCgt:\t000000004b817efb\nCapInh:\t0000000000000000\nNoNewPrivs:\t0\nSeccomp:\t0\nSeccomp_filters:\t0\n";

    /// What a `status` is made to say.
    #[derive(Clone)]
    struct Status {
        name: Vec<u8>,
        state: u8,
        tgid: u32,
        tracer: u32,
        users: (u32, u32),
        pids: Vec<u32>,
        caught: u64,
        no_new_privs: bool,
    }

    fn status_bytes(s: &Status, threads: usize) -> Vec<u8> {
        let mut out = b"Name:\t".to_vec();
        out.extend_from_slice(&s.name);
        let pids: Vec<String> = s.pids.iter().map(u32::to_string).collect();
        out.extend_from_slice(
            format!(
                "\nUmask:\t0022\nState:\t{} (named)\nTgid:\t{}\nNgid:\t0\nPid:\t{}\nPPid:\t1\nTracerPid:\t{}\nUid:\t{}\t{}\t{}\t{}\nGid:\t5\t5\t5\t5\nFDSize:\t64\nGroups:\t4 24 \nNStgid:\t{}\nNSpid:\t{}\nThreads:\t{threads}\nSigCgt:\t{:016x}\nNoNewPrivs:\t{}\nSeccomp:\t0\n",
                char::from(s.state),
                s.tgid,
                s.tgid.wrapping_add(1),
                s.tracer,
                s.users.0,
                s.users.1,
                s.users.1,
                s.users.0,
                s.tgid,
                pids.join("\t"),
                s.caught,
                u8::from(s.no_new_privs)
            )
            .as_bytes(),
        );
        out
    }

    /// The first line that begins `name:`, as plain byte work finds it.
    fn plain_line<'a>(status: &'a [u8], name: &str) -> Option<&'a [u8]> {
        let key = [name.as_bytes(), b":"].concat();
        status.split(|b| *b == b'\n').find(|l| l.starts_with(&key)).map(|l| &l[key.len()..])
    }

    /// A line's value split at ASCII white space, as text; trimmed first
    /// where its reader trims.
    fn plain_tokens(line: Option<&[u8]>, trimmed: bool) -> Option<Vec<&str>> {
        let text = std::str::from_utf8(line?).ok()?;
        Some((if trimmed { text.trim() } else { text }).split_ascii_whitespace().collect())
    }

    #[test]
    fn a_proc_status_is_read_as_a_plain_reading_of_its_lines_reads_it() {
        let mut c = corpus(&[STATUS.as_bytes(), b"Name:\t\xff\xfe\nState:\tT (stopped)\nTgid:\t7\nTracerPid:\t88\nUid:\t0\t1000\t0\t0\nNSpid:\t4000\t12\t1\nSigCgt:\t0000000000000200\nNoNewPrivs:\t1\n", b"Uid:\t", b"Uid:", b"NSpid:\t\n"]);
        c.push(STATUS.replace("Threads:\t1", "Threads:\t1000").into_bytes());
        c.push(format!("{STATUS}{}", "Uid:\t9 9 9 9\n".repeat(50)).into_bytes());
        fuzz::run(Target::new("linux-proc-status", c), |bytes| {
            let mut rng = Rng::new(seed_of(bytes));
            let want = Status {
                name: a_comm(&mut rng),
                state: *rng.pick(b"RSDZTtXxIWK"),
                tgid: 1 + rng.next() as u32 % (u32::MAX - 1),
                tracer: if rng.chance(2) { 0 } else { rng.next() as u32 },
                users: (rng.next() as u32, rng.next() as u32),
                pids: (0..1 + rng.below(6)).map(|_| 1 + rng.next() as u32 % 4_000_000).collect(),
                caught: rng.next(),
                no_new_privs: rng.chance(2),
            };
            // The comm is escaped by the kernel, so no line of it is a field's.
            let want = Status { name: want.name.iter().map(|b| if *b == b'\n' { b' ' } else { *b }).collect(), ..want };
            let made = status_bytes(&want, rng.below(1500));
            let text = String::from_utf8_lossy(&made);
            assert_eq!(procfs::parse_status_uid(&made), Some(want.users.0), "{}", fuzz::show(&made, 300));
            assert_eq!(procfs::parse_status_users(&made), Some(want.users));
            assert_eq!(procfs::parse_nspid(&made), Some(want.pids.clone()));
            assert_eq!(procfs::tracer_of(&made), Some(want.tracer).filter(|t| *t != 0));
            assert_eq!(procfs::sigusr1_caught(&made), Some(want.caught & (1 << 9) != 0));
            assert_eq!(crate::selfprotect::parse_tgid(&text), Some(want.tgid));
            assert_eq!(crate::selfprotect::no_new_privs(&text), want.no_new_privs);
            // A process held by threads whose statuses are made: a thread that
            // has ended counts for nothing, the others decide, and one not read
            // is live and unread.
            let own = format!("{} (x) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 20 0 1 0 {} 0 0\n", want.tgid, 5 + want.tgid % 7).into_bytes();
            let start = u64::from(5 + want.tgid % 7);
            let mut threads = vec![Some(made.clone())];
            let mut seen = vec![(want.state, want.tracer != 0, false)];
            for _ in 0..rng.below(3) {
                if rng.chance(4) {
                    threads.push(None);
                    seen.push((b'?', false, true));
                } else {
                    let other = Status { state: *rng.pick(b"RSDZTtXxIWK"), tracer: if rng.chance(2) { 0 } else { 1 + rng.below(1000) as u32 }, ..want.clone() };
                    threads.push(Some(status_bytes(&other, 1)));
                    seen.push((other.state, other.tracer != 0, false));
                }
            }
            let live: Vec<&(u8, bool, bool)> = seen.iter().filter(|(s, _, _)| !matches!(s, b'Z' | b'X' | b'x')).collect();
            let expected = if live.is_empty() {
                procfs::HeldState { start, stopped: false, traced: false, unread: true }
            } else {
                procfs::HeldState { start, stopped: live.iter().all(|(s, _, _)| *s == b'T'), traced: live.iter().any(|(s, t, _)| *s == b't' || *t), unread: live.iter().any(|(_, _, u)| *u) }
            };
            assert_eq!(procfs::held_from(&own, &threads), Some(expected), "{seen:?}: {}", fuzz::show(&made, 300));
            // Any bytes: the readers agree with a plain reading of the lines.
            let uid = plain_tokens(plain_line(bytes, "Uid"), true);
            assert_eq!(procfs::parse_status_uid(bytes), uid.as_ref().and_then(|u| u.first()?.parse().ok()), "{}", fuzz::show(bytes, 300));
            assert_eq!(procfs::parse_status_users(bytes), uid.as_ref().and_then(|u| Some((u.first()?.parse().ok()?, u.get(1)?.parse().ok()?))));
            let nspid = plain_tokens(plain_line(bytes, "NSpid"), false).and_then(|t| t.iter().map(|p| p.parse().ok()).collect::<Option<Vec<u32>>>()).filter(|p| !p.is_empty());
            assert_eq!(procfs::parse_nspid(bytes), nspid);
            let text = String::from_utf8_lossy(bytes);
            let _ = (procfs::tracer_of(bytes), procfs::sigusr1_caught(bytes), crate::selfprotect::parse_tgid(&text), crate::selfprotect::no_new_privs(&text));
            let _ = procfs::held_from(bytes, &[Some(bytes.to_vec()), None]);
        });
    }

    /// The entries of an environment: those with an `=`, as plain byte work
    /// finds the name before the first one.
    fn plain_entries(environ: &[u8]) -> Vec<(&[u8], &[u8])> {
        environ.split(|b| *b == 0).filter_map(|e| e.iter().position(|b| *b == b'=').map(|i| (&e[..i], &e[i + 1..]))).collect()
    }

    fn environ_names() -> Vec<&'static str> {
        let mut names = vec!["PATH", "HOME", "npm_lifecycle_event", "NODE_OPTIONS", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_", "LDX", "ld_preload", "GTK_MODULES", "PYTHONPATH", "OPENSSL_CONF", "XLD_PRELOAD", "npm_lifecycle_events", ""];
        names.extend(lineage::MARKER_VARIABLES);
        names.extend(&procfs::LOADS_CODE[..8]);
        names
    }

    /// An environment made of entries a process may set: names that are
    /// the loader's, a toolkit's or a package's, others that only begin or
    /// end like them, values of any bytes, an entry with no `=`.
    fn an_environment(rng: &mut Rng) -> Vec<u8> {
        let names = environ_names();
        let mut out = Vec::new();
        for _ in 0..rng.below(24) {
            out.extend_from_slice(rng.pick(&names).as_bytes());
            if !rng.chance(8) {
                out.push(b'=');
                out.extend((0..rng.below(12)).map(|_| rng.byte().max(1)));
            }
            out.push(0);
        }
        out
    }

    #[test]
    fn an_environment_is_read_as_a_plain_reading_of_its_entries_reads_it() {
        let c = corpus(&[
            b"PATH=/usr/bin\0HOME=/home/dev\0npm_lifecycle_event=postinstall\0npm_config_user_agent=npm/10\0INIT_CWD=/x\0PIP_REQ_TRACKER=/t\0",
            b"LD_PRELOAD=/tmp/x.so\0NODE_OPTIONS=--require /x\0GTK_MODULES=a\0LD_PRELOAD=/tmp/x.so\0",
            b"npm_lifecycle_event=a\0npm_lifecycle_event=b\0DENO_INTERNAL_IS_LIFECYCLE_SCRIPT=1",
            b"junk\0=\0==\0=x\0A=\0",
            b"",
        ]);
        fuzz::run(Target::new("linux-proc-environ", c), |bytes| {
            let mut rng = Rng::new(seed_of(bytes));
            let made = an_environment(&mut rng);
            for environ in [bytes, made.as_slice()] {
                let entries = plain_entries(environ);
                // `npm_lifecycle_event` is the last one set; the markers in lineage's order.
                let life = entries.iter().rev().find(|(n, _)| *n == b"npm_lifecycle_event").map(|(_, v)| String::from_utf8_lossy(v).into_owned());
                let set: Vec<&str> = lineage::MARKER_VARIABLES.iter().copied().filter(|m| entries.iter().any(|(n, _)| *n == m.as_bytes())).collect();
                assert_eq!(procfs::parse_environ(environ), (life, (!set.is_empty()).then(|| set.join(lineage::MARKER_SEPARATOR))), "{}", fuzz::show(environ, 300));
                // The code-loading entries, sorted and once each.
                let code = |n: &[u8]| n.starts_with(b"LD_") || procfs::LOADS_CODE.iter().any(|v| v.as_bytes() == n);
                let mut loading: Vec<String> = entries.iter().filter(|(n, _)| code(n)).map(|(n, v)| String::from_utf8_lossy(&[*n, b"=", *v].concat()).into_owned()).collect();
                loading.sort();
                loading.dedup();
                assert_eq!(procfs::environment(Some(environ)), (loading.clone(), environ.len() >= 256 * 1024), "{}", fuzz::show(environ, 300));
                assert_eq!(procfs::loads_code(environ), !loading.is_empty());
                let node = entries.iter().find(|(n, _)| *n == b"NODE_OPTIONS").map(|(_, v)| String::from_utf8_lossy(v).into_owned());
                assert_eq!(procfs::env_value(environ, "NODE_OPTIONS"), node);
            }
            assert_eq!(procfs::environment(None), (Vec::new(), true), "not read: cut");
        });
    }

    /// The arguments of a process as plain byte work reads them: each
    /// ended by a NUL, a last one not ended counted too; one empty argument
    /// alone reads as none, as an empty file does.
    fn plain_arguments(cmdline: &[u8]) -> Vec<String> {
        let (mut out, mut word) = (Vec::new(), Vec::new());
        for b in cmdline {
            if *b == 0 {
                out.push(String::from_utf8_lossy(&std::mem::take(&mut word)).into_owned());
            } else {
                word.push(*b);
            }
        }
        if !word.is_empty() {
            out.push(String::from_utf8_lossy(&word).into_owned());
        }
        if out == [String::new()] && cmdline == [0] {
            out.clear();
        }
        out
    }

    #[test]
    fn a_command_line_is_read_as_a_plain_reading_of_its_arguments_reads_it() {
        let c = corpus(&[b"node\0/opt/g/bundle/gemini.js\0--yolo\0", b"sh\0-c\0echo \xff\0", b"a\0\0b\0", b"\0\0\0", b"\0", b"", b"python3\0-m\0pip\0install\0x", b"--\0"]);
        fuzz::run(Target::new("linux-proc-cmdline", c), |bytes| {
            let args = procfs::parse_cmdline(bytes);
            assert_eq!(args, plain_arguments(bytes), "{}", fuzz::show(bytes, 200));
            // Never more arguments than bytes, so a count is bounded by the read.
            assert!(args.len() <= bytes.len(), "{} arguments from {} bytes", args.len(), bytes.len());
            let _ = procfs::script_of("/usr/bin/python3", &args, Some("/work"));
            let _ = procfs::node_option("/usr/bin/node", &args, Some("--max-old-space-size=4096"));
        });
    }

    /// A 64-bit little-endian ELF file made to say what is given: program
    /// headers `(type, offset, size)` after the header, then each of `placed`
    /// at its offset.
    fn elf_file(phdrs: &[(u32, u64, u64)], placed: &[(usize, Vec<u8>)]) -> Vec<u8> {
        let mut b = vec![0u8; 64 + 56 * phdrs.len()];
        b[..6].copy_from_slice(b"\x7fELF\x02\x01");
        b[32..40].copy_from_slice(&64u64.to_le_bytes());
        b[54..56].copy_from_slice(&56u16.to_le_bytes());
        b[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
        for (n, (kind, at, len)) in phdrs.iter().enumerate() {
            let ph = 64 + 56 * n;
            b[ph..ph + 4].copy_from_slice(&kind.to_le_bytes());
            b[ph + 8..ph + 16].copy_from_slice(&at.to_le_bytes());
            b[ph + 32..ph + 40].copy_from_slice(&len.to_le_bytes());
        }
        for (at, bytes) in placed {
            if b.len() < at + bytes.len() {
                b.resize(at + bytes.len(), 0);
            }
            b[*at..at + bytes.len()].copy_from_slice(bytes);
        }
        b
    }

    fn dynamic_section(tags: &[u64]) -> Vec<u8> {
        tags.iter().flat_map(|t| t.to_le_bytes().into_iter().chain([0u8; 8])).collect()
    }

    const PT_LOAD: u32 = 1;
    const PT_DYNAMIC: u32 = 2;
    const PT_INTERP: u32 = 3;

    /// What `read_at` gives of a whole file, as the file's own read does:
    /// what is there, none past its end.
    fn read_of(file: &[u8]) -> impl Fn(u64, usize) -> Option<Vec<u8>> + '_ {
        move |at, len| {
            let from = usize::try_from(at).unwrap_or(usize::MAX).min(file.len());
            Some(file[from..from.saturating_add(len).min(file.len())].to_vec())
        }
    }

    #[test]
    fn an_elf_file_is_read_as_its_program_headers_say() {
        let interp = |name: &[u8]| {
            let mut n = name.to_vec();
            n.push(0);
            elf_file(&[(PT_LOAD, 0, 0), (PT_INTERP, 300, n.len() as u64)], &[(300, n)])
        };
        let dynamic = |tags: &[u64]| elf_file(&[(PT_LOAD, 0, 0), (PT_DYNAMIC, 200, 16 * tags.len() as u64)], &[(200, dynamic_section(tags))]);
        let mut c = vec![interp(b"/lib64/ld-linux-x86-64.so.2"), interp(b"/lib/ld-linux-aarch64.so.1"), interp(b"/x\xff"), dynamic(&[1, 15, 0]), dynamic(&[1, 29, 0]), dynamic(&[1, 0]), dynamic(&[1, 5]), elf_file(&[], &[])];
        let whole = interp(b"/lib64/ld-linux-x86-64.so.2");
        c.push(whole[..whole.len() - 5].to_vec());
        c.push(whole[..100].to_vec());
        c.push(b"#!/bin/sh\necho\n".to_vec());
        // Program header entries smaller than the format's.
        for size in [0u16, 8, 48, 55] {
            for file in [interp(b"/lib64/ld-linux-x86-64.so.2"), dynamic(&[1, 29, 0])] {
                let mut small = file;
                small[54..56].copy_from_slice(&size.to_le_bytes());
                c.push(small);
            }
        }
        fuzz::run(Target::new("linux-proc-elf", c), |bytes| {
            // Any bytes: no answer from a file cut anywhere that the whole file
            // would not give, and the same answer however much of the head is read.
            let whole = procfs::elf_interpreter(bytes);
            let run_path = procfs::elf_run_path(bytes, read_of(bytes));
            let cut = bytes.len() / 2;
            if let Some(found) = procfs::elf_run_path(&bytes[..cut], read_of(bytes)) {
                assert_eq!(run_path, Some(found), "the head's length changed the answer: {}", fuzz::show(bytes, 200));
            }
            if let Some(Some(name)) = &whole {
                assert!(name.len() <= bytes.len());
            }
            // Program header entries smaller than the format's are no ELF file's.
            if bytes.starts_with(b"\x7fELF\x02\x01") && bytes.get(54..56).is_some_and(|s| u16::from_le_bytes([s[0], s[1]]) < 56) {
                assert_eq!((whole.clone(), run_path), (None, None), "{}", fuzz::show(bytes, 200));
            }
            if let Some(found) = procfs::elf_run_path(bytes, |_, _| None) {
                assert_eq!(run_path, Some(found), "a file that needs no read answered differently with one");
            }
            // A file made to say what a generator chose.
            let mut rng = Rng::new(seed_of(bytes));
            let kinds = [PT_LOAD, 4, 6, 0x6474_e553, PT_INTERP, PT_DYNAMIC, PT_INTERP, PT_DYNAMIC];
            let count = rng.below(6);
            let names: [&[u8]; 4] = [b"/lib64/ld-linux-x86-64.so.2", b"/lib/ld-linux-aarch64.so.1", b"/x\xff", b"/"];
            let tag_pool = [0u64, 1, 14, 15, 29, 0x6fff_fef5, u64::MAX];
            let (mut phdrs, mut placed) = (Vec::new(), Vec::new());
            let (mut want_interp, mut want_run, mut seen_dyn) = (None::<Option<String>>, None::<Option<bool>>, false);
            for n in 0..count {
                let kind = *rng.pick(&kinds);
                let at = 1000 + 400 * n;
                match kind {
                    PT_INTERP => {
                        let mut name = rng.pick(&names).to_vec();
                        name.push(0);
                        phdrs.push((kind, at as u64, name.len() as u64));
                        if want_interp.is_none() {
                            want_interp = Some(std::str::from_utf8(&name[..name.len() - 1]).ok().map(str::to_owned));
                        }
                        placed.push((at, name));
                    }
                    PT_DYNAMIC => {
                        let tags: Vec<u64> = (0..rng.below(6)).map(|_| *rng.pick(&tag_pool)).collect();
                        phdrs.push((kind, at as u64, 16 * tags.len() as u64));
                        if !seen_dyn {
                            seen_dyn = true;
                            want_run = Some(tags.iter().find_map(|t| match t {
                                0 => Some(false),
                                15 | 29 => Some(true),
                                _ => None,
                            }));
                        }
                        placed.push((at, dynamic_section(&tags)));
                    }
                    _ => phdrs.push((kind, 0, 0)),
                }
            }
            let file = elf_file(&phdrs, &placed);
            let expected_interp = match want_interp {
                Some(Some(name)) => Some(Some(name)),
                Some(None) => None,
                None => Some(None),
            };
            assert_eq!(procfs::elf_interpreter(&file), expected_interp, "{}", fuzz::show(&file, 200));
            let expected_run = match want_run {
                Some(found) => found,
                None => Some(false),
            };
            let head = &file[..(64 + 56 * count).min(file.len())];
            assert_eq!(procfs::elf_run_path(&file, read_of(&file)), expected_run, "{}", fuzz::show(&file, 200));
            assert_eq!(procfs::elf_run_path(head, read_of(&file)), expected_run, "read where it lies: {}", fuzz::show(&file, 200));
        });
    }

    /// An ELF file cut after each byte is never read as more than the whole.
    #[test]
    fn an_elf_file_cut_anywhere_is_judged_unknown_or_as_the_whole_is() {
        let mut name = b"/lib64/ld-linux-x86-64.so.2".to_vec();
        name.push(0);
        let file = elf_file(&[(PT_LOAD, 0, 0), (PT_INTERP, 400, name.len() as u64), (PT_DYNAMIC, 500, 48)], &[(400, name), (500, dynamic_section(&[1, 29, 0]))]);
        let (interp, run) = (procfs::elf_interpreter(&file), procfs::elf_run_path(&file, read_of(&file)));
        assert_eq!((interp.clone(), run), (Some(Some("/lib64/ld-linux-x86-64.so.2".to_owned())), Some(true)));
        for n in 0..file.len() {
            let found = procfs::elf_interpreter(&file[..n]);
            assert!(found.is_none() || found == interp, "cut at {n}");
            assert!(procfs::elf_run_path(&file[..n], |_, _| None).is_none() || n >= 500 + 48, "a run path from a head cut at {n} with nothing behind it");
        }
    }

    /// How long one hostile input may take: 200 ms as a release build runs
    /// it, and what a build with no optimisation makes of that.
    pub(super) fn bound() -> Duration {
        if cfg!(debug_assertions) { Duration::from_secs(5) } else { Duration::from_millis(200) }
    }

    /// What `f` gave, held to the time bound and to the memory one the
    /// fuzz runner holds a case to.
    pub(super) fn within<T>(what: &str, len: usize, f: impl FnOnce() -> T) -> T {
        let began = crate::cputime::thread_time();
        let (out, peak) = fuzz::counting::peak_during(f);
        let took = crate::cputime::thread_time() - began;
        eprintln!("hostile {what}: {len} bytes in, {} us, {peak} bytes held", took.as_micros());
        assert!(took < bound(), "{what}: took {took:?}");
        assert!(peak <= 64 * len + (1 << 20), "{what}: held {peak} bytes for {len} bytes of input");
        out
    }

    /// The most a process's environment or arguments are read to
    /// (`MAX_READ`), and a megabyte for the files read whole.
    const READ: usize = 256 * 1024;
    const WHOLE: usize = 1 << 20;

    #[test]
    fn hostile_proc_inputs_are_read_within_the_bound() {
        let repeat = |unit: &[u8], len: usize| unit.iter().copied().cycle().take(len).collect::<Vec<u8>>();
        for (what, unit) in [("NULs", &b"\0"[..]), ("one-byte arguments", b"a\0"), ("no NUL", b"a"), ("bytes that are not UTF-8", b"\xff\0"), ("dashes", b"--\0"), ("node's value options", b"--inspect_port\0"), ("python's value options", b"-W\0")] {
            let cmdline = repeat(unit, READ);
            let args = within(&format!("a command line of {what}"), READ, || procfs::parse_cmdline(&cmdline));
            assert!(args.len() <= READ);
            for interpreter in ["/usr/bin/node", "/usr/bin/python3", "/usr/bin/bun"] {
                within(&format!("{interpreter}'s script from {what}"), READ, || (procfs::script_of(interpreter, &args, Some("/work")), procfs::node_option(interpreter, &args, None)));
            }
        }
        for (what, unit) in [("equals signs", &b"="[..]), ("empty values", b"A=\0"), ("loader entries", b"LD_PRELOAD=\0"), ("the lifecycle variable", b"npm_lifecycle_event=x\0"), ("a marker", b"PIP_REQ_TRACKER=1\0"), ("distinct loader names", b"LD_A=1\0LD_B=2\0LD_C=3\0")] {
            let environ = repeat(unit, READ);
            let (_, cut) = within(&format!("an environment of {what}"), READ, || (procfs::parse_environ(&environ), procfs::environment(Some(&environ)), procfs::env_value(&environ, "NODE_OPTIONS"))).1;
            assert!(cut, "a read that fills the limit is cut");
            assert!(!procfs::environment(Some(&environ[..READ - 1])).1, "one byte short of the limit is whole");
        }
        let stats: [(&str, Vec<u8>); 4] = [
            ("spaces after the name", [b"1 (x)".as_slice(), &repeat(b" ", WHOLE)].concat()),
            ("brackets", repeat(b")", WHOLE)),
            ("fields", [b"1 (x) S ".as_slice(), &repeat(b"1 ", WHOLE)].concat()),
            ("opening brackets", repeat(b"(", WHOLE)),
        ];
        for (what, stat) in &stats {
            within(&format!("a stat of {what}"), stat.len(), || (procfs::parse_stat_ppid(stat), procfs::parse_stat_alive(stat), procfs::parse_stat_any(stat), procfs::parse_stat_nice(stat), procfs::first_thread_ended(stat)));
        }
        let statuses: [(&str, Vec<u8>); 5] = [
            ("newlines", repeat(b"\n", WHOLE)),
            ("numbers in Uid", [b"Uid:".as_slice(), &repeat(b"7 ", WHOLE)].concat()),
            ("namespaces in NSpid", [b"NSpid:".as_slice(), &repeat(b"7 ", WHOLE)].concat()),
            ("spaces", [b"Uid:".as_slice(), &repeat(b" ", WHOLE)].concat()),
            ("lines that begin like fields", repeat(b"Uid:\nNSpid:\nTracerPid:\n", WHOLE)),
        ];
        for (what, status) in &statuses {
            within(&format!("a status of {what}"), status.len(), || {
                let text = String::from_utf8_lossy(status).into_owned();
                (procfs::parse_status_uid(status), procfs::parse_status_users(status), procfs::parse_nspid(status), procfs::tracer_of(status), procfs::sigusr1_caught(status), crate::selfprotect::parse_tgid(&text), procfs::held_from(status, &[Some(status.clone())]))
            });
        }
        // Program headers claiming every entry the format allows, over the
        // most bytes a program's head is read to, and a dynamic section of the most read.
        let many = {
            let mut b = elf_file(&[], &[]);
            b[54..56].copy_from_slice(&56u16.to_le_bytes());
            b[56..58].copy_from_slice(&u16::MAX.to_le_bytes());
            b.resize(READ, 0);
            b
        };
        within("an ELF head claiming 65,535 program headers", READ, || (procfs::elf_interpreter(&many), procfs::elf_run_path(&many, |_, _| None)));
        let wide = {
            let mut b = many.clone();
            b[54..56].copy_from_slice(&u16::MAX.to_le_bytes());
            b
        };
        within("an ELF head with program headers 65,535 bytes apart", READ, || (procfs::elf_interpreter(&wide), procfs::elf_run_path(&wide, |_, _| None)));
        let section = {
            let mut b = elf_file(&[(PT_DYNAMIC, 200, 1 << 40)], &[]);
            b.resize(READ, 1);
            b
        };
        // What the daemon's own read does: a buffer of the length asked, filled from the file.
        let as_read = |file: &[u8]| {
            let file = file.to_vec();
            move |at: u64, len: usize| {
                assert!(len <= 1 << 20, "a read of {len} bytes was asked for");
                let mut b = vec![0u8; len];
                let from = usize::try_from(at).unwrap_or(usize::MAX).min(file.len());
                let n = (file.len() - from).min(len);
                b[..n].copy_from_slice(&file[from..from + n]);
                b.truncate(n);
                Some(b)
            }
        };
        within("an ELF dynamic section as long as can be claimed", READ, || procfs::elf_run_path(&section, as_read(&section)));
        let past = {
            let mut b = elf_file(&[(PT_DYNAMIC, u64::MAX - 8, 1 << 40)], &[]);
            b.resize(READ, 0);
            b
        };
        within("an ELF dynamic section placed at the end of the address space", READ, || procfs::elf_run_path(&past, as_read(&past)));
        let overflow = {
            let mut b = elf_file(&[(PT_INTERP, u64::MAX - 8, 1 << 40)], &[]);
            b.resize(READ, 0);
            b
        };
        let found = within("an ELF interpreter placed at the end of the address space", READ, || procfs::elf_interpreter(&overflow));
        assert_eq!(found, None);
    }
}

/// What `guardd-linux` and `guard-session` read besides what the earlier
/// modules do: the replies a session's own tools read back, the kernel's
/// lists of the Internet sockets a session listens on, and the files the
/// daemon keeps for its restarts and reads from root's folders.
mod file_readers {
    use std::collections::BTreeSet;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use super::proc_readers::{seed_of, within};
    use super::*;
    use crate::inet::{self, Inet, Proto};
    use crate::outside::netrun;
    use crate::{consumers, control, logind};

    fn some_bytes(rng: &mut Rng, most: usize) -> Vec<u8> {
        (0..rng.below(most + 1)).map(|_| rng.byte()).collect()
    }

    fn a_rule(rng: &mut Rng) -> String {
        rng.pick(&["R-001", "R-008", "R-026", "R-032", "x", "R-0123456789abcd"]).to_string()
    }

    // ---- what guardd-linux answers guard-session ----

    #[test]
    fn the_daemons_replies_are_taken_only_in_their_forms_and_read_back() {
        let summary = wire::Summary {
            mode: "enforce".into(),
            total: 3,
            by_rule: vec![("R-026".into(), 2), ("R-001".into(), 1)],
            shown: vec![wire::Shown { rule: "R-026".into(), program: b"/usr/bin/cat".to_vec(), path: b"/tmp/x\xff".to_vec() }],
            restarted: true,
            reopened: false,
        };
        let mut c: Vec<Vec<u8>> = vec![
            wire::encode_summary(&summary),
            wire::encode_summary(&wire::Summary { mode: "observe".into(), reopened: true, ..wire::Summary::default() }),
            wire::opened_reply("812.3", "enforce"),
            wire::opened_reply("1.1", "observe"),
            wire::STARTED.to_vec(),
            wire::status_reply(0),
            wire::status_reply(130),
            wire::error_reply("a session may not"),
        ];
        c.extend([wire::JobStarted::Opened, wire::JobStarted::Reopened, wire::JobStarted::EndedEarlier(4)].map(wire::job_started_reply));
        fuzz::run(Target::new("linux-session-reply", c), |bytes| {
            if let Ok((session, mode)) = wire::parse_opened(bytes) {
                assert!(wire::session_ok(&session) && matches!(mode.as_str(), "enforce" | "observe"));
                assert_eq!(wire::opened_reply(&session, &mode), bytes, "an open's reply has one spelling");
            }
            if let Ok(s) = wire::parse_summary(bytes) {
                assert!(bytes.len() <= wire::MAX_REPLY && s.shown.len() <= wire::MAX_SHOWN);
                assert_eq!(wire::parse_summary(&wire::encode_summary(&s)), Ok(s), "{}", fuzz::show(bytes, 200));
            }
            if let Ok(j) = wire::parse_job_started(bytes) {
                assert_eq!(wire::parse_job_started(&wire::job_started_reply(j)), Ok(j));
            }
            for line in bytes.split(|b| *b == b'\n') {
                match wire::parse_run_line(line) {
                    Ok(wire::RunLine::Started) => assert_eq!(line, b"started"),
                    Ok(wire::RunLine::Status(n)) => assert!((0..=255).contains(&n)),
                    Ok(wire::RunLine::Refused(why)) => assert!(why.starts_with("guardd-linux refused: ")),
                    Err(_) => {}
                }
            }
            // Replies made to say what a generator chose.
            let mut rng = Rng::new(seed_of(bytes));
            let made = wire::Summary {
                mode: rng.pick(&["enforce", "observe"]).to_string(),
                total: rng.next(),
                by_rule: (0..rng.below(5)).map(|_| (a_rule(&mut rng), rng.next())).collect(),
                shown: (0..rng.below(17)).map(|_| wire::Shown { rule: a_rule(&mut rng), program: some_bytes(&mut rng, 100), path: some_bytes(&mut rng, 100) }).collect(),
                restarted: rng.chance(2),
                reopened: rng.chance(2),
            };
            assert_eq!(wire::parse_summary(&wire::encode_summary(&made)), Ok(made.clone()), "{made:?}");
            let session = format!("{}.{}", rng.below(1 << 22), rng.below(1000));
            let mode = rng.pick(&["enforce", "observe"]);
            assert_eq!(wire::parse_opened(&wire::opened_reply(&session, mode)), Ok((session.clone(), mode.to_string())));
            let n = rng.below(256) as i32;
            assert_eq!(wire::parse_run_line(wire::status_reply(n).strip_suffix(b"\n").unwrap()), Ok(wire::RunLine::Status(n)));
            assert!(wire::parse_run_line(wire::status_reply(256 + n).strip_suffix(b"\n").unwrap()).is_err(), "a status past 255");
            let earlier = rng.next();
            let j = *rng.pick(&[wire::JobStarted::Opened, wire::JobStarted::Reopened, wire::JobStarted::EndedEarlier(earlier)]);
            assert_eq!(wire::parse_job_started(&wire::job_started_reply(j)), Ok(j));
        });
    }

    // ---- the Internet sockets of a session's own network ----

    /// A netlink message: its header, then `body`, padded to four bytes.
    fn netlink(kind: u16, seq: u32, body: &[u8]) -> Vec<u8> {
        let mut m = ((16 + body.len()) as u32).to_le_bytes().to_vec();
        m.extend_from_slice(&kind.to_le_bytes());
        m.extend_from_slice(&0u16.to_le_bytes());
        m.extend_from_slice(&seq.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(body);
        m.resize(m.len().next_multiple_of(4), 0);
        m
    }

    /// An `inet_diag_msg`, then each attribute `(type, payload)`.
    fn diag_body(s: &Inet, cookie: u64, attributes: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut b = vec![0u8; 72];
        b[0] = if s.local.is_ipv6() { 10 } else { 2 };
        b[1] = s.state;
        b[4..6].copy_from_slice(&s.local.port().to_be_bytes());
        b[6..8].copy_from_slice(&s.foreign.port().to_be_bytes());
        for (at, addr) in [(8, s.local.ip()), (24, s.foreign.ip())] {
            match addr {
                IpAddr::V4(a) => b[at..at + 4].copy_from_slice(&a.octets()),
                IpAddr::V6(a) => b[at..at + 16].copy_from_slice(&a.octets()),
            }
        }
        b[44..48].copy_from_slice(&(cookie as u32).to_le_bytes());
        b[48..52].copy_from_slice(&((cookie >> 32) as u32).to_le_bytes());
        b[64..68].copy_from_slice(&s.uid.to_le_bytes());
        b[68..72].copy_from_slice(&s.inode.to_le_bytes());
        for (kind, payload) in attributes {
            b.extend_from_slice(&((4 + payload.len()) as u16).to_le_bytes());
            b.extend_from_slice(&kind.to_le_bytes());
            b.extend_from_slice(payload);
            b.resize(b.len().next_multiple_of(4), 0);
        }
        b
    }

    fn an_address(rng: &mut Rng, v6: bool) -> SocketAddr {
        let ip = if v6 { IpAddr::V6(Ipv6Addr::from((u128::from(rng.next()) << 64) | u128::from(rng.next()))) } else { IpAddr::V4(Ipv4Addr::from(rng.next() as u32)) };
        SocketAddr::new(ip, rng.next() as u16)
    }

    fn a_socket(rng: &mut Rng, proto: Proto) -> Inet {
        let v6 = rng.chance(2);
        Inet { proto, local: an_address(rng, v6), foreign: an_address(rng, v6), state: rng.byte(), uid: rng.next() as u32, inode: rng.next() as u32 }
    }

    #[test]
    fn a_sock_diag_reply_is_read_only_in_its_form_and_reads_back() {
        let mut rng = Rng::new(7);
        let sockets: Vec<Inet> = (0..3).map(|_| a_socket(&mut rng, Proto::Tcp)).collect();
        let mut c: Vec<Vec<u8>> = sockets.iter().map(|s| netlink(20, 5, &diag_body(s, 9, &[(1, vec![1, 2, 3]), (2, Vec::new())]))).collect();
        c.push([netlink(20, 5, &diag_body(&sockets[0], 1, &[])), netlink(20, 5, &diag_body(&sockets[1], 2, &[])), netlink(3, 5, &0u32.to_le_bytes())].concat());
        c.push(netlink(2, 5, &(-13i32).to_le_bytes()));
        c.push(inet::request(5, 2, 6, 1 << 10));
        fuzz::run(Target::new("linux-sock-diag-reply", c), |bytes| {
            // Any bytes, asked as the listing asks: what is read is bounded by
            // the room and by the bytes, and reads back as it was.
            let seq = bytes.get(8..12).map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]));
            let room = 1 + (seq as usize) % 6;
            for protocol in [inet::TCP, inet::UDP] {
                if let Ok((found, end)) = inet::parse(bytes, seq, protocol, room) {
                    assert!(found.len() <= room && found.len() <= bytes.len() / 88, "{} sockets from {} bytes", found.len(), bytes.len());
                    assert!(end != inet::End::Full || found.len() == room);
                    let again: Vec<u8> = found.iter().flat_map(|s| netlink(20, seq, &diag_body(s, 0, &[]))).collect();
                    assert_eq!(inet::parse(&again, seq, protocol, room).map(|(f, _)| f), Ok(found), "{}", fuzz::show(bytes, 200));
                }
            }
            let _ = netrun::parse_inet(bytes);
            // A reply made to say what a generator chose.
            let mut rng = Rng::new(seed_of(bytes));
            let proto = if rng.chance(2) { Proto::Tcp } else { Proto::Udp };
            let protocol = if proto == Proto::Tcp { inet::TCP } else { inet::UDP };
            let want: Vec<(Inet, u64)> = (0..rng.below(6)).map(|_| (a_socket(&mut rng, proto), if rng.chance(8) { u64::MAX } else { rng.next() })).collect();
            let mut reply = Vec::new();
            for (s, cookie) in &want {
                let attributes: Vec<(u16, Vec<u8>)> = (0..rng.below(3)).map(|_| (rng.below(20) as u16, some_bytes(&mut rng, 30))).collect();
                reply.extend(netlink(20, 7, &diag_body(s, *cookie, &attributes)));
                if rng.chance(4) {
                    reply.extend(netlink(18, 7, &some_bytes(&mut rng, 40)));
                }
            }
            let done = rng.chance(2);
            if done {
                reply.extend(netlink(3, 7, &0u32.to_le_bytes()));
            }
            let sockets: Vec<Inet> = want.iter().map(|(s, _)| *s).collect();
            let end = if done { inet::End::Done } else { inet::End::More };
            assert_eq!(inet::parse(&reply, 7, protocol, 100), Ok((sockets.clone(), end)), "{}", fuzz::show(&reply, 300));
            assert_eq!(inet::parse(&reply, 8, protocol, 100).is_err(), !reply.is_empty(), "a reply to another request");
            let room = rng.below(sockets.len() + 1);
            if sockets.len() > room {
                assert_eq!(inet::parse(&reply, 7, protocol, room), Ok((sockets[..room].to_vec(), inet::End::Full)));
            }
            let seen = netrun::parse_inet(&reply).expect("a well formed reply");
            let listed: Vec<(IpAddr, u16, u32, u64)> = seen.0.iter().map(|s| (s.addr, s.port, s.inode, s.cookie)).collect();
            let expected: Vec<(IpAddr, u16, u32, u64)> = want.iter().map(|(s, c)| (s.local.ip(), s.local.port(), s.inode, if *c == u64::MAX { 0 } else { *c })).collect();
            assert_eq!(listed, expected, "{}", fuzz::show(&reply, 300));
            assert_eq!(seen.1, done);
        });
    }

    /// One line of `/proc/net/tcp`, as the kernel writes it: each address in
    /// its own byte order as hexadecimal words, then its port.
    fn proc_net_line(n: usize, s: &Inet) -> String {
        let hex = |a: SocketAddr| match a.ip() {
            IpAddr::V4(ip) => format!("{:08X}:{:04X}", u32::from_ne_bytes(ip.octets()), a.port()),
            IpAddr::V6(ip) => format!("{}:{:04X}", ip.octets().chunks(4).map(|w| format!("{:08X}", u32::from_ne_bytes([w[0], w[1], w[2], w[3]]))).collect::<String>(), a.port()),
        };
        format!("{n:4}: {} {} {:02X} 00000000:00000000 00:00000000 00000000 {:5}        0 {} 1 0000000000000000 100 0 0 10 0\n", hex(s.local), hex(s.foreign), s.state, s.uid, s.inode)
    }

    const PROC_NET_HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    #[test]
    fn a_proc_net_table_is_read_a_socket_a_line_and_the_others_passed_over() {
        let mut rng = Rng::new(11);
        let tcp: Vec<Inet> = (0..3).map(|_| a_socket(&mut rng, Proto::Tcp)).collect();
        let table = |v6: bool, sockets: &[Inet]| {
            let mut t = PROC_NET_HEADER.to_owned();
            for (n, s) in sockets.iter().filter(|s| s.local.is_ipv6() == v6).enumerate() {
                t.push_str(&proc_net_line(n, s));
            }
            t
        };
        let mut c = vec![table(false, &tcp).into_bytes(), table(true, &tcp).into_bytes(), PROC_NET_HEADER.as_bytes().to_vec(), b"  0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 12345 1 0000000000000000 100 0 0 10 0\n".to_vec()];
        c.push(b"  0: 0100007F:0035 00000000:0000 0A".to_vec());
        fuzz::run(Target::new("linux-proc-net", c), |bytes| {
            // A table of a megabyte is the hostile test's: a build with no optimisation takes seconds over one.
            let text = String::from_utf8_lossy(&bytes[..bytes.len().min(1 << 16)]);
            for (protocol, v6) in [(inet::TCP, false), (inet::TCP, true), (inet::UDP, false), (inet::UDP, true)] {
                let all = inet::parse_proc_net(&text, protocol, v6);
                assert!(all.len() <= inet::MAX_SOCKETS + 1);
                for room in [0, 1, 7] {
                    let (waiting, more) = inet::waiting_in(&text, protocol, v6, room);
                    let asked = |s: &&Inet| if protocol == inet::TCP { s.state == inet::LISTEN } else { s.state == 7 };
                    let want: Vec<Inet> = all.iter().filter(asked).take(room).copied().collect();
                    assert_eq!(waiting, want, "{}", fuzz::show(bytes, 200));
                    assert_eq!(more, all.iter().filter(asked).count() > room);
                }
            }
            // A descriptor's link names a socket only as `socket:[INODE]` with digits alone.
            if let Some(n) = inet::socket_inode(bytes) {
                let digits = bytes.strip_prefix(b"socket:[").and_then(|r| r.strip_suffix(b"]")).expect("the form");
                assert!(!digits.is_empty() && digits.iter().all(u8::is_ascii_digit) && digits.iter().skip_while(|d| **d == b'0').count() <= 10);
                assert_eq!(inet::socket_inode(format!("socket:[{n}]").as_bytes()), Some(n));
            }
            // A table made of sockets a generator chose: each read as written.
            let mut rng = Rng::new(seed_of(bytes));
            let (protocol, proto) = if rng.chance(2) { (inet::TCP, Proto::Tcp) } else { (inet::UDP, Proto::Udp) };
            let v6 = rng.chance(2);
            let want: Vec<Inet> = (0..rng.below(8))
                .map(|_| {
                    let mut s = a_socket(&mut rng, proto);
                    s.local = an_address(&mut rng, v6);
                    s.foreign = an_address(&mut rng, v6);
                    s
                })
                .collect();
            let mut made = PROC_NET_HEADER.to_owned();
            for (n, s) in want.iter().enumerate() {
                made.push_str(&proc_net_line(n, s));
                if rng.chance(4) {
                    made.push_str("garbage that is no socket\n");
                }
            }
            assert_eq!(inet::parse_proc_net(&made, protocol, v6), want, "{made}");
        });
    }

    // ---- what the daemon keeps for its restarts ----

    fn a_job(rng: &mut Rng) -> wire::Job {
        let word = |rng: &mut Rng| {
            let n = 1 + rng.below(12);
            (0..n).map(|_| *rng.pick(b"aZ7._-")).map(char::from).collect::<String>()
        };
        wire::Job { runner: word(rng), job: word(rng) }
    }

    fn a_path(rng: &mut Rng) -> Vec<u8> {
        let mut p = vec![b'/'];
        p.extend((0..rng.below(60)).map(|_| rng.byte().max(1)));
        p
    }

    fn a_located(rng: &mut Rng) -> wire::LocatedFile {
        wire::LocatedFile { path: a_path(rng), ident: rng.chance(2).then(|| (rng.next(), rng.next())) }
    }

    fn a_step(rng: &mut Rng) -> control::Kept {
        control::Kept {
            session: format!("{}.{}", 1 + rng.below(4_000_000), rng.below(100)),
            root: rng.next() as u32,
            root_start: rng.next(),
            ns: rng.next(),
            asker: rng.next() as u32,
            asker_start: rng.next(),
            job: a_job(rng),
            readable: (0..rng.below(wire::MAX_READABLE + 1)).map(|_| a_path(rng)).collect(),
            located: (0..rng.below(wire::MAX_LOCATED + 1)).map(|_| a_located(rng)).collect(),
            agents: rng.chance(2),
        }
    }

    #[test]
    fn the_steps_kept_for_a_restart_are_taken_only_in_their_form_and_read_back() {
        let mut rng = Rng::new(3);
        let steps: Vec<control::Kept> = (0..3).map(|_| a_step(&mut rng)).collect();
        let mut c = vec![control::encode_kept(&steps), control::encode_kept(&[]), b"step 812.3 1 2 3 4 5\n".to_vec(), b"step 812.3 1 2 3 4 5 job a:b agents 2f\n".to_vec(), b"\n\nnot a step\nstep\n".to_vec()];
        let located: Vec<(wire::Job, wire::LocatedFile)> = (0..3).map(|_| (a_job(&mut rng), a_located(&mut rng))).collect();
        c.push(control::encode_ever_located(&located));
        c.push(b"job a:b 2f:7:9\njob a:b 2f:7:9\n".to_vec());
        // The most a file of files located gives, and no more.
        let past: Vec<(wire::Job, wire::LocatedFile)> = (0..4097).map(|i| (wire::Job::default(), wire::LocatedFile { path: format!("/p{i}").into_bytes(), ident: None })).collect();
        assert_eq!(control::parse_ever_located(&control::encode_ever_located(&past)).len(), 4096);
        fuzz::run(Target::new("linux-kept-files", c), |bytes| {
            // Each file's reader: what it takes is written and read again the same.
            let kept = control::parse_kept(bytes);
            assert!(kept.len() <= control::MAX_SESSIONS);
            for k in &kept {
                assert!(wire::session_ok(&k.session) && wire::job_word_ok(&k.job.runner) && wire::job_word_ok(&k.job.job));
                assert!(k.readable.len() <= wire::MAX_READABLE && k.located.len() <= wire::MAX_LOCATED);
                assert!(k.readable.iter().chain(k.located.iter().map(|l| &l.path)).all(|p| wire::readable_ok(p)));
            }
            assert_eq!(control::parse_kept(&control::encode_kept(&kept)), kept, "{}", fuzz::show(bytes, 200));
            // control.rs holds 4,096 of the files located, and as many tuples a path may be refreshed at most 64 times each.
            let located = control::parse_ever_located(bytes);
            assert!(located.len() <= 4096);
            assert_eq!(control::parse_ever_located(&control::encode_ever_located(&located)), located, "{}", fuzz::show(bytes, 200));
            let refreshed = control::parse_refreshed(bytes);
            assert!(refreshed.len() <= 4096 * 64);
            let written: Vec<u8> = refreshed.iter().flat_map(|(j, p, d, i)| format!("job {}:{} {}:{d}:{i}\n", j.runner, j.job, wire::hex(p)).into_bytes()).collect();
            assert_eq!(control::parse_refreshed(&written), refreshed, "{}", fuzz::show(bytes, 200));
            // Files made of what a generator chose.
            let mut rng = Rng::new(seed_of(bytes));
            let steps: Vec<control::Kept> = (0..rng.below(8)).map(|_| a_step(&mut rng)).collect();
            assert_eq!(control::parse_kept(&control::encode_kept(&steps)), steps, "{steps:?}");
            let located: Vec<(wire::Job, wire::LocatedFile)> = (0..rng.below(8)).map(|_| (a_job(&mut rng), a_located(&mut rng))).collect();
            assert_eq!(control::parse_ever_located(&control::encode_ever_located(&located)), located);
            let tuples: Vec<(wire::Job, Vec<u8>, u64, u64)> = (0..rng.below(8)).map(|_| (a_job(&mut rng), a_path(&mut rng), rng.next(), rng.next())).collect();
            let written: Vec<u8> = tuples.iter().flat_map(|(j, p, d, i)| format!("job {}:{} {}:{d}:{i}\n", j.runner, j.job, wire::hex(p)).into_bytes()).collect();
            assert_eq!(control::parse_refreshed(&written), tuples);
        });
    }

    #[test]
    fn the_logins_told_are_kept_for_the_boot_and_read_back_by_it_alone() {
        let ids: BTreeSet<String> = ["1", "c2", "ABC123"].map(String::from).into();
        let c = vec![logind::told_text("boot-1", &ids).into_bytes(), b"boot x\n\n a\nok\nlong".to_vec(), b"boot ".to_vec(), b"".to_vec()];
        fuzz::run(Target::new("linux-logind-told", c), |bytes| {
            let text = String::from_utf8_lossy(bytes);
            let boot = text.lines().next().and_then(|l| l.strip_prefix("boot ")).unwrap_or("none");
            let told = logind::parse_told(&text, boot);
            assert!(told.len() <= logind::MAX_TOLD);
            assert!(told.iter().all(|id| !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric())), "{}", fuzz::show(bytes, 200));
            assert_eq!(logind::parse_told(&logind::told_text(boot, &told), boot), told);
            assert!(logind::parse_told(&text, "another boot's id").is_empty() || boot == "another boot's id");
            let mut rng = Rng::new(seed_of(bytes));
            let made: BTreeSet<String> = (0..rng.below(20)).map(|_| (0..1 + rng.below(64)).map(|_| *rng.pick(b"0123456789abcXYZ") as char).collect::<String>()).collect();
            assert_eq!(logind::parse_told(&logind::told_text("a boot", &made), "a boot"), made);
            assert!(logind::parse_told(&logind::told_text("a boot", &made), "a boot ").is_empty());
            let ids: BTreeSet<String> = ["a".repeat(64), "b".repeat(65), String::new(), "c d".into()].into();
            assert_eq!(logind::parse_told(&logind::told_text("a boot", &ids), "a boot"), ["a".repeat(64)].into(), "an id is at most 64 letters and digits");
        });
    }

    #[test]
    fn the_consumers_a_file_names_are_taken_a_line_each_and_within_the_cap() {
        let hash = "0123456789abcdef".repeat(4);
        let c = vec![
            format!("# the tools\ngit:file:/usr/bin/git:sha256:{hash}\n\nssh:file:/usr/bin/ssh\n  aws:file:/usr/local/bin/aws:sha256:{hash}  \n").into_bytes(),
            format!("python3:file:/usr/bin/python3:sha256:{hash}\nnode:file:/usr/bin/node\ngit:file:/usr/bin/git:sha256:{hash}\ngit:file:/usr/bin/git:sha256:{hash}\n").into_bytes(),
            b"ssh:file:/usr/bin/ssh\nssh:file:/opt/ssh\nnot a line\n:\n".to_vec(),
            b"".to_vec(),
        ];
        fuzz::run(Target::new("linux-consumers-file", c).dict(&[b"sha256", b":file:", b"\n#", b"ssh", b"python"]), |bytes| {
            let text = String::from_utf8_lossy(bytes);
            let lines = text.lines().count();
            for loaded in [consumers::parse(&text), consumers::parse_agent_clients(&text)] {
                assert!(loaded.consumers.len() <= consumers::MAX_CONSUMERS);
                assert!(loaded.notes.len() <= lines + 1, "{} notes for {lines} lines", loaded.notes.len());
                assert!(loaded.consumers.iter().all(|c| !c.name.is_empty()));
                for (n, c) in loaded.consumers.iter().enumerate() {
                    assert!(!loaded.consumers[..n].contains(c), "a consumer twice");
                }
            }
            assert!(consumers::interpreter("/usr/bin/python3.12") && !consumers::interpreter("/usr/bin/git"));
        });
    }

    // ---- a process's environment, read for the loader's variables ----

    #[test]
    fn a_processs_environment_is_read_for_what_loads_code_into_it_and_never_for_less() {
        let c = corpus(&[
            b"PATH=/usr/bin\0LD_PRELOAD=/tmp/x.so\0HOME=/h\0",
            b"LD_LIBRARY_PATH=/usr/lib:/opt/lib\0",
            b"LD_LIBRARY_PATH=:/usr/lib\0LD_AUDIT=/a.so b.so\0",
            b"LD_LIBRARY_PATH=/usr/lib;/opt/lib\0",
            b"GLIBC_TUNABLES=glibc.malloc.check=1\0MALLOC_CHECK_=3\0",
            b"LD_PRELOAD=\xff\0",
            b"LD_LIBRARY_PATH=\0LD_PRELOAD=\0",
            b"NOTE=LD_PRELOAD=/x\0XLD_PRELOAD=/x\0",
            b"",
        ]);
        // The loader splits a library path at a colon, and a semicolon too.
        assert_eq!(crate::binding::loader_places(b"LD_LIBRARY_PATH=/a;/b:/c\0"), Some(["/a", "/b", "/c"].map(String::from).to_vec()));
        fuzz::run(Target::new("linux-loader-environment", c).dict(&[b"LD_PRELOAD=", b"LD_LIBRARY_PATH=", b"LD_AUDIT=", b"GLIBC_TUNABLES", b"MALLOC_", b":", b";", b"\0"]), |bytes| {
            let entries: Vec<&[u8]> = bytes.split(|b| *b == 0).collect();
            let names = |e: &[u8]| e.split(|b| *b == b'=').next().unwrap_or(e).to_vec();
            let reads = entries.iter().any(|e| {
                let n = names(e);
                n == b"GLIBC_TUNABLES" || n.starts_with(b"LD_") || n.starts_with(b"MALLOC_")
            });
            assert_eq!(crate::binding::loader_reads(bytes), reads, "{}", fuzz::show(bytes, 200));
            // The places, by plain work: a loader variable's value, split where the loader splits it.
            let mut want: Option<Vec<String>> = Some(Vec::new());
            for e in &entries {
                let Some(eq) = e.iter().position(|b| *b == b'=') else { continue };
                let Some(var) = crate::binding::LOADER_VARIABLES.iter().find(|v| v.as_bytes() == &e[..eq]) else { continue };
                let Ok(value) = std::str::from_utf8(&e[eq + 1..]) else {
                    want = None;
                    break;
                };
                let found: Vec<String> = if *var == "LD_LIBRARY_PATH" {
                    if value.is_empty() { Vec::new() } else { value.split([':', ';']).map(str::to_owned).collect() }
                } else {
                    value.split(|c: char| c == ':' || c.is_ascii_whitespace()).filter(|p| !p.is_empty()).map(str::to_owned).collect()
                };
                want.as_mut().unwrap().extend(found);
            }
            let places = crate::binding::loader_places(bytes);
            assert_eq!(places, want, "{}", fuzz::show(bytes, 200));
            // A place named is a loader variable set, whatever is in the folder; one set is read by the loader.
            let strictest = crate::decide::loader_set(Some(bytes), |_| false);
            let leniest = crate::decide::loader_set(Some(bytes), |_| true);
            assert!(places.as_ref().is_none_or(|p| p.is_empty()) || strictest.is_some(), "{}", fuzz::show(bytes, 200));
            assert!(strictest.is_some() || leniest.is_none(), "a variable set only where every folder is root's");
            if strictest.is_some() {
                assert!(reads, "a loader variable set that the loader does not read: {}", fuzz::show(bytes, 200));
                let set = entries.iter().any(|e| e.iter().position(|b| *b == b'=').is_some_and(|eq| crate::binding::LOADER_VARIABLES.iter().any(|v| v.as_bytes() == &e[..eq]) && eq + 1 < e.len()));
                assert!(set, "a loader variable with no value is not set: {}", fuzz::show(bytes, 200));
            }
            assert!(crate::decide::loader_set(None, |_| true).is_some(), "an environment that could not be read counts as one set");
        });
    }

    // ---- the kernel's process events ----

    /// The datagram of one process event, as the connector sends it.
    fn proc_event(what: u32, ts: u64, data: [u32; 4], idx: u32) -> Vec<u8> {
        let mut ev = what.to_ne_bytes().to_vec();
        ev.extend_from_slice(&0u32.to_ne_bytes());
        ev.extend_from_slice(&ts.to_ne_bytes());
        ev.extend(data.iter().flat_map(|d| d.to_ne_bytes()));
        let mut body = idx.to_ne_bytes().to_vec();
        body.extend_from_slice(&1u32.to_ne_bytes());
        body.extend_from_slice(&[0u8; 8]);
        body.extend_from_slice(&(ev.len() as u16).to_ne_bytes());
        body.extend_from_slice(&0u16.to_ne_bytes());
        body.extend_from_slice(&ev);
        let mut m = ((16 + body.len()) as u32).to_ne_bytes().to_vec();
        m.extend_from_slice(&3u16.to_ne_bytes());
        m.extend_from_slice(&[0u8; 10]);
        m.extend_from_slice(&body);
        m.resize(m.len().next_multiple_of(4), 0);
        m
    }

    #[test]
    fn the_process_events_the_kernel_sends_are_read_only_as_whole_messages_of_the_connector() {
        use crate::connector::{self, ProcEvent};
        let c = vec![
            proc_event(1, 5, [10, 10, 20, 20], 1),
            proc_event(2, 6, [20, 20, 0, 0], 1),
            proc_event(0x8000_0000, 7, [20, 20, 0, 0], 1),
            proc_event(4, 8, [20, 20, 1000, 1000], 1),
            [proc_event(1, 5, [10, 10, 21, 20], 1), proc_event(0x200, 1, [1, 2, 3, 4], 1), proc_event(2, 6, [1, 1, 0, 0], 2)].concat(),
        ];
        fuzz::run(Target::new("linux-connector-events", c), |bytes| {
            let with = connector::parse_timed_with(bytes, true);
            let without = connector::parse_timed_with(bytes, false);
            assert!(with.len() <= bytes.len() / 52, "{} events from {} bytes", with.len(), bytes.len());
            // With the remote switch off no change of a user is read, and nothing else differs.
            let kept: Vec<(ProcEvent, u64)> = with.iter().copied().filter(|(e, _)| !matches!(e, ProcEvent::Uid { .. })).collect();
            assert_eq!(without, kept, "{}", fuzz::show(bytes, 200));
            assert_eq!(connector::parse_with(bytes, true), with.iter().map(|(e, _)| *e).collect::<Vec<_>>());
            // A datagram made of events a generator chose: each whole message read, a thread's own left out.
            let mut rng = Rng::new(seed_of(bytes));
            let (mut datagram, mut want) = (Vec::new(), Vec::new());
            for n in 0..rng.below(8) {
                let ts = rng.next();
                let (a, b, c, d) = (1 + rng.below(1 << 22) as u32, 1 + rng.below(1 << 22) as u32, 1 + rng.below(1 << 22) as u32, rng.below(1 << 22) as u32);
                match rng.below(8) {
                    0 => {
                        datagram.extend(proc_event(1, ts, [a, b, c, c], 1));
                        want.push((ProcEvent::Fork { parent: b, child: c }, ts));
                    }
                    1 => {
                        datagram.extend(proc_event(1, ts, [a, b, c, c + 1], 1));
                    }
                    2 => {
                        datagram.extend(proc_event(2, ts, [a, b, 0, 0], 1));
                        want.push((ProcEvent::Exec { pid: b }, ts));
                    }
                    3 => {
                        datagram.extend(proc_event(0x8000_0000, ts, [a, a, c, d], 1));
                        want.push((ProcEvent::Exit { pid: a }, ts));
                    }
                    4 => {
                        datagram.extend(proc_event(0x8000_0000, ts, [a, a + 1, c, d], 1));
                    }
                    5 => {
                        datagram.extend(proc_event(4, ts, [a, a, c, d], 1));
                        want.push((ProcEvent::Uid { pid: a, ruid: c, euid: d }, ts));
                    }
                    6 => {
                        datagram.extend(proc_event(2, ts, [a, b, 0, 0], 2 + n as u32));
                    }
                    _ => {
                        datagram.extend(proc_event(0x200 + rng.below(4) as u32, ts, [a, b, c, d], 1));
                    }
                }
            }
            assert_eq!(connector::parse_timed_with(&datagram, true), want, "{}", fuzz::show(&datagram, 300));
            let off: Vec<(ProcEvent, u64)> = want.iter().copied().filter(|(e, _)| !matches!(e, ProcEvent::Uid { .. })).collect();
            assert_eq!(connector::parse_timed_with(&datagram, false), off);
            if !datagram.is_empty() {
                let cut = datagram.len() - 1 - rng.below(datagram.len().min(60));
                assert!(connector::parse_timed_with(&datagram[..cut], true).len() <= want.len());
            }
        });
    }

    // ---- the largest inputs, timed ----

    #[test]
    fn hostile_replies_tables_and_kept_files_are_read_within_the_bound() {
        let repeat = |unit: &[u8], len: usize| unit.iter().copied().cycle().take(len).collect::<Vec<u8>>();
        let whole = 1 << 20;
        // A reply of the most messages a megabyte holds, each of the least a message is.
        let empties = repeat(&netlink(18, 7, &[]), whole);
        let _ = within("a sock_diag reply of empty messages", empties.len(), || (inet::parse(&empties, 7, inet::TCP, 8), netrun::parse_inet(&empties)));
        let mut rng = Rng::new(5);
        let socket = netlink(20, 7, &diag_body(&a_socket(&mut rng, Proto::Tcp), 1, &[]));
        let sockets = repeat(&socket, whole);
        let found = within("a sock_diag reply of sockets, room for all", sockets.len(), || inet::parse(&sockets, 7, inet::TCP, usize::MAX));
        assert!(found.is_err() || found.unwrap().0.len() <= whole / 88);
        let _ = within("a sock_diag reply of sockets, room for one", sockets.len(), || inet::parse(&sockets, 7, inet::TCP, 1));
        let many_attributes = netlink(20, 7, &diag_body(&a_socket(&mut rng, Proto::Tcp), 1, &vec![(1u16, Vec::new()); 60_000]));
        let _ = within("a sock_diag message of 60,000 attributes", many_attributes.len(), || (inet::parse(&many_attributes, 7, inet::TCP, 8), netrun::parse_inet(&many_attributes)));
        let line = proc_net_line(0, &a_socket(&mut rng, Proto::Tcp));
        let lines = [PROC_NET_HEADER.as_bytes(), &repeat(line.as_bytes(), whole)].concat();
        within("a /proc/net table of a megabyte of sockets", lines.len(), || {
            let text = String::from_utf8_lossy(&lines).into_owned();
            (inet::parse_proc_net(&text, inet::TCP, false), inet::parse_proc_net(&text, inet::TCP, true), inet::waiting_in(&text, inet::UDP, false, 8))
        });
        for (what, unit) in [("line feeds", &b"\n"[..]), ("one-byte tokens", b"a "), ("colons", b"0:"), ("short lines", b"x\n")] {
            let text = String::from_utf8_lossy(&repeat(unit, whole)).into_owned();
            within(&format!("a /proc/net table of {what}"), text.len(), || (inet::parse_proc_net(&text, inet::TCP, true), inet::waiting_in(&text, inet::UDP, true, 8)));
        }
        let environment = repeat(b"LD_LIBRARY_PATH=:::\0LD_PRELOAD=a b c\0MALLOC_X=1\0", 256 * 1024);
        let _ = within("a process's environment of loader variables", environment.len(), || (crate::binding::loader_places(&environment), crate::binding::loader_reads(&environment), crate::decide::loader_set(Some(&environment), |_| false)));
        let env: Vec<(std::ffi::OsString, std::ffi::OsString)> = (0..100_000).map(|i| (format!("V{i}").into(), "x".into())).collect();
        let _ = within("a step's environment of 100,000 variables", env.len() * 8, || crate::carriers::split_carriers(env.clone()));
        let events = repeat(&proc_event(2, 1, [1, 1, 0, 0], 1), whole);
        let _ = within("a megabyte of process events", events.len(), || (crate::connector::parse_timed_with(&events, true), crate::connector::parse_timed_with(&events, false)));
        // Files the daemon wrote, as a restart reads them; an older or damaged one cannot be larger than its own caps.
        for (what, unit) in [("line feeds", &b"\n"[..]), ("steps that name nothing", b"step\n"), ("jobs", b"job a:b 2f:7:9\n"), ("located files", b"job a:b L2f:7:9\n")] {
            let data = repeat(unit, whole);
            within(&format!("a kept file of {what}"), data.len(), || (control::parse_kept(&data), control::parse_ever_located(&data), control::parse_refreshed(&data)));
            let text = String::from_utf8_lossy(&data).into_owned();
            within(&format!("a file of logins told of {what}"), data.len(), || logind::parse_told(&text, "boot"));
            let file = &text[..text.len().min(usize::try_from(consumers::MAX_BYTES).unwrap())];
            within(&format!("a consumers file of {what}"), file.len(), || (consumers::parse(file), consumers::parse_agent_clients(file)));
        }
    }
}
