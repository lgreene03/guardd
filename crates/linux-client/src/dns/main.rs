//! `guard-dns`, Guard's forwarder of sessions' names on Linux. It runs
//! as an account of its own, outside every session, and listens on
//! loopback, one port for each
//! kind of names a profile may ask, to which Guard's BPF programs send each
//! session's lookups, whatever server the session asked. A question on one
//! of the port's lists is relayed to the machine's own resolver and its
//! answer's addresses admitted for that list by `guardd-linux` before the
//! answer goes back; any other question is relayed, its addresses given to
//! `guardd-linux` for naming alone, where the port's profile may ask any
//! name; where it may ask its lists' alone, it is answered `REFUSED`,
//! relayed nowhere, with `--network on`, and relayed and told with
//! `--network told` or in observe mode, nothing admitted. No lookup of its own is ever made: every query it sends is
//! a session's.
//!
//! It runs on Linux only. Its pure parts, the messages it reads and the
//! lines it says to the daemon, are built and tested on every system.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

mod answer;
/// The daemon's socket's lines, shared with guardd-linux.
#[path = "../dns_wire.rs"]
#[allow(dead_code)]
mod dns_wire;
#[cfg(test)]
#[path = "../../../model/src/fuzz.rs"]
mod fuzz;
#[cfg(test)]
mod fuzz_tests;
mod msg;
#[cfg(target_os = "linux")]
mod serve;

#[cfg(test)]
#[global_allocator]
static COUNTING: fuzz::counting::Counting = fuzz::counting::Counting;

/// What it was started with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// The daemon's socket.
    pub daemon: String,
    /// The machine's own resolver, as `/etc/resolv.conf` names it unless
    /// given.
    pub upstream: Option<std::net::SocketAddr>,
    /// Whether a name a port may not ask is let through and told, where the
    /// daemon's table does not say.
    pub told: bool,
}

pub const USAGE: &str = "usage: guard-dns [--daemon-socket /abs/SOCKET] [--upstream ADDRESS:PORT]
                 [--network told|on]

  Guard's forwarder of sessions' names, run as an account of its own by its
  unit. It asks guardd-linux on
  --daemon-socket (/run/guard/dns.sock unless given) for its ports and
  lists, relays each session's question it lets through to the machine's
  own resolver, the first nameserver /etc/resolv.conf names unless
  --upstream is given, and asks guardd-linux to admit a listed name's
  addresses before it answers. A name a session may not ask is refused, or,
  where guardd-linux says the network layer is told or observing, relayed and
  told. --network says which for a guardd-linux too old to say: on, which
  refuses, unless told is given. It says each refused name, each name let
  through that would have been refused once, and nothing of any other.";

pub const DEFAULT_DAEMON_SOCKET: &str = "/run/guard/dns.sock";

pub enum Parsed {
    Run(Options),
    Help,
}

pub fn parse_args<I: IntoIterator<Item = std::ffi::OsString>>(args: I) -> Result<Parsed, String> {
    let mut o = Options { daemon: DEFAULT_DAEMON_SOCKET.to_owned(), upstream: None, told: false };
    let mut it = args.into_iter().map(|a| a.into_string().map_err(|_| "an argument that is not UTF-8".to_owned()));
    while let Some(a) = it.next() {
        let a = a?;
        match a.as_str() {
            "--help" | "-h" => return Ok(Parsed::Help),
            "--daemon-socket" => {
                let v = it.next().ok_or("--daemon-socket needs a path")??;
                if !v.starts_with('/') {
                    return Err(format!("--daemon-socket {v:?} is not an absolute path"));
                }
                o.daemon = v;
            }
            "--upstream" => {
                let v = it.next().ok_or("--upstream needs an address and port")??;
                o.upstream = Some(v.parse().map_err(|_| format!("--upstream {v:?} is not an address and port"))?);
            }
            "--network" => {
                o.told = match it.next().ok_or("--network needs told or on")??.as_str() {
                    "told" => true,
                    "on" => false,
                    v => return Err(format!("--network {v:?} is neither told nor on")),
                };
            }
            _ => return Err(format!("unknown argument {a:?}")),
        }
    }
    Ok(Parsed::Run(o))
}

/// The first nameserver `/etc/resolv.conf`'s text names, on port 53.
pub fn first_nameserver(text: &str) -> Option<std::net::SocketAddr> {
    text.lines().find_map(|l| {
        let mut w = l.split_whitespace();
        (w.next() == Some("nameserver")).then(|| w.next()).flatten().and_then(|a| a.parse::<std::net::IpAddr>().ok()).map(|a| std::net::SocketAddr::new(a, 53))
    })
}

fn main() {
    let o = match parse_args(std::env::args_os().skip(1)) {
        Ok(Parsed::Run(o)) => o,
        Ok(Parsed::Help) => {
            println!("{USAGE}");
            return;
        }
        Err(e) => {
            model::stderr_line!("guard-dns: {e}\n\n{USAGE}");
            std::process::exit(2);
        }
    };
    std::process::exit(run(o));
}

#[cfg(target_os = "linux")]
fn run(o: Options) -> i32 {
    serve::run(o)
}

#[cfg(not(target_os = "linux"))]
fn run(_: Options) -> i32 {
    model::stderr_line!("guard-dns runs on Linux only");
    2
}

/// What the forwarder does with a question for `name` at `port`:
/// `policy::net::asked`; `told` where the table does not say whether a
/// refusal is let through.
pub fn choose(table: &dns_wire::Table, port: u16, name: &str, told: bool) -> Option<policy::net::Asked> {
    let p = table.profile_of(port)?;
    Some(policy::net::asked(&p, &table.lists_of(name), table.lets_through(port, told)))
}

/// Each port's questions answered at once, at most, the TCP clients' share
/// of them, and a TCP connection's whole life: one profile's sessions cannot
/// take another's, nor a port's TCP clients its datagrams; a slot is given back
/// when its question or its connection ends.
pub const PER_PORT: usize = 64;
pub const TCP_PER_PORT: usize = 32;
pub const TCP_LIFE: std::time::Duration = std::time::Duration::from_secs(10);


/// One TCP connection's questions, each after its two bytes of length,
/// answered by `answer`, for at most `life`: each read and each write
/// bounded by what is left of it, so a client that never reads its answers,
/// or trickles its questions, holds its connection, and its slot, no longer
/// than its life. The answer itself is not: a question read just before the
/// life ends waits for its answer, an upstream's within its own bound of a few
/// seconds.
pub fn converse(c: &mut std::net::TcpStream, life: std::time::Duration, answer: &dyn Fn(&[u8]) -> Option<Vec<u8>>) {
    use std::io::{Read, Write};
    let start = std::time::Instant::now();
    let left = || life.checked_sub(start.elapsed()).filter(|d| !d.is_zero());
    // `buf` filled, each read bounded by what is left of the life, not each
    // given it whole.
    let fill = |c: &mut std::net::TcpStream, buf: &mut [u8]| -> bool {
        let mut got = 0;
        while got < buf.len() {
            let Some(l) = left() else { return false };
            if c.set_read_timeout(Some(l)).is_err() {
                return false;
            }
            match c.read(&mut buf[got..]) {
                Ok(0) | Err(_) => return false,
                Ok(n) => got += n,
            }
        }
        true
    };
    loop {
        let mut len = [0u8; 2];
        if !fill(c, &mut len) {
            return;
        }
        let mut q = vec![0u8; usize::from(u16::from_be_bytes(len))];
        if !fill(c, &mut q) {
            return;
        }
        let Some(r) = answer(&q) else { return };
        let whole = [&(r.len() as u16).to_be_bytes()[..], &r].concat();
        let mut sent = 0;
        while sent < whole.len() {
            let Some(l) = left() else { return };
            if c.set_write_timeout(Some(l)).is_err() {
                return;
            }
            match c.write(&whole[sent..]) {
                Ok(0) | Err(_) => return,
                Ok(n) => sent += n,
            }
        }
    }
}

/// The questions answered at once at each port, and the TCP connections.
pub struct Pools {
    ports: Vec<(u16, std::sync::Arc<std::sync::atomic::AtomicUsize>, std::sync::Arc<std::sync::atomic::AtomicUsize>)>,
}

/// A slot taken, given back when dropped.
pub struct Slot(Vec<std::sync::Arc<std::sync::atomic::AtomicUsize>>);

impl Drop for Slot {
    fn drop(&mut self) {
        for c in &self.0 {
            c.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
    }
}

impl Pools {
    pub fn new(ports: &[u16]) -> Pools {
        Pools { ports: ports.iter().map(|p| (*p, std::sync::Arc::default(), std::sync::Arc::default())).collect() }
    }

    /// A slot at `port`, a TCP connection's where `tcp`; none past the
    /// port's bound or its TCP share, or for a port it does not hold.
    pub fn take(&self, port: u16, tcp: bool) -> Option<Slot> {
        use std::sync::atomic::Ordering;
        let (_, all, conns) = self.ports.iter().find(|(p, ..)| *p == port)?;
        let mut held = Vec::new();
        for (c, bound) in [(all, PER_PORT)].into_iter().chain(tcp.then_some((conns, TCP_PER_PORT))) {
            if c.fetch_add(1, Ordering::AcqRel) >= bound {
                c.fetch_sub(1, Ordering::AcqRel);
                drop(Slot(held));
                return None;
            }
            held.push(std::sync::Arc::clone(c));
        }
        Some(Slot(held))
    }
}

/// An answer's addresses grouped by their time to live, for an admission
/// each, the most an admission carries apiece.
pub fn by_ttl(addrs: &[(std::net::IpAddr, u32)]) -> Vec<(u32, Vec<std::net::IpAddr>)> {
    let mut out: Vec<(u32, Vec<std::net::IpAddr>)> = Vec::new();
    for (a, ttl) in addrs {
        match out.iter_mut().find(|(t, v)| t == ttl && v.len() < dns_wire::ADDRESSES_MAX) {
            Some((_, v)) => {
                if !v.contains(a) {
                    v.push(*a);
                }
            }
            None => out.push((*ttl, vec![*a])),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use policy::net::{Asked, Dns, List, Lists};

    /// Each port's questions bounded apart, so one profile's sessions cannot
    /// take another's; TCP clients a share of a port's alone, so its datagrams
    /// still pass; a slot given back when its question ends (a TCP connection's
    /// whole life is `converse`'s).
    #[test]
    fn each_ports_questions_are_bounded_apart() {
        let pools = Pools::new(&[890, 891]);
        let held: Vec<Slot> = (0..TCP_PER_PORT).map(|_| pools.take(890, true).expect("a TCP slot")).collect();
        assert!(pools.take(890, true).is_none(), "the port's TCP share held");
        assert!(pools.take(890, false).is_some(), "its datagrams still pass");
        assert!(pools.take(891, true).is_some(), "another port's untouched");
        drop(held);
        assert!(pools.take(890, true).is_some(), "given back");
        let udp: Vec<Slot> = (0..PER_PORT).filter_map(|_| pools.take(891, false)).collect();
        assert_eq!(udp.len(), PER_PORT);
        assert!(pools.take(891, false).is_none(), "a port's own bound");
        assert!(pools.take(892, false).is_none(), "a port the table does not hold");
    }

    /// Each read bounded by what is left of the life, not each `recv` given it
    /// whole, so a client that trickles its question a byte at a time holds its
    /// slot no longer than its life.
    #[test]
    fn a_client_that_trickles_its_question_holds_its_connection_no_longer_than_its_life() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let at = l.local_addr().unwrap();
        let (done, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().expect("the client");
            converse(&mut c, std::time::Duration::from_secs(1), &|_| Some(vec![0u8; 12]));
            let _ = done.send(());
        });
        let mut client = std::net::TcpStream::connect(at).expect("connected");
        std::io::Write::write_all(&mut client, &[0x03, 0xe8]).unwrap();
        let start = std::time::Instant::now();
        let mut ended_at = None;
        while start.elapsed() < std::time::Duration::from_secs(5) {
            if std::io::Write::write_all(&mut client, &[0]).is_err() {
                break;
            }
            if ended.recv_timeout(std::time::Duration::from_millis(200)).is_ok() {
                ended_at = Some(start.elapsed());
                break;
            }
        }
        assert!(ended_at.is_some_and(|t| t < std::time::Duration::from_secs(3)), "the connection outlived its life: {ended_at:?}");
    }

    /// A TCP connection's life bounds its writes too, each by what is left of
    /// it, so a client that sends questions and never reads their answers holds
    /// its slot no longer than its life.
    #[test]
    fn a_client_that_never_reads_holds_its_connection_no_longer_than_its_life() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let at = l.local_addr().unwrap();
        let (done, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().expect("the client");
            converse(&mut c, std::time::Duration::from_secs(1), &|_| Some(vec![0u8; 60_000]));
            let _ = done.send(());
        });
        let mut client = std::net::TcpStream::connect(at).expect("connected");
        client.set_write_timeout(Some(std::time::Duration::from_secs(1))).unwrap();
        let question = [&[0u8, 12][..], &[0u8; 12]].concat();
        for _ in 0..64 {
            if std::io::Write::write_all(&mut client, &question).is_err() {
                break;
            }
        }
        assert!(ended.recv_timeout(std::time::Duration::from_secs(5)).is_ok(), "the connection outlived its life");
        drop(client);
    }

    #[test]
    fn the_arguments_and_the_resolver_are_read() {
        let Ok(Parsed::Run(o)) = parse_args(Vec::<std::ffi::OsString>::new()) else { panic!("no arguments") };
        assert_eq!(o, Options { daemon: DEFAULT_DAEMON_SOCKET.into(), upstream: None, told: false }, "refusing unless told otherwise");
        for (v, told) in [("told", true), ("on", false)] {
            let Ok(Parsed::Run(o)) = parse_args(["--network", v].map(std::ffi::OsString::from)) else { panic!("{v}") };
            assert_eq!(o.told, told);
        }
        assert!(parse_args(["--network", "off"].map(std::ffi::OsString::from)).is_err());
        assert!(parse_args(["--network"].map(std::ffi::OsString::from)).is_err());
        let Ok(Parsed::Run(o)) = parse_args(["--upstream", "127.0.0.53:53", "--daemon-socket", "/run/x.sock"].map(std::ffi::OsString::from)) else { panic!() };
        assert_eq!((o.daemon.as_str(), o.upstream), ("/run/x.sock", Some("127.0.0.53:53".parse().unwrap())));
        assert!(parse_args(["--daemon-socket", "x"].map(std::ffi::OsString::from)).is_err());
        assert!(parse_args(["--upstream", "x"].map(std::ffi::OsString::from)).is_err());
        assert_eq!(first_nameserver("# a comment\nnameserver 127.0.0.53\noptions edns0\n"), Some("127.0.0.53:53".parse().unwrap()));
        assert_eq!(first_nameserver("search x\n"), None);
    }

    /// The choice at each port: its lists' names admitted for the list, any
    /// other relayed where any may be asked, else refused; a port the table
    /// does not hold answers nothing.
    #[test]
    fn each_port_chooses_by_its_profile() {
        let t = dns_wire::Table {
            ports: vec![
                (890, Dns::Lists, Lists::of(&[List::Npm]), dns_wire::Refusals::Made),
                (891, Dns::Any, Lists::of(&[List::Anthropic, List::Npm]), dns_wire::Refusals::Unsaid),
            ],
            lists: vec![(List::Npm, vec!["registry.guard.test".into()]), (List::Anthropic, vec!["api.anthropic.com".into()])],
        };
        assert_eq!(choose(&t, 890, "registry.guard.test", false), Some(Asked::Admit(List::Npm)));
        assert_eq!(choose(&t, 890, "exfil.guard.test", false), Some(Asked::Refuse));
        assert_eq!(choose(&t, 890, "api.anthropic.com", false), Some(Asked::Refuse), "a list the port is not given");
        assert_eq!(choose(&t, 891, "api.anthropic.com", false), Some(Asked::Admit(List::Anthropic)));
        assert_eq!(choose(&t, 891, "exfil.guard.test", false), Some(Asked::Relay));
        assert_eq!(choose(&t, 892, "registry.guard.test", false), None);
        let a: Vec<(std::net::IpAddr, u32)> = vec![("203.0.113.10".parse().unwrap(), 60), ("203.0.113.11".parse().unwrap(), 60), ("2001:db8::10".parse().unwrap(), 30), ("203.0.113.10".parse().unwrap(), 60)];
        assert_eq!(by_ttl(&a), vec![(60, vec![a[0].0, a[1].0]), (30, vec![a[2].0])]);
    }
}
