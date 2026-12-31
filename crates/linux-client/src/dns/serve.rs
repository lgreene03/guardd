//! The forwarder at work, on Linux: its table from `guardd-linux`, its
//! sockets on loopback, a thread for each question, bounded, and its word
//! to the daemon that it answers.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::answer::{ADMIT_WAIT, Answers, Around};
use super::dns_wire::{self, Table};
use super::msg;
use super::{Options, Pools};

/// How long the machine's resolver has to answer.
const UPSTREAM_WAIT: Duration = Duration::from_secs(4);
const DATAGRAM: usize = 4096;

fn say(s: &str) {
    model::stderr_line!("guard-dns: {s}");
}

/// The table from the daemon, on a connection kept open for the forwarder's
/// word that it answers.
fn hello(daemon: &str) -> std::io::Result<(UnixStream, Table)> {
    let mut s = UnixStream::connect(daemon)?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.write_all(b"HELLO\n")?;
    let mut r = BufReader::new(s.try_clone()?);
    let mut text = String::new();
    loop {
        let mut line = String::new();
        if r.read_line(&mut line)? == 0 || text.len() > 64 * dns_wire::LINE_MAX {
            return Err(std::io::Error::other("the daemon's table ended early"));
        }
        text.push_str(&line);
        if line == "END\n" {
            break;
        }
    }
    let t = dns_wire::parse_table(&text).map_err(std::io::Error::other)?;
    s.set_read_timeout(None)?;
    Ok((s, t))
}

/// One line to the daemon, on a connection of its own, and its answer
/// where `wait` is given.
fn tell(daemon: &str, line: &str, wait: Option<Duration>) -> std::io::Result<String> {
    let mut s = UnixStream::connect(daemon)?;
    s.set_write_timeout(Some(ADMIT_WAIT))?;
    s.write_all(line.as_bytes())?;
    let Some(w) = wait else { return Ok(String::new()) };
    s.set_read_timeout(Some(w))?;
    let mut answer = String::new();
    BufReader::new(s).take(64).read_line(&mut answer)?;
    Ok(answer.trim_end().to_owned())
}

/// Two bytes from the kernel's random source, for an identifier the
/// session's query did not choose.
fn random_id() -> u16 {
    let mut b = [0u8; 2];
    // SAFETY: fills the two bytes it is given.
    let n = unsafe { libc::getrandom(b.as_mut_ptr().cast(), 2, 0) };
    if n == 2 { u16::from_ne_bytes(b) } else { (std::process::id() as u16) ^ 0x5a5a }
}

/// The resolver's answer to `query`, whose question is `q`, over UDP, and
/// over TCP where that was cut short; the client's identifier put back.
fn upstream(query: &[u8], q: &msg::Question, to: SocketAddr) -> Option<Vec<u8>> {
    let id = random_id();
    let asked = msg::with_id(query, id);
    let any: SocketAddr = if to.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
    let u = UdpSocket::bind(any).ok()?;
    u.connect(to).ok()?;
    u.set_read_timeout(Some(UPSTREAM_WAIT)).ok()?;
    u.send(&asked).ok()?;
    let mut buf = vec![0u8; DATAGRAM];
    let answer = loop {
        let n = u.recv(&mut buf).ok()?;
        let a = &buf[..n];
        if msg::id_of(a) == Some(id) && msg::answers_question(a, q) {
            break a.to_vec();
        }
    };
    let answer = if msg::truncated(&answer) {
        let mut t = TcpStream::connect_timeout(&to, UPSTREAM_WAIT).ok()?;
        t.set_read_timeout(Some(UPSTREAM_WAIT)).ok()?;
        t.write_all(&(asked.len() as u16).to_be_bytes()).ok()?;
        t.write_all(&asked).ok()?;
        let mut len = [0u8; 2];
        t.read_exact(&mut len).ok()?;
        let mut a = vec![0u8; usize::from(u16::from_be_bytes(len))];
        t.read_exact(&mut a).ok()?;
        if msg::id_of(&a) != Some(id) || !msg::answers_question(&a, q) {
            return None;
        }
        a
    } else {
        answer
    };
    Some(msg::with_id(&answer, q.id))
}

/// The resolver, the daemon and the log as they are.
struct Machine {
    daemon: String,
    to: SocketAddr,
}

impl Around for Machine {
    fn upstream(&self, query: &[u8], q: &msg::Question) -> Option<Vec<u8>> {
        upstream(query, q, self.to)
    }
    fn tell(&self, line: &str, wait: Option<Duration>) -> std::io::Result<String> {
        tell(&self.daemon, line, wait)
    }
    fn say(&self, s: &str) {
        say(s);
    }
}

fn serve_udp(sock: UdpSocket, port: u16, by: Arc<Answers>, m: Arc<Machine>, n: Arc<Pools>) {
    let sock = Arc::new(sock);
    let mut buf = vec![0u8; DATAGRAM];
    loop {
        let Ok((len, from)) = sock.recv_from(&mut buf) else { continue };
        let Some(slot) = n.take(port, false) else { continue };
        let (query, sock, by, m) = (buf[..len].to_vec(), Arc::clone(&sock), Arc::clone(&by), Arc::clone(&m));
        let _ = std::thread::Builder::new().name("guard-dns-udp".into()).spawn(move || {
            let _slot = slot;
            if let Some(r) = by.answer(&query, port, &*m) {
                let _ = sock.send_to(&r, from);
            }
        });
    }
}

fn serve_tcp(l: TcpListener, port: u16, by: Arc<Answers>, m: Arc<Machine>, n: Arc<Pools>) {
    for c in l.incoming() {
        let Ok(mut c) = c else { continue };
        let Some(slot) = n.take(port, true) else { continue };
        let (by, m) = (Arc::clone(&by), Arc::clone(&m));
        let _ = std::thread::Builder::new().name("guard-dns-tcp".into()).spawn(move || {
            let _slot = slot;
            // The connection's whole life bounded, each read and each write
            // by what is left of it.
            super::converse(&mut c, super::TCP_LIFE, &|q| by.answer(q, port, &*m));
        });
    }
}

pub fn run(o: Options) -> i32 {
    let to = o.upstream.or_else(|| std::fs::read_to_string("/etc/resolv.conf").ok().as_deref().and_then(super::first_nameserver)).unwrap_or_else(|| "127.0.0.53:53".parse().expect("an address"));
    let (mut keep, table) = loop {
        match hello(&o.daemon) {
            Ok(t) => break t,
            Err(e) => {
                say(&format!("cannot have the table from guardd-linux at {}: {e}; asking again in a second", o.daemon));
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    };
    let by = Arc::new(Answers::new(table, o.told));
    let table = &by.table;
    let m = Arc::new(Machine { daemon: o.daemon.clone(), to });
    let n = Arc::new(Pools::new(&table.ports.iter().map(|(p, ..)| *p).collect::<Vec<u16>>()));
    let mut bound = Vec::new();
    for (port, ..) in &table.ports {
        for ip in [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)] {
            let at = SocketAddr::new(ip, *port);
            match (UdpSocket::bind(at), TcpListener::bind(at)) {
                (Ok(u), Ok(t)) => {
                    let (b1, m1, n1) = (Arc::clone(&by), Arc::clone(&m), Arc::clone(&n));
                    let p = *port;
                    let _ = std::thread::Builder::new().name("guard-dns-udp-port".into()).spawn(move || serve_udp(u, p, b1, m1, n1));
                    let (b2, m2, n2) = (Arc::clone(&by), Arc::clone(&m), Arc::clone(&n));
                    let _ = std::thread::Builder::new().name("guard-dns-tcp-port".into()).spawn(move || serve_tcp(t, p, b2, m2, n2));
                    bound.push(at.to_string());
                }
                (u, t) => {
                    let e = u.err().or(t.err()).map(|e| e.to_string()).unwrap_or_default();
                    if ip.is_ipv4() {
                        say(&format!("cannot listen on {at}: {e}"));
                        return 1;
                    }
                    say(&format!("cannot listen on {at}, so a session's lookups by IPv6 are not answered: {e}"));
                }
            }
        }
    }
    say(&format!("answering on {} for guardd-linux at {}, relaying to {to}", bound.join(", "), o.daemon));
    // The word that it answers, each second, on the connection the table
    // came on; the daemon holds the forwarder down from the moment it ends.
    // A daemon started again with another table: this forwarder ends, for
    // its unit to start it again with the new one.
    loop {
        std::thread::sleep(Duration::from_secs(1));
        by.held_back(Instant::now(), &*m);
        if keep.write_all(b"ALIVE\n").is_ok() {
            continue;
        }
        match hello(&o.daemon) {
            Ok((s, t)) if t == *table => keep = s,
            Ok(_) => {
                say("guardd-linux gave another table; ending, for the unit to start the forwarder again");
                return 1;
            }
            Err(_) => {}
        }
    }
}
