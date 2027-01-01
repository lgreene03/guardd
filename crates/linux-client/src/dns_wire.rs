//! What `guard-dns`, Guard's forwarder of names, and `guardd-linux` say to
//! each other on the daemon's socket: lines of ASCII, each ended by a
//! newline, each at most [`LINE_MAX`] bytes.
//!
//! - `HELLO`, from the forwarder at its start, answered by the table: a
//!   `PORT port names lists [refusals]` line for each of its ports, the
//!   names `lists` or `any`, the lists a bit each, and what is done with a
//!   name the port may not ask ([`Refusals`]); a `LIST name host...` line
//!   for each list; and `END`. The connection then stays open, the forwarder saying
//!   `ALIVE` each second, and the daemon holds the forwarder up while it
//!   does.
//! - `ADMIT list ttl address...`, the addresses of an answer to a question
//!   on `list`, answered `OK` once the daemon has admitted them, `FULL`
//!   where the admitted map had no room for one, or `NO`.
//! - `NAME name address...`, an answer's addresses for the daemon to name
//!   told destinations by, never admitted; no answer, but the daemon closes
//!   the connection once it has the name, and the forwarder waits for that.
//! - `REFUSED port name`, a question refused at `port`; no answer.
//! - `TOLD port name`, one let through at `port` that would have been
//!   refused; no answer.
//!
//! The two may be of different versions while an upgrade is under way or
//! after one cut short. A forwarder from before [`Refusals`] reads a port's
//! first three words alone, so a port whose refusals are let through is
//! written `any`, which that forwarder relays, and one whose refusals are
//! made `lists`, which it refuses. A daemon from before writes `lists` for
//! both, and the forwarder goes by its own `--network`, refusing without it.

use std::net::IpAddr;
use std::time::Instant;

use policy::net::{Dns, List, Lists};

pub const LINE_MAX: usize = 4096;
/// The most addresses one line carries; an answer with more gives the
/// rest no admission.
pub const ADDRESSES_MAX: usize = 64;

/// What is done with a name a port may not ask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusals {
    /// The table does not say: any name may be asked, or the daemon is from
    /// before it said.
    Unsaid,
    /// Answered `REFUSED` and relayed nowhere: `--network on`.
    Made,
    /// Relayed and told: `--network told`, and observe mode.
    LetThrough,
}

/// The table the forwarder answers by: each port's names, lists and
/// refusals, and each list's hosts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Table {
    pub ports: Vec<(u16, Dns, Lists, Refusals)>,
    pub lists: Vec<(List, Vec<String>)>,
}

impl Table {
    /// The lists `name` is on.
    pub fn lists_of(&self, name: &str) -> Vec<List> {
        let n = policy::net::canonical(name);
        self.lists.iter().filter(|(_, hosts)| hosts.contains(&n)).map(|(l, _)| *l).collect()
    }

    /// The profile a port answers for: its lists and names, every verdict
    /// but the names the forwarder's to ignore.
    pub fn profile_of(&self, port: u16) -> Option<policy::net::Profile> {
        let (_, dns, lists, _) = *self.ports.iter().find(|(p, ..)| *p == port)?;
        Some(policy::net::Profile { lists, dns, ..policy::net::Profile::OPEN })
    }

    /// Whether a name `port` may not ask is let through and told; `unsaid`
    /// where the table does not say.
    pub fn lets_through(&self, port: u16, unsaid: bool) -> bool {
        match self.ports.iter().find(|(p, ..)| *p == port) {
            Some((.., Refusals::LetThrough)) => true,
            Some((.., Refusals::Unsaid)) => unsaid,
            Some((.., Refusals::Made)) | None => false,
        }
    }
}

/// Whether `name` is a host's name as the lists and these lines carry it:
/// letters, digits, hyphens, underscores and dots, so that no line can carry
/// another.
pub fn is_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 253 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

/// The table's lines, `END` last.
pub fn table_lines(t: &Table) -> String {
    let mut out = String::new();
    for (port, dns, lists, refusals) in &t.ports {
        let (names, word) = match (dns, refusals) {
            (Dns::Any, _) => ("any", ""),
            (_, Refusals::LetThrough) => ("any", " told"),
            (_, Refusals::Made) => ("lists", " refused"),
            (_, Refusals::Unsaid) => ("lists", ""),
        };
        out.push_str(&format!("PORT {port} {names} {}{word}\n", lists.0));
    }
    for (l, hosts) in &t.lists {
        let hosts: Vec<&str> = hosts.iter().map(String::as_str).filter(|h| is_name(h)).collect();
        out.push_str(&format!("LIST {} {}\n", l.name(), hosts.join(" ")).replace(" \n", "\n"));
    }
    out.push_str("END\n");
    out
}

/// The table from its lines, `END` last; refused, with why, for a line not
/// of its form.
pub fn parse_table(text: &str) -> Result<Table, String> {
    let mut t = Table::default();
    for line in text.lines() {
        let mut w = line.split(' ');
        match w.next() {
            Some("PORT") => {
                let port = w.next().and_then(|p| p.parse::<u16>().ok()).ok_or_else(|| format!("a port line with no port: {line:?}"))?;
                let names = w.next();
                let lists = w.next().and_then(|m| m.parse::<u32>().ok()).ok_or_else(|| format!("a port line with no lists: {line:?}"))?;
                let (dns, refusals) = match (names, w.next()) {
                    (Some("any"), None) => (Dns::Any, Refusals::Unsaid),
                    (Some("any"), Some("told")) => (Dns::Lists, Refusals::LetThrough),
                    (Some("lists"), None) => (Dns::Lists, Refusals::Unsaid),
                    (Some("lists"), Some("refused")) => (Dns::Lists, Refusals::Made),
                    _ => return Err(format!("a port line whose names or refusals are none known: {line:?}")),
                };
                t.ports.push((port, dns, Lists(lists), refusals));
            }
            Some("LIST") => {
                let l = w.next().and_then(List::from_name).ok_or_else(|| format!("a list line naming no list: {line:?}"))?;
                let hosts: Vec<String> = w.filter(|h| !h.is_empty()).map(policy::net::canonical).collect();
                if hosts.iter().any(|h| !is_name(h)) {
                    return Err(format!("a list line with a host that is no name: {line:?}"));
                }
                t.lists.push((l, hosts));
            }
            Some("END") => return Ok(t),
            _ => return Err(format!("a line the table does not hold: {line:?}")),
        }
    }
    Err("the table ended before its END".into())
}

/// What the forwarder asks or says, after `HELLO`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Said {
    Hello,
    Alive,
    Admit { list: List, ttl: u32, addresses: Vec<IpAddr> },
    Name { name: String, addresses: Vec<IpAddr> },
    Refused { port: u16, name: String },
    Told { port: u16, name: String },
}

/// An admission's line.
pub fn admit_line(list: List, ttl: u32, addresses: &[IpAddr]) -> String {
    let a: Vec<String> = addresses.iter().take(ADDRESSES_MAX).map(IpAddr::to_string).collect();
    format!("ADMIT {} {ttl} {}\n", list.name(), a.join(" "))
}

/// A naming's line.
pub fn name_line(name: &str, addresses: &[IpAddr]) -> Option<String> {
    let n = policy::net::canonical(name);
    if !is_name(&n) {
        return None;
    }
    let a: Vec<String> = addresses.iter().take(ADDRESSES_MAX).map(IpAddr::to_string).collect();
    Some(format!("NAME {n} {}\n", a.join(" ")))
}

/// A refusal's line; none for a name the line cannot carry, whose refusal
/// is said without it.
pub fn refused_line(port: u16, name: &str) -> String {
    format!("REFUSED {port} {}\n", said_name(name))
}

/// The line of a name let through that would have been refused.
pub fn told_line(port: u16, name: &str) -> String {
    format!("TOLD {port} {}\n", said_name(name))
}

/// `name` as a line or the log carries it, or words in place of one no
/// line can.
pub fn said_name(name: &str) -> String {
    let n = policy::net::canonical(name);
    if is_name(&n) { n } else { "(a_name_not_in_a_host's_form)".to_owned() }
}

/// The names told, each once at its port, the last [`TOLD_MAX`] kept.
#[derive(Debug, Default)]
pub struct ToldNames {
    seen: std::collections::HashSet<(u16, String)>,
    order: std::collections::VecDeque<(u16, String)>,
}

pub const TOLD_MAX: usize = 4_096;

impl ToldNames {
    pub fn has(&self, port: u16, name: &str) -> bool {
        self.seen.contains(&(port, name.to_owned()))
    }

    /// Whether `name` is new at `port`, kept from now.
    pub fn first(&mut self, port: u16, name: &str) -> bool {
        let k = (port, name.to_owned());
        if !self.seen.insert(k.clone()) {
            return false;
        }
        self.order.push_back(k);
        if self.order.len() > TOLD_MAX
            && let Some(old) = self.order.pop_front()
        {
            self.seen.remove(&old);
        }
        true
    }
}

/// The most names `guardd-linux` says at a port in a minute, refused and let
/// through each apart, the rest counted, so that a session asking names as fast
/// as it can does not fill its log.
pub const NAMES_PER_MINUTE: u32 = 6;

/// The same for the forwarder's own journal, which has room for a name that
/// a session hides behind six others.
pub const JOURNAL_NAMES_PER_MINUTE: u32 = 60;

/// What a log has said of names refused or let through: a refused one each
/// time and one let through once at its port, both at so many a minute; a
/// name held back is told when next asked.
#[derive(Debug)]
pub struct NamesSaid {
    per_minute: u32,
    /// By port and whether let through: the minute's start, the names said
    /// in it and those held back.
    by: std::collections::HashMap<(u16, bool), (Instant, u32, u64)>,
    told: ToldNames,
}

impl NamesSaid {
    pub fn new(per_minute: u32) -> NamesSaid {
        NamesSaid { per_minute, by: std::collections::HashMap::new(), told: ToldNames::default() }
    }

    /// Whether `name` at `port`, let through where `told`, is said at `now`,
    /// and, where a minute is over in which names were held back, how many.
    pub fn name(&mut self, port: u16, name: &str, told: bool, now: Instant) -> (bool, Option<u64>) {
        if told && self.told.has(port, name) {
            return (false, None);
        }
        let e = self.by.entry((port, told)).or_insert((now, 0, 0));
        let mut held = None;
        if now.saturating_duration_since(e.0) >= MINUTE {
            held = (e.2 > 0).then_some(e.2);
            *e = (now, 0, 0);
        }
        if e.1 >= self.per_minute {
            e.2 += 1;
            return (false, held);
        }
        e.1 += 1;
        if told {
            self.told.first(port, name);
        }
        (true, held)
    }

    /// Each port whose minute is over at `now` with names held back in it,
    /// whether they were let through, and how many: said once, though no
    /// later name comes.
    pub fn due(&mut self, now: Instant) -> Vec<(u16, bool, u64)> {
        let mut out = Vec::new();
        self.by.retain(|&(port, told), &mut (began, _, held)| {
            let over = now.saturating_duration_since(began) >= MINUTE;
            if over && held > 0 {
                out.push((port, told, held));
            }
            !over
        });
        out.sort_unstable();
        out
    }
}

const MINUTE: std::time::Duration = std::time::Duration::from_secs(60);

/// One line from the forwarder, its newline gone; refused, with why, for
/// one not of a form above.
pub fn parse(line: &str) -> Result<Said, String> {
    if line.len() > LINE_MAX {
        return Err("a line past its bound".into());
    }
    let mut w = line.split(' ');
    let addrs = |w: std::str::Split<'_, char>| -> Result<Vec<IpAddr>, String> {
        let v: Result<Vec<IpAddr>, _> = w.filter(|a| !a.is_empty()).map(str::parse).collect();
        let v = v.map_err(|_| format!("an address that is none: {line:?}"))?;
        if v.len() > ADDRESSES_MAX { Err("more addresses than a line carries".into()) } else { Ok(v) }
    };
    match w.next() {
        Some("HELLO") if line == "HELLO" => Ok(Said::Hello),
        Some("ALIVE") if line == "ALIVE" => Ok(Said::Alive),
        Some("ADMIT") => {
            let list = w.next().and_then(List::from_name).ok_or_else(|| format!("an admission naming no list: {line:?}"))?;
            let ttl = w.next().and_then(|t| t.parse::<u32>().ok()).ok_or_else(|| format!("an admission with no time to live: {line:?}"))?;
            Ok(Said::Admit { list, ttl, addresses: addrs(w)? })
        }
        Some("NAME") => {
            let name = w.next().filter(|n| is_name(n)).ok_or_else(|| format!("a naming with no name: {line:?}"))?.to_owned();
            Ok(Said::Name { name, addresses: addrs(w)? })
        }
        Some(what @ ("REFUSED" | "TOLD")) => {
            let port = w.next().and_then(|p| p.parse::<u16>().ok()).ok_or_else(|| format!("a refusal with no port: {line:?}"))?;
            let name = w.next().unwrap_or_default().to_owned();
            if w.next().is_some() || name.len() > 253 {
                return Err(format!("a refusal of more than one name, or of one too long: {line:?}"));
            }
            Ok(if what == "TOLD" { Said::Told { port, name } } else { Said::Refused { port, name } })
        }
        _ => Err(format!("a line the daemon does not hear: {line:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table round trips, each port's names and lists and each list's
    /// hosts, and a host that is no name is not carried.
    #[test]
    fn the_table_reads_back_as_written() {
        let t = Table {
            ports: vec![
                (890, Dns::Lists, Lists::of(&[List::Npm]), Refusals::Made),
                (891, Dns::Any, Lists::of(&[List::Anthropic, List::Npm]), Refusals::Unsaid),
                (893, Dns::Lists, Lists::of(&[List::Pypi]), Refusals::LetThrough),
                (894, Dns::Lists, Lists::NONE, Refusals::Unsaid),
            ],
            lists: vec![(List::Npm, vec!["registry.npmjs.org".into(), "registry.guard.test".into()]), (List::Crates, vec![])],
        };
        let text = table_lines(&t);
        assert!(text.ends_with("END\n"));
        assert_eq!(parse_table(&text), Ok(t.clone()));
        assert_eq!(t.lists_of("Registry.Guard.Test."), vec![List::Npm]);
        assert_eq!(t.lists_of("exfil.guard.test"), Vec::<List>::new());
        assert_eq!(t.profile_of(891).map(|p| (p.dns, p.lists)), Some((Dns::Any, Lists::of(&[List::Anthropic, List::Npm]))));
        assert_eq!(t.profile_of(892), None);
        assert!(parse_table("PORT 890 lists 2\n").is_err(), "no END");
        for bad in ["some 2", "any 2 refused", "lists 2 told", "lists 2 maybe"] {
            assert!(parse_table(&format!("PORT 890 {bad}\nEND\n")).is_err(), "{bad}");
        }
        assert!(parse_table("LIST npm bad\nhost\nEND\n").is_err());
        let odd = Table { ports: vec![], lists: vec![(List::Npm, vec!["a b".into(), "ok.test".into()])] };
        assert_eq!(parse_table(&table_lines(&odd)).unwrap().lists, vec![(List::Npm, vec!["ok.test".to_owned()])]);
    }

    /// A forwarder from before the refusals were said reads a port line's
    /// first three words, and one with `lists` it refuses: so it refuses
    /// where the layer is on and relays where it is told. A daemon from
    /// before says neither, and the forwarder goes by its own setting.
    #[test]
    fn a_port_line_is_read_by_a_forwarder_from_before_and_from_a_daemon_from_before() {
        let written = |r| table_lines(&Table { ports: vec![(890, Dns::Lists, Lists(2), r)], lists: vec![] });
        let old = |text: &str| {
            let w: Vec<&str> = text.lines().next().unwrap().split(' ').take(4).collect();
            w[2] == "lists"
        };
        assert!(old(&written(Refusals::Made)), "on: refused");
        assert!(!old(&written(Refusals::LetThrough)), "told: relayed");
        for unsaid in [false, true] {
            let through = |text: &str| parse_table(text).unwrap().lets_through(890, unsaid);
            assert!(!through(&written(Refusals::Made)), "on, whatever the forwarder was started with");
            assert!(through(&written(Refusals::LetThrough)), "told, whatever the forwarder was started with");
            assert_eq!(through("PORT 890 lists 2\nEND\n"), unsaid, "a daemon from before");
        }
        assert!(!Table::default().lets_through(890, true), "a port the table does not hold");
    }

    /// Names are held to six a minute at each port, those let through and those
    /// refused apart, the rest counted; and the count is given once the minute
    /// is over, with a later name or without one, once.
    #[test]
    fn names_are_said_at_a_rate_and_those_held_back_counted() {
        let t = Instant::now();
        let secs = |n| t + std::time::Duration::from_secs(n);
        for told in [false, true] {
            let mut s = NamesSaid::new(NAMES_PER_MINUTE);
            for i in 0..NAMES_PER_MINUTE {
                assert_eq!(s.name(890, &format!("n{i}.test"), told, t), (true, None));
            }
            for i in 0..100 {
                assert_eq!(s.name(890, &format!("m{i}.test"), told, t), (false, None), "past its rate");
            }
            assert_eq!(s.name(891, "a.test", told, t), (true, None), "another port's own");
            assert_eq!(s.name(890, "a.test", !told, t), (true, None), "the other kind's own");
            assert!(s.due(secs(59)).is_empty(), "the minute not over");
            assert_eq!(s.due(secs(60)), [(890, told, 100)], "with no later name");
            assert!(s.due(secs(200)).is_empty(), "once");
            for i in 0..=NAMES_PER_MINUTE {
                s.name(890, &format!("p{i}.test"), told, secs(200));
            }
            assert_eq!(s.name(890, "late.test", told, secs(261)), (true, Some(1)), "with one");
            assert!(s.due(secs(300)).is_empty());
        }
        let mut s = NamesSaid::new(NAMES_PER_MINUTE);
        assert!(s.name(890, "a.test", true, t).0 && !s.name(890, "a.test", true, secs(100)).0, "told once");
        assert!(s.name(890, "a.test", false, t).0 && s.name(890, "a.test", false, t).0, "refused each time");
    }

    /// A name is told once at its port, and the names kept are bounded, the
    /// oldest forgotten.
    #[test]
    fn a_name_is_told_once_and_the_names_kept_are_bounded() {
        let mut t = ToldNames::default();
        assert!(!t.has(890, "a.test") && t.first(890, "a.test"));
        assert!(t.has(890, "a.test") && !t.first(890, "a.test"));
        assert!(t.first(891, "a.test"), "another port's own");
        for what in ["TOLD", "REFUSED"] {
            assert!(parse(&format!("{what} 890 {}", "a".repeat(253))).is_ok());
            assert!(parse(&format!("{what} 890 {}", "a".repeat(254))).is_err(), "longer than a name may be");
        }
        for i in 0..TOLD_MAX {
            assert!(t.first(890, &format!("n{i}.test")));
        }
        assert_eq!((t.seen.len(), t.order.len()), (TOLD_MAX, TOLD_MAX));
        assert!(t.first(890, "a.test"), "the oldest forgotten");
    }

    /// Each line the forwarder sends reads back as sent; a line of another
    /// form, past its bound, or carrying a second line's words is refused.
    #[test]
    fn each_line_reads_back_and_nothing_else_is_heard() {
        let a: Vec<IpAddr> = vec!["203.0.113.10".parse().unwrap(), "2001:db8::10".parse().unwrap()];
        assert_eq!(parse(admit_line(List::Npm, 60, &a).trim_end()), Ok(Said::Admit { list: List::Npm, ttl: 60, addresses: a.clone() }));
        assert_eq!(parse(name_line("Exfil.Guard.Test.", &a).unwrap().trim_end()), Ok(Said::Name { name: "exfil.guard.test".into(), addresses: a.clone() }));
        assert_eq!(name_line("bad name", &a), None);
        assert_eq!(parse(refused_line(890, "exfil.guard.test").trim_end()), Ok(Said::Refused { port: 890, name: "exfil.guard.test".into() }));
        assert_eq!(parse(refused_line(890, "x y\nADMIT npm 1 1.2.3.4").trim_end()), Ok(Said::Refused { port: 890, name: "(a_name_not_in_a_host's_form)".into() }));
        assert_eq!(parse(told_line(890, "Exfil.Guard.Test.").trim_end()), Ok(Said::Told { port: 890, name: "exfil.guard.test".into() }));
        assert_eq!(parse("HELLO"), Ok(Said::Hello));
        assert_eq!(parse("ALIVE"), Ok(Said::Alive));
        for bad in ["HELLO there", "ADMIT pip 60 1.2.3.4", "ADMIT npm x 1.2.3.4", "ADMIT npm 60 nowhere", "NAME bad;name 1.2.3.4", "REFUSED x y", "REFUSED 890 a b", "TOLD x y", "TOLD 890 a b", "DROP"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        let many: Vec<IpAddr> = (0..ADDRESSES_MAX as u32 + 5).map(|i| IpAddr::V4(std::net::Ipv4Addr::from(0xcb00_7100 + i))).collect();
        assert!(parse(admit_line(List::Npm, 60, &many).trim_end()).is_ok(), "an admission keeps to its bound");
        assert!(parse(&"x".repeat(LINE_MAX + 1)).is_err());
    }
}
