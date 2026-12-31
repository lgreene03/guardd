//! How much a session's TCP connections send (R-023). The program on a
//! connection (`net.rs`, `note`) keeps whose it is and where it goes, by its
//! socket's cookie; the programs at its end (`net.rs`, `closed`) write that
//! with the bytes the kernel counted to a ring buffer of its own, so that no
//! number of connections takes the room of a refusal's record. One fixed
//! layout, little-endian but for the port and the address, which are in the
//! network's order:
//!
//! | Offset | Size | What |
//! |---|---|---|
//! | 0 | 4 | The process that made the connection |
//! | 4 | 4 | The lists of its session's that held the address then, as `policy::net::Lists` keeps them |
//! | 8 | 8 | The process's start after boot, in nanoseconds |
//! | 16 | 8 | Its session's cgroup, 0 for one a window holds |
//! | 24 | 16 | The address, in IPv6's form |
//! | 40 | 2 | The port, and six bytes of nothing |
//! | 48 | 8 | The bytes sent, those sent again not among them |

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};
use std::ops::Bound;
use std::time::Instant;

use model::{AgentTag, EventKind, Mode, ProcessToken, Record, Target};
use policy::net::{Amount, Amounts, Class, Held, LISTS, Lists, Pot, Switches};

pub const PID: usize = 0;
pub const LISTS_AT: usize = 4;
pub const START: usize = 8;
pub const CGID: usize = 16;
pub const ADDR: usize = 24;
pub const PORT: usize = 40;
/// What is kept of a connection while it is open.
pub const NOTE: usize = 48;
pub const BYTES: usize = 48;
pub const SIZE: usize = 56;

/// The most connections of sessions noted at once.
pub const NOTED: u32 = 16_384;
/// The ring buffer's data, a power of two and a whole number of pages: room
/// for 4,096 records, which the end of a connection makes one of.
pub const RING_SIZE: u32 = 256 * 1024;

/// What a process sent to one place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sent {
    pub from: From,
    pub bytes: u64,
}

/// The process, and the place.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct From {
    pub cgid: u64,
    pub pid: u32,
    /// The process's start after boot, in nanoseconds.
    pub start: u64,
    pub addr: IpAddr,
    pub port: u16,
    pub lists: u32,
}

/// Read one record; one not whole is refused.
pub fn parse(b: &[u8]) -> Result<Sent, String> {
    let Some(b) = b.get(..SIZE) else { return Err(format!("a record of what a connection sent, of {} bytes and not {SIZE}", b.len())) };
    let u32_at = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
    let u64_at = |at: usize| u64::from(u32_at(at)) | (u64::from(u32_at(at + 4)) << 32);
    let mut a = [0u8; 16];
    a.copy_from_slice(&b[ADDR..ADDR + 16]);
    Ok(Sent {
        from: From {
            cgid: u64_at(CGID),
            pid: u32_at(PID),
            start: u64_at(START),
            addr: Ipv6Addr::from(a).to_canonical(),
            port: u16::from_be_bytes([b[PORT], b[PORT + 1]]),
            lists: u32_at(LISTS_AT),
        },
        bytes: u64_at(BYTES),
    })
}

impl From {
    /// The lists of its session's that held the address.
    pub fn on(&self) -> Lists {
        Lists(self.lists)
    }
}

/// The most places and processes whose bytes wait for the worker at once.
pub const WAITING: usize = 4_096;

/// What was read and waits for the worker, what one process sent to one place
/// added up.
#[derive(Default)]
pub struct Waiting {
    sent: BTreeMap<From, u64>,
    /// The last taken, after which the next is, so each comes in its turn.
    last: Option<From>,
}

impl Waiting {
    /// Add `s`: false where there is no room for it.
    pub fn add(&mut self, s: Sent) -> bool {
        if self.sent.len() >= WAITING && !self.sent.contains_key(&s.from) {
            return false;
        }
        let n = self.sent.entry(s.from).or_insert(0);
        *n = n.saturating_add(s.bytes);
        true
    }

    pub fn take(&mut self, most: usize) -> Vec<Sent> {
        let after = self.last.map_or(Bound::Unbounded, Bound::Excluded);
        let mut turn: Vec<From> = self.sent.range((after, Bound::Unbounded)).map(|(f, _)| *f).take(most).collect();
        if let Some(last) = self.last {
            turn.extend(self.sent.range(..=last).map(|(f, _)| *f).take(most - turn.len()));
        }
        self.last = turn.last().copied().or(self.last);
        turn.into_iter().filter_map(|from| self.sent.remove(&from).map(|bytes| Sent { from, bytes })).collect()
    }

    pub fn len(&self) -> usize {
        self.sent.len()
    }
}

/// Which count of a session held as `held` what was sent goes to: None where
/// it is counted nowhere, or where the layer tells the session of no place it
/// reaches. `names` are the place's, as sessions' lookups gave them. `own` says
/// whether the agent's own program sent it, asked only where that matters,
/// since it may read `/proc`.
pub fn pot(f: &From, held: Held, switches: &Switches, names: Option<&str>, own: impl FnOnce() -> bool) -> Option<Pot> {
    if policy::net::judge(&held.profile(switches), Class::Other, false) == policy::net::Verdict::Untold {
        return None;
    }
    let on = LISTS.into_iter().find(|l| f.on().has(*l)).or_else(|| names?.split(", ").find_map(policy::net::published_to));
    match policy::net::pot(held, false, on, Some(f.addr)) {
        Some(Pot::Place | Pot::Near) => policy::net::pot(held, own(), on, Some(f.addr)),
        p => p,
    }
}

/// Whether the program that sent it is the agent's own: the session's first,
/// or one lineage says is, by the token `now` of a process that still runs; and
/// of one that has ended, by what lineage had of the program it ran last,
/// `ended`. Where neither is known, the session's first process by its number,
/// whatever it ran last.
pub fn own(f: &From, root: ProcessToken, now: Option<ProcessToken>, lineage: impl FnOnce(ProcessToken) -> bool, ended: impl FnOnce() -> Option<bool>) -> bool {
    match now {
        Some(t) => t.key == root.key || lineage(t),
        None => ended().unwrap_or(f.pid == root.key.pid),
    }
}

/// A place in words, with the names a session's lookups gave it.
pub fn place(f: &From, named: Option<&str>) -> String {
    let at = super::tell::net_text(Some(f.addr), f.port, super::progs::SOCK_STREAM as u16, super::net::IPPROTO_TCP as u16);
    match named {
        Some(n) => format!("{at} ({n})"),
        None => at,
    }
}

/// The lines of an amount, the full one and the plain one.
pub fn lines(amount: Amount, place: &str, pid: u32, exe: &str, tag: &AgentTag) -> (String, String) {
    let v = |s: &str| crate::telling::visible(s.as_bytes());
    let rule = policy::net::RULE;
    (
        format!("told of what pid {pid} ({}), in a session started by {} ({}), sent to {}, under {rule}: {}", v(exe), tag.kind.describe(), v(&tag.session), v(place), amount.words()),
        format!("told of what a session sent under {rule}: {}", amount.words()),
    )
}

/// Who sent it, as its record names them.
pub struct Who {
    pub pid: u32,
    pub token: ProcessToken,
    pub parent: Option<ProcessToken>,
    pub exe: String,
    pub tag: AgentTag,
}

/// The decision log's record of an amount: told, in every mode.
pub fn record(run: &str, seq: u64, mode: Mode, who: Who, place: String, amount: Amount) -> Record {
    let asked = crate::decide::Asked {
        event: EventKind::NotifySent,
        pid: who.pid,
        token: who.token,
        parent: who.parent,
        exe: who.exe,
        target: Target::Socket { path: place, alias_of: None },
        tag: Some(who.tag),
        decision: policy::Decision { would: model::Verdict::Log, rule: Some(policy::net::RULE), reason: "a session sent more than its work explains" },
        latency_us: 0,
    };
    let mut r = crate::decide::record(run, seq, mode, asked);
    r.args = amount.args();
    r
}

/// What the daemon knows of who sent something and where, each asked for only
/// where it is needed.
pub trait Ask {
    /// The session the connection was made in; None where it cannot be told.
    fn session(&mut self) -> Option<AgentTag>;
    fn held(&mut self, tag: &AgentTag) -> Held;
    fn own(&mut self, tag: &AgentTag) -> bool;
    /// The place's names, as sessions' lookups gave them.
    fn names(&mut self) -> Option<String>;
    /// Every session with a process now.
    fn running(&mut self) -> HashSet<String>;
    fn who(&mut self, tag: AgentTag) -> Who;
}

/// An amount to tell, by whom and of which place.
pub struct Telling {
    pub amount: Amount,
    pub who: Who,
    pub place: String,
}

/// The bytes each session's connections sent, and what is told of them.
#[derive(Default)]
pub struct Counts {
    amounts: Amounts,
    kept: Option<Instant>,
}

/// How often the counts of sessions that have ended are looked for.
const KEEP_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

impl Counts {
    /// Add `s` to its session's count: what is to be told of it, if anything
    /// is, and whether bytes were lost to a count by it: its own, whose session
    /// cannot be told, or those of a session let go for want of room.
    pub fn sent(&mut self, s: &Sent, switches: &Switches, now: Instant, ask: &mut dyn Ask) -> (Option<Telling>, bool) {
        // The strict stand-in names no one session: its count would add up several's.
        let Some(tag) = ask.session().filter(|t| t.session != control::tripwire::UNKNOWN_SESSION) else { return (None, true) };
        let (held, names) = (ask.held(&tag), ask.names());
        let Some(pot) = pot(&s.from, held, switches, names.as_deref(), || ask.own(&tag)) else { return (None, false) };
        self.amounts.make_room(&tag.session, || ask.running());
        let let_go = self.amounts.let_go;
        let amount = self.amounts.add(&tag.session, pot, Some(s.from.addr), s.bytes, now);
        let told = amount.map(|amount| Telling { amount, who: ask.who(tag), place: place(&s.from, names.as_deref()) });
        (told, self.amounts.let_go > let_go)
    }

    /// Let go the counts of sessions that `runs` says have ended.
    pub fn keep(&mut self, now: Instant, runs: impl Fn(&str) -> bool) {
        if self.kept.is_none_or(|t| now.saturating_duration_since(t) >= KEEP_EVERY) {
            self.kept = Some(now);
            self.amounts.keep(now, runs);
        }
    }
}

/// How long a note is left after its process is seen to have ended: what the
/// process sent may still be on its way, and is counted when that is over.
const LEFT_FOR: std::time::Duration = std::time::Duration::from_secs(120);

/// The notes the programs at a connection's end left, where the kernel skipped
/// a run of one: taken away once their process has ended, so that they do not
/// fill the room for others'. One whose process still runs is left, as a
/// connection of its may be open.
#[derive(Default)]
pub struct Leftovers {
    /// When notes whose process had ended were last looked for, and those.
    seen: Option<(Instant, HashSet<u64>)>,
    /// The runs the kernel had skipped when they were, and at the last pass.
    looked: u64,
    skips: u64,
}

impl Leftovers {
    /// The cookies of the notes to take away now, those of processes that had
    /// ended [`LEFT_FOR`] ago too, `skips` being the runs the kernel has
    /// skipped in all. `notes`, each a cookie with its
    /// process and its start, are read, and `runs` asked of each, only after a
    /// skipped run and once more when the time is up.
    pub fn pass(&mut self, now: Instant, skips: u64, notes: impl FnOnce() -> Vec<(u64, u32, u64)>, runs: impl Fn(u32, u64) -> bool) -> Vec<u64> {
        self.skips = self.skips.max(skips);
        match &self.seen {
            Some((at, _)) if now.saturating_duration_since(*at) < LEFT_FOR => return Vec::new(),
            None if self.skips == self.looked => return Vec::new(),
            _ => {}
        }
        let again = self.skips > std::mem::replace(&mut self.looked, self.skips);
        let (_, before) = self.seen.take().unwrap_or((now, HashSet::new()));
        let ended = notes().into_iter().filter(|(_, pid, start)| !runs(*pid, *start)).map(|(cookie, _, _)| cookie);
        let (gone, left): (HashSet<u64>, HashSet<u64>) = ended.partition(|c| before.contains(c));
        self.seen = (again && !left.is_empty()).then_some((now, left));
        gone.into_iter().collect()
    }
}

/// A note's process and its start.
pub fn noted(b: &[u8]) -> Option<(u32, u64)> {
    Some((u32::from_le_bytes(b.get(PID..PID + 4)?.try_into().ok()?), u64::from_le_bytes(b.get(START..START + 8)?.try_into().ok()?)))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::time::Duration;

    use model::AgentKind;
    use policy::net::{CODE_SENDS, List, OWN_SENDS, PLACE_SENDS, Switch};

    use super::*;

    fn token(pid: u32, start: u64) -> ProcessToken {
        ProcessToken::for_test(pid, start as u32)
    }

    fn tag(kind: AgentKind, session: &str) -> AgentTag {
        AgentTag { kind, session: session.into(), root_token: token(700, 5), outer: None }
    }

    fn from(to: &str, lists: &[List]) -> From {
        From { cgid: 0x51, pid: 701, start: 9_000_000, addr: to.parse().unwrap(), port: 443, lists: Lists::of(lists).0 }
    }

    /// A record read as the program writes it, its address as IPv4's where it
    /// is one; and one cut short refused.
    #[test]
    fn a_record_is_read_whole_or_not_at_all() {
        let mut b = [0u8; SIZE];
        b[PID..PID + 4].copy_from_slice(&701u32.to_le_bytes());
        b[LISTS_AT..LISTS_AT + 4].copy_from_slice(&Lists::of(&[List::Npm]).0.to_le_bytes());
        b[START..START + 8].copy_from_slice(&9_000_000u64.to_le_bytes());
        b[CGID..CGID + 8].copy_from_slice(&0x51u64.to_le_bytes());
        b[BYTES..BYTES + 8].copy_from_slice(&(5u64 << 32).to_le_bytes());
        b[PORT..PORT + 2].copy_from_slice(&443u16.to_be_bytes());
        for (to, octets) in [("203.0.113.9", "::ffff:203.0.113.9"), ("2001:db8::9", "2001:db8::9")] {
            b[ADDR..ADDR + 16].copy_from_slice(&octets.parse::<Ipv6Addr>().unwrap().octets());
            assert_eq!(parse(&b), Ok(Sent { from: from(to, &[List::Npm]), bytes: 5 << 32 }));
        }
        assert!(parse(&b[..SIZE - 1]).is_err() && parse(&[]).is_err());
    }

    /// What one process sent to one place is one entry, however many
    /// connections it took; what waits is bounded, a place already there still
    /// added to; and it is taken a batch at a time.
    #[test]
    fn what_waits_is_added_up_and_bounded() {
        let mut w = Waiting::default();
        let at = |n: u32, bytes| Sent { from: From { pid: n, ..from("203.0.113.9", &[]) }, bytes };
        assert!(w.add(at(1, 5)) && w.add(at(1, u64::MAX)));
        assert_eq!((w.take(9), w.len()), (vec![at(1, u64::MAX)], 0));
        for n in 0..WAITING as u32 {
            assert!(w.add(at(n, 1)));
        }
        assert!(!w.add(at(WAITING as u32, 1)) && w.add(at(0, 1)));
        // Each in its turn, whatever has come since: none waits for ever behind
        // one that keeps sending.
        assert_eq!((w.len(), w.take(2)), (WAITING, vec![at(2, 1), at(3, 1)]));
        assert!(w.add(at(2, 1)) && w.add(at(WAITING as u32, 1)));
        assert_eq!(w.take(2), [at(4, 1), at(5, 1)]);
        assert_eq!(w.take(WAITING).iter().map(|s| s.from.pid).skip(WAITING - 6).collect::<Vec<_>>(), [WAITING as u32, 0, 1, 2]);
        assert_eq!((w.len(), w.take(9)), (0, Vec::new()));
    }

    /// Whose count it goes to: a script's by what it sends anywhere, its
    /// registry too; an agent's command's by the place; the agent's own program
    /// apart, asked of only where that matters; its provider, a remote login
    /// and a session the layer tells nothing of, none.
    #[test]
    fn each_place_goes_to_its_count() {
        let on = Switches::default();
        let asked = Cell::new(0);
        let of = |kind, f: &From, own: bool, s: &Switches| {
            let held = crate::outside::reads::net_held(&tag(kind, "700.5"), &|_| false, &|_| true);
            pot(f, held, s, (f.port == 8443).then_some("cdn.example, upload.pypi.org"), || {
                asked.set(asked.get() + 1);
                own
            })
        };
        let (web, near) = (from("203.0.113.9", &[]), from("192.168.1.20", &[]));
        let (registry, provider) = (from("203.0.113.9", &[List::Npm]), from("203.0.113.9", &[List::Anthropic]));
        use AgentKind::{ClaudeCode, InstallScript, Remote};
        assert_eq!([&web, &registry, &near].map(|f| of(InstallScript, f, true, &on)), [Some(Pot::Code); 3]);
        assert_eq!([&provider, &registry].map(|f| of(ClaudeCode, f, true, &on)), [None, Some(Pot::Registry)]);
        assert_eq!(of(Remote, &web, false, &on), None);
        // Where a package is sent to, by any name the place has.
        let upload = From { port: 8443, ..web };
        assert_eq!([ClaudeCode, InstallScript].map(|k| of(k, &upload, true, &on)), [Some(Pot::Registry), Some(Pot::Code)]);
        assert_eq!(asked.get(), 0);
        assert_eq!([&web, &near].map(|f| of(ClaudeCode, f, false, &on)), [Some(Pot::Place), Some(Pot::Near)]);
        assert_eq!([&web, &near].map(|f| of(ClaudeCode, f, true, &on)), [Some(Pot::Own); 2]);
        assert_eq!(asked.get(), 4);
        let off = Switches { network: Switch::Off, ..on };
        assert_eq!([ClaudeCode, InstallScript].map(|k| of(k, &web, false, &off)), [None; 2]);
    }

    /// The agent's own program is the session's first, or one lineage says is;
    /// a process that has its number now and is another is neither, nor is one
    /// that ended running another program in its place.
    #[test]
    fn the_agents_own_program_is_known_by_more_than_its_number() {
        let root = token(701, 5);
        let f = from("203.0.113.9", &[]);
        let runs = || panic!("runs");
        assert!(own(&f, root, Some(root), |_| false, runs));
        assert!(!own(&f, root, Some(token(701, 6)), |_| false, runs));
        assert!(own(&f, root, Some(token(702, 1)), |t| t == token(702, 1), runs));
        let ended = |root, was| own(&f, root, None, |_| panic!("ended"), || was);
        assert_eq!([Some(true), Some(false), None].map(|was| ended(root, was)), [true, false, true]);
        assert_eq!([Some(true), Some(false), None].map(|was| ended(token(700, 5), was)), [true, false, false]);
    }

    /// An amount past its limit is told in every mode as let through, with
    /// whose count it is and the bytes, the place and its name, in the record,
    /// the block and both lines; the plain line names neither place nor
    /// program.
    #[test]
    fn an_amounts_record_and_lines_give_it_and_its_place() {
        let mut c = Counts::default();
        let now = Instant::now();
        let s = |bytes| Sent { from: from("203.0.113.9", &[]), bytes };
        let mut ask = Asked { tag: Some(tag(AgentKind::ClaudeCode, "700.5")), named: Some("files.example"), ..Asked::default() };
        assert!(matches!(c.sent(&s(PLACE_SENDS), &Switches::default(), now, &mut ask), (None, false)));
        assert_eq!(ask.named_who, 0, "asked only to tell");
        let (told, lost) = c.sent(&s(1), &Switches::default(), now, &mut ask);
        let Telling { amount, place: at, who } = told.expect("past its limit");
        assert_eq!((amount, lost, who.tag.session.as_str()), (Amount { pot: Pot::Place, bytes: PLACE_SENDS + 1 }, false, "700.5"));
        assert_eq!((at.as_str(), place(&s(1).from, None).as_str()), ("tcp:203.0.113.9:443 (files.example)", "tcp:203.0.113.9:443"));
        let tag = tag(AgentKind::ClaudeCode, "700.5");
        let (full, plain) = lines(amount, &at, 701, "/usr/bin/curl", &tag);
        assert_eq!(full, format!("told of what pid 701 (/usr/bin/curl), in a session started by Claude Code (700.5), sent to {at}, under R-023: {}", amount.words()));
        assert!(plain.ends_with(&amount.words()) && !plain.contains("203.0.113.9") && !plain.contains("curl"), "{plain}");
        for mode in [Mode::Enforce, Mode::Observe] {
            let who = Who { pid: 701, token: token(701, 9), parent: None, exe: "/usr/bin/curl".into(), tag: tag.clone() };
            let r = record("run-1", 7, mode, who, at.clone(), amount);
            assert_eq!(r.validate(), Ok(()));
            assert_eq!((r.event, r.rule.as_deref(), r.would, r.sent, r.seq), (EventKind::NotifySent, Some(policy::net::RULE), model::Verdict::Log, model::Answer::Allow, 7));
            assert_eq!(r.args, ["place".to_owned(), (PLACE_SENDS + 1).to_string()]);
            let b = crate::feed::block_shaped(&r, crate::feed::Users { auid: 1000, euid: 1000 }, None, 7, false).expect("a block");
            assert_eq!((b.outcome, b.event.as_str(), b.rule.as_str(), b.what.as_str(), b.file.as_str()), (control::protocol::Outcome::Told, policy::net::SENT, policy::net::RULE, policy::net::NETWORK.what, at.as_str()));
            assert_eq!(b.detail.as_deref().and_then(Amount::read), Some(amount));
        }
    }

    /// Who sent something, as a test has it.
    #[derive(Default)]
    struct Asked {
        tag: Option<AgentTag>,
        named: Option<&'static str>,
        own: bool,
        running: Vec<String>,
        named_who: u32,
    }

    impl Ask for Asked {
        fn session(&mut self) -> Option<AgentTag> {
            self.tag.clone()
        }
        fn held(&mut self, tag: &AgentTag) -> Held {
            crate::outside::reads::net_held(tag, &|_| false, &|_| true)
        }
        fn own(&mut self, _: &AgentTag) -> bool {
            self.own
        }
        fn names(&mut self) -> Option<String> {
            self.named.map(str::to_owned)
        }
        fn running(&mut self) -> HashSet<String> {
            self.running.iter().cloned().collect()
        }
        fn who(&mut self, tag: AgentTag) -> Who {
            self.named_who += 1;
            Who { pid: 701, token: token(701, 9), parent: None, exe: "/usr/bin/curl".into(), tag }
        }
    }

    /// What was sent is added to the count of the session it was made in, by
    /// whose program and where; a session that cannot be told, and the stand-in
    /// for one, is counted as lost and never as another's; and the counts of
    /// one let go for want of room are a loss only where it still runs.
    #[test]
    fn what_was_sent_goes_to_its_sessions_count_or_is_lost() {
        let on = Switches::default();
        let now = Instant::now();
        let s = |bytes| Sent { from: from("203.0.113.9", &[]), bytes };
        let agent = |session: &str| Asked { tag: Some(tag(AgentKind::ClaudeCode, session)), ..Asked::default() };
        let mut c = Counts::default();
        for mut ask in [Asked::default(), agent(control::tripwire::UNKNOWN_SESSION)] {
            assert!(matches!(c.sent(&s(u64::MAX), &on, now, &mut ask), (None, true)));
        }
        let mut told = |ask: &mut Asked, bytes| {
            let (t, lost) = c.sent(&s(bytes), &on, now, ask);
            (t.map(|t| (t.amount.pot, t.place)), lost)
        };
        assert_eq!(told(&mut agent("1.1"), PLACE_SENDS), (None, false));
        assert_eq!(told(&mut agent("2.1"), 1), (None, false), "another's");
        assert_eq!(told(&mut Asked { own: true, ..agent("1.1") }, OWN_SENDS), (None, false), "its own program's apart");
        assert_eq!(told(&mut agent("1.1"), 1), (Some((Pot::Place, "tcp:203.0.113.9:443".into())), false));
        let mut upload = Asked { named: Some("upload.pypi.org"), ..agent("3.1") };
        assert_eq!(told(&mut upload, policy::net::REGISTRY_SENDS), (None, false));
        assert_eq!(told(&mut upload, 1), (Some((Pot::Registry, "tcp:203.0.113.9:443 (upload.pypi.org)".into())), false));
        assert_eq!(told(&mut Asked { tag: Some(tag(AgentKind::Remote, "4.1")), ..Asked::default() }, u64::MAX), (None, false));
        let running: Vec<String> = (0..policy::net::COUNTED_SESSIONS).map(|n| format!("{n}.9")).collect();
        for r in &running {
            assert_eq!(told(&mut Asked { running: running.clone(), ..agent(r) }, 1), (None, false), "{r}: only the ended let go");
        }
        assert_eq!(told(&mut Asked { running, ..agent("5.1") }, 1), (None, true), "a running session's let go");
    }

    /// What is sent to a package host is told at the bounds of any other public
    /// place, though the account was told of the host already; and what tells
    /// it asks nothing of how often a place is told.
    #[test]
    fn what_goes_to_a_place_told_less_often_is_counted_and_told() {
        let mut places = policy::often::Told::default();
        let mut c = Counts::default();
        for (session, reached) in [("1.1", true), ("1.2", false)] {
            let github = policy::often::Often::Account(vec![policy::often::Place::Host("github.com")]);
            assert_eq!(crate::outside::tell::net_told(&github, || Some(501), &mut places, 1), reached);
            let mut told = |bytes| {
                let mut ask = Asked { tag: Some(tag(AgentKind::ClaudeCode, session)), named: Some("github.com"), ..Asked::default() };
                c.sent(&Sent { from: from("203.0.113.9", &[]), bytes }, &Switches::default(), Instant::now(), &mut ask).0.map(|t| (t.amount, t.place))
            };
            assert_eq!(told(PLACE_SENDS), None);
            for (more, bytes) in [(1, PLACE_SENDS + 1), (PLACE_SENDS * 9, PLACE_SENDS * 10 + 1)] {
                assert_eq!(told(more), Some((Amount { pot: Pot::Place, bytes }, "tcp:203.0.113.9:443 (github.com)".into())), "{session}");
            }
        }
        let run = include_str!("run.rs");
        let tells = &run[run.find("    pub fn sent(&mut self, ").unwrap()..run.find("    pub fn keep_amounts(").unwrap()];
        assert!(["net_told", "net_often", "limiter", "self.told"].iter().all(|w| !tells.contains(w)), "{tells}");
        assert_eq!(tells.matches("to_feed(").count(), 1);
        assert!(run.contains("let names = naming.get(&self.from.addr);\n        (!names.is_empty()).then(|| names.join(\", \"))"), "a place no lookup gave is named by its address alone");
    }

    /// The counts of a session that has ended go, looked for now and then, and
    /// a running one's stay.
    #[test]
    fn an_ended_sessions_counts_go() {
        let mut c = Counts::default();
        let now = Instant::now();
        let told = |c: &mut Counts, session, bytes, at| {
            let s = Sent { from: from("203.0.113.9", &[]), bytes };
            c.sent(&s, &Switches::default(), at, &mut Asked { tag: Some(tag(AgentKind::InstallScript, session)), ..Asked::default() }).0.is_some()
        };
        for session in ["ended", "running"] {
            assert!(!told(&mut c, session, CODE_SENDS, now));
        }
        let later = now + Duration::from_secs(3600);
        c.keep(later, |s| s == "running");
        assert!(!told(&mut c, "ended", 1, later) && told(&mut c, "running", 1, later));
    }

    /// A note a skipped run left goes once its process has been gone for two
    /// minutes; a running process's stays, as does one whose process ended
    /// meanwhile; and with no run skipped nothing is read.
    #[test]
    fn a_note_left_behind_goes_some_time_after_its_process() {
        let mut l = Leftovers::default();
        let now = Instant::now();
        let at = |s| now + Duration::from_secs(s);
        let notes = || vec![(1, 10, 5), (2, 20, 5), (3, 30, 5)];
        let runs = |ended: &'static [u32]| move |pid, start| start == 5 && !ended.contains(&pid);
        assert!(l.pass(now, 0, || panic!("nothing skipped"), runs(&[])).is_empty());
        assert!(l.pass(now, 3, notes, runs(&[10])).is_empty(), "what it sent may be on its way");
        assert!(l.pass(at(119), 3, || panic!("too soon"), runs(&[])).is_empty());
        assert_eq!(l.pass(at(120), 3, notes, runs(&[10, 20])), [1]);
        assert!(l.pass(at(500), 3, || panic!("done"), runs(&[])).is_empty());
        // Another run skipped meanwhile: looked for again.
        assert!(l.pass(at(600), 4, notes, runs(&[10])).is_empty());
        assert!(l.pass(at(660), 5, || panic!("too soon"), runs(&[])).is_empty());
        assert_eq!(l.pass(at(720), 5, notes, runs(&[10, 20])), [1]);
        assert_eq!(l.pass(at(840), 5, notes, runs(&[20])), [2]);
        assert!(l.pass(at(999), 5, || panic!("done"), runs(&[])).is_empty());
        let mut b = [0u8; NOTE];
        b[PID..PID + 4].copy_from_slice(&701u32.to_le_bytes());
        b[START..START + 8].copy_from_slice(&9u64.to_le_bytes());
        assert_eq!((noted(&b), noted(&b[..START])), (Some((701, 9)), None));
    }
}
