//! What each question at a port is answered, with the resolver, the daemon
//! and the log behind [`Around`], so that it is tested on every system.

use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::dns_wire::{self, NamesSaid, Table};
use super::{by_ttl, choose, msg};
use policy::net::{Asked, Dns};

/// How long the daemon has to admit an answer's addresses.
pub const ADMIT_WAIT: Duration = Duration::from_millis(500);

/// How long it has to take an answer's name, which it says by closing the
/// connection, so that a session connecting at once is told by that name.
/// The answer goes out either way.
pub const NAME_WAIT: Duration = Duration::from_millis(100);

/// What the forwarder reaches to answer.
pub trait Around {
    /// The machine's own resolver's answer to `query`, whose question is
    /// `q`, the client's identifier in it.
    fn upstream(&self, query: &[u8], q: &msg::Question) -> Option<Vec<u8>>;
    /// One line to the daemon, and its answer where `wait` is given.
    fn tell(&self, line: &str, wait: Option<Duration>) -> std::io::Result<String>;
    fn say(&self, s: &str);
}

/// What the forwarder answers by.
#[derive(Debug)]
pub struct Answers {
    pub table: Table,
    /// `--network told`, for a daemon that does not say ([`dns_wire::Refusals`]).
    pub told: bool,
    /// The names the forwarder's own log has said.
    pub said: Mutex<NamesSaid>,
}

impl Answers {
    pub fn new(table: Table, told: bool) -> Answers {
        Answers { table, told, said: Mutex::new(NamesSaid::new(dns_wire::JOURNAL_NAMES_PER_MINUTE)) }
    }

    /// One name in the forwarder's own log, at the rate it is held to.
    fn name(&self, port: u16, name: &str, told: bool, around: &impl Around) {
        let (say, held) = self.said.lock().unwrap_or_else(PoisonError::into_inner).name(port, name, told, Instant::now());
        if let Some(n) = held {
            around.say(&held_line(port, told, n));
        }
        if say && told {
            around.say(&format!("let through a lookup of {name} at port {port}, which --network on would refuse"));
        } else if say {
            around.say(&format!("refused a lookup of {name} at port {port}, relayed nowhere"));
        }
    }

    /// Says the names held back whose minute is over at `now`; asked each
    /// second.
    pub fn held_back(&self, now: Instant, around: &impl Around) {
        let due = self.said.lock().unwrap_or_else(PoisonError::into_inner).due(now);
        for (port, told, n) in due {
            around.say(&held_line(port, told, n));
        }
    }

    /// The answer to one question at `port`, or none to drop it.
    pub fn answer(&self, query: &[u8], port: u16, around: &impl Around) -> Option<Vec<u8>> {
        let q = msg::question(query)?;
        let failed = || Some(msg::reply(query, &q, msg::SERVFAIL));
        let asked = choose(&self.table, port, &q.name, self.told)?;
        match asked {
            Asked::Refuse => {
                self.name(port, &dns_wire::said_name(&q.name), false, around);
                let _ = around.tell(&dns_wire::refused_line(port, &q.name), None);
                Some(msg::reply(query, &q, msg::REFUSED))
            }
            Asked::Relay | Asked::Told => {
                if asked == Asked::Told {
                    self.name(port, &dns_wire::said_name(&q.name), true, around);
                    let _ = around.tell(&dns_wire::told_line(port, &q.name), None);
                }
                let Some(a) = around.upstream(query, &q) else { return failed() };
                let addrs: Vec<IpAddr> = msg::addresses(&a).into_iter().map(|(a, _)| a).collect();
                if let Some(line) = dns_wire::name_line(&q.name, &addrs).filter(|_| !addrs.is_empty()) {
                    let _ = around.tell(&line, Some(NAME_WAIT));
                }
                Some(a)
            }
            Asked::Admit(list) => {
                // Closed only where a connection to an address not admitted
                // would be refused.
                let closed = self.table.profile_of(port).is_some_and(|p| p.dns != Dns::Any) && !self.table.lets_through(port, self.told);
                let Some(a) = around.upstream(query, &q) else { return failed() };
                for (ttl, addrs) in by_ttl(&msg::addresses(&a)) {
                    let ok = around.tell(&dns_wire::admit_line(list, ttl, &addrs), Some(ADMIT_WAIT)).is_ok_and(|w| w == "OK");
                    if !ok {
                        around.say(&format!("an answer's addresses could not be admitted for the list {} in time", list.name()));
                        if closed {
                            return failed();
                        }
                    }
                }
                Some(a)
            }
        }
    }
}

fn held_line(port: u16, told: bool, n: u64) -> String {
    format!("{n} more lookups {} at port {port} in the last minute, not named", if told { "let through" } else { "refused" })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_wire::Refusals;
    use crate::msg::tests::{answer, query};
    use policy::net::{List, Lists};
    use std::cell::{Cell, RefCell};

    const SCRIPT: u16 = 890;
    const AGENT: u16 = 891;
    const LISTED: &str = "registry.guard.test";
    const OTHER: &str = "exfil.guard.test";

    /// A resolver that answers every name, and a daemon that keeps what it
    /// is told.
    struct World {
        admits: Cell<bool>,
        resolves: Cell<bool>,
        asked: RefCell<Vec<String>>,
        told: RefCell<Vec<String>>,
        named: RefCell<Vec<Option<Duration>>>,
        said: RefCell<Vec<String>>,
    }

    impl World {
        fn new() -> World {
            World { admits: Cell::new(true), resolves: Cell::new(true), asked: RefCell::default(), told: RefCell::default(), named: RefCell::default(), said: RefCell::default() }
        }
    }

    impl Around for World {
        fn upstream(&self, query: &[u8], q: &msg::Question) -> Option<Vec<u8>> {
            self.asked.borrow_mut().push(q.name.clone());
            let addr: IpAddr = if q.qtype == 28 { "2001:db8::66".parse().unwrap() } else { "203.0.113.66".parse().unwrap() };
            self.resolves.get().then(|| answer(query, None, &[(addr, 60)]))
        }
        fn tell(&self, line: &str, wait: Option<Duration>) -> std::io::Result<String> {
            self.told.borrow_mut().push(line.trim_end().to_owned());
            if line.starts_with("NAME ") {
                self.named.borrow_mut().push(wait);
            }
            Ok(if wait.is_some() && self.admits.get() { "OK" } else { "" }.to_owned())
        }
        fn say(&self, s: &str) {
            self.said.borrow_mut().push(s.to_owned());
        }
    }

    fn answers(refusals: Refusals, told: bool) -> Answers {
        let table = Table {
            ports: vec![(SCRIPT, Dns::Lists, Lists::of(&[List::Npm]), refusals), (AGENT, Dns::Any, Lists::of(&[List::Npm]), Refusals::Unsaid)],
            lists: vec![(List::Npm, vec![LISTED.into()])],
        };
        Answers::new(table, told)
    }

    fn rcode(r: &[u8]) -> u8 {
        r[3] & 0x0f
    }

    /// With the layer on, a script's lookup of a name off its lists is
    /// answered `REFUSED`, asked of no resolver and told as refused; so it
    /// is where the daemon does not say how the layer is set and the
    /// forwarder was not told either.
    #[test]
    fn a_name_off_the_lists_is_refused_with_the_layer_on() {
        for (refusals, told) in [(Refusals::Made, false), (Refusals::Made, true), (Refusals::Unsaid, false)] {
            let (a, w) = (answers(refusals, told), World::new());
            for qtype in [1, 28] {
                let r = a.answer(&query(7, OTHER, qtype), SCRIPT, &w).unwrap();
                assert_eq!((rcode(&r), msg::addresses(&r)), (msg::REFUSED, vec![]), "{refusals:?} {told}");
            }
            assert!(w.asked.borrow().is_empty(), "relayed nowhere");
            assert_eq!(*w.told.borrow(), [format!("REFUSED {SCRIPT} {OTHER}"), format!("REFUSED {SCRIPT} {OTHER}")]);
        }
    }

    /// Where refusals are let through, the same lookup is answered as the
    /// resolver answers it, by IPv4 and IPv6, told as one that would have
    /// been refused, its addresses named and none admitted; said once in the
    /// forwarder's log.
    #[test]
    fn a_name_off_the_lists_is_answered_and_told_where_refusals_are_let_through() {
        for (refusals, told) in [(Refusals::LetThrough, false), (Refusals::Unsaid, true)] {
            let (a, w) = (answers(refusals, told), World::new());
            for (qtype, addr) in [(1, "203.0.113.66"), (28, "2001:db8::66")] {
                let r = a.answer(&query(7, OTHER, qtype), SCRIPT, &w).unwrap();
                assert_eq!((rcode(&r), msg::id_of(&r)), (0, Some(7)));
                assert_eq!(msg::addresses(&r), [(addr.parse().unwrap(), 60)]);
            }
            assert_eq!(*w.told.borrow(), [
                format!("TOLD {SCRIPT} {OTHER}"),
                format!("NAME {OTHER} 203.0.113.66"),
                format!("TOLD {SCRIPT} {OTHER}"),
                format!("NAME {OTHER} 2001:db8::66"),
            ]);
            assert_eq!(w.said.borrow().len(), 1, "said once: {:?}", w.said.borrow());
        }
    }

    /// The daemon has a name before the session has its answer, and one that
    /// does not take it in time holds the answer back no longer.
    #[test]
    fn a_name_is_waited_for_and_the_answer_goes_out_without_it() {
        for (port, refusals) in [(AGENT, Refusals::Made), (SCRIPT, Refusals::LetThrough)] {
            let (a, w) = (answers(refusals, false), World::new());
            w.admits.set(false);
            let r = a.answer(&query(7, OTHER, 1), port, &w).unwrap();
            assert_eq!((rcode(&r), msg::addresses(&r).len()), (0, 1));
            assert_eq!(*w.named.borrow(), [Some(NAME_WAIT)]);
        }
    }

    /// The forwarder's own log is held to a rate at each port, refusing or
    /// letting through, every name still answered and given to the daemon;
    /// what was left out is counted once the minute is over, though no
    /// later name comes.
    #[test]
    fn the_forwarders_own_lines_are_held_to_a_rate_and_the_rest_counted() {
        for (refusals, what) in [(Refusals::Made, "refused"), (Refusals::LetThrough, "let through")] {
            let (a, w) = (answers(refusals, false), World::new());
            for i in 0..500 {
                assert!(a.answer(&query(7, &format!("n{i}.guard.test"), 1), SCRIPT, &w).is_some());
            }
            assert_eq!(w.said.borrow().len(), dns_wire::JOURNAL_NAMES_PER_MINUTE as usize);
            assert_eq!(w.told.borrow().iter().filter(|l| l.starts_with("TOLD") || l.starts_with("REFUSED")).count(), 500);
            a.held_back(Instant::now(), &w);
            assert_eq!(w.said.borrow().len(), dns_wire::JOURNAL_NAMES_PER_MINUTE as usize, "the minute not over");
            for _ in 0..2 {
                a.held_back(Instant::now() + Duration::from_secs(61), &w);
            }
            assert_eq!(w.said.borrow().len(), dns_wire::JOURNAL_NAMES_PER_MINUTE as usize + 1, "once");
            assert_eq!(w.said.borrow().last().unwrap(), &format!("440 more lookups {what} at port {SCRIPT} in the last minute, not named"));
        }
    }

    /// Six names a session makes up do not keep a seventh out of the
    /// forwarder's journal, though they fill the daemon's own minute.
    #[test]
    fn a_name_behind_six_others_is_in_the_journal() {
        let (a, w) = (answers(Refusals::Made, false), World::new());
        for name in ["d1.test", "d2.test", "d3.test", "d4.test", "d5.test", "d6.test", "exfil.guard.test"] {
            a.answer(&query(7, name, 1), SCRIPT, &w);
        }
        assert!(w.said.borrow().iter().any(|l| l.contains("exfil.guard.test")), "{:?}", w.said.borrow());
    }

    /// The Linux-only half answers by the daemon's table and the unit's own
    /// word, and says each second what was held back.
    #[test]
    fn the_answers_are_wired_to_the_table_and_the_units_word() {
        let serve = include_str!("serve.rs").split_whitespace().collect::<Vec<_>>().join(" ");
        for text in [
            "let by = Arc::new(Answers::new(table, o.told));",
            "std::thread::sleep(Duration::from_secs(1)); by.held_back(Instant::now(), &*m);",
            "if let Some(r) = by.answer(&query, port, &*m) { let _ = sock.send_to(&r, from); }",
            "&|q| by.answer(q, port, &*m)",
        ] {
            assert_eq!(serve.matches(text).count(), 1, "{text}");
        }
    }

    /// A name on the list is admitted and told to no one either way. One
    /// whose addresses could not be admitted fails with the layer on, where
    /// the connection would be refused, and is answered where that
    /// connection is let through, and for an agent.
    #[test]
    fn a_listed_names_answer_waits_for_its_admission_only_where_refusals_are_made() {
        for (refusals, port, unadmitted) in [(Refusals::Made, SCRIPT, msg::SERVFAIL), (Refusals::LetThrough, SCRIPT, 0), (Refusals::Made, AGENT, 0)] {
            let (a, w) = (answers(refusals, false), World::new());
            let q = query(7, LISTED, 1);
            assert_eq!(rcode(&a.answer(&q, port, &w).unwrap()), 0);
            assert_eq!(*w.told.borrow(), ["ADMIT npm 60 203.0.113.66"]);
            w.admits.set(false);
            assert_eq!(rcode(&a.answer(&q, port, &w).unwrap()), unadmitted, "{refusals:?} at {port}");
        }
    }

    /// An agent's lookup is relayed and told to no one, however the layer is
    /// set; a resolver that does not answer is a failure, never a refusal.
    #[test]
    fn an_agents_lookup_is_relayed_untold_and_a_silent_resolver_is_a_failure() {
        for refusals in [Refusals::Made, Refusals::LetThrough] {
            let (a, w) = (answers(refusals, true), World::new());
            assert_eq!(rcode(&a.answer(&query(7, OTHER, 1), AGENT, &w).unwrap()), 0);
            assert_eq!(*w.told.borrow(), [format!("NAME {OTHER} 203.0.113.66")]);
            assert!(w.said.borrow().is_empty());
        }
        let (a, w) = (answers(Refusals::LetThrough, false), World::new());
        w.resolves.set(false);
        assert_eq!(rcode(&a.answer(&query(7, OTHER, 1), SCRIPT, &w).unwrap()), msg::SERVFAIL);
        assert!(a.answer(b"no query", SCRIPT, &w).is_none());
    }
}
