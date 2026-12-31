//! What `guard-dns` reads fed mutated input: a session's query and the
//! resolver's answer to it, held to what RFC 1035 allows them.

use std::net::IpAddr;

use crate::fuzz::{self, Target};
use crate::msg::tests::{answer, query};
use crate::msg::{self, HEADER, REFUSED, SERVFAIL};
use crate::{by_ttl, dns_wire};

/// The longest message the forwarder reads: a TCP message's length is two
/// bytes, and a datagram shorter still.
const LONGEST: usize = 65_535;

fn u16_at(m: &[u8], at: usize) -> Option<u16> {
    m.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]))
}

/// Whether the name at `at` holds a pointer, or is cut short, by this
/// test's own reading of RFC 1035's labels.
fn has_pointer(m: &[u8], mut at: usize) -> bool {
    while let Some(&l) = m.get(at) {
        match l {
            0 => return false,
            l if l & 0xc0 == 0 => at += 1 + usize::from(l),
            _ => return true,
        }
    }
    true
}

/// Addresses with times to live, made from the bytes: IPv6 from each 17,
/// IPv4 from what is left.
fn addresses_of(b: &[u8]) -> Vec<(IpAddr, u32)> {
    b.chunks(17)
        .take(64)
        .map(|c| {
            let ttl = u32::from(c[0]) * 1000;
            let a: IpAddr = match <[u8; 16]>::try_from(&c[1..]) {
                Ok(v6) => v6.into(),
                Err(_) => {
                    let mut v4 = [0u8; 4];
                    v4.iter_mut().zip(&c[1..]).for_each(|(to, from)| *to = *from);
                    v4.into()
                }
            };
            (a, ttl)
        })
        .collect()
}

fn corpus() -> Vec<Vec<u8>> {
    let q = query(0x1234, "registry.npmjs.org", 1);
    let q6 = query(7, "Api.Anthropic.com", 28);
    let refused = msg::reply(&q, &msg::question(&q).unwrap(), REFUSED);
    vec![
        q.clone(),
        q6.clone(),
        query(1, "", 1),
        answer(&q, Some("cdn.guard.test"), &[("104.16.0.1".parse().unwrap(), 300), ("2606:4700::1".parse().unwrap(), 60)]),
        answer(&q6, None, &[("2001:db8::10".parse().unwrap(), 30)]),
        refused,
    ]
}

/// A query is taken only as a standard query of one question, its name in
/// the lists' form; a reply of the forwarder's own carries the question
/// back with its code and nothing else; an answer's addresses are read
/// only from A and AAAA records of class IN, each with its time to live,
/// one for each answer at most, and an answer made for the question reads
/// back the addresses it was made with.
#[test]
fn a_query_and_its_answer_are_read_only_as_the_format_allows() {
    let target = Target::new("linux-dns-message", corpus()).dict(&[&[0xc0, 0x0c], &[0, 1, 0, 1], &[0, 28, 0, 1], &[0x3f]]);
    fuzz::run(target, |bytes| {
        let m = &bytes[..bytes.len().min(LONGEST)];
        assert_eq!(msg::id_of(m), u16_at(m, 0));
        assert_eq!(msg::truncated(m), m.len() >= HEADER && m[2] & 0x02 != 0);
        if m.len() >= 2 {
            let renamed = msg::with_id(m, 0xbeef);
            assert!(msg::id_of(&renamed) == Some(0xbeef) && renamed[2..] == m[2..]);
        }
        let found = msg::addresses(m);
        assert!(found.len() <= usize::from(u16_at(m, 6).unwrap_or(0)));
        for (a, ttl) in &found {
            let record = match a {
                IpAddr::V4(v) => [&[0, 1, 0, 1][..], &ttl.to_be_bytes(), &[0, 4], &v.octets()].concat(),
                IpAddr::V6(v) => [&[0, 28, 0, 1][..], &ttl.to_be_bytes(), &[0, 16], &v.octets()].concat(),
            };
            assert!(m.windows(record.len()).any(|w| w == record), "{a} for {ttl} s, read from no record of its own");
        }
        let grouped = by_ttl(&found);
        assert!(grouped.iter().all(|(_, g)| !g.is_empty() && g.len() <= dns_wire::ADDRESSES_MAX && g.iter().enumerate().all(|(i, a)| !g[..i].contains(a))));
        assert!(found.iter().all(|(a, t)| grouped.iter().any(|(gt, g)| gt == t && g.contains(a))));

        let Some(q) = msg::question(m) else { return };
        assert!(m.len() >= HEADER && m[2] & 0xf8 == 0 && u16_at(m, 4) == Some(1), "only a standard query of one question");
        assert!(q.end >= HEADER + 5 && q.end <= m.len() && Some(q.id) == u16_at(m, 0) && Some(q.qtype) == u16_at(m, q.end - 4));
        assert!(!q.name.bytes().any(|b| b.is_ascii_uppercase()) && q.name.chars().count() <= 255, "{:?}", q.name);
        // A forward pointer, which no query needs, leaves the question
        // unread once cut at its end.
        let plain = !has_pointer(m, HEADER);
        for rcode in [REFUSED, SERVFAIL] {
            let r = msg::reply(m, &q, rcode);
            assert!(r.len() == q.end && r[..2] == m[..2] && r[2] == 0x80 | (m[2] & 0x01) && r[3] == 0x80 | rcode);
            assert!(r[4..HEADER] == [0, 1, 0, 0, 0, 0, 0, 0] && r[HEADER..] == m[HEADER..q.end]);
            assert!(!plain || msg::answers_question(&r, &q), "a reply of the forwarder's own carries the question back");
        }
        if plain {
            let given = addresses_of(&m[q.end..]);
            let a = answer(&m[..q.end], (m.len() % 2 == 1).then_some("cdn.guard.test"), &given);
            assert_eq!(msg::addresses(&a), given);
            assert!(msg::answers_question(&a, &q));
        }
    });
}
