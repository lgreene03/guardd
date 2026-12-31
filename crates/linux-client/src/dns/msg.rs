//! The parts of a DNS message the forwarder reads and writes (RFC 1035,
//! section 4.1; AAAA by RFC 3596): a query's one question; a reply of its
//! own, `REFUSED` or `SERVFAIL`, which carries the question back; and an
//! answer's IPv4 and IPv6 addresses with their times to live. Nothing else
//! of a message is read: the forwarder relays it as it came.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const HEADER: usize = 12;
pub const SERVFAIL: u8 = 2;
pub const REFUSED: u8 = 5;
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;
/// The most pointers a name may follow, so that a loop of them ends.
const JUMPS: usize = 64;

/// A query's question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub id: u16,
    /// Its name, in the lists' form: lower-case, dots between its labels.
    pub name: String,
    pub qtype: u16,
    /// Where the question ends in the message.
    pub end: usize,
}

fn u16_at(m: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*m.get(at)?, *m.get(at + 1)?]))
}

fn u32_at(m: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes([*m.get(at)?, *m.get(at + 1)?, *m.get(at + 2)?, *m.get(at + 3)?]))
}

/// The name at `at`, following pointers, and where the name's own bytes
/// end; none for one cut short, too long or looping.
fn name_at(m: &[u8], at: usize) -> Option<(String, usize)> {
    let (mut pos, mut end, mut jumps) = (at, None, 0);
    let mut labels: Vec<String> = Vec::new();
    let mut len = 0usize;
    loop {
        let l = *m.get(pos)?;
        match l {
            0 => {
                return Some((labels.join("."), end.unwrap_or(pos + 1)));
            }
            l if l & 0xc0 == 0xc0 => {
                let to = (usize::from(l & 0x3f) << 8) | usize::from(*m.get(pos + 1)?);
                end.get_or_insert(pos + 2);
                jumps += 1;
                if jumps > JUMPS || to >= m.len() {
                    return None;
                }
                pos = to;
            }
            l if l & 0xc0 == 0 => {
                let l = usize::from(l);
                let label = m.get(pos + 1..pos + 1 + l)?;
                len += l + 1;
                if len > 255 {
                    return None;
                }
                labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
                pos += 1 + l;
            }
            _ => return None,
        }
    }
}

/// The question of a query: a message that is a standard query, not an
/// answer, with one question; none for any other.
pub fn question(m: &[u8]) -> Option<Question> {
    if m.len() < HEADER || m[2] & 0x80 != 0 || (m[2] >> 3) & 0x0f != 0 || u16_at(m, 4)? != 1 {
        return None;
    }
    let (name, at) = name_at(m, HEADER)?;
    if name.is_empty() && m.get(HEADER) != Some(&0) {
        return None;
    }
    let qtype = u16_at(m, at)?;
    u16_at(m, at + 2)?;
    Some(Question { id: u16_at(m, 0)?, name, qtype, end: at + 4 })
}

/// A reply of the forwarder's own to `query`, whose question is `q`: its
/// header and question, with `rcode` and nothing else.
pub fn reply(query: &[u8], q: &Question, rcode: u8) -> Vec<u8> {
    let mut r = query[..q.end.min(query.len())].to_vec();
    // An answer to the query, recursion offered, the code given; its
    // question alone.
    r[2] = 0x80 | (query[2] & 0x79);
    r[3] = 0x80 | (rcode & 0x0f);
    r[4..6].copy_from_slice(&1u16.to_be_bytes());
    for b in &mut r[6..12] {
        *b = 0;
    }
    r
}

/// `m` with its identifier `id`.
pub fn with_id(m: &[u8], id: u16) -> Vec<u8> {
    let mut r = m.to_vec();
    if r.len() >= 2 {
        r[..2].copy_from_slice(&id.to_be_bytes());
    }
    r
}

/// A message's identifier.
pub fn id_of(m: &[u8]) -> Option<u16> {
    u16_at(m, 0)
}

/// Whether an answer says it was cut short for its datagram.
pub fn truncated(m: &[u8]) -> bool {
    m.len() >= HEADER && m[2] & 0x02 != 0
}

/// Whether `answer` answers the question `q`: an answer, its question
/// `q`'s name and type.
pub fn answers_question(answer: &[u8], q: &Question) -> bool {
    question_of_answer(answer).is_some_and(|(name, qtype)| name == q.name && qtype == q.qtype)
}

fn question_of_answer(m: &[u8]) -> Option<(String, u16)> {
    if m.len() < HEADER || m[2] & 0x80 == 0 || u16_at(m, 4)? != 1 {
        return None;
    }
    let (name, at) = name_at(m, HEADER)?;
    Some((name, u16_at(m, at)?))
}

/// Every IPv4 and IPv6 address in an answer's answer section, each with
/// its time to live: whatever chain of names it follows, the answer to the
/// question asked.
pub fn addresses(m: &[u8]) -> Vec<(IpAddr, u32)> {
    let mut out = Vec::new();
    let Some(count) = u16_at(m, 6) else { return out };
    let Some((_, mut at)) = (u16_at(m, 4) == Some(1)).then(|| name_at(m, HEADER)).flatten() else { return out };
    at += 4;
    for _ in 0..count {
        let Some((_, after)) = name_at(m, at) else { return out };
        let (Some(kind), Some(class), Some(ttl), Some(len)) = (u16_at(m, after), u16_at(m, after + 2), u32_at(m, after + 4), u16_at(m, after + 8)) else { return out };
        let data = after + 10;
        let Some(rdata) = m.get(data..data + usize::from(len)) else { return out };
        match (kind, class, rdata.len()) {
            (TYPE_A, CLASS_IN, 4) => out.push((IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3])), ttl)),
            (TYPE_AAAA, CLASS_IN, 16) => {
                let mut a = [0u8; 16];
                a.copy_from_slice(rdata);
                out.push((IpAddr::V6(Ipv6Addr::from(a)), ttl));
            }
            _ => {}
        }
        at = data + usize::from(len);
    }
    out
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A query for `name` of `qtype` with `id`.
    pub fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&id.to_be_bytes());
        m.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        for l in name.split('.').filter(|l| !l.is_empty()) {
            m.push(l.len() as u8);
            m.extend_from_slice(l.as_bytes());
        }
        m.push(0);
        m.extend_from_slice(&qtype.to_be_bytes());
        m.extend_from_slice(&CLASS_IN.to_be_bytes());
        m
    }

    /// `q`'s answer: a CNAME to `cname` where given, then each address,
    /// each owned by a pointer to the question's or the CNAME's name.
    pub fn answer(q: &[u8], cname: Option<&str>, addrs: &[(IpAddr, u32)]) -> Vec<u8> {
        let mut m = q.to_vec();
        m[2] = 0x81;
        m[3] = 0x80;
        let count = addrs.len() + usize::from(cname.is_some());
        m[6..8].copy_from_slice(&(count as u16).to_be_bytes());
        let mut owner = 0xc00c_u16;
        if let Some(c) = cname {
            m.extend_from_slice(&owner.to_be_bytes());
            m.extend_from_slice(&5u16.to_be_bytes());
            m.extend_from_slice(&CLASS_IN.to_be_bytes());
            m.extend_from_slice(&300u32.to_be_bytes());
            let mut data = Vec::new();
            for l in c.split('.') {
                data.push(l.len() as u8);
                data.extend_from_slice(l.as_bytes());
            }
            data.push(0);
            m.extend_from_slice(&(data.len() as u16).to_be_bytes());
            owner = 0xc000 | (m.len() as u16);
            m.extend_from_slice(&data);
        }
        for (a, ttl) in addrs {
            m.extend_from_slice(&owner.to_be_bytes());
            let (t, d) = match a {
                IpAddr::V4(v) => (TYPE_A, v.octets().to_vec()),
                IpAddr::V6(v) => (TYPE_AAAA, v.octets().to_vec()),
            };
            m.extend_from_slice(&t.to_be_bytes());
            m.extend_from_slice(&CLASS_IN.to_be_bytes());
            m.extend_from_slice(&ttl.to_be_bytes());
            m.extend_from_slice(&(d.len() as u16).to_be_bytes());
            m.extend_from_slice(&d);
        }
        m
    }

    #[test]
    fn a_querys_question_is_read_in_the_lists_form() {
        let q = query(0x1234, "Registry.Guard.Test", TYPE_A);
        let got = question(&q).unwrap();
        assert_eq!((got.id, got.name.as_str(), got.qtype, got.end), (0x1234, "registry.guard.test", TYPE_A, q.len()));
        assert_eq!(question(&query(1, "", TYPE_A)).map(|q| q.name), Some(String::new()), "the root");
        let mut two = q.clone();
        two[5] = 2;
        assert!(question(&two).is_none(), "two questions");
        let mut ans = q.clone();
        ans[2] |= 0x80;
        assert!(question(&ans).is_none(), "an answer is no query");
        assert!(question(&q[..q.len() - 3]).is_none(), "cut short");
        let mut long = query(1, "a", TYPE_A);
        long.truncate(HEADER);
        for _ in 0..200 {
            long.extend_from_slice(&[1, b'a']);
        }
        long.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert!(question(&long).is_none(), "a name past 255 bytes");
    }

    #[test]
    fn a_reply_of_its_own_carries_the_question_and_the_code() {
        let q = query(0x4242, "exfil.guard.test", TYPE_AAAA);
        let qq = question(&q).unwrap();
        let r = reply(&q, &qq, REFUSED);
        assert_eq!((id_of(&r), r[2] & 0x80, r[3] & 0x0f), (Some(0x4242), 0x80, REFUSED));
        assert_eq!(u16_at(&r, 6), Some(0), "no answer");
        assert!(answers_question(&r, &qq));
        assert_eq!(id_of(&with_id(&q, 7)), Some(7));
    }

    /// The answer's addresses, each with its time to live, through a CNAME
    /// chain; another record's data, or one cut short, not read; a loop of
    /// pointers ends.
    #[test]
    fn an_answers_addresses_are_read_through_its_chain() {
        let q = query(9, "registry.guard.test", TYPE_A);
        let a: Vec<(IpAddr, u32)> = vec![("203.0.113.10".parse().unwrap(), 60), ("2001:db8::10".parse().unwrap(), 30)];
        let m = answer(&q, Some("cdn.guard.test"), &a);
        assert_eq!(addresses(&m), a);
        assert!(answers_question(&m, &question(&q).unwrap()));
        assert!(!answers_question(&m, &question(&query(9, "other.test", TYPE_A)).unwrap()));
        assert_eq!(addresses(&m[..m.len() - 3]), a[..1].to_vec(), "the last cut short");
        let mut looped = q.clone();
        looped[2] = 0x81;
        looped[6..8].copy_from_slice(&1u16.to_be_bytes());
        let at = looped.len() as u16;
        looped.extend_from_slice(&(0xc000 | at).to_be_bytes());
        assert!(addresses(&looped).is_empty());
        assert!(truncated(&[0, 0, 0x83, 0x80, 0, 0, 0, 0, 0, 0, 0, 0]));
    }
}
