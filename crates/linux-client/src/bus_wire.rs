//! The bus proxy's answer socket: what `guard-bus-proxy`, Guard's
//! filtering proxy for the session bus, asks `guardd-linux` about a
//! client, and the answer, with the paths both sides and the BPF
//! programs' loader share. Shared by both programs, and built on every
//! system.
//!
//! Every ask is one line sent with one descriptor, a pidfd for the process
//! that connected to the proxy, and names the inode of that process's end
//! of the connection, as `sock_diag` gives it, or 0 when it could not be
//! read, as the SSH agent's ask does (`agent_wire.rs`):
//!
//! - `secret INO any`: may the client use the Secret Service at all, that
//!   is, is it bound as a consumer that some item is mapped to;
//! - `secret INO N SET...`: may it reach the items, or search by the
//!   attributes, of each of N sets, each `NAME:VALUE` pairs in hex joined
//!   by commas, `-` for a set of none;
//! - `told INO KIND NAME INTERFACE MEMBER`: the proxy refused a call, its
//!   kind a word and the rest in hex, `-` for none, for `guardd-linux` to
//!   write under its rule.
//!
//! The answer is one line: `allowed CONSUMER`, `refused WHY`, `told`,
//! `observed`, for a refusal told in observe mode, whose call is let
//! through, or `error WHY`.

use std::fmt::Write as _;

/// Where `guardd-linux --bus-socket` listens by default, in a folder of
/// root's that any account may enter. Given to the daemon, it is also how
/// the daemon knows the proxy is installed.
pub const DEFAULT_BUS_SOCKET: &str = "/run/guard-linux-bus/ask.sock";

/// The name of the proxy's socket in an account's runtime folder, where
/// its user unit's socket listens.
pub const PROXY_NAME: &str = "guard-bus";

/// The user manager's name on the bus, whose refusals are R-017's.
pub const USER_MANAGER: &str = "org.freedesktop.systemd1";

/// The most an ask may hold, and an answer; the most attribute sets one
/// ask names, attributes one set holds, and bytes one name or value. An ask
/// is 16 KiB at most, more than a tool reading its own few items needs (a
/// plan), so that a peer cannot make the socket read much;
/// one past it is not sent, and its call is refused.
pub const MAX_ASK: usize = 16 * 1024;
pub const MAX_ANSWER: usize = 4096;
pub const MAX_SETS: usize = 64;
pub const MAX_ATTRIBUTES: usize = 32;
pub const MAX_TEXT: usize = 512;
/// The longest reason an answer carries, so that every answer fits.
const MAX_WHY: usize = 3072;

/// An item's lookup attributes, or a search's: name and value, each a
/// string the Secret Service matches by case-sensitive equality.
pub type Attributes = Vec<(String, String)>;

/// What kind of call the proxy refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// A method call to a service, or a method of the bus's own, not let
    /// through.
    Call,
    /// Owning a name on the bus.
    Own,
    /// Monitoring the bus, or a match rule that eavesdrops.
    Monitor,
    /// Starting a service by name.
    Start,
    /// Changing the environment the bus starts services with.
    Environment,
    /// A signal the client sent.
    Signal,
    /// A call to the Secret Service beyond what a credential's own tool
    /// may make.
    Secret,
    /// A notification in Guard's name, or one replacing or closing a
    /// notification the connection did not post.
    Notify,
}

impl Refused {
    pub fn word(self) -> &'static str {
        match self {
            Refused::Call => "call",
            Refused::Own => "own",
            Refused::Monitor => "monitor",
            Refused::Start => "start",
            Refused::Environment => "environment",
            Refused::Signal => "signal",
            Refused::Secret => "secret",
            Refused::Notify => "notify",
        }
    }

    fn from_word(w: &str) -> Option<Refused> {
        [Refused::Call, Refused::Own, Refused::Monitor, Refused::Start, Refused::Environment, Refused::Signal, Refused::Secret, Refused::Notify].into_iter().find(|k| k.word() == w)
    }
}

/// A call the proxy refused: what kind, the name it was for, its interface
/// and member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub kind: Refused,
    pub name: String,
    pub interface: String,
    pub member: String,
}

/// What the proxy asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
    SecretAny { peer_ino: u64 },
    Secret { peer_ino: u64, sets: Vec<Attributes> },
    Told { peer_ino: u64, refusal: Refusal },
}

/// What `guardd-linux` answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The client is bound as the consumer named, which owns every set
    /// asked about.
    Allowed { consumer: String },
    /// Refused, with why, in Guard's words, for the client's error.
    Refused { why: String },
    /// A refusal was told.
    Told,
    /// A refusal was told, and guardd-linux, in observe mode, has the call
    /// let through.
    Observed,
}

// ---- implementation ----

/// The proxy's socket for the account `uid`, in its runtime folder, where
/// systemd makes a user's runtime folder (`pam_systemd(8)`, unverified
/// here): the path the BPF programs send a session's connection to the
/// account's bus to.
pub fn proxy_socket(uid: u32) -> String {
    format!("/run/user/{uid}/{PROXY_NAME}")
}

/// The rule a refusal falls under: R-017 for the user manager, and for
/// having the bus start a service or change the environment it starts
/// services with, both of which the user manager does on the bus's behalf;
/// R-018, another application asked to act, for the bus's other services
/// and its other methods.
pub fn rule_of(kind: Refused, name: &str) -> &'static str {
    if name == USER_MANAGER || matches!(kind, Refused::Start | Refused::Environment) {
        policy::outside::LAUNCHD_RULE
    } else {
        policy::outside::OTHER_APP_RULE
    }
}

fn hex(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// A field: `-` for none, else hex of UTF-8 within `MAX_TEXT`.
fn unhex(s: &str) -> Option<String> {
    if s == "-" {
        return Some(String::new());
    }
    if s.is_empty() || !s.len().is_multiple_of(2) || s.len() > MAX_TEXT * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect();
    String::from_utf8(bytes?).ok()
}

fn field(s: &str) -> String {
    if s.is_empty() { "-".to_owned() } else { hex(s) }
}

/// A number with no sign and no leading zero.
fn number(s: &str) -> Option<u64> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s.len() == 1 || !s.starts_with('0'))).then(|| s.parse().ok()).flatten()
}

pub fn encode_ask(a: &Ask) -> Result<Vec<u8>, &'static str> {
    let line = match a {
        Ask::SecretAny { peer_ino } => format!("secret {peer_ino} any"),
        Ask::Secret { peer_ino, sets } => {
            if sets.is_empty() || sets.len() > MAX_SETS {
                return Err("an ask names between one and 64 sets of attributes");
            }
            let mut line = format!("secret {peer_ino} {}", sets.len());
            for set in sets {
                if set.len() > MAX_ATTRIBUTES {
                    return Err("a set of attributes past its bound");
                }
                if set.iter().any(|(n, v)| n.is_empty() || n.len() > MAX_TEXT || v.len() > MAX_TEXT) {
                    return Err("an attribute's name or value past its bound");
                }
                line.push(' ');
                if set.is_empty() {
                    line.push('-');
                } else {
                    let pairs: Vec<String> = set.iter().map(|(n, v)| format!("{}:{}", hex(n), field(v))).collect();
                    line.push_str(&pairs.join(","));
                }
            }
            line
        }
        Ask::Told { peer_ino, refusal: r } => {
            if [&r.name, &r.interface, &r.member].iter().any(|s| s.len() > MAX_TEXT) {
                return Err("a refusal's name past its bound");
            }
            format!("told {peer_ino} {} {} {} {}", r.kind.word(), field(&r.name), field(&r.interface), field(&r.member))
        }
    };
    if line.len() >= MAX_ASK {
        return Err("an ask past its bound");
    }
    Ok(format!("{line}\n").into_bytes())
}

pub fn parse_ask(bytes: &[u8]) -> Result<Ask, &'static str> {
    let not = "the ask is not one of the bus proxy's";
    if bytes.len() > MAX_ASK {
        return Err("the ask is past its cap");
    }
    let line = bytes.strip_suffix(b"\n").filter(|l| !l.contains(&b'\n')).ok_or(not)?;
    let text = std::str::from_utf8(line).map_err(|_| not)?;
    let words: Vec<&str> = text.split(' ').collect();
    match words.as_slice() {
        ["secret", ino, "any"] => Ok(Ask::SecretAny { peer_ino: number(ino).ok_or(not)? }),
        ["secret", ino, n, sets @ ..] => {
            let peer_ino = number(ino).ok_or(not)?;
            let n = number(n).ok_or(not)?;
            if n == 0 || n as usize > MAX_SETS || n as usize != sets.len() {
                return Err(not);
            }
            let mut out = Vec::with_capacity(sets.len());
            for s in sets {
                if *s == "-" {
                    out.push(Vec::new());
                    continue;
                }
                let mut set = Vec::new();
                for pair in s.split(',') {
                    let (n, v) = pair.split_once(':').ok_or(not)?;
                    let (n, v) = (unhex(n).ok_or(not)?, unhex(v).ok_or(not)?);
                    if n.is_empty() {
                        return Err(not);
                    }
                    set.push((n, v));
                }
                if set.len() > MAX_ATTRIBUTES {
                    return Err(not);
                }
                out.push(set);
            }
            Ok(Ask::Secret { peer_ino, sets: out })
        }
        ["told", ino, kind, name, interface, member] => {
            let refusal = Refusal {
                kind: Refused::from_word(kind).ok_or(not)?,
                name: unhex(name).ok_or(not)?,
                interface: unhex(interface).ok_or(not)?,
                member: unhex(member).ok_or(not)?,
            };
            if refusal.name.is_empty() && refusal.interface.is_empty() && refusal.member.is_empty() {
                return Err(not);
            }
            Ok(Ask::Told { peer_ino: number(ino).ok_or(not)?, refusal })
        }
        _ => Err(not),
    }
}

/// A reason kept to one line of plain text within its cap: a control
/// character a space, and any character that is neither printable ASCII,
/// a letter or digit, nor one of the curly quotes Guard writes a question
/// mark, as the SSH agent's answers are kept (`agent_wire.rs`).
fn one_line(why: &str) -> String {
    let shown = |c: char| {
        if c.is_control() {
            ' '
        } else if c.is_ascii() || c.is_alphanumeric() || "\u{2018}\u{2019}\u{201c}\u{201d}".contains(c) {
            c
        } else {
            '?'
        }
    };
    let mut s: String = why.chars().map(shown).collect();
    if s.len() > MAX_WHY {
        let mut end = MAX_WHY;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// A consumer's name as the answer gives it, which `Consumer::parse` takes.
fn consumer_name_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

pub fn encode_answer(a: &Answer) -> Vec<u8> {
    match a {
        Answer::Allowed { consumer } => format!("allowed {}\n", one_line(consumer)).into_bytes(),
        Answer::Refused { why } => format!("refused {}\n", one_line(why)).into_bytes(),
        Answer::Told => b"told\n".to_vec(),
        Answer::Observed => b"observed\n".to_vec(),
    }
}

/// The error answer: `guardd-linux` could not judge the ask.
pub fn error_answer(why: &str) -> Vec<u8> {
    format!("error {}\n", one_line(why)).into_bytes()
}

/// The answer as read, or why there is none to act on, which the proxy
/// takes as a refusal.
pub fn parse_answer(bytes: &[u8]) -> Result<Answer, String> {
    if bytes.len() > MAX_ANSWER {
        return Err("guardd-linux's answer is past its cap".into());
    }
    let line = bytes.strip_suffix(b"\n").filter(|l| !l.contains(&b'\n')).ok_or("guardd-linux's answer is not one line")?;
    let text = std::str::from_utf8(line).map_err(|_| "guardd-linux's answer is not UTF-8".to_owned())?;
    if text == "told" {
        return Ok(Answer::Told);
    }
    if text == "observed" {
        return Ok(Answer::Observed);
    }
    if let Some(c) = text.strip_prefix("allowed ").filter(|c| consumer_name_ok(c)) {
        return Ok(Answer::Allowed { consumer: c.to_owned() });
    }
    if let Some(why) = text.strip_prefix("refused ").filter(|w| !w.is_empty()) {
        return Ok(Answer::Refused { why: why.to_owned() });
    }
    if let Some(why) = text.strip_prefix("error ").filter(|w| !w.is_empty()) {
        return Err(format!("guardd-linux could not judge it: {why}"));
    }
    Err("guardd-linux's answer is not one it gives".into())
}

// ---- end of implementation ----

#[cfg(test)]
mod tests {
    use super::*;

    fn set(pairs: &[(&str, &str)]) -> Attributes {
        pairs.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())).collect()
    }

    #[test]
    fn the_proxys_socket_is_in_each_accounts_runtime_folder() {
        assert_eq!(proxy_socket(1000), "/run/user/1000/guard-bus");
        assert_eq!(DEFAULT_BUS_SOCKET, "/run/guard-linux-bus/ask.sock");
    }

    /// R-017 for the user manager, and for having the bus start a service
    /// or change what it starts services with; R-018 for the rest.
    #[test]
    fn each_refusal_falls_under_its_rule() {
        assert_eq!(rule_of(Refused::Call, "org.freedesktop.systemd1"), "R-017");
        assert_eq!(rule_of(Refused::Start, "org.freedesktop.DBus"), "R-017");
        assert_eq!(rule_of(Refused::Environment, "org.freedesktop.DBus"), "R-017");
        for (k, n) in [(Refused::Call, "org.gnome.Terminal"), (Refused::Own, "org.freedesktop.DBus"), (Refused::Monitor, "org.freedesktop.DBus"), (Refused::Secret, "org.freedesktop.secrets"), (Refused::Signal, "")] {
            assert_eq!(rule_of(k, n), "R-018", "{k:?} {n}");
        }
    }

    #[test]
    fn each_ask_round_trips() {
        let asks = [
            Ask::SecretAny { peer_ino: 0 },
            Ask::Secret { peer_ino: 4_026_532_900, sets: vec![set(&[("xdg:schema", "org.git.Password"), ("server", "github.com")]), set(&[]), set(&[("a b,c:d", "caf\u{e9}\n")])] },
            Ask::Told {
                peer_ino: 77,
                refusal: Refusal { kind: Refused::Call, name: "org.freedesktop.systemd1".into(), interface: "org.freedesktop.systemd1.Manager".into(), member: "StartTransientUnit".into() },
            },
            Ask::Told { peer_ino: 1, refusal: Refusal { kind: Refused::Signal, name: String::new(), interface: "a.b".into(), member: String::new() } },
        ];
        for a in asks {
            let bytes = encode_ask(&a).unwrap();
            assert!(bytes.ends_with(b"\n") && bytes.iter().filter(|b| **b == b'\n').count() == 1, "{a:?}");
            assert_eq!(parse_ask(&bytes), Ok(a.clone()));
        }
    }

    /// The fuzzer's failing input: an attribute with an empty value was
    /// written as a name and nothing, which the daemon's reader refused, so a
    /// tool's lookup by such an attribute was refused for the ask's form.
    #[test]
    fn an_attribute_with_an_empty_value_round_trips() {
        let a = Ask::Secret { peer_ino: 6_206_014_197_878_674_020, sets: vec![set(&[("told 9 own", ""), ("server", "-")])] };
        assert_eq!(parse_ask(&encode_ask(&a).unwrap()), Ok(a));
    }

    /// An ask past its bounds is not made, and none but exactly one of the
    /// forms is taken.
    #[test]
    fn an_ask_past_its_bounds_or_in_no_form_is_refused() {
        let many = Ask::Secret { peer_ino: 1, sets: vec![set(&[]); MAX_SETS + 1] };
        assert!(encode_ask(&many).is_err());
        let wide = Ask::Secret { peer_ino: 1, sets: vec![(0..=MAX_ATTRIBUTES).map(|i| (format!("a{i}"), String::new())).collect()] };
        assert!(encode_ask(&wide).is_err());
        let long = Ask::Secret { peer_ino: 1, sets: vec![set(&[("a", &"x".repeat(MAX_TEXT + 1))])] };
        assert!(encode_ask(&long).is_err());
        for bad in [
            &b"secret 1 any"[..],
            b"secret 01 any\n",
            b"secret 1 2 -\n",
            b"secret 1 1 6:7\n",
            b"secret 1 1 zz:00\n",
            b"secret 1 0\n",
            b"told 1 call - - -\n",
            b"told 1 dance 61 - -\n",
            b"told 1 call 61 62\n",
            b"agent 1\n",
            b"secret 1 any\nextra\n",
            b"",
        ] {
            assert!(parse_ask(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
        assert!(parse_ask(&vec![b's'; MAX_ASK + 1]).is_err());
    }

    #[test]
    fn each_answer_round_trips_and_an_error_is_none() {
        for a in [Answer::Allowed { consumer: "gh".into() }, Answer::Refused { why: "not bound".into() }, Answer::Told, Answer::Observed] {
            assert_eq!(parse_answer(&encode_answer(&a)), Ok(a.clone()));
        }
        assert_eq!(encode_answer(&Answer::Observed), b"observed\n", "in observe mode the call is let through");
        let long = encode_answer(&Answer::Refused { why: format!("a\nb{}\u{202e}", "x".repeat(10_000)) });
        assert!(long.len() <= MAX_ANSWER);
        let Ok(Answer::Refused { why }) = parse_answer(&long) else { panic!() };
        assert!(why.starts_with("a b") && !why.contains('\u{202e}'), "{why:?}");
        assert!(parse_answer(&error_answer("stopping")).unwrap_err().contains("stopping"));
        for bad in [&b"allowed\n"[..], b"allowed ../x\n", b"refused \n", b"told", b"outside\n", b"told\nmore\n"] {
            assert!(parse_answer(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
    }
}
