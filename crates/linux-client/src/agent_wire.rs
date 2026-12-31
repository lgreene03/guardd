//! The SSH agent's answer socket: what `guard-ssh-agent`, the proxy in
//! front of the developer's SSH agent, asks `guardd-linux` about each
//! connection it accepts, and the answer. Shared by both programs, and
//! built on every system.
//!
//! The ask is one line, sent with one descriptor, a pidfd for the process
//! that connected: `agent INO` for a connection, INO the inode of that
//! process's end of it, as `sock_diag` gives it, or 0 when it could not be
//! read; and, once for a connection, `signin INO FINGERPRINT`, when the
//! process signed in to the host key whose SHA-256 fingerprint it is, which
//! `guardd-linux` reads by shape alone and, where it is none, tells all the
//! same. The answer is one line: `outside`, `bound SESSION`, `refused WHY`,
//! `recorded` or `error WHY`.

/// Where `guardd-linux --agent-socket` listens by default, in a folder of
/// root's that any account may enter.
pub const DEFAULT_AGENT_SOCKET: &str = "/run/guard-linux-agent/ask.sock";

/// The folder of the developer `uid`'s proxy and agent, which their
/// account owns, directly in root's `/run`: the proxy's socket in it, the
/// agent's in `keys` below it. One name, so that systemd's
/// `RuntimeDirectory=` makes it whole, its parent root's.
pub fn proxy_dir(uid: u32) -> String {
    format!("/run/guard-ssh-{uid}")
}

/// The proxy's socket for the developer `uid`, where `$SSH_AUTH_SOCK`
/// points.
pub fn proxy_socket(uid: u32) -> String {
    format!("{}/agent.sock", proxy_dir(uid))
}

/// The most an ask may hold.
pub const MAX_ASK: usize = 160;

/// The most an answer may hold.
pub const MAX_ANSWER: usize = 4096;

/// The longest reason an answer carries, so that every answer fits.
const MAX_WHY: usize = 3072;

/// What `guardd-linux` answers about one connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The process is in no session: everything it sends is passed on.
    Outside,
    /// A session's `ssh`, bound, holding the connection: only what `ssh`
    /// needs is passed on. The session's name, for the proxy's lines.
    Bound { session: String },
    /// Refused, with why, in Guard's words, for the proxy's line.
    Refused { why: String },
    /// A sign-in that was taken: told if it was new, which the proxy does
    /// not learn.
    Recorded,
}

/// What a proxy asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
    /// Who connected, whose end of the connection is the socket `peer_ino`.
    Connection { peer_ino: u64 },
    /// The process signed in to a host key: the connection it holds, the
    /// fingerprint, none where what was sent is not exactly 43 base64
    /// characters, which is told and never recorded, and the session the
    /// connection was answered bound in, which the proxy was given and gives
    /// back, so that the sign-in is told in it though the process has ended.
    SignIn { peer_ino: u64, fingerprint: Option<policy::hosts::Fingerprint>, session: Option<String> },
}

/// The ask for a connection whose peer's own end is the socket `peer_ino`.
pub fn encode_ask(peer_ino: u64) -> Vec<u8> {
    format!("agent {peer_ino}\n").into_bytes()
}

/// The ask for a process that signed in to the host key `fingerprint` on the
/// connection whose peer's own end is the socket `peer_ino`, in the session
/// it was answered bound in, if it was named and is a session's name.
pub fn encode_signin(peer_ino: u64, fingerprint: &policy::hosts::Fingerprint, session: Option<&str>) -> Vec<u8> {
    match session.and_then(control::agent::session_name) {
        Some(s) => format!("signin {peer_ino} {} {s}\n", fingerprint.as_str()),
        None => format!("signin {peer_ino} {}\n", fingerprint.as_str()),
    }
    .into_bytes()
}

/// An inode as the ask writes one: digits alone, no leading zero.
fn inode(text: &[u8]) -> Option<u64> {
    let digits = !text.is_empty() && text.iter().all(u8::is_ascii_digit) && (text.len() == 1 || text[0] != b'0');
    std::str::from_utf8(text).ok().filter(|_| digits)?.parse().ok()
}

/// The ask as read, or why it is not one. Anything but exactly one `agent
/// INO` or `signin INO TEXT` line is refused; a sign-in whose text is not a
/// fingerprint, empty or missing among them, is not, and is told.
pub fn parse_ask(bytes: &[u8]) -> Result<Ask, &'static str> {
    let not = "the ask is not one agent INODE or signin INODE FINGERPRINT line";
    if bytes.len() > MAX_ASK {
        return Err("the ask is past its cap");
    }
    let line = bytes.strip_suffix(b"\n").ok_or(not)?;
    if line.contains(&b'\n') {
        return Err(not);
    }
    if let Some(rest) = line.strip_prefix(b"agent ") {
        return inode(rest).map(|peer_ino| Ask::Connection { peer_ino }).ok_or(not);
    }
    let rest = line.strip_prefix(b"signin ").ok_or(not)?;
    let (ino, text) = rest.iter().position(|b| *b == b' ').map_or((rest, &[][..]), |at| (&rest[..at], &rest[at + 1..]));
    let peer_ino = inode(ino).ok_or(not)?;
    // The fingerprint, then the session where one follows; text that is no
    // fingerprint is taken whole as the garbage it is, with no session.
    let (fp_text, name) = text.iter().position(|b| *b == b' ').map_or((text, None), |at| (&text[..at], Some(&text[at + 1..])));
    let Some(fingerprint) = policy::hosts::Fingerprint::from_bytes(fp_text) else {
        return Ok(Ask::SignIn { peer_ino, fingerprint: None, session: None });
    };
    let session = name.and_then(|n| std::str::from_utf8(n).ok()).and_then(control::agent::session_name).map(str::to_owned);
    Ok(Ask::SignIn { peer_ino, fingerprint: Some(fingerprint), session })
}

/// A reason kept to one line of plain text within its cap.
fn one_line(why: &str) -> String {
    // A control character is a space; a character that is neither printable
    // ASCII, a letter or digit, nor one of the curly quotes Guard writes,
    // such as a format character that turns text around in a terminal, is
    // a question mark.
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

pub fn encode_answer(a: &Answer) -> Vec<u8> {
    match a {
        Answer::Outside => b"outside\n".to_vec(),
        Answer::Bound { session } => format!("bound {}\n", one_line(session)).into_bytes(),
        Answer::Refused { why } => format!("refused {}\n", one_line(why)).into_bytes(),
        Answer::Recorded => b"recorded\n".to_vec(),
    }
}

/// The error answer: `guardd-linux` could not judge the connection.
pub fn error_answer(why: &str) -> Vec<u8> {
    format!("error {}\n", one_line(why)).into_bytes()
}

/// The answer as read, or why there is none to act on: an error answer,
/// or anything that is not exactly one answer line. The proxy refuses the
/// connection for any of these.
pub fn parse_answer(bytes: &[u8]) -> Result<Answer, String> {
    if bytes.len() > MAX_ANSWER {
        return Err("guardd-linux's answer is past its cap".into());
    }
    let line = bytes.strip_suffix(b"\n").filter(|l| !l.contains(&b'\n')).ok_or("guardd-linux's answer is not one line")?;
    let text = std::str::from_utf8(line).map_err(|_| "guardd-linux's answer is not UTF-8".to_owned())?;
    if text == "outside" {
        return Ok(Answer::Outside);
    }
    if text == "recorded" {
        return Ok(Answer::Recorded);
    }
    if let Some(s) = text.strip_prefix("bound ") {
        if crate::wire::session_ok(s) {
            return Ok(Answer::Bound { session: s.to_owned() });
        }
        return Err("guardd-linux's answer names no session".into());
    }
    if let Some(why) = text.strip_prefix("refused ").filter(|w| !w.is_empty()) {
        return Ok(Answer::Refused { why: why.to_owned() });
    }
    if let Some(why) = text.strip_prefix("error ").filter(|w| !w.is_empty()) {
        return Err(format!("guardd-linux could not judge the connection: {why}"));
    }
    Err("guardd-linux's answer is not one it gives".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ask_round_trips_and_nothing_else_is_one() {
        for ino in [0u64, 1, 4_026_532_900, u64::MAX] {
            assert_eq!(parse_ask(&encode_ask(ino)), Ok(Ask::Connection { peer_ino: ino }));
        }
        for bad in [&b"agent 12"[..], b"agent \n", b"agent 012\n", b"agent -1\n", b"agent 1 2\n", b"agent 1\n\n", b"open 1\n", b"agent 18446744073709551616\n", b""] {
            assert!(parse_ask(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
        assert!(parse_ask(&[b'a'; MAX_ASK + 1]).unwrap_err().contains("cap"));
    }

    /// A sign-in is one line with the inode and the fingerprint, which
    /// reads back; a line that is none is refused, but a fingerprint that is
    /// not one, missing, empty or garbled, is a sign-in all the same, with
    /// none, to be told; over arbitrary text after the inode only exactly 43
    /// characters of the base64 alphabet are one.
    #[test]
    fn a_sign_in_round_trips_and_a_fingerprint_that_is_none_is_still_a_sign_in() {
        let f = policy::hosts::Fingerprint::of_digest(&[9; 32]);
        for ino in [0u64, 7, u64::MAX] {
            assert_eq!(parse_ask(&encode_signin(ino, &f, None)), Ok(Ask::SignIn { peer_ino: ino, fingerprint: Some(f), session: None }));
            assert_eq!(parse_ask(&encode_signin(ino, &f, Some("812.3"))), Ok(Ask::SignIn { peer_ino: ino, fingerprint: Some(f), session: Some("812.3".into()) }));
        }
        let longest = "9".repeat(control::agent::MAX_SESSION);
        assert!(encode_signin(u64::MAX, &f, Some(&longest)).len() <= MAX_ASK, "the longest fits");
        assert_eq!(encode_signin(1, &f, Some("a b")), encode_signin(1, &f, None), "a name that is none is not sent");
        assert_eq!(encode_signin(1, &f, Some(&format!("{longest}9"))), encode_signin(1, &f, None), "nor one past its bound");
        let good = f.as_str();
        for none in [String::new(), " ".to_owned(), format!(" {}", &good[..42]), format!(" {good}A"), format!(" SHA256:{good}"), format!(" {} y", &good[..42]), " \u{e9}".to_owned(), format!(" {}", "=".repeat(43))] {
            let line = format!("signin 5{none}\n");
            assert_eq!(parse_ask(line.as_bytes()), Ok(Ask::SignIn { peer_ino: 5, fingerprint: None, session: None }), "{line:?}");
        }
        for bad in [&b"signin\n"[..], b"signin 5 abc\nxyz\n", b"signin \n", b"signin x 1\n", b"signin 05 aaaa\n", b"signin -1\n", b"signin 1\nsignin 2\n", b"signin 1 x", b"SIGNIN 1\n", b"signin  1\n"] {
            assert!(parse_ask(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
        assert!(parse_ask(format!("signin 5 {good} {}\n", "9".repeat(MAX_ASK)).as_bytes()).unwrap_err().contains("cap"), "past the cap");
        assert_eq!(parse_ask(b"signin 1 \xff\xfe\n"), Ok(Ask::SignIn { peer_ino: 1, fingerprint: None, session: None }), "bytes that are not text");
        for odd in [format!(" {good} a b"), format!(" {good} {}", "9".repeat(control::agent::MAX_SESSION + 1)), format!(" {good} \u{e9}"), format!(" {good} ")] {
            let line = format!("signin 5{odd}\n");
            assert_eq!(parse_ask(line.as_bytes()), Ok(Ask::SignIn { peer_ino: 5, fingerprint: Some(f), session: None }), "a session that is none is none: {line:?}");
        }
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..5_000 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let n = if rng.is_multiple_of(3) { 43 } else { (rng % 50) as usize };
            let pool: &[u8] = if rng.is_multiple_of(2) { b"AZaz09+/" } else { b"AZaz09+/=-_ \n\0\xc3" };
            let text: Vec<u8> = (0..n).map(|i| pool[((rng >> (i % 40)) as usize + i * 7) % pool.len()]).collect();
            let mut line = b"signin 3 ".to_vec();
            line.extend_from_slice(&text);
            line.push(b'\n');
            assert_eq!(parse_ask(&line).is_err(), text.contains(&b'\n'), "a line is refused when it holds a second, and not otherwise: {text:?}");
            match parse_ask(&line) {
                Ok(Ask::SignIn { fingerprint, .. }) => assert_eq!(fingerprint.is_some(), text.len() == 43 && text.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/'), "{text:?}"),
                Ok(other) => panic!("{other:?}"),
                Err(_) => assert!(text.contains(&b'\n'), "only a second line is refused: {text:?}"),
            }
        }
    }

    #[test]
    fn each_answer_round_trips() {
        for a in [
            Answer::Outside,
            Answer::Bound { session: "4242.7".into() },
            Answer::Refused { why: "refused the SSH agent to pid 9, /usr/bin/ssh-add (R-007): only ssh may use it from a session".into() },
            Answer::Recorded,
        ] {
            assert_eq!(parse_answer(&encode_answer(&a)), Ok(a.clone()), "{a:?}");
        }
    }

    /// A reason is kept to one line within its cap, so every answer fits and
    /// parses; an error answer, or anything else, gives no answer to act on.
    #[test]
    fn a_reason_stays_one_line_and_an_error_is_no_answer() {
        let long = Answer::Refused { why: format!("a\nb\r{}é", "x".repeat(10_000)) };
        let bytes = encode_answer(&long);
        assert!(bytes.len() <= MAX_ANSWER);
        match parse_answer(&bytes) {
            Ok(Answer::Refused { why }) => assert!(why.starts_with("a b ") && !why.contains('\n')),
            other => panic!("{other:?}"),
        }
        // Format characters, such as a right-to-left override or a zero-width
        // space in a program's path, never reach the proxy's lines; letters do,
        // and Guard's own quotes.
        let shown = encode_answer(&Answer::Refused { why: "/home/dev/x\u{202e}gpj.hs\u{200b}/caf\u{e9} \u{2019}s".into() });
        let text = String::from_utf8(shown).unwrap();
        assert!(!text.contains('\u{202e}') && !text.contains('\u{200b}'), "{text:?}");
        assert!(text.contains("caf\u{e9}") && text.contains('\u{2019}'), "{text:?}");
        let e = parse_answer(&error_answer("the asking process has ended")).unwrap_err();
        assert!(e.contains("could not judge") && e.contains("has ended"), "{e}");
        for bad in [&b"outside"[..], b"bound\n", b"bound ../x\n", b"refused \n", b"allow\n", b"outside\nextra\n", b"\xff\n"] {
            assert!(parse_answer(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
        assert!(parse_answer(&vec![b'x'; MAX_ANSWER + 1]).is_err());
    }
}
