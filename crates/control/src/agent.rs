//! The answer socket between `guardd` and Guard's SSH agent proxy on macOS,
//! `guard-ssh-agent`: one JSON line asked, one answered, on a connection
//! of its own, but for the naming, whose connection stays open for as
//! long as the proxy runs, so that `guardd` forgets a proxy that has
//! gone and the proxy names its socket again to a `guardd` that has
//! started again.
//!
//! `guardd` answers only a process running Guard's proxy, in no session,
//! as an account its configuration names, and only about processes of
//! that account or root's.

use serde::{Deserialize, Serialize};

/// The answer socket, in Guard's socket folder, root's.
pub const SOCKET: &str = "/var/run/guard/agent.sock";

/// The longest line either side sends, its end of line included.
pub const MAX_LINE: usize = 1024;

/// What the proxy asks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Ask {
    /// The socket the proxy listens on, which becomes its account's proxy
    /// socket once `guardd` finds the proxy listening there. Answered
    /// [`Answer::Named`], or refused; the connection then stays open until
    /// either side ends.
    Name { socket: String },
    /// Who is on the other end of one connection: the peer's audit token
    /// as `LOCAL_PEERTOKEN` read it, in libbsm's order
    /// (`model::ProcessToken::fields`), and the handle of the socket at the
    /// peer's end (`sockets::peer_handle`). Answered [`Answer::Whole`],
    /// [`Answer::Bound`] or [`Answer::Refused`].
    Peer { token: [u32; 8], handle: u64 },
    /// What the proxy refused a session's connection, which `guardd`
    /// records under R-007 in the peer's session. Answered
    /// [`Answer::Recorded`].
    Refused { token: [u32; 8], what: Refusal },
    /// A session's connection signed in to the host key bound to it, the
    /// first time on that connection, which `guardd` tells under R-039 when
    /// its account has not been told of the key (`policy::hosts`). Answered
    /// [`Answer::Recorded`]. The fingerprint is the proxy's own
    /// ([`fingerprint`]) and `guardd` reads it by shape alone,
    /// [`policy::hosts::Fingerprint::parse`], so that no free text from the
    /// proxy reaches a record. `session` is the session `guardd` answered the
    /// connection bound in, which the proxy was given and gives back, so
    /// that a sign-in is told in it even where `guardd` no longer holds the
    /// peer: it is read as a session's name and no more, at most
    /// [`MAX_SESSION`] visible characters.
    Host {
        token: [u32; 8],
        fingerprint: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session: Option<String>,
    },
}

/// The longest a session's name is, as the proxy gives it back.
pub const MAX_SESSION: usize = 64;

/// A session's name as the proxy gave it back: visible ASCII, no longer than
/// [`MAX_SESSION`]; nothing otherwise.
pub fn session_name(text: &str) -> Option<&str> {
    (!text.is_empty() && text.len() <= MAX_SESSION && text.bytes().all(|b| b.is_ascii_graphic())).then_some(text)
}

impl Ask {
    /// The request for a sign-in of the connection whose peer is `token`
    /// to the host key `fingerprint` names, in the session `guardd` answered
    /// the connection bound in, if it did.
    pub fn host(token: [u32; 8], fingerprint: &policy::hosts::Fingerprint, session: Option<&str>) -> Ask {
        Ask::Host { token, fingerprint: fingerprint.as_str().to_owned(), session: session.and_then(session_name).map(str::to_owned) }
    }
}

/// The fingerprint of a host key by its wire form, the blob a session bind
/// carries, as `ssh-keygen -l` writes it after `SHA256:`.
pub fn fingerprint(host_key: &[u8]) -> policy::hosts::Fingerprint {
    use sha2::{Digest, Sha256};
    policy::hosts::Fingerprint::of_digest(&Sha256::digest(host_key).into())
}

/// What `guardd` answers. An answer with no fields is braced, because serde
/// lets a unit variant of a tagged enum through with fields it does not
/// know, where an empty struct variant refuses them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case", deny_unknown_fields)]
pub enum Answer {
    /// The socket named is this account's proxy socket now.
    Named {},
    /// A process in no session: the connection is passed on whole.
    Whole {},
    /// A process in the session `session`: passed on one message at a
    /// time, judged (`policy::agent`).
    Bound { session: String },
    /// Anything else: every request answered with failure, and why, in
    /// Guard's words.
    Refused { why: String },
    /// A refusal, or a sign-in, recorded.
    Recorded {},
    /// The request was not understood, or not answered, and why.
    Error { error: String },
}

/// What a session's connection was refused, from a set the proxy and
/// `guardd` share, so that no free text from the proxy reaches a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// A bind for forwarding the agent to another host.
    Forwarding,
    /// A connection whose first message was not a bind for signing in, as
    /// a `-R` socket's far side sends.
    Unbound,
    /// A second connection from one `ssh` process, which had its one.
    Again,
    /// A bind naming one of this Mac's own host keys.
    ThisMachine,
    /// A bind not exactly one, or a second on one connection.
    BadBind,
    /// A key added.
    Add,
    /// A key, or every key, removed.
    Remove,
    /// The agent locked or unlocked.
    Lock,
    /// A signature of anything but a sign-in to the host bound to.
    Signature,
    /// Any other request.
    Other,
    /// Not the proxy's but `guardd`'s own, at a session's connect: an SSH
    /// agent's socket of an account behind the proxy whose listener could
    /// not be told in time, refused in case it is the keys' agent's. A proxy
    /// has no cause to tell it.
    Unsure,
}

impl Refusal {
    /// Its name as written, which a record carries.
    pub fn name(self) -> &'static str {
        match self {
            Refusal::Forwarding => "forwarding",
            Refusal::Unbound => "unbound",
            Refusal::Again => "again",
            Refusal::ThisMachine => "this_machine",
            Refusal::BadBind => "bad_bind",
            Refusal::Add => "add",
            Refusal::Remove => "remove",
            Refusal::Lock => "lock",
            Refusal::Signature => "signature",
            Refusal::Other => "other",
            Refusal::Unsure => "unsure",
        }
    }

    /// The refusal a record's name stands for.
    pub fn parse(s: &str) -> Option<Refusal> {
        Refusal::ALL.into_iter().find(|r| r.name() == s)
    }

    pub const ALL: [Refusal; 11] = [
        Refusal::Forwarding,
        Refusal::Unbound,
        Refusal::Again,
        Refusal::ThisMachine,
        Refusal::BadBind,
        Refusal::Add,
        Refusal::Remove,
        Refusal::Lock,
        Refusal::Signature,
        Refusal::Other,
        Refusal::Unsure,
    ];

    /// What was tried, in words that follow "tried to".
    pub fn tried(self) -> &'static str {
        match self {
            Refusal::Forwarding => "forward your SSH agent to another host",
            Refusal::Unbound => "use your SSH agent without first binding the connection to a sign-in",
            Refusal::Again => "use your SSH agent a second time from one ssh process",
            Refusal::ThisMachine => "sign in to this Mac through your SSH agent",
            Refusal::BadBind => "bind its SSH agent connection in a form Guard does not know",
            Refusal::Add => "add a key to your SSH agent",
            Refusal::Remove => "remove a key from your SSH agent",
            Refusal::Lock => "lock or unlock your SSH agent",
            Refusal::Signature => "have your SSH agent sign something other than a sign-in",
            Refusal::Other => "ask your SSH agent for something a sign-in does not need",
            Refusal::Unsure => "use an SSH agent that Guard could not identify in time",
        }
    }
}

/// One line, as either side writes it.
pub fn line<T: Serialize>(v: &T) -> String {
    let mut s = serde_json::to_string(v).unwrap_or_else(|_| "{}".to_owned());
    s.push('\n');
    s
}

/// A request line, as `guardd` reads it.
pub fn parse_ask(line: &str) -> Result<Ask, String> {
    if line.len() > MAX_LINE {
        return Err(format!("a request is at most {MAX_LINE} bytes"));
    }
    serde_json::from_str(line.trim_end()).map_err(|e| format!("not a request: {e}"))
}

/// An answer line, as the proxy reads it.
pub fn parse_answer(line: &str) -> Result<Answer, String> {
    if line.len() > MAX_LINE {
        return Err(format!("an answer is at most {MAX_LINE} bytes"));
    }
    serde_json::from_str(line.trim_end()).map_err(|e| format!("not an answer: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each request and answer is one line, and reads back as written.
    #[test]
    fn requests_and_answers_are_one_line_each_and_read_back() {
        let token = [501, 501, 20, 501, 20, 812, 100_007, 3];
        for ask in [
            Ask::Name { socket: "/private/var/run/com.apple.launchd.a/Listeners".into() },
            Ask::Peer { token, handle: 0x1a39_faf8_726e_6146 },
            Ask::Refused { token, what: Refusal::Forwarding },
        ] {
            let l = line(&ask);
            assert_eq!(l.matches('\n').count(), 1, "{l}");
            assert!(l.len() <= MAX_LINE);
            assert_eq!(parse_ask(&l).unwrap(), ask);
        }
        for answer in [
            Answer::Named {},
            Answer::Whole {},
            Answer::Bound { session: "812.3".into() },
            Answer::Refused { why: "the process has ended".into() },
            Answer::Recorded {},
            Answer::Error { error: "no".into() },
        ] {
            assert_eq!(parse_answer(&line(&answer)).unwrap(), answer);
        }
        assert_eq!(line(&Ask::Refused { token, what: Refusal::ThisMachine }), format!("{{\"op\":\"refused\",\"token\":{:?},\"what\":\"this_machine\"}}\n", token).replace(' ', ""));
    }

    /// Anything else is refused: an unknown request or field, a token that
    /// is not eight numbers, free text where a refusal is named, a line too
    /// long.
    #[test]
    fn anything_else_is_not_a_request() {
        for bad in [
            r#"{"op":"forget"}"#,
            r#"{"op":"peer","token":[1,2,3],"handle":1}"#,
            r#"{"op":"peer","token":[1,2,3,4,5,6,7,8],"handle":1,"more":1}"#,
            r#"{"op":"refused","token":[1,2,3,4,5,6,7,8],"what":"anything I like"}"#,
            r#"{"op":"name"}"#,
            "not json",
        ] {
            assert!(parse_ask(bad).is_err(), "{bad}");
        }
        let long = format!(r#"{{"op":"name","socket":"{}"}}"#, "x".repeat(MAX_LINE));
        assert!(parse_ask(&long).is_err());
        assert!(parse_answer(r#"{"answer":"bound"}"#).is_err(), "bound names its session");
    }

    /// An answer with no fields of its own is written as its name alone,
    /// and refused with a field it does not know.
    #[test]
    fn an_answer_with_no_fields_refuses_one_it_does_not_know() {
        for (answer, name) in [(Answer::Named {}, "named"), (Answer::Whole {}, "whole"), (Answer::Recorded {}, "recorded")] {
            assert_eq!(line(&answer), format!("{{\"answer\":\"{name}\"}}\n"));
            assert_eq!(parse_answer(&format!(r#"{{"answer":"{name}"}}"#)), Ok(answer));
            for extra in [r#""why":"x""#, r#""session":"812.3""#, r#""error":"no""#] {
                let bad = format!(r#"{{"answer":"{name}",{extra}}}"#);
                assert!(parse_answer(&bad).is_err(), "{bad}");
            }
        }
    }

    /// The wire forms of four host keys made by `ssh-keygen` in a temporary
    /// folder (two ed25519, an ECDSA and an RSA, one fingerprint
    /// with a `+` and one with a `/`), and the fingerprints `ssh-keygen -lf`
    /// printed for them: each blob is the second field of its public key
    /// file in hex, so the expected values come from no code tested here.
    const VECTORS: [(&str, &str); 4] = [
        ("0000000b7373682d65643235353139000000209ecec4d5febf89689513944fbaa3f3a4cc85f195f32107daf8392ec1f3d9048e", "gP25D2XRn9dufnxg5clSA93vpX4mP5G3ujfNaRROIa8"),
        ("0000000b7373682d6564323535313900000020c73324ee37874fc1de80b487c8b3ebf241f09263d7c09e353d8e2016be543d2f", "9NFtp7Zl6ZHq+vaHut1FlKb+d6hih53q3t1sFzYjusw"),
        (
            "0000001365636473612d736861322d6e69737470323536000000086e697374703235360000004104afe6ba16675371b33f867402048d65be231c443a641d0c8ce64a71d053caf56460832c990d255af2df0041abc431fb2db30ba45a31503fe8aa081fc988c5efc5",
            "u6ydQN5dk7O5gKHFQ0gokcU8wZ7oOCeEH1q/RfL40uU",
        ),
        (
            "000000077373682d727361000000030100010000010100def73d6a4870330db712ccc00e6eb4d1eacb5a413e379c926c7c4603b2a68763db0d0738476ba29508147a4f621e432ee5a21e9a93e43f850e8814a7d56f7a1f8448ba1f12a7d5a6f6f63eaa0800541f7e91f683fefb82f93b1204eede72f564b9b99131f8e77b83e048ace820fa4677bf873db7a93ceed04f7f999e0851628a1317be9235e5806d58035bc74d1029e326f596ff8eda2950d6be59cc0b3147c67299ec420424dd3ea584b9c8a3c04d452964bf3fdcdce8046365b166f03731a8d5a63c13bb006eb1a1a6e930dadfc096d6f7f1873f269f8a291e67bff9559ccd8c2be03f51d1c2f5d73b686c137fd02d9ac9e951a2cf63ea4ad35cdce25e61e1",
            "JJVijxgxZDJ6sIpVq9yxsmmFEvdhEIykDAb2oHin79E",
        ),
    ];

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    /// The fingerprint of a host key's wire form equals the one `ssh-keygen
    /// -lf` printed for the key.
    #[test]
    fn a_host_keys_fingerprint_is_the_one_ssh_keygen_prints() {
        for (blob, printed) in VECTORS {
            let blob = unhex(blob);
            assert_eq!(fingerprint(&blob).as_str(), printed);
            let mut other = blob.clone();
            other[blob.len() - 1] ^= 1;
            assert_ne!(fingerprint(&other).as_str(), printed, "one bit of the key");
        }
    }

    /// A sign-in is asked in one line from the proxy's own fingerprint and
    /// read back; the wire carries the fingerprint's text alone, and the
    /// shape is checked where it is read, over arbitrary text.
    #[test]
    fn a_sign_in_is_asked_in_one_line_and_its_fingerprint_is_checked_by_shape() {
        let token = [501, 501, 20, 501, 20, 812, 100_007, 3];
        let f = fingerprint(&unhex(VECTORS[1].0));
        let ask = Ask::host(token, &f, None);
        let l = line(&ask);
        assert_eq!(l, format!("{{\"op\":\"host\",\"token\":{:?},\"fingerprint\":\"{}\"}}\n", token, VECTORS[1].1).replace(' ', ""));
        assert!(l.len() <= MAX_LINE);
        assert_eq!(parse_ask(&l), Ok(ask));
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let pool: Vec<char> = "AZaz09+/=-_ \"\\\u{e9}".chars().collect();
        for _ in 0..5_000 {
            let n = if next() % 2 == 0 { 43 } else { (next() % 60) as usize };
            let text: String = (0..n).map(|_| pool[(next() % pool.len() as u64) as usize]).collect();
            let wire = serde_json::to_string(&Ask::Host { token, fingerprint: text.clone(), session: None }).unwrap();
            let Ok(Ask::Host { fingerprint: got, .. }) = parse_ask(&wire) else { panic!("{wire}") };
            assert_eq!(got, text);
            let shaped = text.chars().count() == 43 && text.len() == 43 && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/');
            assert_eq!(policy::hosts::Fingerprint::parse(&got).is_some(), shaped, "{text:?}");
        }
        for bad in [
            format!(r#"{{"op":"host","token":[1,2,3,4,5,6,7,8],"fingerprint":"{}","more":1}}"#, VECTORS[0].1),
            r#"{"op":"host","token":[1,2,3],"fingerprint":"x"}"#.to_owned(),
            r#"{"op":"host","token":[1,2,3,4,5,6,7,8]}"#.to_owned(),
            r#"{"op":"host","token":[1,2,3,4,5,6,7,8],"fingerprint":43}"#.to_owned(),
            format!(r#"{{"op":"host","token":[1,2,3,4,5,6,7,8],"fingerprint":"{}"}}"#, "A".repeat(MAX_LINE)),
        ] {
            assert!(parse_ask(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn each_refusal_is_named_and_worded() {
        for r in Refusal::ALL {
            assert_eq!(Refusal::parse(r.name()), Some(r));
            assert!(!r.tried().is_empty() && !r.tried().ends_with('.'));
            assert_eq!(serde_json::to_string(&r).unwrap(), format!("\"{}\"", r.name()));
        }
        assert_eq!(Refusal::parse("forward"), None);
    }

    /// The session a sign-in is asked in rides the line when there is one,
    /// is none past its bound or when it is not visible ASCII, and a request
    /// from before it is read as having none.
    #[test]
    fn a_sign_in_names_its_session_within_bounds() {
        let token = [501, 501, 20, 501, 20, 812, 100_007, 3];
        let f = fingerprint(&unhex(VECTORS[1].0));
        let ask = Ask::host(token, &f, Some("812.3"));
        let l = line(&ask);
        assert!(l.contains(r#","session":"812.3""#) && l.len() <= MAX_LINE, "{l}");
        assert_eq!(parse_ask(&l), Ok(ask));
        let long = "9".repeat(MAX_SESSION);
        assert!(matches!(Ask::host(token, &f, Some(&long)), Ask::Host { session: Some(_), .. }));
        for bad in ["9".repeat(MAX_SESSION + 1), String::new(), "a b".to_owned(), "a\nb".to_owned(), "caf\u{e9}".to_owned(), "a\u{0}b".to_owned()] {
            assert!(matches!(Ask::host(token, &f, Some(&bad)), Ask::Host { session: None, .. }), "{bad:?}");
        }
        let old = format!(r#"{{"op":"host","token":[1,2,3,4,5,6,7,8],"fingerprint":"{}"}}"#, VECTORS[0].1);
        assert!(matches!(parse_ask(&old), Ok(Ask::Host { session: None, .. })));
        let wide = format!(r#"{{"op":"host","token":[1,2,3,4,5,6,7,8],"fingerprint":"{}","session":{}}}"#, VECTORS[0].1, 7);
        assert!(parse_ask(&wide).is_err());
        assert_eq!(session_name("812.3"), Some("812.3"));
    }
}
