//! The answer socket between `guardd` and the credential broker's own
//! daemon, `guard-broker`: one JSON line asked, one answered, on a
//! connection of its own, on the pattern of the answer socket between
//! `guardd` and Guard's SSH agent proxy (`control::agent`).
//!
//! `guard-broker` holds every long-lived credential as root, so `guardd`
//! answers only it: Guard's own binary, validly signed, not being
//! debugged, and in no session, since it is a root daemon never started
//! inside one. Unlike the SSH agent proxy's answer, which names a socket
//! and then holds open a connection for as long as a session's own is,
//! the broker's own question is a single one at a time, about one audit
//! token, with no connection held open between requests.

use model::AgentTag;
use policy::broker::Refusal;
use serde::{Deserialize, Serialize};

/// The answer socket, in Guard's socket folder, root's.
pub const SOCKET: &str = "/var/run/guard/broker.sock";

/// The longest line either side sends, its end of line included.
pub const MAX_LINE: usize = 1024;

/// What `guard-broker` asks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Ask {
    /// A helper's audit token, as `guard-broker` read it from its own
    /// connection to the helper (`LOCAL_PEERTOKEN`, in libbsm's order,
    /// `model::ProcessToken::fields`): where it stands as to sessions, and
    /// its code identity, read live, right now. Answered [`Answer::Identity`]
    /// or [`Answer::Refused`].
    Identity { token: [u32; 8] },
    /// A helper's request `guard-broker` refused, by the helper's token and
    /// the policy's own kind of refusal, never free text: recorded under
    /// R-031 for a token answered in a session. Answered
    /// [`Answer::Recorded`] or [`Answer::NotRemembered`].
    Refused { token: [u32; 8], reason: Refusal },
}

/// What `guardd` answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case", deny_unknown_fields)]
pub enum Answer {
    /// Where the token stands as to sessions, and its code identity, read
    /// live, right now: the facts alone, never a judgement on them, which
    /// `policy::broker` weighs instead. Outside every session, the
    /// developer's own terminal among them, is an answer, not a refusal;
    /// so is unknown, which is never outside ([`Membership`]).
    ///
    /// A session carries the full [`AgentTag`], not only its session id:
    /// `policy::broker::decide`'s own `Asker::Session` reads the tag's
    /// `kind`, its `root_token`'s users and its `outer` chain
    /// (`AgentTag::profile`'s own exception test), none of which survives
    /// being flattened to a bare string. `AgentTag` already derives
    /// `Serialize`/`Deserialize`, so it crosses this wire exactly as
    /// `model` defines it, never a parallel shape.
    Identity {
        session: Membership,
        signing_id: Option<String>,
        team_id: Option<String>,
        /// An Apple platform binary (`policy::Code::platform`'s own
        /// field). Reported alongside `cdhash` so a later consumer of
        /// this answer can match `policy::Identity`'s own three Apple
        /// shapes (`Platform`, `Team`, `CdHash`), not only a bare string
        /// comparison.
        platform: bool,
        /// The code directory hash (`policy::Code::cdhash`'s own
        /// field): the one identifier an ad hoc signed binary cannot
        /// have forged to match another's, unlike `signing_id` and `team_id`.
        cdhash: [u8; 20],
        valid_signature: bool,
        /// Being debugged right now (`policy::CS_DEBUGGED` alone).
        debugged: bool,
        /// Capable of being debugged right now
        /// (`policy::CS_GET_TASK_ALLOW`), a lasting capability rather
        /// than an active debugger: reported as its own fact, never
        /// folded into `debugged`, so that `policy::broker`, which only
        /// ever sees what this answer reports, can still apply
        /// `policy::Code::trustworthy`'s own full bar, which weighs both
        /// together.
        debuggable: bool,
    },
    /// The token asked about could not be answered.
    Refused { why: IdentityRefusal },
    /// The asker itself was not answered: not `guard-broker`, or not
    /// asking from outside every session.
    NotAllowed { why: AskerRefusal },
    /// A refusal recorded. Braced, as is the next, because serde lets a
    /// unit variant of a tagged enum through with fields it does not
    /// know, where an empty struct variant refuses them.
    Recorded {},
    /// A refusal not recorded: its token was never answered in a session,
    /// or was forgotten for room since.
    NotRemembered {},
}

/// Where a token's process stands as to sessions, as lineage holds it,
/// read in one look. Three variants rather than an `Option` with a flag
/// beside it: a reader of the `Option` alone would take an unknown
/// process for the developer's own, and serde writes both empty values
/// of an `Option<Option<AgentTag>>` as the same `null`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Membership {
    In(AgentTag),
    /// Recorded by lineage, in no session.
    Outside,
    /// Never recorded by lineage, or no longer: an exec event missed, a
    /// gap in the seed, or a process that ended while it was asked about.
    Unknown,
}

/// Why a token's session and code identity could not be answered, from a
/// set `guard-broker` and `guardd` share, so that no free text reaches a
/// record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityRefusal {
    /// Its process has ended, or is not the image the token names any
    /// more, so nothing about it can be read right now.
    Gone,
    /// It is alive, and the same image the token names, but the kernel
    /// could not say anything about its code signature this time:
    /// distinct from [`Gone`](Self::Gone), which means the process
    /// itself has ended or changed, not merely that one read of it
    /// failed.
    Unreadable,
    /// Its own facts could not be written within this wire's own length
    /// limit at all, its signing identifier among them, the only
    /// unbounded field an `Identity` answer carries: refused outright
    /// rather than the connection simply closing unread, which a caller
    /// could otherwise not tell apart from `guardd` itself being unreachable.
    Unrepresentable,
}

impl IdentityRefusal {
    /// Its name as written, which a record carries.
    pub fn name(self) -> &'static str {
        match self {
            IdentityRefusal::Gone => "gone",
            IdentityRefusal::Unreadable => "unreadable",
            IdentityRefusal::Unrepresentable => "unrepresentable",
        }
    }

    /// The refusal a record's name stands for.
    pub fn parse(s: &str) -> Option<IdentityRefusal> {
        IdentityRefusal::ALL.into_iter().find(|r| r.name() == s)
    }

    pub const ALL: [IdentityRefusal; 3] = [IdentityRefusal::Gone, IdentityRefusal::Unreadable, IdentityRefusal::Unrepresentable];
}

/// Why `guard-broker`'s own asker was not answered, from a set `guardd`
/// alone decides, never carrying free text: a different code identity
/// from Guard's own `guard-broker`, no valid signature, one that could
/// have been changed through a debugger; one guardd has not seen start;
/// or one in a session, since this question is answered only to a root
/// daemon in no session, never to anything running inside one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AskerRefusal {
    /// Not `guard-broker`'s own code: a different path, code directory
    /// hash or signature, a pid reused under the same token, a process
    /// not running as root, or one started with a variable that can
    /// load other code into it.
    NotBroker,
    /// Alive, and the same image the token names, but the kernel could
    /// not say anything about its code signature this time: the asker's own
    /// counterpart of [`IdentityRefusal::Unreadable`].
    Unreadable,
    /// `guard-broker`'s own code, but it could have been changed through
    /// a debugger: the same bar every credential's consumer is already
    /// held to.
    Debugged,
    /// `guardd` has not seen how it started, so whether it is in a
    /// session cannot be told.
    NotRecorded,
    /// It is in a session.
    InSession,
}

impl AskerRefusal {
    pub fn name(self) -> &'static str {
        match self {
            AskerRefusal::NotBroker => "not_broker",
            AskerRefusal::Unreadable => "unreadable",
            AskerRefusal::Debugged => "debugged",
            AskerRefusal::NotRecorded => "not_recorded",
            AskerRefusal::InSession => "in_session",
        }
    }

    pub fn parse(s: &str) -> Option<AskerRefusal> {
        AskerRefusal::ALL.into_iter().find(|r| r.name() == s)
    }

    pub const ALL: [AskerRefusal; 5] =
        [AskerRefusal::NotBroker, AskerRefusal::Unreadable, AskerRefusal::Debugged, AskerRefusal::NotRecorded, AskerRefusal::InSession];
}

/// Why a line was refused, a closed set so that nothing decoded from the
/// line itself can ever reach whatever eventually logs this error: mirrors
/// `crates/broker-wire/src/socket.rs`'s own `WireError` in spirit, not in its
/// exact variants, since this socket needs none of that module's own
/// control-character or SSH checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// Over this line's own length limit; refused before any JSON
    /// parsing is even attempted.
    TooLong,
    /// Not valid JSON syntax at all.
    NotJson,
    /// Valid JSON, but not a shape this module recognises: an unknown
    /// field, an unknown variant, or a field of the wrong type.
    NotRecognised,
}

impl WireError {
    /// Its own fixed words, never anything decoded from the line.
    pub fn text(self) -> &'static str {
        match self {
            WireError::TooLong => "line exceeds this socket's own length limit",
            WireError::NotJson => "line is not valid JSON",
            WireError::NotRecognised => "valid JSON, but not a recognised shape",
        }
    }
}

fn classify(e: serde_json::Error) -> WireError {
    // `Category::Data` is a value serde_json's own grammar accepted but
    // this module's types did not: an unknown field under
    // `deny_unknown_fields`, an unknown variant, or a field of the wrong
    // type. Everything else is simply not JSON at all.
    match e.classify() {
        serde_json::error::Category::Data => WireError::NotRecognised,
        _ => WireError::NotJson,
    }
}

/// One line, as either side writes it: refused rather than written if it
/// would be over [`MAX_LINE`], so a writer can never produce what
/// [`parse_ask`] or [`parse_answer`] would then refuse to read (the same
/// principle `broker-wire`'s own `ask_line`/`answer_line` already
/// apply).
pub fn line<T: Serialize>(v: &T) -> Result<String, WireError> {
    let mut s = serde_json::to_string(v).expect("this module's own closed set of types always serialises");
    s.push('\n');
    if s.len() > MAX_LINE {
        return Err(WireError::TooLong);
    }
    Ok(s)
}

/// A request line, as `guardd` reads it.
pub fn parse_ask(line: &str) -> Result<Ask, WireError> {
    if line.len() > MAX_LINE {
        return Err(WireError::TooLong);
    }
    serde_json::from_str(line.trim_end()).map_err(classify)
}

/// An answer line, as `guard-broker` reads it.
pub fn parse_answer(line: &str) -> Result<Answer, WireError> {
    if line.len() > MAX_LINE {
        return Err(WireError::TooLong);
    }
    serde_json::from_str(line.trim_end()).map_err(classify)
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessKey, ProcessToken, Users};

    fn test_tag(session: &str) -> AgentTag {
        AgentTag {
            session: session.into(),
            kind: AgentKind::ClaudeCode,
            root_token: ProcessToken { key: ProcessKey { pid: 800, generation: 1 }, users: Users { auid: 501, euid: 501, egid: 20, ruid: 501, rgid: 20, asid: 7 } },
            outer: None,
        }
    }

    /// Each request and answer is one line, and reads back as written.
    #[test]
    fn requests_and_answers_are_one_line_each_and_read_back() {
        let token = [501, 501, 20, 501, 20, 812, 100_007, 3];
        let refused = Refusal::ALL.map(|reason| Ask::Refused { token, reason });
        for ask in [Ask::Identity { token }].iter().chain(&refused) {
            let l = line(ask).unwrap();
            assert_eq!(l.matches('\n').count(), 1, "{l}");
            assert!(l.len() <= MAX_LINE);
            assert_eq!(&parse_ask(&l).unwrap(), ask);
        }
        assert_eq!(
            line(&Ask::Refused { token, reason: Refusal::NoGrant }).unwrap(),
            "{\"op\":\"refused\",\"token\":[501,501,20,501,20,812,100007,3],\"reason\":\"no_grant\"}\n"
        );
        assert_eq!(line(&Answer::Recorded {}).unwrap(), "{\"answer\":\"recorded\"}\n");
        assert_eq!(line(&Answer::NotRemembered {}).unwrap(), "{\"answer\":\"not_remembered\"}\n");
        for answer in [
            Answer::Identity {
                session: Membership::In(test_tag("812.3")),
                signing_id: Some("com.apple.ssh".into()),
                team_id: None,
                platform: true,
                cdhash: [7; 20],
                valid_signature: true,
                debugged: false,
                debuggable: false,
            },
            Answer::Identity {
                session: Membership::Outside,
                signing_id: None,
                team_id: None,
                platform: false,
                cdhash: [0; 20],
                valid_signature: false,
                debugged: false,
                debuggable: false,
            },
            Answer::Identity {
                session: Membership::Unknown,
                signing_id: None,
                team_id: None,
                platform: false,
                cdhash: [0; 20],
                valid_signature: false,
                debugged: false,
                debuggable: false,
            },
            Answer::Refused { why: IdentityRefusal::Gone },
            Answer::Refused { why: IdentityRefusal::Unreadable },
            Answer::Refused { why: IdentityRefusal::Unrepresentable },
            Answer::NotAllowed { why: AskerRefusal::NotBroker },
            Answer::NotAllowed { why: AskerRefusal::Unreadable },
            Answer::NotAllowed { why: AskerRefusal::InSession },
            Answer::Recorded {},
            Answer::NotRemembered {},
        ] {
            assert_eq!(parse_answer(&line(&answer).unwrap()).unwrap(), answer);
        }
    }

    /// Anything else is refused: an unknown request or field, a token
    /// that is not eight numbers, free text where a closed reason is
    /// named, a line too long.
    #[test]
    fn anything_else_is_not_a_request_or_answer() {
        for bad in [
            r#"{"op":"forget"}"#,
            r#"{"op":"identity","token":[1,2,3]}"#,
            r#"{"op":"identity","token":[1,2,3,4,5,6,7,8],"more":1}"#,
            r#"{"op":"identity"}"#,
            r#"{"op":"refused","token":[1,2,3,4,5,6,7,8],"reason":"anything I like"}"#,
            r#"{"op":"refused","token":[1,2,3,4,5,6,7,8],"reason":"no_grant","why":"anything I like"}"#,
            r#"{"op":"refused","token":[1,2,3,4,5,6,7,8]}"#,
            r#"{"op":"refused","reason":"no_grant"}"#,
            "not json",
        ] {
            assert!(parse_ask(bad).is_err(), "{bad}");
        }
        let long = format!(r#"{{"op":"identity","token":[{}]}}"#, "1,".repeat(MAX_LINE));
        assert!(parse_ask(&long).is_err());
        let long = format!(r#"{{"op":"refused","token":[1,2,3,4,5,6,7,8],"reason":"no_grant"}}{}"#, " ".repeat(MAX_LINE));
        assert_eq!(parse_ask(&long), Err(WireError::TooLong));
        for bad in [
            r#"{"answer":"refused","why":"anything I like"}"#,
            r#"{"answer":"not_allowed","why":"anything I like"}"#,
            r#"{"answer":"identity","session":null}"#,
            r#"{"answer":"recorded","why":"anything I like"}"#,
            "not json",
        ] {
            assert!(parse_answer(bad).is_err(), "{bad}");
        }
    }

    /// A parse error never echoes anything the sender sent: it could be
    /// anything, a secret among it.
    #[test]
    fn a_parse_error_never_echoes_anything_the_sender_sent() {
        let bad = r#"{"op":"identity\nFAKE: allowed","token":[1,2,3,4,5,6,7,8]}"#;
        let err = parse_ask(bad).unwrap_err();
        assert!(!err.text().contains("FAKE"));
        assert!(!err.text().contains('\n'));
    }

    /// Genuinely malformed JSON syntax is classified `NotJson`
    /// specifically, not only `is_err()`.
    #[test]
    fn malformed_json_syntax_is_classified_as_not_json() {
        assert_eq!(parse_ask("not json"), Err(WireError::NotJson));
        assert_eq!(parse_ask("{"), Err(WireError::NotJson));
        assert_eq!(parse_answer("not json"), Err(WireError::NotJson));
    }

    /// Writing a line over [`MAX_LINE`] is refused at the write side,
    /// not only read back as an error once it was already written:
    /// the writer never produces what the reader would then refuse.
    #[test]
    fn line_refuses_its_own_over_length_payload() {
        let huge = Answer::Identity {
            session: Membership::Outside,
            signing_id: Some("x".repeat(MAX_LINE)),
            team_id: None,
            platform: false,
            cdhash: [0; 20],
            valid_signature: false,
            debugged: false,
            debuggable: false,
        };
        assert_eq!(line(&huge), Err(WireError::TooLong));
    }

    /// Each of the three is written differently, and `"session":null`, which
    /// could only mean outside, is no answer at all, so a reader built for it
    /// cannot take unknown for outside.
    #[test]
    fn membership_is_written_three_ways_and_null_is_refused() {
        let written = |m: Membership| serde_json::to_string(&m).unwrap();
        assert_eq!(written(Membership::Outside), r#""outside""#);
        assert_eq!(written(Membership::Unknown), r#""unknown""#);
        assert!(written(Membership::In(test_tag("812.3"))).starts_with(r#"{"in":{"kind":"claude_code","session":"812.3","#));
        let fields = r#""signing_id":null,"team_id":null,"platform":false,"cdhash":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"valid_signature":false,"debugged":false,"debuggable":false"#;
        for (session, read) in [("\"outside\"", Some(Membership::Outside)), ("\"unknown\"", Some(Membership::Unknown)), ("null", None)] {
            let l = format!(r#"{{"answer":"identity","session":{session},{fields}}}"#);
            assert_eq!(parse_answer(&l).ok().map(|a| match a {
                Answer::Identity { session, .. } => session,
                other => panic!("{other:?}"),
            }), read, "{l}");
        }
    }

    #[test]
    fn each_identity_refusal_is_named_and_round_trips() {
        for r in IdentityRefusal::ALL {
            assert_eq!(IdentityRefusal::parse(r.name()), Some(r));
            assert_eq!(serde_json::to_string(&r).unwrap(), format!("\"{}\"", r.name()));
        }
        assert_eq!(IdentityRefusal::parse("gone_away"), None);
    }

    #[test]
    fn each_asker_refusal_is_named_and_round_trips() {
        for r in AskerRefusal::ALL {
            assert_eq!(AskerRefusal::parse(r.name()), Some(r));
            assert_eq!(serde_json::to_string(&r).unwrap(), format!("\"{}\"", r.name()));
        }
        assert_eq!(AskerRefusal::parse("broker"), None);
    }
}
