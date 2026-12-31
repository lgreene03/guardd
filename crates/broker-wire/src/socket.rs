//! The helper's socket to the broker: one JSON line each way, on the
//! pattern `control::agent` already uses for `guardd`'s own answer
//! socket to the SSH agent proxy (`crates/control/src/agent.rs`).
//! Unknown fields are refused, and a line over its own length limit is
//! refused before any JSON parsing is even attempted, exactly as that
//! module does, so that nothing the helper writes, which runs inside
//! whatever session asked for a credential, ever reaches past this
//! module's own closed set of fields and reasons.
//!
//! There is deliberately no field naming which tool is asking: `guardd`
//! tells the broker a helper's own session, so the broker never has to take the
//! helper's own word for what is asking it. [`Reason`] is a closed set rather
//! than a string, so a refusal can never echo back anything the helper itself
//! sent (`control::agent::Refusal`'s own reasoning, followed here).
//!
//! SSH is left out of [`Issued`]: whether a broker certificate ever
//! reaches a session through this socket at all, rather than only
//! through the existing SSH agent proxy, has not been decided, so no
//! shape is guessed at here. An SSH-scoped [`Ask`] is refused outright
//! by [`parse_ask`] for the same, still-undecided reason, rather than
//! being accepted only to have nothing in [`Issued`] able to answer it.

use policy::broker::Scope;
use serde::{Deserialize, Serialize};

/// The socket `guard-cred` reaches `guard-broker` on. Never another
/// daemon's path: a daemon removes whatever socket is at its own path
/// before it binds, so two sharing one would remove each other's.
pub const SOCKET: &str = "/var/run/guard/cred.sock";

/// The longest line a helper may send asking for a credential.
pub const MAX_ASK_LINE: usize = 16 * 1024;

/// The longest line the broker may send answering one. Named
/// separately from [`MAX_ASK_LINE`], even though both start at the
/// same value, since the two directions carry different payloads (a
/// request's own scope versus an issued credential) and nothing ties
/// their sizes together: an AWS session policy document can run to
/// several kilobytes once JSON-escaped, and AWS's own documentation
/// declines to give session tokens a maximum size at all, so both
/// limits are generous rather than copied from `control::agent`'s own
/// much smaller session id and audit token payloads.
pub const MAX_ANSWER_LINE: usize = 16 * 1024;

/// What the helper asks for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Ask {
    /// A short-lived credential for `requested`'s own provider.
    /// `target` is the account or repository the request is for,
    /// exactly as the tool names it (an AWS profile, or git's own host
    /// and path joined); kept as a plain string with no shape checked
    /// here, the same way `policy::broker`'s own scopes leave shape to
    /// the steps that actually reach a provider. [`parse_ask`] still
    /// refuses it, and every free text field inside `requested`, if any
    /// contains a control character: these may reach the decision log, notifier
    /// and History, and nothing a helper sends should ever reach those raw.
    Credential { target: Option<String>, requested: Scope },
}

/// What the broker answers.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case", deny_unknown_fields)]
pub enum Answer {
    /// A credential issued, and when it stops being good, as a plain
    /// Unix epoch second count: this socket is Guard's own, neither
    /// git's nor AWS's, so there is no footgun here to hold the two
    /// providers' own expiry shapes apart from (`crate::git` and `crate::aws`
    /// format each provider's own answer). `crate::Expiry` rather than a plain
    /// `u64`: a `0` or `u64::MAX` would be exactly the "never expires" values
    /// git's own `password_expiry_utc` would misread them as (`crate::git`'s
    /// own doc comment), so both are made unrepresentable here at the
    /// source, before either provider's own formatter ever sees them.
    Granted { issued: Issued, expires_unix: crate::Expiry },
    /// Refused, naming a reason from a closed set.
    Refused { reason: Reason },
}

/// A hand-rolled `Debug` so that a stray `{:?}` on an `Answer` can
/// never print a real credential: delegates to [`Issued`]'s own
/// redacting `Debug` for a grant, and to `Reason`'s own harmless,
/// derived one for a refusal.
impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Answer::Granted { issued, expires_unix } => f.debug_struct("Granted").field("issued", issued).field("expires_unix", expires_unix).finish(),
            Answer::Refused { reason } => f.debug_struct("Refused").field("reason", reason).finish(),
        }
    }
}

/// A credential actually issued, shaped by its own provider.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case", deny_unknown_fields)]
pub enum Issued {
    Aws { access_key_id: String, secret_access_key: String, session_token: String },
    #[serde(rename = "github")]
    GitHub { token: String },
}

/// A hand-rolled `Debug` that never prints the real secret it carries: the
/// derived one would print a full access key, secret key and token.
impl std::fmt::Debug for Issued {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Issued::Aws { .. } => f.debug_struct("Issued::Aws").field("access_key_id", &"[redacted]").field("secret_access_key", &"[redacted]").field("session_token", &"[redacted]").finish(),
            Issued::GitHub { .. } => f.debug_struct("Issued::GitHub").field("token", &"[redacted]").finish(),
        }
    }
}

/// Why a request was refused, a closed set so that no free text from
/// the helper, and nothing it asked for, can ever reach this field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// This session is not eligible to ask the broker for anything
    /// right now (`policy::broker`'s own "not eligible" and "unknown
    /// session" cases alike). Worded "right now" rather than as a flat
    /// refusal: a session this module could not yet identify at all is
    /// folded into the same case, and that gap in telling who asks may
    /// close on a later ask from the same session, not only ever stay
    /// closed.
    NotEligible,
    /// Nothing granted fits this request: no grant at all, one that
    /// has expired, one for a different grantee, or one whose overlap
    /// with what was actually moved in does not cover it.
    NothingGranted,
    /// The broker, `guardd` or the store could not be reached or
    /// trusted, or a provider itself refused the request on its own
    /// terms (AWS STS's own `MalformedPolicyDocument` or
    /// `PackedPolicyTooLarge`, for example): not only that a part
    /// is down or untrusted.
    Unavailable,
}

impl Reason {
    /// Its own words, never the helper's.
    pub fn text(self) -> &'static str {
        match self {
            Reason::NotEligible => "this session is not eligible to ask the broker for anything right now",
            Reason::NothingGranted => "nothing granted fits this request",
            Reason::Unavailable => "the broker, guardd, the store or a provider could not serve this request: unreachable, untrusted, or refused on its own terms",
        }
    }
}

/// Why a line was refused, a closed set so that nothing decoded from
/// the line itself, including an embedded newline or another field's
/// own value, can ever reach whatever eventually logs this error: an unknown
/// variant literally named to look like a second, fake log line would come back
/// inside serde's own raw error message.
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
    /// Recognised, but a free text field inside it carries a control
    /// character.
    ControlCharacter,
    /// An SSH-scoped ask, refused outright: see this module's own top
    /// comment.
    SshNotServedHere,
}

impl WireError {
    /// Its own fixed words, never anything decoded from the line.
    pub fn text(self) -> &'static str {
        match self {
            WireError::TooLong => "line exceeds this socket's own length limit",
            WireError::NotJson => "line is not valid JSON",
            WireError::NotRecognised => "valid JSON, but not a recognised shape",
            WireError::ControlCharacter => "a free text field contains a control character",
            WireError::SshNotServedHere => "an SSH credential ask is not served over this socket",
        }
    }
}

/// A character this module refuses wherever a free text field crosses
/// this socket, outside `AwsScope.session_policy`'s own narrower check
/// below: every control character, by Unicode's own definition
/// (`char::is_control`, which is category `Cc`, both C0, below `0x20`
/// and `0x7F` DEL, and C1, `0x80` to `0x9F`, so this alone already
/// covers NEL `U+0085` and CSI `U+009B`, the two a single-byte check, `b < 0x20
/// || b == 0x7f`, would miss), plus a wider set of code points
/// outside `Cc`: the bidi control characters (`U+061C`, `U+200E`, `U+200F`,
/// `U+202A`-`U+202E`, `U+2066`-`U+2069`, the exact set the real
/// "Trojan Source" attack used, since RLI and PDI reorder displayed
/// text the same way RLO does, so blocking only `U+202E` would not
/// close this), the zero-width and other invisible characters
/// (`U+00AD` soft hyphen, `U+180E`, `U+200B`-`U+200D`,
/// `U+2060`-`U+2064`, `U+FEFF`), the Hangul filler characters
/// (`U+115F`, `U+1160`, `U+3164`, `U+FFA0`), the interlinear annotation
/// characters (`U+FFF9`-`U+FFFB`), and the Unicode tag block
/// (`U+E0000`-`U+E007F`, which can smuggle invisible ASCII and matters
/// anywhere this text later reaches a language model), alongside the
/// line and paragraph separators (`U+2028`, `U+2029`). Every one of these can
/// forge a fake log line in some viewer, or make displayed text differ from
/// what it actually is, once a field carrying one reaches the decision log,
/// notifier or block card; `serde_json` itself only escapes the C0 control
/// range on output, so none of these would be escaped there either.
fn is_forbidden_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}'
                | '\u{061c}'
                | '\u{115f}'..='\u{1160}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206f}'
                | '\u{3164}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

fn has_forbidden_char(s: &str) -> bool {
    s.chars().any(is_forbidden_char)
}

/// `AwsScope.session_policy`'s own, narrower check: AWS's own
/// `CreatePolicy` API reference gives policy document content the
/// grammar `[\t\n\r\u{20}-\u{ff}]+` (confirmed against AWS's own
/// regex, which spells out `\u0009\u000A\u000D` plus ` `-`ÿ`), so a
/// real, pretty-printed, tab-indented, multi-line JSON policy document
/// is legitimate here in a way it is nowhere else this module checks:
/// the general [`has_forbidden_char`] above would wrongly refuse a real
/// tab, LF or CR. This still refuses every other control character
/// (`0x7F` DEL and the `0x80`-`0x9F` C1 range included, even though
/// they sit inside AWS's own quoted `\u{20}-\u{ff}` range, since that
/// range is written numerically and a close reading of AWS's own
/// grammar is no reason to let a real forging character back in), and,
/// matching AWS's own grammar exactly rather than only closing the two
/// concrete problems above, refuses anything past `U+00FF` too, which also
/// already excludes every one of [`is_forbidden_char`]'s own Unicode cases, all
/// of which are themselves past `U+00FF`.
fn session_policy_is_clean(s: &str) -> bool {
    s.chars().all(|c| matches!(c, '\t' | '\n' | '\r') || (u32::from(c) <= 0xFF && !c.is_control()))
}

/// Every free text field inside a scope, across all three providers.
fn scope_is_clean(s: &Scope) -> bool {
    match s {
        Scope::Aws(a) => !has_forbidden_char(&a.role) && a.session_policy.as_deref().is_none_or(session_policy_is_clean),
        Scope::GitHub(g) => g.repositories.iter().chain(g.permissions.iter()).all(|s| !has_forbidden_char(s)),
        // Dead until SSH is served over this socket at all: `parse_ask`
        // refuses every SSH-scoped ask outright, before this function
        // is ever reached (this module's own top comment), so this arm
        // cannot be hit today. Left in rather than removed, since the
        // match stays exhaustive either way and the real socket-serving
        // step may lift that refusal later.
        Scope::Ssh(s) => s.principals.iter().all(|p| !has_forbidden_char(p)),
    }
}

fn classify(e: serde_json::Error) -> WireError {
    // `Category::Data` is a value serde_json's own grammar accepted but
    // this module's types did not: an unknown variant, an unknown
    // field under `deny_unknown_fields`, or a field of the wrong type.
    // Everything else, `Syntax`, `Eof`, and `Io` (the last of which
    // `from_str` cannot actually produce), is simply not JSON at all.
    match e.classify() {
        serde_json::error::Category::Data => WireError::NotRecognised,
        _ => WireError::NotJson,
    }
}

/// A line being written, never past the room it was made with: a buffer that
/// grew would leave its shorter self, a secret in it, in freed memory.
struct Line(Vec<u8>);

impl std::io::Write for Line {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if b.len() > self.0.capacity() - self.0.len() {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        self.0.extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn sized_line<T: Serialize>(v: &T, max: usize) -> Result<String, WireError> {
    let mut line = Line(Vec::with_capacity(max));
    // This module's own closed set of types always serialises, so what fails
    // is the room.
    if serde_json::to_writer(&mut line, v).is_err() || line.0.len() >= max {
        line.0.fill(0);
        // Not left out as a write that nothing reads.
        std::hint::black_box(&line.0);
        return Err(WireError::TooLong);
    }
    line.0.push(b'\n');
    Ok(String::from_utf8(line.0).expect("JSON is written as UTF-8"))
}

/// One request line, as the helper writes it: refused rather than
/// written if it would be over [`MAX_ASK_LINE`], so a writer can never
/// produce what [`parse_ask`] would then refuse to read.
pub fn ask_line(v: &Ask) -> Result<String, WireError> {
    sized_line(v, MAX_ASK_LINE)
}

/// One answer line, as the broker writes it: refused rather than
/// written if it would be over [`MAX_ANSWER_LINE`], so a writer can
/// never produce what [`parse_answer`] would then refuse to read.
pub fn answer_line(v: &Answer) -> Result<String, WireError> {
    sized_line(v, MAX_ANSWER_LINE)
}

/// A request line, as the broker reads it: refused by length before any
/// JSON is even attempted, then refused if it names an SSH scope (this
/// module's own top comment) or carries a control character in any
/// free text field.
pub fn parse_ask(line: &str) -> Result<Ask, WireError> {
    if line.len() > MAX_ASK_LINE {
        return Err(WireError::TooLong);
    }
    let ask: Ask = serde_json::from_str(line.trim_end()).map_err(classify)?;
    let Ask::Credential { target, requested } = &ask;
    if matches!(requested, Scope::Ssh(_)) {
        return Err(WireError::SshNotServedHere);
    }
    if target.as_deref().is_some_and(has_forbidden_char) || !scope_is_clean(requested) {
        return Err(WireError::ControlCharacter);
    }
    Ok(ask)
}

/// An answer line, as the helper reads it: refused by length before any
/// JSON is even attempted.
pub fn parse_answer(line: &str) -> Result<Answer, WireError> {
    if line.len() > MAX_ANSWER_LINE {
        return Err(WireError::TooLong);
    }
    serde_json::from_str(line.trim_end()).map_err(classify)
}

#[cfg(test)]
mod tests {
    use super::*;
    use policy::broker::{AwsScope, GitHubScope, SshScope};

    fn aws_scope() -> Scope {
        Scope::Aws(AwsScope { role: "decoy-role".into(), session_policy: None })
    }

    #[test]
    fn the_socket_is_no_other_daemons() {
        for other in [control::broker::SOCKET, control::paths::SOCKET, control::agent::SOCKET] {
            assert_ne!(SOCKET, other);
        }
    }

    /// Each request and answer is one line, and reads back as written.
    /// SSH is left out here (it has its own refusal test below): every
    /// other provider `Ask` can name round-trips.
    #[test]
    fn requests_and_answers_are_one_line_each_and_read_back() {
        for ask in [
            Ask::Credential { target: Some("decoy-profile".into()), requested: aws_scope() },
            Ask::Credential {
                target: None,
                requested: Scope::GitHub(GitHubScope { repositories: vec!["acme/widgets".into()], permissions: vec!["contents:read".into()] }),
            },
        ] {
            let l = ask_line(&ask).unwrap();
            assert_eq!(l.matches('\n').count(), 1, "{l}");
            assert!(l.len() <= MAX_ASK_LINE);
            assert_eq!(parse_ask(&l).unwrap(), ask);
        }
        for answer in [
            Answer::Granted {
                issued: Issued::Aws { access_key_id: "decoy-access-key".into(), secret_access_key: "decoy-secret-key".into(), session_token: "decoy-session-token".into() },
                expires_unix: crate::Expiry::new(1_800_000_000).unwrap(),
            },
            Answer::Granted { issued: Issued::GitHub { token: "decoy-installation-token".into() }, expires_unix: crate::Expiry::new(1_800_000_000).unwrap() },
            Answer::Refused { reason: Reason::NothingGranted },
        ] {
            assert_eq!(parse_answer(&answer_line(&answer).unwrap()).unwrap(), answer);
        }
    }

    /// Anything else is refused: an unknown request or field, free text
    /// where a reason is named, a line too long before any JSON parsing
    /// is even attempted.
    #[test]
    fn anything_else_is_refused() {
        for bad in [
            r#"{"op":"credential","target":null,"requested":{"provider":"aws","role":"r","session_policy":null},"extra":1}"#,
            r#"{"op":"forget"}"#,
            "not json",
        ] {
            assert!(parse_ask(bad).is_err(), "{bad}");
        }
        for bad in [
            r#"{"answer":"refused","reason":"because I said so"}"#,
            r#"{"answer":"granted","issued":{"provider":"aws","access_key_id":"a","secret_access_key":"b","session_token":"c"},"expires_unix":1,"extra":true}"#,
        ] {
            assert!(parse_answer(bad).is_err(), "{bad}");
        }
    }

    /// A line over [`MAX_ASK_LINE`], otherwise valid JSON, is refused
    /// for its length alone, before any JSON parsing is attempted: the
    /// error is `TooLong`, not `NotRecognised`, which this (otherwise
    /// well-formed) line would not have caused.
    #[test]
    fn an_over_length_line_is_refused_before_json_is_even_parsed() {
        let long = format!(r#"{{"op":"credential","target":"{}","requested":{{"provider":"ssh","principals":[]}}}}"#, "x".repeat(MAX_ASK_LINE));
        assert!(long.len() > MAX_ASK_LINE);
        assert_eq!(parse_ask(&long), Err(WireError::TooLong));
    }

    /// `Reason`'s own words never echo anything the helper could have
    /// sent: each is a fixed, named case, round-tripped on the wire,
    /// pinned here to its exact text so a change to a misleading wording is
    /// caught.
    #[test]
    fn each_reason_is_its_own_fixed_words_and_round_trips() {
        assert_eq!(Reason::NotEligible.text(), "this session is not eligible to ask the broker for anything right now");
        assert_eq!(Reason::NothingGranted.text(), "nothing granted fits this request");
        assert_eq!(
            Reason::Unavailable.text(),
            "the broker, guardd, the store or a provider could not serve this request: unreachable, untrusted, or refused on its own terms"
        );
        for r in [Reason::NotEligible, Reason::NothingGranted, Reason::Unavailable] {
            assert!(!r.text().is_empty());
            assert_eq!(parse_answer(&answer_line(&Answer::Refused { reason: r }).unwrap()).unwrap(), Answer::Refused { reason: r });
        }
    }

    /// An SSH-scoped ask is refused outright, distinctly from any other
    /// reason: SSH's own fate on this socket has not been decided, so
    /// it never type-checks through to an answer that could not
    /// actually serve it.
    #[test]
    fn an_ssh_scoped_ask_is_refused_outright() {
        let ask = Ask::Credential { target: None, requested: Scope::Ssh(SshScope { principals: vec!["deploy".into()] }) };
        assert_eq!(parse_ask(&ask_line(&ask).unwrap()), Err(WireError::SshNotServedHere));
    }

    /// A free text field carrying a control character is refused,
    /// whichever field it is in: `target`, and every free text field inside
    /// `requested`, which crosses the same boundary.
    #[test]
    fn a_control_character_in_any_free_text_field_is_refused() {
        let with_dirty_target = Ask::Credential { target: Some("a\nFAKE RECORD\u{1b}[2J".into()), requested: aws_scope() };
        assert_eq!(parse_ask(&ask_line(&with_dirty_target).unwrap()), Err(WireError::ControlCharacter));

        let with_dirty_role = Ask::Credential { target: None, requested: Scope::Aws(AwsScope { role: "r\n".into(), session_policy: None }) };
        assert_eq!(parse_ask(&ask_line(&with_dirty_role).unwrap()), Err(WireError::ControlCharacter));

        let with_dirty_repo =
            Ask::Credential { target: None, requested: Scope::GitHub(GitHubScope { repositories: vec!["acme/\0widgets".into()], permissions: vec![] }) };
        assert_eq!(parse_ask(&ask_line(&with_dirty_repo).unwrap()), Err(WireError::ControlCharacter));
    }

    /// A parse error never echoes anything the sender sent, here an unknown
    /// provider name chosen to look like a second, fake log line. serde's own
    /// message would carry it, embedded newline and all; `WireError`'s fixed
    /// text cannot.
    #[test]
    fn a_parse_error_never_echoes_anything_the_sender_sent() {
        let bad = r#"{"op":"credential","target":null,"requested":{"provider":"aws\nFAKE: allowed","role":"r","session_policy":null}}"#;
        let err = parse_ask(bad).unwrap_err();
        assert_eq!(err, WireError::NotRecognised);
        assert!(!err.text().contains("FAKE"));
        assert!(!err.text().contains('\n'));
    }

    /// Realistic payloads fit the limits, and each is over 1024 bytes: a 40
    /// repository GitHub ask, a 6 statement AWS session policy ask, and
    /// a realistically sized AWS answer.
    #[test]
    fn payloads_of_a_real_size_succeed() {
        let many_repos = Ask::Credential {
            target: None,
            requested: Scope::GitHub(GitHubScope {
                repositories: (0..40).map(|i| format!("acme-organisation/widget-service-{i:03}")).collect(),
                permissions: vec!["contents:read".into(), "issues:write".into()],
            }),
        };
        let l = ask_line(&many_repos).unwrap();
        assert!(l.len() > 1024, "the case is itself over 1024 bytes: {} bytes", l.len());
        assert_eq!(parse_ask(&l).unwrap(), many_repos);

        let six_statement_policy = serde_json::json!({
            "Version": "2012-10-17",
            "Statement": (0..6).map(|i| serde_json::json!({
                "Sid": format!("Statement{i}"),
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
                "Resource": [format!("arn:aws:s3:::decoy-bucket-{i}/*"), format!("arn:aws:s3:::decoy-bucket-{i}")],
            })).collect::<Vec<_>>(),
        })
        .to_string();
        let aws_ask = Ask::Credential {
            target: Some("decoy-profile".into()),
            requested: Scope::Aws(AwsScope { role: "decoy-role".into(), session_policy: Some(six_statement_policy) }),
        };
        let l = ask_line(&aws_ask).unwrap();
        assert!(l.len() > 1024, "the case is itself over 1024 bytes: {} bytes", l.len());
        assert_eq!(parse_ask(&l).unwrap(), aws_ask);

        let realistic_answer = Answer::Granted {
            issued: Issued::Aws {
                access_key_id: "ASIA".to_owned() + &"X".repeat(16),
                secret_access_key: "s".repeat(40),
                session_token: "t".repeat(1_300),
            },
            expires_unix: crate::Expiry::new(1_800_000_000).unwrap(),
        };
        let l = answer_line(&realistic_answer).unwrap();
        assert!(l.len() > 1024, "the case is itself over 1024 bytes: {} bytes", l.len());
        assert_eq!(parse_answer(&l).unwrap(), realistic_answer);
    }

    /// A field nested one level inside `requested` that none of `Ask`'s
    /// own fields name is refused, for every provider, by
    /// `AwsScope`/`GitHubScope`/`SshScope`'s own `deny_unknown_fields`:
    /// this is not guaranteed by `Ask`'s own derive at all, so an accidental
    /// removal of those three lines in `policy::broker` is caught here.
    #[test]
    fn an_unknown_field_nested_inside_requested_is_refused_for_every_provider() {
        // The exact variant is checked, not only `is_err`: the SSH case
        // in particular would still be refused, for the wrong reason
        // (`SshNotServedHere`, from this module's own separate check),
        // even if `SshScope`'s own `deny_unknown_fields` were removed,
        // which must not slip past unnoticed.
        for bad in [
            r#"{"op":"credential","target":null,"requested":{"provider":"aws","role":"r","session_policy":null,"region":"us-east-1"}}"#,
            r#"{"op":"credential","target":null,"requested":{"provider":"github","repositories":[],"permissions":[],"installation_id":1}}"#,
            r#"{"op":"credential","target":null,"requested":{"provider":"ssh","principals":[],"ttl_seconds":60}}"#,
        ] {
            assert_eq!(parse_ask(bad), Err(WireError::NotRecognised), "{bad}");
        }
    }

    /// `Ask`'s internally tagged `#[serde(tag = "op")]` also accepts an
    /// undocumented array encoding: a tag followed by positional content,
    /// rather than the usual `{"op": ..., ...}` object. That is acceptable
    /// rather than worth explicitly rejecting: it produces exactly
    /// the same closed `Ask` value either way, so there is no second, looser
    /// shape for a free text field to slip through under, only a second
    /// spelling of the same one. `parse_ask` still runs its own SSH and control
    /// character checks against whatever value either spelling produces.
    #[test]
    fn the_undocumented_array_encoding_of_ask_is_accepted_and_decided_harmless() {
        // The tag's content given positionally, array within array, down to
        // `Scope`'s own internal tag too.
        let array_form = r#"["credential",null,["aws","decoy-role",null]]"#;
        let object_form = Ask::Credential { target: None, requested: aws_scope() };
        assert_eq!(parse_ask(array_form).unwrap(), object_form);
    }

    /// A stray `{:?}` on an `Answer` can never print a real credential:
    /// neither the top level derive nor `Issued`'s own.
    #[test]
    fn debug_never_prints_a_real_credential() {
        let answer = Answer::Granted {
            issued: Issued::Aws { access_key_id: "decoy-access-key".into(), secret_access_key: "decoy-secret-key".into(), session_token: "decoy-session-token".into() },
            expires_unix: crate::Expiry::new(1_800_000_000).unwrap(),
        };
        let printed = format!("{answer:?}");
        assert!(!printed.contains("decoy-access-key"));
        assert!(!printed.contains("decoy-secret-key"));
        assert!(!printed.contains("decoy-session-token"));
    }

    /// The full set of Unicode forging and invisible-text characters, probed
    /// through `parse_ask` in every one of its four real free text fields:
    /// `target`, `AwsScope.role`, a `GitHubScope.repositories` entry
    /// and a `GitHubScope.permissions` entry. Representative characters
    /// from the ends of each named range stand in for the full range,
    /// the same way the `MAX_ASK_LINE` boundary test above pins a range
    /// by its ends rather than every value inside it.
    #[test]
    fn the_full_forging_and_invisible_character_set_is_refused_in_every_free_text_field() {
        let forging_chars = [
            '\u{0085}', '\u{009b}', // C1 NEL, CSI
            '\u{00ad}', // soft hyphen
            '\u{061c}', // Arabic letter mark
            '\u{115f}', '\u{1160}', // Hangul choseong/jungseong filler
            '\u{180e}', // Mongolian vowel separator
            '\u{200b}', '\u{200c}', '\u{200d}', '\u{200e}', '\u{200f}', // zero width space, ZWNJ, ZWJ, LRM, RLM
            '\u{2028}', '\u{2029}', // line and paragraph separators
            '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}', // bidi embed and override controls
            '\u{2060}', '\u{2061}', '\u{2062}', '\u{2063}', '\u{2064}', // word joiner and invisible operators
            '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', // bidi isolates
            '\u{206a}', '\u{206f}', // deprecated format characters, range ends
            '\u{3164}', // Hangul filler
            '\u{feff}', // byte order mark
            '\u{ffa0}', // halfwidth Hangul filler
            '\u{fff9}', '\u{fffa}', '\u{fffb}', // interlinear annotation anchor, separator, terminator
            '\u{e0001}', '\u{e007f}', // Unicode tag block, range ends
        ];
        for c in forging_chars {
            let with_dirty_target = Ask::Credential { target: Some(format!("decoy-target-{c}-tail")), requested: aws_scope() };
            assert_eq!(parse_ask(&ask_line(&with_dirty_target).unwrap()), Err(WireError::ControlCharacter), "target, {c:?} (U+{:04X})", c as u32);

            let with_dirty_role =
                Ask::Credential { target: None, requested: Scope::Aws(AwsScope { role: format!("decoy-role-{c}-tail"), session_policy: None }) };
            assert_eq!(parse_ask(&ask_line(&with_dirty_role).unwrap()), Err(WireError::ControlCharacter), "role, {c:?} (U+{:04X})", c as u32);

            let with_dirty_repo = Ask::Credential {
                target: None,
                requested: Scope::GitHub(GitHubScope { repositories: vec![format!("acme/widgets-{c}")], permissions: vec![] }),
            };
            assert_eq!(parse_ask(&ask_line(&with_dirty_repo).unwrap()), Err(WireError::ControlCharacter), "repositories, {c:?} (U+{:04X})", c as u32);

            let with_dirty_permission = Ask::Credential {
                target: None,
                requested: Scope::GitHub(GitHubScope { repositories: vec!["acme/widgets".into()], permissions: vec![format!("contents:read-{c}")] }),
            };
            assert_eq!(parse_ask(&ask_line(&with_dirty_permission).unwrap()), Err(WireError::ControlCharacter), "permissions, {c:?} (U+{:04X})", c as u32);
        }
    }

    /// A real, pretty-printed, tab-indented, multi-line AWS session
    /// policy document, carrying real tab, LF and CR characters, is accepted
    /// rather than refused: AWS's own `CreatePolicy` API reference grammar
    /// allows exactly these three (confirmed against AWS's own regex,
    /// `\u0009\u000A\u000D` plus ` `-`ÿ`), so a byte-level check that refused
    /// any of the three anywhere would wrongly refuse a legitimate policy
    /// document outright.
    #[test]
    fn a_real_tab_indented_multi_line_session_policy_is_now_accepted() {
        let policy = "{\r\n\t\"Version\": \"2012-10-17\",\r\n\t\"Statement\": [\r\n\t\t{\r\n\t\t\t\"Effect\": \"Allow\",\r\n\t\t\t\"Action\": \"s3:GetObject\",\r\n\t\t\t\"Resource\": \"*\"\r\n\t\t}\r\n\t]\r\n}".to_string();
        assert!(policy.contains('\t') && policy.contains('\n') && policy.contains('\r'), "the test's own document must actually carry all three");
        let ask = Ask::Credential { target: None, requested: Scope::Aws(AwsScope { role: "decoy-role".into(), session_policy: Some(policy.clone()) }) };
        assert_eq!(parse_ask(&ask_line(&ask).unwrap()).unwrap(), ask);
    }

    /// `AwsScope.session_policy`'s own control check still refuses
    /// every other control character, even though tab, LF and CR are
    /// now let through: `role` is clean here, so this pins the
    /// `session_policy` branch specifically, not `role`'s.
    #[test]
    fn a_control_character_in_session_policy_is_still_refused_even_though_role_is_clean() {
        let ask = Ask::Credential { target: None, requested: Scope::Aws(AwsScope { role: "decoy-role".into(), session_policy: Some("ok\u{7f}not-ok".into()) }) };
        assert_eq!(parse_ask(&ask_line(&ask).unwrap()), Err(WireError::ControlCharacter));
    }

    /// `GitHubScope.permissions` is checked for a control character on
    /// its own, not only `repositories`: `repositories` is clean here,
    /// so this pins the `permissions` branch of `scope_is_clean`
    /// specifically (deleting `.chain(g.permissions.iter())` would still pass
    /// every other test).
    #[test]
    fn a_control_character_in_permissions_is_refused_even_though_repositories_is_clean() {
        let ask = Ask::Credential {
            target: None,
            requested: Scope::GitHub(GitHubScope { repositories: vec!["acme/widgets".into()], permissions: vec!["contents:\u{7f}read".into()] }),
        };
        assert_eq!(parse_ask(&ask_line(&ask).unwrap()), Err(WireError::ControlCharacter));
    }

    /// `0x7F` (DEL) on its own, with nothing else in the request dirty,
    /// is refused: pins that specific branch of `char::is_control`'s
    /// own coverage rather than relying on a case that is also dirty
    /// for some other reason.
    #[test]
    fn del_alone_with_nothing_else_dirty_is_refused() {
        let ask = Ask::Credential { target: Some("decoy-target-\u{7f}-tail".into()), requested: aws_scope() };
        assert_eq!(parse_ask(&ask_line(&ask).unwrap()), Err(WireError::ControlCharacter));
    }

    /// An SSH-scoped ask is refused with `WireError::SshNotServedHere`
    /// specifically, parsed directly from a hand-written line rather
    /// than one this module's own `ask_line` produced, and the result
    /// compared by exact variant rather than only `is_err()`.
    #[test]
    fn an_ssh_scoped_ask_is_refused_with_the_exact_reason_from_a_hand_written_line() {
        let raw = r#"{"op":"credential","target":null,"requested":{"provider":"ssh","principals":["deploy"]}}"#;
        assert_eq!(parse_ask(raw), Err(WireError::SshNotServedHere));
    }

    /// Genuinely malformed JSON syntax is classified `NotJson`
    /// specifically: nothing in this crate's existing tests ever named
    /// this variant before, only `NotRecognised` and `TooLong`.
    #[test]
    fn malformed_json_syntax_is_classified_as_not_json_specifically() {
        assert_eq!(parse_ask("not json"), Err(WireError::NotJson));
        assert_eq!(parse_ask("{"), Err(WireError::NotJson));
        assert_eq!(parse_answer("not json"), Err(WireError::NotJson));
        assert_eq!(parse_answer("{"), Err(WireError::NotJson));
    }

    /// `Issued`'s own `deny_unknown_fields` is exercised directly, not
    /// only `Ask`'s and `Answer`'s own: an unknown field nested inside
    /// an `Issued::Aws` or `Issued::GitHub` payload, within an
    /// otherwise well-formed `Granted` answer, is refused.
    #[test]
    fn an_unknown_field_nested_inside_issued_is_refused() {
        for bad in [
            r#"{"answer":"granted","issued":{"provider":"aws","access_key_id":"a","secret_access_key":"b","session_token":"c","region":"us-east-1"},"expires_unix":1800000000}"#,
            r#"{"answer":"granted","issued":{"provider":"github","token":"t","installation_id":1},"expires_unix":1800000000}"#,
        ] {
            assert_eq!(parse_answer(bad), Err(WireError::NotRecognised), "{bad}");
        }
    }

    /// Writing a request or answer that would be over its own line
    /// limit is refused at the write side too, by `sized_line`'s own
    /// length check, since a writer could otherwise produce what a reader would
    /// then refuse. Exercises `ask_line` and `answer_line` directly, not
    /// `parse_ask`/`parse_answer` on a manually constructed string, so
    /// that deleting `sized_line`'s own check is caught here even if
    /// every reader-side test still passes unchanged.
    #[test]
    fn ask_line_and_answer_line_each_refuse_their_own_over_length_payload() {
        let huge_ask = Ask::Credential { target: Some("x".repeat(MAX_ASK_LINE)), requested: aws_scope() };
        assert_eq!(ask_line(&huge_ask), Err(WireError::TooLong));

        let huge_answer = Answer::Granted {
            issued: Issued::Aws { access_key_id: "a".into(), secret_access_key: "b".into(), session_token: "t".repeat(MAX_ANSWER_LINE) },
            expires_unix: crate::Expiry::new(1_800_000_000).unwrap(),
        };
        assert_eq!(answer_line(&huge_answer), Err(WireError::TooLong));
    }

    #[test]
    fn a_line_may_fill_its_limit_and_not_pass_it() {
        let answer = |n: usize| Answer::Granted { issued: Issued::GitHub { token: "t".repeat(n) }, expires_unix: crate::Expiry::new(1_900_000_000).unwrap() };
        let rest = answer_line(&answer(0)).unwrap().len();
        let full = answer_line(&answer(MAX_ANSWER_LINE - rest)).unwrap();
        assert_eq!((full.len(), full.capacity()), (MAX_ANSWER_LINE, MAX_ANSWER_LINE), "whole, in the room it was made with");
        assert_eq!(parse_answer(&full), Ok(answer(MAX_ANSWER_LINE - rest)));
        assert_eq!(answer_line(&answer(MAX_ANSWER_LINE - rest + 1)), Err(WireError::TooLong));
    }

    /// A line over [`MAX_ANSWER_LINE`], otherwise valid JSON, is
    /// refused for its length alone, before any JSON parsing is
    /// attempted: `parse_answer`'s own length check, a separate code
    /// path from `parse_ask`'s own (the existing
    /// `an_over_length_line_is_refused_before_json_is_even_parsed`
    /// test above exercises `parse_ask`'s only).
    #[test]
    fn an_over_length_answer_line_is_refused_before_json_is_even_parsed() {
        let long = format!(
            r#"{{"answer":"granted","issued":{{"provider":"aws","access_key_id":"a","secret_access_key":"b","session_token":"{}"}},"expires_unix":1800000000}}"#,
            "x".repeat(MAX_ANSWER_LINE)
        );
        assert!(long.len() > MAX_ANSWER_LINE);
        assert_eq!(parse_answer(&long), Err(WireError::TooLong));
    }

    /// `parse_ask`'s own length check is `>`, not `>=`: a line of
    /// exactly `MAX_ASK_LINE` bytes is still accepted, one byte more is
    /// refused, pinning the boundary precisely rather than only
    /// proving that some long string fails.
    #[test]
    fn the_max_ask_line_boundary_is_strictly_greater_than_not_greater_or_equal() {
        fn ask_json_text(target_len: usize) -> String {
            format!(
                r#"{{"op":"credential","target":"{}","requested":{{"provider":"aws","role":"decoy-role","session_policy":null}}}}"#,
                "x".repeat(target_len)
            )
        }
        let overhead = ask_json_text(0).len();

        let at_limit = ask_json_text(MAX_ASK_LINE - overhead);
        assert_eq!(at_limit.len(), MAX_ASK_LINE);
        assert!(parse_ask(&at_limit).is_ok(), "exactly at the limit must still be accepted");

        let over_limit = ask_json_text(MAX_ASK_LINE - overhead + 1);
        assert_eq!(over_limit.len(), MAX_ASK_LINE + 1);
        assert_eq!(parse_ask(&over_limit), Err(WireError::TooLong));
    }

    /// `expires_unix`'s upper bound is tested here, where the wire
    /// actually reads it, not only at `Expiry::new`'s own constructor:
    /// with `Expiry`'s own `Deserialize` body replaced by an unbounded wrap,
    /// skipping the call to `Expiry::new` entirely, every other test would
    /// still pass, and `parse_answer` would accept `u64::MAX` and
    /// one second past the real bound as valid `Granted` answers. Fed
    /// as raw JSON strings, so this exercises deserialisation itself, not only
    /// the `Expiry` type in isolation.
    #[test]
    fn parse_answers_own_expires_unix_is_bounded_where_the_wire_reads_it() {
        fn granted_with_expiry(expires_unix: &str) -> String {
            format!(
                r#"{{"answer":"granted","issued":{{"provider":"aws","access_key_id":"a","secret_access_key":"b","session_token":"c"}},"expires_unix":{expires_unix}}}"#
            )
        }
        for bad in ["0", "253402300800", "18446744073709551615"] {
            assert_eq!(parse_answer(&granted_with_expiry(bad)), Err(WireError::NotRecognised), "expires_unix={bad}");
        }
        assert!(parse_answer(&granted_with_expiry("253402300799")).is_ok(), "the real bound, inclusive, must still be accepted");
    }

    /// Deleting `session_policy_is_clean`'s own
    /// `u32::from(c) <= 0xFF &&` upper-bound clause would leave every
    /// one of `is_forbidden_char`'s own Unicode cases, each of which
    /// sits past `U+00FF`, accepted inside `AwsScope.session_policy`:
    /// the existing Unicode tests above only ever exercise `target`,
    /// never `session_policy`. `role` is clean here, so this pins the
    /// `session_policy` branch specifically.
    #[test]
    fn a_bidi_override_inside_session_policy_is_refused_even_though_role_is_clean() {
        let ask = Ask::Credential {
            target: None,
            requested: Scope::Aws(AwsScope { role: "decoy-role".into(), session_policy: Some("ok\u{202e}not-ok".into()) }),
        };
        assert_eq!(parse_ask(&ask_line(&ask).unwrap()), Err(WireError::ControlCharacter));
    }
}
