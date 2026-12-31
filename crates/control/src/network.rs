//! The channel from `guard-filter` to `guardd`:
//! a new flow's two tokens and its destination, sent as one
//! line of JSON over `crate::paths::NETWORK_SERVICE`, answered with one
//! verdict.
//!
//! Kept apart from `protocol`'s own request and reply: that one answers an
//! already-identified local caller, by its pid, with whatever its own
//! identity lets it see. This one trusts no pid at all: the two tokens it
//! carries are a connecting program's own, not the filter's, and the filter
//! itself is admitted only by the code-signing requirement on its own
//! dedicated connection, never by a pid lookup. Mixing the two onto one
//! connection would force that same requirement onto every other caller of
//! `protocol`'s own service, which today has none at all.
//!
//! Ask: `{"v":1,"app_token":[u32;8],"process_token":[u32;8]|null,
//! "destination":{"hostname":str|null,"address":str,"port":u16|null}}`.
//! Reply: `{"v":1,"verdict":"allow"|"drop"}`.

use serde::{Deserialize, Serialize};

pub const VERSION: u32 = 1;
/// The longest line `guardd` reads: generous for the fixed shape above plus
/// a long hostname.
pub const MAX_REQUEST: usize = 2048;
/// The longest reply line `guard-filter` reads.
pub const MAX_REPLY: usize = 256;
/// How long `guard-filter` holds a flow for an answer before it drops it
/// (`filter/Sources/Hold.swift`'s `holdBudget`, the same figure): under the
/// ten seconds a paused UDP flow lasts, and long enough for `guardd` to be
/// started again and seed. `guardd` holds its own answers no longer than
/// this while it seeds, since the filter has given up by then.
pub const HOLD: std::time::Duration = std::time::Duration::from_secs(8);

/// An opaque `audit_token_t`, as `sourceAppAuditToken` and
/// `sourceProcessAuditToken` give one: eight 32-bit words, kept whole
/// rather than decoded here. `guardd` reads a token's process identifier
/// and its version from it by `libbsm.h` (not this module's job); DTS's own
/// warning is to keep the whole token, since an identifier wraps.
pub type AuditToken = [u32; 8];

/// A flow's destination, as the filter can read it when a new flow
/// arrives: `remoteHostname`, where the flow was made through Network
/// framework or `URLSession`, and always the remote endpoint's address and
/// port. `guardd` judges by this name where one is given, else
/// the address alone; the further fallback, a peek at the flow's first
/// bytes for a name neither carries, is not built.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    pub address: String,
    /// Absent for a flow with no port, such as an ICMP one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// One new flow, asked of `guardd`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    pub v: u32,
    /// `sourceAppAuditToken`.
    pub app_token: AuditToken,
    /// `sourceProcessAuditToken`, from macOS 13; absent on an earlier one,
    /// or where it was never read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_token: Option<AuditToken>,
    /// Absent for a flow whose remote endpoint is not yet known, asked
    /// about by its tokens alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<Destination>,
}

impl Ask {
    pub fn new(app_token: AuditToken, process_token: Option<AuditToken>, destination: Destination) -> Ask {
        Ask {
            v: VERSION,
            app_token,
            process_token,
            destination: Some(destination),
        }
    }

    /// An ask by a flow's tokens alone, with no destination yet.
    pub fn tokens_only(app_token: AuditToken, process_token: Option<AuditToken>) -> Ask {
        Ask {
            v: VERSION,
            app_token,
            process_token,
            destination: None,
        }
    }

    /// One ask line, checked.
    pub fn parse(line: &str) -> Result<Ask, String> {
        let a: Ask = serde_json::from_str(line.trim()).map_err(|e| format!("not an ask: {e}"))?;
        if a.v != VERSION {
            return Err(format!("protocol version {} is not {VERSION}", a.v));
        }
        Ok(a)
    }
}

/// `ask` as one line of JSON.
pub fn ask_line(ask: &Ask) -> String {
    serde_json::to_string(ask).unwrap_or_default()
}

/// The verdicts `guardd` gives a flow: the two of
/// `NEFilterNewFlowVerdict`'s that this design ever asks the filter to
/// give one. Both are produced for real, by `guardd`'s own judgement
/// (`network_verdict`, `crates/es-client/src/es.rs`): [`Verdict::Allow`] for a
/// session's `Told` or `Untold` destination and for any flow outside a session,
/// [`Verdict::Drop`] for a `Refused` one and for an ask this version
/// cannot read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow,
    Drop,
}

/// One reply to an [`Ask`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub v: u32,
    pub verdict: Verdict,
}

impl Reply {
    pub fn new(verdict: Verdict) -> Reply {
        Reply { v: VERSION, verdict }
    }

    /// One reply line, checked.
    pub fn parse(line: &str) -> Result<Reply, String> {
        let r: Reply = serde_json::from_str(line.trim()).map_err(|e| format!("not a reply: {e}"))?;
        if r.v != VERSION {
            return Err(format!("protocol version {} is not {VERSION}", r.v));
        }
        Ok(r)
    }
}

/// `reply` as one line of JSON.
pub fn reply_line(reply: &Reply) -> String {
    serde_json::to_string(reply).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn destination() -> Destination {
        Destination {
            hostname: Some("example.com".into()),
            address: "93.184.216.34".into(),
            port: Some(443),
        }
    }

    #[test]
    fn an_ask_round_trips_with_and_without_a_process_token_and_a_hostname() {
        let a = Ask::new([1; 8], Some([2; 8]), destination());
        assert_eq!(Ask::parse(&ask_line(&a)).unwrap(), a);

        let no_process = Ask::new([1; 8], None, destination());
        let line = ask_line(&no_process);
        assert!(!line.contains("process_token"), "{line}");
        assert_eq!(Ask::parse(&line).unwrap(), no_process);

        let no_hostname = Ask::new(
            [1; 8],
            None,
            Destination {
                hostname: None,
                address: "10.0.0.1".into(),
                port: None,
            },
        );
        let line = ask_line(&no_hostname);
        assert!(!line.contains("hostname") && !line.contains("port"), "{line}");
        assert_eq!(Ask::parse(&line).unwrap(), no_hostname);

        let tokens_only = Ask::tokens_only([1; 8], Some([2; 8]));
        let line = ask_line(&tokens_only);
        assert!(!line.contains("destination"), "{line}");
        assert_eq!(Ask::parse(&line).unwrap(), tokens_only);
    }

    /// The lines the filter's Swift builder is tested to give, one for each
    /// shape of flow: each is an ask this side reads, and with any one of its
    /// fields renamed it is not, so that the builder and the parser cannot
    /// drift apart.
    #[test]
    fn every_line_the_filters_builder_gives_is_an_ask_and_a_renamed_field_is_not() {
        let fixture = include_str!("../../../filter/Tests/ask-lines.txt");
        let lines: Vec<&str> = fixture.lines().filter(|l| !l.is_empty()).collect();
        assert!(lines.len() >= 7, "{} lines", lines.len());
        for line in &lines {
            assert!(line.len() <= MAX_REQUEST, "{line}");
            let ask = Ask::parse(line).unwrap_or_else(|e| panic!("{line}: {e}"));
            assert_eq!(Ask::parse(&ask_line(&ask)).unwrap(), ask, "{line}");
            for key in ["v", "app_token", "process_token", "destination", "hostname", "address", "port"] {
                let quoted = format!("\"{key}\":");
                if line.contains(&quoted) {
                    let renamed = line.replacen(&quoted, &format!("\"{key}x\":"), 1);
                    assert!(Ask::parse(&renamed).is_err(), "{key} renamed was read: {renamed}");
                }
            }
        }
        let asks: Vec<Ask> = lines.iter().map(|l| Ask::parse(l).unwrap()).collect();
        let destination = |a: &Ask| a.destination.clone();
        assert!(asks.iter().any(|a| a.destination.is_none() && a.process_token.is_none()), "tokens alone");
        assert!(asks.iter().any(|a| a.process_token.is_some()), "both tokens");
        assert!(asks.iter().any(|a| destination(a).is_some_and(|d| d.hostname.is_some())), "a name");
        assert!(asks.iter().any(|a| destination(a).is_some_and(|d| d.hostname.is_none())), "no name");
        assert!(asks.iter().any(|a| destination(a).is_some_and(|d| d.port.is_some())), "a port");
        assert!(asks.iter().any(|a| destination(a).is_some_and(|d| d.port.is_none())), "no port");
        assert!(asks.iter().any(|a| destination(a).is_some_and(|d| d.address.contains(':'))), "an IPv6 address");
        assert!(asks.iter().any(|a| a.app_token.contains(&u32::MAX)), "a word of the full width");
    }

    #[test]
    fn a_reply_round_trips_each_verdict() {
        for v in [Verdict::Allow, Verdict::Drop] {
            assert_eq!(Reply::parse(&reply_line(&Reply::new(v))).unwrap(), Reply::new(v));
        }
    }

    #[test]
    fn a_bad_version_or_shape_is_refused() {
        assert!(Ask::parse(r#"{"v":2,"app_token":[0,0,0,0,0,0,0,0],"destination":{"address":"1.2.3.4"}}"#).is_err());
        assert!(Ask::parse("not json").is_err());
        assert!(Reply::parse(r#"{"v":1,"verdict":"maybe"}"#).is_err());
    }
}
