//! The guards file: the developer's scoped exceptions and pause, which
//! `guardd` reads and re-reads when it changes, and which `guard allow`,
//! `guard pause` and the like write as root.
//!
//! The format, version 1:
//!
//! ```json
//! {
//!   "version": 1,
//!   "pause_until_unix": 1763520000,
//!   "exceptions": [
//!     { "device": 16777232, "inode": 1234, "expires_unix": 1763520000, "platform": "com.apple.cat" },
//!     { "device": 16777232, "inode": 1234, "expires_unix": 1763520000, "team": "VEKTX9H2N7", "id": "gh" },
//!     { "device": 16777232, "inode": 1234, "expires_unix": 1763520000, "cdhash": "<40 hex digits>" },
//!     { "device": 16777232, "inode": 1234, "expires_unix": 1763520000, "session": "<agent session id>", "boot": "<kern.bootsessionuuid>" }
//!   ]
//! }
//! ```
//!
//! Each exception names a file by the volume and inode `stat` reports, and
//! exactly one grantee. Times are seconds since 1970. Both fields of the file
//! are optional; an empty object with `"version": 1` means no guards. An
//! exception may also carry `path` and `granted_unix`, which `guard` writes
//! so it can show what an exception is for. Neither is ever used to decide:
//! the file is matched by volume and inode alone, so a rename cannot move an
//! exception onto another file. An exception that names a `boot` holds only
//! in that boot (`Entry::holds_in`). Whatever the file says, a guard never
//! uncovers a Tier 0 file or an install script's read
//! (`policy::grant::decide_open_guarded`).
//!
//! `hosts` holds the network layer's exceptions (R-023), each one host and
//! one agent session or one coding agent's kind, as
//! `{ "host": "docs.example.com", "expires_unix": 1763520000, "session":
//! "<agent session id>", "boot": "<kern.bootsessionuuid>" }` or with
//! `"kind": "claude_code"` instead of a session. The pause covers an agent
//! session's network refusals too (`policy::net::guarded`).

use serde::{Deserialize, Serialize};

pub const VERSION: u32 = 1;
/// A guards file larger than this is refused unread.
pub const MAX_BYTES: u64 = 1 << 20;
/// A guards file with more exceptions than this is refused, so a decision
/// never walks an unbounded list.
pub const MAX_EXCEPTIONS: usize = 1000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardsFile {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_until_unix: Option<u64>,
    #[serde(default)]
    pub exceptions: Vec<Entry>,
    /// Sessions the developer resumed after the probing tripwire paused
    /// them, each naming the trip it releases by the time `guardd` gave
    /// it: `guardd` continues a session only while that trip holds it, so
    /// a session that tripped again stays held, and an entry naming no
    /// trip releases nothing. Absent while there
    /// are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resumes: Vec<Resume>,
    /// The network layer's exceptions (R-023): one agent session, or every
    /// session of one coding agent, reaching one host untold. Absent while
    /// there are none, so a file without any is written as before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<HostEntry>,
}

/// One host exception as the file holds it: exactly one of `session` and
/// `kind`, the kind by its name in the decision log (`claude_code`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostEntry {
    pub host: String,
    pub expires_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// When it was granted. For display only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granted_unix: Option<u64>,
    /// The boot a session's exception was granted in, as for a file's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot: Option<String>,
    /// The developer who granted it, by user ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
}

/// The longest host name a host exception may name, as DNS allows.
pub const MAX_HOST: usize = 253;

/// Whether `host` is a host name or an address a host exception may name:
/// lower-case letters, digits, dots and hyphens, or an address, with no
/// final dot.
pub fn valid_host(host: &str) -> bool {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    !host.is_empty()
        && host.len() <= MAX_HOST
        && !host.ends_with('.')
        && !host.starts_with('.')
        && host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

/// A coding agent's kind by its name in the decision log, if a host
/// exception may name the whole kind (`policy::net::kind_granted`).
pub fn granted_kind(name: &str) -> Option<model::AgentKind> {
    let kind: model::AgentKind = serde_json::from_value(serde_json::Value::String(name.to_owned())).ok()?;
    policy::net::kind_granted(kind).then_some(kind)
}

/// A kind's name in the decision log.
pub fn kind_name(kind: model::AgentKind) -> String {
    serde_json::to_value(kind).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default()
}

impl HostEntry {
    /// An exception for `host` and one grantee until `expires_unix`.
    pub fn new(host: &str, expires_unix: u64, grantee: &policy::net::HostGrantee) -> HostEntry {
        let (session, kind) = match grantee {
            policy::net::HostGrantee::Session(s) => (Some(s.clone()), None),
            policy::net::HostGrantee::Kind(k) => (None, Some(kind_name(*k))),
        };
        HostEntry { host: policy::net::canonical(host), expires_unix, session, kind, granted_unix: None, boot: None, uid: None }
    }

    /// The grantee, which must be exactly one session or one coding
    /// agent's kind; never a script's.
    pub fn grantee(&self) -> Result<policy::net::HostGrantee, String> {
        match (&self.session, &self.kind) {
            (Some(s), None) if !s.is_empty() => Ok(policy::net::HostGrantee::Session(s.clone())),
            (None, Some(k)) => granted_kind(k).map(policy::net::HostGrantee::Kind).ok_or_else(|| format!("{k} is not a coding agent's kind")),
            _ => Err("name exactly one grantee: session or kind".to_owned()),
        }
    }

    /// Whether it can hold in the boot `current` ([`Entry::holds_in`]).
    pub fn holds_in(&self, current: Option<&str>) -> bool {
        self.boot.as_deref().is_none_or(|b| Some(b) == current)
    }

    /// The grantee in a few words, as `guard status` shows it.
    pub fn describe(&self) -> String {
        match self.grantee() {
            Ok(policy::net::HostGrantee::Session(s)) => format!("agent session {s}"),
            Ok(policy::net::HostGrantee::Kind(k)) => format!("every {} session", k.describe()),
            Err(e) => e,
        }
    }
}

/// One session's resume, and when it was asked, in milliseconds since 1970.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resume {
    pub session: String,
    pub at_ms: u64,
    /// The trip it releases, by the time guardd gives it: only that trip,
    /// unless root steps the clock back onto that very millisecond or sets it
    /// before 1970, where every trip reads the same. One without, as an older
    /// `guard` wrote, releases none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trip_ms: Option<u64>,
}

/// How long a resume is kept: a day, long past when `guardd` reads it,
/// even across a restart. Spent, it releases nothing, so it is let go only
/// to keep the file small.
pub const RESUME_KEPT_S: u64 = 86_400;
/// The most resumes the file keeps, the newest.
pub const MAX_RESUMES: usize = 64;

impl Default for GuardsFile {
    fn default() -> Self {
        GuardsFile {
            version: VERSION,
            pause_until_unix: None,
            exceptions: Vec::new(),
            resumes: Vec::new(),
            hosts: Vec::new(),
        }
    }
}

/// One exception as the file holds it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub device: u64,
    pub inode: u64,
    pub expires_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdhash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// Where the file was when the exception was granted. For display only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// When it was granted. For display only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granted_unix: Option<u64>,
    /// The boot it was granted in, as `kern.bootsessionuuid` names it.
    /// `guard allow` records it for a session grantee: a session is named
    /// by its root's pid and pidversion, which can recur after a reboot.
    /// Exceptions written without it stay valid until they expire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot: Option<String>,
    /// The developer who granted it, by user ID. `guardd` lists an exception
    /// only to root and to this user. Older files lack it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
}

/// Who an exception lets open the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Grantee {
    /// An Apple platform binary with this signing identifier.
    Platform(String),
    /// This signing identifier under this team ID.
    Team { team: String, id: String },
    /// Exactly this code, by its code directory hash: 40 lower-case hex
    /// digits.
    CdHash(String),
    /// One agent session's process tree, for a program trusted only there.
    Session(String),
}

/// Apple team IDs are ten upper-case letters and digits.
pub fn valid_team(t: &str) -> bool {
    t.len() == 10 && t.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn valid_cdhash(h: &str) -> bool {
    h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Entry {
    /// An exception for one file and one grantee until `expires_unix`.
    pub fn new(device: u64, inode: u64, expires_unix: u64, grantee: &Grantee) -> Entry {
        let mut e = Entry {
            device,
            inode,
            expires_unix,
            platform: None,
            team: None,
            id: None,
            cdhash: None,
            session: None,
            path: None,
            granted_unix: None,
            boot: None,
            uid: None,
        };
        match grantee {
            Grantee::Platform(p) => e.platform = Some(p.clone()),
            Grantee::Team { team, id } => {
                e.team = Some(team.clone());
                e.id = Some(id.clone());
            }
            Grantee::CdHash(h) => e.cdhash = Some(h.to_ascii_lowercase()),
            Grantee::Session(s) => e.session = Some(s.clone()),
        }
        e
    }

    /// The grantee, which must be exactly one of the four forms.
    pub fn grantee(&self) -> Result<Grantee, String> {
        match (&self.platform, &self.team, &self.id, &self.cdhash, &self.session) {
            (Some(p), None, None, None, None) if !p.is_empty() => Ok(Grantee::Platform(p.clone())),
            (None, Some(t), Some(id), None, None) if valid_team(t) && !id.is_empty() => Ok(Grantee::Team {
                team: t.clone(),
                id: id.clone(),
            }),
            (None, None, None, Some(h), None) if valid_cdhash(h) => Ok(Grantee::CdHash(h.to_ascii_lowercase())),
            (None, None, None, Some(_), None) => Err("a cdhash is 40 hex digits".to_owned()),
            (None, None, None, None, Some(s)) if !s.is_empty() => Ok(Grantee::Session(s.clone())),
            _ => Err("name exactly one grantee: platform, team with id, cdhash, or session".to_owned()),
        }
    }

    /// Whether the exception can hold in the boot `current`, or in a boot
    /// that cannot be named (`None`). One that names its boot holds only in
    /// that boot; one that names none holds until it expires.
    pub fn holds_in(&self, current: Option<&str>) -> bool {
        self.boot.as_deref().is_none_or(|b| Some(b) == current)
    }
}

impl Grantee {
    /// The grantee in a few words, as `guard status` shows it.
    pub fn describe(&self) -> String {
        match self {
            Grantee::Platform(p) => format!("the Apple program {p}"),
            Grantee::Team { team, id } => format!("{id}, signed by team {team}"),
            Grantee::CdHash(h) => format!("the exact build {}", &h[..12.min(h.len())]),
            Grantee::Session(s) => format!("agent session {s} only"),
        }
    }
}

/// The latest end a guards file may give, the one every file and wire of
/// Guard's keeps.
pub use model::LATEST_UNIX;

/// Parse and check a guards file's text.
pub fn parse(text: &str) -> Result<GuardsFile, String> {
    let f: GuardsFile = serde_json::from_str(text).map_err(|e| format!("not a guards file: {e}"))?;
    if f.version != VERSION {
        return Err(format!("version {} is not {VERSION}", f.version));
    }
    if f.pause_until_unix.is_some_and(|t| t > LATEST_UNIX) {
        return Err("pause_until_unix must be a time".into());
    }
    if f.exceptions.len() > MAX_EXCEPTIONS {
        return Err(format!("{} exceptions, more than {MAX_EXCEPTIONS}", f.exceptions.len()));
    }
    for (i, e) in f.exceptions.iter().enumerate() {
        e.grantee().map_err(|m| format!("exception {i}: {m}"))?;
        if e.expires_unix == 0 || e.expires_unix > LATEST_UNIX {
            return Err(format!("exception {i}: expires_unix must be a time"));
        }
        if e.granted_unix.is_some_and(|t| t > LATEST_UNIX) {
            return Err(format!("exception {i}: granted_unix must be a time"));
        }
    }
    if f.hosts.len() > MAX_EXCEPTIONS {
        return Err(format!("{} host exceptions, more than {MAX_EXCEPTIONS}", f.hosts.len()));
    }
    for (i, h) in f.hosts.iter().enumerate() {
        h.grantee().map_err(|m| format!("host exception {i}: {m}"))?;
        if !valid_host(&h.host) {
            return Err(format!("host exception {i}: {:?} is not a host name or address", h.host));
        }
        if h.expires_unix == 0 || h.expires_unix > LATEST_UNIX {
            return Err(format!("host exception {i}: expires_unix must be a time"));
        }
        if h.granted_unix.is_some_and(|t| t > LATEST_UNIX) {
            return Err(format!("host exception {i}: granted_unix must be a time"));
        }
    }
    if let Some(i) = f.resumes.iter().position(|r| r.at_ms / 1000 > LATEST_UNIX || r.trip_ms.is_some_and(|t| t / 1000 > LATEST_UNIX)) {
        return Err(format!("resume {i}: at_ms and trip_ms must be times"));
    }
    Ok(f)
}

impl GuardsFile {
    /// As written to disk: indented JSON with a final newline.
    pub fn to_json(&self) -> String {
        // Serialising these plain fields cannot fail.
        let mut s = serde_json::to_string_pretty(self).unwrap_or_default();
        s.push('\n');
        s
    }

    /// Drop exceptions that have expired and a pause that has ended, so the
    /// file holds only what is in force.
    pub fn prune(&mut self, now_unix: u64) {
        self.exceptions.retain(|e| e.expires_unix > now_unix);
        self.hosts.retain(|h| h.expires_unix > now_unix);
        if self.pause_until_unix.is_some_and(|t| t <= now_unix) {
            self.pause_until_unix = None;
        }
        self.resumes.retain(|r| (r.at_ms / 1000).saturating_add(RESUME_KEPT_S) > now_unix);
    }

    /// Add an exception, replacing any for the same file and grantee, so
    /// granting the same thing twice only moves its end.
    pub fn add(&mut self, entry: Entry) -> Result<(), String> {
        let who = entry.grantee()?;
        self.exceptions.retain(|e| {
            !(e.device == entry.device && e.inode == entry.inode && e.grantee().as_ref() == Ok(&who))
        });
        if self.exceptions.len() >= MAX_EXCEPTIONS {
            return Err(format!("{MAX_EXCEPTIONS} exceptions are already in force"));
        }
        self.exceptions.push(entry);
        Ok(())
    }

    /// Each resume as `guardd` uses it: its session and the trip it
    /// releases. One without a trip releases nothing, so it is not given.
    pub fn bound_resumes(&self) -> Vec<(String, u64)> {
        self.resumes.iter().filter_map(|r| Some((r.session.clone(), r.trip_ms?))).collect()
    }

    /// Resume the session `session`'s trip of `trip_ms`, asked at `now_ms`:
    /// its one entry, the newest, the oldest let go past [`MAX_RESUMES`].
    pub fn resume_session(&mut self, session: &str, now_ms: u64, trip_ms: u64) {
        self.resumes.retain(|r| r.session != session);
        self.resumes.push(Resume { session: session.to_owned(), at_ms: now_ms, trip_ms: Some(trip_ms) });
        if self.resumes.len() > MAX_RESUMES {
            let over = self.resumes.len() - MAX_RESUMES;
            self.resumes.drain(..over);
        }
    }

    /// Add a host exception, replacing any for the same host and grantee.
    pub fn add_host(&mut self, entry: HostEntry) -> Result<(), String> {
        let who = entry.grantee()?;
        if !valid_host(&entry.host) {
            return Err(format!("{:?} is not a host name or address", entry.host));
        }
        self.hosts.retain(|h| !(h.host == entry.host && h.grantee().as_ref() == Ok(&who)));
        if self.hosts.len() >= MAX_EXCEPTIONS {
            return Err(format!("{MAX_EXCEPTIONS} host exceptions are already in force"));
        }
        self.hosts.push(entry);
        Ok(())
    }

    /// Remove every exception for one host. Returns how many went.
    pub fn revoke_host(&mut self, host: &str) -> usize {
        let host = policy::net::canonical(host);
        let before = self.hosts.len();
        self.hosts.retain(|h| h.host != host);
        before - self.hosts.len()
    }

    /// Remove every exception for one file. Returns how many went.
    pub fn revoke(&mut self, device: u64, inode: u64) -> usize {
        let before = self.exceptions.len();
        self.exceptions.retain(|e| !(e.device == device && e.inode == inode));
        before - self.exceptions.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = "0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn an_empty_guards_file_means_no_guards() {
        assert_eq!(parse(r#"{"version": 1}"#).unwrap(), GuardsFile::default());
    }

    /// An exception's, a host's or a pause's end past the last second of
    /// the year 9999 is no time, which guardd would otherwise make into a
    /// time past what its clock holds; the last second itself is one.
    #[test]
    fn an_end_past_the_year_9999_is_refused() {
        let at = |t: u64| {
            [
                format!(r#"{{"version": 1, "pause_until_unix": {t}}}"#),
                format!(r#"{{"version": 1, "exceptions": [{{"device": 1, "inode": 2, "expires_unix": {t}, "platform": "a"}}]}}"#),
                format!(r#"{{"version": 1, "hosts": [{{"host": "a.example", "expires_unix": {t}, "session": "1.1"}}]}}"#),
            ]
        };
        for f in at(LATEST_UNIX) {
            assert!(parse(&f).is_ok(), "{f}");
        }
        for t in [LATEST_UNIX + 1, 1 << 63, u64::MAX] {
            for f in at(t) {
                assert!(parse(&f).is_err(), "{f}");
            }
        }
    }

    /// A grant's time, or a resume's, past the last second of the year 9999
    /// is no time either; the last second itself, to the millisecond, is.
    #[test]
    fn a_grant_or_a_resume_past_the_year_9999_is_refused() {
        let at = |s: u64, ms: u64| {
            [
                format!(r#"{{"version": 1, "exceptions": [{{"device": 1, "inode": 2, "expires_unix": 9, "session": "1.1", "granted_unix": {s}}}]}}"#),
                format!(r#"{{"version": 1, "hosts": [{{"host": "a.example", "expires_unix": 9, "session": "1.1", "granted_unix": {s}}}]}}"#),
                format!(r#"{{"version": 1, "resumes": [{{"session": "1.1", "at_ms": {ms}}}]}}"#),
                format!(r#"{{"version": 1, "resumes": [{{"session": "1.1", "at_ms": 5, "trip_ms": {ms}}}]}}"#),
            ]
        };
        for f in at(LATEST_UNIX, LATEST_UNIX * 1000 + 999) {
            assert!(parse(&f).is_ok(), "{f}");
        }
        for (s, ms) in [(LATEST_UNIX + 1, (LATEST_UNIX + 1) * 1000), (u64::MAX, u64::MAX)] {
            for f in at(s, ms) {
                assert!(parse(&f).is_err(), "{f}");
            }
        }
    }

    /// The probing tripwire's resume on macOS: a session's trip named with
    /// when it was asked, once each, kept a day, at most so many; a file
    /// without any is written as before, and one without a trip still reads.
    #[test]
    fn a_resume_is_kept_by_session_with_its_trip_and_time_for_a_day() {
        let resume = |session: &str, at_ms, trip_ms| Resume { session: session.into(), at_ms, trip_ms: Some(trip_ms) };
        let mut f = GuardsFile::default();
        assert!(!f.to_json().contains("resumes"));
        f.resume_session("4656.9104", 1_000_000, 900_000);
        f.resume_session("4700.12", 1_100_000, 950_000);
        f.resume_session("4656.9104", 1_200_000, 990_000);
        assert_eq!(f.resumes, vec![resume("4700.12", 1_100_000, 950_000), resume("4656.9104", 1_200_000, 990_000)]);
        assert_eq!(parse(&f.to_json()).unwrap(), f);
        f.prune(1100 + RESUME_KEPT_S);
        assert_eq!(f.resumes, vec![resume("4656.9104", 1_200_000, 990_000)], "a day old, gone");
        assert_eq!(parse(r#"{"version": 1, "resumes": [{"session": "1.1", "at_ms": 5}]}"#).unwrap().resumes[0].trip_ms, None);
        for i in 0..(MAX_RESUMES + 3) {
            f.resume_session(&format!("{i}.1"), 2_000_000 + i as u64, 1_000_000);
        }
        assert_eq!(f.resumes.len(), MAX_RESUMES);
        assert_eq!(f.resumes.last().map(|r| r.session.as_str()), Some(format!("{}.1", MAX_RESUMES + 2).as_str()), "the oldest went");
        assert!(parse(r#"{"version": 1, "resumes": [{"session": "1.1", "at_ms": 5, "x": 1}]}"#).is_err());
    }

    /// What `guardd` acts on: each resume's trip, never when it was asked,
    /// and nothing for an entry that names no trip.
    #[test]
    fn a_resume_gives_guardd_its_trip_and_one_without_a_trip_nothing() {
        let f = parse(
            r#"{"version": 1, "resumes": [
                {"session": "1.1", "at_ms": 5000},
                {"session": "2.1", "at_ms": 7000, "trip_ms": 6000}
            ]}"#,
        )
        .unwrap();
        assert_eq!(f.bound_resumes(), vec![("2.1".to_string(), 6000)]);
    }

    #[test]
    fn each_grantee_form_parses_and_round_trips() {
        let text = format!(
            r#"{{"version": 1, "pause_until_unix": 2000000000, "exceptions": [
                {{"device": 1, "inode": 2, "expires_unix": 2000000000, "platform": "com.apple.cat"}},
                {{"device": 1, "inode": 2, "expires_unix": 2000000000, "team": "VEKTX9H2N7", "id": "gh"}},
                {{"device": 1, "inode": 2, "expires_unix": 2000000000, "cdhash": "{ONE}"}},
                {{"device": 1, "inode": 2, "expires_unix": 2000000000, "session": "123.4",
                  "path": "/Users/e2/.aws/credentials", "granted_unix": 1999990000}}
            ]}}"#
        );
        let f = parse(&text).unwrap();
        let who: Vec<_> = f.exceptions.iter().map(|e| e.grantee().unwrap()).collect();
        assert_eq!(
            who,
            vec![
                Grantee::Platform("com.apple.cat".into()),
                Grantee::Team { team: "VEKTX9H2N7".into(), id: "gh".into() },
                Grantee::CdHash(ONE.into()),
                Grantee::Session("123.4".into()),
            ]
        );
        assert_eq!(parse(&f.to_json()).unwrap(), f);
    }

    #[test]
    fn a_malformed_or_ambiguous_file_is_refused() {
        for bad in [
            "not json",
            r#"{"version": 2}"#,
            r#"{"version": 1, "surprise": true}"#,
            // No grantee, two grantees, a bad team, a bad cdhash, no expiry.
            r#"{"version": 1, "exceptions": [{"device": 1, "inode": 2, "expires_unix": 9}]}"#,
            r#"{"version": 1, "exceptions": [{"device": 1, "inode": 2, "expires_unix": 9, "platform": "a", "session": "b"}]}"#,
            r#"{"version": 1, "exceptions": [{"device": 1, "inode": 2, "expires_unix": 9, "team": "short", "id": "gh"}]}"#,
            r#"{"version": 1, "exceptions": [{"device": 1, "inode": 2, "expires_unix": 9, "cdhash": "abc"}]}"#,
            r#"{"version": 1, "exceptions": [{"device": 1, "inode": 2, "expires_unix": 0, "platform": "a"}]}"#,
        ] {
            assert!(parse(bad).is_err(), "should refuse {bad}");
        }
    }

    #[test]
    fn too_many_exceptions_are_refused() {
        let one = r#"{"device": 1, "inode": 2, "expires_unix": 9, "platform": "a"}"#;
        let many = vec![one; MAX_EXCEPTIONS + 1].join(",");
        assert!(parse(&format!(r#"{{"version": 1, "exceptions": [{many}]}}"#)).is_err());
    }

    #[test]
    fn granting_twice_moves_the_end_and_revoking_removes_every_one_for_the_file() {
        let cat = Grantee::Platform("com.apple.cat".into());
        let head = Grantee::Platform("com.apple.head".into());
        let mut f = GuardsFile::default();
        f.add(Entry::new(1, 2, 100, &cat)).unwrap();
        f.add(Entry::new(1, 2, 200, &cat)).unwrap();
        f.add(Entry::new(1, 2, 200, &head)).unwrap();
        f.add(Entry::new(1, 3, 200, &cat)).unwrap();
        assert_eq!(f.exceptions.len(), 3);
        assert_eq!(f.exceptions.iter().filter(|e| e.inode == 2).map(|e| e.expires_unix).max(), Some(200));
        assert_eq!(f.revoke(1, 2), 2);
        assert_eq!(f.exceptions.len(), 1);
    }

    /// A session exception names the boot it was granted in and holds only
    /// in that boot; one written by an older build, with no boot, still
    /// holds until it expires; the field round-trips.
    #[test]
    fn an_exception_that_names_its_boot_holds_only_in_that_boot() {
        let session = Grantee::Session("123.4".into());
        let mut e = Entry::new(1, 2, 2_000_000_000, &session);
        assert!(e.holds_in(Some("A")) && e.holds_in(None), "no boot named: holds until it expires");
        e.boot = Some("A".into());
        assert!(e.holds_in(Some("A")));
        assert!(!e.holds_in(Some("B")), "another boot");
        assert!(!e.holds_in(None), "a boot that cannot be named");

        let mut f = GuardsFile::default();
        f.add(e).unwrap();
        assert!(f.to_json().contains(r#""boot": "A""#));
        assert_eq!(parse(&f.to_json()).unwrap(), f);
        let older = r#"{"version": 1, "exceptions": [{"device": 1, "inode": 2, "expires_unix": 9, "session": "123.4"}]}"#;
        let older = parse(older).unwrap();
        assert_eq!(older.exceptions[0].boot, None);
        assert!(!older.to_json().contains("boot"), "written only when known");
    }

    /// The granting user round-trips, and a file written before it was
    /// recorded still loads, with no user.
    #[test]
    fn the_granting_user_is_kept_and_older_files_still_load() {
        let mut e = Entry::new(1, 2, 2_000_000_000, &Grantee::Platform("com.apple.cat".into()));
        e.uid = Some(501);
        let mut f = GuardsFile::default();
        f.add(e).unwrap();
        assert!(f.to_json().contains(r#""uid": 501"#));
        assert_eq!(parse(&f.to_json()).unwrap(), f);
        let older = parse(r#"{"version": 1, "exceptions": [{"device": 1, "inode": 2, "expires_unix": 9, "platform": "a"}]}"#).unwrap();
        assert_eq!(older.exceptions[0].uid, None);
        assert!(!older.to_json().contains("uid"));
    }

    /// A host exception names one host and exactly one grantee, a session
    /// or a coding agent's kind, never a script's; it round-trips, a file
    /// without any is written as before, granting twice moves its end, and
    /// revoking a host removes every one for it.
    #[test]
    fn a_host_exception_names_one_host_and_one_agent_grantee() {
        let mut f = GuardsFile::default();
        assert!(!f.to_json().contains("hosts"));
        let session = policy::net::HostGrantee::Session("200.3".into());
        let kind = policy::net::HostGrantee::Kind(model::AgentKind::ClaudeCode);
        f.add_host(HostEntry::new("Docs.Example.com.", 100, &session)).unwrap();
        f.add_host(HostEntry::new("docs.example.com", 200, &session)).unwrap();
        f.add_host(HostEntry::new("docs.example.com", 200, &kind)).unwrap();
        f.add_host(HostEntry::new("2606:2800:220:1::1", 200, &kind)).unwrap();
        assert_eq!(f.hosts.len(), 3);
        assert_eq!(f.hosts[0].host, "docs.example.com");
        assert_eq!(f.hosts[1].kind.as_deref(), Some("claude_code"));
        assert_eq!(f.hosts.iter().filter(|h| h.session.is_some()).map(|h| h.expires_unix).collect::<Vec<_>>(), vec![200], "moved, not doubled");
        assert_eq!(parse(&f.to_json()).unwrap(), f);
        assert_eq!(f.hosts[1].describe(), "every Claude Code session");
        assert_eq!(f.hosts[0].describe(), "agent session 200.3");
        assert_eq!(f.revoke_host("DOCS.example.com"), 2);
        f.prune(200);
        assert!(f.hosts.is_empty(), "ended");
        for bad in [
            r#"{"version": 1, "hosts": [{"host": "a.example", "expires_unix": 9}]}"#,
            r#"{"version": 1, "hosts": [{"host": "a.example", "expires_unix": 9, "session": "1.1", "kind": "claude_code"}]}"#,
            r#"{"version": 1, "hosts": [{"host": "a.example", "expires_unix": 9, "kind": "install_script"}]}"#,
            r#"{"version": 1, "hosts": [{"host": "a.example", "expires_unix": 9, "kind": "build_script"}]}"#,
            r#"{"version": 1, "hosts": [{"host": "a.example", "expires_unix": 9, "kind": "content"}]}"#,
            r#"{"version": 1, "hosts": [{"host": "a.example", "expires_unix": 9, "kind": "self_test"}]}"#,
            r#"{"version": 1, "hosts": [{"host": "A b", "expires_unix": 9, "session": "1.1"}]}"#,
            r#"{"version": 1, "hosts": [{"host": "a.example", "expires_unix": 0, "session": "1.1"}]}"#,
            r#"{"version": 1, "hosts": [{"host": "a.example", "expires_unix": 9, "session": "1.1", "x": 1}]}"#,
        ] {
            assert!(parse(bad).is_err(), "should refuse {bad}");
        }
        let mut script = HostEntry::new("a.example", 9, &session);
        script.session = None;
        script.kind = Some("install_script".into());
        assert!(GuardsFile::default().add_host(script).is_err(), "never a script's kind");
    }

    /// A file written with every field there is holds none but these: a Guard
    /// that knows no other refuses the whole file for one more.
    #[test]
    fn a_file_written_whole_holds_only_the_fields_of_version_1() {
        fn keys(v: &serde_json::Value, into: &mut std::collections::BTreeSet<String>) {
            match v {
                serde_json::Value::Object(o) => o.iter().for_each(|(k, v)| {
                    into.insert(k.clone());
                    keys(v, into);
                }),
                serde_json::Value::Array(a) => a.iter().for_each(|v| keys(v, into)),
                _ => {}
            }
        }
        let s = || Some("s".to_owned());
        let f = GuardsFile {
            version: VERSION,
            pause_until_unix: Some(1),
            exceptions: vec![Entry { device: 1, inode: 2, expires_unix: 3, platform: s(), team: s(), id: s(), cdhash: s(), session: s(), path: s(), granted_unix: Some(1), boot: s(), uid: Some(501) }],
            resumes: vec![Resume { session: "s".into(), at_ms: 1, trip_ms: Some(1) }],
            hosts: vec![HostEntry { host: "h".into(), expires_unix: 3, session: s(), kind: s(), granted_unix: Some(1), boot: s(), uid: Some(501) }],
        };
        let mut found = Default::default();
        keys(&serde_json::from_str(&f.to_json()).unwrap(), &mut found);
        let known = [
            "at_ms", "boot", "cdhash", "device", "exceptions", "expires_unix", "granted_unix", "host", "hosts", "id", "inode", "kind", "path", "pause_until_unix", "platform", "resumes", "session",
            "team", "trip_ms", "uid", "version",
        ];
        assert_eq!(found.iter().map(String::as_str).collect::<Vec<_>>(), known);
    }

    #[test]
    fn pruning_drops_what_has_ended() {
        let mut f = GuardsFile {
            pause_until_unix: Some(50),
            ..GuardsFile::default()
        };
        f.add(Entry::new(1, 2, 40, &Grantee::Session("s".into()))).unwrap();
        f.add(Entry::new(1, 2, 60, &Grantee::Platform("com.apple.cat".into()))).unwrap();
        f.prune(50);
        assert_eq!((f.pause_until_unix, f.exceptions.len()), (None, 1));
    }
}
