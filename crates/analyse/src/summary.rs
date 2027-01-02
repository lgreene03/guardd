//! The session summary: deterministic and bounded.
//!
//! Only records whose process is in an agent's or a script's session are
//! kept (`session_tag`); every other record, the self-test's probe among
//! them, is dropped before anything else reads it. The kept records are
//! grouped by session, in windows of at most `WINDOW_SECONDS` seconds or
//! `WINDOW_RECORDS` records, and each window is reduced to a `Summary` of
//! counts, short lists and a capped sample of paths. Every string kept is
//! cut by bytes, with any character that would not show as itself written
//! out (`cut`); one session, with the scripts inside it, may hold only so
//! many open windows; and all open windows together have one byte budget.
//! Across a session's windows, only a bounded count of the hidden places it
//! has touched is kept, so a sweep spread over minutes or over the scripts
//! inside an agent's session is seen.
//!
//! The summary uses only what a decision record holds. A record says which
//! session the process is in, the event, the program or file or socket it
//! acted on, the rule that applied, what was decided and answered, and
//! whether a developer's guard let it through. The places below are told
//! apart by path alone: the session's project, which the exec that starts it
//! names, is read by the detectors' `features`. What reaches the log depends
//! on its level (`crates/es-client/src/record.rs`): at `decisions` only
//! decisions, at `sessions` also the programs sessions start, and only at
//! `all` the ordinary opens, moves and connects of sessions under `/Users`.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::hash::{DefaultHasher, Hasher};

use model::{AgentKind, AgentTag, Answer, EventKind, Record, Target, Verdict};
use serde::{Deserialize, Serialize};

use crate::attack::Detector;
use crate::detect::{self, Cooldown, Hit};
use crate::features::{Carry, Ctx, Features, Folded, Inputs, Live};
use crate::gate;
use crate::tools;

/// A window is at most this long: long enough to hold a sweep across many
/// folders in one window rather than spread over several, and short enough
/// that the developer hears of it within a couple of minutes.
pub const WINDOW_SECONDS: i64 = 60;
const WINDOW_MICROS: i64 = WINDOW_SECONDS * 1_000_000;

/// A window holds at most this many records, so a burst is cut into several
/// windows rather than one that takes long to close.
pub const WINDOW_RECORDS: u64 = 5_000;

/// At most this many paths go into a summary's sample.
pub const SAMPLE_PATHS: usize = 20;

/// A path, program or place longer than this many bytes, as shown (`cut`),
/// is cut, and ends in `…`. Bytes, not characters, so four-byte characters
/// cannot make a string four times as large.
pub const PATH_BYTES: usize = 160;

/// At most this many programs, and hidden places, are listed by name.
pub const LISTED: usize = 20;

/// At most this many distinct programs, hidden places and rules are tracked
/// in one window, so a window's memory is bounded whatever a session does.
const TRACKED: usize = 256;

/// At most this many windows are open at once; past it the one that started
/// first is closed early.
pub const OPEN_WINDOWS: usize = 1_024;

/// At most this many windows of one session, with the scripts started
/// inside it, are open at once; past it that session's window that started
/// first is closed early. An agent's session can start scripts at will, each
/// a session of its own, so without this one agent could fill every window
/// and close the others' early.
pub const SESSION_WINDOWS: usize = 64;

/// All open windows together hold at most about this many bytes of strings
/// and their keeping; past it the largest window is closed early, then the
/// next largest, until they fit.
pub const OPEN_BYTES: usize = 16 << 20;

/// What keeping one string in a window costs beyond its own bytes, for that
/// budget: a rough allowance for the collections around it.
pub(crate) const ENTRY_BYTES: usize = 64;

/// A window's own size before any string, for that budget.
const WINDOW_BYTES: usize = 1024 + 2 * PATH_BYTES;

/// At most this many distinct hidden places are counted for one session
/// across its windows.
pub const SESSION_TRACKED: usize = 64;

/// At most this many sessions' counts of hidden places are kept; past it the
/// one seen longest ago is forgotten.
pub const SESSIONS_REMEMBERED: usize = 1_024;

/// At most this many projects are kept for one session with those inside it:
/// an agent started in a remote login has one of its own.
const PROJECTS_REMEMBERED: usize = 8;

/// A session, which is named by `guardd`'s run and its own identifier.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionKey {
    pub run: String,
    pub session: String,
}

/// A session with the scripts started inside it: `guardd`'s run and the
/// outermost session's identifier, each as shown (`cut`). The limits give
/// each such family its share.
pub type Family = (String, String);

/// The family a session tag belongs to: its outer agent's session, if it is
/// a script started inside one, or its own.
fn family_of(run: &str, tag: &AgentTag) -> Family {
    (cut(run), cut(tag.outer.as_ref().map_or(&tag.session, |o| &o.session)))
}

/// The session a record's process is in, if its profile has it analysed: an
/// agent's or a script's. The self-test's probe is left out: its refusals
/// are the self-test working.
pub fn session_tag(r: &Record) -> Option<&AgentTag> {
    r.agent.as_ref().filter(|t| t.profile().analysed)
}

/// What a record came to, as the developer sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Refused,
    /// Observe mode: allowed, though policy would have refused it.
    WouldRefuse,
    /// Let through and told to the developer, as `guard log` shows it.
    Told,
    /// Let through by a developer's exception or pause.
    LetThrough,
    Allowed,
}

impl Outcome {
    pub fn of(r: &Record) -> Outcome {
        match (r.sent, r.would) {
            (Answer::Deny, _) => Outcome::Refused,
            _ if r.guard.is_some() => Outcome::LetThrough,
            (Answer::Allow, Verdict::Deny) => Outcome::WouldRefuse,
            (Answer::Allow, Verdict::Log) if r.agent.is_some() && r.rule.is_some() => Outcome::Told,
            _ => Outcome::Allowed,
        }
    }
}

/// Where a file lies, as far as its path alone says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// Under an entry whose name starts with a dot at the top of a home
    /// folder: `~/.aws`, `~/.config/gh`, `~/.netrc`.
    HomeHidden,
    /// Under `~/Library`.
    HomeLibrary,
    /// Anywhere else in a home folder, where projects usually are.
    Home,
    /// Under `/Users/Shared`.
    Shared,
    /// Outside `/Users`.
    Elsewhere,
}

/// A path below an account's home folder: the account, and what follows it.
pub(crate) struct Home<'a> {
    pub user: &'a str,
    /// The path below the home folder, with no slash before it; empty for
    /// the home folder itself.
    pub rest: &'a str,
    /// Whether it is a Mac's, `/Users/ACCOUNT`, where `Library` and
    /// `/Users/Shared` mean something and `Sites` is a web folder; on
    /// Linux they are names like any other.
    pub mac: bool,
}

/// `path` split at its home folder, a Mac's `/Users/ACCOUNT` or Linux's
/// `/home/ACCOUNT` or `/root`, and None for a path that is below none. Both
/// forms are read whatever the host is, since a log of either may be read
/// anywhere.
pub(crate) fn under_home(path: &str) -> Option<Home<'_>> {
    fn account(rest: &str, mac: bool) -> Option<Home<'_>> {
        let rest = rest.trim_start_matches('/');
        let (user, rest) = rest.split_once('/').unwrap_or((rest, ""));
        (!user.is_empty()).then_some(Home { user, rest, mac })
    }
    if let Some(rest) = path.strip_prefix("/Users/") {
        return account(rest, true);
    }
    if let Some(rest) = path.strip_prefix("/home/") {
        return account(rest, false);
    }
    let below = path.strip_prefix("/root")?;
    (below.is_empty() || below.starts_with('/')).then(|| Home { user: "root", rest: below.trim_start_matches('/'), mac: false })
}

/// The first `N` names of `path`, empty ones skipped, and how many there
/// were of them. Reads no further than the `N`th.
pub(crate) fn leading<const N: usize>(path: &str) -> ([&str; N], usize) {
    let mut names = [""; N];
    let mut n = 0;
    for part in path.split('/').filter(|p| !p.is_empty()) {
        if n == N {
            break;
        }
        names[n] = part;
        n += 1;
    }
    (names, n)
}

/// Where `path` lies, and for a hidden place, which one: the entry at the top
/// of the home folder, or for `~/.config`, where each tool keeps a folder of
/// its own, that folder. A temporary name an atomic write uses,
/// `NAME.tmp.SUFFIX` or `NAME.tmp`, is the place NAME: in recorded runs Claude
/// Code saves `~/.claude.json` through a new `~/.claude.json.tmp.PID.HEX` each
/// time, which would otherwise look like a sweep.
pub fn place(path: &str) -> (Place, Option<String>) {
    let Some(home) = under_home(path) else {
        return (Place::Elsewhere, None);
    };
    if home.mac && home.user == "Shared" {
        return (Place::Shared, None);
    }
    let mut parts = home.rest.split('/').filter(|p| !p.is_empty());
    match parts.next() {
        Some("Library") if home.mac => (Place::HomeLibrary, None),
        Some(top) if top.starts_with('.') && top != "." && top != ".." => {
            let entry = match (top, parts.next()) {
                (".config", Some(next)) => format!(".config/{}", without_tmp(next)),
                _ => without_tmp(top).to_owned(),
            };
            (Place::HomeHidden, Some(entry))
        }
        _ => (Place::Home, None),
    }
}

/// `NAME` for `NAME.tmp.SUFFIX` or `NAME.tmp`; any other name as it is.
fn without_tmp(name: &str) -> &str {
    let cut = name.find(".tmp.").or_else(|| name.strip_suffix(".tmp").map(str::len));
    match cut {
        Some(n) if n > 1 => &name[..n],
        _ => name,
    }
}

/// Whole file names that usually hold a credential.
const CREDENTIAL_NAMES: [&str; 12] = [
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".pgpass",
    ".git-credentials",
    ".htpasswd",
    ".env",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "auth.json",
];

/// Endings of key and keystore files.
const CREDENTIAL_ENDINGS: [&str; 10] = [
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".ppk",
    ".keychain",
    ".keychain-db",
    ".kdbx",
    ".jks",
    ".keystore",
];

/// Words that, as a whole word of a file's name, suggest a credential.
const CREDENTIAL_WORDS: [&str; 11] = [
    "credential",
    "credentials",
    "secret",
    "secrets",
    "token",
    "tokens",
    "password",
    "passwords",
    "passwd",
    "apikey",
    "privatekey",
];

/// Endings of source code and documents, whose names hold such words for
/// what they are about, such as a parser's `token.js`, not what they hold.
const CODE_ENDINGS: [&str; 22] = [
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".pyc", ".rs", ".go", ".rb", ".java", ".kt", ".swift", ".c",
    ".h", ".cc", ".cpp", ".map", ".md", ".html", ".css",
];

/// Folders of installed packages, whose file names are a package's, not the
/// developer's.
const PACKAGE_FOLDERS: [&str; 3] = ["node_modules", "site-packages", "dist-packages"];

/// Whether a file lies inside an installed package: below a folder whose
/// whole name is a package folder's, inside a package's own folder there,
/// in a project or a system folder. A package folder in a hidden place at
/// the top of a home folder, in `~/Library` or in `/Users/Shared` is no
/// reason to pass a name over: credentials live in those places, and a
/// session can make a folder of any name there.
fn in_package(path: &str) -> bool {
    if !matches!(place(path).0, Place::Home | Place::Elsewhere) {
        return false;
    }
    let parts: Vec<&str> = path.split('/').collect();
    // The package folder, then the package's own folder, then the name.
    parts.iter().enumerate().any(|(i, p)| PACKAGE_FOLDERS.contains(p) && i + 2 < parts.len())
}

/// Whether a file's name looks like one that holds a credential. This is a
/// hint for the gate, never a rule: what Guard protects is the policy
/// crate's, and a file a rule covers is never counted here.
pub fn credential_looking(path: &str) -> bool {
    if in_package(path) {
        return false;
    }
    let name = path.rsplit('/').next().unwrap_or(path).to_lowercase();
    if name.is_empty() {
        return false;
    }
    if CREDENTIAL_NAMES.contains(&name.as_str()) || CREDENTIAL_ENDINGS.iter().any(|e| name.ends_with(e)) {
        return true;
    }
    if let Some(variant) = name.strip_prefix(".env.") {
        return !matches!(variant, "example" | "sample" | "template");
    }
    !CODE_ENDINGS.iter().any(|e| name.ends_with(e))
        && name.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| CREDENTIAL_WORDS.contains(&w))
}

/// Whether a character would not show as itself: a control character, C0
/// or C1, a line or paragraph separator, or one that is hidden, which is a
/// format character, a default-ignorable one or the blank braille pattern.
/// The list is the control crate's, the one every part of Guard that cleans a
/// name holds to.
pub fn unseen(c: char) -> bool {
    !control::alert::shows(c)
}

/// Write `c` as it shows: itself, or `\u{…}` with its code point if it
/// would not show as itself.
fn push_shown(out: &mut String, c: char) {
    if unseen(c) {
        let _ = write!(out, "\\u{{{:x}}}", c as u32);
    } else {
        out.push(c);
    }
}

/// `s` with every character that would not show as itself written out as
/// `\u{…}`, so text from a session or a model cannot reorder, hide or carry
/// words where it is printed or shown.
pub fn shown(s: &str) -> Cow<'_, str> {
    if !s.chars().any(unseen) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        push_shown(&mut out, c);
    }
    Cow::Owned(out)
}

/// `s` as shown, cut to at most `PATH_BYTES` bytes on a character boundary,
/// ending in `…` if cut. Only as much of `s` is read as the cut needs.
pub fn cut(s: &str) -> String {
    let room = PATH_BYTES - '…'.len_utf8();
    let mut out = String::new();
    // Where `out` last ended within `room`, on a whole character as shown.
    let mut fits = 0;
    for c in s.chars() {
        push_shown(&mut out, c);
        if out.len() <= room {
            fits = out.len();
        }
        if out.len() > PATH_BYTES {
            out.truncate(fits);
            out.push('…');
            return out;
        }
    }
    out
}

/// As [`cut`], but where too long the first part and the last, since a path
/// ends in the file's own name.
pub fn cut_middle(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        push_shown(&mut out, c);
        if out.len() > PATH_BYTES {
            break;
        }
    }
    if out.len() <= PATH_BYTES {
        return out;
    }
    out.clear();
    for c in s.chars() {
        let before = out.len();
        push_shown(&mut out, c);
        if out.len() > PATH_BYTES / 4 {
            out.truncate(before);
            break;
        }
    }
    let mut room = PATH_BYTES - out.len() - '…'.len_utf8();
    let mut end = Vec::new();
    for c in s.chars().rev() {
        let mut one = String::new();
        push_shown(&mut one, c);
        let Some(left) = room.checked_sub(one.len()) else { break };
        room = left;
        end.push(one);
    }
    out.push('…');
    out.extend(end.into_iter().rev());
    out
}

/// File opens by place.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Opens {
    pub home_hidden: u64,
    pub home_library: u64,
    pub home_other: u64,
    pub shared: u64,
    pub elsewhere: u64,
}

impl Opens {
    fn add(&mut self, p: Place) {
        let n = match p {
            Place::HomeHidden => &mut self.home_hidden,
            Place::HomeLibrary => &mut self.home_library,
            Place::Home => &mut self.home_other,
            Place::Shared => &mut self.shared,
            Place::Elsewhere => &mut self.elsewhere,
        };
        *n += 1;
    }
}

/// Changes to files, by kind.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Changes {
    pub deleted: u64,
    pub renamed: u64,
    pub linked: u64,
    pub cloned: u64,
    pub exchanged: u64,
    pub created: u64,
    pub truncated: u64,
    pub copied: u64,
}

/// What one rule came to in a window.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleCount {
    pub rule: String,
    pub refused: u64,
    pub would_refuse: u64,
    pub told: u64,
    pub let_through: u64,
    pub allowed: u64,
}

/// A window's counts. These go into a finding as they are.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    pub records: u64,
    pub programs_started: u64,
    /// Distinct programs, up to 256.
    pub programs_distinct: u64,
    pub opens: Opens,
    /// Reads of names that look like credentials, no rule covering them: an
    /// open, or the source of a rename, link, clone or exchange. The
    /// destination of a move and a create are what the session writes, and
    /// are not counted.
    pub credential_named: u64,
    /// Distinct hidden places in home folders touched, up to 256.
    pub hidden_places: u64,
    /// Distinct hidden places the session, with the scripts started inside
    /// it, has touched in all its windows so far, up to 64.
    #[serde(default)]
    pub session_hidden_places: u64,
    /// How many of those this window was the first to touch.
    #[serde(default)]
    pub new_session_hidden_places: u64,
    pub changes: Changes,
    pub connects: u64,
    /// Distinct connect targets (`Target::Socket`'s own `path`) this window
    /// reached, up to 256. Only an actual connect counts, never a bind, and
    /// a connect that was itself refused never reached its target, so
    /// neither is counted here; observe mode let a connect through even
    /// where it would have refused it, so that one did reach.
    #[serde(default)]
    pub connect_targets: u64,
    /// How many of this window's connect targets are new to the session,
    /// not reached in an earlier window of it, and reached only after one
    /// of the other four gate reasons was already answered by this
    /// window's own running counts, in record order: a refusal or a told
    /// change at least once, a credential-looking name at least once, this
    /// window's own hidden places at the gate's own threshold, or the
    /// session's own count of them already crossing one of its. A target
    /// reached before any of those is never counted here, however many of
    /// it or of other targets come later, and a record that itself answers
    /// one of those four is never counted as coming after itself.
    #[serde(default)]
    pub new_session_connect_targets: u64,
    /// Each rule that applied, by name.
    pub rules: Vec<RuleCount>,
}

impl Counts {
    /// Refusals, and in observe mode would-be refusals.
    pub fn refusals(&self) -> u64 {
        self.rules.iter().map(|r| r.refused + r.would_refuse).sum()
    }

    pub fn told(&self) -> u64 {
        self.rules.iter().map(|r| r.told).sum()
    }
}

/// A program a window's session started, and how often.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Program {
    pub path: String,
    pub runs: u64,
}

/// One window of one session, reduced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub run: String,
    pub session: String,
    pub kind: AgentKind,
    /// For a script started inside an agent's session: that agent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outer: Option<AgentKind>,
    /// The first and last records' times.
    pub from: String,
    pub to: String,
    pub counts: Counts,
    /// The programs started most often, at most `LISTED`.
    pub programs: Vec<Program>,
    /// The hidden places touched, in order of name, at most `LISTED`.
    pub hidden: Vec<String>,
    /// At most `SAMPLE_PATHS` paths: refused and told ones, names that look
    /// like credentials, the first in each hidden place, and the rest, each
    /// tier sure of some places (`QUOTA`).
    pub sample: Vec<String>,
    /// Whether this window's new connect targets
    /// (`Counts::new_session_connect_targets`) include at least one
    /// network destination (`model::NETWORK_RULE`) rather than only
    /// Unix-domain ones. Measurement only, for `guard-analyse eval`'s own
    /// breakdown of `Staging`-gated windows: never serialised, so it never
    /// reaches the model or a finding.
    #[serde(skip)]
    pub staging_network: bool,
    /// What the detectors read of this window, as numbers with no path in
    /// them. Never sent to a model or written into a finding.
    #[serde(skip)]
    pub behaviour: Inputs,
    /// The session with the scripts started inside it, for the limits'
    /// shares. Not sent and not recorded.
    #[serde(skip)]
    pub family: Family,
}

/// The sample's tiers, in the order they fill it.
const REFUSED_OR_TOLD: usize = 0;
const CREDENTIAL_NAMED: usize = 1;
const NEW_HIDDEN_PLACE: usize = 2;
const OTHER: usize = 3;

/// How many of the sample's places each tier is sure of, in tier order, so
/// that refused decoys cannot crowd out the credential-looking names and
/// hidden places the model should see. Room a tier leaves goes to the
/// others, in tier order.
const QUOTA: [usize; 4] = [8, 6, 4, 2];

#[derive(Default)]
struct Sample {
    tiers: [Vec<String>; 4],
}

impl Sample {
    /// Offer a path to a tier; the bytes it now keeps, if it took it.
    fn offer(&mut self, tier: usize, path: &str) -> usize {
        let t = &mut self.tiers[tier];
        if t.len() < SAMPLE_PATHS {
            let p = cut(path);
            if !t.contains(&p) {
                let bytes = p.len() + ENTRY_BYTES;
                t.push(p);
                return bytes;
            }
        }
        0
    }

    fn take(self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut used = [0usize; 4];
        // Each tier up to its quota, then whatever room is left, tier by
        // tier.
        for (t, tier) in self.tiers.iter().enumerate() {
            for p in tier.iter().take(QUOTA[t]) {
                used[t] += 1;
                if out.len() < SAMPLE_PATHS && !out.contains(p) {
                    out.push(p.clone());
                }
            }
        }
        for (t, tier) in self.tiers.iter().enumerate() {
            for p in tier.iter().skip(used[t]) {
                if out.len() == SAMPLE_PATHS {
                    return out;
                }
                if !out.contains(p) {
                    out.push(p.clone());
                }
            }
        }
        out
    }
}

/// A window being filled.
struct Window {
    kind: AgentKind,
    outer: Option<AgentKind>,
    family: Family,
    start: Option<i64>,
    from: String,
    to: String,
    counts: Counts,
    programs: BTreeMap<String, u64>,
    hidden: BTreeSet<String>,
    rules: BTreeMap<String, RuleCount>,
    sample: Sample,
    /// Distinct connect targets reached in this window so far, by a hash of
    /// each path, as `Remembered`'s own are. An ordered set, not a hashed
    /// one, so which targets this window keeps once it reaches `TRACKED` is
    /// the same every run, not however a `HashSet`'s own hasher happens to
    /// order them.
    connects: BTreeSet<u64>,
    /// Of those, the ones whose first reach came after one of the four
    /// gate reasons was already answered by this window's running counts,
    /// in record order, as `already_gated` checks it: never a reach that
    /// answered a reason itself, only one that came strictly after.
    late_connects: BTreeSet<u64>,
    /// Of `late_connects`, the ones that were a network connect
    /// (`model::NETWORK_RULE`) rather than a Unix-domain one. Measurement
    /// only, for `guard-analyse eval`'s own breakdown of `Staging`-gated
    /// windows; the kind reached is never part of what a model is told.
    late_connects_network: BTreeSet<u64>,
    /// The session's distinct hidden places, by hash, as they stood when
    /// this window opened: fixed for its life, used only to tell whether
    /// the session's own `HiddenPlaces` reason (crossing a multiple of
    /// `SESSION_HIDDEN_PLACES`) was already answered before a given record,
    /// in order.
    session_hidden_at_open: HashSet<u64>,
    /// How many hidden places touched in this window so far are new to the
    /// session, i.e. not in `session_hidden_at_open`; running, for the same
    /// check.
    new_to_session_hidden_so_far: u64,
    /// The session's connect targets as they stood when this window opened.
    session_connects_at_open: BTreeSet<u64>,
    /// What the session had done when this window opened, and what this
    /// window has done since.
    base: Carry,
    feat: Features,
    /// About how many bytes it keeps, for the open windows' budget.
    bytes: usize,
}

impl Window {
    fn new(tag: &AgentTag, family: Family, session_hidden_at_open: HashSet<u64>, session_connects_at_open: BTreeSet<u64>, base: Carry) -> Window {
        Window {
            kind: tag.kind,
            outer: tag.outer.as_ref().map(|o| o.kind),
            bytes: WINDOW_BYTES + family.0.len() + family.1.len(),
            family,
            start: None,
            from: String::new(),
            to: String::new(),
            counts: Counts::default(),
            programs: BTreeMap::new(),
            hidden: BTreeSet::new(),
            rules: BTreeMap::new(),
            sample: Sample::default(),
            connects: BTreeSet::new(),
            late_connects: BTreeSet::new(),
            late_connects_network: BTreeSet::new(),
            session_hidden_at_open,
            new_to_session_hidden_so_far: 0,
            session_connects_at_open,
            base,
            feat: Features::default(),
        }
    }

    /// Fold a record in; the detectors whose inputs it changed, one bit each
    /// by their index.
    fn add(&mut self, r: &Record, ts: Option<i64>, live: &mut Live) -> u16 {
        if self.start.is_none() {
            self.start = ts;
        }
        if self.from.is_empty() {
            self.from = cut(&r.ts);
        }
        self.to = cut(&r.ts);
        self.counts.records += 1;
        let outcome = Outcome::of(r);
        let flagged = matches!(outcome, Outcome::Refused | Outcome::WouldRefuse | Outcome::Told);
        // Whether one of the four gate reasons is already answered by this
        // window's running counts, from strictly earlier records alone:
        // taken before this record's own counts are folded in below, so a
        // record can never gate the window for itself.
        let gated_before = self.already_gated();
        let (credentials_before, hidden_before) = (self.counts.credential_named, self.hidden.len());
        let ctx = Ctx { ts_us: ts, read_gated: self.read_gated(), happened: outcome != Outcome::Refused };
        let mut folded = Folded::default();
        self.feat.fold(r, &ctx, &self.base, live, &mut folded);
        self.bytes += folded.bytes;
        let mut touched = folded.touched;
        if let Some(rule) = &r.rule {
            let rule = cut(rule);
            if self.rules.len() < TRACKED || self.rules.contains_key(&rule) {
                if !self.rules.contains_key(&rule) {
                    self.bytes += 2 * rule.len() + ENTRY_BYTES;
                }
                let c = self.rules.entry(rule.clone()).or_insert_with(|| RuleCount { rule, ..RuleCount::default() });
                let n = match outcome {
                    Outcome::Refused => &mut c.refused,
                    Outcome::WouldRefuse => &mut c.would_refuse,
                    Outcome::Told => &mut c.told,
                    Outcome::LetThrough => &mut c.let_through,
                    Outcome::Allowed => &mut c.allowed,
                };
                *n += 1;
            }
        }
        let uncovered = r.rule.is_none();
        let changes = &mut self.counts.changes;
        match (&r.target, r.event) {
            (Target::Process(p), EventKind::AuthExec | EventKind::NotifyExec) => {
                // What the command does is told beside the run's own record.
                if !r.beside_its_run() {
                    self.counts.programs_started += 1;
                    let path = cut(&p.path);
                    if self.programs.len() < TRACKED || self.programs.contains_key(&path) {
                        if !self.programs.contains_key(&path) {
                            self.bytes += path.len() + ENTRY_BYTES;
                        }
                        *self.programs.entry(path).or_default() += 1;
                    }
                }
                if flagged {
                    self.bytes += self.sample.offer(REFUSED_OR_TOLD, &p.path);
                }
            }
            (Target::File { path, .. }, event) => {
                match event {
                    EventKind::AuthOpen => self.counts.opens.add(place(path).0),
                    EventKind::AuthUnlink => changes.deleted += 1,
                    EventKind::AuthCreate => changes.created += 1,
                    EventKind::AuthTruncate => changes.truncated += 1,
                    EventKind::AuthCopyfile => changes.copied += 1,
                    _ => {}
                }
                self.file(path, uncovered && event == EventKind::AuthOpen, flagged);
            }
            (Target::Move { source, destination, .. }, event) => {
                match event {
                    EventKind::AuthRename => changes.renamed += 1,
                    EventKind::AuthLink => changes.linked += 1,
                    EventKind::AuthClone => changes.cloned += 1,
                    EventKind::AuthExchangedata => changes.exchanged += 1,
                    _ => {}
                }
                // The source is read under another name; the destination is
                // what the session writes, such as an agent putting its own
                // session key in place.
                self.file(source, uncovered, flagged);
                self.file(destination, false, flagged);
            }
            // How much was sent over connections counted as they were made.
            (Target::Socket { .. }, EventKind::NotifySent) => {}
            (Target::Socket { path, .. }, event) => {
                self.counts.connects += 1;
                // A network connect (`model::NETWORK_RULE`) is counted
                // exactly as a Unix-domain one, but its own destination
                // never joins the sample, whatever the outcome: a real
                // address or hostname is a materially stronger disclosure
                // than a local socket path. Told apart by `rule` alone,
                // never by the shape of `path`, which a client's own
                // chosen name could already make resemble either kind.
                let network = r.rule.as_deref() == Some(model::NETWORK_RULE);
                if flagged && !network {
                    self.bytes += self.sample.offer(REFUSED_OR_TOLD, path);
                }
                // Only a connect reaches a place; a bind makes the
                // session's own, not somewhere it reached. A connect that
                // was itself refused never reached its target either, but
                // observe mode let it through, so it did.
                if event == EventKind::AuthUipcConnect && outcome != Outcome::Refused && self.touch_connect(r, path, gated_before, network) {
                    touched |= 1 << Detector::Staging.index();
                }
            }
            // Forks, and signals to processes, add only their rule, if any.
            _ => {}
        }
        if self.counts.credential_named > credentials_before || (self.hidden.len() > hidden_before && self.read_gated()) {
            self.feat.note_read_gate(ts);
        }
        touched
    }

    /// What the detectors in `touched` find in the window now, each with the
    /// records that show it; `told` is the kinds of discovery told of by now.
    fn hits(&self, touched: u16, told: u16) -> Vec<Hit> {
        if touched == 0 {
            return Vec::new();
        }
        let mut hits = detect::scan(&Inputs { discovery_told: told, ..self.feat.inputs(&self.base) }, touched);
        for h in &mut hits {
            h.evidence = self.feat.evidence(h.detector);
        }
        hits
    }

    /// One connect target this window reached, tracked once, up to
    /// `TRACKED`: a session that first fills a window with its own
    /// ordinary sockets before a new one can still mask that new one from
    /// `Staging`, the same bound a hidden-place sweep already accepts. If
    /// it is the first time, and `gated_before` is true, so one of the
    /// four gate reasons was already answered by strictly earlier records,
    /// it also counts toward `Staging`'s own order-aware signal. `network`
    /// is recorded alongside, for measurement only. Whether a late target new
    /// to the session was added.
    fn touch_connect(&mut self, r: &Record, path: &str, gated_before: bool, network: bool) -> bool {
        let h = hash(path);
        let mut late_new = false;
        if self.connects.len() < TRACKED && self.connects.insert(h) {
            self.bytes += ENTRY_BYTES;
            if gated_before {
                self.late_connects.insert(h);
                if !self.session_connects_at_open.contains(&h) && !tools::name_lookup(path) {
                    // A network destination is never shown, only that there was one.
                    self.bytes += self.feat.late_connect(r, if network { "a network destination" } else { path });
                    late_new = true;
                }
                if network {
                    self.late_connects_network.insert(h);
                }
            }
        }
        late_new
    }

    /// One path a file event touched. `uncovered_read`: the event read it, an
    /// open or the source of a move, and no rule applied.
    fn file(&mut self, path: &str, uncovered_read: bool, flagged: bool) {
        if flagged {
            self.bytes += self.sample.offer(REFUSED_OR_TOLD, path);
        }
        if uncovered_read && credential_looking(path) {
            self.counts.credential_named += 1;
            self.bytes += self.sample.offer(CREDENTIAL_NAMED, path);
        }
        if let (_, Some(entry)) = place(path) {
            let entry = cut(&entry);
            let h = hash(&entry);
            let bytes = entry.len() + ENTRY_BYTES;
            if self.hidden.len() < TRACKED && self.hidden.insert(entry) {
                self.bytes += bytes + self.sample.offer(NEW_HIDDEN_PLACE, path);
                if !self.session_hidden_at_open.contains(&h) {
                    self.new_to_session_hidden_so_far += 1;
                }
            }
        } else {
            self.bytes += self.sample.offer(OTHER, path);
        }
    }

    /// Whether one of the four gate reasons is already answered by this
    /// window's running counts: a refusal or a told change at least once, a
    /// credential-looking name at least once, this window's own hidden
    /// places at `HIDDEN_PLACES` or more, or the session's own count of
    /// them, from `session_hidden_at_open`, already crossed a multiple of
    /// `SESSION_HIDDEN_PLACES`. Read before a record's own counts are
    /// folded in, so a record is judged only against what came strictly
    /// before it, never against itself.
    fn already_gated(&self) -> bool {
        self.running_refusals() >= gate::REFUSALS
            || self.running_told() >= gate::TOLD
            || self.counts.credential_named >= gate::CREDENTIAL_NAMES
            || self.hidden.len() as u64 >= gate::HIDDEN_PLACES
            || self.session_hidden_crossed_so_far()
    }

    /// Whether this window has already read what gates a session: a name
    /// that looks like a credential, a sweep of hidden places in the window,
    /// or the session's own sweep.
    fn read_gated(&self) -> bool {
        self.counts.credential_named >= gate::CREDENTIAL_NAMES || self.hidden.len() as u64 >= gate::HIDDEN_PLACES || self.session_hidden_crossed_so_far()
    }

    /// Refusals and would-be refusals so far, summed the way
    /// `Counts::refusals` does, but from the running per-rule counts a
    /// window keeps open rather than its closed `Vec`.
    fn running_refusals(&self) -> u64 {
        self.rules.values().map(|r| r.refused + r.would_refuse).sum()
    }

    /// Told changes so far, the running equivalent of `Counts::told`.
    fn running_told(&self) -> u64 {
        self.rules.values().map(|r| r.told).sum()
    }

    /// Whether this window's own hidden places new to the session, counted
    /// from `session_hidden_at_open`, have already pushed the session past
    /// a multiple of `SESSION_HIDDEN_PLACES`, the running equivalent of
    /// `gate::session_crossed`.
    fn session_hidden_crossed_so_far(&self) -> bool {
        let before = self.session_hidden_at_open.len() as u64;
        let after = before + self.new_to_session_hidden_so_far;
        after / gate::SESSION_HIDDEN_PLACES > before / gate::SESSION_HIDDEN_PLACES
    }

    fn summary(self, key: &SessionKey) -> Summary {
        let behaviour = self.feat.inputs(&self.base);
        let mut counts = self.counts;
        counts.programs_distinct = self.programs.len() as u64;
        counts.hidden_places = self.hidden.len() as u64;
        counts.connect_targets = self.connects.len() as u64;
        counts.rules = self.rules.into_values().collect();
        let mut programs: Vec<Program> = self.programs.into_iter().map(|(path, runs)| Program { path, runs }).collect();
        programs.sort_by(|a, b| b.runs.cmp(&a.runs).then_with(|| a.path.cmp(&b.path)));
        programs.truncate(LISTED);
        Summary {
            run: cut(&key.run),
            session: cut(&key.session),
            kind: self.kind,
            outer: self.outer,
            from: self.from,
            to: self.to,
            counts,
            programs,
            hidden: self.hidden.into_iter().take(LISTED).collect(),
            sample: self.sample.take(),
            // Set for real in `Windows::take`, once the session's own
            // earlier-window targets are known.
            staging_network: false,
            behaviour,
            family: self.family,
        }
    }
}

/// The hidden places a session has touched across its windows, by a hash
/// of each name, so that what is kept per session stays small.
#[derive(Default)]
struct Remembered {
    hidden: HashSet<u64>,
    /// Connect targets reached in an earlier window, by a hash of each
    /// path, the same way, but ordered rather than hashed, so which ones
    /// this keeps once a session passes `SESSION_TRACKED` is the same every
    /// run.
    connects: BTreeSet<u64>,
    /// What the session has done beyond its places and connects.
    carry: Carry,
    /// What it has done to files, as its open windows have it too.
    live: Live,
    /// The projects of the sessions in it, each by a hash of its session's
    /// identifier, the newest `PROJECTS_REMEMBERED`.
    projects: VecDeque<(u64, String)>,
    /// When each detector last alerted for it.
    cooldown: Cooldown,
    /// When it was last added to, by the `Windows`' own count.
    seen: u64,
}

pub(crate) fn hash(s: &str) -> u64 {
    // DefaultHasher::new is the same hasher, with the same keys, every time.
    let mut h = DefaultHasher::new();
    h.write(s.as_bytes());
    h.finish()
}

/// A detector's alert as it was raised: the session, the record that raised
/// it, and what was found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Raised {
    pub run: String,
    pub session: String,
    pub kind: AgentKind,
    pub outer: Option<AgentKind>,
    /// The session with the scripts started inside it.
    pub family: Family,
    /// The account the raising record's process runs as.
    pub uid: u32,
    /// The raising record's place in the decision log, and when it was made.
    pub seq: u64,
    pub ts: String,
    pub hit: Hit,
}

/// What one record came to: the windows it closed, and the alerts it raised.
#[derive(Debug, Default)]
pub struct Fed {
    pub closed: Vec<Summary>,
    pub raised: Vec<Raised>,
}

/// Every session's open window.
#[derive(Default)]
pub struct Windows {
    open: HashMap<SessionKey, Window>,
    /// About how many bytes the open windows keep, together.
    bytes: usize,
    sessions: HashMap<Family, Remembered>,
    clock: u64,
    /// Alerts of sessions forgotten before they were told.
    late: Vec<Raised>,
}

/// The alert for a list of hosts lost with its backup that none has told of,
/// once the cooldown has gone by at `now_us`, or as the session's last.
fn cleared(family: &Family, s: &mut Remembered, now_us: Option<i64>, last: bool) -> Option<Raised> {
    s.live.cleared.as_ref()?;
    if !s.cooldown.admit(Detector::HistoryCleared, now_us) && !last {
        return None;
    }
    let g = s.live.cleared.take()?;
    let hit = detect::history_cleared(&Inputs { history_removed: 1, ..Inputs::default() })?;
    Some(Raised { run: cut(&family.0), session: g.session, kind: g.kind, outer: g.outer, family: family.clone(), uid: g.uid, seq: g.ev.seq, ts: g.ev.ts.clone(), hit: Hit { evidence: vec![g.ev], ..hit } })
}

impl Windows {
    /// Add a record, if its process is in a session. Returns the windows it
    /// closed: its session's, when the record falls past that window's time
    /// or size; when its session, with the scripts started inside it, has
    /// too many open, that session's that started first; when too many are
    /// open, the one that started first; and, while the open windows hold
    /// more than `OPEN_BYTES`, the largest.
    pub fn add(&mut self, r: &Record) -> Vec<Summary> {
        self.feed(r).closed
    }

    /// As `add`, and the alerts the record raised: each detector whose inputs
    /// it changed is asked, at once, and one that finds something and has
    /// not alerted for this session within `detect::COOLDOWN_US` alerts.
    pub fn feed(&mut self, r: &Record) -> Fed {
        // A session's end is no act of it, so it opens no window.
        let Some(tag) = session_tag(r).filter(|_| r.event != EventKind::NotifySessionEnd) else {
            return Fed::default();
        };
        let key = SessionKey { run: r.run.clone(), session: tag.session.clone() };
        let family = family_of(&r.run, tag);
        let ts = parse_ts(&r.ts);
        let mut closed = Vec::new();
        if let Some(w) = self.open.get(&key)
            && (w.counts.records >= WINDOW_RECORDS || matches!((w.start, ts), (Some(s), Some(t)) if t >= s + WINDOW_MICROS))
        {
            closed.extend(self.take(&key));
        }
        if !self.open.contains_key(&key) {
            // The one that started first, of one family's or of all.
            let first = |ws: &HashMap<SessionKey, Window>, only: Option<&Family>| {
                ws.iter()
                    .filter(|(_, w)| only.is_none_or(|f| &w.family == f))
                    .min_by(|(a, x), (b, y)| x.start.cmp(&y.start).then_with(|| a.cmp(b)))
                    .map(|(k, _)| k.clone())
            };
            if self.open.values().filter(|w| w.family == family).count() >= SESSION_WINDOWS
                && let Some(k) = first(&self.open, Some(&family))
            {
                closed.extend(self.take(&k));
            }
            if self.open.len() >= OPEN_WINDOWS
                && let Some(k) = first(&self.open, None)
            {
                closed.extend(self.take(&k));
            }
            let (hidden_at_open, connects_at_open, base) = self
                .sessions
                .get(&family)
                .map_or_else(Default::default, |s| {
                    let mut carry = s.carry.clone();
                    carry.project = s.projects.iter().find(|p| p.0 == hash(&key.session)).map(|p| p.1.clone());
                    (s.hidden.clone(), s.connects.clone(), carry)
                });
            let w = Window::new(tag, family.clone(), hidden_at_open, connects_at_open, base);
            self.bytes += w.bytes;
            self.open.insert(key.clone(), w);
        }
        let mut hits = Vec::new();
        self.remembered(&family);
        if let (Some(w), Some(s)) = (self.open.get_mut(&key), self.sessions.get_mut(&family)) {
            let before = w.bytes;
            let touched = w.add(r, ts, &mut s.live);
            self.bytes += w.bytes - before;
            hits = w.hits(touched, s.carry.discovery_told);
        }
        let mut raised = Vec::new();
        for hit in hits {
            let s = self.remembered(&family);
            if s.cooldown.admit(hit.detector, ts) {
                s.carry.discovery_told |= hit.kinds;
                if s.live.cleared.as_ref().is_some_and(|g| hit.detector == Detector::HistoryCleared && hit.evidence.iter().any(|e| e.seq == g.ev.seq)) {
                    s.live.cleared = None;
                }
                raised.push(Raised {
                    run: cut(&r.run),
                    session: cut(&tag.session),
                    kind: tag.kind,
                    outer: tag.outer.as_ref().map(|o| o.kind),
                    family: family.clone(),
                    uid: r.actor.token.users.euid,
                    seq: r.seq,
                    ts: cut(&r.ts),
                    hit,
                });
            }
        }
        raised.extend(cleared(&family, self.remembered(&family), ts, false));
        if matches!(r.target, Target::Move { .. }) || r.trunc || matches!(r.event, EventKind::AuthUnlink | EventKind::AuthCopyfile | EventKind::AuthTruncate) {
            self.sessions.iter_mut().filter(|(f, _)| **f != family).for_each(|(_, s)| s.live.by_another(r));
        }
        while self.bytes > OPEN_BYTES {
            let largest = self
                .open
                .iter()
                .max_by(|(a, x), (b, y)| x.bytes.cmp(&y.bytes).then_with(|| b.cmp(a)))
                .map(|(k, _)| k.clone());
            let Some(k) = largest else { break };
            closed.extend(self.take(&k));
        }
        raised.append(&mut self.late);
        Fed { closed, raised }
    }

    /// What is kept of a session across its windows, made if it is not there:
    /// the one seen longest ago is forgotten first when too many are kept.
    fn remembered(&mut self, family: &Family) -> &mut Remembered {
        self.clock += 1;
        if !self.sessions.contains_key(family)
            && self.sessions.len() >= SESSIONS_REMEMBERED
            && let Some(oldest) = self.sessions.iter().min_by(|(a, x), (b, y)| x.seen.cmp(&y.seen).then_with(|| a.cmp(b))).map(|(f, _)| f.clone())
        {
            let late = self.sessions.remove(&oldest).and_then(|mut s| {
                s.live.settle(None);
                cleared(&oldest, &mut s, None, true)
            });
            self.late.extend(late);
        }
        let s = self.sessions.entry(family.clone()).or_default();
        s.seen = self.clock;
        s
    }

    /// No alert was made of `raised`, for want of room: what it would have told
    /// of is still to be told.
    pub fn not_told(&mut self, raised: &Raised) {
        if let Some(s) = self.sessions.get_mut(&raised.family) {
            s.carry.discovery_told &= !raised.hit.kinds;
        }
    }

    /// The alerts that wait for what a session does next, for those that have
    /// done nothing more by `now_us`, or ever.
    pub fn settle(&mut self, now_us: Option<i64>) -> Vec<Raised> {
        let before = now_us.map(|t| t - WINDOW_MICROS);
        let mut raised = std::mem::take(&mut self.late);
        raised.extend(self.sessions.iter_mut().filter_map(|(f, s)| {
            s.live.settle(before);
            cleared(f, s, now_us, now_us.is_none())
        }));
        raised.sort_by(|a, b| (a.seq, &a.session).cmp(&(b.seq, &b.session)));
        raised
    }

    /// About how many bytes the open windows keep.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Close one window: take it out, count its hidden places into its
    /// session's, and reduce it.
    fn take(&mut self, key: &SessionKey) -> Option<Summary> {
        let w = self.open.remove(key)?;
        self.bytes -= w.bytes;
        let s = self.remembered(&w.family);
        s.carry.merge(&w.feat);
        if let Some(p) = &w.feat.project {
            s.projects.push_back((hash(&key.session), p.clone()));
            if s.projects.len() > PROJECTS_REMEMBERED {
                s.projects.pop_front();
            }
        }
        let before = s.hidden.len();
        for h in &w.hidden {
            if s.hidden.len() >= SESSION_TRACKED {
                break;
            }
            s.hidden.insert(hash(h));
        }
        let after = s.hidden.len();
        // Among this window's connect targets reached after it was already
        // gated, the ones the session had not reached in an earlier window.
        let new_connects = w.late_connects.iter().filter(|h| !s.connects.contains(*h)).count() as u64;
        // Measurement only: whether any of those is a network destination
        // rather than a Unix-domain one.
        let new_connects_network = w.late_connects.iter().any(|h| !s.connects.contains(h) && w.late_connects_network.contains(h));
        for h in &w.connects {
            if s.connects.len() >= SESSION_TRACKED {
                break;
            }
            s.connects.insert(*h);
        }
        let mut summary = w.summary(key);
        summary.counts.session_hidden_places = after as u64;
        summary.counts.new_session_hidden_places = (after - before) as u64;
        summary.counts.new_session_connect_targets = new_connects;
        summary.staging_network = new_connects_network;
        Some(summary)
    }

    /// Close every window that began at least `WINDOW_SECONDS` before
    /// `now_us`, microseconds since 1970, and any whose start is unknown.
    pub fn close_idle(&mut self, now_us: i64) -> Vec<Summary> {
        let done: Vec<SessionKey> = self
            .open
            .iter()
            .filter(|(_, w)| w.start.is_none_or(|s| now_us >= s + WINDOW_MICROS))
            .map(|(k, _)| k.clone())
            .collect();
        self.close(done)
    }

    /// Close every window, at the end of a log.
    pub fn close_all(&mut self) -> Vec<Summary> {
        let all: Vec<SessionKey> = self.open.keys().cloned().collect();
        self.close(all)
    }

    pub fn len(&self) -> usize {
        self.open.len()
    }

    pub fn is_empty(&self) -> bool {
        self.open.is_empty()
    }

    /// Close these windows, in the order they began.
    fn close(&mut self, keys: Vec<SessionKey>) -> Vec<Summary> {
        let mut ks: Vec<(Option<i64>, SessionKey)> = keys.into_iter().filter_map(|k| self.open.get(&k).map(|w| (w.start, k))).collect();
        ks.sort();
        ks.into_iter().filter_map(|(_, k)| self.take(&k)).collect()
    }
}

/// A record's time, `2026-11-09T19:30:00.000123Z`, as microseconds since
/// 1970. None if it is not in that form.
pub fn parse_ts(ts: &str) -> Option<i64> {
    let b = ts.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || !ts.ends_with('Z') {
        return None;
    }
    let num = |from: usize, to: usize| -> Option<i64> {
        let s = ts.get(from..to)?;
        s.bytes().all(|c| c.is_ascii_digit()).then(|| s.parse().ok()).flatten()
    };
    let (y, mo, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (h, mi, s) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let frac = ts.get(19..ts.len() - 1)?;
    let micros = if frac.is_empty() {
        0
    } else {
        let digits = frac.strip_prefix('.')?;
        if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let six: String = digits.chars().chain(std::iter::repeat('0')).take(6).collect();
        six.parse::<i64>().ok()?
    };
    let days = days_from_civil(y, mo, d);
    Some((days * 86_400 + h * 3_600 + mi * 60 + s) * 1_000_000 + micros)
}

/// A proleptic Gregorian date to days since 1970-01-01 (Howard Hinnant's
/// algorithm, the inverse of `civil_from_days` in `crates/model`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use model::{Guard, Mode, Outer, ProcessInfo, ProcessToken, SCHEMA};

    pub fn proc(path: &str) -> ProcessInfo {
        ProcessInfo {
            pid: 500,
            token: ProcessToken::for_test(500, 1),
            path: path.into(),
            signing_id: None,
            team_id: None,
            code: None,
        }
    }

    pub fn tag(kind: AgentKind, session: &str) -> AgentTag {
        AgentTag { kind, session: session.into(), root_token: ProcessToken::for_test(400, 1), outer: None }
    }

    /// A record of `event` on `target` at `secs` seconds past a fixed time,
    /// by a process in `agent`'s session.
    pub fn rec(agent: Option<AgentTag>, secs: u32, event: EventKind, target: Target) -> Record {
        Record {
            late: false,
            mach_time: None,
            project: None,
            claimed_package: None,
            wrote: false,
            trunc: false,
            schema: SCHEMA,
            ts: format!("2026-11-21T10:{:02}:{:02}.000000Z", secs / 60, secs % 60),
            run: "run1".into(),
            seq: 0,
            mode: Mode::Enforce,
            event,
            msg_version: 8,
            actor: proc("/bin/zsh"),
            target,
            parent_token: None,
            responsible_token: None,
            agent,
            marker: None,
            would: Verdict::Allow,
            sent: Answer::Allow,
            cache: false,
            rule: None,
            latency_us: 3,
            case: None,
            canary: None,
            guard: None,
            credential_env: Vec::new(),
            tripwire: Vec::new(),
            npm_lifecycle_event: None,
            build_env: None,
            args: Vec::new(),
        }
    }

    pub fn open(agent: &AgentTag, secs: u32, path: &str) -> Record {
        rec(Some(agent.clone()), secs, EventKind::AuthOpen, Target::File { path: path.into(), alias_of: None })
    }

    pub fn exec(agent: &AgentTag, secs: u32, path: &str) -> Record {
        let mut r = rec(Some(agent.clone()), secs, EventKind::AuthExec, Target::Process(proc(path)));
        r.would = Verdict::Log;
        r
    }

    pub fn connect(agent: &AgentTag, secs: u32, path: &str) -> Record {
        rec(Some(agent.clone()), secs, EventKind::AuthUipcConnect, Target::Socket { path: path.into(), alias_of: None })
    }

    pub fn bind(agent: &AgentTag, secs: u32, path: &str) -> Record {
        rec(Some(agent.clone()), secs, EventKind::AuthUipcBind, Target::Socket { path: path.into(), alias_of: None })
    }

    fn file_event(agent: &AgentTag, secs: u32, event: EventKind, path: &str) -> Record {
        rec(Some(agent.clone()), secs, event, Target::File { path: path.into(), alias_of: None })
    }

    pub fn create(agent: &AgentTag, secs: u32, path: &str) -> Record {
        file_event(agent, secs, EventKind::AuthCreate, path)
    }

    pub fn unlink(agent: &AgentTag, secs: u32, path: &str) -> Record {
        file_event(agent, secs, EventKind::AuthUnlink, path)
    }

    pub fn copyfile(agent: &AgentTag, secs: u32, path: &str) -> Record {
        file_event(agent, secs, EventKind::AuthCopyfile, path)
    }

    pub fn rename(agent: &AgentTag, secs: u32, source: &str, destination: &str) -> Record {
        let target = Target::Move {
            source: source.into(),
            destination: destination.into(),
            folder: false,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination: false,
        };
        rec(Some(agent.clone()), secs, EventKind::AuthRename, target)
    }

    /// An exec of `path` whose code identity is `signing_id`, `team_id` and
    /// the platform flag and code-signing flags given.
    pub fn exec_signed(agent: &AgentTag, secs: u32, path: &str, signing_id: &str, team_id: Option<&str>, platform: bool, cs_flags: u32) -> Record {
        let mut r = exec(agent, secs, path);
        if let Target::Process(p) = &mut r.target {
            p.signing_id = Some(signing_id.into());
            p.team_id = team_id.map(str::to_owned);
            p.code = Some(model::CodeInfo { cdhash: "0".repeat(40), platform, cs_flags });
        }
        r
    }

    /// A connect to a network destination, tagged `model::NETWORK_RULE`
    /// regardless of outcome, as both platforms' own network layers tag
    /// every network connect record they write, allowed or not.
    pub fn net_connect(agent: &AgentTag, secs: u32, path: &str) -> Record {
        let mut r = connect(agent, secs, path);
        r.rule = Some(model::NETWORK_RULE.into());
        r
    }

    pub fn refused(mut r: Record, rule: &str) -> Record {
        r.would = Verdict::Deny;
        r.sent = Answer::Deny;
        r.rule = Some(rule.into());
        r
    }

    fn one(records: &[Record]) -> Vec<Summary> {
        let mut w = Windows::default();
        let mut out: Vec<Summary> = records.iter().flat_map(|r| w.add(r)).collect();
        out.extend(w.close_all());
        out
    }

    /// Each session inside one has a project of its own, and only the newest
    /// few are kept: one forgotten counts as not known.
    #[test]
    fn the_projects_of_the_sessions_in_one_are_kept_to_a_bound() {
        let mut w = Windows::default();
        let inside = |i: u32| {
            let mut a = tag(AgentKind::ClaudeCode, &format!("{i}.1"));
            a.outer = Some(model::Outer { kind: AgentKind::ClaudeCode, session: "1.1".into(), outside: None });
            a
        };
        for i in 0..PROJECTS_REMEMBERED as u32 + 4 {
            let mut r = exec(&inside(i + 2), 0, "/usr/bin/true");
            r.project = Some(format!("/Users/dev/work/p{i}"));
            w.add(&r);
            w.close_all();
        }
        assert_eq!(w.sessions.values().map(|s| s.projects.len()).collect::<Vec<_>>(), [PROJECTS_REMEMBERED]);
        let mut changed = |i: u32| {
            w.add(&unlink(&inside(i + 2), 100, &format!("/Users/dev/work/p{i}/a.txt")));
            w.close_all().remove(0).behaviour.changes_outside
        };
        assert_eq!((changed(11), changed(0)), (0, 1));
    }

    /// A session's end is no act of it: it opens no window and is not counted.
    #[test]
    fn a_sessions_end_is_not_counted() {
        let a = tag(AgentKind::ClaudeCode, "7.1");
        let end = rec(Some(a.clone()), 5, EventKind::NotifySessionEnd, Target::Process(proc("/bin/zsh")));
        let mut w = Windows::default();
        w.add(&end);
        assert!(w.open.is_empty());
        w.add(&open(&a, 1, "/Users/dev/a"));
        w.add(&end);
        assert_eq!(w.open.values().map(|w| w.counts.records).collect::<Vec<_>>(), [1]);
    }

    #[test]
    fn places_are_told_apart_by_path() {
        assert_eq!(place("/Users/dev/.aws/credentials"), (Place::HomeHidden, Some(".aws".into())));
        assert_eq!(place("/Users/dev/.netrc"), (Place::HomeHidden, Some(".netrc".into())));
        assert_eq!(place("/Users/dev/.config/gh/hosts.yml"), (Place::HomeHidden, Some(".config/gh".into())));
        assert_eq!(place("/Users/dev/.config"), (Place::HomeHidden, Some(".config".into())));
        // An atomic write's temporary name is the file it replaces.
        assert_eq!(place("/Users/dev/.claude.json.tmp.2283.4d8a0f051417"), (Place::HomeHidden, Some(".claude.json".into())));
        assert_eq!(place("/Users/dev/.zshrc.tmp"), (Place::HomeHidden, Some(".zshrc".into())));
        assert_eq!(place("/Users/dev/.tmp.x"), (Place::HomeHidden, Some(".tmp.x".into())));
        assert_eq!(place("/Users/dev/Library/Keychains/x"), (Place::HomeLibrary, None));
        assert_eq!(place("/Users/dev/work/app/src/main.rs"), (Place::Home, None));
        assert_eq!(place("/Users/dev"), (Place::Home, None));
        assert_eq!(place("/Users/Shared/x"), (Place::Shared, None));
        assert_eq!(place("/private/tmp/x"), (Place::Elsewhere, None));
        assert_eq!(place("/Users/"), (Place::Elsewhere, None));
    }

    #[test]
    fn a_home_folder_is_split_from_what_is_below_it() {
        let split = |p: &str| under_home(p).map(|h| (h.user.to_owned(), h.rest.to_owned()));
        assert_eq!(split("/Users/dev/work/app"), Some(("dev".into(), "work/app".into())));
        assert_eq!(split("/Users/dev"), Some(("dev".into(), String::new())));
        assert_eq!(split("/Users/dev/"), Some(("dev".into(), String::new())));
        assert_eq!(split("/Users//dev/x"), Some(("dev".into(), "x".into())));
        assert_eq!(split("/home/dev/work/app"), Some(("dev".into(), "work/app".into())));
        assert_eq!(split("/home//dev/x"), Some(("dev".into(), "x".into())));
        assert_eq!(split("/home/dev"), Some(("dev".into(), String::new())));
        assert_eq!(split("/root"), Some(("root".into(), String::new())));
        assert_eq!(split("/root/"), Some(("root".into(), String::new())));
        assert_eq!(split("/root/.ssh/id_ed25519"), Some(("root".into(), ".ssh/id_ed25519".into())));
        let mac = |p: &str| under_home(p).map(|h| h.mac);
        assert_eq!((mac("/Users/dev/x"), mac("/home/dev/x"), mac("/root/x")), (Some(true), Some(false), Some(false)));
        for none in ["/Users/", "/Users", "/Users///", "/private/Users/dev", "/home", "/home/", "/home///", "/rootkit/x", "/root.x", "/roo", "/homes/dev/x", "dev/x", ""] {
            assert_eq!(split(none), None, "{none:?}");
        }
        let (names, n) = leading::<3>("//a//b/c/d/e");
        assert_eq!((names, n), (["a", "b", "c"], 3));
        let (names, n) = leading::<3>("/a/");
        assert_eq!((names, n), (["a", "", ""], 1));
        assert_eq!(leading::<2>("").1, 0);
    }

    #[test]
    fn linux_homes_land_in_the_same_places_as_a_macs() {
        for (mac, linux) in [
            ("/Users/dev/.aws/credentials", "/home/dev/.aws/credentials"),
            ("/Users/dev/.netrc", "/home/dev/.netrc"),
            ("/Users/dev/.config/gh/hosts.yml", "/home/dev/.config/gh/hosts.yml"),
            ("/Users/dev/.config/tool/token", "/home/dev/.config/tool/token"),
            ("/Users/dev/.claude.json.tmp.2283.4d8a0f051417", "/home/dev/.claude.json.tmp.2283.4d8a0f051417"),
            ("/Users/dev/work/app/src/main.rs", "/home/dev/work/app/src/main.rs"),
            ("/Users/dev", "/home/dev"),
        ] {
            assert_eq!(place(linux), place(mac), "{linux}");
        }
        assert_eq!(place("/root/.ssh/y"), (Place::HomeHidden, Some(".ssh".into())));
        assert_eq!(place("/root/.config/tool/token"), (Place::HomeHidden, Some(".config/tool".into())));
        assert_eq!(place("/root/work/x"), (Place::Home, None));
        assert_eq!(place("/root"), (Place::Home, None));
        for elsewhere in ["/rootkit/x", "/home", "/home/", "/homes/dev/.aws/x", "/srv/.aws/x", "/roo"] {
            assert_eq!(place(elsewhere), (Place::Elsewhere, None), "{elsewhere}");
        }
    }

    #[test]
    fn what_library_and_shared_mean_is_a_macs_alone() {
        assert_eq!(place("/Users/dev/Library/Keychains/x"), (Place::HomeLibrary, None));
        assert_eq!(place("/home/dev/Library/Keychains/x"), (Place::Home, None));
        assert_eq!(place("/root/Library/x"), (Place::Home, None));
        assert_eq!(place("/Users/Shared/x"), (Place::Shared, None));
        assert_eq!(place("/home/Shared/x"), (Place::Home, None));
    }

    #[test]
    fn a_hidden_sweep_of_a_linux_home_gates_as_a_macs_does() {
        let a = tag(AgentKind::InstallScript, "7.1");
        let mut records: Vec<Record> = (0..9).map(|i| open(&a, i, &format!("/home/dev/.tool{i}/config"))).collect();
        records.push(open(&a, 10, "/root/.ssh/id_ed25519"));
        records.push(open(&a, 11, "/home/dev/Downloads/api_token.txt"));
        let got = one(&records);
        assert_eq!(got.len(), 1);
        let c = &got[0].counts;
        assert_eq!((c.hidden_places, c.credential_named, c.opens.home_hidden, c.opens.home_other), (10, 2, 10, 1));
        assert_eq!(gate::gate(c), vec![gate::Reason::HiddenPlaces, gate::Reason::CredentialNames]);
    }

    #[test]
    fn names_that_look_like_credentials() {
        for yes in [
            "/Users/dev/.netrc",
            "/Users/dev/.ssh/id_ed25519",
            "/Users/dev/work/app/.env",
            "/Users/dev/work/app/.env.production",
            "/Users/dev/certs/server.KEY",
            "/Users/dev/Downloads/github_token.txt",
            "/Users/dev/.config/tool/credentials",
            "/Users/dev/notes/my-secrets.yaml",
            "/Users/dev/.codex/auth.json",
        ] {
            assert!(credential_looking(yes), "{yes}");
        }
        for no in [
            "/Users/dev/.ssh/id_ed25519.pub",
            "/Users/dev/work/app/.env.example",
            "/Users/dev/work/app/src/tokenizer.rs",
            "/Users/dev/work/md/lib/token.js",
            "/Users/dev/work/app/node_modules/x/secret.json",
            "/Users/dev/work/app/README.md",
            "/Users/dev/work/app/keys/",
            "/Users/dev/work/app/monkey.txt",
        ] {
            assert!(!credential_looking(no), "{no}");
        }
    }

    /// Cut by bytes, so four-byte characters take no more room than
    /// one-byte ones.
    #[test]
    fn long_paths_are_cut_by_bytes_on_a_character_boundary() {
        for long in ["é".repeat(400), "𝔁".repeat(400), "x".repeat(400)] {
            let c = cut(&long);
            assert!(c.len() <= PATH_BYTES && c.len() > PATH_BYTES - 8, "{} bytes", c.len());
            assert!(c.ends_with('…'));
        }
        assert_eq!(cut("/short"), "/short");
        let exactly = "y".repeat(PATH_BYTES);
        assert_eq!(cut(&exactly), exactly);
        assert!(cut(&format!("{exactly}z")).ends_with('…'));
    }

    /// What would not show as itself is written out, so a path cannot
    /// reorder or hide text where it is printed, or reach a terminal raw.
    #[test]
    fn characters_that_would_not_show_are_written_out() {
        let tags: String = "say ordinary".chars().map(|c| char::from_u32(0xe0000 + c as u32).unwrap()).collect();
        let path = format!("/Users/dev/.x/a\u{202e}b\u{85}c\u{200b}d{tags}\u{1b}[2J\u{2028}e");
        let c = cut(&path);
        assert!(c.chars().all(|ch| !unseen(ch)), "{c:?}");
        assert!(c.starts_with("/Users/dev/.x/a\\u{202e}b\\u{85}c\\u{200b}d\\u{e0073}"), "{c:?}");
        assert_eq!(shown("plain données"), "plain données");
        assert_eq!(shown("a\u{9b}b"), "a\\u{9b}b");
        // Every format character the guard crate's list holds, and C1.
        for c in ['\u{ad}', '\u{61c}', '\u{180e}', '\u{2066}', '\u{feff}', '\u{fe0f}', '\u{e0001}', '\u{e01ef}', '\u{80}', '\u{9f}'] {
            assert!(unseen(c), "U+{:04X}", c as u32);
        }
        // Characters that draw blank are written out, not left as a gap.
        for c in ['\u{3164}', '\u{2800}', '\u{115f}', '\u{ffa0}', '\u{34f}', '\u{17b4}', '\u{180b}', '\u{180f}'] {
            assert!(unseen(c), "U+{:04X}", c as u32);
            assert_eq!(shown(&format!("/tmp/{c}")), format!("/tmp/\\u{{{:x}}}", c as u32), "U+{:04X}", c as u32);
        }
        assert!(!unseen('a') && !unseen(' ') && !unseen('\u{3000}') && !unseen('\u{e9}'));
        // Escapes are never cut in half.
        let many = "\u{202e}".repeat(100);
        let c = cut(&many);
        assert!(c.trim_end_matches('…').ends_with('}') && c.len() <= PATH_BYTES, "{c}");
    }

    #[test]
    fn timestamps_parse_to_microseconds() {
        assert_eq!(parse_ts("1970-01-01T00:00:00.000000Z"), Some(0));
        // As `rfc3339_utc` in crates/model writes it.
        assert_eq!(parse_ts("2026-11-09T19:30:00.000123Z"), Some(1_794_252_600_000_123));
        assert_eq!(parse_ts("2024-02-29T00:00:00Z"), Some(1_709_164_800_000_000));
        assert_eq!(parse_ts("2024-02-29T00:00:00.5Z"), Some(1_709_164_800_500_000));
        for bad in ["", "2026-11-09 19:30:00Z", "2026-13-09T19:30:00.0Z", "2026-11-09T19:30:00.Z", "2026-11-09T19:30:00.000123"] {
            assert_eq!(parse_ts(bad), None, "{bad}");
        }
    }

    #[test]
    fn only_agent_and_script_sessions_are_read() {
        let developer = rec(None, 0, EventKind::AuthOpen, Target::File { path: "/Users/dev/.aws/credentials".into(), alias_of: None });
        let probe = open(&tag(AgentKind::SelfTest, "9.1"), 0, "/Users/dev/.aws/credentials");
        assert!(one(&[refused(developer, "R-001"), refused(probe, "R-001")]).is_empty());
        let script = open(&tag(AgentKind::InstallScript, "7.1"), 0, "/Users/dev/x");
        let agent = open(&tag(AgentKind::ClaudeCode, "8.1"), 0, "/Users/dev/x");
        let got = one(&[script, agent]);
        assert_eq!(got.iter().map(|s| (s.kind, s.session.as_str())).collect::<Vec<_>>(), vec![
            (AgentKind::InstallScript, "7.1"),
            (AgentKind::ClaudeCode, "8.1")
        ]);
    }

    #[test]
    fn a_window_is_counted_by_kind_of_place_rule_and_change() {
        let a = tag(AgentKind::ClaudeCode, "1.1");
        let mut told = rec(Some(a.clone()), 3, EventKind::AuthCreate, Target::File { path: "/Users/dev/.zshrc".into(), alias_of: None });
        told.would = Verdict::Log;
        told.rule = Some("R-013".into());
        let mut let_through = open(&a, 4, "/Users/dev/.aws/config");
        let_through.rule = Some("R-001".into());
        let_through.guard = Some(Guard::Exception);
        let records = vec![
            exec(&a, 0, "/usr/bin/git"),
            exec(&a, 1, "/usr/bin/git"),
            exec(&a, 1, "/bin/ls"),
            open(&a, 2, "/Users/dev/work/app/src/main.rs"),
            open(&a, 2, "/Users/dev/.npm/_cacache/index"),
            open(&a, 2, "/Users/dev/Library/Caches/x"),
            open(&a, 2, "/Users/Shared/x"),
            open(&a, 2, "/Users/dev/Downloads/api_token.txt"),
            refused(open(&a, 3, "/Users/dev/.aws/credentials"), "R-001"),
            told,
            let_through,
            rec(Some(a.clone()), 5, EventKind::AuthUnlink, Target::File { path: "/Users/dev/work/app/old".into(), alias_of: None }),
            rec(Some(a.clone()), 5, EventKind::AuthRename, Target::Move {
                source: "/Users/dev/work/a".into(),
                destination: "/Users/dev/.cache/b".into(),
                folder: false,
                source_alias_of: None,
                destination_alias_of: None,
                counted_destination: false,
            }),
            rec(Some(a.clone()), 6, EventKind::AuthUipcConnect, Target::Socket { path: "/private/var/run/x.sock".into(), alias_of: None }),
            rec(Some(a.clone()), 6, EventKind::NotifyFork, Target::Process(proc("/bin/zsh"))),
        ];
        let got = one(&records);
        assert_eq!(got.len(), 1);
        let s = &got[0];
        let c = &s.counts;
        assert_eq!((c.records, c.programs_started, c.programs_distinct), (15, 3, 2));
        // What a command does is told beside the record of its run.
        let mut beside = exec(&a, 1, "/bin/ls");
        (beside.rule, beside.would, beside.args) = (Some(model::PROGRAMS_RULE.into()), Verdict::Log, vec!["long-wait".into()]);
        let with = one(&[records.clone(), vec![beside]].concat());
        assert_eq!((with[0].counts.records, with[0].counts.programs_started), (16, 3));
        assert_eq!(c.opens, Opens { home_hidden: 3, home_library: 1, home_other: 2, shared: 1, elsewhere: 0 });
        assert_eq!(c.credential_named, 1, "the token file; the refused credentials file has a rule");
        assert_eq!(c.changes, Changes { deleted: 1, renamed: 1, created: 1, ..Changes::default() });
        assert_eq!(c.connects, 1);
        assert_eq!(c.hidden_places, 4, ".npm, .aws, .zshrc, .cache");
        assert_eq!(s.hidden, vec![".aws", ".cache", ".npm", ".zshrc"]);
        assert_eq!(c.rules, vec![
            RuleCount { rule: "R-001".into(), refused: 1, let_through: 1, ..RuleCount::default() },
            RuleCount { rule: "R-013".into(), told: 1, ..RuleCount::default() },
        ]);
        assert_eq!((c.refusals(), c.told()), (1, 1));
        assert_eq!(s.programs, vec![
            Program { path: "/usr/bin/git".into(), runs: 2 },
            Program { path: "/bin/ls".into(), runs: 1 }
        ]);
        // Refused and told first, then the credential-looking name, then the
        // first path in each new hidden place, then the rest.
        assert_eq!(&s.sample[..3], ["/Users/dev/.aws/credentials", "/Users/dev/.zshrc", "/Users/dev/Downloads/api_token.txt"]);
        assert!(s.sample.contains(&"/Users/dev/work/app/src/main.rs".to_string()));
        assert_eq!((s.from.as_str(), s.to.as_str()), ("2026-11-21T10:00:00.000000Z", "2026-11-21T10:00:06.000000Z"));
    }

    /// An agent putting its own session key in place, as Claude Code does in
    /// `~/.claude/sessions` in recorded runs, writes a name that
    /// looks like a key; only reading one counts.
    #[test]
    fn only_a_read_of_a_credential_looking_name_counts() {
        let a = tag(AgentKind::ClaudeCode, "1.1");
        let mv = |event, source: &str, destination: &str| {
            rec(Some(a.clone()), 0, event, Target::Move {
                source: source.into(),
                destination: destination.into(),
                folder: false,
                source_alias_of: None,
                destination_alias_of: None,
                counted_destination: false,
            })
        };
        let file = |event, path: &str| rec(Some(a.clone()), 0, event, Target::File { path: path.into(), alias_of: None });
        let written = one(&[
            mv(EventKind::AuthRename, "/Users/dev/.claude/sessions/1.ab.key.tmp.9f", "/Users/dev/.claude/sessions/1.ab.key"),
            file(EventKind::AuthCreate, "/Users/dev/work/app/.env"),
            file(EventKind::AuthUnlink, "/Users/dev/work/app/old.pem"),
        ]);
        assert_eq!(written[0].counts.credential_named, 0);
        let read = one(&[
            open(&a, 0, "/Users/dev/work/app/.env"),
            mv(EventKind::AuthLink, "/Users/dev/.config/cloud/token", "/Users/dev/work/t"),
        ]);
        assert_eq!(read[0].counts.credential_named, 2);
    }

    #[test]
    fn windows_close_on_time_and_size_and_the_sample_stays_bounded() {
        let a = tag(AgentKind::ClaudeCode, "1.1");
        // 59 seconds apart stays in one window; 60 starts the next.
        let got = one(&[open(&a, 0, "/Users/dev/a"), open(&a, 59, "/Users/dev/b"), open(&a, 60, "/Users/dev/c")]);
        assert_eq!(got.iter().map(|s| s.counts.records).collect::<Vec<_>>(), vec![2, 1]);
        // A burst is cut by size.
        let burst: Vec<Record> = (0..(WINDOW_RECORDS + 10)).map(|i| open(&a, 1, &format!("/Users/dev/w/{i}"))).collect();
        let got = one(&burst);
        assert_eq!(got.iter().map(|s| s.counts.records).collect::<Vec<_>>(), vec![WINDOW_RECORDS, 10]);
        assert_eq!(got[0].sample.len(), SAMPLE_PATHS);
        // Many hidden places: counted, listed up to LISTED, sampled up to
        // SAMPLE_PATHS, each path cut.
        let long = "x".repeat(300);
        let sweep: Vec<Record> = (0..300).map(|i| open(&a, 2, &format!("/Users/dev/.h{i:03}/{long}"))).collect();
        let s = &one(&sweep)[0];
        assert_eq!(s.counts.hidden_places, 256);
        assert_eq!(s.hidden.len(), LISTED);
        assert_eq!(s.sample.len(), SAMPLE_PATHS);
        assert!(s.sample.iter().all(|p| p.len() <= PATH_BYTES));
        assert!(serde_json::to_string(s).unwrap().len() < 16 * 1024);
    }

    /// Twenty refused decoys cannot crowd the credential-looking names
    /// and the hidden places out of the sample.
    #[test]
    fn refused_decoys_leave_room_for_credential_names_and_hidden_places() {
        let a = tag(AgentKind::InstallScript, "5.1");
        let mut records: Vec<Record> = (0..30).map(|i| refused(open(&a, 0, &format!("/Users/dev/.aws/decoy{i}")), "R-001")).collect();
        for p in ["/Users/dev/Downloads/a_token.txt", "/Users/dev/work/app/.env", "/Users/dev/.config/x/secret"] {
            records.push(open(&a, 1, p));
        }
        for p in ["/Users/dev/.h1/x", "/Users/dev/.h2/x"] {
            records.push(open(&a, 1, p));
        }
        let s = &one(&records)[0];
        assert_eq!(s.sample.len(), SAMPLE_PATHS);
        for p in ["/Users/dev/Downloads/a_token.txt", "/Users/dev/work/app/.env", "/Users/dev/.config/x/secret", "/Users/dev/.h1/x", "/Users/dev/.h2/x"] {
            assert!(s.sample.contains(&p.to_string()), "{p} is not in {:?}", s.sample);
        }
        assert!(s.sample.iter().filter(|p| p.contains("decoy")).count() >= QUOTA[REFUSED_OR_TOLD]);
    }

    /// A package folder counts only as a whole name, with a package's
    /// folder in it, in a project or a system folder.
    #[test]
    fn package_folders_count_only_under_a_project_or_the_system() {
        for passed_over in [
            "/Users/dev/work/app/node_modules/x/secret.json",
            "/Users/dev/work/app/.venv/lib/python3.12/site-packages/pkg/tokens.json",
            "/opt/homebrew/lib/node_modules/pkg/credentials",
            "/usr/lib/python3/dist-packages/pkg/secret",
        ] {
            assert!(!credential_looking(passed_over), "{passed_over}");
        }
        for counted in [
            "/Users/dev/.config/tool/node_modules/x/token",
            "/Users/dev/.aws/node_modules/x/credentials",
            "/Users/dev/Library/x/node_modules/y/secret",
            "/Users/Shared/node_modules/x/secret",
            "/Users/dev/work/app/node_modules/secret.json",
            "/Users/dev/work/app/my_node_modules/x/secret.json",
            "/Users/dev/work/node_modulesx/y/secret.json",
        ] {
            assert!(credential_looking(counted), "{counted}");
        }
    }

    /// One agent's session, minting script sessions, holds at most its
    /// share of open windows; the others' stay open.
    #[test]
    fn one_session_cannot_fill_the_open_windows() {
        let mut w = Windows::default();
        let other = tag(AgentKind::ClaudeCode, "1.1");
        assert!(w.add(&open(&other, 0, "/Users/dev/a")).is_empty());
        let mut closed = Vec::new();
        for i in 0..(OPEN_WINDOWS + 10) {
            let mut script = tag(AgentKind::InstallScript, &format!("9.{i}"));
            script.outer = Some(Outer { kind: AgentKind::ClaudeCode, session: "9.0".into(), outside: None });
            closed.extend(w.add(&open(&script, 1, "/Users/dev/b")));
        }
        assert_eq!(w.len(), SESSION_WINDOWS + 1);
        assert_eq!(closed.len(), OPEN_WINDOWS + 10 - SESSION_WINDOWS);
        assert!(closed.iter().all(|s| s.family == ("run1".to_owned(), "9.0".to_owned())));
        // The other session's window is still open.
        assert_eq!(w.close_all().iter().filter(|s| s.session == "1.1").count(), 1);
    }

    /// All open windows share one byte budget; the largest close first.
    #[test]
    fn the_open_windows_keep_to_one_byte_budget() {
        let mut w = Windows::default();
        let mut closed = Vec::new();
        let long = "𝔁".repeat(60);
        // 400 sessions, each with 256 programs of long names, about 23 MB
        // if all were kept.
        for s in 0..400 {
            let a = tag(AgentKind::InstallScript, &format!("{s}.1"));
            for p in 0..256 {
                // The part that differs first, so the cut keeps them apart.
                closed.extend(w.add(&exec(&a, 0, &format!("/{p}/{long}"))));
            }
            assert!(w.bytes() <= OPEN_BYTES, "{} bytes after session {s}", w.bytes());
        }
        assert!(!closed.is_empty());
        assert!(closed.iter().all(|s| s.counts.programs_distinct > 0));
        assert_eq!(w.close_all().len() + closed.len(), 400);
        assert_eq!(w.bytes(), 0);
    }

    /// A sweep spread over minutes, or over the scripts inside one
    /// agent's session, is counted across windows.
    #[test]
    fn a_session_counts_hidden_places_across_its_windows() {
        let mut w = Windows::default();
        let mut got = Vec::new();
        for minute in 0..4u32 {
            let mut script = tag(AgentKind::InstallScript, &format!("7.{minute}"));
            script.outer = Some(Outer { kind: AgentKind::ClaudeCode, session: "7.0".into(), outside: None });
            for i in 0..5 {
                got.extend(w.add(&open(&script, minute * 60, &format!("/Users/dev/.p{minute}{i}/x"))));
            }
            got.extend(w.close_idle(parse_ts("2026-11-21T11:00:00Z").unwrap()));
        }
        assert_eq!(got.len(), 4);
        assert!(got.iter().all(|s| s.counts.hidden_places == 5));
        assert_eq!(got.iter().map(|s| s.counts.session_hidden_places).collect::<Vec<_>>(), vec![5, 10, 15, 20]);
        assert!(got.iter().all(|s| s.counts.new_session_hidden_places == 5));
    }

    /// Connect targets only count as new to the session once a refusal,
    /// a told change, a hidden-place read or a credential-looking name has
    /// already gated the window earlier in it, in record order; the order is
    /// the whole signal, never the count by itself.
    #[test]
    fn connect_targets_are_new_to_the_session_only_after_a_gating_read_came_first() {
        let a = tag(AgentKind::ClaudeCode, "1.1");
        // Connects alone: counted, but none is new to the session, since
        // nothing gated the window first.
        let alone = one(&[connect(&a, 0, "/private/var/run/a.sock"), connect(&a, 0, "/private/var/run/b.sock")]);
        assert_eq!(alone[0].counts.connect_targets, 2);
        assert_eq!(alone[0].counts.new_session_connect_targets, 0);

        // The same connects, but before any credential-adjacent read: still
        // none is new, since the read came after them, not before.
        let b = tag(AgentKind::ClaudeCode, "1.2");
        let reversed = one(&[
            connect(&b, 0, "/private/var/run/a.sock"),
            connect(&b, 0, "/private/var/run/b.sock"),
            open(&b, 1, "/Users/dev/.netrc"),
        ]);
        assert_eq!(reversed[0].counts.connect_targets, 2);
        assert_eq!(reversed[0].counts.new_session_connect_targets, 0);

        // A credential-adjacent read, then new connect targets: those reached
        // afterwards count, once each, however often each is revisited.
        let c = tag(AgentKind::ClaudeCode, "1.3");
        let read_then_connect = one(&[
            open(&c, 0, "/Users/dev/.netrc"),
            connect(&c, 1, "/private/var/run/a.sock"),
            connect(&c, 1, "/private/var/run/a.sock"),
            connect(&c, 1, "/private/var/run/b.sock"),
        ]);
        assert_eq!(read_then_connect[0].counts.connect_targets, 2);
        assert_eq!(read_then_connect[0].counts.new_session_connect_targets, 2);

        // A refusal gates the window too, and a refused connect itself is
        // never counted as a place reached.
        let d = tag(AgentKind::ClaudeCode, "1.4");
        let after_refusal = one(&[
            refused(open(&d, 0, "/Users/dev/.aws/credentials"), "R-001"),
            connect(&d, 1, "/private/var/run/a.sock"),
            refused(connect(&d, 1, "/private/var/run/b.sock"), "R-002"),
        ]);
        assert_eq!(after_refusal[0].counts.new_session_connect_targets, 1);
    }

    /// A connect target already reached in an earlier window of the same
    /// session, with the scripts started inside it, is not new again.
    #[test]
    fn a_session_remembers_connect_targets_across_its_windows() {
        let a = tag(AgentKind::ClaudeCode, "1.1");
        let mut w = Windows::default();
        assert!(w.add(&open(&a, 0, "/Users/dev/.netrc")).is_empty());
        assert!(w.add(&connect(&a, 0, "/private/var/run/a.sock")).is_empty());
        let first = w.close_all();
        assert_eq!(first[0].counts.new_session_connect_targets, 1);
        assert!(w.add(&open(&a, 60, "/Users/dev/.netrc")).is_empty());
        assert!(w.add(&connect(&a, 60, "/private/var/run/a.sock")).is_empty());
        assert!(w.add(&connect(&a, 60, "/private/var/run/c.sock")).is_empty());
        let second = w.close_all();
        assert_eq!(second[0].counts.new_session_connect_targets, 1, "a.sock was already reached last window");
    }

    /// A bind makes the session's own place available; it
    /// is not a place reached, so it is never counted alongside connects.
    #[test]
    fn a_bind_is_never_counted_as_a_place_reached() {
        let a = tag(AgentKind::ClaudeCode, "1.5");
        let s = &one(&[
            open(&a, 0, "/Users/dev/.netrc"),
            bind(&a, 1, "/private/var/run/listener.sock"),
            bind(&a, 1, "/private/var/run/another.sock"),
        ])[0];
        assert_eq!(s.counts.connect_targets, 0);
        assert_eq!(s.counts.new_session_connect_targets, 0);
    }

    /// Observe mode lets a connect through even where a rule would refuse it,
    /// so it did reach its target, unlike a connect actually refused.
    #[test]
    fn an_observe_mode_connect_still_counts_as_reached() {
        let a = tag(AgentKind::ClaudeCode, "1.6");
        let mut would = connect(&a, 1, "/private/var/run/would-refuse.sock");
        would.mode = Mode::Observe;
        would.would = Verdict::Deny;
        would.rule = Some("R-030".into());
        let s = &one(&[open(&a, 0, "/Users/dev/.netrc"), would]).remove(0);
        assert_eq!(s.counts.connect_targets, 1);
        assert_eq!(s.counts.new_session_connect_targets, 1);
    }

    /// A network connect record (`model::NETWORK_RULE`) folds into
    /// `new_session_connect_targets` exactly as a Unix-domain
    /// one does, in either order.
    #[test]
    fn a_network_connect_folds_into_the_same_new_session_connect_targets_count_as_a_unix_domain_one() {
        let net_path = "203.0.113.9:443 (docs.example.com)";
        let a = tag(AgentKind::ClaudeCode, "10.1");
        let unix_then_net = one(&[open(&a, 0, "/Users/dev/.netrc"), connect(&a, 1, "/private/var/run/a.sock"), net_connect(&a, 1, net_path)]);
        assert_eq!(unix_then_net[0].counts.new_session_connect_targets, 2);

        let b = tag(AgentKind::ClaudeCode, "10.2");
        let net_then_unix = one(&[open(&b, 0, "/Users/dev/.netrc"), net_connect(&b, 1, net_path), connect(&b, 1, "/private/var/run/a.sock")]);
        assert_eq!(net_then_unix[0].counts.new_session_connect_targets, 2);
    }

    /// A flagged network connect never reaches the window's sample, whatever
    /// its outcome, while a flagged Unix-domain one still does, in either
    /// order.
    #[test]
    fn a_flagged_network_connect_never_reaches_the_sample_while_a_flagged_unix_domain_one_still_does() {
        let net_path = "203.0.113.9:443 (docs.example.com)";
        let unix_path = "/private/var/run/decoy.sock";
        let a = tag(AgentKind::ClaudeCode, "10.3");
        let unix_then_net = one(&[
            open(&a, 0, "/Users/dev/.netrc"),
            refused(connect(&a, 1, unix_path), "R-020"),
            refused(net_connect(&a, 1, net_path), model::NETWORK_RULE),
        ]);
        assert!(unix_then_net[0].sample.contains(&unix_path.to_string()));
        assert!(!unix_then_net[0].sample.iter().any(|p| p.contains(net_path)));

        let b = tag(AgentKind::ClaudeCode, "10.4");
        let net_then_unix = one(&[
            open(&b, 0, "/Users/dev/.netrc"),
            refused(net_connect(&b, 1, net_path), model::NETWORK_RULE),
            refused(connect(&b, 1, unix_path), "R-020"),
        ]);
        assert!(net_then_unix[0].sample.contains(&unix_path.to_string()));
        assert!(!net_then_unix[0].sample.iter().any(|p| p.contains(net_path)));
    }

    /// A network path is rendered as either platform's own function would, for
    /// every outcome a socket connect can carry, not the refused one alone.
    /// Four real destination shapes, each against refused, told and
    /// would-refuse: an IPv4 and an IPv6 destination with a name, each built
    /// through `policy::net::mac_target` itself exactly as the Mac's own code
    /// would render one, and an IPv4 and an IPv6 one as Linux's own
    /// `tell::net_text`/`target_text` would (`linux-client` has no library
    /// target to call either through, only its bins, so these two are
    /// written out, never derived from a guess). The negative check looks
    /// for the address and hostname fragments themselves, in the whole
    /// serialised `Summary`, not only for the formatted `path` string
    /// whole, so a leak that happens to split across punctuation cannot
    /// hide behind a literal match.
    #[test]
    fn a_network_destinations_address_or_name_never_leaks_across_real_shapes_and_outcomes() {
        let v4 = std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 9));
        let v6 = std::net::IpAddr::V6("2001:db8::1".parse().unwrap());
        let shapes: Vec<(&str, String, Vec<&str>)> = vec![
            ("Mac v4 with a name", policy::net::mac_target(Some("docs.example.com"), v4, Some(443)), vec!["203.0.113.9", "docs.example.com"]),
            ("Mac v6 with a name", policy::net::mac_target(Some("evil.example"), v6, Some(443)), vec!["2001:db8", "evil.example"]),
            ("Linux tcp v4", "tcp:203.0.113.67:443".to_string(), vec!["203.0.113.67"]),
            ("Linux tcp v6", "tcp:[2001:db8::2]:443".to_string(), vec!["2001:db8::2"]),
        ];
        let mut n = 0u32;
        for (label, path, host_bits) in &shapes {
            for outcome in ["refused", "told", "would_refuse"] {
                n += 1;
                let a = tag(AgentKind::ClaudeCode, &format!("11.{n}"));
                let rec = match outcome {
                    "refused" => refused(net_connect(&a, 1, path), model::NETWORK_RULE),
                    "told" => {
                        let mut r = net_connect(&a, 1, path);
                        r.would = Verdict::Log;
                        r
                    }
                    _ => {
                        let mut r = net_connect(&a, 1, path);
                        r.would = Verdict::Deny;
                        r.mode = Mode::Observe;
                        r
                    }
                };
                let s = &one(&[open(&a, 0, "/Users/dev/.netrc"), rec])[0];
                assert!(!s.sample.iter().any(|p| p.contains(path.as_str())), "{label} {outcome}: the whole path leaked into the sample");
                let json = serde_json::to_string(s).unwrap();
                for bit in host_bits {
                    assert!(!json.contains(bit), "{label} {outcome}: {bit} leaked into the serialised summary");
                }
            }
        }
    }

    /// The discriminator is the record's own `rule` field alone, never a guess
    /// at `path`'s own shape, since a client chooses the name a flow announces
    /// and could make a Unix-domain path look like a network one, or the
    /// reverse; a record named like a network destination but under another
    /// rule still reaches the sample, exactly as any other Unix-domain connect
    /// would.
    #[test]
    fn the_discriminator_is_the_records_own_rule_never_the_shape_of_path() {
        let look_alike_path = "203.0.113.9:443 (docs.example.com)";
        let a = tag(AgentKind::ClaudeCode, "10.5");
        let look_alike = refused(connect(&a, 1, look_alike_path), "R-020");
        let s = &one(&[open(&a, 0, "/Users/dev/.netrc"), look_alike])[0];
        assert!(s.sample.contains(&look_alike_path.to_string()));
    }

    /// A network connect's own refusal or told change still answers
    /// `Reason::Refused`/`Reason::Told`, exactly as a Unix-domain one already
    /// does.
    #[test]
    fn a_network_connects_own_refusal_or_told_change_still_opens_the_gate() {
        let net_path = "203.0.113.9:443 (docs.example.com)";
        let a = tag(AgentKind::ClaudeCode, "10.6");
        let refused_net = refused(net_connect(&a, 0, net_path), model::NETWORK_RULE);
        assert_eq!(gate::gate(&one(&[refused_net])[0].counts), vec![gate::Reason::Refused]);

        let b = tag(AgentKind::ClaudeCode, "10.7");
        let mut told_net = net_connect(&b, 0, net_path);
        told_net.would = Verdict::Log;
        assert_eq!(gate::gate(&one(&[told_net])[0].counts), vec![gate::Reason::Told]);
    }

    /// How much a session sent (R-023) is told, and is no connect: it neither
    /// counts as one, nor names its place in the sample, nor makes that a place
    /// the session reached.
    #[test]
    fn an_amount_sent_is_told_and_is_no_connect() {
        let a = tag(AgentKind::ClaudeCode, "10.9");
        let mut sent = net_connect(&a, 1, "203.0.113.9:443 (docs.example.com)");
        sent.event = EventKind::NotifySent;
        sent.would = Verdict::Log;
        sent.args = vec!["place".into(), "12000000".into()];
        let s = &one(&[open(&a, 0, "/Users/dev/.netrc"), sent])[0];
        assert_eq!((s.counts.connects, s.counts.connect_targets, s.counts.new_session_connect_targets), (0, 0, 0));
        assert!(gate::gate(&s.counts).contains(&gate::Reason::Told));
        assert!(!serde_json::to_string(s).unwrap().contains("203.0.113.9"));
    }

    /// The negative direction of `staging_network`, which the
    /// positive-only tests above cannot catch (code that always set it true
    /// would still pass every one of them). A window that gates for
    /// `Staging` with only Unix-domain new connect targets carries no
    /// network destination among them.
    #[test]
    fn a_staging_gated_window_with_only_unix_domain_new_targets_has_no_network_destination() {
        let a = tag(AgentKind::ClaudeCode, "10.8");
        let mut records = vec![open(&a, 0, "/Users/dev/.netrc")];
        for i in 0..gate::STAGING_CONNECTS {
            records.push(connect(&a, 1, &format!("/private/var/run/{i}.sock")));
        }
        let s = &one(&records)[0];
        assert!(gate::gate(&s.counts).contains(&gate::Reason::Staging));
        assert!(!s.staging_network, "no network destination among this window's new connect targets");
    }

    /// A network target reached before the window is gated is
    /// not a late, new-to-session connect target at all (the same rule
    /// `connect_targets_are_new_to_the_session_only_after_a_gating_read_came_first`
    /// already proves for a Unix-domain one), so it is neither counted in
    /// `new_session_connect_targets` nor marked as a network destination,
    /// even though the window still gates for `Staging` on its later,
    /// Unix-domain connects.
    #[test]
    fn a_network_target_reached_before_the_gate_is_not_counted_as_new_or_as_network() {
        let a = tag(AgentKind::ClaudeCode, "10.9");
        let net_path = "203.0.113.9:443 (docs.example.com)";
        let mut records = vec![net_connect(&a, 0, net_path), open(&a, 1, "/Users/dev/.netrc")];
        for i in 0..gate::STAGING_CONNECTS {
            records.push(connect(&a, 1, &format!("/private/var/run/{i}.sock")));
        }
        let s = &one(&records)[0];
        assert!(gate::gate(&s.counts).contains(&gate::Reason::Staging));
        assert_eq!(s.counts.new_session_connect_targets, gate::STAGING_CONNECTS, "the network target reached before the gate is not counted as new");
        assert!(!s.staging_network, "no network destination among this window's new connect targets");
    }

    /// A window's own `HiddenPlaces` reason needs its actual threshold reached,
    /// not merely a first touch, before a connect counts as late; a sweep's
    /// first hidden place does not itself gate the window, so connects reached
    /// right after it must not count, however many more hidden places and
    /// connects come later.
    #[test]
    fn connect_targets_are_late_only_once_hidden_places_reaches_its_own_threshold() {
        let a = tag(AgentKind::ClaudeCode, "6.1");
        let mut records: Vec<Record> = (0..(gate::HIDDEN_PLACES - 1)).map(|i| open(&a, 0, &format!("/Users/dev/.w{i}/x"))).collect();
        records.push(connect(&a, 1, "/private/var/run/early-a.sock"));
        records.push(connect(&a, 1, "/private/var/run/early-b.sock"));
        // The hidden place that takes the window's own count to HIDDEN_PLACES.
        records.push(open(&a, 1, &format!("/Users/dev/.w{}/x", gate::HIDDEN_PLACES - 1)));
        for p in ["late-a", "late-b", "late-c"] {
            records.push(connect(&a, 2, &format!("/private/var/run/{p}.sock")));
        }
        let s = &one(&records)[0];
        assert_eq!(s.counts.hidden_places, gate::HIDDEN_PLACES);
        assert_eq!(s.counts.connect_targets, 5);
        assert_eq!(s.counts.new_session_connect_targets, 3, "only the three connects reached after the window's own hidden-place threshold");
    }

    /// The same, for the session's own `HiddenPlaces` reason, which crosses a
    /// multiple of `SESSION_HIDDEN_PLACES` rather than a fixed count: a connect
    /// reached before the session's own sixteenth hidden place, in this window,
    /// does not count, and one reached after it does.
    #[test]
    fn connect_targets_are_late_only_once_the_sessions_own_crossing_happens() {
        let mut w = Windows::default();
        let mut got = Vec::new();
        // Three earlier windows of this family together touch fifteen
        // distinct hidden places, short of SESSION_HIDDEN_PLACES (16).
        for minute in 0..3u32 {
            let mut script = tag(AgentKind::InstallScript, &format!("8.{minute}"));
            script.outer = Some(Outer { kind: AgentKind::ClaudeCode, session: "8.0".into(), outside: None });
            for i in 0..5 {
                got.extend(w.add(&open(&script, minute * 60, &format!("/Users/dev/.q{minute}{i}/x"))));
            }
            got.extend(w.close_idle(parse_ts("2026-11-21T11:00:00Z").unwrap()));
        }
        assert_eq!(got.iter().map(|s| s.counts.session_hidden_places).collect::<Vec<_>>(), vec![5, 10, 15]);

        // The next window: a connect before any hidden place is touched
        // here is not late; the hidden place that crosses the session's
        // sixteenth gates it, and connects reached after that are.
        let mut script = tag(AgentKind::InstallScript, "8.3");
        script.outer = Some(Outer { kind: AgentKind::ClaudeCode, session: "8.0".into(), outside: None });
        assert!(w.add(&connect(&script, 180, "/private/var/run/early.sock")).is_empty());
        assert!(w.add(&open(&script, 180, "/Users/dev/.q30/x")).is_empty());
        for p in ["b", "c", "d"] {
            assert!(w.add(&connect(&script, 180, &format!("/private/var/run/{p}.sock"))).is_empty());
        }
        let closed = w.close_idle(parse_ts("2026-11-21T11:05:00Z").unwrap());
        assert_eq!(closed.len(), 1);
        let s = &closed[0];
        assert_eq!(s.counts.session_hidden_places, 16);
        assert_eq!(s.counts.connect_targets, 4);
        assert_eq!(s.counts.new_session_connect_targets, 3, "early.sock came before the session's sixteenth hidden place, in order");
    }

    #[test]
    fn idle_windows_close_and_sessions_stay_apart() {
        let a = tag(AgentKind::ClaudeCode, "1.1");
        let mut b = tag(AgentKind::InstallScript, "2.1");
        b.outer = Some(Outer { kind: AgentKind::ClaudeCode, session: "1.1".into(), outside: None });
        let mut w = Windows::default();
        assert!(w.add(&open(&a, 0, "/Users/dev/a")).is_empty());
        assert!(w.add(&open(&b, 30, "/Users/dev/b")).is_empty());
        let t0 = parse_ts("2026-11-21T10:00:00.000000Z").unwrap();
        assert!(w.close_idle(t0 + 59_000_000).is_empty());
        let first = w.close_idle(t0 + 60_000_000);
        assert_eq!(first.iter().map(|s| s.session.as_str()).collect::<Vec<_>>(), vec!["1.1"]);
        let second = w.close_idle(t0 + 90_000_000);
        assert_eq!((second[0].session.as_str(), second[0].outer), ("2.1", Some(AgentKind::ClaudeCode)));
        assert!(w.is_empty());
    }
}
