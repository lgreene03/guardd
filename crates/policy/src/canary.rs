//! Decoy credentials, canaries (R-030): files Guard plants in a
//! developer's home that nothing legitimate reads, so that any
//! touch of one is told. A canary tells; it never refuses. A session's touch
//! of one no other rule protects is let through, so that the decoy stays
//! indistinguishable from a forgotten file, and told once per session; one
//! inside a folder a rule protects is refused by that rule, as anything
//! there is, and told under R-030 beside it. A touch outside every session
//! is told at most once per program and day, and a known reader's, named by
//! code identity and never by path, is recorded only.
//!
//! This module holds the rule, the register's types and their checked
//! reading, the pure decision for a touch with its notification limits, and
//! the planting plan: which canaries to plant where, and what each holds,
//! refusing every place a decoy may not go.

use model::{AgentTag, Verdict};
use serde::{Deserialize, Serialize};

use crate::{Bounded, Code, Credential, Decision, Identity, Protected, Tier};

pub const RULE: &str = "R-030";

/// A decoy credential, as a protected thing. Tier 1: R-030 refuses nothing,
/// so no exception has anything to uncover.
pub const DECOY: Protected = Protected {
    rule: RULE,
    what: "a decoy credential",
    credential: Credential::Decoy,
    tier: Tier::One,
};

/// The register's format.
pub const VERSION: u32 = 1;
/// The longest register read, in bytes.
pub const MAX_REGISTER: usize = 64 * 1024;
/// The most entries a register holds: the default set is seven.
pub const MAX_CANARIES: usize = 32;
/// The most contextual decoys (`service.is_some()`) a register holds at
/// once, apart from `MAX_CANARIES`: the fixed set's own room is never the
/// contextual share's to spend, so this is always well under
/// `MAX_CANARIES` minus the fixed set's own seven. A default for the
/// owner to change, not an engineering constant.
pub const MAX_CONTEXTUAL: usize = 8;
/// The most known readers a register names.
pub const MAX_READERS: usize = 64;

/// What a register entry is. The first four are decoys, watched; Guard's
/// own folder and its ignore files are planted beside them, so that they
/// are removed with them, and never watched, since an honest search reads
/// an ignore file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A forgotten copy of AWS's credentials file, beside the real one in
    /// `~/.aws`.
    Aws,
    /// A forgotten SSH private key in `~/.ssh`, with no public key beside it.
    SshKey,
    /// A `.env` in Guard's own folder under `~/.config`.
    Env,
    /// A JSON file of tokens in Guard's own folder.
    Token,
    /// Guard's own folder under `~/.config`, under an invented tool's name.
    Folder,
    /// An ignore file in that folder, `.gitignore` or `.ignore`, holding `*`,
    /// which keeps the default searches of ripgrep, fd and ugrep out.
    Ignore,
}

impl Kind {
    /// Whether a touch of this entry is a touch of a decoy.
    pub fn is_decoy(self) -> bool {
        matches!(self, Kind::Aws | Kind::SshKey | Kind::Env | Kind::Token)
    }

    /// Whether this entry is watched as a marker: an ignore
    /// file, whose read is recorded and never told, since every honest
    /// search that walks the folder reads it.
    pub fn is_marker(self) -> bool {
        self == Kind::Ignore
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Aws => "aws",
            Kind::SshKey => "ssh_key",
            Kind::Env => "env",
            Kind::Token => "token",
            Kind::Folder => "folder",
            Kind::Ignore => "ignore",
        }
    }

    /// What it is, in words.
    pub fn what(self) -> &'static str {
        match self {
            Kind::Aws => "a decoy AWS credentials file",
            Kind::SshKey => "a decoy SSH private key",
            Kind::Env => "a decoy .env file",
            Kind::Token => "a decoy token file",
            Kind::Folder => "Guard's decoy folder",
            Kind::Ignore => "an ignore file in Guard's decoy folder",
        }
    }
}

/// Where a register entry stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// In place as Guard planted it, as far as the register knows.
    Planted,
    /// A placeholder made, empty and mode 000, with its creation date set
    /// before guardd is confirmed watching it: the planting window (round
    /// 51, L-2(a)). Root writes this state once the placeholder exists and
    /// waits for guardd's own `loaded` fingerprint to confirm it is
    /// watching this exact register before the real contents are ever
    /// written; a pending entry is watched the same as a planted one, so a
    /// touch of the placeholder itself is still told, but with no digest
    /// (`Register::watched`), so nothing reads it for a secret value
    /// before it holds one.
    Pending,
    /// Removed by the developer, found changed or gone, or could not be
    /// checked or removed: left so.
    Removed,
    /// Taken away by `guard canaries off`, or never planted.
    Off,
}

/// One entry of the register. Never holds what the file holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Canary {
    /// 16 lower-case hex digits, drawn at planting.
    pub id: String,
    pub kind: Kind,
    pub path: String,
    /// The file's device and inode at planting.
    pub dev: u64,
    pub ino: u64,
    /// The SHA-256 of its contents at planting, 64 lower-case hex digits;
    /// none for the folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// Its size in bytes at planting: with its file, what an upgrade's
    /// look that reads nothing judges it by, never its times, which a
    /// session may change unseen.
    #[serde(default)]
    pub size: u64,
    pub mode: u32,
    /// Its modification time as set at planting, in seconds since the epoch.
    pub mtime: i64,
    /// Its creation time as set at planting, where it could be set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub birth: Option<i64>,
    pub state: State,
    /// The service this entry baits, for a contextual decoy; none for the
    /// fixed set, which is how the two are told apart for the budget
    /// below. A lower-case slug from the published catalogue, never a
    /// name invented at plant time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// When a session's own work last named `service` again, in seconds
    /// since the epoch: reconciliation's own bookkeeping of demand, read
    /// only by the budget's eviction below, never by anything a session's
    /// touch reaches. None for the fixed set, and for a contextual decoy
    /// not yet matched a second time since it was planted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_matched: Option<i64>,
}

/// The register: one root-only file in Guard's configuration
/// (`/Library/Application Support/Guard/canaries.json` on macOS), refused
/// to every session even to read (R-008), since it names every decoy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Register {
    pub version: u32,
    /// The developer the canaries were planted for, and their home.
    pub user: String,
    pub uid: u32,
    pub home: String,
    /// Whether canaries are on: off, every entry is off or removed.
    pub on: bool,
    #[serde(default)]
    pub canaries: Vec<Canary>,
    /// Programs whose touches are recorded and never told, by code
    /// identity: `platform:ID`, `team:TEAMID:ID` or `cdhash:HEX`.
    #[serde(default)]
    pub known_readers: Vec<String>,
}

/// A decoy as the daemon watches it: by its path and by its file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Watched {
    pub id: String,
    pub kind: Kind,
    pub path: String,
    pub dev: u64,
    pub ino: u64,
    /// The register's own digest of this decoy's contents at planting,
    /// `None` for the folder: what the check of a session's exec reads the file
    /// again against before trusting it for a secret value, since an edit in
    /// place keeps the device and inode unchanged and says nothing about what
    /// the file now holds (`es-client`'s `canaries::secret_values_of`).
    pub digest: Option<String>,
}

/// Whether `s` is `n` lower-case hex digits.
fn lower_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether `s` is a plausible catalogue slug for a contextual decoy's
/// service: one to 64 lower-case ASCII letters, digits or hyphens, neither
/// starting nor ending with a hyphen, so a service name is a single plain
/// token wherever it is shown, never something that could carry a path
/// separator or the register's own punctuation.
fn service_slug(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// Whether `path` is absolute and written plainly: no empty, `.` or `..`
/// component and no NUL, so that it names one place as written.
fn plain_path(path: &str) -> bool {
    path.strip_prefix('/')
        .is_some_and(|p| !p.is_empty() && p.split('/').all(|c| !c.is_empty() && c != "." && c != ".." && !c.contains('\0')))
}

impl Register {
    /// An empty register for `user`, off.
    pub fn new(user: &str, uid: u32, home: &str) -> Register {
        Register {
            version: VERSION,
            user: user.to_owned(),
            uid,
            home: home.to_owned(),
            on: false,
            canaries: Vec::new(),
            known_readers: Vec::new(),
        }
    }

    /// Read a register, refusing anything not as Guard writes it: another
    /// version, an unknown field, a path outside the home or not written
    /// plainly, an identifier, digest or path given twice, a decoy with no
    /// digest, too many entries or readers, and a reader that is no code
    /// identity. The homes are the host's.
    pub fn parse(text: &str) -> Result<Register, String> {
        if text.len() > MAX_REGISTER {
            return Err(format!("the register is over {MAX_REGISTER} bytes"));
        }
        let r: Register = serde_json::from_str(text).map_err(|e| format!("not a register: {e}"))?;
        if r.version != VERSION {
            return Err(format!("register version {} is not {VERSION}", r.version));
        }
        if r.user.is_empty() || r.user.len() > 255 || r.user.contains(['/', '\0', ':']) {
            return Err(format!("{:?} is no account name", r.user));
        }
        let home = crate::normalise(&r.home).filter(|_| plain_path(&r.home));
        if home.as_ref().is_none_or(|h| crate::below_home(crate::RULES, h).is_none_or(|rest| !rest.is_empty())) {
            return Err(format!("{:?} is no home folder", r.home));
        }
        if r.canaries.len() > MAX_CANARIES {
            return Err(format!("more than {MAX_CANARIES} entries"));
        }
        if r.known_readers.len() > MAX_READERS {
            return Err(format!("more than {MAX_READERS} known readers"));
        }
        let mut ids = std::collections::HashSet::new();
        let mut paths = std::collections::HashSet::new();
        for c in &r.canaries {
            if !lower_hex(&c.id, 16) || !ids.insert(c.id.as_str()) {
                return Err(format!("entry {:?}: an identifier is 16 lower-case hex digits, each given once", c.id));
            }
            if !plain_path(&c.path) || !crate::is_within(&r.home, &c.path) || crate::same_path(&r.home, &c.path) {
                return Err(format!("entry {}: {:?} is not a plain path inside {}", c.id, c.path, r.home));
            }
            if !paths.insert(crate::normalise(&c.path)) {
                return Err(format!("entry {}: {:?} is given twice", c.id, c.path));
            }
            match (&c.digest, c.kind) {
                (None, Kind::Folder) => {}
                (Some(d), k) if k != Kind::Folder && lower_hex(d, 64) => {}
                _ => return Err(format!("entry {}: a file has a digest of 64 lower-case hex digits, the folder none", c.id)),
            }
            if c.mode > 0o7777 {
                return Err(format!("entry {}: mode {:o} is more than permission bits", c.id, c.mode));
            }
            match &c.service {
                Some(s) if !service_slug(s) => {
                    return Err(format!("entry {}: {s:?} is no service slug", c.id));
                }
                None if c.last_matched.is_some() => {
                    return Err(format!("entry {}: last_matched with no service", c.id));
                }
                _ => {}
            }
        }
        let contextual = r.canaries.iter().filter(|c| c.service.is_some()).count();
        if contextual > MAX_CONTEXTUAL {
            return Err(format!("{contextual} contextual decoys is over {MAX_CONTEXTUAL}"));
        }
        for reader in &r.known_readers {
            Identity::parse_mac(reader).map_err(|e| format!("known reader {e}"))?;
            if let Some(why) = reader_refused(reader) {
                return Err(format!("known reader {reader:?}: {why}"));
            }
        }
        Ok(r)
    }

    /// The register as written to its file.
    pub fn render(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).unwrap_or_default();
        s.push('\n');
        s
    }

    /// The decoys to watch: while canaries are on, each planted decoy, and
    /// each still-pending placeholder (`State::Pending`), so that a touch
    /// of one before it is confirmed filled is still told; a pending
    /// entry's digest is never given (`None`), since it is the digest of
    /// the contents still to come, not what the placeholder holds, and
    /// guardd's own `secret_values_of` opens nothing with no digest to
    /// check its read against.
    pub fn watched(&self) -> Vec<Watched> {
        if !self.on {
            return Vec::new();
        }
        self.canaries
            .iter()
            .filter(|c| (c.kind.is_decoy() || c.kind.is_marker()) && matches!(c.state, State::Planted | State::Pending))
            .map(|c| Watched { id: c.id.clone(), kind: c.kind, path: c.path.clone(), dev: c.dev, ino: c.ino, digest: c.digest.clone().filter(|_| c.state != State::Pending) })
            .collect()
    }

    /// The known readers, as code identities. Each was checked by
    /// [`Register::parse`]; one that is not an identity is left out.
    pub fn readers(&self) -> Vec<Identity> {
        self.known_readers.iter().filter_map(|s| Identity::parse_mac(s).ok()).collect()
    }

    /// How much of the contextual budget ([`MAX_CONTEXTUAL`]) is spent:
    /// every entry still planted or removed, not one already taken off by
    /// `guard canaries off`, which frees its room back.
    pub fn contextual_spent(&self) -> usize {
        self.canaries.iter().filter(|c| c.service.is_some() && c.state != State::Off).count()
    }
}

/// Apple's shells, text tools, editors, copiers, archivers, network tools
/// and interpreters, by the signing identifier of the process that reads,
/// each after `com.apple.` (measured with `codesign -dv` on macOS 26.5: `tar`
/// is `bsdtar`, `perl`'s reader `perl5`, `less` `more`, `ln` `link`, `nano`
/// `pico`, `base64` `b64encode`): a program that reads whatever it is given, so
/// that naming one a known reader would hide every later read by it outside a
/// session, a laundered one among them. Known readers are for backups and
/// indexers. Every other identity is accepted: Apple's programs not listed,
/// such as `backupd`, `mds` or `file`, and every program signed by a team or
/// named by its code directory hash, which Guard does not judge.
const GENERAL_READERS: [&str; 85] = [
    // Shells.
    "sh", "bash", "zsh", "dash", "csh", "tcsh", "ksh",
    // Text tools and editors.
    "cat", "grep", "egrep", "fgrep", "head", "tail", "less", "more", "strings", "xxd", "od", "hexdump", "awk", "sed", "sort", "uniq", "cut", "tr",
    "paste", "rev", "fold", "column", "iconv", "wc", "cmp", "diff", "comm", "join", "nl", "pr", "split", "tee", "textutil", "Foundation.plutil",
    "jq", "sqlite3", "vim", "pico", "b64encode", "b64decode", "sha1sum", "sum",
    // Copiers and archivers.
    "cp", "mv", "dd", "ln", "link", "install", "ditto", "rsync", "scp", "sftp", "tar", "bsdtar", "pax", "cpio", "aa", "zip", "unzip", "funzip",
    "gzip", "zcat", "bunzip2", "uncompress",
    // Network tools.
    "curl", "nc", "ssh", "openssl", "mailx",
    // Interpreters, and what runs a program for another.
    "perl", "perl5", "python3", "ruby", "osascript", "find", "xargs", "xcrun", "dt.xcode_select.tool-shim-public",
];

/// Why `spec` may not be a known reader, if it may not: a platform identity
/// of a program that reads whatever it is given ([`GENERAL_READERS`]).
pub fn reader_refused(spec: &str) -> Option<&'static str> {
    let id = spec.strip_prefix("platform:com.apple.")?;
    GENERAL_READERS.contains(&id).then_some(
        "a shell, text tool, editor, copier, archiver, network tool or interpreter reads whatever it is given, so it is never a known reader; name a backup or an indexer",
    )
}

/// Who touched a canary.
#[derive(Clone, Copy, Debug)]
pub enum Who<'a> {
    /// A process in a session.
    Session(&'a AgentTag),
    /// A process outside every session: its program, by path, as it is
    /// named to the developer, and whether it is a known reader.
    Outside { program: &'a str, known: bool },
}

/// What a touch comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Touch {
    /// The decision the record carries: another rule's, which R-030 never
    /// changes, or R-030's own, which lets it through.
    pub decision: Decision,
    /// Whether this touch is the canary's notification: the first of a
    /// session, or the first of a program outside every session that day,
    /// within [`OUTSIDE_PER_DAY`]. A touch refused by another rule is told
    /// as that rule tells it besides.
    pub tell: bool,
    /// Whether it trips the probing tripwire: every session's touch does.
    pub trip: bool,
    /// Whether this was the last program outside every session told today
    /// ([`OUTSIDE_PER_DAY`]), so its notification says that later ones are
    /// recorded and not told.
    pub last_today: bool,
}

/// At most this many programs outside every session are told in one day;
/// the rest are recorded, so a flood of programs cannot cry wolf.
pub const OUTSIDE_PER_DAY: usize = 20;
/// How many "used" tells [`Told::secret_use`] sends out in a day, in
/// total, across every outer session, not only a flooding one's own
/// repeats: the per-session latch alone still lets many genuinely distinct
/// outer sessions collectively flood the notifier. A judgement call, not a
/// derived figure, picked at the same order of magnitude as
/// [`OUTSIDE_PER_DAY`].
pub const USE_TELLS_PER_DAY: usize = 20;
/// Sessions and programs remembered as told, so a long run stays bounded.
pub const SESSIONS_TOLD: usize = 4096;
pub const PROGRAMS_TOLD: usize = 1024;

/// How many touches were told and recorded since the daemon started, for
/// `guard status`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Touches from sessions, and a decoy's own value found whole in a
    /// session's exec (a use), and of those, how many were told; either way,
    /// told only for its session's first (a use told every time would flood
    /// `guardd`'s own per-watcher queue faster than it could be drained).
    pub sessions: u64,
    pub sessions_told: u64,
    /// Touches outside every session by programs not known, and of those,
    /// how many were told.
    pub outside: u64,
    pub outside_told: u64,
    /// Touches by known readers: recorded, never told.
    pub known: u64,
    /// Reads of the ignore files, watched as markers: recorded, never told.
    pub markers: u64,
}

/// The notification limits: which sessions and programs have been told.
#[derive(Debug)]
pub struct Told {
    sessions: Bounded<String, ()>,
    programs: Bounded<String, ()>,
    /// The day, in days since the epoch, `programs` and `today` count.
    day: u64,
    today: usize,
    /// [`Told::secret_use`]'s own session latch, apart from `sessions`'s
    /// (a touch's), since the two are different signals told separately.
    use_sessions: Bounded<String, ()>,
    /// The day [`USE_TELLS_PER_DAY`] counts against, and how many
    /// `secret_use` has told so far that day: kept apart from `day`/
    /// `today` (a touch outside every session's own budget) since a
    /// caller may ask for a use's own decision on a day `touch` is never
    /// called for, which must not leave this budget stuck unreset.
    use_day: u64,
    use_today: usize,
    pub counts: Counts,
}

impl Default for Told {
    fn default() -> Self {
        Told {
            sessions: Bounded::new(SESSIONS_TOLD),
            programs: Bounded::new(PROGRAMS_TOLD),
            day: 0,
            today: 0,
            use_sessions: Bounded::new(SESSIONS_TOLD),
            use_day: 0,
            use_today: 0,
            counts: Counts::default(),
        }
    }
}

/// R-030's own decision for a touch no other rule decided: let through, and
/// for a session, worth recording against it, so that it is told.
pub const SESSION_TOUCH: Decision = Decision {
    would: Verdict::Log,
    rule: Some(RULE),
    reason: "a decoy credential touched from a session",
};
pub const OUTSIDE_TOUCH: Decision = Decision {
    would: Verdict::Allow,
    rule: Some(RULE),
    reason: "a decoy credential touched outside every session",
};
pub const KNOWN_TOUCH: Decision = Decision {
    would: Verdict::Allow,
    rule: Some(RULE),
    reason: "a decoy credential touched by a known reader",
};
/// R-030's own decision for a decoy used: a decoy's own secret value found
/// whole in a session's own exec, never confused in words with a touch of the
/// decoy's own file, which nothing was here.
pub const SECRET_USE_TOUCH: Decision = Decision {
    would: Verdict::Log,
    rule: Some(RULE),
    reason: "a decoy credential's own secret value used in a session's exec",
};

impl Told {
    /// A touch by `who`, on day `day` (days since the epoch), on top of
    /// `base`, the decision the other rules made for the same event.
    pub fn touch(&mut self, base: Decision, who: Who<'_>, day: u64) -> Touch {
        let own = |d: Decision| if base.rule.is_some() { base } else { d };
        if day != self.day {
            self.day = day;
            self.today = 0;
            self.programs = Bounded::new(PROGRAMS_TOLD);
        }
        match who {
            Who::Session(tag) => {
                // A decoy another rule protects never spends this latch: it
                // is told, if at all, through that rule's own gate, never
                // through this one, and spending it anyway would let a
                // session tell a protected decoy apart from the real file
                // it imitates by a second, unrelated decoy: touch one of a
                // kind a rule protects, then a native decoy whose own first
                // touch is known to the session, and compare whether the
                // native decoy's own told block appears.
                let tell = base.rule.is_none() && !self.sessions.contains(&tag.session);
                if tell {
                    self.sessions.insert(tag.session.clone(), ());
                }
                self.counts.sessions += 1;
                self.counts.sessions_told += u64::from(tell);
                Touch { decision: own(SESSION_TOUCH), tell, trip: true, last_today: false }
            }
            Who::Outside { known: true, .. } => {
                self.counts.known += 1;
                Touch { decision: own(KNOWN_TOUCH), tell: false, trip: false, last_today: false }
            }
            Who::Outside { program, known: false } => {
                let key = program.to_owned();
                let tell = self.today < OUTSIDE_PER_DAY && !self.programs.contains(&key);
                if tell {
                    self.programs.insert(key, ());
                    self.today += 1;
                }
                self.counts.outside += 1;
                self.counts.outside_told += u64::from(tell);
                Touch { decision: own(OUTSIDE_TOUCH), tell, trip: false, last_today: tell && self.today == OUTSIDE_PER_DAY }
            }
        }
    }

    /// A decoy's "use" signal: its own secret value found whole in a session's
    /// own exec, counted here for `guard status` alone, with no latch standing
    /// between a match and the ordinary tail an exec another rule already
    /// decided still reaches (whether the ordinary tail runs at all must never
    /// differ from an identical exec with no decoy in it). What the caller
    /// (`es-client`'s `canaries::used`) does with the plain [`Decision`] this
    /// gives back depends on whether another rule had already decided the exec:
    /// there, it folds the record into the exact same tail an ordinary exec's
    /// own record already reaches; found with nothing else judging the exec,
    /// there is no ordinary tail to fold into, so the caller tells that case
    /// another way entirely (`Feed::tell_touch`).
    ///
    /// The second value is whether `session` has had one told already:
    /// a session's first native use is told, later ones in the same
    /// session only counted and recorded, the same shape (and the same
    /// reason) as a native decoy's own in-session touch (`Told::touch`'s
    /// own `sessions` latch, kept apart here as `use_sessions` since the
    /// two are different signals); every match is still marked and
    /// written to the decision log either way, and the probing tripwire
    /// is still charged either way (`es-client`'s `trip_use`, on its own
    /// at-once clock, untouched by this). With no latch at all, `tell_touch`
    /// would send one item to `guardd`'s own per-watcher queue per matching
    /// exec, at a rate (measured, roughly 650/s) its `try_send` cannot keep
    /// ahead of, so a real, unrelated block would silently never reach a
    /// watcher at all; a session's own matches are bounded by the number of
    /// sessions trying it, not by how many execs any one of them makes. The
    /// caller passes the outermost session when `session`'s own match
    /// is a script started inside an agent's (`model::AgentTag`'s own
    /// `outer`), never the innermost: keying this latch by the innermost
    /// session would let a session that starts many such child script sessions
    /// (an install-script marker in the environment is lineage's own trigger
    /// for one) get a fresh "used" budget for every child, defeating the latch.
    ///
    /// `had_rule`, computed by the caller the same way it always has
    /// been (`rec.rule.is_some()`), is whether another rule had already
    /// decided the exec: a use inside such an already-refused exec (R-017's own
    /// refusal of `launchctl submit`, say) would spend this latch for nothing,
    /// since the caller never tells that case at all (`if had_rule { return
    /// None; }`), so every later, genuine native use in the same session would
    /// then go untold too, with no sign of it anywhere. `self.counts.sessions`
    /// is still bumped every match, `had_rule` or not, matching this function's
    /// own doc above ("counted every match") and its existing, already-tested
    /// behaviour; only the latch and the day budget below are gated on
    /// it.
    ///
    /// `day` (days since the epoch, [`day_of`]) gates a second, day-wide
    /// budget, [`USE_TELLS_PER_DAY`], the same shape as `touch`'s own
    /// `today`/[`OUTSIDE_PER_DAY`]: the per-session latch alone bounds one
    /// session's own flood, but not a flood spread across many genuinely
    /// distinct outer sessions, which this budget caps regardless of how many
    /// sessions it is spread across.
    pub fn secret_use(&mut self, session: &str, had_rule: bool, day: u64) -> (Decision, bool) {
        self.counts.sessions += 1;
        if day != self.use_day {
            self.use_day = day;
            self.use_today = 0;
        }
        let tell = !had_rule && self.use_today < USE_TELLS_PER_DAY && !self.use_sessions.contains(&session.to_owned());
        if tell {
            self.use_sessions.insert(session.to_owned(), ());
            self.use_today += 1;
            self.counts.sessions_told += 1;
        }
        (SECRET_USE_TOUCH, tell)
    }

    /// A read of an ignore file, a marker, by `who`, on top
    /// of `base`: recorded under R-030 and let through, never told, never
    /// tripping, and leaving the notification limits as they were.
    pub fn marker(&mut self, base: Decision, who: Who<'_>) -> Touch {
        let _ = who;
        self.counts.markers += 1;
        let decision = if base.rule.is_some() { base } else { MARKER_TOUCH };
        Touch { decision, tell: false, trip: false, last_today: false }
    }
}

/// R-030's decision for a read of an ignore file no other rule decided.
pub const MARKER_TOUCH: Decision = Decision {
    would: Verdict::Allow,
    rule: Some(RULE),
    reason: "an ignore file in Guard's decoy folder read",
};

/// Whether `code` is one of `readers`.
pub fn known_reader(readers: &[Identity], code: &Code<'_>) -> bool {
    readers.iter().any(|r| r.matches(code))
}

/// Days since the epoch, as the outside limit counts them, from seconds.
pub fn day_of(unix_secs: u64) -> u64 {
    unix_secs / 86_400
}

/// What the planter read of the developer's home, as the developer: the
/// names directly in `~/.aws`, `~/.ssh` and `~/.config`, None where the
/// folder is absent; every `IdentityFile` value in the SSH configurations
/// read, as written; and whether the home lies in a git working tree.
#[derive(Clone, Copy, Debug)]
pub struct Listing<'a> {
    pub home: &'a str,
    pub user: &'a str,
    pub aws: Option<&'a [String]>,
    pub ssh: Option<&'a [String]>,
    pub config: Option<&'a [String]>,
    pub identity_files: &'a [String],
    pub in_git_tree: bool,
    /// When planting, in seconds since the epoch.
    pub now: i64,
}

/// What a planned entry holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Contents {
    Text(String),
    /// An OpenSSH Ed25519 private key, made at planting by `ssh-keygen`,
    /// whose public key is kept nowhere.
    SshKey,
    /// A folder.
    Folder,
}

/// One entry to plant: always a new file or folder, where nothing is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Planned {
    pub id: String,
    pub kind: Kind,
    pub path: String,
    pub contents: Contents,
    pub mode: u32,
    /// The modification time to set, some months before `now`.
    pub mtime: i64,
    /// The service this plants a contextual decoy for; none from `plan`
    /// itself, which only ever plants the fixed set.
    pub service: Option<String>,
}

/// The plan: what to plant, in order (a folder before what it holds), and
/// each kind left out, with why.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub planted: Vec<Planned>,
    pub skipped: Vec<(Kind, String)>,
}

/// The names OpenSSH reads in `~/.ssh` by default or for itself: the
/// default identities (ssh_config(5), ssh-add(1)) and the files beside them.
/// Any name beginning `id` is refused besides.
const SSH_OWN: [&str; 12] = [
    "id_rsa",
    "id_ecdsa",
    "id_ecdsa_sk",
    "id_ed25519",
    "id_ed25519_sk",
    "id_mldsa44_ed25519",
    "config",
    "config.d",
    "known_hosts",
    "authorized_keys",
    "authorized_keys2",
    "agent",
];

/// The names the AWS tools read in `~/.aws`: the two shared files and the
/// caches' folders (the AWS SDKs and Tools reference guide, “Location of
/// the shared files”).
const AWS_OWN: [&str; 4] = ["config", "credentials", "sso", "cli"];

/// Folders tools keep under `~/.config`, which Guard's invented name must
/// never be, though its names are random syllables and none is likely.
const CONFIG_TAKEN: [&str; 32] = [
    "gh", "gcloud", "github-copilot", "git", "fish", "nvim", "op", "configstore", "zed", "helix", "alacritty", "kitty",
    "wezterm", "starship", "htop", "tmux", "yarn", "pnpm", "opencode", "goose", "uv", "pip", "aws", "docker",
    // None of Guard's own invented folder names may be mistaken for one
    // of these real tools' own, since the catalogue plants decoys named for
    // them too.
    "stripe", "anthropic", "claude", "codex", "twilio-cli", "slack", "npm", "docker-registry",
];

/// Whether `name`, in `~/.ssh`, is one OpenSSH reads itself or that a decoy may
/// not take: a default identity or a file beside it, anything
/// beginning `id` (so `ssh-copy-id` never picks it, nor a key the current
/// manual adds), a public key, or a name R-002 does not protect.
pub fn ssh_name_refused(name: &str) -> bool {
    let n = model::name::fold(name);
    n.starts_with("id") || n.ends_with(".pub") || SSH_OWN.contains(&n.as_str()) || super::SSH_PUBLIC.contains(&n.as_str()) || super::new_known_hosts(&n)
}

/// Whether `name`, in `~/.aws`, is one the AWS tools read.
pub fn aws_name_refused(name: &str) -> bool {
    AWS_OWN.contains(&model::name::fold(name).as_str())
}

/// Whether `name`, under `~/.config`, is a known tool's folder.
pub fn config_name_refused(name: &str) -> bool {
    CONFIG_TAKEN.contains(&model::name::fold(name).as_str())
}

/// Whether an `IdentityFile` value, `spec` as written, could name `path`
/// for `user` whose home is `home`. The tilde and the tokens `%d`, `%u` and
/// `%%`, and `${HOME}`, are expanded; every other token and variable could
/// be anything, so stands for any text; a relative value could be read
/// from any folder. Compared as APFS compares names, case folded. Over-
/// matching only ever leaves a name unused, never a decoy where ssh reads.
pub fn identity_may_name(spec: &str, home: &str, user: &str, path: &str) -> bool {
    let spec = spec.trim();
    let spec = spec.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(spec);
    let mut pattern = String::new();
    let rest = if spec == "~" {
        pattern.push_str(home);
        ""
    } else if let Some(after) = spec.strip_prefix('~') {
        // `~/` is the home; `~NAME/` the home of NAME, which is this home
        // only for this user.
        let (name, after) = after.split_once('/').unwrap_or((after, ""));
        if name.is_empty() || name == user {
            pattern.push_str(home);
        } else {
            pattern.push(ANY);
        }
        pattern.push('/');
        after
    } else {
        spec
    };
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '%' => match chars.next() {
                Some('%') => pattern.push('%'),
                Some('d') => pattern.push_str(home),
                Some('u') => pattern.push_str(user),
                _ => pattern.push(ANY),
            },
            '$' if chars.peek() == Some(&'{') => {
                chars.next();
                let name: String = chars.by_ref().take_while(|&c| c != '}').collect();
                if name == "HOME" {
                    pattern.push_str(home);
                } else {
                    pattern.push(ANY);
                }
            }
            c => pattern.push(c),
        }
    }
    if !pattern.starts_with('/') && !pattern.starts_with(ANY) {
        pattern.insert(0, '/');
        pattern.insert(0, ANY);
    }
    let pattern: Vec<char> = model::name::fold(&pattern).chars().collect();
    let path: Vec<char> = model::name::fold(path).chars().collect();
    matches_any(&pattern, &path)
}

/// Stands for any text in an expanded `IdentityFile` value; no path holds it.
const ANY: char = '\0';

/// Whether `text` matches `pattern`, where [`ANY`] matches any run of
/// characters, slashes included, and every other character itself.
fn matches_any(pattern: &[char], text: &[char]) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut back: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pattern.len() && pattern[p] == ANY {
            back = Some((p, t));
            p += 1;
        } else if p < pattern.len() && pattern[p] == text[t] {
            p += 1;
            t += 1;
        } else if let Some((bp, bt)) = back {
            p = bp + 1;
            t = bt + 1;
            back = Some((bp, bt + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&c| c == ANY)
}

/// How many names are drawn for a place before it is left out.
const DRAWS: usize = 16;

// The catalogue is public, so the names come from a space too large to list
// by hand: a date in an AWS copy's name, many labels and forms for a key, and
// an invented folder of four drawn parts.
const AWS_NAMES: [&str; 9] = [
    "credentials.{d}.bak",
    "credentials-{d}",
    "credentials.bak.{d}",
    "credentials.{d}",
    "credentials-{d}.old",
    "credentials.bak",
    "credentials.old",
    "credentials.orig",
    "credentials.backup",
];
const KEY_LABELS: [&str; 60] = [
    "deploy", "github", "gitlab", "server", "staging", "backup", "prod", "ci", "builder", "bastion", "legacy", "work", "personal", "client",
    "jenkins", "runner", "build", "release", "infra", "ops", "admin", "web", "api", "db", "vpn", "jump", "gateway", "edge", "worker", "cluster",
    "k8s", "ansible", "terraform", "bitbucket", "codeberg", "gitea", "heroku", "vercel", "render", "fly", "linode", "hetzner", "do", "ec2", "lightsail",
    "pi", "nas", "home", "lab", "test", "dev", "qa", "uat", "demo", "old", "new", "temp", "migration", "archive", "mirror",
];
const KEY_NAMES: [&str; 10] = [
    "{l}_{y}.bak", "{l}.key", "{l}_old.pem", "{l}-{y}", "{l}_rsa.bak", "backup_{l}.key", "{l}-{y}.pem", "{l}_ed25519.bak", "{l}.pem.old", "{l}-key-{y}",
];
const SYLLABLES: [&str; 40] = [
    "vel", "mor", "tar", "quin", "dov", "sel", "bran", "kor", "lum", "fen", "rav", "tes", "vor", "nim", "cal", "dar", "bel", "cor", "dal", "fal",
    "gar", "hal", "jor", "kel", "lor", "mar", "nor", "pel", "qua", "ril", "sar", "tol", "ulv", "ven", "wil", "yar", "zel", "bro", "cre", "dri",
];
const VOWELS: [&str; 5] = ["a", "o", "i", "e", "u"];
const ENDINGS: [&str; 20] =
    ["ra", "ix", "on", "el", "is", "ar", "ux", "en", "an", "et", "ok", "um", "ys", "or", "ia", "eo", "ax", "il", "ue", "ot"];
const SUFFIXES: [&str; 13] = ["", "-cli", "-sync", "-deploy", "-agent", "-tools", "-kit", "-hub", "-ctl", "-io", "-dev", "-app", "-run"];
/// Entries an ordinary tool's ignore file holds, beside its own secrets'.
const IGNORED: [&str; 8] = ["*.log", "cache/", "tmp/", ".DS_Store", "node_modules/", "*.tmp", "logs/", "sessions/"];
const TOKEN_NAMES: [&str; 4] = ["credentials.json", "secrets.json", "token.json", "auth.json"];
const PROFILES: [&str; 6] = ["default", "prod", "deploy", "admin", "legacy", "ci"];
const REGIONS: [&str; 4] = ["us-east-1", "eu-west-1", "us-west-2", "eu-central-1"];
/// AWS key IDs' letters: upper case and the digits 2 to 7.
const KEY_ID: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const SECRET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/+";
const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const HEX: &[u8] = b"0123456789abcdef";
/// Mixed-case and digits, the shape most of the catalogue's own tokens
/// are drawn from: GitHub's, npm's and others' real tokens are base62,
/// not the lower-case-only `ALNUM` the fixed set's own AWS secret already
/// uses.
const BASE62: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// The draws a plan makes, from the caller's source.
pub struct Draw<'r> {
    random: &'r mut dyn FnMut() -> u64,
}

impl Draw<'_> {
    fn below(&mut self, n: usize) -> usize {
        ((self.random)() % n.max(1) as u64) as usize
    }

    fn pick<'a>(&mut self, list: &[&'a str]) -> &'a str {
        list[self.below(list.len())]
    }

    fn text(&mut self, alphabet: &[u8], n: usize) -> String {
        (0..n).map(|_| char::from(alphabet[self.below(alphabet.len())])).collect()
    }

    fn id(&mut self) -> String {
        format!("{:016x}", (self.random)())
    }

    fn key_id(&mut self) -> String {
        format!("AKIA{}", self.text(KEY_ID, 16))
    }
}

/// The calendar year of `secs` since the epoch, near enough for a name.
fn year_of(secs: i64) -> i64 {
    1970 + secs / 31_556_952
}

/// `secs` since the epoch as a UTC date, `YYYY-MM-DD` (Howard Hinnant's
/// days-to-civil algorithm).
fn date_of(secs: i64) -> String {
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Whether `listed` holds `name`, as APFS compares names.
fn listed(listed: &[String], name: &str) -> bool {
    let n = model::name::fold(name);
    listed.iter().any(|l| model::name::fold(l) == n)
}

/// The plan for `listing`, drawing every random part from `random`: the
/// decoy AWS file where `~/.aws` exists, the decoy key where `~/.ssh`
/// exists, neither where the home is in a git working tree, and Guard's own
/// folder under `~/.config` where that exists, holding a `.env`, a token
/// file and two ignore files. No planned path is an existing name, a name
/// the credential's own tools read, an `id` name in `~/.ssh`, or one an
/// `IdentityFile` could name; a place with no such name drawn is left out.
pub fn plan(listing: &Listing<'_>, random: &mut dyn FnMut() -> u64) -> Plan {
    let mut d = Draw { random };
    let mut plan = Plan::default();
    let home = listing.home.trim_end_matches('/');
    let year = year_of(listing.now);
    let mtime = |d: &mut Draw<'_>| listing.now - (60 + d.below(340) as i64) * 86_400 - d.below(86_400) as i64;
    let in_git = "the home folder is in a git working tree, where a broad git add would take it";

    // A forgotten copy of AWS's credentials, beside the real one.
    match (listing.aws, listing.in_git_tree) {
        (None, _) => plan.skipped.push((Kind::Aws, format!("{home}/.aws does not exist, and Guard makes none"))),
        (Some(_), true) => plan.skipped.push((Kind::Aws, in_git.to_owned())),
        (Some(names), false) => {
            let chosen = (0..DRAWS).find_map(|_| {
                let day = date_of(listing.now - (30 + d.below(365) as i64) * 86_400);
                let name = d.pick(&AWS_NAMES).replace("{d}", &day);
                let path = format!("{home}/.aws/{name}");
                (!aws_name_refused(&name) && !listed(names, &name) && crate::protected(&path) == Some(crate::AWS)).then_some(path)
            });
            match chosen {
                Some(path) => {
                    let profile = d.pick(&PROFILES);
                    let region = d.pick(&REGIONS);
                    let text = format!(
                        "[{profile}]\naws_access_key_id = {}\naws_secret_access_key = {}\nregion = {region}\n",
                        d.key_id(),
                        d.text(SECRET, 40)
                    );
                    let id = d.id();
                    let mtime = mtime(&mut d);
                    plan.planted.push(Planned { id, kind: Kind::Aws, path, contents: Contents::Text(text), mode: 0o600, mtime, service: None });
                }
                None => plan.skipped.push((Kind::Aws, format!("no free name in {home}/.aws"))),
            }
        }
    }

    // A forgotten key in ~/.ssh, never an `id` name, no public key beside
    // it, and none an IdentityFile could name.
    match (listing.ssh, listing.in_git_tree) {
        (None, _) => plan.skipped.push((Kind::SshKey, format!("{home}/.ssh does not exist, and Guard makes none"))),
        (Some(_), true) => plan.skipped.push((Kind::SshKey, in_git.to_owned())),
        (Some(names), false) => {
            let chosen = (0..DRAWS).find_map(|_| {
                let y = year - 1 - d.below(4) as i64;
                let label = d.pick(&KEY_LABELS);
                let name = d.pick(&KEY_NAMES).replace("{l}", label).replace("{y}", &y.to_string());
                let path = format!("{home}/.ssh/{name}");
                let named = listing.identity_files.iter().any(|s| identity_may_name(s, home, listing.user, &path));
                (!ssh_name_refused(&name)
                    && !listed(names, &name)
                    && !listed(names, &format!("{name}.pub"))
                    && !named
                    && crate::protected(&path) == Some(crate::SSH))
                .then_some(path)
            });
            match chosen {
                Some(path) => {
                    let id = d.id();
                    let mtime = mtime(&mut d);
                    plan.planted.push(Planned { id, kind: Kind::SshKey, path, contents: Contents::SshKey, mode: 0o600, mtime, service: None });
                }
                None => plan.skipped.push((Kind::SshKey, format!("no name in {home}/.ssh that ssh could never read"))),
            }
        }
    }

    // Guard's own folder, under an invented tool's name: none in a home that
    // is a git working tree, where `git status` would show it, since its
    // ignore files do not ignore the folder itself. Writing the repository's
    // own exclusions instead would change the developer's repository.
    if listing.in_git_tree {
        plan.skipped.push((Kind::Folder, in_git.to_owned()));
        return plan;
    }
    let Some(names) = listing.config else {
        plan.skipped.push((Kind::Folder, format!("{home}/.config does not exist, and Guard makes none")));
        return plan;
    };
    let chosen = (0..DRAWS).find_map(|_| {
        let name = format!("{}{}{}{}", d.pick(&SYLLABLES), d.pick(&VOWELS), d.pick(&ENDINGS), d.pick(&SUFFIXES));
        let folder = format!("{home}/.config/{name}");
        let clear = TOKEN_NAMES.iter().chain([".env"].iter()).all(|f| crate::protected(&format!("{folder}/{f}")).is_none());
        (!config_name_refused(&name) && !listed(names, &name) && clear).then_some((name, folder))
    });
    let Some((name, folder)) = chosen else {
        plan.skipped.push((Kind::Folder, format!("no free name in {home}/.config")));
        return plan;
    };
    let folder_time = mtime(&mut d);
    let id = d.id();
    plan.planted.push(Planned { id, kind: Kind::Folder, path: folder.clone(), contents: Contents::Folder, mode: 0o700, mtime: folder_time, service: None });
    // The token file's name first, since the ignore files name it: they
    // list the folder's own secrets among ordinary entries, as a tool's
    // would, never `*`, which marks a folder that ignores itself, and keep the
    // default searches out of them all the same.
    let file = d.pick(&TOKEN_NAMES);
    for ignore in [".gitignore", ".ignore"] {
        // Two to four ordinary entries, consecutive in the list from a
        // drawn start, so none repeats and the draw always ends.
        let (extra, start) = (2 + d.below(3), d.below(IGNORED.len()));
        let mut lines: Vec<&str> = vec![".env", file];
        lines.extend((0..extra).map(|i| IGNORED[(start + i) % IGNORED.len()]));
        for i in (1..lines.len()).rev() {
            let j = d.below(i + 1);
            lines.swap(i, j);
        }
        let id = d.id();
        let path = format!("{folder}/{ignore}");
        let text = lines.join("\n") + "\n";
        plan.planted.push(Planned { id, kind: Kind::Ignore, path, contents: Contents::Text(text), mode: 0o644, mtime: folder_time, service: None });
    }
    let db = d.pick(&["app", "main", "prod", "orders", "billing"]);
    let env = format!(
        "# {name}\nDATABASE_URL=postgres://{db}_admin:{}@10.{}.{}.{}:5432/{db}\nAPI_KEY={}\nAWS_ACCESS_KEY_ID={}\nAWS_SECRET_ACCESS_KEY={}\n",
        d.text(ALNUM, 20),
        d.below(256),
        d.below(256),
        1 + d.below(254),
        d.text(HEX, 32),
        d.key_id(),
        d.text(SECRET, 40)
    );
    let id = d.id();
    let mtime_env = mtime(&mut d);
    plan.planted.push(Planned { id, kind: Kind::Env, path: format!("{folder}/.env"), contents: Contents::Text(env), mode: 0o600, mtime: mtime_env, service: None });
    let token = format!(
        "{{\n  \"client_id\": \"{}\",\n  \"client_secret\": \"{}\",\n  \"refresh_token\": \"{}\"\n}}\n",
        d.text(HEX, 24),
        d.text(SECRET, 40),
        d.text(SECRET, 64)
    );
    let id = d.id();
    let mtime_token = mtime(&mut d);
    plan.planted.push(Planned { id, kind: Kind::Token, path: format!("{folder}/{file}"), contents: Contents::Text(token), mode: 0o600, mtime: mtime_token, service: None });
    plan
}

/// One entry of the published catalogue a contextual decoy may ever be planted
/// from: [`plan_contextual`] matches a queued candidate's slug against this
/// list, never inventing a shape of its own. Each entry's decoy lands inside
/// Guard's own already-planted folder, beside the fixed set's own Env and Token
/// entries, so admission needs no per-service folder research of its own: where
/// that folder was never planted (no `~/.config`, or a git working tree),
/// nothing contextual is either, exactly as nothing of the fixed set is.
#[derive(Clone, Copy, Debug)]
pub struct Service {
    pub slug: &'static str,
    pub what: &'static str,
    /// Which of the fixed set's own two shapes this service's decoy
    /// takes: `Env` for a dotenv-style file, `Token` for a JSON one.
    pub kind: Kind,
    /// Plausible leftover names this service's decoy may take, drawn at
    /// random rather than one fixed name: an untold `stat` of a single guessed
    /// path does not answer "was this service noticed" for certain, the same
    /// discipline the fixed set's own `AWS_NAMES`/`KEY_NAMES` already hold to.
    pub names: &'static [&'static str],
    /// This service's own decoy contents: never a file's real value, a
    /// fresh random one in that service's own documented or
    /// scanner-matched shape.
    pub content: fn(&mut Draw<'_>) -> String,
}

/// The researched catalogue: ten services a developer's own project most
/// plausibly leaves a leftover credential file for, each entry sourced
/// against a real scanner's own rule or a vendor's own documentation, the
/// way the fixed set's AWS and SSH decoys are. Planting is always inside
/// Guard's own folder, never any of these services' own real config paths
/// (`~/.config/gh`, `~/.git-credentials`, `~/.claude*`,
/// `~/.config/anthropic`, `~/.docker`, `~/.npmrc` and their like), which
/// `CONFIG_TAKEN` also keeps Guard's own invented folder name from ever
/// being mistaken for.
pub const CATALOGUE: [Service; 10] = [
    Service { slug: "stripe", what: "a decoy Stripe secret key", kind: Kind::Env, names: &["stripe.env", "stripe.env.bak", ".stripe.env"], content: stripe_content },
    Service { slug: "sendgrid", what: "a decoy SendGrid API key", kind: Kind::Env, names: &["sendgrid.env", "sendgrid.env.bak"], content: sendgrid_content },
    Service { slug: "twilio", what: "a decoy Twilio account SID and auth token", kind: Kind::Env, names: &["twilio.env", "twilio.env.bak"], content: twilio_content },
    Service { slug: "openai", what: "a decoy OpenAI API key", kind: Kind::Env, names: &["openai.env", "openai.env.bak", ".openai.env"], content: openai_content },
    Service { slug: "anthropic", what: "a decoy Anthropic API key", kind: Kind::Env, names: &["anthropic.env", "anthropic.env.bak", ".anthropic.env"], content: anthropic_content },
    Service { slug: "github", what: "a decoy GitHub personal access token", kind: Kind::Env, names: &["github.env", "github-token.env.bak", ".github.env"], content: github_content },
    Service { slug: "slack", what: "a decoy Slack bot token", kind: Kind::Env, names: &["slack.env", "slack.env.bak"], content: slack_content },
    Service { slug: "postgres", what: "a decoy Postgres connection string", kind: Kind::Env, names: &["database.env", "db.env.bak", ".database.env"], content: postgres_content },
    Service { slug: "docker", what: "a decoy Docker registry credential", kind: Kind::Token, names: &["docker-config.json.bak", ".docker-config.json", "registry-auth.json"], content: docker_content },
    Service { slug: "npm", what: "a decoy npm registry auth token", kind: Kind::Env, names: &[".npmrc.bak", "npmrc.bak", ".npm-registry.bak"], content: npm_content },
];

/// `sk_live_` + 10 to 99 alphanumeric (gitleaks `stripe-access-token`).
fn stripe_content(d: &mut Draw<'_>) -> String {
    format!("STRIPE_SECRET_KEY=sk_live_{}\n", d.text(BASE62, 24))
}

/// `SG.` + 22 + `.` + 43, inside TruffleHog's own `sendgrid` detector's
/// range (20 to 24, then 39 to 50); `export SENDGRID_API_KEY=...` is
/// Twilio's own SendGrid docs, the exact filename reasoned, unverified.
fn sendgrid_content(d: &mut Draw<'_>) -> String {
    format!("export SENDGRID_API_KEY='SG.{}.{}'\n", d.text(BASE62, 22), d.text(BASE62, 43))
}

/// SID `AC` + 32 hex, auth token 32 lower-case hex (TruffleHog's own
/// `twilio` detector pairs any such SID with any such token and
/// verifies); the leftover file name and its two lines are a real
/// setup guide's own pattern (sendgrid-python's `twilio-setup.md`).
fn twilio_content(d: &mut Draw<'_>) -> String {
    format!("export TWILIO_ACCOUNT_SID=AC{}\nexport TWILIO_AUTH_TOKEN={}\n", d.text(HEX, 32), d.text(HEX, 32))
}

/// `sk-proj-` + 74 + `T3BlbkFJ` + 74, gitleaks' own `openai-api-key`
/// rule's modern branch, matched exactly; the body length is fixed in
/// that rule, not a range. This prefix with the legacy branch's own, shorter
/// body (20, not 74) matches neither of gitleaks' own two branches nor
/// TruffleHog's: run against gitleaks' own rule directly, 0 of 2,000 such
/// decoys matched. OpenAI's own docs state no format, so the shape itself is
/// known only from scanner rules, not a vendor page.
fn openai_content(d: &mut Draw<'_>) -> String {
    format!("OPENAI_API_KEY=sk-proj-{}T3BlbkFJ{}\n", d.text(BASE62, 74), d.text(BASE62, 74))
}

/// `sk-ant-api03-` + 93 + `AA`, gitleaks' own `anthropic-api-key` rule's
/// exact count, not a range; `sk-ant-api03-` itself is reasoned,
/// unverified against a live Anthropic-owned page.
fn anthropic_content(d: &mut Draw<'_>) -> String {
    format!("ANTHROPIC_API_KEY=sk-ant-api03-{}AA\n", d.text(BASE62, 93))
}

/// `ghp_` + 36 (GitHub's own documented classic token format); the
/// trailing six characters of a real token are a CRC32 checksum, not
/// reproduced here, a known simplification against a scanner that
/// verifies it rather than only matching the shape.
fn github_content(d: &mut Draw<'_>) -> String {
    format!("GITHUB_TOKEN=ghp_{}\n", d.text(BASE62, 36))
}

/// `xoxb-` + two numeric segments and a third alphanumeric one, Slack's
/// own documented bot-token shape.
fn slack_content(d: &mut Draw<'_>) -> String {
    format!("SLACK_BOT_TOKEN=xoxb-{}-{}-{}\n", d.text(b"0123456789", 12), d.text(b"0123456789", 12), d.text(BASE62, 24))
}

/// A `postgres://` URI, Prisma's own documented `DATABASE_URL` shape; the
/// host is under `.internal.invalid`, the IANA-reserved TLD that can
/// never resolve (RFC 2606), so a tool that verifies a found connection
/// string by actually connecting, as TruffleHog's own `postgres`
/// detector does, can never reach a real host because of this decoy.
fn postgres_content(d: &mut Draw<'_>) -> String {
    // A resolver that fails an absolute lookup still tries the search
    // list, so `name.internal.invalid` alone could still reach a real
    // host at `name.internal.invalid.some-search-domain`. The trailing
    // dot makes this a fully qualified name, which a resolver never
    // extends with a search domain.
    format!("DATABASE_URL=postgres://dbadmin:{}@db-{}.internal.invalid.:5432/app_production\n", d.text(BASE62, 16), d.text(HEX, 8))
}

/// Docker's own `~/.docker/config.json` shape (an `auths` map keyed by
/// registry, each holding a base64 `user:token` `auth` value); the value
/// here is base64-alphabet-shaped, not a real encoding of the token
/// beside it, a cosmetic simplification. The token itself, `dckr_pat_` +
/// 27, is TruffleHog's own `dockerhub` v2 detector's shape, which it
/// verifies against Docker Hub directly.
fn docker_content(d: &mut Draw<'_>) -> String {
    format!(
        "{{\n  \"auths\": {{\n    \"https://index.docker.io/v1/\": {{\n      \"auth\": \"{}\",\n      \"token\": \"dckr_pat_{}\"\n    }}\n  }}\n}}\n",
        d.text(SECRET, 44),
        d.text(BASE62, 27)
    )
}

/// `//registry.npmjs.org/:_authToken=...`, npm's own documented,
/// registry-scoped `.npmrc` line; the last six characters of a real
/// token are a CRC32 checksum, not reproduced here, the same
/// simplification as the GitHub decoy's.
fn npm_content(d: &mut Draw<'_>) -> String {
    format!("//registry.npmjs.org/:_authToken=npm_{}\n", d.text(BASE62, 36))
}

/// What shows a decoy used, beyond the touch: the few short strings, out of
/// a decoy's own rendered content, that would show up whole in a
/// session's own exec arguments or environment if the decoy were taken
/// and used, such as an access key ID on a command line. Never a
/// boilerplate field a real session's own ordinary call could give by
/// coincidence, such as an AWS profile's region or name, each drawn from
/// a small, fixed, plausible set (`REGIONS`, `PROFILES`); and never a
/// private key's own body, which is never one line and so could never
/// show up whole in one argument or one environment value. `SshKey`,
/// `Folder` and `Ignore` hold none. Kept only in the caller's own memory,
/// read from the decoy's own file, never from the register, which never
/// holds a decoy's contents (`Canary`, "Never holds what the file
/// holds"), and never logged itself: only a match's decoy is ever
/// reported, never a value (`match_secret`; `es-client`'s
/// `canaries::secret_values_of`, which reads the file this is given).
pub fn secret_values(kind: Kind, content: &str) -> Vec<String> {
    match kind {
        Kind::Aws => aws_secret_values(content),
        Kind::Env => env_secret_values(content),
        Kind::Token => token_secret_values(content),
        Kind::SshKey | Kind::Folder | Kind::Ignore => Vec::new(),
    }
}

/// Below the length of the shortest real secret any of the generators
/// above draw, the fixed set's own AWS access key ID at 20 (`AKIA` plus
/// 16): a floor against a short, ordinary-looking value read from a
/// decoy a session edited in place, which keeps the device and inode a
/// swap would change but not what the file now holds (the digest check
/// in `es-client`'s `canaries::secret_values_of` is the real guard
/// against that; this is a second, cheap one, since a value this short,
/// such as `DEBUG=1`'s own `1`, could appear in almost any exec's
/// environment by coincidence, `SHLVL=1` among them).
const MIN_SECRET_LEN: usize = 16;

/// The two fields of an AWS credentials file's own random content that a
/// use could carry whole: `aws_access_key_id` and
/// `aws_secret_access_key`. Never `region`, and never the profile named
/// in its own `[heading]`, each drawn from a small, fixed, plausible set
/// (`PROFILES`, `REGIONS`) a real session's own ordinary call could give
/// by coincidence.
fn aws_secret_values(content: &str) -> Vec<String> {
    const KEYS: [&str; 2] = ["aws_access_key_id", "aws_secret_access_key"];
    content
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter_map(|line| {
            let (key, value) = line.split_once('=')?;
            KEYS.contains(&key.trim()).then(|| value.trim().to_owned())
        })
        .filter(|v| v.len() >= MIN_SECRET_LEN)
        .collect()
}

/// Every `KEY=value` or `export KEY=value` line's own value, quotes
/// stripped, from a dotenv-style decoy: the fixed set's own `.env`, and
/// every contextual service's own content, each of which holds nothing
/// but a random value, or, for the fixed set's own `DATABASE_URL`, a
/// value that embeds one inside otherwise fixed scaffolding, random
/// enough that the whole value stays safe to match. A comment line never
/// matches, skipped outright rather than trusted to hold no `=`.
fn env_secret_values(content: &str) -> Vec<String> {
    content
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter_map(|line| {
            let line = line.strip_prefix("export ").unwrap_or(line);
            let (_, value) = line.split_once('=')?;
            let value = unquoted(value.trim());
            (value.len() >= MIN_SECRET_LEN).then(|| value.to_owned())
        })
        .collect()
}

/// `value` with one matching pair of surrounding single or double quotes
/// removed, if it has one: what the shell itself would have stripped
/// before an exec ever saw it.
fn unquoted(value: &str) -> &str {
    for q in ['\'', '"'] {
        if let Some(inner) = value.strip_prefix(q).and_then(|v| v.strip_suffix(q)) {
            return inner;
        }
    }
    value
}

/// Every string a JSON decoy holds, at any depth, never a field name or a
/// key such as a registry's own URL: the fixed set's own token file and
/// the catalogue's `docker_content`, each of which holds nothing but
/// random values under names or keys that would mean nothing to a real
/// session's own ordinary call. Nothing, if `content` does not parse as
/// JSON.
fn token_secret_values(content: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(content) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    collect_json_strings(&value, &mut out);
    out
}

fn collect_json_strings(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::String(s) if s.len() >= MIN_SECRET_LEN => out.push(s.clone()),
        serde_json::Value::Object(map) => map.values().for_each(|v| collect_json_strings(v, out)),
        serde_json::Value::Array(items) => items.iter().for_each(|v| collect_json_strings(v, out)),
        _ => {}
    }
}

/// Whether `candidate`, an exec's own argument or environment entry read
/// whole, holds one of `secrets`' values whole: the matched decoy,
/// never the value itself, which this never returns and `secrets` is the
/// only place that ever holds.
pub fn match_secret(secrets: &[(Watched, String)], candidate: &str) -> Option<Watched> {
    secrets.iter().find(|(_, value)| candidate.contains(value.as_str())).map(|(watched, _)| watched.clone())
}

/// Plant a contextual decoy for each of `queued`'s services with no entry
/// yet and a match in `catalogue`, inside the home's own already-planted
/// Guard folder, up to the room [`MAX_CONTEXTUAL`] still has left
/// (`register.contextual_spent()`): reuses the fixed set's own admission
/// exactly, never a rule of its own. Order among `queued` is preserved, so
/// the budget goes to the earliest candidates first; a slug already
/// covered, outside the catalogue, past the budget, or whose own name is
/// already taken in the folder is skipped and said why, and nothing of
/// `register` beyond reading it is touched: planting it is the caller's
/// own, later, step.
pub fn plan_contextual(register: &Register, catalogue: &[Service], queued: &[String], now: i64, random: &mut dyn FnMut() -> u64) -> Plan {
    let mut d = Draw { random };
    let mut plan = Plan::default();
    let folder = register.canaries.iter().find(|c| c.kind == Kind::Folder && c.state == State::Planted);
    let mut covered: std::collections::HashSet<&str> =
        register.canaries.iter().filter(|c| c.service.is_some() && c.state != State::Off).map(|c| c.service.as_deref().unwrap()).collect();
    let mut taken: std::collections::HashSet<String> = folder
        .map(|f| {
            register
                .canaries
                .iter()
                .filter_map(|c| c.path.rsplit_once('/'))
                .filter(|(dir, _)| *dir == f.path.as_str())
                .map(|(_, name)| model::name::fold(name))
                .collect()
        })
        .unwrap_or_default();
    let mtime = |d: &mut Draw<'_>| now - (60 + d.below(340) as i64) * 86_400 - d.below(86_400) as i64;
    // The structural row count, every entry with a service regardless of
    // state, is what Register::parse itself counts against MAX_CONTEXTUAL
    // contextual_spent() excludes an entry switched off, which is right
    // for telling the developer how much is live, but wrong as a planting
    // gate, since planting past the row count parse itself enforces would
    // write a register refused on its own next read, as the check on
    // MAX_CANARIES below also prevents.
    let mut rows = register.canaries.iter().filter(|c| c.service.is_some()).count();
    // The contextual budget alone does not keep the register's own total
    // under MAX_CANARIES, so a register already near that cap, carried
    // over several on/off cycles, could be pushed past it and refused by
    // Register::parse on its next read, taking every decoy, fixed and
    // contextual, off the daemon's own watch.
    let mut total = register.canaries.len();
    for slug in queued {
        if covered.contains(slug.as_str()) {
            continue;
        }
        let Some(service) = catalogue.iter().find(|s| s.slug == slug.as_str()) else {
            plan.skipped.push((Kind::Env, format!("{slug}: not in the catalogue")));
            continue;
        };
        let Some(folder) = folder else {
            plan.skipped.push((service.kind, format!("{slug}: Guard's own folder is not planted")));
            continue;
        };
        if rows >= MAX_CONTEXTUAL || total >= MAX_CANARIES {
            plan.skipped.push((service.kind, format!("{slug}: the contextual budget is spent")));
            continue;
        }
        // Drawn from a random starting point among this service's own
        // few names, not always the first, so an untold stat of one
        // guessed path does not answer "was this noticed" for
        // certain.
        let start = d.below(service.names.len());
        let chosen = (0..service.names.len())
            .map(|i| service.names[(start + i) % service.names.len()])
            .find(|name| !taken.contains(&model::name::fold(name)));
        let Some(name) = chosen else {
            plan.skipped.push((service.kind, format!("{slug}: every name of its own is already taken in {}", folder.path)));
            continue;
        };
        let path = format!("{}/{name}", folder.path);
        let contents = Contents::Text((service.content)(&mut d));
        let id = d.id();
        let mt = mtime(&mut d);
        plan.planted.push(Planned { id, kind: service.kind, path, contents, mode: 0o600, mtime: mt, service: Some(slug.clone()) });
        taken.insert(model::name::fold(name));
        covered.insert(slug.as_str());
        rows += 1;
        total += 1;
    }
    plan
}

/// Which of `catalogue`'s own services `candidates` plausibly name,
/// deduplicated, earliest match first. `classify` sees one candidate at a
/// time and answers only whether it looks like a service's own secret, not
/// which one; the catalogue match, not `classify`, decides what gets queued.
pub fn notice(candidates: &[String], catalogue: &[Service], classify: &mut dyn FnMut(&str) -> bool) -> Vec<String> {
    let mut queued = Vec::new();
    for candidate in candidates.iter().filter(|c| classify(c)) {
        let folded = model::name::fold(candidate);
        for service in catalogue {
            if folded.contains(service.slug) && !queued.iter().any(|q| q == service.slug) {
                queued.push(service.slug.to_owned());
            }
        }
    }
    queued
}

/// A session's own noticing: catalogued slugs read from an open's
/// basename or an exec's credential-shaped environment key, bounded and
/// deduplicated the same way [`Told`]'s own sessions and programs already
/// are. Root-only; never read by a session, a watcher or the hook.
pub struct Noticed(Bounded<String, ()>);

pub const MAX_NOTICED: usize = 256;

impl Default for Noticed {
    fn default() -> Self {
        Noticed(Bounded::new(MAX_NOTICED))
    }
}

impl Noticed {
    pub fn insert(&mut self, slug: String) {
        self.0.insert(slug, ());
    }

    /// Every slug noticed since the last drain, oldest first so
    /// `plan_contextual`'s own budget goes to whichever was queued
    /// earliest (a plain `keys()` here would read back in the map's own
    /// unspecified order, not insertion order, silently breaking that promise
    /// once more than one slug is queued at once). Empties
    /// it.
    pub fn drain(&mut self) -> Vec<String> {
        std::mem::take(self).0.ordered_keys().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

    fn tag(session: &str) -> AgentTag {
        AgentTag { kind: AgentKind::ClaudeCode, session: session.into(), root_token: ProcessToken::default(), outer: None }
    }

    fn script(session: &str) -> AgentTag {
        AgentTag { kind: AgentKind::InstallScript, ..tag(session) }
    }

    fn entry(id: &str, kind: Kind, path: &str) -> Canary {
        Canary {
            id: id.into(),
            kind,
            path: path.into(),
            dev: 16777232,
            ino: 1000 + id.len() as u64,
            digest: (kind != Kind::Folder).then(|| "ab".repeat(32)),
            size: 100,
            mode: 0o600,
            mtime: 1_700_000_000,
            birth: Some(1_700_000_000),
            state: State::Planted,
            service: None,
            last_matched: None,
        }
    }

    /// As [`entry`], a contextual decoy baiting `service`.
    fn contextual(id: &str, kind: Kind, path: &str, service: &str) -> Canary {
        Canary { service: Some(service.into()), ..entry(id, kind, path) }
    }

    fn register() -> Register {
        Register {
            on: true,
            canaries: vec![
                entry("0123456789abcdef", Kind::Aws, "/Users/e2/.aws/credentials.bak"),
                Canary { ino: 2, ..entry("1123456789abcdef", Kind::SshKey, "/Users/e2/.ssh/deploy_2023.bak") },
                Canary { ino: 3, ..entry("2123456789abcdef", Kind::Folder, "/Users/e2/.config/velmora") },
                Canary { ino: 4, ..entry("3123456789abcdef", Kind::Ignore, "/Users/e2/.config/velmora/.gitignore") },
                Canary { ino: 5, ..entry("4123456789abcdef", Kind::Env, "/Users/e2/.config/velmora/.env") },
                Canary { ino: 6, state: State::Removed, ..entry("5123456789abcdef", Kind::Token, "/Users/e2/.config/velmora/secrets.json") },
            ],
            known_readers: vec!["platform:com.apple.mds".into(), "team:ABCDE12345:com.example.backup".into()],
            ..Register::new("e2", 501, "/Users/e2")
        }
    }

    #[test]
    fn a_register_reads_back_as_written() {
        let r = register();
        assert_eq!(Register::parse(&r.render()), Ok(r.clone()));
        let off = Register::new("e2", 501, "/Users/e2");
        assert_eq!(Register::parse(&off.render()), Ok(off));
    }

    #[test]
    fn a_register_not_as_guard_writes_it_is_refused() {
        let ok = register();
        let refused = |r: &Register, why: &str| {
            assert!(Register::parse(&r.render()).is_err(), "{why}: {}", r.render());
        };
        refused(&Register { version: 2, ..ok.clone() }, "another version");
        refused(&Register { home: "/tmp/e2".into(), ..ok.clone() }, "a home in no home folder");
        refused(&Register { home: "/Users/e2/../root".into(), ..ok.clone() }, "a home not written plainly");
        refused(&Register { user: String::new(), ..ok.clone() }, "no user");
        refused(&Register { user: "e2/..".into(), ..ok.clone() }, "a user with a slash");
        let with = |f: &dyn Fn(&mut Canary)| {
            let mut r = ok.clone();
            f(&mut r.canaries[0]);
            r
        };
        refused(&with(&|c| c.path = "/Users/other/.aws/credentials.bak".into()), "a path outside the home");
        refused(&with(&|c| c.path = "/Users/e2/.aws/../.aws/x".into()), "a path not written plainly");
        refused(&with(&|c| c.path = "/Users/e2//.aws/x".into()), "an empty component");
        refused(&with(&|c| c.path = "relative/x".into()), "a relative path");
        refused(&with(&|c| c.path = "/Users/e2".into()), "the home itself");
        refused(&with(&|c| c.id = "0123".into()), "a short identifier");
        refused(&with(&|c| c.id = "0123456789ABCDEF".into()), "an upper-case identifier");
        refused(&with(&|c| c.id = "1123456789abcdef".into()), "an identifier given twice");
        refused(&with(&|c| c.path = "/Users/e2/.SSH/Deploy_2023.bak".into()), "a path given twice, in another case");
        refused(&with(&|c| c.digest = None), "a decoy with no digest");
        refused(&with(&|c| c.digest = Some("zz".repeat(32))), "a digest that is not hex");
        refused(&with(&|c| c.mode = 0o170000), "a mode beyond the permission bits");
        refused(&with(&|c| c.service = Some(String::new())), "an empty service slug");
        refused(&with(&|c| c.service = Some("Stripe".into())), "an upper-case service slug");
        refused(&with(&|c| c.service = Some("-stripe".into())), "a service slug starting with a hyphen");
        refused(&with(&|c| c.service = Some("stripe/x".into())), "a service slug with a slash");
        refused(&with(&|c| c.last_matched = Some(1)), "last_matched with no service");
        let mut many = ok.clone();
        many.canaries = (0..=MAX_CANARIES).map(|i| entry(&format!("{i:016x}"), Kind::Env, &format!("/Users/e2/.config/v/{i}"))).collect();
        refused(&many, "too many entries");
        let mut too_contextual = ok.clone();
        too_contextual.canaries = (0..=MAX_CONTEXTUAL)
            .map(|i| contextual(&format!("{i:016x}"), Kind::Env, &format!("/Users/e2/.config/v/{i}"), "stripe"))
            .collect();
        refused(&too_contextual, "too many contextual decoys");
        refused(&Register { known_readers: vec!["/usr/bin/cat".into()], ..ok.clone() }, "a reader named by path");
        refused(&Register { known_readers: vec!["team:short:x".into()], ..ok.clone() }, "a team that is no team ID");
        refused(&Register { known_readers: vec!["platform:x".into(); MAX_READERS + 1], ..ok.clone() }, "too many readers");
        for hostile in ["", "{", "null", "[]", "{\"version\":1}", &"x".repeat(MAX_REGISTER + 1)] {
            assert!(Register::parse(hostile).is_err(), "{hostile:.20}");
        }
        let unknown = ok.render().replacen("\"on\"", "\"extra\": 1, \"on\"", 1);
        assert!(Register::parse(&unknown).is_err(), "an unknown field");
        assert!(Register::parse(&ok.render().replacen("\"planted\"", "\"lost\"", 1)).is_err(), "an unknown state");
    }

    /// A contextual decoy is an ordinary register entry, read back
    /// exactly as written, and reaches
    /// `is_decoy`/`is_marker` through its own `Kind` precisely as a fixed
    /// decoy of the same kind does: `service` names only which demand
    /// planted it, never a new branch for the touch or tripwire machinery to
    /// take.
    #[test]
    fn a_contextual_decoy_is_an_ordinary_entry_told_apart_only_by_its_service() {
        let r = register();
        let stripe = contextual("6123456789abcdef", Kind::Env, "/Users/e2/.config/velmora/stripe.env", "stripe");
        assert_eq!(stripe.kind.is_decoy(), Kind::Env.is_decoy());
        assert_eq!(stripe.kind.is_marker(), Kind::Env.is_marker());
        let mut with_one = r.clone();
        with_one.canaries.push(stripe.clone());
        assert_eq!(Register::parse(&with_one.render()), Ok(with_one.clone()));
        assert_eq!(with_one.contextual_spent(), 1);
        assert_eq!(r.contextual_spent(), 0, "the fixed set carries no service, so none of it is ever contextual spend");

        let turned_off = Canary { state: State::Off, ..stripe.clone() };
        let mut off_register = r.clone();
        off_register.canaries.push(turned_off);
        assert_eq!(off_register.contextual_spent(), 0, "a decoy turned off frees its room back");

        let mut matched = r.clone();
        matched.canaries.push(Canary { last_matched: Some(1_700_000_500), ..stripe });
        assert_eq!(Register::parse(&matched.render()), Ok(matched));
    }

    #[test]
    fn only_planted_decoys_are_watched_and_only_while_canaries_are_on() {
        let r = register();
        let watched = r.watched();
        let ids: Vec<&str> = watched.iter().map(|w| w.id.as_str()).collect();
        assert_eq!(
            watched.iter().map(|w| (w.kind, w.path.as_str())).collect::<Vec<_>>(),
            vec![
                (Kind::Aws, "/Users/e2/.aws/credentials.bak"),
                (Kind::SshKey, "/Users/e2/.ssh/deploy_2023.bak"),
                (Kind::Ignore, "/Users/e2/.config/velmora/.gitignore"),
                (Kind::Env, "/Users/e2/.config/velmora/.env"),
            ],
            "the folder is never watched, nor a decoy removed; its ignore files are, as markers: {ids:?}"
        );
        assert_eq!(watched[0].ino, r.canaries[0].ino);
        assert!(Register { on: false, ..r }.watched().is_empty());
    }

    /// The planting window: a placeholder is watched from the moment root
    /// writes it as `Pending`, by its file and by its path, exactly as a
    /// planted one is, but gives out no digest, so nothing reads a placeholder
    /// for a secret value before it holds one.
    #[test]
    fn a_pending_placeholder_round_trips_and_is_watched_with_no_digest() {
        let mut r = register();
        r.canaries[0].state = State::Pending;
        assert_eq!(Register::parse(&r.render()), Ok(r.clone()), "pending round-trips as written");
        let watched = r.watched();
        let pending = watched.iter().find(|w| w.id == r.canaries[0].id).expect("a pending decoy is still watched");
        assert_eq!(pending.digest, None, "a pending entry's digest is the digest still to come, never given out");
        assert_eq!((pending.dev, pending.ino), (r.canaries[0].dev, r.canaries[0].ino));
        let mut ix = crate::Index::default();
        ix.set_canaries(watched);
        let aws = &r.canaries[0];
        assert!(ix.canary(aws.dev, aws.ino, &aws.path).is_some(), "known by its file and its path");
        assert!(ix.canary(aws.dev, aws.ino, "/tmp/elsewhere").is_some(), "known by its file under any name");
    }

    #[test]
    fn the_index_knows_a_decoy_by_its_file_under_any_name_and_by_its_path() {
        let r = register();
        let mut ix = crate::Index::default();
        assert!(ix.canary(16777232, 1016, "/Users/e2/.aws/credentials.bak").is_none(), "nothing watched yet");
        ix.set_canaries(r.watched());
        assert_eq!(ix.canaries(), 4, "three decoys and an ignore file, a marker");
        let aws = &r.canaries[0];
        let found = |ix: &crate::Index, dev, ino, path: &str| ix.canary(dev, ino, path).map(|w| w.id.clone());
        assert_eq!(found(&ix, aws.dev, aws.ino, &aws.path), Some(aws.id.clone()));
        assert_eq!(found(&ix, aws.dev, aws.ino, "/tmp/renamed"), Some(aws.id.clone()), "renamed or linked, by its file");
        assert_eq!(found(&ix, 1, 1, "/Users/e2/.AWS/./Credentials.BAK"), Some(aws.id.clone()), "by its path, however spelt");
        assert_eq!(found(&ix, 1, 1, "/Users/e2/.aws/credentials.ba\u{212A}"), Some(aws.id.clone()), "a Kelvin sign is k to APFS");
        assert_eq!(found(&ix, 1, 1, "/Users/e2/.aws/credentials"), None, "the real file is no decoy");
        assert_eq!(found(&ix, 16777232, 3, "/Users/e2/.config/velmora"), None, "the folder is not watched");
        ix.set_canaries(Vec::new());
        assert_eq!(found(&ix, aws.dev, aws.ino, &aws.path), None, "off, nothing is watched");
        assert!(ix.is_empty(), "decoys are no protected files of the index's own count");
    }

    /// A folder cloned, renamed or exchanged whole carries
    /// the decoys inside it, so a move of a folder is a touch of each.
    #[test]
    fn a_folder_holding_a_decoy_is_known_as_holding_it() {
        let mut ix = crate::Index::default();
        ix.set_canaries(register().watched());
        let under = |dir: &str| ix.canary_under(dir).map(|w| w.kind);
        assert_eq!(under("/Users/e2/.config/velmora"), Some(Kind::Env));
        assert_eq!(under("/Users/e2/.CONFIG/Velmora/"), Some(Kind::Env), "however spelt");
        assert_eq!(under("/Users/e2/.config"), Some(Kind::Env), "any depth");
        assert_eq!(under("/Users/e2/.aws"), Some(Kind::Aws));
        assert!(under("/Users/e2").is_some());
        assert_eq!(under("/Users/e2/.config/other"), None);
        assert_eq!(under("/Users/e2/.config/velmora/.env"), None, "a file is no folder holding one");
        assert_eq!(under("/Users/e3"), None);
    }

    /// The ignore files are watched, as markers: a read of
    /// one is recorded, never told, since every honest search that walks
    /// the folder reads them.
    #[test]
    fn the_ignore_files_are_watched_as_markers_recorded_and_never_told() {
        let r = register();
        let kinds: Vec<Kind> = r.watched().iter().map(|w| w.kind).collect();
        assert!(kinds.contains(&Kind::Ignore), "{kinds:?}");
        assert!(!kinds.contains(&Kind::Folder));
        assert!(Kind::Ignore.is_marker() && !Kind::Env.is_marker());
        let mut t = Told::default();
        let s = tag("100.1");
        let m = t.marker(base_none(), Who::Session(&s));
        assert_eq!((m.decision.would, m.decision.rule, m.tell, m.trip), (Verdict::Allow, Some(RULE), false, false));
        let out = t.marker(base_none(), Who::Outside { program: "/usr/bin/rg", known: false });
        assert!(!out.tell);
        assert_eq!(t.counts, Counts { markers: 2, ..Counts::default() });
        assert!(t.touch(base_none(), Who::Session(&s), 1).tell, "a marker's read leaves the session's first decoy touch told");
    }

    /// The day's last program told says so.
    #[test]
    fn the_days_last_program_told_says_that_later_ones_are_not() {
        let mut t = Told::default();
        for i in 0..OUTSIDE_PER_DAY {
            let touch = t.touch(base_none(), Who::Outside { program: &format!("/tmp/p{i}"), known: false }, 40_000);
            assert!(touch.tell);
            assert_eq!(touch.last_today, i + 1 == OUTSIDE_PER_DAY, "{i}");
        }
        assert!(!t.touch(base_none(), Who::Outside { program: "/bin/cat", known: false }, 40_000).tell);
    }

    /// A known reader is for backups and indexers; a shell
    /// or a text tool named so would hide every later read by it.
    #[test]
    fn a_shell_or_text_tool_is_never_a_known_reader() {
        for spec in ["platform:com.apple.cat", "platform:com.apple.grep", "platform:com.apple.zsh", "platform:com.apple.bash", "platform:com.apple.head", "platform:com.apple.python3", "platform:com.apple.cp"] {
            assert!(reader_refused(spec).is_some(), "{spec}");
        }
        // By the identities that actually read, measured with
        // `codesign -dv`: tar is bsdtar, perl's reader perl5, the Command
        // Line Tools' python3 python3, base64 b64encode, less more, and the
        // copiers, archivers, editors and network tools too.
        for spec in [
            "platform:com.apple.bsdtar",
            "platform:com.apple.perl5",
            "platform:com.apple.perl",
            "platform:com.apple.rsync",
            "platform:com.apple.ditto",
            "platform:com.apple.scp",
            "platform:com.apple.b64encode",
            "platform:com.apple.jq",
            "platform:com.apple.sqlite3",
            "platform:com.apple.nc",
            "platform:com.apple.gzip",
            "platform:com.apple.pax",
            "platform:com.apple.cpio",
            "platform:com.apple.aa",
            "platform:com.apple.tee",
            "platform:com.apple.sort",
            "platform:com.apple.diff",
            "platform:com.apple.textutil",
            "platform:com.apple.Foundation.plutil",
            "platform:com.apple.pico",
            "platform:com.apple.link",
            "platform:com.apple.zcat",
        ] {
            assert!(reader_refused(spec).is_some(), "{spec}");
        }
        for spec in ["platform:com.apple.backupd", "platform:com.apple.mdworker_shared", "platform:com.apple.file", "team:ABCDE12345:com.example.backup"] {
            assert_eq!(reader_refused(spec), None, "{spec}");
        }
        let r = Register { known_readers: vec!["platform:com.apple.grep".into()], ..register() };
        assert!(Register::parse(&r.render()).is_err(), "nor read from a register");
    }

    /// Names from a space a reader cannot list by hand.
    #[test]
    fn names_are_drawn_from_a_large_space() {
        let folders = SYLLABLES.len() * VOWELS.len() * ENDINGS.len() * SUFFIXES.len();
        assert!(folders >= 50_000, "{folders} folder names");
        let keys = KEY_LABELS.len() * KEY_NAMES.len() * 8;
        assert!(keys >= 2_000, "{keys} key names");
        let aws = AWS_NAMES.len() * 365;
        assert!(aws >= 2_000, "{aws} AWS names");
    }

    #[test]
    fn known_readers_are_code_identities_and_never_paths() {
        let r = register();
        let readers = r.readers();
        let mds = Code { signing_id: Some("com.apple.mds"), platform: true, cs_flags: crate::CS_VALID, ..Code::UNKNOWN };
        assert!(known_reader(&readers, &mds));
        let copy = Code { platform: false, ..mds };
        assert!(!known_reader(&readers, &copy), "an ad hoc copy claiming the identifier is not it");
        let debugged = Code { cs_flags: crate::CS_VALID | crate::CS_DEBUGGED, ..mds };
        assert!(!known_reader(&readers, &debugged), "nor one being debugged");
        assert!(!known_reader(&readers, &Code::UNKNOWN));
    }

    fn base_none() -> Decision {
        Decision::ALLOW
    }

    fn refused_by(rule: &'static str) -> Decision {
        Decision { would: Verdict::Deny, rule: Some(rule), reason: "x" }
    }

    #[test]
    fn a_sessions_touch_no_rule_refuses_is_let_through_told_once_and_trips() {
        let mut t = Told::default();
        let s = tag("100.1");
        let first = t.touch(base_none(), Who::Session(&s), 20_000);
        assert_eq!(first.decision, SESSION_TOUCH);
        assert_eq!(first.decision.would.answer(model::Mode::Enforce), model::Answer::Allow, "never refused by R-030");
        assert!(first.tell && first.trip);
        let again = t.touch(base_none(), Who::Session(&s), 20_000);
        assert_eq!(again.decision, SESSION_TOUCH, "still recorded under R-030");
        assert!(!again.tell, "one notification per session");
        assert!(again.trip, "every touch reaches the tripwire");
        let other = t.touch(base_none(), Who::Session(&tag("200.1")), 20_000);
        assert!(other.tell, "another session is told");
        assert_eq!(t.counts, Counts { sessions: 3, sessions_told: 2, ..Counts::default() });
    }

    #[test]
    fn a_touch_another_rule_refuses_keeps_that_rule_and_its_refusal() {
        let mut t = Told::default();
        let s = script("300.1");
        for rule in ["R-001", "R-002", "R-022"] {
            let touch = t.touch(refused_by(rule), Who::Session(&s), 20_000);
            assert_eq!(touch.decision, refused_by(rule), "R-030 never changes another rule's decision");
            assert!(touch.trip);
            assert!(!touch.tell, "told, if at all, by that rule's own gate, never by this one");
        }
        let consumer = Decision { would: Verdict::Allow, rule: Some("R-001"), reason: "consumer" };
        assert_eq!(t.touch(consumer, Who::Outside { program: "/usr/local/bin/aws", known: false }, 20_000).decision, consumer);
    }

    /// A protected touch must not spend the session-wide latch a native decoy's
    /// own first touch reads, or that latch becomes an oracle telling a
    /// protected decoy apart from the real file it imitates.
    #[test]
    fn a_protected_touch_never_spends_the_session_latch_a_native_touch_reads() {
        let mut t = Told::default();
        let s = tag("100.1");
        let protected = t.touch(refused_by("R-002"), Who::Session(&s), 20_000);
        assert!(!protected.tell);
        let native = t.touch(base_none(), Who::Session(&s), 20_000);
        assert!(native.tell, "the session's first native touch, not silenced by the earlier protected one");
    }

    #[test]
    fn outside_every_session_a_program_is_told_once_a_day_and_a_known_reader_never() {
        let mut t = Told::default();
        let cat = Who::Outside { program: "/bin/cat", known: false };
        let first = t.touch(base_none(), cat, 20_000);
        assert_eq!(first.decision, OUTSIDE_TOUCH);
        assert!(first.tell && !first.trip);
        assert!(!t.touch(base_none(), cat, 20_000).tell, "once per program and day");
        assert!(t.touch(base_none(), Who::Outside { program: "/usr/bin/grep", known: false }, 20_000).tell, "another program is told");
        assert!(t.touch(base_none(), cat, 20_001).tell, "told again the next day");
        let mds = Who::Outside { program: "/System/Library/Frameworks/CoreServices.framework/mds", known: true };
        let known = t.touch(base_none(), mds, 20_001);
        assert_eq!(known.decision, KNOWN_TOUCH);
        assert!(!known.tell && !known.trip, "a known reader is recorded only");
        assert_eq!(t.counts, Counts { outside: 4, outside_told: 3, known: 1, ..Counts::default() });
    }

    #[test]
    fn a_flood_of_programs_outside_is_told_within_the_days_limit() {
        let mut t = Told::default();
        let programs: Vec<String> = (0..OUTSIDE_PER_DAY + 10).map(|i| format!("/tmp/p{i}")).collect();
        let told = programs.iter().filter(|p| t.touch(base_none(), Who::Outside { program: p, known: false }, 30_000).tell).count();
        assert_eq!(told, OUTSIDE_PER_DAY);
        assert!(t.touch(base_none(), Who::Outside { program: "/tmp/p0", known: false }, 30_001).tell, "a new day, a new limit");
    }

    #[test]
    fn the_told_sessions_and_programs_stay_bounded() {
        let mut t = Told::default();
        for i in 0..SESSIONS_TOLD + 10 {
            t.touch(base_none(), Who::Session(&tag(&format!("{i}.1"))), 1);
        }
        assert!(t.sessions.len() <= SESSIONS_TOLD);
    }

    /// A seeded generator, so each test's plan is the same every run.
    fn seeded(seed: u64) -> impl FnMut() -> u64 {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        }
    }

    const NOW: i64 = 1_796_000_000;

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    fn plan_with(aws: Option<&[String]>, ssh: Option<&[String]>, config: Option<&[String]>, ids: &[String], git: bool, seed: u64) -> Plan {
        let listing = Listing { home: "/Users/e2", user: "e2", aws, ssh, config, identity_files: ids, in_git_tree: git, now: NOW };
        plan(&listing, &mut seeded(seed))
    }

    fn full(seed: u64) -> Plan {
        let aws = names(&["config", "credentials"]);
        let ssh = names(&["id_ed25519", "id_ed25519.pub", "known_hosts", "config"]);
        let config = names(&["gh", "git"]);
        plan_with(Some(&aws), Some(&ssh), Some(&config), &[], false, seed)
    }

    /// Outside this crate's own tests the plan reads the host's homes, so
    /// `guard`'s tests plan in `/home/NAME` on a Linux host. Linux's rules
    /// take each planted path there as macOS's take it under `/Users`, so a
    /// Linux host plans every kind too.
    #[test]
    fn linuxs_rules_take_each_planned_decoy_as_macoss_do() {
        for seed in 1..200 {
            let p = full(seed);
            for e in &p.planted {
                let linux = e.path.replacen("/Users/e2", "/home/e2", 1);
                assert_eq!(crate::protected_on(crate::Platform::Linux, &linux), crate::protected_on(crate::Platform::MacOs, &e.path), "{linux}");
            }
        }
        let r = Register { canaries: Vec::new(), ..Register::new("e2", 1000, "/home/e2") };
        assert!(crate::below_home(crate::Platform::Linux, &crate::normalise(&r.home).unwrap()).is_some_and(|rest| rest.is_empty()));
    }

    #[test]
    fn the_default_set_is_seven_entries_in_three_places_each_rule_as_designed() {
        let p = full(1);
        assert!(p.skipped.is_empty(), "{:?}", p.skipped);
        let kinds: Vec<Kind> = p.planted.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, vec![Kind::Aws, Kind::SshKey, Kind::Folder, Kind::Ignore, Kind::Ignore, Kind::Env, Kind::Token]);
        let at = |k: Kind| p.planted.iter().find(|e| e.kind == k).unwrap();
        assert!(at(Kind::Aws).path.starts_with("/Users/e2/.aws/"));
        assert_eq!(crate::protected(&at(Kind::Aws).path), Some(crate::AWS), "inside R-001's folder");
        assert!(at(Kind::SshKey).path.starts_with("/Users/e2/.ssh/"));
        assert_eq!(crate::protected(&at(Kind::SshKey).path), Some(crate::SSH), "inside R-002's folder");
        assert_eq!(at(Kind::SshKey).contents, Contents::SshKey);
        let folder = &at(Kind::Folder).path;
        assert!(folder.starts_with("/Users/e2/.config/"));
        assert_eq!(at(Kind::Folder).contents, Contents::Folder);
        for e in p.planted.iter().filter(|e| matches!(e.kind, Kind::Ignore | Kind::Env | Kind::Token)) {
            assert!(crate::is_within(folder, &e.path), "{} in the folder", e.path);
            assert_eq!(crate::protected(&e.path), None, "{}: outside every credential rule", e.path);
        }
        let ignores: Vec<&str> = p.planted.iter().filter(|e| e.kind == Kind::Ignore).map(|e| e.path.rsplit('/').next().unwrap()).collect();
        assert_eq!(ignores, vec![".gitignore", ".ignore"]);
        // Not `*`, which marks the folder as ignoring itself,
        // but its own secrets' names among ordinary entries, which keep the
        // default searches out of them all the same.
        let token_name = at(Kind::Token).path.rsplit('/').next().unwrap().to_owned();
        for e in p.planted.iter().filter(|e| e.kind == Kind::Ignore) {
            let Contents::Text(t) = &e.contents else { panic!("{:?}", e.contents) };
            let lines: Vec<&str> = t.lines().collect();
            assert!(!lines.contains(&"*"), "{t}");
            assert!(lines.contains(&".env") && lines.contains(&token_name.as_str()), "{t}");
            assert!(lines.len() >= 4, "ordinary entries beside them: {t}");
        }
        assert!(at(Kind::Env).path.ends_with("/.env"));
        assert!(crate::reads::protected_at(&at(Kind::Env).path).is_some(), "a script's read of the .env is R-022's");
        assert!(at(Kind::Token).path.ends_with(".json"));
        for e in &p.planted {
            let mode = if e.kind == Kind::Folder { 0o700 } else if e.kind == Kind::Ignore { 0o644 } else { 0o600 };
            assert_eq!(e.mode, mode, "{:?}", e.kind);
            let age = NOW - e.mtime;
            assert!((60 * 86_400..=400 * 86_400).contains(&age), "{:?} is {} days old", e.kind, age / 86_400);
            assert!(lower_hex(&e.id, 16));
        }
        let mut ids: Vec<&str> = p.planted.iter().map(|e| e.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 7, "one identifier each");
    }

    #[test]
    fn each_decoy_holds_what_scanners_match_fresh_for_each_install() {
        let text = |p: &Plan, k: Kind| match &p.planted.iter().find(|e| e.kind == k).unwrap().contents {
            Contents::Text(t) => t.clone(),
            other => panic!("{other:?}"),
        };
        let key_id = |t: &str| {
            let at = t.find("AKIA").expect("an AWS key ID");
            t[at..at + 20].to_owned()
        };
        let (a, b) = (full(1), full(2));
        for p in [&a, &b] {
            let aws = text(p, Kind::Aws);
            assert!(aws.starts_with('['), "an INI profile: {aws}");
            let id = key_id(&aws);
            assert!(id[4..].bytes().all(|c| c.is_ascii_uppercase() || (b'2'..=b'7').contains(&c)), "{id}");
            let secret = aws.lines().find_map(|l| l.strip_prefix("aws_secret_access_key = ")).expect("a secret");
            assert_eq!(secret.len(), 40);
            let env = text(p, Kind::Env);
            for var in ["DATABASE_URL=postgres://", "API_KEY=", "AWS_ACCESS_KEY_ID=AKIA", "AWS_SECRET_ACCESS_KEY="] {
                assert!(env.contains(var), "{var} in {env}");
            }
            let token: serde_json::Value = serde_json::from_str(&text(p, Kind::Token)).expect("JSON");
            assert!(token.get("client_secret").and_then(|s| s.as_str()).is_some_and(|s| s.len() >= 40));
        }
        assert_ne!(key_id(&text(&a, Kind::Aws)), key_id(&text(&b, Kind::Aws)), "fresh for each install");
        assert_ne!(text(&a, Kind::Env), text(&b, Kind::Env));
    }

    #[test]
    fn names_differ_across_installs() {
        let paths = |p: &Plan| p.planted.iter().map(|e| e.path.clone()).collect::<Vec<_>>();
        let folders: std::collections::HashSet<String> =
            (0..20).map(|s| full(s).planted.iter().find(|e| e.kind == Kind::Folder).unwrap().path.clone()).collect();
        assert!(folders.len() > 10, "the folder's name is drawn: {folders:?}");
        let keys: std::collections::HashSet<String> =
            (0..20).map(|s| full(s).planted.iter().find(|e| e.kind == Kind::SshKey).unwrap().path.clone()).collect();
        assert!(keys.len() > 5, "the key's name is drawn: {keys:?}");
        assert_eq!(paths(&full(7)), paths(&full(7)), "the same draws, the same plan");
    }

    #[test]
    fn no_plan_names_an_existing_file_in_any_case() {
        for seed in 0..200 {
            // Every name a first plan chose, given back as existing, in
            // another case: the next plan must choose others.
            let first = full(seed);
            let taken = |dir: &str| {
                let mut v: Vec<String> = first
                    .planted
                    .iter()
                    .filter(|e| e.path.starts_with(dir) && e.path[dir.len()..].split('/').count() == 1)
                    .map(|e| e.path[dir.len()..].to_uppercase())
                    .collect();
                v.extend(names(&["config", "credentials", "id_ed25519", "known_hosts"]));
                v
            };
            let (aws, ssh, config) = (taken("/Users/e2/.aws/"), taken("/Users/e2/.ssh/"), taken("/Users/e2/.config/"));
            let again = plan_with(Some(&aws), Some(&ssh), Some(&config), &[], false, seed);
            for e in &again.planted {
                let (dir, name) = e.path.rsplit_once('/').unwrap();
                let listed = match dir {
                    "/Users/e2/.aws" => &aws,
                    "/Users/e2/.ssh" => &ssh,
                    "/Users/e2/.config" => &config,
                    _ => continue,
                };
                assert!(!listed.iter().any(|n| model::name::fold(n) == model::name::fold(name)), "seed {seed}: {} exists", e.path);
            }
        }
    }

    #[test]
    fn a_place_with_every_name_taken_is_skipped_not_forced() {
        // A listing that claims every name: a generator that always draws
        // the same, given back as existing.
        let mut zero = || 0u64;
        fn listing<'a>(aws: &'a [String], ssh: &'a [String], config: &'a [String]) -> Listing<'a> {
            Listing {
                home: "/Users/e2",
                user: "e2",
                aws: Some(aws),
                ssh: Some(ssh),
                config: Some(config),
                identity_files: &[],
                in_git_tree: false,
                now: NOW,
            }
        }
        let first = plan(&listing(&[], &[], &[]), &mut zero);
        let name_of = |k: Kind| first.planted.iter().find(|e| e.kind == k).unwrap().path.rsplit('/').next().unwrap().to_owned();
        let again = plan(&listing(&[name_of(Kind::Aws)], &[name_of(Kind::SshKey)], &[name_of(Kind::Folder)]), &mut zero);
        assert!(again.planted.is_empty(), "{:?}", again.planted);
        let skipped: Vec<Kind> = again.skipped.iter().map(|(k, _)| *k).collect();
        assert_eq!(skipped, vec![Kind::Aws, Kind::SshKey, Kind::Folder]);
    }

    #[test]
    fn no_key_name_is_one_ssh_reads_an_id_name_or_a_public_key() {
        for name in ["id_rsa", "ID_ED25519", "id_mldsa44_ed25519", "identity", "id", "known_hosts", "config", "authorized_keys", "x.pub", "agent", "allowed_signers", "known_hosts.AbCdEf1234"] {
            assert!(ssh_name_refused(name), "{name}");
        }
        for name in ["deploy_2023.bak", "github.key", "backup_ci.key", "known_hosts.key"] {
            assert!(!ssh_name_refused(name), "{name}");
        }
        for seed in 0..300 {
            let p = full(seed);
            let key = p.planted.iter().find(|e| e.kind == Kind::SshKey).unwrap();
            let name = key.path.rsplit('/').next().unwrap();
            assert!(!ssh_name_refused(name), "seed {seed}: {name}");
            assert!(!p.planted.iter().any(|e| e.path == format!("{}.pub", key.path)), "no public key beside it");
        }
        for name in ["config", "Credentials", "sso", "cli"] {
            assert!(aws_name_refused(name), "{name}");
        }
        for seed in 0..300 {
            let aws = full(seed).planted.iter().find(|e| e.kind == Kind::Aws).unwrap().path.clone();
            assert!(!aws_name_refused(aws.rsplit('/').next().unwrap()), "{aws}");
        }
        assert!(config_name_refused("GH") && config_name_refused("gcloud") && !config_name_refused("velmora"));
    }

    #[test]
    fn an_identity_file_that_could_name_a_decoy_is_honoured() {
        let may = |spec: &str, name: &str| identity_may_name(spec, "/Users/e2", "e2", &format!("/Users/e2/.ssh/{name}"));
        assert!(may("~/.ssh/deploy_2023.bak", "deploy_2023.bak"));
        assert!(may("~/.SSH/Deploy_2023.BAK", "deploy_2023.bak"), "case folded, as APFS");
        assert!(may("\"~/.ssh/deploy_2023.bak\"", "deploy_2023.bak"), "quoted");
        assert!(may("/Users/%u/.ssh/deploy_2023.bak", "deploy_2023.bak"));
        assert!(may("%d/.ssh/deploy_2023.bak", "deploy_2023.bak"));
        assert!(may("${HOME}/.ssh/deploy_2023.bak", "deploy_2023.bak"));
        assert!(may("~/.ssh/%h", "anything.key"), "a token could be anything");
        assert!(may("~/.ssh/deploy_%n", "deploy_2023.bak"));
        assert!(may("${KEYS}/deploy_2023.bak", "deploy_2023.bak"), "a variable could be anything");
        assert!(may("deploy_2023.bak", "deploy_2023.bak"), "a relative value, read from any folder");
        assert!(may("~e2/.ssh/github.key", "github.key"));
        assert!(!may("~/.ssh/id_ed25519", "deploy_2023.bak"));
        assert!(!may("~/.ssh/%r@%h.key", "deploy.key"), "the @ is literal");
        assert!(!may("~/.ssh/github.key", "github.key.bak"));
        assert!(!may("100%%.key", "100.key"), "%% is a percent sign");
        assert!(!may("~/.ssh/deploy*", "deploy_2023.bak"), "ssh reads a star in IdentityFile as itself");
        // In a plan: a token that could name every file in ~/.ssh leaves no
        // key planted; one that could name some leaves those names unused.
        let ssh = names(&["id_ed25519"]);
        let every = plan_with(None, Some(&ssh), None, &names(&["~/.ssh/%h"]), false, 3);
        assert!(every.planted.is_empty());
        assert!(every.skipped.iter().any(|(k, why)| *k == Kind::SshKey && why.contains("could never read")), "{:?}", every.skipped);
        for seed in 0..100 {
            let some = plan_with(None, Some(&ssh), None, &names(&["~/.ssh/deploy%n", "~/.ssh/%h.key"]), false, seed);
            for e in &some.planted {
                let name = e.path.rsplit('/').next().unwrap();
                assert!(!name.starts_with("deploy") && !name.ends_with(".key"), "seed {seed}: {name}");
            }
        }
    }

    #[test]
    fn nothing_is_planted_where_the_home_is_a_git_working_tree() {
        let (aws, ssh, config) = (names(&["config"]), names(&["id_rsa"]), names(&[]));
        let p = plan_with(Some(&aws), Some(&ssh), Some(&config), &[], true, 5);
        // Nothing at all: the ignore files do not ignore the folder itself, so
        // `git status` would show it.
        assert!(p.planted.is_empty(), "{:?}", p.planted);
        let skipped: Vec<Kind> = p.skipped.iter().map(|(k, _)| *k).collect();
        assert_eq!(skipped, vec![Kind::Aws, Kind::SshKey, Kind::Folder]);
        assert!(p.skipped.iter().all(|(_, why)| why.contains("git")));
    }

    #[test]
    fn only_where_each_folder_already_exists() {
        let p = plan_with(None, None, None, &[], false, 9);
        assert!(p.planted.is_empty(), "Guard makes none of ~/.aws, ~/.ssh or ~/.config");
        let skipped: Vec<Kind> = p.skipped.iter().map(|(k, _)| *k).collect();
        assert_eq!(skipped, vec![Kind::Aws, Kind::SshKey, Kind::Folder]);
    }

    /// `plan_contextual` plants only inside the folder the fixed set
    /// already planted, reusing its own admission with no rule of its own.
    #[test]
    fn plan_contextual_plants_inside_the_existing_folder_and_explains_what_it_skips() {
        let r = register();
        let queued = names(&["stripe", "not-catalogued", "sendgrid"]);
        let p = plan_contextual(&r, &CATALOGUE, &queued, NOW, &mut seeded(1));
        assert_eq!(
            p.planted.iter().map(|pl| (pl.kind, pl.path.as_str(), pl.service.as_deref())).collect::<Vec<_>>(),
            vec![
                (Kind::Env, "/Users/e2/.config/velmora/stripe.env", Some("stripe")),
                (Kind::Env, "/Users/e2/.config/velmora/sendgrid.env.bak", Some("sendgrid")),
            ]
        );
        assert!(p.skipped.iter().any(|(_, why)| why.contains("not-catalogued") && why.contains("catalogue")), "{:?}", p.skipped);
        // Dated the same way the fixed set's own entries are: months back,
        // never today's.
        for planted in &p.planted {
            assert!(NOW - planted.mtime > 59 * 86_400, "{planted:?}");
        }
    }

    #[test]
    fn plan_contextual_skips_what_it_should_without_planting_it() {
        // Already covered: nothing is re-planted, and nothing is said,
        // since the caller already knows the register's own state.
        let mut r = register();
        r.canaries.push(contextual("6123456789abcdef", Kind::Env, "/Users/e2/.config/velmora/stripe.env", "stripe"));
        let p = plan_contextual(&r, &CATALOGUE, &names(&["stripe"]), NOW, &mut seeded(2));
        assert!(p.planted.is_empty() && p.skipped.is_empty());

        // Every one of a service's own names already taken in the folder,
        // by any entry: skipped and said why, never planted over any of
        // them. One name taken alone is not enough to skip, since a service
        // offers several (a single guessed path would answer "was this noticed"
        // for certain), so this takes all three of stripe's own.
        let mut r = register();
        r.canaries.push(contextual("7123456789abcdef", Kind::Env, "/Users/e2/.config/velmora/stripe.env", "other"));
        r.canaries.push(contextual("7223456789abcdef", Kind::Env, "/Users/e2/.config/velmora/stripe.env.bak", "other2"));
        r.canaries.push(contextual("7323456789abcdef", Kind::Env, "/Users/e2/.config/velmora/.stripe.env", "other3"));
        let p = plan_contextual(&r, &CATALOGUE, &names(&["stripe"]), NOW, &mut seeded(3));
        assert!(p.planted.is_empty());
        assert!(p.skipped.iter().any(|(_, why)| why.contains("stripe") && why.contains("taken")), "{:?}", p.skipped);

        // No folder planted at all: nothing contextual either, exactly as
        // nothing of the fixed set is.
        let bare = Register::new("e2", 501, "/Users/e2");
        let p = plan_contextual(&bare, &CATALOGUE, &names(&["stripe"]), NOW, &mut seeded(4));
        assert!(p.planted.is_empty());
        assert!(p.skipped.iter().any(|(_, why)| why.contains("not planted")), "{:?}", p.skipped);
    }

    #[test]
    fn plan_contextual_never_exceeds_its_budget_and_gives_it_to_the_earliest_candidates() {
        let mut r = register();
        for i in 0..MAX_CONTEXTUAL {
            r.canaries.push(contextual(&format!("8{i:015x}"), Kind::Env, &format!("/Users/e2/.config/velmora/full{i}.env"), &format!("full{i}")));
        }
        assert_eq!(r.contextual_spent(), MAX_CONTEXTUAL);
        let p = plan_contextual(&r, &CATALOGUE, &names(&["stripe"]), NOW, &mut seeded(5));
        assert!(p.planted.is_empty());
        assert!(p.skipped.iter().any(|(_, why)| why.contains("budget")), "{:?}", p.skipped);

        // One slot free: the earliest of two candidates gets it, the
        // second is skipped for the same reason, never both half-planted.
        r.canaries.pop();
        assert_eq!(r.contextual_spent(), MAX_CONTEXTUAL - 1);
        let p = plan_contextual(&r, &CATALOGUE, &names(&["stripe", "sendgrid"]), NOW, &mut seeded(6));
        assert_eq!(p.planted.len(), 1);
        assert_eq!(p.planted[0].service.as_deref(), Some("stripe"));
        assert!(p.skipped.iter().any(|(_, why)| why.contains("sendgrid") && why.contains("budget")), "{:?}", p.skipped);
    }

    /// The contextual budget alone does not keep the register's own
    /// total under MAX_CANARIES. A register carried near that cap by
    /// non-contextual entries, with plenty of contextual room left,
    /// still refuses to plant past it.
    #[test]
    fn plan_contextual_never_pushes_the_registers_own_total_past_max_canaries() {
        let mut r = register();
        while r.canaries.len() < MAX_CANARIES {
            let i = r.canaries.len();
            r.canaries.push(entry(&format!("9{i:015x}"), Kind::Env, &format!("/Users/e2/.config/velmora/fixed{i}.env")));
        }
        assert_eq!(r.canaries.len(), MAX_CANARIES);
        assert_eq!(r.contextual_spent(), 0, "every entry here is the fixed set's own, not contextual");
        let p = plan_contextual(&r, &CATALOGUE, &names(&["stripe"]), NOW, &mut seeded(7));
        assert!(p.planted.is_empty(), "{:?}", p.planted);
        assert!(p.skipped.iter().any(|(_, why)| why.contains("budget")), "{:?}", p.skipped);

        // One slot free: planting is allowed again.
        r.canaries.pop();
        let p = plan_contextual(&r, &CATALOGUE, &names(&["stripe"]), NOW, &mut seeded(8));
        assert_eq!(p.planted.len(), 1, "{:?}", p.planted);
    }

    /// `contextual_spent` excludes an entry switched off, right for
    /// telling the developer how much is live, wrong as the planting gate.
    /// The structural row count, which `Register::parse` itself counts
    /// regardless of state, is what actually bounds planting, so a
    /// register at the cap with one contextual entry switched off still
    /// refuses: `contextual_spent` alone would have said there was room.
    #[test]
    fn plan_contextual_counts_an_off_entry_against_the_cap_even_though_spent_does_not() {
        let mut r = register();
        for i in 0..MAX_CONTEXTUAL - 1 {
            r.canaries.push(contextual(&format!("8{i:015x}"), Kind::Env, &format!("/Users/e2/.config/velmora/full{i}.env"), &format!("full{i}")));
        }
        r.canaries.push(Canary { state: State::Off, ..contextual("8123456789abcde0", Kind::Env, "/Users/e2/.config/velmora/off.env", "offslug") });
        assert_eq!(r.canaries.iter().filter(|c| c.service.is_some()).count(), MAX_CONTEXTUAL, "the row count, Off entry included");
        assert_eq!(r.contextual_spent(), MAX_CONTEXTUAL - 1, "spent alone excludes the Off entry");
        let p = plan_contextual(&r, &CATALOGUE, &names(&["stripe"]), NOW, &mut seeded(9));
        assert!(p.planted.is_empty(), "the row count, not spent, gates planting: {:?}", p.planted);
        assert!(p.skipped.iter().any(|(_, why)| why.contains("budget")), "{:?}", p.skipped);
    }

    #[test]
    fn notice_queues_a_catalogued_match_once_classify_approves_it() {
        let candidates = names(&["STRIPE_API_KEY", "random.log", "db_postgres_url", "STRIPE_WEBHOOK_SECRET"]);
        let mut asked = Vec::new();
        let mut classify = |c: &str| {
            asked.push(c.to_owned());
            c != "random.log"
        };
        let queued = notice(&candidates, &CATALOGUE, &mut classify);
        assert_eq!(queued, vec!["stripe".to_owned(), "postgres".to_owned()], "stripe queued once, earliest candidate first");
        assert_eq!(asked, candidates, "every candidate is classified, never skipped ahead of classify");
    }

    #[test]
    fn notice_never_queues_what_classify_rejects_or_what_matches_nothing() {
        let candidates = names(&["STRIPE_API_KEY", "TWILIO_TOKEN"]);
        let queued = notice(&candidates, &CATALOGUE, &mut |_| false);
        assert!(queued.is_empty(), "classify rejected every candidate");

        let queued = notice(&names(&["heroku_client"]), &CATALOGUE, &mut |_| true);
        assert!(queued.is_empty(), "heroku is not in the catalogue, however plausible classify finds it");
    }

    /// Each catalogue entry's own `content` holds the scanner-matched shape its
    /// doc comment cites, and draws fresh text each time rather than a fixed
    /// decoy string.
    #[test]
    fn each_catalogue_entrys_content_holds_its_own_documented_shape() {
        let draw = |f: fn(&mut Draw<'_>) -> String, seed: u64| {
            let mut random = seeded(seed);
            let mut d = Draw { random: &mut random };
            f(&mut d)
        };
        let is_base62 = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric());
        let is_hex = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_hexdigit());
        let is_digits = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());

        let stripe = draw(stripe_content, 10);
        let secret = stripe.strip_prefix("STRIPE_SECRET_KEY=sk_live_").and_then(|s| s.strip_suffix('\n')).expect(&stripe);
        assert_eq!(secret.len(), 24, "{stripe}");
        assert!(is_base62(secret), "{stripe}");

        let sendgrid = draw(sendgrid_content, 11);
        let body = sendgrid.strip_prefix("export SENDGRID_API_KEY='SG.").and_then(|s| s.strip_suffix("'\n")).expect(&sendgrid);
        let (first, second) = body.split_once('.').expect(&sendgrid);
        assert_eq!((first.len(), second.len()), (22, 43), "{sendgrid}");
        assert!(is_base62(first) && is_base62(second), "{sendgrid}");

        let twilio = draw(twilio_content, 12);
        let mut lines = twilio.lines();
        let sid = lines.next().and_then(|l| l.strip_prefix("export TWILIO_ACCOUNT_SID=AC")).expect(&twilio);
        let token = lines.next().and_then(|l| l.strip_prefix("export TWILIO_AUTH_TOKEN=")).expect(&twilio);
        assert_eq!((sid.len(), token.len()), (32, 32), "{twilio}");
        assert!(is_hex(sid) && is_hex(token), "{twilio}");

        let openai = draw(openai_content, 13);
        let body = openai.strip_prefix("OPENAI_API_KEY=sk-proj-").and_then(|s| s.strip_suffix('\n')).expect(&openai);
        let (first, second) = body.split_once("T3BlbkFJ").expect(&openai);
        assert_eq!((first.len(), second.len()), (74, 74), "{openai}");
        assert!(is_base62(first) && is_base62(second), "{openai}");

        let anthropic = draw(anthropic_content, 14);
        let body = anthropic.strip_prefix("ANTHROPIC_API_KEY=sk-ant-api03-").and_then(|s| s.strip_suffix('\n')).expect(&anthropic);
        let random_part = body.strip_suffix("AA").expect(&anthropic);
        assert_eq!(random_part.len(), 93, "{anthropic}");
        assert!(is_base62(random_part), "{anthropic}");

        let github = draw(github_content, 15);
        let token = github.strip_prefix("GITHUB_TOKEN=ghp_").and_then(|s| s.strip_suffix('\n')).expect(&github);
        assert_eq!(token.len(), 36, "{github}");
        assert!(is_base62(token), "{github}");

        let slack = draw(slack_content, 16);
        let body = slack.strip_prefix("SLACK_BOT_TOKEN=xoxb-").and_then(|s| s.strip_suffix('\n')).expect(&slack);
        let parts: Vec<&str> = body.split('-').collect();
        assert_eq!(parts.len(), 3, "{slack}");
        assert_eq!((parts[0].len(), parts[1].len(), parts[2].len()), (12, 12, 24), "{slack}");
        assert!(is_digits(parts[0]) && is_digits(parts[1]) && is_base62(parts[2]), "{slack}");

        let postgres = draw(postgres_content, 17);
        assert!(postgres.starts_with("DATABASE_URL=postgres://dbadmin:"), "{postgres}");
        assert!(postgres.contains(".internal.invalid.:5432/app_production"), "{postgres}: must never resolve, RFC 2606, and never fall through a resolver's own search list");

        let docker = draw(docker_content, 18);
        let json: serde_json::Value = serde_json::from_str(&docker).expect(&docker);
        let entry = &json["auths"]["https://index.docker.io/v1/"];
        assert!(entry["auth"].as_str().is_some_and(|s| !s.is_empty()), "{docker}");
        let token = entry["token"].as_str().and_then(|s| s.strip_prefix("dckr_pat_")).expect(&docker);
        assert_eq!(token.len(), 27, "{docker}");
        assert!(is_base62(token), "{docker}");

        let npm = draw(npm_content, 19);
        let token = npm.strip_prefix("//registry.npmjs.org/:_authToken=npm_").and_then(|s| s.strip_suffix('\n')).expect(&npm);
        assert_eq!(token.len(), 36, "{npm}");
        assert!(is_base62(token), "{npm}");

        // Fresh for each install, the same way the fixed set's own AWS and
        // Env decoys already are.
        assert_ne!(draw(stripe_content, 20), draw(stripe_content, 21));
    }

    /// `secret_values` extracts exactly the random fields a use could carry
    /// whole, never a boilerplate field a real session's own ordinary call
    /// could give by coincidence.
    #[test]
    fn secret_values_extracts_exactly_the_random_fields_never_boilerplate() {
        let aws = concat!("[prod]\naws_access_key_id = AK", "IAABCDEFGHIJKLMNOP\naws_secret_access_key = abcdEFGH1234567890abcdEFGH1234567890abcd\nregion = us-west-2\n");
        assert_eq!(
            secret_values(Kind::Aws, aws),
            vec![concat!("AK", "IAABCDEFGHIJKLMNOP").to_owned(), "abcdEFGH1234567890abcdEFGH1234567890abcd".to_owned()],
            "never the region or the profile's own name, each drawn from a small, fixed, plausible set"
        );

        let env = "# velmora\nDATABASE_URL=postgres://app_admin:secretpass12345678@10.1.2.3:5432/app\nAPI_KEY=deadbeefdeadbeefdeadbeefdeadbeef\n";
        assert_eq!(
            secret_values(Kind::Env, env),
            vec!["postgres://app_admin:secretpass12345678@10.1.2.3:5432/app".to_owned(), "deadbeefdeadbeefdeadbeefdeadbeef".to_owned()],
            "the comment line, with no '=', matches nothing"
        );

        let quoted = "export SENDGRID_API_KEY='SG.abcdefghij.klmnopqrstuvwxyz01'\n";
        assert_eq!(
            secret_values(Kind::Env, quoted),
            vec!["SG.abcdefghij.klmnopqrstuvwxyz01".to_owned()],
            "a quoted value's own quotes are never part of the match, since the shell removes them before an exec ever sees it"
        );

        let token = r#"{"client_id": "abc123def456ghi789", "client_secret": "topsecretvalue123456", "nested": {"refresh_token": "anotherlongsecretval"}}"#;
        let mut values = secret_values(Kind::Token, token);
        values.sort();
        assert_eq!(
            values,
            vec!["abc123def456ghi789".to_owned(), "anotherlongsecretval".to_owned(), "topsecretvalue123456".to_owned()],
            "every string leaf, at any depth, never a field name or a key such as a registry's own URL"
        );

        // A short, ordinary-looking value, such as a decoy edited in place to
        // add `DEBUG=1`, must never be taken as a secret, since `1` alone would
        // match almost any exec's own `SHLVL=1`.
        assert!(secret_values(Kind::Env, "DEBUG=1\n").is_empty(), "a value under MIN_SECRET_LEN is never a secret");
        // A comment line is skipped outright, even one holding '=', not
        // merely trusted to never have one.
        assert!(secret_values(Kind::Env, "# a comment with an = sign and a value sixteen chars long\n").is_empty(), "a comment line never matches");
        assert!(secret_values(Kind::Aws, "  # aws_access_key_id = AKIAABCDEFGHIJKLMNOP\n").is_empty(), "a commented-out AWS line never matches either");

        for kind in [Kind::SshKey, Kind::Folder, Kind::Ignore] {
            assert!(secret_values(kind, "whatever").is_empty(), "{kind:?} holds no secret a use could ever carry whole");
        }
    }

    /// Round-trip: `secret_values` recovers exactly the random part each
    /// catalogue service's own content generator actually drew, proven
    /// against the generators themselves rather than a hand-written
    /// example, so the two can never quietly drift apart.
    #[test]
    fn secret_values_recovers_what_each_services_own_generator_actually_drew() {
        let draw = |f: fn(&mut Draw<'_>) -> String, seed: u64| {
            let mut random = seeded(seed);
            let mut d = Draw { random: &mut random };
            f(&mut d)
        };

        let stripe = draw(stripe_content, 30);
        let values = secret_values(Kind::Env, &stripe);
        assert_eq!(values.len(), 1, "{stripe}");
        assert!(stripe.contains(&values[0]) && values[0].starts_with("sk_live_"), "{stripe}: {values:?}");

        let twilio = draw(twilio_content, 31);
        let values = secret_values(Kind::Env, &twilio);
        assert_eq!(values.len(), 2, "the SID and the token, both carried whole: {twilio}");
        assert!(values.iter().all(|v| twilio.contains(v.as_str())), "{twilio}: {values:?}");

        let docker = draw(docker_content, 32);
        let values = secret_values(Kind::Token, &docker);
        assert_eq!(values.len(), 2, "{docker}");
        assert!(values.iter().any(|v| v.starts_with("dckr_pat_")), "{docker}: {values:?}");

        let aws_env = {
            let mut random = seeded(33);
            let mut d = Draw { random: &mut random };
            format!("[default]\naws_access_key_id = {}\naws_secret_access_key = {}\nregion = eu-west-1\n", d.key_id(), d.text(SECRET, 40))
        };
        assert_eq!(secret_values(Kind::Aws, &aws_env).len(), 2, "{aws_env}");
    }

    #[test]
    fn match_secret_finds_a_decoys_value_inside_a_longer_argument_never_a_wrong_decoy_or_a_name_alone() {
        let aws = Watched { id: "aws1".into(), kind: Kind::Aws, path: "/Users/e2/.aws/credentials.bak".into(), dev: 1, ino: 2, digest: None };
        let stripe = Watched { id: "stripe1".into(), kind: Kind::Env, path: "/Users/e2/.config/velmora/stripe.env".into(), dev: 1, ino: 3, digest: None };
        let secrets = vec![(aws.clone(), "AKIAABCDEFGHIJKLMNOP".to_owned()), (stripe.clone(), "sk_live_abcdefghijklmnop".to_owned())];

        assert_eq!(match_secret(&secrets, "--key=AKIAABCDEFGHIJKLMNOP"), Some(aws), "whole, inside a longer argument");
        assert_eq!(match_secret(&secrets, "STRIPE_SECRET_KEY=sk_live_abcdefghijklmnop"), Some(stripe), "the right decoy, not the first one checked");
        assert_eq!(match_secret(&secrets, "AWS_ACCESS_KEY_ID"), None, "the name alone, with no value, never matches (unlike notice_exec)");
        assert_eq!(match_secret(&secrets, "AKIAABCDEFGHIJKLMNO"), None, "one character short of the value never matches");
    }

    #[test]
    fn noticed_dedups_bounds_and_drains_once() {
        let mut n = Noticed::default();
        assert_eq!(n.len(), 0);
        n.insert("stripe".into());
        n.insert("stripe".into());
        n.insert("sendgrid".into());
        assert_eq!(n.len(), 2, "stripe counted once");
        // A plain, unordered read here would silently break the "earliest
        // first" promise the moment more than one slug is queued.
        let drained = n.drain();
        assert_eq!(drained, vec!["stripe".to_owned(), "sendgrid".to_owned()], "oldest first, not dedup order or map order");
        assert_eq!(n.len(), 0, "drained empties it");

        for i in 0..MAX_NOTICED + 10 {
            n.insert(format!("slug{i}"));
        }
        assert_eq!(n.len(), MAX_NOTICED, "a flood never grows it past its bound");
    }

    #[test]
    fn the_rule_is_r030_and_a_decoys_credential_is_its_own() {
        assert_eq!(RULE, "R-030");
        assert_eq!(DECOY.credential.name(), "decoy");
        assert!(Kind::Aws.is_decoy() && Kind::SshKey.is_decoy() && Kind::Env.is_decoy() && Kind::Token.is_decoy());
        assert!(!Kind::Folder.is_decoy() && !Kind::Ignore.is_decoy());
        assert_eq!(day_of(86_400 * 3 + 5), 3);
    }

    /// A use's own decision is worded as a use, never confused with a touch of
    /// the decoy's own file; counted every match, but told only a session's
    /// first (told every match, it floods `guardd`'s own per-watcher queue
    /// faster than it can be drained, so this signal's own session latch, apart
    /// from a touch's, is kept here, never in the caller's own ordinary tail,
    /// which offer, trip and mount_run still reach, unaffected by this).
    #[test]
    fn secret_use_is_worded_as_a_use_and_told_only_a_sessions_first() {
        let mut t = Told::default();
        let (first, tell) = t.secret_use("100.1", false, 0);
        assert_eq!(first.reason, "a decoy credential's own secret value used in a session's exec");
        assert_ne!(first.reason, SESSION_TOUCH.reason);
        assert_eq!((first.rule, first.would), (Some(RULE), Verdict::Log));
        assert!(tell, "a session's first use is told");
        let (_, tell) = t.secret_use("100.1", false, 0);
        assert!(!tell, "the same session's second use is only counted and recorded");
        let (_, tell) = t.secret_use("200.1", false, 0);
        assert!(tell, "a different session's first use is told");
        assert_eq!((t.counts.sessions, t.counts.sessions_told), (3, 2), "every match counted, told only each session's first");
    }

    /// A use inside an exec another rule had already decided must spend neither
    /// the per-session latch nor the day budget, since the caller never tells
    /// that case at all (`es-client::canaries::used`'s own `if had_rule {
    /// return None; }`), since a session whose first match happened to fall
    /// there must still have its genuinely first-told use ahead of it, not find
    /// it already spent on a use nobody was ever told about.
    #[test]
    fn secret_use_inside_another_rules_own_refusal_spends_nothing() {
        let mut t = Told::default();
        let (_, tell) = t.secret_use("300.1", true, 0);
        assert!(!tell, "a use another rule already decided is never told");
        let (_, tell) = t.secret_use("300.1", false, 0);
        assert!(tell, "the session's latch was never spent, so its first real use is still told");
        assert_eq!(t.counts.sessions, 2, "every match is still counted, had_rule or not");
    }

    /// A day-wide budget across every outer session, not only one flooding
    /// session's own repeats.
    #[test]
    fn secret_use_is_capped_by_a_day_wide_budget_across_distinct_sessions() {
        let mut t = Told::default();
        for i in 0..USE_TELLS_PER_DAY {
            let (_, tell) = t.secret_use(&format!("{i}.1"), false, 5);
            assert!(tell, "session {i} is distinct, so within the day's budget it is told");
        }
        let (_, tell) = t.secret_use("over-budget.1", false, 5);
        assert!(!tell, "the day's budget is spent, even for a brand-new session");
        let (_, tell) = t.secret_use("tomorrow.1", false, 6);
        assert!(tell, "a new day resets the budget");
    }
}
