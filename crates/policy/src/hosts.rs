//! R-039, the SSH new-host tell: the first time a session signs in to a host
//! key its account has no record of, one told record, never a refusal and
//! never a charge to the tripwire; and each session's first sign-in to a host
//! its account knows, a code forge apart, once for each. This module is pure: the record of host
//! keys, its text form, its bounds, the decision and the words. The file
//! that holds the text, the clock and the daemon's wiring are the caller's;
//! time is passed in, never read.
//!
//! The text is read as bytes, from a bounded tail of its input, a line at a
//! time. A line that is not exactly a record is skipped whole and trusted
//! for nothing, and no line is a reason to drop another. A host whose record
//! is lost, dropped or unreadable is told again, which is how every doubt
//! here is settled.

use std::collections::{HashMap, HashSet, VecDeque};

use model::AgentKind;

use crate::{Credential, Protected, Tier};

/// The rule a told record of this module is under.
pub const RULE: &str = "R-039";

/// What a record of this rule is of, as the feed and the notifier name it:
/// a sign-in nothing is protected by, told alone.
pub const SIGNIN: Protected = Protected { rule: RULE, what: "sign-in over SSH", credential: Credential::SshKey, tier: Tier::Zero };

/// What a told record's first argument says it is: a new host, a host the
/// account knows and the session had not signed in to, a host that could not be
/// recorded, a host whose key could not be checked against
/// the record (its reason follows), or the line for a flood of new hosts.
pub const NEW: &str = "new";
pub const KNOWN: &str = "known";
pub const UNRECORDED: &str = "unrecorded";
pub const UNCHECKED: &str = "unchecked";
pub const SUMMARY: &str = "summary";

/// What the second argument of a flood's line says when it is the account's
/// and no session's.
pub const ACCOUNT: &str = "account";

/// The most records kept for all accounts together; the oldest of the
/// account with the most is dropped.
pub const MAX_RECORDS: usize = 4_096;

/// The most records kept for one account; its oldest is dropped, so that one
/// account's hosts cannot make another's told again.
pub const MAX_RECORDS_PER_ACCOUNT: usize = 1_024;

/// The longest a line of the text form may be, its newline included. The
/// longest record is 91 bytes.
pub const MAX_LINE: usize = 96;

/// The most text read: the end of a longer input, the newest records.
pub const MAX_INPUT: usize = MAX_RECORDS * MAX_LINE;

/// The new hosts told one by one for a session in one window.
pub const TOLD_PER_WINDOW: u32 = 8;

/// The length of a window, in seconds.
pub const WINDOW_SECS: u64 = 3_600;

/// The new hosts told one by one for an account, whatever its sessions, in
/// one window: a session minted for the purpose has a window of its own and
/// none of this one.
pub const TOLD_PER_ACCOUNT_WINDOW: u32 = 16;

/// The code forges, whose every fetch and push over SSH signs in, by the names
/// `git` is given for them.
const FORGES: [&str; 10] =
    ["vs-ssh.visualstudio.com", "github.com", "ssh.github.com", "gitlab.com", "altssh.gitlab.com", "bitbucket.org", "altssh.bitbucket.org", "codeberg.org", "git.sr.ht", "ssh.dev.azure.com"];

/// Whether what `ssh` was given names a code forge. It is what the session
/// wrote, so it silences only a host the account knows, never a new one.
fn is_forge(target: &str) -> bool {
    let host = target.strip_prefix("ssh://").unwrap_or(target);
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let host = host.split([':', '/']).next().unwrap_or_default();
    let host = host.to_ascii_lowercase();
    // AWS CodeCommit has a host for each region.
    let aws = host.strip_suffix(".amazonaws.com").or(host.strip_suffix(".amazonaws.com.cn"));
    let region = aws.and_then(|h| h.strip_prefix("git-codecommit.").or(h.strip_prefix("git-codecommit-fips.")));
    FORGES.contains(&host.as_str()) || region.is_some_and(|r| !r.contains('.'))
}

/// The sessions whose windows are kept; the oldest is forgotten, which
/// tells its next host as the first of a new window.
pub const MAX_WINDOWS: usize = 64;

/// The accounts whose windows are kept, likewise.
pub const MAX_ACCOUNT_WINDOWS: usize = 256;

/// The longest a hint, or a session's name in words, is, in characters.
pub const MAX_TEXT: usize = 64;

/// A host key's fingerprint as `ssh-keygen -l` writes it after `SHA256:`:
/// the SHA-256 of the key's wire form in base64 with no padding, always 43
/// characters of the base64 alphabet. Nothing else is a fingerprint, so no
/// text a peer chose reaches a record or a line through one.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; Fingerprint::LEN]);

impl Fingerprint {
    pub const LEN: usize = 43;

    const ALPHABET: &'static [u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    /// The fingerprint `bytes` spell, if they are exactly [`Fingerprint::LEN`]
    /// characters of the base64 alphabet.
    pub fn from_bytes(bytes: &[u8]) -> Option<Fingerprint> {
        let all: [u8; Fingerprint::LEN] = bytes.try_into().ok()?;
        all.iter().all(|c| Fingerprint::ALPHABET.contains(c)).then_some(Fingerprint(all))
    }

    pub fn parse(s: &str) -> Option<Fingerprint> {
        Fingerprint::from_bytes(s.as_bytes())
    }

    /// The fingerprint of a key whose wire form has the SHA-256 `digest`.
    pub fn of_digest(digest: &[u8; 32]) -> Fingerprint {
        let mut out = [0u8; Fingerprint::LEN];
        for (i, group) in digest.chunks(3).enumerate() {
            let bits = group.iter().enumerate().fold(0u32, |n, (k, b)| n | (u32::from(*b) << (16 - 8 * k)));
            for k in 0..=group.len() {
                out[i * 4 + k] = Fingerprint::ALPHABET[((bits >> (18 - 6 * k)) & 63) as usize];
            }
        }
        Fingerprint(out)
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
}

impl std::fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SHA256:{}", self.as_str())
    }
}

/// Every kind of session, in the order of the text form's words.
const KINDS: [AgentKind; 17] = [
    AgentKind::ClaudeCode,
    AgentKind::Codex,
    AgentKind::InstallScript,
    AgentKind::SelfTest,
    AgentKind::BuildScript,
    AgentKind::GeminiCli,
    AgentKind::CopilotCli,
    AgentKind::OpenCode,
    AgentKind::CursorAgent,
    AgentKind::Aider,
    AgentKind::KiroCli,
    AgentKind::Cline,
    AgentKind::OpenClaw,
    AgentKind::CiStep,
    AgentKind::Remote,
    AgentKind::Content,
    AgentKind::Exposed,
];

/// A kind's word in the text form, the name the decision log writes.
fn word(kind: AgentKind) -> &'static str {
    match kind {
        AgentKind::ClaudeCode => "claude_code",
        AgentKind::Codex => "codex",
        AgentKind::InstallScript => "install_script",
        AgentKind::SelfTest => "self_test",
        AgentKind::BuildScript => "build_script",
        AgentKind::GeminiCli => "gemini_cli",
        AgentKind::CopilotCli => "copilot_cli",
        AgentKind::OpenCode => "opencode",
        AgentKind::CursorAgent => "cursor_agent",
        AgentKind::Aider => "aider",
        AgentKind::KiroCli => "kiro_cli",
        AgentKind::Cline => "cline",
        AgentKind::OpenClaw => "openclaw",
        AgentKind::CiStep => "ci_step",
        AgentKind::Remote => "remote",
        AgentKind::Content => "content",
        AgentKind::Exposed => "exposed",
    }
}

fn kind_of_word(w: &[u8]) -> Option<AgentKind> {
    KINDS.into_iter().find(|k| word(*k).as_bytes() == w)
}

/// A whole number as the text form writes one: digits alone, no sign, no
/// leading zero, at most 20 of them, and no more than `T` holds.
fn number<T: std::str::FromStr>(field: &[u8]) -> Option<T> {
    let digits = !field.is_empty() && field.len() <= 20 && field.iter().all(u8::is_ascii_digit);
    if !digits || (field.len() > 1 && field[0] == b'0') {
        return None;
    }
    std::str::from_utf8(field).ok()?.parse().ok()
}

/// One host key an account's session has signed in to: the account's user
/// number, the key, when it was first seen, in seconds since the epoch, and
/// the kind of session that first signed in to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    pub uid: u32,
    pub fingerprint: Fingerprint,
    pub first_seen: u64,
    pub kind: AgentKind,
}

impl Seen {
    /// Its line: four fields, one space between, a newline after.
    pub fn line(&self) -> String {
        format!("{} {} {} {}\n", self.uid, self.fingerprint.as_str(), self.first_seen, word(self.kind))
    }

    /// The record a line, with no newline, is exactly, or none: a line of
    /// another length, shape or number form is not one, and neither is a
    /// kind or a fingerprint that is not whole.
    pub fn parse(line: &[u8]) -> Option<Seen> {
        if line.len() >= MAX_LINE {
            return None;
        }
        let mut fields = line.split(|b| *b == b' ');
        let uid = number(fields.next()?)?;
        let fingerprint = Fingerprint::from_bytes(fields.next()?)?;
        let first_seen = number(fields.next()?)?;
        let kind = kind_of_word(fields.next()?)?;
        fields.next().is_none().then_some(Seen { uid, fingerprint, first_seen, kind })
    }
}

/// A session's sign-in to a host key, as it is asked.
#[derive(Clone, Copy, Debug, Default)]
pub struct Signin<'a> {
    /// The account, if it could be read whole.
    pub uid: Option<u32>,
    /// The process that signed in.
    pub pid: u32,
    /// The session it is in, if any: none is outside every session.
    pub session: Option<Session<'a>>,
    /// The host key, if the peer's fingerprint was readable.
    pub fingerprint: Option<Fingerprint>,
    /// What `ssh` was given to reach, as its own arguments name it, if read:
    /// the session chose it, so it is no more than that.
    pub hint: Option<&'a str>,
    /// Why the host key could not be checked against the record, one word,
    /// where Guard doubts who signed in: it is told and counted as a new
    /// host would be, and recorded for nothing.
    pub doubt: Option<&'a str>,
}

#[derive(Clone, Copy, Debug)]
pub struct Session<'a> {
    pub id: &'a str,
    /// The session's kind, if it could be read whole.
    pub kind: Option<AgentKind>,
}

/// What a sign-in is given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Outside every session: nothing is recorded and nothing told.
    Outside,
    /// A host key this account has been told of, and this session too, or a
    /// code forge's.
    Known,
    /// Tell it. A record in it is to be kept: appended to the file, or the
    /// file written again from [`Hosts::text`].
    Tell(Tell),
    /// The session's new hosts told in this window reached the limit: one
    /// line says so. Nothing is recorded, so each host is told when met
    /// again outside a flood.
    Summary(Summary),
    /// A new host past the limit, after the summary, or a known one past its
    /// own: nothing, recorded or told, for the same reason.
    Over,
}

/// A host to tell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tell {
    pub pid: u32,
    pub session: String,
    pub kind: Option<AgentKind>,
    pub fingerprint: Option<Fingerprint>,
    pub hint: Option<String>,
    /// The record to keep, none where the account, the session's kind or
    /// the key could not be read whole, or where it was in doubt or is kept.
    pub record: Option<Seen>,
    /// The account knows the host, and the session had not signed in to it.
    pub known: bool,
    /// Why the host key could not be checked against the record, if it was
    /// not.
    pub doubt: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub session: String,
    pub kind: Option<AgentKind>,
    /// The limit reached is the account's, not the session's.
    pub account: bool,
}

/// A name made fit for a line of words: every character that is not a
/// visible ASCII one, and every parenthesis, a `?`, and no more than
/// [`MAX_TEXT`] characters of it. None for nothing at all.
pub fn plain(text: &str) -> Option<String> {
    let out: String = text.trim().chars().take(MAX_TEXT).map(|c| if c.is_ascii_graphic() && c != '(' && c != ')' { c } else { '?' }).collect();
    (!out.is_empty()).then_some(out)
}

/// The options of `ssh` whose value is the rest of the argument or the next
/// one: those that take an argument in the synopsis of ssh(1) in OpenSSH 9.
const VALUED: &[u8] = b"BbcDEeFIiJLlmOopPQRSWw";

/// What `ssh` was given to reach, by its own arguments, argv[0] first: the
/// first that is no option and no option's value, or the one after `--`.
/// Nothing where there is none. It is what the session wrote, which `-o
/// HostName=` or a configured alias can make another host's name: it is told
/// as given, never as where the connection went.
pub fn ssh_target(args: &[String]) -> Option<&str> {
    let mut rest = args.iter().skip(1);
    while let Some(arg) = rest.next() {
        if arg == "--" {
            return rest.next().map(String::as_str).filter(|a| !a.is_empty());
        }
        match arg.strip_prefix('-') {
            Some(flags) if !flags.is_empty() => {
                let mut chars = flags.chars();
                while let Some(c) = chars.next() {
                    if c.is_ascii() && VALUED.contains(&(c as u8)) {
                        if chars.as_str().is_empty() {
                            rest.next();
                        }
                        break;
                    }
                }
            }
            Some(_) => {}
            None => return Some(arg.as_str()).filter(|a| !a.is_empty()),
        }
    }
    None
}

fn kind_words(kind: Option<AgentKind>) -> String {
    kind.map_or_else(|| "of a kind Guard could not read".to_owned(), |k| format!("started by {}", k.describe()))
}

impl Tell {
    /// What its record is of: [`NEW`], [`KNOWN`], [`UNCHECKED`] where the key
    /// was not checked, or [`UNRECORDED`] where none was kept.
    pub fn of(&self) -> &'static str {
        if self.doubt.is_some() {
            UNCHECKED
        } else if self.known {
            KNOWN
        } else if self.record.is_some() {
            NEW
        } else {
            UNRECORDED
        }
    }

    /// The record's arguments: what it is of, the reason it was not checked
    /// where it was not, then what `ssh` was given to reach where that is
    /// known.
    pub fn args(&self) -> Vec<String> {
        let mut args = vec![self.of().to_owned()];
        args.extend(self.doubt.clone());
        args.extend(self.hint.clone());
        args
    }

    /// The record's target: the host key, or why there is none.
    pub fn target(&self) -> String {
        self.fingerprint.map_or_else(|| "a host key that could not be read".to_owned(), |f| format!("SHA256:{}", f.as_str()))
    }

    /// The words for the decision log, the feed and the notifier.
    pub fn words(&self) -> String {
        let what = match (&self.doubt, &self.record) {
            (Some(why), _) => format!("signed in to a host whose key Guard could not check against its record ({why})"),
            (None, _) if self.known => "signed in to a host its account has used before, for the first time in this session".to_owned(),
            (None, Some(_)) => "signed in to a host for the first time".to_owned(),
            (None, None) => "signed in to a host Guard could not record".to_owned(),
        };
        let key = self.fingerprint.map_or_else(|| "Its host key could not be read".to_owned(), |f| format!("Its host key is SHA256:{}", f.as_str()));
        let reach = self.hint.as_deref().map_or_else(String::new, |h| format!("; ssh was given {h}"));
        let seen = if self.known {
            "Guard tells this once for each host in a session, code forges apart."
        } else if self.record.is_some() {
            "Guard has not seen a session sign in to this host before."
        } else {
            "Guard will tell the next sign-in to it as well."
        };
        format!(
            "Told: a session {what}: pid {}, in session {}, {} (rule {RULE}). {key}{reach}. {seen} Nothing was refused. If you did not expect it, look at what your agent is doing.",
            self.pid,
            self.session,
            kind_words(self.kind)
        )
    }
}

impl Summary {
    /// The record's arguments and its target.
    pub fn args(&self) -> Vec<String> {
        let mut args = vec![SUMMARY.to_owned()];
        if self.account {
            args.push(ACCOUNT.to_owned());
        }
        args
    }

    pub fn target(&self) -> &'static str {
        "new hosts beyond the limit"
    }

    pub fn words(&self) -> String {
        let (who, limit) = if self.account { ("the sessions of one account have", TOLD_PER_ACCOUNT_WINDOW) } else { ("a session has", TOLD_PER_WINDOW) };
        format!(
            "Told: {who} signed in to more than {limit} new hosts within an hour: in session {}, {} (rule {RULE}). Guard tells the first {limit} one by one and none of the rest in that hour, and keeps no record of the rest, so each is told when it is next met. Nothing was refused. If you did not expect it, look at what your agent is doing.",
            self.session,
            kind_words(self.kind)
        )
    }
}

#[derive(Debug)]
struct Window {
    start: u64,
    told: u32,
    summarised: bool,
}

impl Window {
    fn new(now: u64) -> Window {
        Window { start: now, told: 0, summarised: false }
    }

    /// Whether `now` is within this window.
    fn live(&self, now: u64) -> bool {
        now >= self.start && now - self.start < WINDOW_SECS
    }

    /// What it gives one more new host, of at most `limit` told.
    fn take(&mut self, limit: u32) -> Slot {
        if self.told < limit {
            self.told += 1;
            Slot::Tell
        } else if !self.summarised {
            self.summarised = true;
            Slot::Summarise
        } else {
            Slot::Over
        }
    }
}

/// What a window gives a new host.
enum Slot {
    Tell,
    Summarise,
    Over,
}

/// The windows of the sessions and the accounts told of one kind of host.
#[derive(Debug, Default)]
struct Windows {
    sessions: Vec<(String, Window)>,
    accounts: Vec<(u32, Window)>,
}

/// The records kept, the hosts each session has been told of and the windows of
/// the new hosts and of the known: all of `guardd`'s memory of this rule.
#[derive(Debug, Default)]
pub struct Hosts {
    records: VecDeque<Seen>,
    keys: HashSet<(u32, Fingerprint)>,
    per_account: HashMap<u32, usize>,
    signed: crate::persist::Told,
    new: Windows,
    known: Windows,
}

impl Windows {
    /// What the session `id`'s window gives one more host at `now`: a
    /// window older than an hour, or later than `now`, is a new one.
    fn session(&mut self, id: &str, now: u64) -> Slot {
        let at = match self.sessions.iter().position(|(s, _)| s == id) {
            Some(i) => {
                if !self.sessions[i].1.live(now) {
                    self.sessions[i].1 = Window::new(now);
                }
                i
            }
            None => {
                if self.sessions.len() >= MAX_WINDOWS
                    && let Some(oldest) = self.sessions.iter().enumerate().min_by_key(|(_, (_, w))| w.start).map(|(i, _)| i)
                {
                    self.sessions.swap_remove(oldest);
                }
                self.sessions.push((id.to_owned(), Window::new(now)));
                self.sessions.len() - 1
            }
        };
        self.sessions[at].1.take(TOLD_PER_WINDOW)
    }

    /// What the account's window gives one more host at `now`, whatever
    /// session it comes from.
    fn account(&mut self, uid: u32, now: u64) -> Slot {
        let at = match self.accounts.iter().position(|(u, _)| *u == uid) {
            Some(i) => {
                if !self.accounts[i].1.live(now) {
                    self.accounts[i].1 = Window::new(now);
                }
                i
            }
            None => {
                if self.accounts.len() >= MAX_ACCOUNT_WINDOWS
                    && let Some(oldest) = self.accounts.iter().enumerate().min_by_key(|(_, (_, w))| w.start).map(|(i, _)| i)
                {
                    self.accounts.swap_remove(oldest);
                }
                self.accounts.push((uid, Window::new(now)));
                self.accounts.len() - 1
            }
        };
        self.accounts[at].1.take(TOLD_PER_ACCOUNT_WINDOW)
    }
}

/// The end of `bytes` that is read: all of it, or the last [`MAX_INPUT`]
/// bytes from the first line that starts whole in them.
fn tail(bytes: &[u8]) -> &[u8] {
    let Some(cut) = bytes.len().checked_sub(MAX_INPUT).filter(|c| *c > 0) else { return bytes };
    let rest = &bytes[cut..];
    if bytes[cut - 1] == b'\n' {
        return rest;
    }
    rest.iter().position(|b| *b == b'\n').map_or(&[][..], |i| &rest[i + 1..])
}

impl Hosts {
    /// The records `bytes` hold: the newest [`MAX_RECORDS`] of the last
    /// [`MAX_INPUT`] bytes of it, each line read alone, a repeat of a record
    /// ignored. Whatever else the bytes are is dropped without a word.
    pub fn from_text(bytes: &[u8]) -> Hosts {
        Hosts::read(bytes).0
    }

    /// As [`Hosts::from_text`], and how many lines it left out: those that
    /// were not empty and not a record.
    pub fn read(bytes: &[u8]) -> (Hosts, usize) {
        let mut hosts = Hosts::default();
        let mut skipped = 0usize;
        for line in tail(bytes).split(|b| *b == b'\n') {
            match Seen::parse(line) {
                Some(seen) => hosts.keep(seen),
                None if !line.is_empty() => skipped += 1,
                None => {}
            }
        }
        (hosts, skipped)
    }

    /// Every record, oldest first, in the text form.
    pub fn text(&self) -> String {
        self.records.iter().map(Seen::line).collect()
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn records(&self) -> impl Iterator<Item = &Seen> {
        self.records.iter()
    }

    pub fn knows(&self, uid: u32, fingerprint: Fingerprint) -> bool {
        self.keys.contains(&(uid, fingerprint))
    }

    fn keep(&mut self, seen: Seen) {
        if !self.keys.insert((seen.uid, seen.fingerprint)) {
            return;
        }
        let uid = seen.uid;
        self.records.push_back(seen);
        *self.per_account.entry(uid).or_insert(0) += 1;
        while self.per_account.get(&uid).copied().unwrap_or(0) > MAX_RECORDS_PER_ACCOUNT {
            self.drop_oldest_of(uid);
        }
        while self.records.len() > MAX_RECORDS {
            let fullest = self.per_account.iter().max_by_key(|(u, n)| (**n, std::cmp::Reverse(**u))).map(|(u, _)| *u);
            match fullest {
                Some(u) => self.drop_oldest_of(u),
                None => break,
            }
        }
    }

    /// The account's oldest record, dropped.
    fn drop_oldest_of(&mut self, uid: u32) {
        let Some(at) = self.records.iter().position(|r| r.uid == uid) else {
            self.per_account.remove(&uid);
            return;
        };
        if let Some(old) = self.records.remove(at) {
            self.keys.remove(&(old.uid, old.fingerprint));
        }
        match self.per_account.get_mut(&uid) {
            Some(n) if *n > 1 => *n -= 1,
            _ => {
                self.per_account.remove(&uid);
            }
        }
    }

    /// What a sign-in is given at `now`, seconds since the epoch. Outside
    /// every session it is nothing. Within one, a host key this account has
    /// been told of is told once for the session, unless `ssh` was given a code
    /// forge, up to limits of its own; any other is told, and recorded where the
    /// account, the session's kind and the key are all readable and no doubt
    /// is given, up to the session's limit and the account's, whichever
    /// comes first. Any of the three unreadable, or a doubt, is told and
    /// recorded for nothing, and counted like any other new host.
    pub fn decide(&mut self, signin: &Signin<'_>, now: u64) -> Decision {
        let Some(session) = signin.session else { return Decision::Outside };
        let id = plain(session.id).unwrap_or_else(|| "?".to_owned());
        let doubt = signin.doubt.map(|d| plain(d).unwrap_or_else(|| "?".to_owned()));
        let whole = match (signin.uid, signin.fingerprint, session.kind) {
            (Some(uid), Some(fingerprint), Some(kind)) if doubt.is_none() => Some((uid, fingerprint, kind)),
            _ => None,
        };
        let tell = |id, record, known, doubt| Decision::Tell(Tell { pid: signin.pid, session: id, kind: session.kind, fingerprint: signin.fingerprint, hint: signin.hint.and_then(plain), record, known, doubt });
        if let Some((uid, fingerprint, _)) = whole
            && self.knows(uid, fingerprint)
        {
            if signin.hint.is_some_and(is_forge) || self.signed.seen(&id, fingerprint.as_str()) {
                return Decision::Known;
            }
            if !(matches!(self.known.session(&id, now), Slot::Tell) && matches!(self.known.account(uid, now), Slot::Tell)) {
                return Decision::Over;
            }
            self.signed.first(&id, fingerprint.as_str());
            return tell(id, None, true, None);
        }
        match self.new.session(&id, now) {
            Slot::Tell => match self.new.account(signin.uid.unwrap_or(u32::MAX), now) {
                Slot::Tell => {
                    let record = whole.map(|(uid, fingerprint, kind)| Seen { uid, fingerprint, first_seen: now, kind });
                    if let Some(r) = record {
                        self.signed.first(&id, r.fingerprint.as_str());
                        self.keep(r);
                    }
                    tell(id, record, false, doubt)
                }
                Slot::Summarise => Decision::Summary(Summary { session: id, kind: session.kind, account: true }),
                Slot::Over => Decision::Over,
            },
            Slot::Summarise => Decision::Summary(Summary { session: id, kind: session.kind, account: false }),
            Slot::Over => Decision::Over,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A seeded generator, so every case can be made again from its number.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }

        fn fingerprint(&mut self) -> Fingerprint {
            let s: Vec<u8> = (0..Fingerprint::LEN).map(|_| Fingerprint::ALPHABET[self.below(64)]).collect();
            Fingerprint::from_bytes(&s).unwrap()
        }

        fn seen(&mut self) -> Seen {
            let uid = match self.below(4) {
                0 => 0,
                1 => u32::MAX,
                _ => self.next() as u32,
            };
            let first_seen = match self.below(4) {
                0 => 0,
                1 => u64::MAX,
                _ => self.next(),
            };
            Seen { uid, fingerprint: self.fingerprint(), first_seen, kind: KINDS[self.below(KINDS.len())] }
        }

        fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| self.next() as u8).collect()
        }
    }

    fn fp(n: u64) -> Fingerprint {
        Fingerprint::parse(&format!("{n:0>43}").replace(|c: char| !c.is_ascii_alphanumeric(), "A")).unwrap()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    fn signin<'a>(uid: u32, session: Option<&'a str>, f: Fingerprint) -> Signin<'a> {
        Signin { uid: Some(uid), pid: 812, session: session.map(|id| Session { id, kind: Some(AgentKind::ClaudeCode) }), fingerprint: Some(f), hint: None, doubt: None }
    }

    fn told(d: &Decision) -> bool {
        matches!(d, Decision::Tell(_))
    }

    /// The digests of four keys made by `ssh-keygen` (two ed25519, an ECDSA
    /// and an RSA, in a temporary folder), computed with
    /// Python's `hashlib`, and the fingerprints `ssh-keygen -lf` printed for
    /// them: the base64 is not made by the code that is tested.
    #[test]
    fn a_digest_is_written_as_ssh_keygen_writes_it() {
        for (digest, printed) in [
            ("80fdb90f65d19fd76e7e7c60e5c95203ddefa57e263f91b7ba37cd69144e21af", "gP25D2XRn9dufnxg5clSA93vpX4mP5G3ujfNaRROIa8"),
            ("f4d16da7b665e991eafaf687badd4594a6fe77a862879deadedd6c173623bacc", "9NFtp7Zl6ZHq+vaHut1FlKb+d6hih53q3t1sFzYjusw"),
            ("bbac9d40de5d93b3b980a1c543482891c53cc19ee83827841f5abf45f2f8d2e5", "u6ydQN5dk7O5gKHFQ0gokcU8wZ7oOCeEH1q/RfL40uU"),
            ("2495628f183164327ab08a55abdcb1b2698512f761108ca40c06f6a078a7efd1", "JJVijxgxZDJ6sIpVq9yxsmmFEvdhEIykDAb2oHin79E"),
        ] {
            let d: [u8; 32] = unhex(digest).try_into().unwrap();
            let f = Fingerprint::of_digest(&d);
            assert_eq!(f.as_str(), printed);
            assert_eq!(Fingerprint::parse(printed), Some(f));
            assert_eq!(format!("{f:?}"), format!("SHA256:{printed}"));
        }
        // Python's `base64` for the same bytes, padding taken off.
        assert_eq!(Fingerprint::of_digest(&[0; 32]).as_str(), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        assert_eq!(Fingerprint::of_digest(&[0xff; 32]).as_str(), "//////////////////////////////////////////8");
        let counting: [u8; 32] = std::array::from_fn(|i| i as u8);
        assert_eq!(Fingerprint::of_digest(&counting).as_str(), "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8");
    }

    /// Only exactly 43 characters of the base64 alphabet are a
    /// fingerprint, over arbitrary strings of every length and alphabet,
    /// beside a reference written another way.
    #[test]
    fn only_exactly_43_base64_characters_are_a_fingerprint() {
        let reference = |s: &str| s.chars().count() == 43 && s.len() == 43 && s.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_lowercase() || c.is_ascii_digit() || c == '+' || c == '/');
        let mut rng = Rng(7);
        let pool: Vec<char> = "ABCxyz019+/=-_ .\n\0\u{e9}\u{2013}:".chars().collect();
        for _ in 0..20_000 {
            let len = match rng.below(3) {
                0 => 43,
                1 => 42 + rng.below(3),
                _ => rng.below(100),
            };
            let s: String = (0..len).map(|_| pool[rng.below(pool.len())]).collect();
            assert_eq!(Fingerprint::parse(&s).is_some(), reference(&s), "{s:?}");
            if let Some(f) = Fingerprint::parse(&s) {
                assert_eq!(f.as_str(), s);
            }
        }
        let good = "gP25D2XRn9dufnxg5clSA93vpX4mP5G3ujfNaRROIa8";
        assert!(Fingerprint::parse(good).is_some());
        for bad in [&good[..42], &format!("{good}A"), &format!("{good}="), &format!("SHA256:{good}"), &good.replace('g', "-"), &good.replace('g', "="), &good.replace('g', "_"), &good.replace('g', " "), &good.replace('g', "\u{e9}"), ""] {
            assert!(Fingerprint::parse(bad).is_none(), "{bad:?}");
        }
        for c in (0u8..=255).filter(|c| !Fingerprint::ALPHABET.contains(c)) {
            for at in [0, 20, 42] {
                let mut b = good.as_bytes().to_vec();
                b[at] = c;
                assert!(Fingerprint::from_bytes(&b).is_none(), "{c} at {at}");
            }
        }
        for c in Fingerprint::ALPHABET {
            let b = vec![*c; 43];
            assert_eq!(Fingerprint::from_bytes(&b).map(|f| f.as_str().as_bytes()[0]), Some(*c));
        }
    }

    /// A record is one line, which reads back as the record, over arbitrary
    /// records; and no line is read that is not exactly one.
    #[test]
    fn a_record_writes_and_reads_back_and_nothing_else_is_one() {
        let mut rng = Rng(11);
        for _ in 0..5_000 {
            let s = rng.seen();
            let line = s.line();
            assert!(line.ends_with('\n') && line.matches('\n').count() == 1 && line.len() <= MAX_LINE, "{line:?}");
            assert_eq!(Seen::parse(line.trim_end_matches('\n').as_bytes()), Some(s));
        }
        let ok = format!("501 {} 1766000000 claude_code", fp(1).as_str());
        assert_eq!(Seen::parse(ok.as_bytes()).map(|s| (s.uid, s.first_seen, s.kind)), Some((501, 1_766_000_000, AgentKind::ClaudeCode)));
        let f = fp(1);
        let f = f.as_str();
        for bad in [
            String::new(),
            "501".to_owned(),
            format!("501 {f} 1766000000"),
            format!("501 {f} 1766000000 claude_code "),
            format!("501 {f} 1766000000 claude_code extra"),
            format!(" 501 {f} 1766000000 claude_code"),
            format!("501  {f} 1766000000 claude_code"),
            format!("501\t{f}\t1766000000\tclaude_code"),
            format!("0501 {f} 1766000000 claude_code"),
            format!("+501 {f} 1766000000 claude_code"),
            format!("-1 {f} 1766000000 claude_code"),
            format!("4294967296 {f} 1766000000 claude_code"),
            format!("501 {f} 18446744073709551616 claude_code"),
            format!("501 {f} 01766000000 claude_code"),
            format!("501 {f} 1.5 claude_code"),
            format!("501 {} 1766000000 claude_code", &f[..42]),
            format!("501 {f}A 1766000000 claude_code"),
            format!("501 {f} 1766000000 Claude_Code"),
            format!("501 {f} 1766000000 claude"),
            format!("501 {f} 1766000000 claude_code\r"),
            format!("501 {f} 1766000000 claude_code\0"),
            format!("501 {f} 1766000000 {}", "claude_code".repeat(10)),
        ] {
            assert_eq!(Seen::parse(bad.as_bytes()), None, "{bad:?}");
        }
        assert_eq!(Seen::parse(b"501 \xff 1 claude_code"), None);
        assert!(Seen::parse(format!("4294967295 {f} 18446744073709551615 install_script").as_bytes()).is_some(), "the largest numbers");
    }

    /// The longest record fits a line with room, and every kind has its own
    /// word, the name the decision log writes.
    #[test]
    fn the_longest_line_fits_and_each_kind_has_its_own_word() {
        let longest = KINDS.iter().map(|k| Seen { uid: u32::MAX, fingerprint: fp(0), first_seen: u64::MAX, kind: *k }.line().len()).max().unwrap();
        assert_eq!(longest, 91);
        assert!(longest < MAX_LINE);
        assert!(MAX_INPUT >= MAX_RECORDS * longest);
        let mut words = HashSet::new();
        for k in KINDS {
            assert!(words.insert(word(k)), "{k:?}");
            assert_eq!(format!("\"{}\"", word(k)), serde_json::to_string(&k).unwrap(), "the decision log's own name");
            assert_eq!(kind_of_word(word(k).as_bytes()), Some(k));
            assert!(KINDS.iter().filter(|o| **o == k).count() == 1);
        }
        assert_eq!(kind_of_word(b""), None);
    }

    /// The records write as text and read back the same, over arbitrary
    /// sets; and corrupt lines, oversize lines, NULs, bytes that are not
    /// UTF-8 and a text with no end of line, put between them or after
    /// them, do not change one record read.
    #[test]
    fn the_text_round_trips_and_corrupt_lines_break_nothing_else() {
        let mut rng = Rng(23);
        for round in 0..300 {
            let mut hosts = Hosts::default();
            for _ in 0..rng.below(40) {
                hosts.keep(rng.seen());
            }
            let text = hosts.text();
            let back = Hosts::from_text(text.as_bytes());
            assert_eq!(back.records().collect::<Vec<_>>(), hosts.records().collect::<Vec<_>>(), "round {round}");
            assert_eq!(back.text(), text);
            let mut mixed = Vec::new();
            for line in text.lines() {
                for _ in 0..rng.below(3) {
                    match rng.below(7) {
                        0 => {
                            let n = rng.below(300);
                            mixed.extend(rng.bytes(n));
                        }
                        1 => mixed.extend(vec![b'x'; MAX_LINE + rng.below(5_000)]),
                        2 => mixed.extend(b"\0\0\0 \0"),
                        3 => mixed.extend(&line.as_bytes()[..rng.below(line.len())]),
                        4 => mixed.extend(b"\xff\xfe\x80 501 \xc3"),
                        5 => mixed.extend(line.replace(' ', "  ").as_bytes()),
                        _ => {}
                    }
                    mixed.push(b'\n');
                }
                mixed.extend(line.as_bytes());
                mixed.push(b'\n');
            }
            mixed.extend(b"501 half a li");
            let read = Hosts::from_text(&mixed);
            let want: Vec<&Seen> = hosts.records().collect();
            let got: Vec<&Seen> = read.records().collect();
            for w in &want {
                assert!(got.contains(w), "round {round}: {w:?} lost");
            }
            assert!(got.len() >= want.len());
        }
    }

    /// A record repeated in the text is one; the first stands.
    #[test]
    fn a_repeated_record_is_read_once_and_the_first_stands() {
        let a = Seen { uid: 501, fingerprint: fp(1), first_seen: 10, kind: AgentKind::ClaudeCode };
        let again = Seen { first_seen: 99, kind: AgentKind::Codex, ..a };
        let text = format!("{}{}", a.line(), again.line());
        let h = Hosts::from_text(text.as_bytes());
        assert_eq!(h.records().collect::<Vec<_>>(), vec![&a]);
    }

    /// The lines left out are counted: those that are not empty and not a
    /// record, a repeat of one not among them.
    #[test]
    fn the_lines_left_out_of_a_text_are_counted() {
        let a = Seen { uid: 501, fingerprint: fp(1), first_seen: 10, kind: AgentKind::ClaudeCode };
        let text = format!("{}junk\n\n{}\n\0\0\n{}", a.line(), "x".repeat(200), a.line());
        let (h, skipped) = Hosts::read(text.as_bytes());
        assert_eq!((h.len(), skipped), (1, 3));
        assert_eq!(Hosts::read(b"").1, 0);
        assert_eq!(Hosts::read(a.line().as_bytes()).1, 0);
    }

    fn seen(uid: u32, n: u64) -> Seen {
        Seen { uid, fingerprint: fp(n), first_seen: n, kind: AgentKind::Codex }
    }

    /// At most 1,024 records are kept for an account, its own oldest dropped
    /// and told again where the newest are not, so that no flood of one
    /// account's evicts another's; at most 4,096 in all, the oldest of the
    /// account with the most dropped; whether met in one run or read from a
    /// text of more.
    #[test]
    fn the_bounds_drop_the_oldest_of_the_account_that_is_over_and_a_dropped_host_is_told_again() {
        let mut h = Hosts::default();
        for uid in 1..=3u32 {
            for i in 0..MAX_RECORDS_PER_ACCOUNT as u64 {
                h.keep(seen(uid, i));
            }
        }
        for i in 0..MAX_RECORDS_PER_ACCOUNT as u64 + 10 {
            h.keep(seen(9, i));
        }
        assert_eq!(h.len(), 3 * MAX_RECORDS_PER_ACCOUNT + MAX_RECORDS_PER_ACCOUNT);
        assert!(!h.knows(9, fp(0)) && !h.knows(9, fp(9)) && h.knows(9, fp(10)) && h.knows(9, fp(MAX_RECORDS_PER_ACCOUNT as u64 + 9)), "its own oldest dropped");
        for uid in 1..=3u32 {
            assert!(h.knows(uid, fp(0)), "account {uid}'s oldest is kept while another's flood is its own to drop");
        }
        assert_eq!(h.records().next().map(|s| (s.uid, s.fingerprint)), Some((1, fp(0))));
        // A fifth account over the total drops the oldest of the fullest.
        h.keep(seen(10, 0));
        assert_eq!(h.len(), MAX_RECORDS);
        assert!(!h.knows(1, fp(0)) && h.knows(1, fp(1)) && h.knows(2, fp(0)) && h.knows(10, fp(0)));
        assert!(told(&h.decide(&signin(1, Some("later"), fp(0)), 7)), "a dropped host is told again");
        assert_eq!(h.decide(&signin(1, Some("later"), fp(0)), 8), Decision::Known);
        let text = (0..MAX_RECORDS + 500).map(|i| seen(501, i as u64).line()).collect::<String>();
        let read = Hosts::from_text(text.as_bytes());
        assert_eq!(read.len(), MAX_RECORDS_PER_ACCOUNT);
        assert!(read.knows(501, fp(MAX_RECORDS as u64 + 499)) && !read.knows(501, fp(0)));
        let many = (0..MAX_RECORDS as u64 + 500).map(|i| seen(1 + (i % 8) as u32, i).line()).collect::<String>();
        let read = Hosts::from_text(many.as_bytes());
        assert_eq!(read.len(), MAX_RECORDS, "eight accounts of 600 and more are 4,096 and no more");
    }

    /// The account's own limit holds however many sessions it is told in,
    /// so that minted sessions multiply neither the tells nor the writes: 16
    /// an hour, then one line, then nothing; another account's has its own.
    #[test]
    fn minted_sessions_do_not_multiply_the_accounts_limit() {
        let mut h = Hosts::default();
        let (mut told_n, mut lines) = (0, 0);
        for i in 0..100u64 {
            let id = format!("minted{i}");
            for k in 0..9u64 {
                match h.decide(&signin(501, Some(&id), fp(i * 10 + k)), 50 + i) {
                    Decision::Tell(_) => told_n += 1,
                    Decision::Summary(s) => {
                        assert!(s.account || k == 8, "the session's own line is the ninth host's");
                        lines += 1;
                    }
                    _ => {}
                }
            }
        }
        assert_eq!(told_n, TOLD_PER_ACCOUNT_WINDOW, "sixteen in all, from a hundred sessions");
        assert!(h.len() <= TOLD_PER_ACCOUNT_WINDOW as usize);
        assert!(lines >= 1, "said once");
        let Decision::Summary(s) = ({
            let mut g = Hosts::default();
            let mut last = Decision::Over;
            for k in 0..=TOLD_PER_ACCOUNT_WINDOW as u64 {
                last = g.decide(&signin(7, Some(&format!("s{}", k / 8)), fp(k)), 10);
            }
            last
        }) else {
            panic!("the seventeenth host is the account's line")
        };
        assert!(s.account && s.args() == [SUMMARY, ACCOUNT] && s.words().contains("sessions of one account have signed in to more than 16 new hosts"), "{:?}", s.words());
        assert!(told(&h.decide(&signin(502, Some("other"), fp(9_999)), 60)), "another account has its own sixteen");
        assert!(told(&h.decide(&signin(501, Some("later"), fp(10_000)), 50 + WINDOW_SECS + 100)), "an hour later the account's window is new");
    }

    /// A sign-in in doubt is told and counted like a new host, whatever the
    /// record holds, recorded for nothing and named for what it is.
    #[test]
    fn a_sign_in_in_doubt_is_told_unchecked_never_recorded_and_counted() {
        let mut h = Hosts::default();
        h.keep(seen(501, 5));
        let mut s = signin(501, Some("812.3"), fp(5));
        s.doubt = Some("evicted");
        let Decision::Tell(t) = h.decide(&s, 10) else { panic!("a host the record holds is told in doubt") };
        assert!(t.record.is_none() && t.doubt.as_deref() == Some("evicted") && t.of() == UNCHECKED);
        assert_eq!(t.args(), ["unchecked", "evicted"]);
        s.hint = Some("host.example");
        let Decision::Tell(t) = h.decide(&s, 11) else { panic!() };
        assert_eq!(t.args(), ["unchecked", "evicted", "host.example"]);
        let w = t.words();
        assert!(w.contains("could not check against its record (evicted)") && w.contains("ssh was given host.example") && w.contains("Nothing was refused"), "{w}");
        assert_eq!(h.len(), 1, "nothing was recorded");
        for i in 0..TOLD_PER_WINDOW as u64 - 2 {
            let mut d = signin(501, Some("812.3"), fp(50 + i));
            d.doubt = Some("evicted");
            assert!(told(&h.decide(&d, 12)), "{i}");
        }
        let mut d = signin(501, Some("812.3"), fp(99));
        d.doubt = Some("evicted");
        assert!(matches!(h.decide(&d, 13), Decision::Summary(_)), "in doubt it is counted in the window as a new host is");
        let mut outside = signin(501, None, fp(5));
        outside.doubt = Some("evicted");
        assert_eq!(h.decide(&outside, 14), Decision::Outside, "in doubt outside every session it is nothing");
        let mut junk = signin(501, Some("9.9"), fp(6));
        junk.doubt = Some("a b\n(c)");
        let Decision::Tell(t) = h.decide(&junk, 15) else { panic!() };
        assert_eq!(t.doubt.as_deref(), Some("a?b??c?"), "the reason is made plain");
    }

    /// A text longer than the input read is read from its end, from the
    /// first line that starts whole, and one exactly its size is read all.
    #[test]
    fn a_text_past_the_input_bound_is_read_from_its_end_whole_lines_only() {
        let line = |i: u64| Seen { uid: 7, fingerprint: fp(i), first_seen: 5, kind: AgentKind::Aider }.line();
        let per = line(0).len();
        let count = MAX_INPUT / per + 50;
        let text: String = (0..count as u64).map(line).collect();
        assert!(text.len() > MAX_INPUT);
        let h = Hosts::from_text(text.as_bytes());
        assert!(h.knows(7, fp(count as u64 - 1)));
        assert!(!h.knows(7, fp(0)));
        assert_eq!(h.len(), MAX_RECORDS_PER_ACCOUNT);
        assert!(h.knows(7, fp(count as u64 - MAX_RECORDS_PER_ACCOUNT as u64)), "the newest of the account's are kept");
        let cut_in = text.len() - MAX_INPUT;
        let first_whole = (0..count as u64).find(|i| i * per as u64 >= cut_in as u64).unwrap();
        assert!(!h.knows(7, fp(first_whole - 1)), "the line cut by the bound is not read");
        let exact = "y".repeat(MAX_INPUT - 1) + "\n";
        assert_eq!(tail(exact.as_bytes()).len(), MAX_INPUT);
        let over = format!("z\n{exact}");
        assert_eq!(tail(over.as_bytes()), exact.as_bytes(), "a cut that lands on a line start loses nothing");
        let cut_mid = format!("zz{}", "y".repeat(MAX_INPUT - 1));
        assert_eq!(tail(cut_mid.as_bytes()), b"", "no line starts in it");
    }

    /// What is read of a long text is its end alone: records before more
    /// than the input bound of other lines are not read, and a cut that
    /// lands inside a record does not make another record of its tail.
    #[test]
    fn only_the_end_of_a_long_text_is_read_and_a_cut_line_makes_no_record() {
        let old = Seen { uid: 501, fingerprint: fp(1), first_seen: 1, kind: AgentKind::Codex };
        let new = Seen { uid: 501, fingerprint: fp(2), first_seen: 2, kind: AgentKind::Codex };
        let junk = "x\n".repeat(MAX_INPUT / 2 + 10);
        let text = format!("{}{junk}{}", old.line(), new.line());
        assert!(text.len() > MAX_INPUT);
        let h = Hosts::from_text(text.as_bytes());
        assert_eq!(h.records().collect::<Vec<_>>(), vec![&new], "the old record is past the bound");
        // A line "1501 ..." cut after its first byte leaves "501 ...", a
        // whole record of another account: the cut line is not read.
        let cut_line = Seen { uid: 1501, fingerprint: fp(3), first_seen: 3, kind: AgentKind::Aider }.line();
        let after = MAX_INPUT - (cut_line.len() - 1);
        let text = format!("{}{cut_line}{}\n", "x".repeat(100), "z".repeat(after - 1));
        assert_eq!(text.len() - MAX_INPUT, 101, "the bound cuts the record after its first byte");
        assert!(Seen::parse(&cut_line.as_bytes()[1..cut_line.len() - 1]).is_some(), "what is left is a whole record");
        let h = Hosts::from_text(text.as_bytes());
        assert!(h.is_empty(), "{:?}", h.records().collect::<Vec<_>>());
    }

    /// The fixed numbers: 4,096 records, eight new hosts told in
    /// an hour, a window of 3,600 seconds, a fingerprint of 43 characters.
    #[test]
    fn the_numbers_are_pinned() {
        assert_eq!((MAX_RECORDS, TOLD_PER_WINDOW, WINDOW_SECS, Fingerprint::LEN, MAX_LINE), (4_096, 8, 3_600, 43, 96));
        assert_eq!(MAX_INPUT, 4_096 * 96);
        assert_eq!(RULE, "R-039");
    }

    /// A new host is told once for an account and key, ever: a second sign-in
    /// is not told, and a second session's is told as a known host's; another
    /// account or another key is new.
    #[test]
    fn a_new_host_is_told_once_for_an_account_and_key_ever() {
        let mut h = Hosts::default();
        let d = h.decide(&signin(501, Some("812.3"), fp(1)), 1_000);
        let Decision::Tell(t) = d else { panic!("{d:?}") };
        assert_eq!(t.record, Some(Seen { uid: 501, fingerprint: fp(1), first_seen: 1_000, kind: AgentKind::ClaudeCode }));
        assert_eq!((t.pid, t.session.as_str(), t.kind), (812, "812.3", Some(AgentKind::ClaudeCode)));
        assert_eq!(h.decide(&signin(501, Some("812.3"), fp(1)), 1_001), Decision::Known, "a second sign-in");
        let Decision::Tell(t) = h.decide(&signin(501, Some("900.1"), fp(1)), 99_999_999) else { panic!("a second session, any time later") };
        assert_eq!((t.of(), t.record), (KNOWN, None));
        assert!(told(&h.decide(&signin(502, Some("812.3"), fp(1)), 1_002)), "another account");
        assert!(told(&h.decide(&signin(501, Some("812.3"), fp(2)), 1_003)), "another key");
        assert_eq!(h.len(), 3);
        let mut other_kind = signin(501, Some("5.5"), fp(1));
        other_kind.session = Some(Session { id: "5.5", kind: Some(AgentKind::Codex) });
        let Decision::Tell(t) = h.decide(&other_kind, 5) else { panic!("told for its session") };
        assert_eq!(t.of(), KNOWN, "a kind of session never makes a host new");
    }

    /// A host the account knows is told once in each session, and no sign-in
    /// is told twice: the one that made it known is the session's own. A code
    /// forge the account knows is told in none, and a new one all the same.
    #[test]
    fn a_known_host_is_told_once_in_each_session_and_a_code_forge_in_none() {
        let mut h = Hosts::default();
        assert!(told(&h.decide(&signin(501, Some("1.1"), fp(1)), 10)));
        assert_eq!(h.decide(&signin(501, Some("1.1"), fp(1)), 11), Decision::Known, "the sign-in told as new is not told again");
        let mut s = signin(501, Some("2.2"), fp(1));
        s.hint = Some("deploy@prod.example");
        let Decision::Tell(t) = h.decide(&s, 12) else { panic!("a second session's first") };
        assert_eq!((t.args(), t.record), (vec!["known".to_owned(), "deploy@prod.example".to_owned()], None));
        let w = t.words();
        for part in ["its account has used before, for the first time in this session", "ssh was given deploy@prod.example", "once for each host in a session", "Nothing was refused", "(rule R-039)"] {
            assert!(w.contains(part), "{part}: {w}");
        }
        assert_eq!(h.decide(&s, 13), Decision::Known, "again in the session");
        assert_eq!(h.len(), 1, "nothing more is kept");
        for (i, given) in ["git@github.com", "GitHub.com", "ssh://git@ssh.github.com:443/a/b.git", "git@gitlab.com", "git@codeberg.org", "ssh://git-codecommit.eu-west-1.amazonaws.com/v1/repos/a", "org@vs-ssh.visualstudio.com", "git-codecommit.cn-north-1.amazonaws.com.cn", "git-codecommit-fips.us-east-1.amazonaws.com"].into_iter().enumerate() {
            let id = format!("forge{i}");
            let mut f = signin(501, Some(&id), fp(1));
            f.hint = Some(given);
            assert_eq!(h.decide(&f, 20), Decision::Known, "{given}");
            f.fingerprint = Some(fp(100 + i as u64));
            assert!(told(&h.decide(&f, 21)), "{given}, whose key is new");
        }
        for given in ["git-codecommit.a.b.amazonaws.com", "github.com.example", "github.com@prod.example", "prod.example", "git@git.example.com"] {
            assert!(!is_forge(given), "{given}");
        }
    }

    /// The known hosts told have limits of their own, eight an hour for a
    /// session and sixteen for an account, past which nothing is said; they
    /// take none of the new hosts' places.
    #[test]
    fn known_hosts_have_limits_of_their_own() {
        let mut h = Hosts::default();
        for i in 0..40 {
            h.keep(seen(501, i));
        }
        let count = |h: &mut Hosts, id: &str| (0..40).filter(|i| told(&h.decide(&signin(501, Some(id), fp(*i)), 50))).count();
        assert_eq!(count(&mut h, "1.1"), 8);
        assert_eq!(h.decide(&signin(501, Some("1.1"), fp(39)), 51), Decision::Over);
        assert!(told(&h.decide(&signin(501, Some("1.1"), fp(500)), 52)), "a new host is told all the same");
        assert_eq!((count(&mut h, "2.2"), count(&mut h, "3.3")), (8, 0), "sixteen for the account");
        assert!(told(&h.decide(&signin(501, Some("3.3"), fp(0)), 50 + WINDOW_SECS)), "the next hour");
    }

    /// Outside every session nothing is recorded, told or counted.
    #[test]
    fn outside_every_session_nothing_is_recorded() {
        let mut h = Hosts::default();
        for i in 0..50 {
            assert_eq!(h.decide(&signin(501, None, fp(i)), i), Decision::Outside);
        }
        assert!(h.is_empty() && h.text().is_empty());
        let d = h.decide(&signin(501, Some("1.1"), fp(0)), 60);
        assert!(told(&d), "and the budget of a session is whole");
    }

    /// When the account, the session's kind or the key cannot be read
    /// whole, the host is told, and recorded for nothing, whether or not
    /// it has been told of before.
    #[test]
    fn what_cannot_be_read_whole_is_told_and_never_recorded() {
        let mut h = Hosts::default();
        assert!(told(&h.decide(&signin(501, Some("1.1"), fp(1)), 10)));
        for what in ["the account", "the key", "the session's kind"] {
            let mut s = signin(501, Some("1.1"), fp(1));
            match what {
                "the account" => s.uid = None,
                "the key" => s.fingerprint = None,
                _ => s.session = Some(Session { id: "1.1", kind: None }),
            }
            let d = h.decide(&s, 20);
            let Decision::Tell(t) = d else { panic!("{what}: {d:?}") };
            assert_eq!(t.record, None, "{what}");
            let w = t.words();
            assert!(w.contains("could not") && w.contains(RULE), "{what}: {w}");
        }
        assert_eq!(h.len(), 1, "nothing of them kept");
        let mut s = signin(501, Some("1.1"), fp(9));
        s.fingerprint = None;
        let again = h.decide(&s, 21);
        assert!(told(&again), "told again, every time");
    }

    /// Eight new hosts are told in an hour for a session, then one summary
    /// and nothing more, none of the rest recorded; the next hour starts a
    /// window afresh, and a known host, another session and time that goes
    /// backwards are as they should be.
    #[test]
    fn eight_new_hosts_are_told_in_an_hour_then_one_summary() {
        let mut h = Hosts::default();
        let t0 = 1_000_000;
        for i in 0..8 {
            assert!(told(&h.decide(&signin(501, Some("9.9"), fp(i)), t0 + i)), "host {i}");
        }
        let Decision::Summary(s) = h.decide(&signin(501, Some("9.9"), fp(8)), t0 + 10) else { panic!("the ninth") };
        assert_eq!((s.session.as_str(), s.kind), ("9.9", Some(AgentKind::ClaudeCode)));
        for i in 9..40 {
            assert_eq!(h.decide(&signin(501, Some("9.9"), fp(i)), t0 + 20 + i), Decision::Over, "host {i}");
        }
        assert_eq!(h.len(), 8, "the rest are not recorded");
        assert_eq!(h.decide(&signin(501, Some("9.9"), fp(0)), t0 + 100), Decision::Known, "a told host costs nothing");
        assert!(told(&h.decide(&signin(501, Some("8.8"), fp(50)), t0 + 100)), "another session has its own eight");
        assert_eq!(h.decide(&signin(501, Some("9.9"), fp(60)), t0 + WINDOW_SECS - 1), Decision::Over, "the last second of the hour");
        assert!(told(&h.decide(&signin(501, Some("9.9"), fp(8)), t0 + WINDOW_SECS)), "the ninth is told in the next window");
        assert!(told(&h.decide(&signin(501, Some("9.9"), fp(9)), t0 + WINDOW_SECS + 1)));
        let mut back = Hosts::default();
        for i in 0..8 {
            assert!(told(&back.decide(&signin(1, Some("a"), fp(i)), 5_000)));
        }
        assert!(matches!(back.decide(&signin(1, Some("a"), fp(8)), 5_001), Decision::Summary(_)));
        assert!(told(&back.decide(&signin(1, Some("a"), fp(9)), 4_000)), "a clock that went backwards opens a window");
    }

    /// The windows kept are bounded, and a window forgotten is a fresh one.
    #[test]
    fn the_windows_are_bounded_and_a_forgotten_one_is_fresh() {
        let mut h = Hosts::default();
        for i in 0..8 {
            assert!(told(&h.decide(&signin(1, Some("first"), fp(i)), 100)));
        }
        assert!(matches!(h.decide(&signin(1, Some("first"), fp(8)), 101), Decision::Summary(_)));
        for s in 0..MAX_WINDOWS + 5 {
            let id = format!("other{s}");
            assert!(told(&h.decide(&signin(1_000 + s as u32, Some(&id), fp(1_000 + s as u64)), 200 + s as u64)));
        }
        assert!(h.new.sessions.len() <= MAX_WINDOWS);
        assert!(told(&h.decide(&signin(1, Some("first"), fp(8)), 300)), "its window was forgotten: told, as new");
    }

    /// The words name the rule, the host key, what was not done and what
    /// to do; carry the hint made plain; and have no dash and no line.
    #[test]
    fn the_words_say_what_happened_and_nothing_was_refused() {
        let mut h = Hosts::default();
        let mut s = signin(501, Some("812.3"), fp(7));
        s.hint = Some("git@github.com\n(evil)  host");
        let Decision::Tell(t) = h.decide(&s, 5) else { panic!() };
        assert_eq!(t.hint.as_deref(), Some("git@github.com??evil???host"));
        let w = t.words();
        for part in ["Told:", "for the first time", "pid 812", "in session 812.3", "started by Claude Code", "(rule R-039)", &format!("SHA256:{}", fp(7).as_str()), "ssh was given git@github.com??evil???host", "Nothing was refused", "look at what your agent is doing"] {
            assert!(w.contains(part), "{part}: {w}");
        }
        assert!(!w.contains('\n') && !w.contains('\u{2014}') && !w.contains('\u{2013}'), "{w}");
        let Decision::Summary(sum) = ({
            for i in 0..8 {
                h.decide(&signin(501, Some("1.1"), fp(100 + i)), 6);
            }
            h.decide(&signin(501, Some("1.1"), fp(200)), 7)
        }) else {
            panic!()
        };
        let w = sum.words();
        for part in ["more than 8 new hosts within an hour", "in session 1.1", "(rule R-039)", "Nothing was refused"] {
            assert!(w.contains(part), "{part}: {w}");
        }
        assert!(!w.contains('\n') && !w.contains('\u{2014}') && !w.contains('\u{2013}'));
        let no_hint = signin(501, Some("2.2"), fp(300));
        let Decision::Tell(t) = h.decide(&no_hint, 8) else { panic!() };
        assert!(!t.words().contains("was given"));
    }

    /// What `ssh` was asked to reach: the first argument that is no option
    /// and no option's value, as `git` and a person write one, and none
    /// where there is none, over arbitrary arguments too.
    #[test]
    fn the_host_ssh_was_asked_to_reach_is_its_first_plain_argument() {
        let args = |s: &str| s.split(' ').map(str::to_owned).collect::<Vec<_>>();
        for (line, want) in [
            ("ssh github.com", Some("github.com")),
            ("ssh git@github.com git-upload-pack repo.git", Some("git@github.com")),
            ("ssh -o SendEnv=GIT_PROTOCOL git@github.com git-upload-pack x", Some("git@github.com")),
            ("ssh -p 2222 -i key host.example ls", Some("host.example")),
            ("ssh -p2222 host.example", Some("host.example")),
            ("ssh -vvv -4 -Aq host.example", Some("host.example")),
            ("ssh -J jump.example target.example", Some("target.example")),
            ("ssh -l admin host.example", Some("host.example")),
            ("ssh -- -odd.example", Some("-odd.example")),
            ("ssh -o", None),
            ("ssh -p", None),
            ("ssh", None),
            ("ssh -v", None),
            ("ssh --", None),
            ("ssh - host.example", Some("host.example")),
            ("ssh -W host.example:22 other.example", Some("other.example")),
        ] {
            let a = args(line);
            assert_eq!(ssh_target(&a), want, "{line}");
        }
        assert_eq!(ssh_target(&[]), None);
        assert_eq!(ssh_target(&["ssh".to_owned(), String::new()]), None, "an empty argument names nothing");
        let mut rng = Rng(5);
        let pool = ["ssh", "-o", "-p", "-i", "--", "-", "-vv", "-J", "host", "user@host", "", "x y", "-Lfoo", "-W", "a:b"];
        for _ in 0..5_000 {
            let a: Vec<String> = (0..rng.below(8)).map(|_| pool[rng.below(pool.len())].to_owned()).collect();
            if let Some(t) = ssh_target(&a) {
                assert!(a.iter().skip(1).any(|x| x == t) && !t.is_empty(), "{a:?} gave {t:?}");
            }
        }
    }

    /// A hint is made plain and short: nothing for nothing, every control
    /// character, space and parenthesis a `?`, 64 characters at most.
    #[test]
    fn a_hint_is_made_plain_and_short() {
        assert_eq!(plain(""), None);
        assert_eq!(plain("   \t"), None);
        assert_eq!(plain("host.example"), Some("host.example".to_owned()));
        assert_eq!(plain("a b\nc\u{0}d(e)"), Some("a?b?c?d?e?".to_owned()));
        assert_eq!(plain(&"x".repeat(500)).map(|s| s.chars().count()), Some(MAX_TEXT));
        assert_eq!(plain(&"\u{e9}".repeat(500)), Some("?".repeat(MAX_TEXT)));
        assert_eq!(plain("\u{202e}evil"), Some("?evil".to_owned()), "a direction mark is no visible character");
    }

    /// The options of ssh(1) that take an argument, each by itself and
    /// joined to its argument, leave the target to be the first argument that
    /// is none: `-B` and `-P` among them, which a target was once taken from.
    #[test]
    fn every_option_that_takes_an_argument_leaves_the_target_after_it() {
        let args = |v: &[&str]| v.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>();
        for o in "BbcDEeFIiJLlmOopPQRSWw".chars() {
            let spaced = args(&["ssh", &format!("-{o}"), "value", "real.example", "ls"]);
            assert_eq!(ssh_target(&spaced), Some("real.example"), "-{o} value");
            let joined = args(&["ssh", &format!("-{o}value"), "real.example"]);
            assert_eq!(ssh_target(&joined), Some("real.example"), "-{o}value");
            let after_flags = args(&["ssh", &format!("-n{o}"), "value", "real.example"]);
            assert_eq!(ssh_target(&after_flags), Some("real.example"), "-n{o} value");
        }
        for o in "1246AaCfGgKkMNnqsTtVvXxYy".chars() {
            let flag = args(&["ssh", &format!("-{o}"), "real.example"]);
            assert_eq!(ssh_target(&flag), Some("real.example"), "-{o} takes none");
        }
        assert_eq!(ssh_target(&args(&["ssh", "-B", "en0", "real.example"])), Some("real.example"));
        assert_eq!(ssh_target(&args(&["ssh", "-P", "tag", "real.example"])), Some("real.example"));
        assert_eq!(ssh_target(&args(&["ssh", "-o", "HostName=evil.example", "alias"])), Some("alias"), "what it is given, not where it goes");
    }

    /// The numbers the rule is designed with are these, pinned apart from the
    /// tests that use them as bounds.
    #[test]
    fn the_bounds_are_pinned() {
        assert_eq!(
            (MAX_RECORDS, MAX_RECORDS_PER_ACCOUNT, MAX_LINE, MAX_INPUT, TOLD_PER_WINDOW, TOLD_PER_ACCOUNT_WINDOW, WINDOW_SECS, MAX_WINDOWS, MAX_ACCOUNT_WINDOWS, MAX_TEXT),
            (4_096, 1_024, 96, 4_096 * 96, 8, 16, 3_600, 64, 256, 64)
        );
    }
}
