//! `guard notify`: tell the developer when something is blocked, when Guard
//! stops protecting, and when it cannot tell them. It runs in the developer's
//! login session and watches `guardd`'s control socket, which shows it only
//! this user's blocks.
//! One notification goes out per file per agent session, every install
//! script's block gets its own, and the self-test's never do, as each
//! session's profile says (`model::Notified`); a decoy touched outside
//! every session goes out once a program a day (R-030), a session's own
//! value used in an exec once a session (told every time, it floods `guardd`'s
//! own per-watcher queue faster than it can be drained, so it is limited
//! upstream, in `policy::canary::Told`). An outside touch shares the ordinary
//! burst below; a use, with no block of its own to carry it (`own_block`
//! false), goes through the same per-session [`TRIP_BURST`] a trip's own block
//! uses, so it is not crowded into a generic summary by unrelated told items
//! sharing the ordinary burst. Either way, at most [`BURST`] ordinary
//! notifications go out in any [`WINDOW`], at most [`TOLD_BURST`] of them of
//! what was told and not refused, the rest summed when it ends. Posts go
//! through `osascript` with the words as arguments, never as script text.
//!
//! On Linux the same notifier watches `guardd-linux`'s report socket, which
//! answers alike, and posts through the desktop's notification service on
//! the session bus (`crate::dbus`), in the same words, limited alike. With
//! no desktop, nothing is posted, each post that could not go out is said
//! on its standard error, and it watches on.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use control::paths;
use control::protocol::{Block, CallError, Connection, HEARTBEAT, Login, Op, Outcome, Reply, Request, Touch, WATCHERS_FULL};
use model::Notified;
use policy::Platform;

use crate::saying;
use crate::time;
use crate::words;

/// At most this many notifications in any [`WINDOW`].
pub const BURST: usize = 6;
pub const WINDOW: Duration = Duration::from_secs(60);
/// Of those, the most that may be of something let through and told, so that a
/// session cannot fill the burst with harmless notices before a refusal.
pub const TOLD_BURST: usize = 3;
/// The most amounts sent (R-023) posted for one session's count of one kind at
/// one step, each of another place: an upload shared among a host's addresses
/// passes the limit at each.
pub const AMOUNTS: u64 = 3;
/// Remembered (session, file) pairs, so a long run stays bounded.
pub const REMEMBERED: usize = 4096;
/// The most trips of the probing tripwire posted within [`WINDOW`] for one
/// outermost session, its own and those inside it, past the burst; the rest
/// held for the summary, so that a session starting many scripts that each
/// trip cannot post without end.
pub const TRIP_BURST: usize = 3;
/// `osascript` is given this long to post before it is stopped.
pub const POST_LIMIT: Duration = Duration::from_secs(5);

/// What to do with a block.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Post this title and body.
    Post(String, String),
    /// Already notified for this file in this session: counted.
    Counted,
    /// Over the burst limit: held for the summary.
    Held,
    /// Never notified: the self-test, or a read a guard let through.
    Skip,
}

/// The grouping and the burst limit, kept apart from posting so it is
/// tested on its own.
pub struct Grouper {
    home: Option<String>,
    /// Whose daemon the blocks are from, for their words.
    platform: Platform,
    seen: HashMap<(String, String), u64>,
    order: VecDeque<(String, String)>,
    posted: VecDeque<Instant>,
    /// Those of [`Grouper::posted`] that were told, not refused.
    posted_told: VecDeque<Instant>,
    held: u64,
    /// Of those held, how many were refused, and how many observe mode let
    /// through; the rest were told.
    held_denied: u64,
    held_observed: u64,
    /// Whose they were, as an alert names them, kept only so far as to tell
    /// one from several.
    held_by: BTreeSet<String>,
    /// The trips posted for each outermost session within the window.
    trips: HashMap<String, VecDeque<Instant>>,
}

impl Grouper {
    pub fn new(home: Option<String>) -> Grouper {
        Grouper::on(home, Platform::MacOs)
    }

    /// A grouper for the blocks of `platform`'s daemon.
    pub fn on(home: Option<String>, platform: Platform) -> Grouper {
        Grouper {
            home,
            platform,
            seen: HashMap::new(),
            order: VecDeque::new(),
            posted: VecDeque::new(),
            posted_told: VecDeque::new(),
            held: 0,
            held_denied: 0,
            held_observed: 0,
            held_by: BTreeSet::new(),
            trips: HashMap::new(),
        }
    }

    pub fn decide(&mut self, b: &Block, now: Instant) -> Action {
        // A trip of the probing tripwire, once a session, past the burst
        // and the grouping, which the refusals before it may have filled.
        // And an alert of the analyser's, which shares it: at most that many a
        // window for one session, since an alert names no session around it.
        if (b.event == control::tripwire::EVENT && b.tripwire.is_some()) || b.analyser.is_some() {
            // A decoy another rule protects: its own refusal already told
            // the developer as that rule's, naming no decoy; posting this
            // trip's own notification too, worded "touched a decoy credential"
            // to be honest about an AT_ONCE trip's meaningless count, would
            // undo that camouflage in Notification Center's own database, which
            // a session with Full Disk Access reads. Said nowhere but `guard
            // log` and `guard tripwire`, the developer's own tools, both
            // unaffected by this. A decoy's own touch (`detail` honestly R-030
            // itself, not another rule it only marks) is unaffected: its own
            // block already named it a decoy the same way, so this adds
            // nothing.
            if b.tripwire.as_ref().is_some_and(|t| t.from_canary) && b.detail.as_deref() != Some(policy::canary::RULE) {
                return Action::Skip;
            }
            // At most [`TRIP_BURST`] a window for one outermost session.
            self.trips.retain(|_, q| q.back().is_some_and(|t| now.duration_since(*t) < WINDOW));
            let key = b.outer.as_ref().map_or_else(|| b.session.clone(), |o| o.session.clone());
            if !self.trips.contains_key(&key) && self.trips.len() >= REMEMBERED {
                self.hold(Some(b));
                return Action::Held;
            }
            let q = self.trips.entry(key).or_default();
            while q.front().is_some_and(|t| now.duration_since(*t) >= WINDOW) {
                q.pop_front();
            }
            if q.len() >= TRIP_BURST {
                self.hold(Some(b));
                return Action::Held;
            }
            q.push_back(now);
            self.posted.push_back(now);
            let (title, body) = words::notification_on(b, self.home.as_deref(), self.platform);
            return Action::Post(title, body);
        }
        // The pause tells an agent's network refusal rather than making it
        // (R-023), so that one is told too, as a told destination is.
        let paused_net = b.outcome == Outcome::ObservedWhilePaused && b.rule == policy::net::RULE;
        let told = b.refused() || b.outcome == Outcome::Told || paused_net;
        let notified = b.profile().notified;
        // A `SelfTest`-kind block is already `Notified::Never` above, from
        // its own profile; this covers only the self-test's own second,
        // npm-flavoured run, which presents as `InstallScript` instead, so
        // its profile alone would otherwise notify it every time
        // (`Notified::Every`). Narrower than the actor's program alone
        // (which would let any session's refusals launder through by running
        // guard-probe itself): the block's own session must itself be rooted as
        // an install script, with no outer, since the genuine run is started
        // directly by the installer, never inside another session. Still
        // not enough on its own: an ordinary postinstall script's own session
        // is itself, structurally, such an outer-less `InstallScript`-kind
        // session too, so a hostile script running `guard-probe` as its own
        // child keeps exactly that shape. `root_actor` closes it: only the
        // genuine run, where the probe is the session's own root, carries it
        // true.
        let laundered_probe = crate::selftest::probe_at_root(b.kind, b.outer.as_ref(), b.root_actor, &b.process);
        if notified == Notified::Never || laundered_probe || !told || words::agents_login(b) {
            return Action::Skip;
        }
        // One for each session at most, after which its asks go untold.
        if words::last_password(b) {
            let (title, body) = words::notification_on(b, self.home.as_deref(), self.platform);
            return Action::Post(title, body);
        }
        // guardd sends one block for each program and saved password asked
        // for, and none of them names either password.
        let asked = b.rule == policy::prompt::KEYCHAIN_ITEMS.rule && b.outcome == Outcome::Told;
        if notified == Notified::Once && !asked {
            // A session stopped for bulk changes, or one told of another
            // destination its lists do not cover (R-023), is told once,
            // whichever file or destination each case names: a count with
            // `guard log` named, not a notification a session's many
            // destinations would turn into a stream. R-023's
            // told and refused cases key apart: an agent's first told
            // destination must not count away a later, genuinely refused one in
            // the same session, which `--network-agents refused` can still
            // make. An amount sent is made but once for each place and step.
            let mut most = 1;
            let what = if b.rule == policy::bulk::RULE {
                // One told of for a slow change may be stopped later, and one told
                // of for either may give many files a new ending.
                match b.outcome {
                    Outcome::Told if words::renamed_many(b).is_some() => "R-014 renamed",
                    Outcome::Told => "R-014 told",
                    _ if b.detail.as_deref() == Some(policy::bulk::home::HOME) => "R-014 home",
                    _ => b.rule.as_str(),
                }
            } else if let Some(a) = words::amount_sent(b) {
                most = AMOUNTS;
                &format!("R-023 sent {} {}", a.pot.name(), a.step())
            } else if b.rule == policy::net::RULE {
                let apart = policy::often::apart(&b.file, b.detail.as_deref()).filter(|_| b.outcome == Outcome::Told && policy::net::kind_granted(b.kind));
                match apart {
                    Some(place) => &format!("R-023 told {place}"),
                    None if b.outcome == Outcome::Told || paused_net => "R-023 told",
                    None => "R-023 refused",
                }
            } else if b.rule == policy::input::RULE {
                // One program may reach the screen and then the clipboard.
                &format!("{} {}", b.event, b.protected_path())
            } else if b.rule == policy::devices::RULE && b.detail.as_deref() == Some(policy::devices::mac::PACKET) {
                // Any packet device will do for a program, and two may open one.
                &format!("{} {}", policy::devices::mac::PACKET, b.process)
            } else if let Some(o) = words::opened_elsewhere(b) {
                // Not counted away by an application opened before it.
                if o == policy::outside::Opens::Screen { "open another screen" } else { "open a file server" }
            } else if b.rule == policy::outside::OTHER_APP_RULE && b.event == "helper" {
                // And one helper after another.
                &format!("helper {}", b.detail.as_deref().unwrap_or_default())
            } else if b.rule == policy::tools::RULE {
                // One program may do several of the acts named.
                &format!("{} {} {}", b.rule, b.detail.as_deref().unwrap_or_default(), b.protected_path())
            } else {
                b.protected_path()
            };
            let key = (b.session.clone(), what.to_owned());
            if let Some(n) = self.seen.get_mut(&key) {
                *n += 1;
                if *n > most {
                    return Action::Counted;
                }
            } else {
                if self.order.len() == REMEMBERED
                    && let Some(old) = self.order.pop_front()
                {
                    self.seen.remove(&old);
                }
                self.order.push_back(key.clone());
                self.seen.insert(key, 1);
            }
        }
        while self.posted.front().is_some_and(|t| now.duration_since(*t) >= WINDOW) {
            self.posted.pop_front();
        }
        while self.posted_told.front().is_some_and(|t| now.duration_since(*t) >= WINDOW) {
            self.posted_told.pop_front();
        }
        let notice = !b.refused();
        if self.posted.len() >= BURST || (notice && self.posted_told.len() >= TOLD_BURST) {
            self.hold(Some(b));
            match b.outcome {
                Outcome::Denied => self.held_denied += 1,
                Outcome::WouldDeny => self.held_observed += 1,
                _ => {}
            }
            return Action::Held;
        }
        self.posted.push_back(now);
        if notice {
            self.posted_told.push_back(now);
        }
        let (title, body) = words::notification_on(b, self.home.as_deref(), self.platform);
        Action::Post(title, body)
    }

    /// [`Grouper::decide`] for a decoy touched outside every session, or
    /// its own value used in a session's exec with nothing else judging
    /// it (the "use" signal, `t.session.is_some()`). A touch
    /// outside every session shares the ordinary burst, since nothing
    /// else of its own ever competes with it there (it is already bound
    /// once a program a day upstream, `policy::canary::Told`). A use is
    /// a session's own only real-time alert for it, with no block of its
    /// own to carry it (`own_block` false), so it goes through
    /// the same [`TRIP_BURST`] limit a trip's own block already uses,
    /// keyed by `t.outer` where there is one, else `t.session`, the same
    /// as a trip's own key, bypassing the ordinary burst entirely, for the same
    /// reason a trip does: six unrelated told items (R-018's asks, say, told,
    /// never refused, so never tripping) sharing the ordinary burst could
    /// otherwise push a use's own alert into a generic summary instead of
    /// standing out on its own. Neither is grouped by file or told once beyond
    /// `policy::canary::Told`'s own session latch, upstream of this (a use told
    /// every time floods `guardd`'s own per-watcher queue faster than it can be
    /// drained, so it is told once a session there, not here).
    pub fn decide_touch(&mut self, t: &Touch, now: Instant) -> Action {
        // The outer session when `t.session`'s own match is a script
        // started inside an agent's: the same "outer if present, else session"
        // shape `decide`'s own trip-block handling above already follows for
        // `b.outer`, applied here so a flood of child script sessions inside
        // one agent session cannot defeat this per-session limit either,
        // each getting its own fresh one. The no-session branch below is
        // unaffected: it has no session, inner or outer, to key by.
        let Some(session) = t.outer.as_ref().or(t.session.as_ref()) else {
            if !self.take_place(now) {
                return Action::Held;
            }
            let (title, body) = words::touch_notification(t, self.home.as_deref());
            return Action::Post(title, body);
        };
        self.trips.retain(|_, q| q.back().is_some_and(|i| now.duration_since(*i) < WINDOW));
        if !self.trips.contains_key(session) && self.trips.len() >= REMEMBERED {
            self.hold(None);
            return Action::Held;
        }
        let q = self.trips.entry(session.clone()).or_default();
        while q.front().is_some_and(|i| now.duration_since(*i) >= WINDOW) {
            q.pop_front();
        }
        if q.len() >= TRIP_BURST {
            self.hold(None);
            return Action::Held;
        }
        q.push_back(now);
        self.posted.push_back(now);
        let (title, body) = words::touch_notification(t, self.home.as_deref());
        Action::Post(title, body)
    }

    /// What to do about a remote login from a new place: shown, within the
    /// same limit as a block's.
    pub fn decide_login(&mut self, l: &Login, now: Instant) -> Action {
        match self.take_place(now) {
            true => {
                let (title, body) = words::login_notification(l);
                Action::Post(title, body)
            }
            false => Action::Held,
        }
    }

    /// Counts one more alert held for the summary: `b`'s, or one of no block.
    fn hold(&mut self, b: Option<&Block>) {
        self.held += 1;
        if self.held_by.len() < 2 {
            self.held_by.insert(b.map(saying::who).unwrap_or_default());
        }
    }

    /// Whether the window has room for one more notification, which it then
    /// counts, or counts as held.
    fn take_place(&mut self, now: Instant) -> bool {
        while self.posted.front().is_some_and(|p| now.duration_since(*p) >= WINDOW) {
            self.posted.pop_front();
        }
        if self.posted.len() >= BURST {
            self.hold(None);
            return false;
        }
        self.posted.push_back(now);
        true
    }

    /// The summary of held blocks, once the window has room again.
    pub fn summary(&mut self, now: Instant) -> Option<(String, String)> {
        while self.posted.front().is_some_and(|t| now.duration_since(*t) >= WINDOW) {
            self.posted.pop_front();
        }
        if self.held == 0 || self.posted.len() >= BURST {
            return None;
        }
        let n = std::mem::take(&mut self.held);
        let observed = std::mem::take(&mut self.held_observed);
        let denied = std::mem::take(&mut self.held_denied);
        let by = std::mem::take(&mut self.held_by);
        self.posted.push_back(now);
        let one = by.first().filter(|who| by.len() == 1 && !who.is_empty());
        let (times, things) = if n == 1 { ("once more".to_owned(), "1 more thing".to_owned()) } else { (format!("{n} more times"), format!("{n} more things")) };
        let title = match one {
            Some(who) if denied == n => format!("{who} was stopped {times}"),
            None if denied == n => format!("Guard stopped {things}"),
            Some(who) if observed == n => format!("{who} would have been stopped {times}"),
            None if observed == n => format!("Guard would have stopped {things}"),
            _ => format!("Guard has {n} more alert{}", if n == 1 { "" } else { "s" }),
        };
        // `guard log` alone shows fewer than may be held, so its count is given.
        let count = (n as usize + BURST).clamp(20, control::protocol::MAX_LIMIT);
        let which = if n as usize + BURST > count { "the newest of them" } else { "them" };
        Some((title, format!("They came too fast to show one by one. To see {which}, run {} log -n {count}.", guard_command(self.platform))))
    }
}

/// How long `guardd` may go unanswering before the developer is told. Long
/// enough that a restart by launchd, which takes about a second, says
/// nothing; short enough that a fault is told within a minute.
pub const GRACE: Duration = Duration::from_secs(15);

/// The `guard` command as the developer is told to run it: on Linux by its
/// installed path, since a session can put a program of its own called
/// `guard` earlier on the account's `PATH`.
pub fn guard_command(platform: Platform) -> &'static str {
    if platform == Platform::Linux { "/usr/local/bin/guard" } else { "guard" }
}

/// A change in whether Guard protects, worth one notification.
#[derive(Debug, PartialEq, Eq)]
pub enum Notice {
    /// `guardd` has not answered for [`GRACE`].
    Stopped,
    /// It answers again, after a [`Notice::Stopped`].
    Back,
    /// It runs, but protects less than it should: only observing, or
    /// unable to protect itself. Said once per `guardd` run.
    Degraded(String),
    /// It refused the notifier's watch because every place is taken, so
    /// blocks go untold.
    NotWatching,
    /// It has refused the notifier, for this reason, for [`GRACE`], so
    /// blocks go untold.
    Refused(String),
    /// A watch was accepted, after a [`Notice::NotWatching`] or a
    /// [`Notice::Refused`].
    Watching,
}

impl Notice {
    pub fn words(&self) -> (String, String) {
        self.words_on(Platform::MacOs)
    }

    /// The words for a notice about `platform`'s daemon.
    pub fn words_on(&self, platform: Platform) -> (String, String) {
        let guard = guard_command(platform);
        match self {
            Notice::Stopped => (
                "Guard has stopped working".into(),
                format!(
                    "It has not answered for {} seconds, so agents may reach your private files. It usually restarts by itself; if not, run {guard} status.",
                    GRACE.as_secs()
                ),
            ),
            Notice::Back => ("Guard is working again".into(), "It is doing what it is set to do.".into()),
            Notice::Degraded(why) => ("Guard is protecting less than it should".into(), why.clone()),
            Notice::NotWatching => (
                "Guard is working, but its alerts are not".into(),
                format!("Guard still does what it is set to do, but too many programs are watching it, so you will see no alerts. To see what it did, run {guard} log."),
            ),
            Notice::Refused(why) => (
                "Guard is working, but its alerts are not".into(),
                format!("Guard still does what it is set to do, but you will see no alerts ({why}). To see what it did, run {guard} log."),
            ),
            Notice::Watching => ("Guard's alerts are working again".into(), format!("To see what Guard did in the meantime, run {guard} log.")),
        }
    }
}

/// Whether Guard protects, kept apart from the socket so it is tested on
/// its own.
#[derive(Default)]
pub struct Faults {
    down_since: Option<Instant>,
    announced: bool,
    /// The `guardd` runs, by pid and start time, already checked for
    /// degradation.
    checked: Option<(u32, u64)>,
    /// A refused watch has been told, and no watch accepted since.
    unwatched: bool,
    /// Since when every watch has been refused, for a reason other than a
    /// lack of places to watch, with none accepted since.
    refused_since: Option<Instant>,
}

impl Faults {
    /// `guardd` answered.
    pub fn up(&mut self) -> Option<Notice> {
        self.down_since = None;
        std::mem::take(&mut self.announced).then_some(Notice::Back)
    }

    /// `guardd` did not answer at `now`.
    pub fn down(&mut self, now: Instant) -> Option<Notice> {
        self.silent(now, now)
    }

    /// The watch ended at `now`, `guardd` last heard from at `last_heard`.
    /// A watch that timed out means `guardd` has been silent since then, hung
    /// or gone; one that ended sooner is a restart, whose outage starts now.
    pub fn lost(&mut self, last_heard: Instant, now: Instant) -> Option<Notice> {
        if now.duration_since(last_heard) >= HEARTBEAT * 2 {
            self.silent(last_heard, now)
        } else {
            self.down(now)
        }
    }

    fn silent(&mut self, last_heard: Instant, now: Instant) -> Option<Notice> {
        let since = *self.down_since.get_or_insert(last_heard);
        if !self.announced && now.duration_since(since) >= GRACE {
            self.announced = true;
            return Some(Notice::Stopped);
        }
        None
    }

    /// `guardd` refused the watch with `error` at `now`: says once that
    /// blocks go untold, at once when every place to watch is taken, and for
    /// any other refusal once it has lasted [`GRACE`], so a socket another
    /// account keeps full is told too.
    pub fn refused(&mut self, error: &str, now: Instant) -> Option<Notice> {
        if self.unwatched {
            return None;
        }
        if error.starts_with(WATCHERS_FULL) {
            self.unwatched = true;
            return Some(Notice::NotWatching);
        }
        let since = *self.refused_since.get_or_insert(now);
        if now.duration_since(since) < GRACE {
            return None;
        }
        self.unwatched = true;
        Some(Notice::Refused(error.chars().take(200).collect()))
    }

    /// `guardd` accepted the watch: says so once, after a refused one.
    pub fn watching(&mut self) -> Option<Notice> {
        self.refused_since = None;
        std::mem::take(&mut self.unwatched).then_some(Notice::Watching)
    }

    /// `guardd`'s status at a connection: says once per run whether it
    /// protects less than it should.
    pub fn status(&mut self, st: &control::protocol::Status) -> Option<Notice> {
        self.status_on(st, Platform::MacOs)
    }

    /// [`Faults::status`] for `platform`'s daemon. On Linux, self-protection
    /// off or on only in part is told from the parts `guardd-linux`
    /// reports; one that reports none, older than them, is not told of.
    pub fn status_on(&mut self, st: &control::protocol::Status, platform: Platform) -> Option<Notice> {
        let run = (st.pid, st.started_unix);
        if self.checked == Some(run) {
            return None;
        }
        self.checked = Some(run);
        if st.mode != "enforce" {
            return Some(Notice::Degraded(format!(
                "Guard is only observing, so it stops nothing that agents do. To see what it would have stopped, run {} log.",
                guard_command(platform)
            )));
        }
        if st.self_protection {
            return None;
        }
        if platform == Platform::Linux {
            let sp = &st.linux.as_ref()?.self_protection;
            if sp.privilege || sp.guard_files || (sp.polkit_socket && sp.polkit_rule) {
                return Some(Notice::Degraded(format!(
                    "Your private files are protected, but an agent with root could stop or change Guard. To see which part is off, run {} status.",
                    guard_command(platform)
                )));
            }
        }
        Some(Notice::Degraded(format!("Your private files are protected, but an agent with root could stop Guard. To see why, run {} status.", guard_command(platform))))
    }
}

/// `osascript`'s arguments and what it is given on standard input to post
/// one notification: no arguments, and the script on standard input, the
/// words in it as string literals. A process's arguments are listed to every
/// process of its account, a session's among them, and a notification's
/// words can name a decoy (R-030); what a pipe carries is read by its
/// reader alone.
fn osascript_call(title: &str, body: &str) -> (Vec<String>, String) {
    let script = format!(
        "display notification {} with title {}\n",
        applescript_string(body),
        applescript_string(title)
    );
    (Vec::new(), script)
}

/// `s` as an AppleScript string literal: a quotation mark and a backslash
/// escaped, a line break and a tab written as AppleScript's escapes, and
/// any other control character dropped, so no word can end the literal or
/// the line. AppleScript reads the script on standard input as UTF-8, and a
/// curly quotation mark does not end a literal (both measured with
/// `osascript` on macOS 26.5).
fn applescript_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Post one notification. Returns how it went, for the log.
pub fn post(title: &str, body: &str) -> Result<(), String> {
    let (args, script) = osascript_call(title, body);
    let mut child = Command::new("/usr/bin/osascript")
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run osascript: {e}"))?;
    if let Some(mut input) = child.stdin.take() {
        let _ = std::io::Write::write_all(&mut input, script.as_bytes());
    }
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(s)) if s.success() => return Ok(()),
            Ok(Some(s)) => {
                let mut err = String::new();
                if let Some(mut e) = child.stderr.take() {
                    let _ = std::io::Read::read_to_string(&mut e, &mut err);
                }
                return Err(format!("osascript exited with {s}: {}", err.trim()));
            }
            Ok(None) if start.elapsed() > POST_LIMIT => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("osascript did not finish in time".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// Whether Guard has been uninstalled under the notifier: its own program
/// file is gone. An upgrade replaces the file in one step, so the path is
/// never missing then. A notifier that a login started just as Guard was
/// being removed would otherwise log `guardd`’s stop, and so put back the
/// log the uninstall had just removed.
fn uninstalled(exe: Option<&Path>) -> bool {
    exe.is_some_and(|p| !p.exists())
}

fn guard_removed() -> bool {
    uninstalled(std::env::current_exe().ok().as_deref())
}

/// The notifier's own log: a line per post, kept small.
struct Log {
    path: Option<std::path::PathBuf>,
}

impl Log {
    fn line(&self, s: &str) {
        let line = format!("{} {s}\n", model::rfc3339_utc(std::time::SystemTime::now()));
        // Let go if stderr cannot take it, as on a full volume: `eprint!`
        // would panic and end the notifier.
        let _ = std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes());
        let Some(p) = &self.path else { return };
        if guard_removed() {
            return;
        }
        if std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && m.len() > 1 << 20) {
            let _ = std::fs::rename(p, p.with_extension("log.0"));
        }
        // Only a regular file of this account's with one name, opened with
        // no link followed, so that a link a session puts at the log's name
        // leads nowhere.
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(p) else {
            return;
        };
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        if f.metadata().is_ok_and(|m| m.is_file() && m.uid() == me && m.nlink() == 1) {
            let _ = f.write_all(line.as_bytes());
        }
    }
}

/// Watch and notify until killed. Reconnects every two seconds while
/// `guardd` is not answering.
pub fn run(home: Option<String>) -> ! {
    let path = home.as_ref().map(|h| Path::new(h).join("Library/Logs/guard-notify.log"));
    watch(home, Platform::MacOs, &post, path)
}

/// `guard notify` on Linux: the same watch of `guardd-linux`'s report
/// socket, posting through the desktop's notification service. Its lines
/// go to its standard error alone, which the systemd user unit gives the
/// account's journal.
pub fn run_linux(home: Option<String>) -> ! {
    watch(home, Platform::Linux, &post_desktop, None)
}

/// Post one notification through the desktop's notification service on
/// the session bus. With no desktop, as on a machine with none, it says so
/// and posts nothing.
pub fn post_desktop(title: &str, body: &str) -> Result<(), String> {
    crate::dbus::notify(title, body, POST_LIMIT).map(|_| ()).map_err(|e| e.to_string())
}

/// The notifier's line for a block it posted. On Linux it goes to the
/// account's journal, which every account in `adm`, `systemd-journal` or
/// `wheel` reads (`journalctl(1)`), so it names the block's number alone;
/// on the Mac, to the developer's own log file, with the words posted.
fn posted_line(seq: u64, after_ms: u64, title: &str, body: &str, platform: Platform) -> String {
    if platform == Platform::Linux {
        format!("posted block {seq} {after_ms} ms after it")
    } else {
        format!("posted block {seq} {after_ms} ms after it: {title}: {body}")
    }
}

/// The log's line for a posted block, as [`posted_line`] writes it, or none
/// for a decoy's own block ([`unlogged`]). Another rule's block on a decoy
/// has that rule's words, which never name a decoy.
fn logged_line(b: &Block, after_ms: u64, title: &str, body: &str, platform: Platform) -> Option<String> {
    (!unlogged(b)).then(|| posted_line(b.seq, after_ms, title, body, platform))
}

/// Whether a block is left out of the notifier's log altogether: a decoy's
/// own (R-030), or the tripwire's own block of a trip a decoy caused, its
/// own `rule` always `tripwire`, the real cause honestly named in `detail`
/// (R-030 or whichever rule only marks it), read here from
/// `tripwire.from_canary` rather than `detail`, which cannot be relied on to
/// say so, since a decoy another rule protects keeps its own
/// rule there. The log is in the developer's home, where a session can
/// read it, and any line of either, with its words or without, would tell
/// a session that read the file that it was a decoy. A touch
/// outside every session is left out too.
fn unlogged(b: &Block) -> bool {
    b.rule == policy::canary::RULE || b.tripwire.as_ref().is_some_and(|t| t.from_canary)
}

/// Watch `platform`'s daemon and notify through `post` until killed,
/// keeping a log at `log_path` beside standard error if one is given.
fn watch(home: Option<String>, platform: Platform, post: &dyn Fn(&str, &str) -> Result<(), String>, log_path: Option<std::path::PathBuf>) -> ! {
    let log = Log { path: log_path };
    if let Some(dir) = log.path.as_ref().and_then(|p| p.parent()) {
        let _ = std::fs::create_dir_all(dir);
    }
    let mut grouper = Grouper::on(home, platform);
    let mut faults = Faults::default();
    let tell = |log: &Log, n: Notice| {
        let (title, body) = n.words_on(platform);
        match post(&title, &body) {
            Ok(()) => log.line(&format!("posted fault notice: {title}: {body}")),
            Err(e) => log.line(&format!("could not post the fault notice {title}: {e}")),
        }
    };
    let mut connected = None;
    let daemon = if platform == Platform::Linux { "guardd-linux" } else { "guardd" };
    loop {
        let mut conn = match Connection::open(Path::new(paths::SOCKET), &Request::new(Op::Watch), Duration::from_secs(3)) {
            Ok(c) => c,
            Err(e) => {
                // Removed while the daemon was away, as an uninstall that
                // stops the daemon before it removes this program does: no
                // stop is told, and the notifier ends.
                if guard_removed() {
                    std::process::exit(0);
                }
                if connected != Some(false) {
                    log.line(&format!("waiting for {daemon}: {e}"));
                    connected = Some(false);
                }
                if let Some(n) = faults.down(Instant::now()) {
                    tell(&log, n);
                }
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
        };
        // Heartbeats come every HEARTBEAT; silence for twice that is a
        // guardd that has gone or hung.
        let _ = conn.set_timeout(Some(HEARTBEAT * 2));
        let mut last_heard = Instant::now();
        loop {
            let reply = conn.recv();
            if reply.is_ok() {
                last_heard = Instant::now();
            }
            match reply {
                Ok(Reply::Watching) => {
                    log.line(&format!("watching {daemon} for blocks"));
                    connected = Some(true);
                    if let Some(n) = faults.watching() {
                        tell(&log, n);
                    }
                    // Back only once guardd also answers a request: a hung
                    // guardd may still accept a connection.
                    match crate::channel::call(&Request::new(Op::Status), Duration::from_secs(3)) {
                        Ok(Reply::Status(st)) => {
                            if let Some(n) = faults.up() {
                                tell(&log, n);
                            }
                            if let Some(n) = faults.status_on(&st, platform) {
                                tell(&log, n);
                            }
                        }
                        other => log.line(&format!("{daemon} accepted the watch but did not answer status: {other:?}")),
                    }
                }
                Ok(Reply::Block(b)) => {
                    let action = grouper.decide(&b, Instant::now());
                    if let Action::Post(title, body) = &action {
                        let result = post(title, body);
                        let after = time::now_ms().saturating_sub(b.unix_ms);
                        match result {
                            Ok(()) => {
                                if let Some(l) = logged_line(&b, after, title, body, platform) {
                                    log.line(&l);
                                }
                            }
                            Err(e) if !unlogged(&b) => log.line(&format!("could not post block {}: {e}", b.seq)),
                            Err(_) => {}
                        }
                    } else if !unlogged(&b) {
                        log.line(&format!("block {} {:?}", b.seq, action));
                    }
                }
                // A decoy touched outside every session, limited to one
                // per program and day, or its own value used in a
                // session's exec, told once a session (R-030), either way
                // through the grouper's own burst limit. Never logged, as a
                // decoy's own block is not ([`unlogged`]).
                Ok(Reply::Touch(t)) => {
                    if let Action::Post(title, body) = grouper.decide_touch(&t, Instant::now()) {
                        let _ = post(&title, &body);
                    }
                }
                Ok(Reply::Login(l)) => {
                    if let Action::Post(title, body) = grouper.decide_login(&l, Instant::now()) {
                        // Without whose it was or from where, as every
                        // account in some groups reads the log on Linux.
                        match post(&title, &body) {
                            Ok(()) => log.line("posted a remote login from a new place"),
                            Err(e) => log.line(&format!("could not post a remote login: {e}")),
                        }
                    }
                }
                Ok(Reply::Heartbeat) => {}
                Ok(Reply::Error { error }) => {
                    log.line(&format!("guardd refused to be watched: {error}"));
                    if let Some(n) = faults.refused(&error, Instant::now()) {
                        tell(&log, n);
                    }
                    std::thread::sleep(Duration::from_secs(5));
                    break;
                }
                Ok(other) => log.line(&format!("unexpected reply {other:?}")),
                Err(CallError::NotRunning(_) | CallError::NoAnswer(_) | CallError::Refused(_) | CallError::Unreadable(_)) => {
                    if guard_removed() {
                        std::process::exit(0);
                    }
                    log.line(&format!("{daemon} went away or stopped answering; reconnecting"));
                    connected = Some(false);
                    if let Some(n) = faults.lost(last_heard, Instant::now()) {
                        tell(&log, n);
                    }
                    break;
                }
            }
            if let Some((title, body)) = grouper.summary(Instant::now()) {
                match post(&title, &body) {
                    Ok(()) => log.line(&format!("posted summary: {title}")),
                    Err(e) => log.line(&format!("could not post the summary: {e}")),
                }
            }
        }
        std::thread::sleep(Duration::from_secs(2));
        if guard_removed() {
            std::process::exit(0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::words::tests::block;
    use model::AgentKind;

    fn touch() -> Touch {
        Touch {
            last_today: false,
            ts: "2026-12-07T10:00:00.000000Z".into(),
            unix_ms: 1_794_259_925_000,
            canary: "0123456789abcdef".into(),
            what: "a decoy AWS credentials file".into(),
            file: "/Users/e2/.aws/credentials.bak".into(),
            event: "used".into(),
            process: "/usr/local/bin/aws".into(),
            pid: 812,
            auid: 501,
            euid: 501,
            signing_id: None,
            team_id: None,
            parent: None,
            responsible: None,
            session: Some("300.2".into()),
            outer: None,
        }
    }

    /// The notifier's log is written only as a regular file of the account's
    /// with one name, no link followed.
    #[test]
    fn the_notifiers_log_follows_no_link() {
        let dir = std::env::temp_dir().join(format!("guard-notify-l1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("config");
        std::fs::write(&target, "Host *\n").unwrap();
        let path = dir.join("guard-notify.log");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let log = Log { path: Some(path.clone()) };
        log.line("posted");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "Host *\n", "a link to a file there");
        std::fs::remove_file(&path).unwrap();
        let missing = dir.join("missing");
        std::os::unix::fs::symlink(&missing, &path).unwrap();
        log.line("posted");
        assert!(!missing.exists(), "a link to a file not there makes nothing");
        std::fs::remove_file(&path).unwrap();
        std::fs::hard_link(&target, &path).unwrap();
        log.line("posted");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "Host *\n", "a second name of another file");
        std::fs::remove_file(&path).unwrap();
        log.line("kept");
        assert!(std::fs::read_to_string(&path).unwrap().ends_with(" kept\n"), "the log itself is made and written");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// On Linux the notifier's lines go to the account's journal, which
    /// every account in adm, systemd-journal or wheel reads, so a block's
    /// line there names its number alone, never its program or file; the Mac's
    /// keep the words, in the developer's own file.
    #[test]
    fn on_linux_a_posted_block_is_logged_by_its_number_alone() {
        let (title, body) = ("Blocked a Read of Your AWS Credentials", "cat, started by Claude Code, tried to open “~/.aws/credentials”.");
        assert_eq!(posted_line(7, 120, title, body, Platform::Linux), "posted block 7 120 ms after it");
        assert_eq!(posted_line(7, 120, title, body, Platform::MacOs), format!("posted block 7 120 ms after it: {title}: {body}"));
    }

    /// The notifier's log is in the developer's home, where a session can
    /// read it. Every block that is not a decoy's own is logged with its
    /// words on the Mac; another rule's block on a decoy is logged as that
    /// rule's on any file, its words the same; and a decoy's own block (R-030),
    /// or a touch outside every session, is not logged at all, since any line
    /// of its own would tell a session that read the file that it was a decoy.
    #[test]
    fn only_a_decoys_own_notification_is_left_out_of_the_log() {
        let plain = block();
        let (title, body) = crate::words::notification(&plain, None);
        let expected = format!("posted block {} 120 ms after it: {title}: {body}", plain.seq);
        assert_eq!(logged_line(&plain, 120, &title, &body, Platform::MacOs), Some(expected.clone()));
        let marked = Block { canary: Some("0123456789abcdef".into()), ..plain.clone() };
        let (t2, b2) = crate::words::notification(&marked, None);
        assert_eq!(logged_line(&marked, 120, &t2, &b2, Platform::MacOs), Some(expected));
        let mut own = marked.clone();
        own.rule = policy::canary::RULE.into();
        own.outcome = Outcome::Told;
        let (t3, b3) = crate::words::notification(&own, None);
        assert_eq!(logged_line(&own, 120, &t3, &b3, Platform::MacOs), None);
        assert!(unlogged(&own) && !unlogged(&marked) && !unlogged(&plain));
    }

    /// A process's arguments are listed to every process of its account, a
    /// session's among them, so a notification's words, which can name a
    /// decoy, are never on `osascript`'s command line: it is given them on
    /// standard input, written into the script as string literals that no
    /// word can end.
    #[test]
    fn a_notifications_words_are_never_on_osascripts_command_line() {
        let title = "A Decoy Credential Was Read";
        let body = "cat read “~/.config/qorvel/.env”, a decoy Guard planted";
        let (args, script) = osascript_call(title, body);
        for a in &args {
            assert!(!a.contains("Decoy") && !a.contains("qorvel") && !a.contains("guard log"), "{a:?} is on the command line");
        }
        assert!(script.contains(title) && script.contains("~/.config/qorvel/.env"), "{script}");
        // A word that would end the literal, or start a line, is escaped.
        let hostile = "x\" & (do shell script \"touch “/tmp/p”\") & \"\\\n\r\t\u{7}“y”";
        let (_, script) = osascript_call(hostile, "b");
        let literal = applescript_string(hostile);
        assert_eq!(literal, r#""x\" & (do shell script \"touch “/tmp/p”\") & \"\\\n\r\t“y”""#);
        assert!(script.contains(&literal), "{script}");
        assert_eq!(script.lines().count(), 1, "{script}");
        assert_eq!(literal_value(&literal), hostile.replace('\u{7}', ""));
    }

    /// The value of an AppleScript string literal as `applescript_string`
    /// writes one: the escapes AppleScript reads, and no unescaped quotation
    /// mark before the closing one.
    fn literal_value(l: &str) -> String {
        let inner = l.strip_prefix('"').and_then(|s| s.strip_suffix('"')).expect("quoted");
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => panic!("an unescaped quotation mark ends the literal early in {l}"),
                '\\' => out.push(match chars.next() {
                    Some('n') => '\n',
                    Some('r') => '\r',
                    Some('t') => '\t',
                    Some(e @ ('"' | '\\')) => e,
                    other => panic!("{other:?} is not an escape AppleScript reads"),
                }),
                c => out.push(c),
            }
        }
        out
    }

    #[test]
    fn the_notifier_knows_guard_is_uninstalled_when_its_program_is_gone() {
        let here = std::env::current_exe().unwrap();
        assert!(!uninstalled(Some(&here)));
        assert!(uninstalled(Some(Path::new("/nonexistent/guard/bin/guard"))));
        assert!(!uninstalled(None));
        assert!(!guard_removed());
    }

    /// A trip of the probing tripwire is posted whatever came before it: a
    /// probing session's refusals fill the burst, and the trip is what the
    /// developer must see.
    #[test]
    fn a_trip_is_posted_past_the_burst_and_the_grouping() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        for i in 0..(BURST + 3) {
            let mut b = block();
            b.file = format!("/Users/e2/.aws/f{i}");
            g.decide(&b, now);
        }
        let tripped = model::Tripped { session: "800.2".into(), kind: model::AgentKind::ClaudeCode, action: model::TripAction::Told, count: 5, threshold: 5, window_s: 600, processes: 0, from_canary: false, by: None };
        let trip = control::tripwire::block(&control::tripwire::Facts {
            tripped: &tripped,
            outer: None,
            rule: "R-001",
            program: "/bin/cat",
            target: "/Users/e2/.aws/f0",
            pid: 812,
            auid: 501,
            euid: 501,
            ts: "2026-12-05T10:00:00.000000Z",
            unix_ms: 1,
        });
        assert!(matches!(g.decide(&trip, now), Action::Post(ref t, _) if t == "Claude Code tried 5 things Guard refuses, within 10 minutes"));
    }

    /// A decoy's own touch (R-030 itself) still posts, its own block already
    /// having named it a decoy; a decoy another rule protects must not post a
    /// second notification saying so, undoing that rule's own camouflage
    /// in Notification Center's database.
    #[test]
    fn a_decoy_another_rule_protects_never_posts_its_own_trip_notification() {
        let canary_trip = |rule: &str| {
            let tripped = model::Tripped { session: "800.2".into(), kind: model::AgentKind::ClaudeCode, action: model::TripAction::Stopped, count: 0, threshold: 5, window_s: 600, processes: 2, from_canary: true, by: None };
            control::tripwire::block(&control::tripwire::Facts {
                tripped: &tripped,
                outer: None,
                rule,
                program: "/bin/cat",
                target: "/Users/e2/.ssh/id_decoy",
                pid: 812,
                auid: 501,
                euid: 501,
                ts: "2026-12-05T10:00:00.000000Z",
                unix_ms: 1,
            })
        };
        let mut g = Grouper::new(None);
        let now = Instant::now();
        assert!(matches!(g.decide(&canary_trip("R-030"), now), Action::Post(..)), "a decoy's own touch still posts");
        assert!(matches!(g.decide(&canary_trip("R-002"), now), Action::Skip), "a decoy another rule protects never posts a second, revealing notification");
    }

    /// An alert of the analyser's is posted at once, in Guard's own words,
    /// past the ordinary burst and the grouping, at most a few a window for
    /// one session, the rest held; another session's still posted, and a
    /// window later again.
    #[test]
    fn an_alert_of_the_analysers_is_posted_a_few_a_window_for_each_session() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let alert = |session: &str| {
            let a = control::alert::Alert {
                id: 1,
                ts: "2026-12-18T10:00:00.000000Z".into(),
                run: "r".into(),
                session: session.into(),
                kind: model::AgentKind::ClaudeCode,
                outer: None,
                uid: 501,
                detector: "staging".into(),
                rule: control::alert::ALERT_RULE.into(),
                state: control::alert::AlertState::Told,
                techniques: vec!["T1074".into()],
                reason: "In about a minute this session made 7 files named like files it had just read.".into(),
                count: 7,
                threshold: 6,
                evidence: vec![],
            };
            control::intake::block(&a, "2026-12-18T10:00:00.000000Z", 1)
        };
        // The ordinary burst full of refusals does not hold an alert back.
        for i in 0..(BURST + 3) {
            let mut b = block();
            b.file = format!("/Users/e2/.aws/f{i}");
            g.decide(&b, now);
        }
        let mut posted = 0;
        for _ in 0..10 {
            if let Action::Post(title, body) = g.decide(&alert("800.2"), now) {
                assert_eq!(title, "Claude Code did something unusual");
                assert!(body.contains("made 7 files named like files it had just read") && !body.contains("T1074"), "{body}");
                posted += 1;
            }
        }
        assert_eq!((posted, TRIP_BURST), (3, 3), "at most three a minute for one session");
        assert!(matches!(g.decide(&alert("801.1"), now), Action::Post(..)), "another session's");
        assert!(matches!(g.decide(&alert("800.2"), now + WINDOW), Action::Post(..)), "a window later");
    }

    /// Past the burst, at most so many trips a window for one outermost
    /// session, its scripts' among them; the rest held; another session's still
    /// posted, and a window later again.
    #[test]
    fn trips_are_posted_a_few_a_window_for_each_outermost_session() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let trip = |session: &str, outer: Option<&str>| {
            let tripped = model::Tripped { session: session.into(), kind: model::AgentKind::InstallScript, action: model::TripAction::Told, count: 5, threshold: 5, window_s: 600, processes: 0, from_canary: false, by: None };
            control::tripwire::block(&control::tripwire::Facts {
                tripped: &tripped,
                outer: outer.map(|o| model::Outer { kind: model::AgentKind::ClaudeCode, session: o.into(), outside: None }),
                rule: "R-001",
                program: "/bin/cat",
                target: "/Users/e2/.aws/f0",
                pid: 812,
                auid: 501,
                euid: 501,
                ts: "2026-12-05T10:00:00.000000Z",
                unix_ms: 1,
            })
        };
        let mut posted = 0;
        for i in 0..10 {
            if matches!(g.decide(&trip(&format!("{}.1", 900 + i), Some("800.2")), now), Action::Post(..)) {
                posted += 1;
            }
        }
        assert_eq!(posted, TRIP_BURST);
        assert!(matches!(g.decide(&trip("801.1", None), now), Action::Post(..)), "another session's");
        assert!(matches!(g.decide(&trip("950.1", Some("800.2")), now + WINDOW), Action::Post(..)), "a window later");
    }

    #[test]
    fn one_notification_per_file_per_session() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let b = block();
        assert!(matches!(g.decide(&b, now), Action::Post(..)));
        assert_eq!(g.decide(&b, now), Action::Counted);
        let mut other_session = block();
        other_session.session = "900.1".into();
        assert!(matches!(g.decide(&other_session, now), Action::Post(..)));
        let mut other_file = block();
        other_file.file = "/Users/e2/.npmrc".into();
        assert!(matches!(g.decide(&other_file, now), Action::Post(..)));
    }

    #[test]
    fn install_scripts_always_notify_and_the_self_test_and_guarded_reads_never_do() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let mut script = block();
        script.kind = AgentKind::InstallScript;
        assert!(matches!(g.decide(&script, now), Action::Post(..)));
        assert!(matches!(g.decide(&script, now), Action::Post(..)));
        let mut probe = block();
        probe.kind = AgentKind::SelfTest;
        assert_eq!(g.decide(&probe, now), Action::Skip);
        let mut allowed = block();
        allowed.outcome = control::protocol::Outcome::AllowedByException;
        assert_eq!(g.decide(&allowed, now), Action::Skip);
    }

    /// The self-test's own second, npm-flavoured probe run presents as
    /// `InstallScript`, not `SelfTest`, so its profile alone would
    /// otherwise notify every refusal: the probe's own path, with no outer
    /// session, and the probe itself the session's own root (`root_actor`),
    /// still skips.
    #[test]
    fn the_self_tests_install_script_rooted_probe_run_never_notifies() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let mut probe = block();
        probe.kind = AgentKind::InstallScript;
        probe.process = control::paths::PROBE.into();
        probe.root_actor = true;
        assert_eq!(g.decide(&probe, now), Action::Skip);
    }

    /// A postinstall script's own session is itself, structurally, an
    /// outer-less `InstallScript`-kind block too, so `guard-probe` run as ITS
    /// OWN CHILD, by `sh` or `node`, keeps exactly that `kind` and `outer`, and
    /// would launder its refusals through this same skip. `root_actor` false,
    /// since the probe is not this block's own root, is what tells the two
    /// apart: the genuine run's own block always carries it true.
    #[test]
    fn an_install_scripts_own_non_root_probe_child_still_notifies() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let mut script = block();
        script.kind = AgentKind::InstallScript;
        script.process = control::paths::PROBE.into();
        script.root_actor = false;
        assert!(matches!(g.decide(&script, now), Action::Post(..)), "a postinstall script's own child does not launder its block through the probe's own skip");
    }

    /// Skipping by the actor's program alone would let an ordinary
    /// session's refusals launder through by running `guard-probe` itself,
    /// never retagging the session's own kind or outer: a `ClaudeCode` session
    /// whose refused actor happens to be the probe's own path still notifies,
    /// exactly as any other block of that session's would.
    #[test]
    fn an_ordinary_session_that_runs_the_probe_itself_still_notifies() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let mut laundered = block();
        laundered.process = control::paths::PROBE.into();
        assert!(matches!(g.decide(&laundered, now), Action::Post(..)));
    }

    /// The genuine install-script-rooted probe run is never started inside
    /// another session: an `InstallScript`-kind block with an outer, as a
    /// laundered run nested inside an agent's own session would be, still
    /// notifies.
    #[test]
    fn a_probe_flavoured_block_nested_inside_another_session_still_notifies() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let mut nested = block();
        nested.kind = AgentKind::InstallScript;
        nested.process = control::paths::PROBE.into();
        nested.root_actor = true;
        nested.outer = Some(model::Outer { kind: AgentKind::ClaudeCode, session: "600.1".into(), outside: None });
        assert!(matches!(g.decide(&nested, now), Action::Post(..)));
    }

    /// Each block that tells of a saved password asked for is posted, within
    /// the burst every telling shares; a shell's ask for the agent's own login
    /// is not.
    #[test]
    fn a_saved_password_asked_for_is_posted_and_the_agents_own_login_is_not() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let mut ask = block();
        (ask.outcome, ask.rule, ask.event, ask.file) = (Outcome::Told, "R-020".into(), "security".into(), "/usr/bin/security".into());
        ask.detail = Some(policy::prompt::LOGIN_PASSWORD.into());
        assert_eq!(g.decide(&ask, now), Action::Skip);
        ask.detail = Some(policy::prompt::ONE_PASSWORD.into());
        for _ in 0..2 {
            assert!(matches!(g.decide(&ask, now), Action::Post(t, _) if t == "Claude Code asked for a password saved in your Keychain"));
        }
        let held = (0..TOLD_BURST).filter(|_| g.decide(&ask, now) == Action::Held).count();
        assert_eq!(held, 2);
        ask.detail = Some(policy::prompt::LAST_PASSWORD.into());
        assert!(matches!(g.decide(&ask, now), Action::Post(t, _) if t == "Claude Code asked 50 times for passwords saved in your Keychain"), "never held back");
        ask.outcome = Outcome::Denied;
        ask.detail = Some(policy::prompt::LOGIN_PASSWORD.into());
        assert!(matches!(g.decide(&ask, now), Action::Post(..)), "a refusal is told whatever it says");
    }

    /// An agent's change to its project's settings is told once per file
    /// per session, and a held one is not summed as a block.
    #[test]
    fn a_told_change_is_posted_once_per_file_per_session() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let mut told = block();
        told.outcome = Outcome::Told;
        told.rule = "R-013".into();
        told.what = "agent or editor settings".into();
        told.file = "/Users/e2/w/.vscode/settings.json".into();
        assert!(matches!(g.decide(&told, now), Action::Post(t, _) if t == "Claude Code changed agent or editor settings"));
        assert_eq!(g.decide(&told, now), Action::Counted);
        let mut other = told.clone();
        let mut script = block();
        script.kind = AgentKind::InstallScript;
        for n in 1..TOLD_BURST {
            other.file = format!("/Users/e2/w/{n}/.mcp.json");
            assert!(matches!(g.decide(&other, now), Action::Post(..)));
        }
        other.file = "/Users/e2/w/x/.mcp.json".into();
        assert_eq!(g.decide(&other, now), Action::Held, "no more of what was told");
        for _ in TOLD_BURST..BURST {
            assert!(matches!(g.decide(&script, now), Action::Post(..)), "the rest of the burst is kept for refusals");
        }
        assert_eq!(g.decide(&script, now), Action::Held);
        assert_eq!(g.summary(now + WINDOW).unwrap().0, "Guard has 2 more alerts");
    }

    /// A program that reaches the screen and then the clipboard is told of
    /// for each, and once for each (R-035); so is one that reaches two
    /// applications' helpers (R-018).
    #[test]
    fn each_thing_a_program_watches_is_posted_once() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let mut b = block();
        b.rule = policy::input::RULE.into();
        b.outcome = Outcome::Told;
        b.file = "/Users/e2/w/x".into();
        for event in ["screen service", "clipboard service", "input device"] {
            b.event = event.into();
            assert!(matches!(g.decide(&b, now), Action::Post(..)), "{event}");
            assert_eq!(g.decide(&b, now), Action::Counted, "{event}");
        }
        let mut g = Grouper::new(None);
        (b.rule, b.event) = (policy::outside::OTHER_APP_RULE.into(), "helper".into());
        for helper in ["com.docker.vmnetd", "com.docker.socket"] {
            b.detail = Some(helper.into());
            assert!(matches!(g.decide(&b, now), Action::Post(..)), "{helper}");
            assert_eq!(g.decide(&b, now), Action::Counted, "{helper}");
        }
        let mut g = Grouper::new(None);
        (b.rule, b.event, b.file) = (policy::tools::RULE.into(), "exec".into(), "/bin/chmod".into());
        for act in ["open-to-all", "set-id-given"] {
            b.detail = Some(act.into());
            assert!(matches!(g.decide(&b, now), Action::Post(..)), "{act}");
            assert_eq!(g.decide(&b, now), Action::Counted, "{act}");
        }
    }

    /// T1021.005 and T1071.002: an `open` of another computer's screen, and one
    /// of a file server, is each posted once to a session, whatever it had
    /// another application open before.
    #[test]
    fn an_open_of_another_machine_is_posted_after_an_open_of_an_application() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let mut b = block();
        (b.rule, b.event, b.file, b.outcome) = (policy::outside::OTHER_APP_RULE.into(), "open".into(), "/usr/bin/open".into(), Outcome::Told);
        for (detail, want) in [
            ("open -a Simulator", Some("Claude Code had another app open something")),
            ("open -a Google Chrome x.html", None),
            ("open vnc://192.168.1.20", Some("Claude Code had an app open another computer's screen")),
            ("open /tmp/Desk.vncloc", None),
            ("open smb://nas/share", Some("Claude Code had an app open a file server")),
            ("open ftp://nas/x", None),
        ] {
            b.detail = Some(detail.into());
            let title = match g.decide(&b, now) {
                Action::Post(title, _) => Some(title),
                Action::Counted => None,
                other => panic!("{detail}: {other:?}"),
            };
            assert_eq!(title.as_deref(), want, "{detail}");
        }
    }

    /// A packet device opened is posted once for each program, whichever of
    /// the devices it opens (R-102); another device is by its own name.
    #[test]
    fn a_packet_device_is_posted_once_for_each_program() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let mut b = block();
        b.rule = policy::devices::RULE.into();
        b.outcome = Outcome::Told;
        b.detail = Some(policy::devices::mac::PACKET.into());
        for program in ["/Users/e2/w/x", "/Users/e2/w/y"] {
            b.process = program.into();
            b.file = "/dev/bpf0".into();
            assert!(matches!(g.decide(&b, now), Action::Post(..)), "{program}");
            b.file = "/dev/bpf1".into();
            assert_eq!(g.decide(&b, now), Action::Counted, "{program}");
        }
        // Apart, since only so many told ones are posted in a window.
        let mut g = Grouper::new(None);
        b.detail = Some("capture".into());
        for file in ["device 13:64", "device 81:0"] {
            b.file = file.into();
            assert!(matches!(g.decide(&b, now), Action::Post(..)), "{file}");
            assert_eq!(g.decide(&b, now), Action::Counted, "{file}");
        }
    }

    #[test]
    fn a_session_stopped_for_bulk_changes_is_told_once() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let mut b = block();
        b.rule = "R-014".into();
        b.file = "/Users/e2/Documents/a".into();
        assert!(matches!(g.decide(&b, now), Action::Post(..)));
        b.file = "/Users/e2/Documents/b".into();
        assert_eq!(g.decide(&b, now), Action::Counted);
    }

    #[test]
    fn a_slow_change_told_first_does_not_hide_the_session_being_stopped() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let mut b = block();
        b.rule = "R-014".into();
        b.outcome = Outcome::Told;
        b.file = "/Users/e2/Documents/a".into();
        assert!(matches!(g.decide(&b, now), Action::Post(..)));
        assert_eq!(g.decide(&b, now), Action::Counted);
        // Nor its giving many files one new ending.
        b.detail = Some("20 files to .locked in /Users/e2/Documents".into());
        assert!(matches!(g.decide(&b, now), Action::Post(..)));
        b.detail = None;
        b.outcome = Outcome::Denied;
        assert!(matches!(g.decide(&b, now), Action::Post(..)));
        // Nor an rm of a home folder after it.
        b.detail = Some(policy::bulk::home::HOME.into());
        assert!(matches!(g.decide(&b, now), Action::Post(..)));
        assert_eq!(g.decide(&b, now), Action::Counted);
    }

    /// An agent's reach beyond its lists (R-023) is told once per session,
    /// a count with `guard log` named, whichever destination each case
    /// names: a stream of destinations never turns into a stream of
    /// notifications.
    #[test]
    fn a_sessions_told_destinations_are_posted_once_per_session() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let mut b = block();
        b.rule = policy::net::RULE.into();
        b.outcome = Outcome::Told;
        b.file = "tcp:93.184.216.34:443".into();
        assert!(matches!(g.decide(&b, now), Action::Post(..)));
        b.file = "tcp:1.2.3.4:80".into();
        assert_eq!(g.decide(&b, now), Action::Counted);
        // A place told once for the account is posted beside them, since it
        // is not told again in the next session; not one named by a script.
        for (file, class) in [("tcp:1.2.3.5:443 (github.com)", policy::net::Class::Other), ("tcp:1.2.3.6:443 (api.github.com)", policy::net::Class::Other), ("tcp:127.0.0.1:5432", policy::net::Class::Listener)] {
            (b.file, b.detail) = (file.into(), Some(policy::net::reason(class).into()));
            assert!(matches!(g.decide(&b, now + WINDOW), Action::Post(..)), "{file}");
            assert_eq!(g.decide(&b, now + WINDOW), Action::Counted, "{file}");
        }
        // So is the first of each kind of service, in every session.
        for (n, k) in policy::addressed::KINDS.into_iter().enumerate() {
            let now = now + WINDOW * (n as u32 + 4);
            for (session, file, post) in [("800.2", "203.0.113.5:25", true), ("800.2", "203.0.113.6:25", false), ("801.2", "203.0.113.5:25", true)] {
                let b = Block { session: session.into(), file: file.into(), detail: Some(k.reason().into()), ..b.clone() };
                assert_eq!(matches!(g.decide(&b, now), Action::Post(..)), post, "{k:?} {session} {file}");
            }
        }
        // Nor is a raw socket counted among them, which is no destination.
        (b.file, b.detail) = ("packet socket".into(), Some(policy::net::reason(policy::net::Class::RawSocket).into()));
        assert!(matches!(g.decide(&b, now + WINDOW * 2), Action::Post(..)));
        (b.file, b.detail) = ("tcp:1.2.3.9:443 (github.com)".into(), None);
        assert_eq!(g.decide(&b, now + WINDOW), Action::Counted, "the host at another address");
        (b.file, b.detail) = ("tcp:1.2.3.5:443 (nodejs.org.evil.test)".into(), None);
        assert_eq!(g.decide(&b, now), Action::Counted);
        // A refused connection, to a script, is R-023's too but the
        // script's own kind notifies every one (`Notified::Every`).
        let mut script = b.clone();
        script.kind = AgentKind::InstallScript;
        script.outcome = Outcome::Denied;
        assert!(matches!(g.decide(&script, now), Action::Post(..)));
    }

    /// How much an agent's session sent is posted apart from where it reached,
    /// each of the first few places past the limit and again at each step, an
    /// upload shared among many addresses not for each; and a script's, every
    /// time it is told.
    #[test]
    fn amounts_sent_are_posted_a_few_at_each_step() {
        let mut g = Grouper::new(None);
        let mut now = Instant::now();
        let limit = policy::net::PLACE_SENDS;
        let mut b = crate::grant::tests::net_block(AgentKind::ClaudeCode, Outcome::Told, "203.0.113.9:443");
        assert!(matches!(g.decide(&b, now), Action::Post(..)));
        b.event = policy::net::SENT.into();
        let mut post = |g: &mut Grouper, pot: &str, bytes: u64, n: u32| {
            now += WINDOW;
            let b = Block { detail: Some(format!("{pot} {bytes}")), file: format!("203.0.113.{n}:443"), ..b.clone() };
            matches!(g.decide(&b, now), Action::Post(..))
        };
        assert_eq!((0..6).map(|n| post(&mut g, "place", limit + 1, n)).filter(|p| *p).count(), 3);
        assert!(!post(&mut g, "place", limit * 10, 9), "the same step");
        assert!(post(&mut g, "place", limit * 10 + 1, 9) && post(&mut g, "place", limit * 1000, 9), "more");
        assert!(post(&mut g, "spread", policy::net::SPREAD_SENDS + 1, 9), "another count");
        b.kind = AgentKind::InstallScript;
        let b = Block { detail: Some(format!("code {}", policy::net::CODE_SENDS + 1)), ..b };
        for _ in 0..AMOUNTS + 2 {
            now += WINDOW;
            assert!(matches!(g.decide(&b, now), Action::Post(..)));
        }
    }

    /// The pause tells an agent's network refusal (R-023): posted, once a
    /// session with its told destinations; one let through under the
    /// developer's own exception is not posted, as a file's is not.
    #[test]
    fn a_paused_network_refusal_is_told_once_a_session_an_excepted_one_not_at_all() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let mut b = block();
        b.rule = policy::net::RULE.into();
        b.outcome = Outcome::ObservedWhilePaused;
        b.file = "203.0.113.9:443 (exfil.example)".into();
        assert!(matches!(g.decide(&b, now), Action::Post(..)));
        b.outcome = Outcome::Told;
        b.file = "203.0.113.9:443 (docs.example)".into();
        assert_eq!(g.decide(&b, now), Action::Counted, "the same session's told count");
        b.outcome = Outcome::AllowedByException;
        b.session = "900.9".into();
        assert_eq!(g.decide(&b, now), Action::Skip);
    }

    /// An agent's first told destination does not count away a later, genuinely
    /// refused one in the same session (`--network-agents refused`); a second
    /// refusal is counted once, same as told ones are.
    #[test]
    fn a_sessions_refused_connections_keep_their_own_count_apart_from_told_ones() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let mut told = block();
        told.rule = policy::net::RULE.into();
        told.outcome = Outcome::Told;
        told.file = "tcp:93.184.216.34:443".into();
        assert!(matches!(g.decide(&told, now), Action::Post(..)));
        let mut refused = told.clone();
        refused.outcome = Outcome::Denied;
        refused.file = "tcp:203.0.113.6:80".into();
        assert!(matches!(g.decide(&refused, now), Action::Post(..)), "a refusal is not swallowed by an earlier told destination");
        refused.file = "tcp:203.0.113.7:80".into();
        assert_eq!(g.decide(&refused, now), Action::Counted, "a second refusal counts the same way a second told destination does");
    }

    #[test]
    fn a_fault_is_told_once_after_the_grace_and_its_end_once() {
        let mut f = Faults::default();
        let t0 = Instant::now();
        assert_eq!(f.up(), None, "a first connection says nothing");
        assert_eq!(f.down(t0), None);
        assert_eq!(f.down(t0 + Duration::from_secs(1)), None, "a restart by launchd says nothing");
        assert_eq!(f.up(), None, "back within the grace: nothing to say");
        assert_eq!(f.down(t0 + Duration::from_secs(30)), None, "a new outage starts its own clock");
        assert_eq!(f.down(t0 + Duration::from_secs(30) + GRACE), Some(Notice::Stopped));
        assert_eq!(f.down(t0 + Duration::from_secs(90)), None, "told once");
        assert_eq!(f.up(), Some(Notice::Back));
        assert_eq!(f.up(), None);
        assert!(GRACE + HEARTBEAT * 2 + Duration::from_secs(2) <= Duration::from_secs(60), "told within a minute");
    }

    /// A guardd whose heartbeats stop has been silent since it was last
    /// heard, so the watch timing out says so at once.
    #[test]
    fn a_hung_guardd_is_told_when_its_heartbeats_stop() {
        let mut f = Faults::default();
        let heard = Instant::now();
        assert_eq!(f.lost(heard, heard + HEARTBEAT * 2), Some(Notice::Stopped));
        assert_eq!(f.down(heard + HEARTBEAT * 3), None, "told once");
        assert_eq!(f.up(), Some(Notice::Back));
        // A watch closed by a restart, however long after the last
        // heartbeat, starts the clock afresh.
        let closed = heard + HEARTBEAT * 2 - Duration::from_secs(1);
        assert_eq!(f.lost(heard, closed), None);
        assert_eq!(f.down(closed + Duration::from_secs(1)), None, "a restart by launchd says nothing");
    }

    /// A watch refused because every place is taken leaves the developer
    /// untold of blocks, so it is said once, and its end once.
    #[test]
    fn a_watch_refused_for_want_of_a_place_is_told_once_and_its_end_once() {
        let mut f = Faults::default();
        let t0 = Instant::now();
        assert_eq!(f.watching(), None, "a first watch says nothing");
        assert_eq!(f.refused("not a request: x", t0), None, "any other refusal is not told at once");
        let full = format!("{WATCHERS_FULL} for this user (4)");
        assert_eq!(f.refused(&full, t0), Some(Notice::NotWatching));
        assert_eq!(f.refused(&full, t0), None, "told once");
        assert_eq!(f.refused(&format!("{WATCHERS_FULL} (64)"), t0 + GRACE), None);
        assert_eq!(f.watching(), Some(Notice::Watching));
        assert_eq!(f.watching(), None);
        assert_eq!(f.refused(&full, t0), Some(Notice::NotWatching), "told again once a watch has been accepted since");
        let (title, body) = Notice::NotWatching.words();
        assert_eq!(title, "Guard is working, but its alerts are not");
        assert!(body.starts_with("Guard still does what it is set to do,") && body.ends_with("run guard log."), "{body}");
    }

    /// Any refusal that lasts past [`GRACE`], such as a socket whose places
    /// another account holds, leaves the developer untold, so it is said
    /// once, with the daemon's reason, and its end once.
    #[test]
    fn any_refusal_that_lasts_is_told_once_and_its_end_once() {
        let mut f = Faults::default();
        let t0 = Instant::now();
        let busy = "too many clients (32)";
        assert_eq!(f.refused(busy, t0), None, "not at once: a moment's refusal is no fault");
        assert_eq!(f.refused(busy, t0 + Duration::from_secs(7)), None);
        assert_eq!(f.refused(busy, t0 + GRACE), Some(Notice::Refused(busy.into())));
        assert_eq!(f.refused(busy, t0 + GRACE * 3), None, "told once");
        assert_eq!(f.watching(), Some(Notice::Watching));
        assert_eq!(f.refused(busy, t0 + GRACE * 4), None, "its time starts again after a watch");
        assert_eq!(f.refused(busy, t0 + GRACE * 5), Some(Notice::Refused(busy.into())));
        let (title, body) = Notice::Refused(busy.into()).words_on(Platform::Linux);
        assert_eq!(title, "Guard is working, but its alerts are not");
        assert_eq!(
            body,
            "Guard still does what it is set to do, but you will see no alerts (too many clients (32)). To see what it did, \
             run /usr/local/bin/guard log."
        );
    }

    #[test]
    fn a_run_that_protects_less_is_told_once() {
        let mut st = control::protocol::Status {
            canaries: None,
            pid: 9,
            version: "x".into(),
            started_unix: 100,
            run: "r".into(),
            mode: "enforce".into(),
            roots: vec![],
            consumers: vec![],
            protected_known: Some(0),
            guards: control::protocol::GuardsView {
                file: None,
                source: control::protocol::GuardsSource::None,
                note: String::new(),
                exceptions: vec![],
                pause_until_unix: None,
                unattributed: None,
                hosts: Vec::new(),
            },
            blocks_seen: 0,
            blocks_since_start: 0,
            caller: control::protocol::Caller { uid: 501, session: None, kind: None },
            self_protection: true,
            self_protection_note: String::new(),
            listing: None,
            linux: None,
            network: None,
            identity_keys: None,
            other_process: None,
            session_root: None,
            path_lookalike: None,
            session_tools: None,
            disguise: None,
            records: None,
            analyser: None,
            handover: None,
            decision_log: None,
            hooks: None,
        };
        let mut f = Faults::default();
        assert_eq!(f.status(&st), None);
        st.pid = 10;
        st.self_protection = false;
        st.self_protection_note = "cannot invert target-path muting".into();
        let Some(Notice::Degraded(why)) = f.status(&st) else { panic!("not told") };
        assert!(why.contains("an agent with root could stop Guard") && why.ends_with("run guard status."), "{why}");
        assert_eq!(f.status(&st), None, "once per run");
        st.pid = 11;
        st.mode = "observe".into();
        assert!(matches!(f.status(&st), Some(Notice::Degraded(w)) if w.contains("only observing")));
    }

    /// A Linux block, as `guardd-linux` gives one: no signature.
    fn linux_block() -> Block {
        let mut b = block();
        b.file = "/home/e2/.aws/credentials".into();
        b.process = "/usr/bin/cat".into();
        (b.signing_id, b.platform, b.cdhash, b.cs_flags) = (None, false, None, None);
        b
    }

    /// A content session's blocks on Linux: its first block is posted, told
    /// or refused, and so is each after it, the same file in the same
    /// session again too, as an install script's are (`model::Notified::Every`).
    #[test]
    fn on_linux_a_content_sessions_first_block_and_each_after_it_is_posted() {
        let now = Instant::now();
        let mut g = Grouper::on(Some("/home/e2".into()), Platform::Linux);
        let mut told = linux_block();
        told.kind = AgentKind::Content;
        told.outcome = Outcome::Told;
        let Action::Post(title, body) = g.decide(&told, now) else { panic!("the first block not posted") };
        assert!(title.contains("AWS credentials") && body.contains("~/.aws/credentials"), "{title} {body}");
        assert!(matches!(g.decide(&told, now), Action::Post(..)), "the same file again, posted");
        let mut refused = linux_block();
        refused.kind = AgentKind::Content;
        assert!(matches!(g.decide(&refused, now), Action::Post(..)));
    }

    /// On Linux a block is told in the Mac's words, but for the commands it
    /// names, and limited as on macOS.
    #[test]
    fn on_linux_a_block_is_told_in_the_macs_words_and_limited_alike() {
        let now = Instant::now();
        let mut g = Grouper::on(Some("/home/e2".into()), Platform::Linux);
        let b = linux_block();
        let Action::Post(title, body) = g.decide(&b, now) else { panic!("not posted") };
        assert_eq!(title, "Claude Code was stopped reading your AWS credentials");
        assert_eq!(body, "Nothing was read. It tried to read “~/.aws/credentials”, using “cat”. If you did not ask for this, stop the agent. To allow it once you know why, see /usr/local/bin/guard log.");
        assert_eq!(g.decide(&b, now), Action::Counted, "once per session and file");
        let mut script = linux_block();
        script.kind = AgentKind::InstallScript;
        for _ in 1..BURST {
            assert!(matches!(g.decide(&script, now), Action::Post(..)));
        }
        assert_eq!(g.decide(&script, now), Action::Held, "past the burst");
        let (summary, summed) = g.summary(now + WINDOW).unwrap();
        assert_eq!(summary, "A package was stopped once more");
        // The guard command by its installed path, which a session cannot
        // put a program of its own in front of.
        assert_eq!(summed, "They came too fast to show one by one. To see them, run /usr/local/bin/guard log -n 20.");
        let (_, stopped) = Notice::Stopped.words_on(Platform::Linux);
        assert!(stopped.ends_with("It usually restarts by itself; if not, run /usr/local/bin/guard status."), "{stopped}");
        let (_, unwatched) = Notice::NotWatching.words_on(Platform::Linux);
        assert!(unwatched.ends_with("run /usr/local/bin/guard log."), "{unwatched}");
        // The Mac's words are its own.
        let mut mac = Grouper::on(Some("/Users/e2".into()), Platform::MacOs);
        let mut held = block();
        held.kind = AgentKind::InstallScript;
        for _ in 0..=BURST {
            mac.decide(&held, now);
        }
        assert_eq!(mac.summary(now + WINDOW).map(|s| s.1).as_deref(), Some("They came too fast to show one by one. To see them, run guard log -n 20."));
        assert!(Notice::Stopped.words().1.ends_with("It usually restarts by itself; if not, run guard status."));
    }

    fn status_of(mode: &str, self_protection: bool) -> control::protocol::Status {
        control::protocol::Status {
            canaries: None,
            pid: 9,
            version: "x".into(),
            started_unix: 100,
            run: "r".into(),
            mode: mode.into(),
            roots: vec![],
            consumers: vec![],
            protected_known: Some(0),
            guards: control::protocol::GuardsView {
                file: None,
                source: control::protocol::GuardsSource::None,
                note: String::new(),
                exceptions: vec![],
                pause_until_unix: None,
                unattributed: None,
                hosts: Vec::new(),
            },
            blocks_seen: 0,
            blocks_since_start: 0,
            caller: control::protocol::Caller { uid: 1000, session: None, kind: None },
            self_protection,
            self_protection_note: if self_protection { String::new() } else { "not built on Linux yet".into() },
            listing: None,
            linux: None,
            network: None,
            identity_keys: None,
            other_process: None,
            session_root: None,
            path_lookalike: None,
            session_tools: None,
            disguise: None,
            records: None,
            analyser: None,
            handover: None,
            decision_log: None,
            hooks: None,
        }
    }

    /// Self-protection off, or on
    /// only in part, is told once a run of guardd-linux, from the parts it
    /// reports, as the Mac's is; a guardd-linux that reports no parts, older
    /// than them, is not told of. Observe mode still is.
    #[test]
    fn on_linux_a_silent_guardd_and_self_protection_off_or_in_part_is_told_once() {
        let (_, linux) = Notice::Stopped.words_on(Platform::Linux);
        assert!(linux.starts_with("It has not answered for 15 seconds, so agents may reach your private files."), "{linux}");
        let mut f = Faults::default();
        assert_eq!(f.status_on(&status_of("enforce", false), Platform::Linux), None, "no parts reported");
        let linux_of = |sp: control::protocol::LinuxSelfProtection, on: bool, note: &str| {
            let mut st = status_of("enforce", on);
            st.self_protection_note = note.into();
            st.linux = Some(control::protocol::LinuxStatus {
                ptrace_scope: None,
                scope_seen_low: false,
                core_pattern: None,
                suid_dumpable: None,
                session_cores_zero: false,
                consumers_file: None,
                tools: vec![],
                watched_since_unix: None,
                self_protection: sp,
                notifications: true,
                outside: None,
                marks: None,
                footholds: None,
                volumes: None,
                agent_programs: None,
                unmarked: None,
                log_level: None,
                traces: None,
                disguise: None,
                history_told: None,
                system: None,
            });
            st
        };
        let all = control::protocol::LinuxSelfProtection { privilege: true, guard_files: true, polkit_socket: true, polkit_rule: true };
        assert_eq!(Faults::default().status_on(&linux_of(all.clone(), true, ""), Platform::Linux), None, "every part on");
        let note = "no polkit socket is served, so polkit's rule leaves every request to polkit";
        let part = linux_of(control::protocol::LinuxSelfProtection { polkit_socket: false, ..all }, false, note);
        let mut once = Faults::default();
        let Some(Notice::Degraded(w)) = once.status_on(&part, Platform::Linux) else { panic!("in part: not told") };
        assert!(w.contains("which part is off") && w.contains("run /usr/local/bin/guard status"), "{w}");
        assert_eq!(once.status_on(&part, Platform::Linux), None, "once a run");
        let off = linux_of(control::protocol::LinuxSelfProtection::default(), false, "R-027 judges no program's run, as under --marks inodes");
        let Some(Notice::Degraded(w)) = Faults::default().status_on(&off, Platform::Linux) else { panic!("off: not told") };
        assert!(w.contains("could stop Guard") && w.contains("run /usr/local/bin/guard status"), "{w}");
        let mut f2 = Faults::default();
        assert!(matches!(f2.status_on(&status_of("observe", false), Platform::Linux), Some(Notice::Degraded(w)) if w.contains("only observing")));
        let mut mac = Faults::default();
        assert!(matches!(mac.status(&status_of("enforce", false)), Some(Notice::Degraded(_))), "on macOS it is told");
    }

    #[test]
    fn a_burst_is_capped_and_summed_when_the_window_has_room() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let mut script = block();
        script.kind = AgentKind::InstallScript;
        for _ in 0..BURST {
            assert!(matches!(g.decide(&script, now), Action::Post(..)));
        }
        assert_eq!(g.decide(&script, now), Action::Held);
        assert_eq!(g.decide(&script, now), Action::Held);
        assert_eq!(g.summary(now), None, "no room yet");
        let (title, _) = g.summary(now + WINDOW).unwrap();
        assert_eq!(title, "A package was stopped 2 more times");
        assert_eq!(g.summary(now + WINDOW), None, "summed once");
    }

    /// With `Reply::Touch` not put through the grouper at all, a flood of
    /// unthrottled "used" items (live, 20 session execs made 80) would call
    /// the slow, blocking `post` (`osascript`, up to [`POST_LIMIT`]) once
    /// per item with no limit, which could stall the watch loop's own
    /// `conn.recv()` long enough for `guardd`'s bounded per-watcher queue
    /// to fill and start dropping items for that watcher, a concurrent
    /// session's own legitimate block among them. `used` tells a session's
    /// first native use alone (upstream, in `policy::canary::Told`), so the
    /// flood this guards against here is only a touch outside every session
    /// (`t.session` is `None`), which has no latch of that shape: a flood of
    /// 80, all in the same instant, calls `decide_touch` 80 times but only ever
    /// answers [`Action::Post`] [`BURST`] of them, the loop's one slow step;
    /// the rest, and a real block landing in the same flood, come back
    /// [`Action::Held`] at once, never blocking the loop and never lost
    /// outright, since a held one is still counted and shown in the next
    /// window's summary (`Grouper::summary`), not silently dropped.
    #[test]
    fn a_flood_of_touches_with_no_session_never_blocks_the_loop_and_never_silently_drops_a_block() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let t = Touch { session: None, ..touch() };
        let posted = (0..80).filter(|_| matches!(g.decide_touch(&t, now), Action::Post(..))).count();
        assert_eq!(posted, BURST, "the loop's own call to the slow post() is bounded, whatever the flood's size");
        let held_by_the_flood = 80 - posted;
        // A concurrent session's own legitimate block, landing once the
        // burst above is spent, is held too, not dropped: counted and
        // recoverable, so the developer still sees it, summed, once the
        // window has room, unlike a channel's own silent drop.
        let mut other_session = block();
        other_session.session = "900.1".into();
        assert_eq!(g.decide(&other_session, now), Action::Held, "held for the summary, not lost");
        let (title, _) = g.summary(now + WINDOW).unwrap();
        assert_eq!(title, format!("Guard has {} more alerts", held_by_the_flood + 1), "the block's own held count is in there, not lost");
    }

    /// With `t.session` set (a use, told through this reply alone, since
    /// `own_block` false leaves it no trip block of its own) sharing the
    /// ordinary burst with everything else, six unrelated told items (R-018's
    /// own asks, told not refused, so never tripping) filling that burst first
    /// would push a use's own only alert into a generic "Recorded" summary
    /// instead of standing out, where a native touch's own trip block never has
    /// this problem (trips bypass the ordinary burst through
    /// the separate, per-session [`TRIP_BURST`] below). So a use goes through
    /// that same per-session limit, keyed by `t.session`. Both halves:
    /// unrelated told items filling the ordinary burst first do not touch a
    /// use's own, separate budget at all, so it still posts on its own; and a
    /// flood of a use from one session is still bounded, by [`TRIP_BURST`], not
    /// [`BURST`].
    #[test]
    fn a_uses_own_alert_bypasses_the_ordinary_burst_six_unrelated_items_cannot_fill() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let mut item = block();
        for i in 0..BURST {
            item.outcome = if i < TOLD_BURST { Outcome::Told } else { Outcome::Denied };
            item.file = format!("/Users/e2/target-{i}");
            assert!(matches!(g.decide(&item, now), Action::Post(..)), "the ordinary burst is spent by six unrelated items");
        }
        item.file = "/Users/e2/one-more".into();
        assert_eq!(g.decide(&item, now), Action::Held, "confirmed spent");
        let t = touch();
        assert!(t.session.is_some(), "a use, not an outside touch");
        assert!(matches!(g.decide_touch(&t, now), Action::Post(..)), "a use's own alert still posts: it never shared the ordinary burst at all");
        // Its own per-session limit is TRIP_BURST, not BURST, and still
        // bounded: a flood of this one session's own use does not post
        // without end either.
        let posted = (0..20).filter(|_| matches!(g.decide_touch(&t, now), Action::Post(..))).count();
        assert_eq!(posted, TRIP_BURST - 1, "one already spent above, the rest held under its own, separate limit");
    }

    /// Two child sessions sharing one outer agent (the same shape
    /// `npm_lifecycle_event` or a build marker starts) must share one
    /// per-session alert budget here too, not get one each (`canaries::used`'s
    /// own test proves the same of its latch).
    #[test]
    fn two_sessions_sharing_one_outer_share_one_per_session_alert_budget() {
        let mut g = Grouper::new(None);
        let now = Instant::now();
        let t1 = Touch { session: Some("install.300.1".into()), outer: Some("agent.100.1".into()), ..touch() };
        let t2 = Touch { session: Some("install.300.2".into()), outer: Some("agent.100.1".into()), ..touch() };
        let posted = (0..TRIP_BURST).filter(|_| matches!(g.decide_touch(&t1, now), Action::Post(..))).count();
        assert_eq!(posted, TRIP_BURST, "the first child session alone can spend the whole budget");
        assert_eq!(g.decide_touch(&t2, now), Action::Held, "a different child session sharing the same outer finds the budget already spent");
        let unrelated = Touch { session: Some("200.1".into()), outer: None, ..touch() };
        assert!(matches!(g.decide_touch(&unrelated, now), Action::Post(..)), "a genuinely different outer session still has its own budget");
    }

    /// In observe mode nothing was refused, and the notification says so.
    #[test]
    fn observe_mode_is_told_as_let_through_never_as_blocked() {
        let mut observed = block();
        observed.outcome = Outcome::WouldDeny;
        let mut g = Grouper::new(Some("/Users/e2".into()));
        let now = Instant::now();
        let Action::Post(title, body) = g.decide(&observed, now) else { panic!("not posted") };
        assert_eq!(title, "Claude Code would have been stopped reading your AWS credentials");
        assert_eq!(
            body,
            "Guard is only observing, so nothing was stopped. It used “python3” to read “~/.aws/credentials”. \
             If you did not ask for this, stop the agent. guard log shows what it did."
        );
        let mut script = observed.clone();
        script.kind = AgentKind::InstallScript;
        // One posted already, so this posts five and holds one.
        for _ in 0..BURST {
            g.decide(&script, now);
        }
        assert_eq!(g.summary(now + WINDOW).unwrap().0, "A package would have been stopped once more");
    }
}
