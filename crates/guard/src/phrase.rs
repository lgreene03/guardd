//! `guard phrase`: the four words every genuine Guard confirmation and
//! password prompt starts with, and new ones with `--rotate`.
//!
//! Showing the words asks `guardd`, which tells only a caller outside every
//! agent session. A new set is a change like any other: the first stage says
//! what it will do, runs the installed `guard` again through `sudo -k`, and
//! the root stage refuses to change anything from inside a session, then
//! writes the phrase file.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

use control::phrase::{OsRandom, Random, Store, Words, is_account};
use control::protocol::{CallError, Op, Reply, Request};

use crate::{admin, channel};

#[cfg(target_os = "linux")]
pub const USAGE: &str = "usage: guard phrase [--json]\n       guard phrase --rotate\nAn account is given a phrase from user ID 1000 up, and root; below that are the system's service accounts, which are given none.";
#[cfg(not(target_os = "linux"))]
pub const USAGE: &str = "usage: guard phrase [--json]\n       guard phrase --rotate\nAn account is given a phrase from user ID 501 up, and root; below that are the system's service accounts, which are given none.";

/// What the words are for, said under them.
pub const MEANS: &str = "Every Guard confirmation and password prompt starts with these words. One that does not is not Guard's, so do not type your password into it. A program in an agent session cannot read them.";

/// The first line of every confirmation, and of what `guard phrase` prints.
pub fn lead_line(words: &str) -> String {
    format!("Your Guard phrase: {words}")
}

/// What a reply to `phrase` gives: the four words, or why not. Words that
/// are not four of Guard's are never shown.
fn reading(reply: Result<Reply, CallError>) -> Result<String, String> {
    match reply {
        Ok(Reply::Phrase { phrase }) => phrase.checked().map(str::to_owned).ok_or_else(|| "guardd gave words that are not a phrase of Guard's, so none is shown".to_owned()),
        Ok(_) => Err("guardd answered the phrase request with something else".to_owned()),
        Err(e) => Err(e.to_string()),
    }
}

/// This account's phrase, from `guardd`.
pub fn fetch() -> Result<String, String> {
    reading(channel::call(&Request::new(Op::Phrase), admin::CALL))
}

/// Whether the phrase has been printed by this run already.
static LED: AtomicBool = AtomicBool::new(false);

/// Print the phrase as the first line of a confirmation, once per run; an
/// error, which says why, if `guardd` will not give it, so that no
/// confirmation or password prompt follows without it.
pub fn lead() -> Result<(), String> {
    lead_with(&LED, fetch, session_reason, &mut std::io::stdout())
}

/// Why `guardd` says this caller is inside a session, in the words every
/// change to the guards uses, or none if it cannot be asked.
fn session_reason() -> Option<String> {
    admin::refuse_in_session(&admin::status().ok()?).err()
}

/// Said when the phrase is refused. A caller inside a session is first told
/// that and where to run the command, in `in_session`'s words or, if they are
/// not to be had, those of [`SESSION_REFUSAL`]; why the phrase is withheld
/// follows as detail, and is the whole of it for any other refusal.
fn refusal(why: &str, in_session: impl FnOnce() -> Option<String>) -> String {
    let detail = format!("Guard cannot show your phrase ({why}), so it will not ask for your password.");
    if !why.contains(control::phrase::IN_SESSION) {
        return detail;
    }
    format!("{} {detail}", in_session().unwrap_or_else(|| SESSION_REFUSAL.to_owned()))
}

/// What a change to the guards says to a caller inside a session when
/// `guardd` cannot be asked which.
const SESSION_REFUSAL: &str = "Guard does not change its guards from inside an agent session. Run this from your own terminal.";

/// [`lead`] with where the phrase comes from, what says why a caller is in a
/// session, whether the phrase was printed, and where it is printed given.
fn lead_with(
    led: &AtomicBool,
    ask: impl FnOnce() -> Result<String, String>,
    in_session: impl FnOnce() -> Option<String>,
    out: &mut impl Write,
) -> Result<(), String> {
    if led.swap(true, Ordering::Relaxed) {
        return Ok(());
    }
    match ask() {
        Ok(words) => {
            let _ = writeln!(out, "{}", lead_line(&words));
            let _ = out.flush();
            Ok(())
        }
        Err(e) => {
            led.store(false, Ordering::Relaxed);
            Err(refusal(&e, in_session))
        }
    }
}

/// The line `guard status` starts with: the phrase, for a caller outside every
/// session that `guardd` gave it to, and nothing else, so that a status never
/// fails for want of it and a session's shows none.
pub fn status_line() -> Option<String> {
    status_line_of(fetch())
}

fn status_line_of(fetched: Result<String, String>) -> Option<String> {
    fetched.ok().map(|words| lead_line(&words))
}

/// What `guard phrase` prints for `words`.
pub fn text(words: &str) -> String {
    format!("{}\n\n{MEANS}\nguard phrase --rotate gives you new ones.", lead_line(words))
}

/// What `guard phrase --json` prints for `words`.
pub fn json(words: &str) -> String {
    serde_json::json!({ "phrase": words }).to_string()
}

/// Whether `args` are ones `guard phrase` takes.
pub fn check(args: &[String]) -> Result<(), String> {
    match args {
        [] => Ok(()),
        [a] if a == "--json" || a == "--rotate" => Ok(()),
        _ => Err(USAGE.to_owned()),
    }
}

pub fn run(args: &[String]) -> Result<(), String> {
    check(args)?;
    match args {
        [] => fetch().map(|w| println!("{}", text(&w))),
        [j] if j == "--json" => fetch().map(|w| println!("{}", json(&w))),
        [r] if r == "--rotate" => rotate(),
        _ => Err(USAGE.to_owned()),
    }
}

/// What the first stage says before it asks for the password.
const ROTATE_SCOPE: &str = "This gives you four new words. The ones above stop working at once, and every Guard confirmation and password prompt starts with the new ones.";

fn rotate() -> Result<(), String> {
    if !admin::is_root() {
        lead()?;
        println!("{ROTATE_SCOPE}");
        return Err(admin::as_root(&["phrase".into(), "--rotate".into()]));
    }
    let st = admin::status()?;
    admin::refuse_in_session(&st)?;
    let words = rotate_for(&Store::installed(), account(admin::granting_uid(), std::env::var("SUDO_UID").ok().as_deref()), &mut OsRandom)?;
    println!("Your new Guard phrase: {}\n\n{MEANS}", words.as_str());
    Ok(())
}

/// The account whose phrase root's stage changes: the one that logged in,
/// else the one `sudo` was run from, else root's own.
pub fn account(audit_user: Option<u32>, sudo_user: Option<&str>) -> u32 {
    audit_user.or_else(|| sudo_user.and_then(|s| s.parse().ok())).unwrap_or(0)
}

/// `uid`'s phrase replaced in `store`, if `uid` is an account.
pub fn rotate_for(store: &Store, uid: u32, rng: &mut dyn Random) -> Result<Words, String> {
    if !is_account(uid) {
        return Err(format!(
            "user {uid} is below {}, the first user ID of an account a person logs in to, so Guard keeps no phrase for it: those below are the system's service accounts, and Guard has no setting for that floor",
            control::phrase::FIRST_ACCOUNT
        ));
    }
    store.rotate_with(uid, rng)
}

#[cfg(test)]
mod tests {
    use super::*;
    use control::phrase::{Judge, WORDS};

    /// Words drawn from a fixed list of choices, one 4 byte draw each.
    struct Choices(Vec<u32>);

    impl Random for Choices {
        fn fill(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
            let n = if self.0.len() > 1 { self.0.remove(0) } else { self.0[0] };
            buf.copy_from_slice(&n.to_le_bytes());
            Ok(())
        }
    }

    fn phrase_of(first: usize) -> String {
        (first..first + 4).map(|i| WORDS[i % WORDS.len()]).collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn a_reply_is_shown_only_if_it_is_four_of_guards_words() {
        let words = phrase_of(0);
        let ok = Ok(Reply::Phrase { phrase: Words::new(words.clone()) });
        assert_eq!(reading(ok), Ok(words));
        for bad in ["", "amber", "amber ladder quiet", "one two three four", "\u{1b}[2J one two three", &format!("{} extra", phrase_of(0))] {
            let reply = Ok(Reply::Phrase { phrase: Words::new(bad.to_owned()) });
            assert!(reading(reply).is_err(), "{bad:?}");
        }
        assert!(reading(Ok(Reply::Heartbeat)).is_err());
        let refused = reading(Err(CallError::Refused("the phrase is answered only to a process outside every agent session".into())));
        assert_eq!(refused.unwrap_err(), IN_SESSION_REFUSAL);
    }

    #[test]
    fn the_phrase_leads_what_is_printed_and_nothing_else_does() {
        let words = phrase_of(7);
        assert_eq!(lead_line(&words), format!("Your Guard phrase: {words}"));
        let shown = text(&words);
        assert!(shown.starts_with(&format!("Your Guard phrase: {words}\n")), "{shown}");
        assert!(shown.contains("One that does not is not Guard's") && shown.contains("--rotate"), "{shown}");
        assert_eq!(json(&words), format!("{{\"phrase\":\"{words}\"}}"));
        assert_eq!(run(&["--forget".into()]), Err(USAGE.to_owned()));
        assert_eq!(run(&["--json".into(), "--rotate".into()]), Err(USAGE.to_owned()));
    }

    /// A confirmation's first line is the phrase, printed once however many
    /// ask, and with none to be had nothing is printed and the command stops.
    #[test]
    fn the_phrase_is_printed_first_once_and_with_none_the_command_stops() {
        let words = phrase_of(3);
        let led = AtomicBool::new(false);
        let mut out = Vec::new();
        let no_reason = || panic!("a phrase given needs no reason");
        assert_eq!(lead_with(&led, || Ok(words.clone()), no_reason, &mut out), Ok(()));
        assert_eq!(lead_with(&led, || panic!("asked again"), no_reason, &mut out), Ok(()));
        assert_eq!(String::from_utf8(out).unwrap(), format!("Your Guard phrase: {words}\n"));
        let led = AtomicBool::new(false);
        let mut out = Vec::new();
        let refused = lead_with(&led, || Err(IN_SESSION_REFUSAL.into()), || None, &mut out);
        let why = refused.unwrap_err();
        assert!(why.contains("will not ask for your password") && why.contains("outside every agent session"), "{why}");
        assert!(out.is_empty(), "nothing was printed without the phrase");
        // Asked again, it tries again: a refusal is not remembered as printed.
        assert_eq!(lead_with(&led, || Ok(words.clone()), no_reason, &mut out), Ok(()));
        assert!(!out.is_empty());
    }

    /// guardd's refusal of the phrase to a caller inside a session, as the
    /// client reads it from the reply.
    const IN_SESSION_REFUSAL: &str = "guardd refused the request: the phrase is answered only to a process outside every agent session";

    /// A change to the guards run from inside a session ends with that
    /// reason and where to run it instead, never with the phrase's refusal
    /// alone: the phrase is withheld because of the session, and the
    /// developer is told the session is the reason.
    #[test]
    fn a_refused_phrase_inside_a_session_says_so_first_and_where_to_run_it() {
        let reason = "Guard does not change its guards from inside an agent session (Claude Code session 200.2). Run this from your own terminal.";
        let said = refusal(IN_SESSION_REFUSAL, || Some(reason.to_owned()));
        assert_eq!(said, format!("{reason} Guard cannot show your phrase ({IN_SESSION_REFUSAL}), so it will not ask for your password."));
        assert!(said.starts_with("Guard does not change its guards from inside an agent session"), "{said}");
        assert!(said.find("Run this from your own terminal").unwrap() < said.find("Guard cannot show your phrase").unwrap(), "{said}");
        // The same through the whole of lead, which prints nothing and can be asked again.
        let led = AtomicBool::new(false);
        let mut out = Vec::new();
        let err = lead_with(&led, || Err(IN_SESSION_REFUSAL.into()), || Some(reason.to_owned()), &mut out).unwrap_err();
        assert_eq!(err, said);
        assert!(out.is_empty());
        assert!(!led.load(Ordering::Relaxed));
    }

    /// With guardd unable to say which session, the reason is still the
    /// session and the way forward still follows it.
    #[test]
    fn a_refused_phrase_inside_a_session_still_says_so_when_guardd_cannot_be_asked() {
        let said = refusal(IN_SESSION_REFUSAL, || None);
        assert!(said.starts_with(SESSION_REFUSAL), "{said}");
        assert!(said.contains("inside an agent session") && said.contains("Run this from your own terminal"), "{said}");
        assert!(said.ends_with("so it will not ask for your password."), "{said}");
        assert!(said.contains(IN_SESSION_REFUSAL), "the phrase's refusal is kept as detail: {said}");
    }

    /// A refusal that is not of a session is said as it always was, and
    /// guardd is not asked about a session.
    #[test]
    fn a_phrase_refused_for_another_reason_is_said_as_before() {
        for why in [
            "guardd refused the request: the phrase is answered only to root and to an account a person logs in to",
            "guardd keeps no phrase for this account yet",
            "cannot reach guardd",
        ] {
            let said = refusal(why, || panic!("not in a session: {why}"));
            assert_eq!(said, format!("Guard cannot show your phrase ({why}), so it will not ask for your password."));
            assert!(!said.contains("inside an agent session"), "{said}");
        }
    }

    /// The words the client matches are the ones guardd says.
    #[test]
    fn the_refusal_the_client_matches_is_guardds_own() {
        assert!(IN_SESSION_REFUSAL.ends_with(control::phrase::IN_SESSION));
    }

    /// Every place that asks for the password through `sudo -k` prints the
    /// phrase first, ahead of what it says it will do; `as_root` says it if
    /// none did, before `sudo` runs. Read from the sources, since each needs
    /// a terminal and the daemon.
    #[test]
    fn every_confirmation_before_a_password_prompt_starts_with_the_phrase() {
        for (name, source) in [("main.rs", include_str!("main.rs")), ("broker.rs", include_str!("broker.rs"))] {
            let lines: Vec<&str> = source.lines().collect();
            let mut asked = 0;
            for (i, l) in lines.iter().enumerate().filter(|(_, l)| l.contains("admin::as_root(") && !l.trim_start().starts_with("//")) {
                asked += 1;
                // The branch that is not root's, which says what it will do and
                // then asks for the password, begins with the phrase.
                let branch = (0..i).rev().find(|&k| lines[k].contains("if !admin::is_root() {")).unwrap_or(0);
                assert!(lines[branch + 1].contains("phrase::lead()?"), "{name}:{}: {l}", i + 1);
            }
            assert!(asked >= 2, "{name}: {asked}");
        }
        let admin = include_str!("admin.rs");
        let body = &admin[admin.find("pub fn as_root(").unwrap()..];
        let (lead, ask, sudo) = (body.find("phrase::lead()").unwrap(), body.find("eprintln!(").unwrap(), body.find("/usr/bin/sudo").unwrap());
        assert!(lead < ask && ask < sudo, "as_root says the phrase, then what it asks, then runs sudo");
    }

    /// `guard status` starts with the phrase where it is given, and says
    /// nothing of it where it is not, a session's among them.
    #[test]
    fn a_status_starts_with_the_phrase_only_where_guardd_gave_it() {
        let words = phrase_of(2);
        assert_eq!(status_line_of(Ok(words.clone())), Some(format!("Your Guard phrase: {words}")));
        assert_eq!(status_line_of(Err("guardd refused the request: the phrase is answered only to a process outside every agent session".into())), None);
        let main = include_str!("main.rs");
        assert!(main.contains("if let Some(line) = guard_cli::phrase::status_line() {"), "status asks for it");
        let linux_status = &main[main.find("fn linux_status(").unwrap()..];
        assert!(linux_status.find("status_line()").unwrap() < linux_status.find("status_text_with(").unwrap(), "and says it first on Linux too");
        let status = &main[main.find("fn status_cmd(").unwrap()..];
        assert!(status.find("status_line()").unwrap() < status.find("\"Guard is running and").unwrap(), "and on macOS");
    }

    #[test]
    fn the_account_changed_is_the_one_that_logged_in_then_the_one_sudo_came_from_then_root() {
        assert_eq!(account(Some(501), Some("502")), 501);
        assert_eq!(account(None, Some("502")), 502);
        assert_eq!(account(None, Some("x")), 0);
        assert_eq!(account(None, None), 0);
    }

    #[test]
    fn a_rotation_changes_the_asking_accounts_phrase_alone_and_only_for_an_account() {
        let dir = std::env::temp_dir().join(format!("guard-phrase-rotate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::new(dir.join("phrases"), Judge::this_user());
        let uid = control::phrase::FIRST_ACCOUNT;
        let mut first = Choices(vec![1, 2, 3, 4]);
        let before = store.phrase_with(uid, &mut first).unwrap();
        let other = store.phrase_with(uid + 1, &mut Choices(vec![9, 8, 7, 6])).unwrap();
        let after = rotate_for(&store, uid, &mut Choices(vec![11, 12, 13, 14])).unwrap();
        assert_ne!(before, after);
        assert_eq!(store.phrase_with(uid, &mut Choices(vec![0])).unwrap(), after, "kept");
        assert_eq!(store.phrase_with(uid + 1, &mut Choices(vec![0])).unwrap(), other, "the other account's is as it was");
        let service = rotate_for(&store, 70, &mut Choices(vec![0])).unwrap_err();
        let floor = control::phrase::FIRST_ACCOUNT;
        assert!(service.contains(&format!("user 70 is below {floor}")) && service.contains("service accounts") && service.contains("no setting"), "{service}");
        let below = rotate_for(&store, floor - 1, &mut Choices(vec![0])).unwrap_err();
        assert!(below.contains(&format!("user {} is below {floor}", floor - 1)), "{below}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The usage says where the floor is, in the platform's own number, as the
    /// daemon's refusal does.
    #[test]
    fn the_usage_says_which_accounts_are_given_a_phrase() {
        let floor = format!("from user ID {} up", control::phrase::FIRST_ACCOUNT);
        assert!(USAGE.contains(&floor) && USAGE.contains("service accounts") && USAGE.starts_with("usage: guard phrase [--json]\n       guard phrase --rotate\n"), "{USAGE}");
        assert!(!USAGE.contains(['\u{2013}', '\u{2014}']));
    }
}
