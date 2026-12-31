//! The phrase: four words that a caller outside every agent session can ask
//! `guardd` for and no session can, which every genuine Guard confirmation
//! shows first. A program in a session can draw a look-alike of an
//! administrator's password prompt or of Guard's own window, but not the
//! words, since it cannot learn them.
//!
//! This module holds who may be told the words ([`gate`], [`answer`]), the
//! words and how a phrase is drawn from them, and, in [`Store`], where each
//! account's phrase is kept. The gate is the same on both platforms and is
//! tested apart from where the words are kept, which a [`Source`] gives.

use std::fmt;
use std::io::{self, Read};

use serde::{Deserialize, Serialize};

use crate::protocol::{Caller, Reply};

mod store;
mod words;

pub use store::{HOLD_WAIT, Judge, MAX_ACCOUNTS, MAX_BYTES, Parsed, Store, format, parse};
pub use words::WORDS;

/// A session is never told the words.
pub const IN_SESSION: &str = "the phrase is answered only to a process outside every agent session";
/// Nor is an account no one logs in to: a service's, or the one that stands
/// for no user. The words name the floor and why, since an account below it
/// that a person does log in to (a migrated one, a managed local
/// administrator) can make no change through `guard`, and Guard has no
/// setting for the floor.
#[cfg(target_os = "linux")]
pub const NOT_AN_ACCOUNT: &str = "the phrase is answered only to root and to an account a person logs in to, which is a user ID of 1000 or above here, since those below it are the system's service accounts; Guard has no setting for that floor";
#[cfg(not(target_os = "linux"))]
pub const NOT_AN_ACCOUNT: &str = "the phrase is answered only to root and to an account a person logs in to, which is a user ID of 501 or above here, since those below it are the system's service accounts; Guard has no setting for that floor";
/// Said when no phrase is kept to give.
pub const NOT_KEPT: &str = "guardd keeps no phrase for this account yet";

/// The words in a phrase.
pub const PHRASE_WORDS: usize = 4;
/// The longest a phrase is: four words of 8 letters and three spaces.
pub const MAX_PHRASE: usize = PHRASE_WORDS * 8 + (PHRASE_WORDS - 1);

/// The first user ID of an account a person logs in to: macOS gives the
/// first account 501, and Linux's `UID_MIN` is 1000 (Ubuntu's default).
#[cfg(target_os = "linux")]
pub const FIRST_ACCOUNT: u32 = 1000;
#[cfg(not(target_os = "linux"))]
pub const FIRST_ACCOUNT: u32 = 501;

/// The user IDs that stand for no one: Linux's `nobody`, and macOS's, which
/// is -2, and the one that names none.
const NOBODY: [u32; 3] = [65534, u32::MAX - 1, u32::MAX];

/// Whether `uid` is root or an account a person logs in to.
pub fn is_account(uid: u32) -> bool {
    uid == 0 || (uid >= FIRST_ACCOUNT && !NOBODY.contains(&uid))
}

/// Whether `word` is one of [`WORDS`], which are sorted.
pub fn is_word(word: &str) -> bool {
    WORDS.binary_search(&word).is_ok()
}

/// Whether `s` is exactly [`PHRASE_WORDS`] of [`WORDS`], one space between
/// each. Its length is judged first, so a long text costs nothing.
pub fn is_phrase(s: &str) -> bool {
    s.len() <= MAX_PHRASE && s.split(' ').count() == PHRASE_WORDS && s.split(' ').all(is_word)
}

/// The four words as they are carried and shown. Its `Debug` hides them, so
/// that nothing which prints a reply writes them to a log.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Words(String);

impl Words {
    pub fn new(words: String) -> Words {
        Words(words)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The words, if they are a phrase of Guard's: what a client shows, so
    /// that nothing else a reply carries is ever put in front of the
    /// developer as the phrase.
    pub fn checked(&self) -> Option<&str> {
        is_phrase(&self.0).then_some(self.0.as_str())
    }
}

impl fmt::Debug for Words {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Words(..)")
    }
}

/// Where the words are kept: the phrase of the account `uid`.
pub trait Source: Send + Sync {
    /// The account's phrase, made if it has none. An error says why not, in
    /// words that carry no phrase.
    fn phrase_of(&self, uid: u32) -> Result<Words, String>;
}

/// A source with no phrase to give.
pub struct Unavailable;

impl Source for Unavailable {
    fn phrase_of(&self, _uid: u32) -> Result<Words, String> {
        Err(NOT_KEPT.to_owned())
    }
}

impl Store {
    /// The installed phrase file, held to what `guardd` holds it to.
    pub fn installed() -> Store {
        Store::new(crate::paths::PHRASES, Judge::ROOT)
    }
}

/// Where a phrase's randomness comes from.
pub trait Random {
    fn fill(&mut self, buf: &mut [u8]) -> io::Result<()>;
}

/// The system's own source, `/dev/urandom`.
pub struct OsRandom;

impl Random for OsRandom {
    fn fill(&mut self, buf: &mut [u8]) -> io::Result<()> {
        std::fs::File::open("/dev/urandom")?.read_exact(buf)
    }
}

/// The most draws a choice is made again after one is set aside.
const REDRAWS: usize = 64;

/// How many of the 2^32 numbers a draw gives are used for a choice among
/// `n`: the greatest multiple of `n` that fits, so each choice has as many
/// numbers as any other and the rest are set aside, never folded in.
fn zone(n: usize) -> u64 {
    (1u64 << 32) / n as u64 * n as u64
}

/// One choice among `n`, uniform: a number is drawn from `rng` and set aside
/// if it is past [`zone`], drawing again, at most [`REDRAWS`] times.
fn below(n: usize, rng: &mut dyn Random) -> io::Result<usize> {
    debug_assert!(n > 0 && n <= 1 << 16);
    for _ in 0..REDRAWS {
        let mut b = [0u8; 4];
        rng.fill(&mut b)?;
        let x = u64::from(u32::from_le_bytes(b));
        if x < zone(n) {
            return Ok((x % n as u64) as usize);
        }
    }
    Err(io::Error::other("the random source gave only numbers that were set aside"))
}

/// A new phrase: [`PHRASE_WORDS`] words of [`WORDS`], each chosen uniformly
/// and alone, so every phrase is as likely as every other.
pub fn draw(rng: &mut dyn Random) -> io::Result<String> {
    let mut chosen = Vec::with_capacity(PHRASE_WORDS);
    for _ in 0..PHRASE_WORDS {
        chosen.push(WORDS[below(WORDS.len(), rng)?]);
    }
    Ok(chosen.join(" "))
}

/// Whether a caller of `uid`, in `session` if it is in one, may be told its
/// phrase, or why not. A caller `guardd` could not place is given a session
/// by the daemon's own words (`protocol::UNPLACED`), so it is refused here
/// too.
pub fn gate(uid: u32, session: Option<&str>) -> Result<(), &'static str> {
    if session.is_some() {
        return Err(IN_SESSION);
    }
    if !is_account(uid) {
        return Err(NOT_AN_ACCOUNT);
    }
    Ok(())
}

/// The reply to a `phrase` request from `caller`, whom the daemon read from
/// the connection and never from the request.
pub fn answer(source: &dyn Source, caller: &Caller) -> Reply {
    if let Err(why) = gate(caller.uid, caller.session.as_deref()) {
        return Reply::Error { error: why.to_owned() };
    }
    match source.phrase_of(caller.uid) {
        Ok(phrase) => Reply::Phrase { phrase },
        Err(error) => Reply::Error { error },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A source that says whose phrase it was asked for.
    struct Asked(Mutex<Vec<u32>>);

    impl Source for Asked {
        fn phrase_of(&self, uid: u32) -> Result<Words, String> {
            self.0.lock().unwrap().push(uid);
            Ok(Words::new(format!("one two three {uid}")))
        }
    }

    fn caller(uid: u32, session: Option<&str>) -> Caller {
        Caller { uid, session: session.map(str::to_owned), kind: None }
    }

    /// A random source that gives the numbers it was given, in order, and
    /// then the last again.
    pub(crate) struct Numbers(pub Vec<u32>);

    impl Random for Numbers {
        fn fill(&mut self, buf: &mut [u8]) -> io::Result<()> {
            let n = if self.0.len() > 1 { self.0.remove(0) } else { self.0[0] };
            buf.copy_from_slice(&n.to_le_bytes());
            Ok(())
        }
    }

    #[test]
    fn root_and_the_accounts_people_log_in_to_are_accounts_and_nothing_else_is() {
        assert!(is_account(0));
        assert!(is_account(FIRST_ACCOUNT));
        assert!(is_account(FIRST_ACCOUNT + 1));
        assert!(is_account(1_000_000));
        for service in [1, 70, 202, FIRST_ACCOUNT - 1, 65534, u32::MAX - 1, u32::MAX] {
            assert!(!is_account(service), "{service}");
        }
    }

    /// An account below the floor is told which floor it is and why, in the
    /// platform's own number, so that it knows the refusal is deliberate and
    /// not a fault.
    #[test]
    fn the_refusal_of_an_account_below_the_floor_names_the_floor_and_why() {
        let floor = format!("a user ID of {FIRST_ACCOUNT} or above");
        assert!(NOT_AN_ACCOUNT.contains(&floor), "{NOT_AN_ACCOUNT}");
        assert!(NOT_AN_ACCOUNT.contains("service accounts") && NOT_AN_ACCOUNT.contains("no setting"), "{NOT_AN_ACCOUNT}");
        assert_eq!(FIRST_ACCOUNT, if cfg!(target_os = "linux") { 1000 } else { 501 });
        assert!(!NOT_AN_ACCOUNT.contains(['\u{2013}', '\u{2014}']));
    }

    #[test]
    fn only_a_caller_outside_every_session_with_an_account_is_let_through() {
        for uid in [0, FIRST_ACCOUNT, 4242] {
            assert_eq!(gate(uid, None), Ok(()), "{uid}");
            assert_eq!(gate(uid, Some("800.1")), Err(IN_SESSION), "{uid}");
            assert_eq!(gate(uid, Some("")), Err(IN_SESSION), "an empty name is still a session");
        }
        assert_eq!(gate(70, None), Err(NOT_AN_ACCOUNT));
        assert_eq!(gate(u32::MAX, None), Err(NOT_AN_ACCOUNT));
        // Both reasons hold: the session's is said.
        assert_eq!(gate(70, Some("800.1")), Err(IN_SESSION));
    }

    #[test]
    fn a_refused_caller_is_told_why_and_the_source_is_never_asked() {
        let source = Asked(Mutex::new(Vec::new()));
        let in_session = answer(&source, &caller(FIRST_ACCOUNT, Some(crate::protocol::UNPLACED)));
        assert_eq!(in_session, Reply::Error { error: IN_SESSION.into() });
        let service = answer(&source, &caller(70, None));
        assert_eq!(service, Reply::Error { error: NOT_AN_ACCOUNT.into() });
        assert!(source.0.lock().unwrap().is_empty(), "no phrase was read for a caller refused");
    }

    #[test]
    fn a_caller_outside_every_session_is_given_its_own_accounts_phrase_and_no_other() {
        let source = Asked(Mutex::new(Vec::new()));
        for uid in [0, FIRST_ACCOUNT, FIRST_ACCOUNT + 7] {
            assert_eq!(answer(&source, &caller(uid, None)), Reply::Phrase { phrase: Words::new(format!("one two three {uid}")) });
        }
        assert_eq!(*source.0.lock().unwrap(), [0, FIRST_ACCOUNT, FIRST_ACCOUNT + 7]);
        assert_eq!(answer(&Unavailable, &caller(FIRST_ACCOUNT, None)), Reply::Error { error: NOT_KEPT.into() });
    }

    #[test]
    fn the_words_are_not_in_what_debug_prints() {
        let reply = Reply::Phrase { phrase: Words::new("amber ladder quiet river".into()) };
        let shown = format!("{reply:?} {:?}", Words::new("amber ladder quiet river".into()));
        assert!(!shown.contains("amber") && !shown.contains("river"), "{shown}");
    }

    /// The list: at least 1,024 words, each 3 to 8 lowercase letters, sorted
    /// and so without a repeat, and none the beginning of another.
    #[test]
    fn the_list_is_long_plain_sorted_and_prefix_free() {
        assert!(WORDS.len() >= 1024, "{}", WORDS.len());
        for w in WORDS {
            assert!((3..=8).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_lowercase()), "{w}");
        }
        for pair in WORDS.windows(2) {
            assert!(pair[0] < pair[1], "{} is not before {}", pair[0], pair[1]);
        }
        for a in WORDS {
            for b in WORDS {
                assert!(a == b || !b.starts_with(a), "{a} begins {b}");
            }
        }
    }

    #[test]
    fn four_words_of_the_list_carry_more_than_forty_bits() {
        let bits = PHRASE_WORDS as f64 * (WORDS.len() as f64).log2();
        assert!(bits > 40.0 && bits < 44.0, "{bits}");
    }

    #[test]
    fn a_phrase_is_four_words_of_the_list_one_space_apart_and_nothing_else_is() {
        let good = format!("{} {} {} {}", WORDS[0], WORDS[1], WORDS[2], WORDS[3]);
        assert!(is_phrase(&good));
        assert!(is_phrase(&format!("{0} {0} {0} {0}", WORDS[5])), "a word may come twice");
        for bad in [
            String::new(),
            WORDS[0].to_owned(),
            format!("{} {} {}", WORDS[0], WORDS[1], WORDS[2]),
            format!("{good} {}", WORDS[4]),
            format!("{} {} {}  {}", WORDS[0], WORDS[1], WORDS[2], WORDS[3]),
            format!(" {good}"),
            format!("{good} "),
            format!("{good}\n"),
            good.to_uppercase(),
            format!("{} {} {} notaword", WORDS[0], WORDS[1], WORDS[2]),
            format!("{} {} {} {}x", WORDS[0], WORDS[1], WORDS[2], WORDS[3]),
            "\u{1b}[2J \u{1b}[2J \u{1b}[2J \u{1b}[2J".to_owned(),
        ] {
            assert!(!is_phrase(&bad), "{bad:?}");
        }
        assert_eq!(Words::new(good.clone()).checked(), Some(good.as_str()));
        assert_eq!(Words::new("one two three four".into()).checked(), None);
    }

    /// A text of any length is turned away by its length alone.
    #[test]
    fn a_long_text_is_judged_by_its_length_alone() {
        let started = std::time::Instant::now();
        let huge = format!("{} ", WORDS[0]).repeat(1 << 18);
        assert!(!is_phrase(&huge) && !is_phrase(&"a".repeat(1 << 20)));
        assert!(started.elapsed() < std::time::Duration::from_millis(200), "{:?}", started.elapsed());
    }

    /// A choice uses a multiple of `n` of the numbers a draw gives, never
    /// the rest, so no word is likelier than another.
    #[test]
    fn each_choice_has_as_many_numbers_as_any_other() {
        for n in [1, 2, 3, 1024, WORDS.len(), 65535, 65536] {
            let z = zone(n);
            assert_eq!(z % n as u64, 0, "{n}");
            assert!((1u64 << 32) - z < n as u64, "{n}: more than the one set aside is wasted");
        }
    }

    #[test]
    fn a_number_past_the_zone_is_set_aside_and_one_inside_it_is_used() {
        let n = WORDS.len();
        let z = zone(n) as u32;
        // The last number in the zone is the last choice; the first past it
        // is drawn again.
        assert_eq!(below(n, &mut Numbers(vec![z - 1])).unwrap(), n - 1);
        assert_eq!(below(n, &mut Numbers(vec![0])).unwrap(), 0);
        assert_eq!(below(n, &mut Numbers(vec![z, 7])).unwrap(), 7);
        assert_eq!(below(n, &mut Numbers(vec![u32::MAX, u32::MAX, 3])).unwrap(), 3);
        // A source that only gives numbers set aside is an error, not a loop.
        assert!(below(n, &mut Numbers(vec![u32::MAX])).is_err());
        // A power of two sets none aside.
        assert_eq!(zone(1024), 1 << 32);
    }

    #[test]
    fn a_phrase_is_four_independent_choices_in_order() {
        let n = WORDS.len();
        let phrase = draw(&mut Numbers(vec![0, 1, 2, (n as u32) * 3 + 5])).unwrap();
        assert_eq!(phrase, format!("{} {} {} {}", WORDS[0], WORDS[1], WORDS[2], WORDS[5]));
        assert!(is_phrase(&phrase));
        // A failing source gives no phrase, never part of one.
        struct Broken;
        impl Random for Broken {
            fn fill(&mut self, _: &mut [u8]) -> io::Result<()> {
                Err(io::Error::other("no entropy"))
            }
        }
        assert!(draw(&mut Broken).is_err());
    }

    /// The system's source gives phrases of the list, and not the same one
    /// each time.
    #[test]
    fn the_system_source_gives_different_phrases_of_the_list() {
        let phrases: Vec<String> = (0..32).map(|_| draw(&mut OsRandom).unwrap()).collect();
        assert!(phrases.iter().all(|p| is_phrase(p)));
        assert!(phrases.iter().any(|p| *p != phrases[0]), "{phrases:?}");
    }
}
