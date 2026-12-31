//! What `guard` says when `guardd` gave it no status. Guard is told as not
//! running only where nothing listens; a refusal is told as one, and a
//! silence as one, and what is in force is then not known.

use control::protocol::{Block, CallError, Reply};

use crate::coverage::{self, State, View};

/// The daemon's name on this system.
pub const DAEMON: &str = if cfg!(target_os = "linux") { "guardd-linux" } else { "guardd" };

/// What `guard status`, and every command that needs a status first, says
/// for `e`. The menu bar app reads the first line, by how it begins, and ends
/// it itself, so what to do about it is on a line of its own.
pub fn status_words(daemon: &str, e: &CallError) -> String {
    let said = e.to_string().replacen("guardd", daemon, 1);
    match e {
        CallError::NotRunning(_) => format!("Guard is not running: {said}"),
        CallError::Refused(why) => {
            // An answer that already says to try again, as NOT_PLACED does, is not told so twice.
            let again = if why.contains("again in a moment") { "" } else { "\nTry again in a moment." };
            format!("{daemon} is running but refused to answer: {why}{again}")
        }
        CallError::NoAnswer(_) => format!("{said}\nThis does not say that Guard is not running. Try again in a moment."),
        CallError::Unreadable(_) => format!("{said}\nGuard is running. If it was just updated, this guard may be of another version."),
    }
}

/// The beginning of a sentence on why nothing is known of what is in force,
/// or none for a Guard that is not running, of which that much is known.
pub fn unknown(daemon: &str, e: &CallError) -> Option<String> {
    match e {
        CallError::NotRunning(_) => None,
        CallError::Refused(why) => Some(format!("Guard is running but refused to answer ({why})")),
        CallError::NoAnswer(_) => Some(format!("Guard gave no answer this time ({})", e.to_string().replacen("guardd", daemon, 1))),
        CallError::Unreadable(m) => Some(format!("Guard answered in a form this guard cannot read ({m})")),
    }
}

/// What a command that lists blocks says of the `n` that did not fit in the
/// reply.
pub fn left_out_line(n: u64) -> Option<String> {
    let (blocks, are) = if n == 1 { ("block", "is") } else { ("blocks", "are") };
    (n > 0).then(|| format!("{n} older {blocks} {are} left out: Guard's answer holds only so much at once, and it gives the newest first."))
}

/// The blocks of an answer to `blocks`, and the latest one's seq of every
/// account, with what `say` is to be told of any left out.
pub fn blocks_from(answered: Result<Reply, CallError>, mut say: impl FnMut(&str)) -> Result<(Vec<Block>, u64), String> {
    match answered.map_err(|e| e.to_string())? {
        Reply::Blocks { blocks, total, left_out } => {
            if let Some(line) = left_out_line(left_out) {
                say(&line);
            }
            Ok((blocks, total))
        }
        other => Err(format!("guardd answered with {other:?}")),
    }
}

/// What a row says that only `guardd` could have filled.
const NOT_KNOWN: &str = "Not known: Guard gave no answer";

/// `v`, drawn with no status, made to say what `e` leaves known: as it is for
/// a Guard that is not running, and otherwise that nothing `guardd` alone
/// could say is known, never that it is off.
pub fn mark_unknown(v: &mut View, daemon: &str, e: &CallError) {
    let Some(why) = unknown(daemon, e) else { return };
    let of_a_stopped_guard = |text: &str| text == "Off" || ["not running", "not answering"].iter().any(|w| text.contains(w));
    v.running = true;
    v.headline = format!("{why}, so whether anything below is enforced now is not known.");
    for r in &mut v.rows {
        for (state, text) in [(&mut r.read_state, &mut r.read), (&mut r.use_state, &mut r.used)] {
            if *state == State::Off && of_a_stopped_guard(text) {
                *state = State::Unknown;
                *text = NOT_KNOWN.to_owned();
            }
        }
    }
    for a in v.agents.iter_mut().filter(|a| of_a_stopped_guard(&a.text)) {
        a.text = "not known: Guard gave no answer".to_owned();
    }
    for h in v.health.iter_mut().filter(|h| of_a_stopped_guard(&h.text)) {
        h.text = if h.name == "Guard running" { format!("{why}.") } else { format!("{NOT_KNOWN}.") };
    }
    v.listening = format!("{NOT_KNOWN}. guard exposure lists what it can.");
}

/// What `guard coverage` prints of `v`, drawn with no status where
/// `unanswered` says why there is none, and what it says on standard error.
pub fn coverage_printed(mut v: View, daemon: &str, unanswered: Option<&CallError>, json: bool) -> Result<(String, Option<String>), serde_json::Error> {
    if let Some(e) = unanswered {
        mark_unknown(&mut v, daemon, e);
    }
    if !json {
        return Ok((coverage::text(&v), None));
    }
    // The app takes a view with no counts as none read, and shows this.
    let said = unanswered.filter(|e| !matches!(e, CallError::NotRunning(_))).map(|e| status_words(daemon, e));
    Ok((coverage_json(&v, unanswered)? + "\n", said))
}

/// The view as `guard coverage --json` gives it. Where `e` left nothing
/// known, no count is given, since a nought would read as nothing enforced,
/// and whether Guard runs is given only where it answered.
pub fn coverage_json(v: &View, e: Option<&CallError>) -> Result<String, serde_json::Error> {
    let Some(e) = e.filter(|e| !matches!(e, CallError::NotRunning(_))) else {
        return serde_json::to_string(v);
    };
    let mut json = serde_json::to_value(v)?;
    if let Some(o) = json.as_object_mut() {
        o.insert("counts".into(), serde_json::Value::Null);
        if matches!(e, CallError::NoAnswer(_)) {
            o.insert("running".into(), serde_json::Value::Null);
        }
    }
    serde_json::to_string(&json)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::channel::{Way, call_at};
    use crate::coverage::{self, Hook, Inputs};
    use crate::exposure::{self, GuardState};
    use control::protocol::{NOT_PLACED, Op, Reply, Request, reply_line};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    /// A socket of the test's own, with its folder removed when dropped.
    pub(crate) struct Socket(pub(crate) PathBuf);

    impl Socket {
        pub(crate) fn new(name: &str) -> Socket {
            static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("guard-answer-{name}-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Socket(dir.join("s.sock"))
        }
    }

    impl Drop for Socket {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
        }
    }

    /// What `req` comes to at a daemon that reads it and sends `bytes`, or
    /// with none holds the connection and says nothing; asked over a real
    /// socket, the way every command asks.
    pub(crate) fn asked(name: &str, req: &Request, bytes: Option<Vec<u8>>) -> Result<Reply, CallError> {
        let s = Socket::new(name);
        let listener = UnixListener::bind(&s.0).unwrap();
        let (done, ended) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap()).read_line(&mut line).unwrap();
            match bytes {
                Some(b) => stream.write_all(&b).unwrap(),
                None => drop(ended.recv()),
            }
        });
        let got = call_at(Way::Socket, &s.0, req, Duration::from_millis(400));
        drop(done);
        server.join().unwrap();
        got
    }

    const FULL: &str = "too many clients of this account (4)";

    pub(crate) fn refusal() -> Vec<u8> {
        reply_line(Reply::Error { error: FULL.into() }).into_bytes()
    }

    /// Each way of getting no status, as a real socket gives it: refused,
    /// silent, closed unanswered, and answered in another form.
    fn unanswered() -> Vec<(&'static str, CallError)> {
        let req = Request::new(Op::Status);
        [("refused", Some(refusal())), ("silent", None), ("closed", Some(Vec::new())), ("garbled", Some(b"{\"v\":9}\n".to_vec()))]
            .into_iter()
            .map(|(name, bytes)| (name, asked(name, &req, bytes).expect_err(name)))
            .collect()
    }

    pub(crate) fn missing() -> CallError {
        call_at(Way::Socket, &Socket::new("missing").0, &Request::new(Op::Status), Duration::from_millis(400)).expect_err("nothing listens")
    }

    #[test]
    fn each_way_of_getting_no_answer_is_told_apart_over_a_real_socket() {
        let got = unanswered();
        assert!(matches!(&got[0].1, CallError::Refused(e) if e == FULL), "{:?}", got[0]);
        assert!(matches!(&got[1].1, CallError::NoAnswer(e) if e == "reading guardd's reply: none came in time"), "{:?}", got[1]);
        assert!(matches!(&got[2].1, CallError::NoAnswer(e) if e == "guardd closed the connection"), "{:?}", got[2]);
        assert!(matches!(&got[3].1, CallError::Unreadable(e) if e.starts_with("not a reply: ")), "{:?}", got[3]);
        assert!(matches!(missing(), CallError::NotRunning(e) if e.starts_with("guardd is not answering on /")));
    }

    /// The first line begins as the menu bar app reads it
    /// (`serviceError` in `app/Sources/Service.swift`).
    #[test]
    fn status_says_which_and_only_a_missing_daemon_is_not_running() {
        let first = |e: &CallError| status_words("guardd", e).lines().next().unwrap().to_owned();
        let begins = ["guardd is running but refused to answer: too many clients of this account (4)", "reading guardd's reply: ", "guardd closed the connection", "not a reply: "];
        for ((name, e), want) in unanswered().iter().zip(begins) {
            assert!(first(e).starts_with(want), "{name}: {}", first(e));
            assert!(!status_words("guardd", e).contains("Guard is not running:"), "{name}");
            assert!(!first(e).ends_with('.'), "the app ends it: {}", first(e));
        }
        assert!(first(&missing()).starts_with("Guard is not running: guardd is not answering on /"), "{}", first(&missing()));
        let on_linux = status_words("guardd-linux", &missing());
        assert!(on_linux.starts_with("Guard is not running: guardd-linux is not answering on /"), "{on_linux}");
        // An answer that says to run the command again is not told to try again too.
        let unplaced = asked("unplaced", &Request::new(Op::Status), Some(reply_line(Reply::Error { error: NOT_PLACED.into() }).into_bytes())).unwrap_err();
        assert_eq!(status_words("guardd-linux", &unplaced), format!("guardd-linux is running but refused to answer: {NOT_PLACED}"));
    }

    /// Every command that asks for something else says a refusal as one, in
    /// the words the app sorts it by.
    #[test]
    fn a_refusal_of_any_request_is_said_as_one() {
        for (name, req) in [("blocks", Request::new(Op::Blocks)), ("phrase", Request::new(Op::Phrase)), ("tripwire", Request::new(Op::Tripwire)), ("exposure", Request::new(Op::Exposure)), ("resume", Request::resume("800.1"))] {
            let e = asked(name, &req, Some(refusal())).unwrap_err();
            assert_eq!(e.to_string(), format!("guardd refused the request: {FULL}"), "{name}");
        }
    }

    /// The count a daemon leaves out reaches the command, and is said.
    #[test]
    fn blocks_left_out_of_a_reply_are_said() {
        let sent = |left_out| Some(reply_line(Reply::Blocks { blocks: Vec::new(), total: 9, left_out }).into_bytes());
        let said = |left_out| {
            let mut lines = Vec::new();
            let got = blocks_from(asked("left-out", &Request::new(Op::Blocks), sent(left_out)), |l| lines.push(l.to_owned()));
            assert_eq!(got, Ok((Vec::new(), 9)));
            lines
        };
        assert_eq!(said(0), Vec::<String>::new());
        assert!(matches!(&said(1)[..], [l] if l.starts_with("1 older block is left out: ")));
        assert!(matches!(&said(7)[..], [l] if l.starts_with("7 older blocks are left out: ")));
        let refused = blocks_from(asked("blocks-refused", &Request::new(Op::Blocks), Some(refusal())), |l| panic!("{l}"));
        assert_eq!(refused, Err(format!("guardd refused the request: {FULL}")));
    }

    fn mac_view() -> View {
        coverage::view(&Inputs {
            status: None,
            now_unix: 1_000,
            path_dirs: Vec::new(),
            sig: &|_: &Path| None,
            unrecognised: Vec::new(),
            claude_versions: Vec::new(),
            claude_hook: Hook::Installed,
            codex_hook: Hook::Installed,
            macos: None,
            last_self_test: None,
            ssh_agent: false,
            filter: None,
        })
    }

    fn linux_view() -> View {
        crate::linux::coverage_view(None, None, None, Hook::Installed, Hook::Installed)
    }

    fn stopped(text: &str) -> bool {
        let t = text.to_lowercase();
        ["not running", "not answering", "nothing below is enforced", "nothing refuses"].iter().any(|w| t.contains(w))
    }

    #[test]
    fn coverage_says_nothing_is_known_and_never_that_guard_is_off() {
        for (name, e) in unanswered() {
            for (system, draw) in [("mac", mac_view as fn() -> View), ("linux", linux_view)] {
                let mut v = draw();
                assert!(stopped(&coverage::text(&v)), "drawn with no status, it says so");
                let (text, none) = coverage_printed(draw(), "guardd", Some(&e), false).unwrap();
                let (json, said) = coverage_printed(draw(), "guardd", Some(&e), true).unwrap();
                assert_eq!((none, said), (None, Some(status_words("guardd", &e))), "{system}, {name}");
                mark_unknown(&mut v, "guardd", &e);
                assert!(!stopped(&text) && !stopped(&json), "{system}, {name}: {text}\n{json}");
                assert!(v.headline.starts_with("Guard ") && v.headline.ends_with("is not known."), "{}", v.headline);
                assert!(v.rows.iter().all(|r| r.read != "Off" && r.used != "Off"), "{system}, {name}");
                assert!(v.rows[0].read_state == State::Unknown && v.rows[0].read == NOT_KNOWN, "{:?}", v.rows[0]);
                let json: serde_json::Value = serde_json::from_str(&json).unwrap();
                assert!(json["counts"].is_null(), "no count is not a count of none");
                assert_eq!(json["running"], if matches!(e, CallError::NoAnswer(_)) { serde_json::Value::Null } else { true.into() }, "{name}");
            }
            let mut v = mac_view();
            mark_unknown(&mut v, "guardd", &e);
            let running = &v.health[0];
            assert!(running.name == "Guard running" && !running.ok && running.text.starts_with("Guard "), "{running:?}");
        }
        // A Guard that is not running is drawn as it is.
        let (v, e) = (mac_view(), missing());
        assert_eq!(coverage_printed(mac_view(), "guardd", Some(&e), true).unwrap(), (serde_json::to_string(&v).unwrap() + "\n", None));
        assert_eq!(coverage_printed(mac_view(), "guardd", Some(&e), false).unwrap(), (coverage::text(&v), None));
    }

    /// The account's own listing, given for want of `guardd`'s, says why.
    #[test]
    fn a_listing_made_here_says_why_guardd_gave_none() {
        use crate::network::listing_from;
        use control::protocol::Listing;
        let made = |whose: &str| Listing { listed_unix: 1, took_ms: 1, whose: whose.into(), whole: true, processes: 1, listeners: Vec::new(), hidden: 0, notes: Vec::new() };
        let req = Request::new(Op::Exposure);
        let refused = || asked("listing", &req, Some(refusal()));
        let own = listing_from(refused(), || Some(made("own"))).unwrap();
        assert_eq!((own.whose.as_str(), &own.notes[..]), ("own", &[format!("Why guardd did not: guardd refused the request: {FULL}.")][..]));
        assert!(listing_from(refused(), || None).is_err_and(|e| e.starts_with("guardd refused the request: ") && e.ends_with("could not be listed")));
        let given = asked("listing-given", &req, Some(reply_line(Reply::Exposure(made("all"))).into_bytes()));
        assert_eq!(listing_from(given, || panic!("not needed")), Ok(made("all")));
    }

    #[test]
    fn exposure_says_nothing_is_known_and_marks_no_file_as_open() {
        let r = exposure::Report {
            files: vec![exposure::Found { path: "/Users/e2/.aws/credentials".into(), what: "AWS credentials".into(), bytes: 9, mode: 0o600, modified_unix: 0, protected: true, why_not: None }],
            ..exposure::Report::default()
        };
        for (name, e) in unanswered() {
            let v = exposure::view(&r, Path::new("/Users/e2"), GuardState::of(Err(&e), 0));
            let note = v.sections[0].note.clone().unwrap();
            assert!(!stopped(&exposure::text(&v)) && note.ends_with("so whether it refuses these reads right now is not known."), "{name}: {note}");
            assert_eq!(v.sections[0].lines[0].ok, None, "neither kept nor open");
            assert!(!stopped(&crate::writes::no_status("guardd", &e)), "{name}");
        }
        assert_eq!(GuardState::of(Err(&missing()), 0), GuardState::NotRunning);
        assert_eq!(crate::writes::no_status("guardd", &missing()), crate::writes::NOT_RUNNING);
    }
}
