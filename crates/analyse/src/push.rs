//! The push client: an alert, or a request that its session be paused,
//! sent to `guardd` on its own socket on this machine, bounded and never
//! in `watch`'s way.
//!
//! `watch` hands a request to `Pusher::offer`, which only queues it: at
//! most `QUEUE` wait, and one more is with the sender thread, which makes
//! one request at a time with a time limit on each. A request the full
//! queue cannot take is dropped and counted. A server that does not answer,
//! answers slowly or is not there costs `watch` nothing, and an alert is
//! always in the findings log first. Only a `told` or `hold` alert is
//! offered: a `shadow` alert never leaves the log. The only place a request
//! goes is `guardd`'s socket, a file on this machine; nothing here can
//! name a network address.
//!
//! The request is one JSON line of at most `MAX_REQUEST` bytes, the longest
//! `guardd` reads. The two shapes it takes are the control crate's own
//! (`control::alert`): `{"v":1,"op":"analyser","alert":{...}}` and
//! `{"v":1,"op":"analyser","hold":{...}}`. Any reply that is a JSON line
//! with no `error` in it counts as accepted.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::alert::{Alert, Evidence, State};
use crate::finding::Entry;

/// The longest request line `guardd` reads, newline included.
pub const MAX_REQUEST: usize = 4096;

/// How many requests wait for the sender.
pub const QUEUE: usize = 64;

/// The longest the sender waits to write a request or read its reply.
const IO_LIMIT: Duration = Duration::from_secs(2);

/// The longest a reply line may be.
const MAX_REPLY: u64 = 4096;

/// The request's protocol version.
const VERSION: u32 = 1;

/// What the sender thread did.
#[derive(Debug, Default)]
struct Counts {
    sent: AtomicU64,
    refused: AtomicU64,
    failed: AtomicU64,
    dropped: AtomicU64,
    too_large: AtomicU64,
}

/// What a pusher has done, as numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stats {
    /// Requests the server accepted.
    pub sent: u64,
    /// Requests the server refused.
    pub refused: u64,
    /// Requests that got no answer: no server, a broken connection, the time
    /// limit.
    pub failed: u64,
    /// Requests the full queue could not take.
    pub dropped: u64,
    /// Alerts that could not be made to fit one request.
    pub too_large: u64,
}

/// What a server said to a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    Accepted,
    Refused(String),
}

/// How a request line reaches a server. The real one is `Unix`; a test's is
/// a fake.
pub trait Transport: Send + 'static {
    /// Send one line, without its newline, and wait for the reply.
    fn send(&mut self, line: &str) -> Result<Reply, String>;
}

/// `guardd`'s socket.
pub struct Unix {
    path: PathBuf,
}

impl Unix {
    pub fn new(path: impl Into<PathBuf>) -> Unix {
        Unix { path: path.into() }
    }

    /// `guardd`'s own socket on this platform.
    pub fn guardd() -> Unix {
        Unix::new(control::paths::SOCKET)
    }
}

impl Transport for Unix {
    fn send(&mut self, line: &str) -> Result<Reply, String> {
        let mut s = UnixStream::connect(&self.path).map_err(|e| format!("cannot reach {}: {e}", self.path.display()))?;
        s.set_write_timeout(Some(IO_LIMIT)).and_then(|()| s.set_read_timeout(Some(IO_LIMIT))).map_err(|e| e.to_string())?;
        s.write_all(line.as_bytes()).and_then(|()| s.write_all(b"\n")).map_err(|e| e.to_string())?;
        let mut reply = String::new();
        BufReader::new(s.take(MAX_REPLY)).read_line(&mut reply).map_err(|e| e.to_string())?;
        parse_reply(&reply)
    }
}

/// What a reply line says: accepted if it is JSON with no `error` in it.
pub fn parse_reply(line: &str) -> Result<Reply, String> {
    let v: serde_json::Value = serde_json::from_str(line.trim()).map_err(|_| "the reply was not a JSON line".to_owned())?;
    match v.get("error") {
        None => Ok(Reply::Accepted),
        Some(e) => {
            let text = e.as_str().or_else(|| e.get("error").and_then(|t| t.as_str())).unwrap_or("an error");
            Ok(Reply::Refused(crate::summary::cut(text)))
        }
    }
}

#[derive(Serialize)]
struct Envelope<'a, T: Serialize> {
    v: u32,
    op: &'static str,
    #[serde(flatten)]
    body: &'a T,
}

#[derive(Serialize)]
struct AlertBody<'a> {
    alert: AlertWire<'a>,
}

#[derive(Serialize)]
struct HoldBody<'a> {
    hold: HoldWire<'a>,
}

/// An alert as the daemon is sent it: what it needs to offer the person and
/// to find the alert again in the findings log.
#[derive(Serialize)]
struct AlertWire<'a> {
    id: u64,
    ts: &'a str,
    run: &'a str,
    session: &'a str,
    kind: model::AgentKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    outer: Option<model::AgentKind>,
    uid: u32,
    detector: crate::attack::Detector,
    rule: &'a str,
    state: State,
    techniques: Vec<&'a str>,
    reason: &'a str,
    count: u64,
    threshold: u64,
    evidence: Vec<&'a Evidence>,
}

/// A request that the session of alert `alert_id` be paused, which the daemon
/// decides.
#[derive(Serialize)]
struct HoldWire<'a> {
    alert_id: u64,
    run: &'a str,
    session: &'a str,
    detector: crate::attack::Detector,
    evidence_seqs: Vec<u64>,
}

fn line<T: Serialize>(body: &T) -> Option<String> {
    let text = serde_json::to_string(&Envelope { v: VERSION, op: "analyser", body }).ok()?;
    (text.len() < MAX_REQUEST && !text.contains('\n')).then_some(text)
}

/// The request line for `a`, with as much of its evidence as fits: the
/// middle of the evidence is given up first. None if it does not fit even
/// with none.
pub fn alert_line(a: &Alert) -> Option<String> {
    let mut keep: Vec<&Evidence> = a.evidence.iter().collect();
    loop {
        let body = AlertBody {
            alert: AlertWire {
                id: a.id,
                ts: &a.ts,
                run: &a.run,
                session: &a.session,
                kind: a.kind,
                outer: a.outer,
                uid: a.uid,
                detector: a.detector,
                rule: a.rule,
                state: a.state,
                techniques: a.techniques.iter().take(control::alert::MAX_TECHNIQUES).map(|t| t.id).collect(),
                reason: &a.reason,
                count: a.facts.count,
                threshold: a.facts.threshold,
                evidence: keep.clone(),
            },
        };
        if let Some(text) = line(&body) {
            return Some(text);
        }
        if keep.is_empty() {
            return None;
        }
        keep.remove(keep.len() / 2);
    }
}

/// The request line that asks for `a`'s session to be paused.
pub fn hold_line(a: &Alert) -> Option<String> {
    line(&HoldBody { hold: HoldWire { alert_id: a.id, run: &a.run, session: &a.session, detector: a.detector, evidence_seqs: a.evidence.iter().map(|e| e.seq).collect() } })
}

/// The client: a queue and the thread that empties it.
pub struct Pusher {
    tx: Option<SyncSender<String>>,
    counts: Arc<Counts>,
    done: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Pusher {
    /// A pusher that sends through `transport`; `say` is given a refusal's
    /// words, once.
    pub fn new(mut transport: impl Transport, say: impl Fn(&str) + Send + 'static) -> Pusher {
        let (tx, rx) = mpsc::sync_channel::<String>(QUEUE);
        let counts = Arc::new(Counts::default());
        let done = Arc::new(AtomicBool::new(false));
        let (c, d) = (Arc::clone(&counts), Arc::clone(&done));
        let handle = thread::Builder::new()
            .name("analyse-push".into())
            .spawn(move || {
                let mut said = false;
                for request in rx {
                    match transport.send(&request) {
                        Ok(Reply::Accepted) => c.sent.fetch_add(1, Ordering::Relaxed),
                        Ok(Reply::Refused(why)) => {
                            if !std::mem::replace(&mut said, true) {
                                say(&format!("guardd refused a request: {why}"));
                            }
                            c.refused.fetch_add(1, Ordering::Relaxed)
                        }
                        Err(_) => c.failed.fetch_add(1, Ordering::Relaxed),
                    };
                }
                d.store(true, Ordering::SeqCst);
            })
            .expect("a thread can be started");
        Pusher { tx: Some(tx), counts, done, handle: Some(handle) }
    }

    /// A pusher to `guardd`'s own socket.
    pub fn to_guardd() -> Pusher {
        Pusher::new(Unix::guardd(), |why| model::stderr_line!("guard-analyse: {why}; the alert is in the findings log"))
    }

    fn queue(&self, text: String) -> bool {
        let Some(tx) = &self.tx else { return false };
        match tx.try_send(text) {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.counts.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Offer an alert, and for a `hold` one the request that its session be
    /// paused too. Never waits. A `shadow` or `off` alert is not offered:
    /// false, and nothing counted.
    pub fn offer(&self, a: &Alert) -> bool {
        if !a.state.delivered() {
            return false;
        }
        let Some(text) = alert_line(a) else {
            self.counts.too_large.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let queued = self.queue(text);
        if a.state == State::Hold {
            match hold_line(a) {
                Some(text) => {
                    self.queue(text);
                }
                None => {
                    self.counts.too_large.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        queued
    }

    pub fn stats(&self) -> Stats {
        let c = &self.counts;
        Stats {
            sent: c.sent.load(Ordering::Relaxed),
            refused: c.refused.load(Ordering::Relaxed),
            failed: c.failed.load(Ordering::Relaxed),
            dropped: c.dropped.load(Ordering::Relaxed),
            too_large: c.too_large.load(Ordering::Relaxed),
        }
    }

    /// Stop taking requests and give the sender up to `wait` to finish those
    /// queued; what it has not by then is left, and the thread with it.
    pub fn finish(mut self, wait: Duration) -> Stats {
        self.tx.take();
        let start = Instant::now();
        while !self.done.load(Ordering::SeqCst) && start.elapsed() < wait {
            thread::sleep(Duration::from_millis(5));
        }
        if self.done.load(Ordering::SeqCst)
            && let Some(h) = self.handle.take()
        {
            let _ = h.join();
        }
        self.stats()
    }
}

/// The findings writer's tap that offers each alert to `pusher` once the
/// writer has written it. A finding is not offered, nor is an alert whose
/// detector is `shadow` or `off`.
pub fn tap(pusher: Arc<Pusher>) -> dlog::Tap<Entry> {
    Box::new(move |entry| {
        if let Entry::Alert(a) = entry {
            pusher.offer(a);
        }
    })
}

/// Lines a test's fake transport saw.
#[cfg(test)]
type Seen = Arc<std::sync::Mutex<Vec<String>>>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert::{self, Facts};
    use crate::attack::Detector;
    use crate::detect::Hit;
    use crate::features::Ev;
    use crate::summary::Raised;
    use model::{AgentKind, EventKind};
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc::channel;

    fn raised(evidence: Vec<Ev>, d: Detector) -> Raised {
        Raised {
            run: "20261201T000000Z".into(),
            session: "950.1".into(),
            kind: AgentKind::ClaudeCode,
            outer: None,
            family: ("20261201T000000Z".into(), "950.1".into()),
            uid: 501,
            seq: 77,
            ts: "2026-12-01T10:00:00.000000Z".into(),
            hit: Hit { detector: d, arm: 0, count: 9, threshold: 6, kinds: 0b111111, techniques: 0, evidence },
        }
    }

    fn ev(seq: u64, what: &str) -> Ev {
        Ev { seq, ts: "2026-12-01T10:00:00.000000Z".into(), event: EventKind::AuthExec, what: what.into() }
    }

    fn alert(state: State, evidence: Vec<Ev>) -> Alert {
        alert::make(&raised(evidence, Detector::DiscoveryBurst), state, 42)
    }

    fn full_evidence(what: &str) -> Vec<Ev> {
        (0..8).map(|i| ev(i, &crate::summary::cut(what))).collect()
    }

    /// A transport that records every line and answers as told.
    struct Fake {
        lines: Seen,
        reply: Result<Reply, String>,
    }

    impl Transport for Fake {
        fn send(&mut self, line: &str) -> Result<Reply, String> {
            self.lines.lock().unwrap().push(line.to_owned());
            self.reply.clone()
        }
    }

    fn fake(reply: Result<Reply, String>) -> (Fake, Seen) {
        let lines: Seen = Arc::default();
        (Fake { lines: Arc::clone(&lines), reply }, lines)
    }

    fn wait_for(f: impl Fn() -> bool) {
        let start = Instant::now();
        while !f() && start.elapsed() < Duration::from_secs(10) {
            thread::sleep(Duration::from_millis(2));
        }
        assert!(f(), "gave up waiting");
    }

    #[test]
    fn a_told_alert_is_sent_whole_in_one_line_within_the_limit() {
        let (t, lines) = fake(Ok(Reply::Accepted));
        let p = Pusher::new(t, |_| {});
        let a = alert(State::Told, vec![ev(3, "/usr/bin/whoami"), ev(9, "/bin/ps")]);
        assert!(p.offer(&a));
        wait_for(|| p.stats().sent == 1);
        let got = lines.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        assert!(got[0].len() < MAX_REQUEST && !got[0].contains('\n'));
        let v: serde_json::Value = serde_json::from_str(&got[0]).unwrap();
        assert_eq!((v["v"].as_u64(), v["op"].as_str()), (Some(1), Some("analyser")));
        let w = &v["alert"];
        assert_eq!((w["id"].as_u64(), w["session"].as_str(), w["run"].as_str(), w["uid"].as_u64()), (Some(42), Some("950.1"), Some("20261201T000000Z"), Some(501)));
        assert_eq!((w["detector"].as_str(), w["rule"].as_str(), w["state"].as_str()), (Some("discovery_burst"), Some("R-040"), Some("told")));
        assert_eq!((w["count"].as_u64(), w["threshold"].as_u64()), (Some(9), Some(6)));
        assert_eq!(w["reason"].as_str(), Some(a.reason.as_str()));
        assert_eq!(w["evidence"].as_array().map(Vec::len), Some(2));
        assert_eq!(w["evidence"][0]["what"].as_str(), Some("/usr/bin/whoami"));
        let ids: Vec<&str> = a.techniques.iter().map(|t| t.id).collect();
        assert!(!ids.is_empty() && ids.iter().all(|s| s.starts_with('T')));
        assert_eq!(w["techniques"], serde_json::json!(ids));
    }

    #[test]
    fn an_alert_with_the_most_evidence_the_worst_names_can_make_still_fits() {
        let quotes = format!("\"{}\"", "\\\"".repeat(100));
        for what in [quotes, "\u{202e}".repeat(40), "é".repeat(80), "/Users/dev/".to_owned() + &"x".repeat(300)] {
            let mut raised = raised(full_evidence(&what), Detector::DiscoveryBurst);
            raised.run = crate::summary::cut(&"\"".repeat(200));
            raised.session = crate::summary::cut(&"\\".repeat(200));
            let a = alert::make(&raised, State::Told, u64::MAX);
            let text = alert_line(&a).expect("it fits with some evidence");
            assert!(text.len() < MAX_REQUEST, "{} bytes", text.len());
            let v: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(v["alert"]["session"].as_str(), Some(a.session.as_str()));
            assert!(!v["alert"]["evidence"].as_array().unwrap().is_empty());
        }
    }

    #[test]
    fn the_middle_of_the_evidence_goes_first_and_the_ends_stay() {
        let mut raised = raised(full_evidence(&"\"".repeat(150)), Detector::DiscoveryBurst);
        raised.run = crate::summary::cut(&"\"".repeat(200));
        raised.session = crate::summary::cut(&"\\".repeat(200));
        let a = alert::make(&raised, State::Told, 42);
        let text = alert_line(&a).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let seqs: Vec<u64> = v["alert"]["evidence"].as_array().unwrap().iter().map(|e| e["seq"].as_u64().unwrap()).collect();
        assert!(seqs.len() < 8, "{seqs:?}");
        assert_eq!((seqs.first(), seqs.last()), (Some(&0), Some(&7)));
        assert!(seqs.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn an_alert_that_cannot_fit_even_bare_is_counted_and_not_sent() {
        let (t, lines) = fake(Ok(Reply::Accepted));
        let p = Pusher::new(t, |_| {});
        let mut a = alert(State::Told, Vec::new());
        a.reason = "x".repeat(MAX_REQUEST);
        assert_eq!(alert_line(&a), None);
        assert!(!p.offer(&a));
        assert_eq!(p.stats().too_large, 1);
        thread::sleep(Duration::from_millis(50));
        assert!(lines.lock().unwrap().is_empty());
    }

    #[test]
    fn a_shadow_or_off_alert_is_never_offered() {
        let (t, lines) = fake(Ok(Reply::Accepted));
        let p = Pusher::new(t, |_| {});
        for s in [State::Shadow, State::Off] {
            assert!(!p.offer(&alert(s, vec![ev(1, "/bin/ps")])));
        }
        let stats = p.finish(Duration::from_secs(2));
        assert_eq!((stats.sent, stats.dropped, stats.failed, stats.too_large), (0, 0, 0, 0));
        assert!(lines.lock().unwrap().is_empty());
    }

    #[test]
    fn a_hold_alert_is_followed_by_the_request_that_its_session_be_paused() {
        let (t, lines) = fake(Ok(Reply::Accepted));
        let p = Pusher::new(t, |_| {});
        assert!(p.offer(&alert(State::Hold, vec![ev(3, "/bin/ps"), ev(9, "/usr/bin/whoami")])));
        wait_for(|| p.stats().sent == 2);
        let got = lines.lock().unwrap().clone();
        let first: serde_json::Value = serde_json::from_str(&got[0]).unwrap();
        let second: serde_json::Value = serde_json::from_str(&got[1]).unwrap();
        assert_eq!(first["alert"]["state"].as_str(), Some("hold"));
        let h = &second["hold"];
        assert_eq!((h["alert_id"].as_u64(), h["session"].as_str(), h["run"].as_str(), h["detector"].as_str()), (Some(42), Some("950.1"), Some("20261201T000000Z"), Some("discovery_burst")));
        assert_eq!(h["evidence_seqs"], serde_json::json!([3, 9]));
        assert!(second.get("alert").is_none() && got[1].len() < MAX_REQUEST);
    }

    #[test]
    fn a_told_alert_asks_for_no_hold() {
        let (t, lines) = fake(Ok(Reply::Accepted));
        let p = Pusher::new(t, |_| {});
        assert!(p.offer(&alert(State::Told, vec![ev(3, "/bin/ps")])));
        let stats = p.finish(Duration::from_secs(2));
        assert_eq!(stats.sent, 1);
        assert_eq!(lines.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_full_queue_drops_and_counts_and_never_waits() {
        struct Stuck(mpsc::Sender<()>, Arc<AtomicBool>);
        impl Transport for Stuck {
            fn send(&mut self, _: &str) -> Result<Reply, String> {
                let _ = self.0.send(());
                while !self.1.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(2));
                }
                Ok(Reply::Accepted)
            }
        }
        let (entered, was_entered) = channel();
        let release = Arc::new(AtomicBool::new(false));
        let p = Pusher::new(Stuck(entered, Arc::clone(&release)), |_| {});
        let a = alert(State::Told, vec![ev(1, "/bin/ps")]);
        assert!(p.offer(&a));
        was_entered.recv_timeout(Duration::from_secs(10)).unwrap();
        let start = Instant::now();
        let queued = (0..QUEUE + 10).filter(|_| p.offer(&a)).count();
        assert!(start.elapsed() < Duration::from_millis(500), "{:?}", start.elapsed());
        assert_eq!((queued, p.stats().dropped), (QUEUE, 10));
        release.store(true, Ordering::SeqCst);
        wait_for(|| p.stats().sent == 1 + QUEUE as u64);
    }

    #[test]
    fn a_refusal_is_counted_each_time_and_said_once() {
        let said: Seen = Arc::default();
        let (t, _) = fake(Ok(Reply::Refused("not allowed".into())));
        let s2 = Arc::clone(&said);
        let p = Pusher::new(t, move |w| s2.lock().unwrap().push(w.to_owned()));
        let a = alert(State::Told, vec![ev(1, "/bin/ps")]);
        for _ in 0..5 {
            assert!(p.offer(&a));
        }
        wait_for(|| p.stats().refused == 5);
        assert_eq!(said.lock().unwrap().len(), 1);
        assert_eq!(said.lock().unwrap()[0], "guardd refused a request: not allowed");
    }

    #[test]
    fn a_failure_is_counted_and_the_next_request_is_still_sent() {
        let (t, _) = fake(Err("cannot reach".into()));
        let p = Pusher::new(t, |_| {});
        let a = alert(State::Told, vec![ev(1, "/bin/ps")]);
        assert!(p.offer(&a) && p.offer(&a));
        wait_for(|| p.stats().failed == 2);
    }

    fn socket_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ap-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// One accepted connection: the line read, then `reply`, after `delay`.
    fn serve(path: &std::path::Path, reply: &'static str, delay: Duration) -> thread::JoinHandle<String> {
        let listener = UnixListener::bind(path).unwrap();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut got = String::new();
            BufReader::new(&s).read_line(&mut got).unwrap();
            thread::sleep(delay);
            let _ = s.write_all(reply.as_bytes());
            got
        })
    }

    #[test]
    fn an_alert_reaches_a_server_on_a_unix_socket_whole() {
        let d = socket_dir("whole");
        let sock = d.join("g.sock");
        let server = serve(&sock, "{\"begun\":null}\n", Duration::ZERO);
        let p = Pusher::new(Unix::new(&sock), |_| {});
        let a = alert(State::Told, full_evidence("/Users/dev/.aws/credentials"));
        assert!(p.offer(&a));
        let got = server.join().unwrap();
        let stats = p.finish(Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(got.trim_end_matches('\n'), alert_line(&a).unwrap());
        assert!(got.len() <= MAX_REQUEST);
        assert_eq!((stats.sent, stats.failed, stats.refused), (1, 0, 0));
    }

    #[test]
    fn a_server_that_answers_with_an_error_is_a_refusal() {
        let d = socket_dir("refuse");
        let sock = d.join("g.sock");
        let server = serve(&sock, "{\"error\":\"not now\"}\n", Duration::ZERO);
        let p = Pusher::new(Unix::new(&sock), |_| {});
        assert!(p.offer(&alert(State::Told, vec![ev(1, "/bin/ps")])));
        server.join().unwrap();
        let stats = p.finish(Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!((stats.sent, stats.refused), (0, 1));
    }

    /// Offers `a` a thousand times, ten times over, and requires that no
    /// offer waits on the server. Other work on the machine slows some of the
    /// parts, so the quickest is held to the cost of an offer that does not
    /// wait. The slowest is held to less than one wait of `IO_LIMIT`, which a
    /// single offer that did wait would take.
    fn offers_never_wait(p: &Pusher, a: &Alert) {
        let mut took: Vec<Duration> = (0..10)
            .map(|_| {
                let start = Instant::now();
                for _ in 0..1_000 {
                    p.offer(a);
                }
                start.elapsed()
            })
            .collect();
        took.sort();
        assert!(took[0] < Duration::from_millis(100) && took[9] < IO_LIMIT / 2, "{took:?}");
    }

    #[test]
    fn a_server_that_is_not_there_costs_the_follower_nothing() {
        let d = socket_dir("absent");
        let p = Pusher::new(Unix::new(d.join("none.sock")), |_| {});
        let a = alert(State::Told, vec![ev(1, "/bin/ps")]);
        offers_never_wait(&p, &a);
        // How many are dropped depends on how fast the sender fails; that each is counted does not.
        wait_for(|| p.stats().failed + p.stats().dropped == 10_000);
        let stats = p.finish(Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!((stats.failed + stats.dropped, stats.sent, stats.refused), (10_000, 0, 0), "{stats:?}");
    }

    #[test]
    fn a_server_that_never_answers_delays_the_follower_not_at_all() {
        let d = socket_dir("slow");
        let sock = d.join("g.sock");
        let server = serve(&sock, "{}\n", Duration::from_secs(3));
        let p = Pusher::new(Unix::new(&sock), |_| {});
        let a = alert(State::Told, vec![ev(1, "/bin/ps")]);
        offers_never_wait(&p, &a);
        let stats = p.finish(Duration::from_millis(50));
        assert!(stats.dropped > 4_000, "{stats:?}");
        let _ = server.join();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_reply_is_read_for_an_error_and_nothing_else() {
        assert_eq!(parse_reply("{\"begun\":null}\n"), Ok(Reply::Accepted));
        assert_eq!(parse_reply("\"heartbeat\"\n"), Ok(Reply::Accepted));
        assert_eq!(parse_reply("{\"error\":\"no\"}"), Ok(Reply::Refused("no".into())));
        assert_eq!(parse_reply("{\"error\":{\"error\":\"nested\"}}"), Ok(Reply::Refused("nested".into())));
        assert_eq!(parse_reply("{\"error\":3}"), Ok(Reply::Refused("an error".into())));
        assert!(parse_reply("").is_err() && parse_reply("not json").is_err());
        let hostile = format!("{{\"error\":\"{}\\u202e\\n\"}}", "e".repeat(5000));
        let Ok(Reply::Refused(why)) = parse_reply(&hostile) else { panic!("{hostile}") };
        assert!(why.len() <= crate::summary::PATH_BYTES && !why.chars().any(crate::summary::unseen));
    }

    #[test]
    fn the_facts_the_wire_carries_are_the_alerts_own() {
        let a = alert(State::Told, vec![ev(1, "/bin/ps")]);
        let Facts { count, threshold, .. } = a.facts;
        let v: serde_json::Value = serde_json::from_str(&alert_line(&a).unwrap()).unwrap();
        assert_eq!((v["alert"]["count"].as_u64(), v["alert"]["threshold"].as_u64()), (Some(count), Some(threshold)));
    }

    #[test]
    fn the_limits_are_the_ones_chosen_and_the_only_place_a_request_goes_is_guardds_socket() {
        assert_eq!((MAX_REQUEST, QUEUE), (control::protocol::MAX_REQUEST, 64));
        assert_eq!(Unix::guardd().path, PathBuf::from(control::paths::SOCKET));
    }

    #[test]
    fn a_line_of_exactly_the_most_a_request_may_be_fits_and_one_more_byte_does_not() {
        let mut a = alert(State::Told, Vec::new());
        a.reason = String::new();
        let base = alert_line(&a).unwrap().len();
        a.reason = "x".repeat(MAX_REQUEST - 1 - base);
        assert_eq!(alert_line(&a).map(|l| l.len()), Some(MAX_REQUEST - 1));
        a.reason.push('x');
        assert_eq!(alert_line(&a), None);
    }

    #[test]
    fn a_server_that_never_answers_is_given_up_on_after_the_limit() {
        let d = socket_dir("silent");
        let sock = d.join("g.sock");
        let server = serve(&sock, "{}\n", Duration::from_secs(30));
        let p = Pusher::new(Unix::new(&sock), |_| {});
        let start = Instant::now();
        assert!(p.offer(&alert(State::Told, vec![ev(1, "/bin/ps")])));
        wait_for(|| p.stats().failed == 1);
        let took = start.elapsed();
        assert!(took >= IO_LIMIT - Duration::from_millis(200) && took < IO_LIMIT + Duration::from_secs(5), "{took:?}");
        drop(server);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_tap_offers_a_told_alert_once_it_is_written_and_nothing_else() {
        let d = socket_dir("tap");
        let path = d.join("findings.jsonl");
        let (t, lines) = fake(Ok(Reply::Accepted));
        let pusher = Arc::new(Pusher::new(t, |_| {}));
        let w = dlog::Writer::<Entry>::spawn_tapped(&path, 16, None, 0o600, Some(tap(Arc::clone(&pusher)))).unwrap();
        let finding: crate::finding::Finding = serde_json::from_str(include_str!("finding.example.json")).unwrap();
        for entry in [
            Entry::Alert(alert(State::Shadow, vec![ev(1, "/bin/ps")])),
            Entry::Finding(finding),
            Entry::Alert(alert(State::Off, vec![ev(2, "/bin/ps")])),
            Entry::Alert(alert(State::Told, vec![ev(3, "/bin/ps")])),
        ] {
            assert!(w.log(entry));
        }
        w.finish().unwrap();
        wait_for(|| pusher.stats().sent == 1);
        let written = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(written.lines().count(), 4, "every entry is in the log");
        let got = lines.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        assert!(got[0].contains("\"state\":\"told\"") && got[0].contains("\"seq\":3"), "{}", got[0]);
        assert!(written.contains("\"seq\":3"), "the line the daemon is told of is in the log");
    }

    /// What this client sends is what the control crate reads: every
    /// detector's alert and hold request, as `guardd` parses them, and the
    /// two sides' caps and lists the same.
    mod daemon_reads {
        use super::*;
        use control::alert::{self as wire, AlertState};
        use control::protocol::{Op, Request};

        #[test]
        fn every_detectors_alert_and_hold_request_is_taken_by_the_control_crate_whole() {
            for d in Detector::ALL {
                for (state, hold) in [(State::Told, false), (State::Hold, true)] {
                    let a = alert::make(&raised(vec![ev(3, "/usr/bin/whoami"), ev(9, "/bin/ps")], d), state, 42);
                    let line = alert_line(&a).expect("it fits");
                    let r = Request::parse(&line).unwrap_or_else(|e| panic!("{d:?}: {e}: {line}"));
                    let got = r.alert.as_ref().expect("an alert");
                    assert_eq!((r.op, r.hold.is_none()), (Op::Analyser, true));
                    assert_eq!((got.id, got.detector.as_str(), got.rule.as_str(), got.uid, got.session.as_str()), (42, d.id(), alert::RULE, 501, "950.1"));
                    assert_eq!((got.count, got.threshold, got.reason.as_str()), (9, 6, a.reason.as_str()));
                    assert_eq!(got.state, if hold { AlertState::Hold } else { AlertState::Told });
                    assert_eq!(got.techniques, a.techniques.iter().map(|t| t.id.to_owned()).collect::<Vec<_>>());
                    assert_eq!(got.seqs(), vec![3, 9]);
                    if hold {
                        let h = Request::parse(&hold_line(&a).expect("it fits")).expect("a hold request");
                        let h = h.hold.expect("a hold");
                        assert_eq!((h.alert_id, h.run.as_str(), h.session.as_str(), h.detector.as_str(), h.evidence_seqs), (42, "20261201T000000Z", "950.1", d.id(), vec![3, 9]));
                    }
                }
            }
        }

        #[test]
        fn an_alert_the_worst_names_force_down_to_some_evidence_is_still_taken() {
            for what in ["\"".repeat(150), "\\".repeat(150), "é".repeat(80), "\u{202e}".repeat(40)] {
                let mut raised = raised(full_evidence(&what), Detector::DiscoveryBurst);
                raised.session = "\\".repeat(150);
                let a = alert::make(&raised, State::Told, u64::MAX);
                let line = alert_line(&a).unwrap();
                let r = Request::parse(&line);
                assert!(r.is_ok(), "{what:?}: {r:?}");
            }
        }

        /// A session name cut for length ends in `…`, which no session's
        /// name does, so the daemon refuses it rather than name a session
        /// that is not one.
        #[test]
        fn a_session_name_the_analyser_had_to_cut_is_refused() {
            let mut raised = raised(vec![ev(3, "/bin/ps")], Detector::DiscoveryBurst);
            raised.session = "s".repeat(300);
            let a = alert::make(&raised, State::Told, 42);
            assert!(a.session.ends_with('…'));
            let line = alert_line(&a).unwrap();
            assert!(Request::parse(&line).is_err());
        }

        /// The daemon takes six techniques at most, and an alert may name
        /// twelve: the line carries the first six and the log all of them.
        #[test]
        fn an_alert_that_names_more_techniques_than_the_daemon_takes_is_sent_with_the_first_of_them() {
            let d = Detector::DiscoveryBurst;
            let mut raised = raised(vec![ev(3, "/usr/bin/whoami")], d);
            raised.hit.techniques = d.technique_bits(&d.techniques().iter().take(12).map(|t| t.id).collect::<Vec<_>>());
            let a = alert::make(&raised, State::Told, 42);
            assert_eq!(a.techniques.len(), 12);
            let line = alert_line(&a).expect("it fits");
            let got = Request::parse(&line).unwrap_or_else(|e| panic!("{e}: {line}"));
            let sent = got.alert.expect("an alert").techniques;
            assert_eq!(sent, a.techniques.iter().take(wire::MAX_TECHNIQUES).map(|t| t.id.to_owned()).collect::<Vec<_>>());
            assert_eq!(sent.len(), 6);
        }

        /// With twelve techniques named and the longest evidence, the line
        /// that is sent is the six first and as much evidence as fits, and the
        /// whole alert the log keeps is the size it is.
        #[test]
        fn an_alert_with_twelve_techniques_named_and_the_longest_evidence_fits_the_line_the_daemon_reads() {
            let d = Detector::DiscoveryBurst;
            let long = crate::summary::cut(&format!("/home/dev/.mozilla/firefox/{}", "p".repeat(200)));
            let mut raised = raised(full_evidence(&long), d);
            raised.hit.techniques = d.technique_bits(&d.techniques().iter().take(12).map(|t| t.id).collect::<Vec<_>>());
            raised.hit.kinds = crate::tools::Discovery::ALL.iter().fold(0, |acc, k| acc | k.bit());
            let a = alert::make(&raised, State::Told, u64::MAX);
            let logged = serde_json::to_string(&a).unwrap();
            let line = alert_line(&a).expect("it fits with some evidence");
            let sent = Request::parse(&line).expect("the daemon reads it").alert.expect("an alert");
            eprintln!("the findings log line: {} bytes; the request: {} bytes with {} of 8 records of evidence", logged.len(), line.len(), sent.evidence.len());
            assert!(line.len() < MAX_REQUEST);
            assert_eq!((a.techniques.len(), sent.techniques.len()), (12, 6));
            assert!(a.reason.len() <= alert::REASON_BYTES);
            assert!(sent.evidence.len() >= 4, "{} records", sent.evidence.len());
        }

        #[test]
        fn the_two_sides_agree_on_the_detectors_the_caps_and_what_shows() {
            let ids: Vec<&str> = Detector::ALL.iter().map(|d| d.id()).collect();
            assert_eq!(ids, wire::DETECTORS.to_vec());
            assert_eq!((alert::RULE, alert::REASON_BYTES, crate::summary::PATH_BYTES, MAX_REQUEST), (wire::ALERT_RULE, wire::MAX_REASON, wire::MAX_WHAT, control::protocol::MAX_REQUEST));
            assert_eq!(alert::SCHEMA, 2);
            for c in (0..=0x10_ffffu32).filter_map(char::from_u32) {
                assert_eq!(wire::shows(c), !crate::summary::unseen(c), "{:?}", c);
            }
            for d in Detector::ALL {
                for t in d.techniques() {
                    assert!(wire::is_technique(t.id), "{}", t.id);
                }
            }
        }
    }
}
