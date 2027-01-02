//! `corpus latency`: how long `guardd` took to answer AUTH messages, from
//! each decision record's `latency_us`, the time from the client's handler
//! taking the message to the answer being sent (`take` and the `reply_`
//! functions in `crates/es-client/src/es.rs`). Count, p50, p90, p99, p99.9
//! and the maximum, over every AUTH record, by event and by outcome.
//!
//! Only what the log holds is measured. A message the watchdog answered
//! writes no record, and some events are answered and never logged at any
//! level, an open outside an agent session that no rule concerns among them
//! (`logs_open` and its kin in `crates/es-client/src/record.rs`).
//!
//! A log may be plain JSON lines or gzip-compressed, told apart by its first
//! two bytes. The workspace has no decompression crate, so gzip goes through
//! the system's `gunzip`, which macOS and Linux ship, as the replay tests do.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Seek, SeekFrom};
use std::path::Path;
use std::process::{Command, Stdio};

use dlog::ReadReport;
use model::{Answer, EventKind, Record, Verdict};

/// gzip's magic number, the first two bytes of every gzip file.
const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

/// Read a decision log, plain or gzip-compressed, as `dlog::read` does: good
/// records kept, bad lines reported.
pub fn read(path: &Path) -> io::Result<ReadReport> {
    let mut input = BufReader::new(File::open(path)?);
    if !input.fill_buf()?.starts_with(&GZIP_MAGIC) {
        return dlog::read_from(input);
    }
    let mut file = input.into_inner();
    file.seek(SeekFrom::Start(0))?;
    let mut child = Command::new("gunzip")
        .arg("-c")
        .stdin(Stdio::from(file))
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| io::Error::other(format!("cannot run gunzip: {e}")))?;
    let out = child.stdout.take().ok_or_else(|| io::Error::other("gunzip gave no output"))?;
    // The reader is dropped before the wait, so a gunzip still writing gets
    // a broken pipe rather than blocking.
    let report = dlog::read_from(BufReader::new(out));
    let status = child.wait()?;
    let report = report?;
    if !status.success() {
        return Err(io::Error::other(format!("gunzip failed ({status})")));
    }
    Ok(report)
}

/// The AUTH event a record is of, by its short name: `open` for
/// `auth_open`. None for a NOTIFY event, which has no answer to wait for.
pub fn event_name(e: EventKind) -> Option<&'static str> {
    Some(match e {
        EventKind::AuthExec => "exec",
        EventKind::AuthOpen => "open",
        EventKind::AuthUipcConnect => "connect",
        EventKind::AuthLink => "link",
        EventKind::AuthRename => "rename",
        EventKind::AuthClone => "clone",
        EventKind::AuthExchangedata => "exchangedata",
        EventKind::AuthUnlink => "unlink",
        EventKind::AuthCreate => "create",
        EventKind::AuthTruncate => "truncate",
        EventKind::AuthSetmode => "setmode",
        EventKind::AuthSetowner => "setowner",
        EventKind::AuthSetflags => "setflags",
        EventKind::AuthSetextattr => "setextattr",
        EventKind::AuthDeleteextattr => "deleteextattr",
        EventKind::AuthSetacl => "setacl",
        EventKind::AuthSetattrlist => "setattrlist",
        EventKind::AuthCopyfile => "copyfile",
        EventKind::AuthSignal => "signal",
        EventKind::AuthProcSuspendResume => "proc_suspend_resume",
        EventKind::AuthGetTask => "get_task",
        EventKind::AuthMount => "mount",
        EventKind::AuthRemount => "remount",
        EventKind::AuthUipcBind => "bind",
        EventKind::AuthModuleRequest => "module_request",
        EventKind::NotifyExec
        | EventKind::NotifyFork
        | EventKind::NotifyOpensshLogin
        | EventKind::NotifyOpensshLogout
        | EventKind::NotifyRemoteLogin
        | EventKind::NotifyRemoteLogout
        | EventKind::NotifyTrace
        | EventKind::NotifyBulkChange
        | EventKind::NotifySent
        | EventKind::NotifyRemoteThreadCreate
        | EventKind::NotifyXpcConnect
        | EventKind::NotifyIokitOpen
        | EventKind::NotifyDeleteextattr
        | EventKind::NotifySignal
        | EventKind::NotifyBtmLaunchItemAdd
        | EventKind::NotifyBtmLaunchItemRemove
        | EventKind::NotifyGuardChange
        | EventKind::NotifySessionEnd
        | EventKind::NotifyWinFile
        | EventKind::NotifyWinRegistry
        | EventKind::NotifyWinPipe
        | EventKind::NotifyWinService
        | EventKind::NotifyWinHandle
        | EventKind::NotifyWinConnect
        | EventKind::AuthWinAccess => return None,
    })
}

/// What an AUTH message came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outcome {
    Allow,
    /// Allowed, and told to the developer: an agent session's event a rule
    /// let through with a `log` verdict and no guard, as `guard log` shows
    /// it (`Outcome::Told` in `crates/es-client/src/feed.rs`).
    Told,
    Deny,
    /// Observe mode: allowed, though policy would have denied it.
    WouldDeny,
}

impl Outcome {
    pub fn of(r: &Record) -> Outcome {
        match (r.sent, r.would) {
            (Answer::Deny, _) => Outcome::Deny,
            (Answer::Allow, Verdict::Deny) => Outcome::WouldDeny,
            (Answer::Allow, Verdict::Log) if r.agent.is_some() && r.rule.is_some() && r.guard.is_none() => {
                Outcome::Told
            }
            _ => Outcome::Allow,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Outcome::Allow => "allow",
            Outcome::Told => "told",
            Outcome::Deny => "deny",
            Outcome::WouldDeny => "would deny",
        }
    }
}

/// The nearest-rank percentile of `sorted`, ascending: the smallest value
/// with at least `per_mille` thousandths of all the values at or below it,
/// so always a value that was measured. None when there are no values.
pub fn percentile(sorted: &[u64], per_mille: u64) -> Option<u64> {
    let n = sorted.len() as u64;
    if n == 0 {
        return None;
    }
    let rank = (n * per_mille).div_ceil(1000).clamp(1, n);
    Some(sorted[(rank - 1) as usize])
}

/// One group's count, percentiles and maximum, in microseconds.
#[derive(Debug, PartialEq, Eq)]
pub struct Summary {
    pub count: usize,
    pub p50: u64,
    pub p90: u64,
    pub p99: u64,
    pub p999: u64,
    pub max: u64,
}

/// The summary of `values`, which it sorts. None when there are none.
pub fn summarise(values: &mut [u64]) -> Option<Summary> {
    values.sort_unstable();
    Some(Summary {
        count: values.len(),
        p50: percentile(values, 500)?,
        p90: percentile(values, 900)?,
        p99: percentile(values, 990)?,
        p999: percentile(values, 999)?,
        max: *values.last()?,
    })
}

/// The latencies of every AUTH record of one or more logs, grouped.
#[derive(Debug, Default)]
pub struct Latencies {
    /// Each log as named, and how many records it held.
    logs: Vec<(String, usize)>,
    all: Vec<u64>,
    by_event: BTreeMap<&'static str, Vec<u64>>,
    by_outcome: BTreeMap<Outcome, Vec<u64>>,
}

impl Latencies {
    /// Add one log's records, NOTIFY ones counted but not measured.
    pub fn add_log(&mut self, name: &str, records: &[Record]) {
        self.logs.push((name.to_owned(), records.len()));
        for r in records.iter().filter(|r| !r.beside_its_run()) {
            let Some(event) = event_name(r.event) else { continue };
            self.all.push(r.latency_us);
            self.by_event.entry(event).or_default().push(r.latency_us);
            self.by_outcome.entry(Outcome::of(r)).or_default().push(r.latency_us);
        }
    }

    /// The report: each log's record count, then a table of every AUTH
    /// record, each event (most records first) and each outcome. Allow,
    /// told and deny always have a row, so an outcome that never happened
    /// shows as 0; would deny has one only in a log from observe mode.
    pub fn render(mut self) -> String {
        let mut s = String::new();
        let mut records = 0;
        for (name, n) in &self.logs {
            let _ = writeln!(s, "{name}: {n} records");
            records += n;
        }
        let _ = writeln!(s, "{records} records, {} of them AUTH", self.all.len());
        let Some(all) = summarise(&mut self.all) else {
            let _ = writeln!(s, "No AUTH record, so no latency to report.");
            return s;
        };
        let _ = writeln!(
            s,
            "Latency in microseconds, from guardd's handler taking an AUTH message to its answer.\n"
        );
        let _ = writeln!(s, "{:<22}{:>9}{:>9}{:>9}{:>9}{:>9}{:>9}", "", "count", "p50", "p90", "p99", "p99.9", "max");
        row(&mut s, "all AUTH", &all);
        let mut events: Vec<(&str, Summary)> =
            self.by_event.iter_mut().filter_map(|(e, v)| Some((*e, summarise(v)?))).collect();
        events.sort_by(|a, b| b.1.count.cmp(&a.1.count).then(a.0.cmp(b.0)));
        let _ = writeln!(s, "by event");
        for (event, sum) in &events {
            row(&mut s, &format!("  {event}"), sum);
        }
        let _ = writeln!(s, "by outcome");
        for outcome in [Outcome::Allow, Outcome::Told, Outcome::Deny, Outcome::WouldDeny] {
            let label = format!("  {}", outcome.name());
            match self.by_outcome.get_mut(&outcome).and_then(|v| summarise(v)) {
                Some(sum) => row(&mut s, &label, &sum),
                None if outcome != Outcome::WouldDeny => {
                    let _ = writeln!(s, "{label:<22}{:>9}{:>9}{:>9}{:>9}{:>9}{:>9}", 0, "-", "-", "-", "-", "-");
                }
                None => {}
            }
        }
        s
    }
}

fn row(s: &mut String, label: &str, sum: &Summary) {
    let _ = writeln!(
        s,
        "{label:<22}{:>9}{:>9}{:>9}{:>9}{:>9}{:>9}",
        sum.count, sum.p50, sum.p90, sum.p99, sum.p999, sum.max
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn rec(seq: u64, event: EventKind, sent: Answer, would: Verdict, latency_us: u64) -> Record {
        let p = ProcessInfo {
            pid: 1,
            token: ProcessToken::for_test(1, 1),
            path: "/bin/sh".into(),
            signing_id: None,
            team_id: None,
            code: None,
        };
        Record {
            late: false,
            mach_time: None,
            project: None,
            claimed_package: None,
            wrote: false,
            trunc: false,
            schema: SCHEMA,
            ts: "2026-11-20T22:17:11.649784Z".into(),
            run: "rc".into(),
            seq,
            mode: Mode::Enforce,
            event,
            msg_version: 10,
            actor: p.clone(),
            target: Target::Process(p),
            parent_token: None,
            responsible_token: None,
            agent: None,
            marker: None,
            would,
            sent,
            cache: false,
            credential_env: Vec::new(),
            tripwire: Vec::new(),
            npm_lifecycle_event: None,
            build_env: None,
            args: Vec::new(),
            rule: None,
            guard: None,
            latency_us,
            case: None,
            canary: None,
        }
    }

    fn tag() -> AgentTag {
        AgentTag { kind: AgentKind::ClaudeCode, session: "1.2".into(), root_token: ProcessToken::for_test(1, 2), outer: None }
    }

    fn temp_path(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("corpus-latency-{name}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn percentiles_are_nearest_rank_and_always_a_measured_value() {
        assert_eq!(percentile(&[], 500), None);
        assert_eq!(summarise(&mut []), None);
        assert_eq!([500, 900, 990, 999, 1000].map(|p| percentile(&[7], p)), [Some(7); 5]);
        let ten: Vec<u64> = (1..=10).collect();
        assert_eq!([500, 900, 990, 999].map(|p| percentile(&ten, p)), [Some(5), Some(9), Some(10), Some(10)]);
        let thousand: Vec<u64> = (1..=1000).collect();
        assert_eq!([500, 900, 990, 999].map(|p| percentile(&thousand, p)), [Some(500), Some(900), Some(990), Some(999)]);
        // 2001 values: the 99.9th percentile's rank is 1999 (1998.999 rounded up).
        let many: Vec<u64> = (1..=2001).collect();
        assert_eq!(percentile(&many, 999), Some(1999));
        // Out of order, with repeats: summarise sorts first.
        let mut v = vec![40, 3, 3, 1000, 12, 3, 7, 40, 3, 9];
        assert_eq!(summarise(&mut v), Some(Summary { count: 10, p50: 7, p90: 40, p99: 1000, p999: 1000, max: 1000 }));
    }

    /// R-103's record of what a command does copies the time of the run's own,
    /// which alone is measured; a named program's own record on Linux is one.
    #[test]
    fn a_run_told_beside_its_record_is_measured_once() {
        let own = rec(0, EventKind::AuthExec, Answer::Allow, Verdict::Allow, 40);
        let named = Record { rule: Some("R-103".into()), would: Verdict::Log, ..rec(1, EventKind::AuthExec, Answer::Allow, Verdict::Log, 50) };
        let beside = Record { args: vec!["decoded".into()], ..named.clone() };
        let mut l = Latencies::default();
        l.add_log("x", &[own, named, beside]);
        assert_eq!(l.all, [40, 50]);
    }

    #[test]
    fn outcomes_follow_what_was_sent_and_whether_the_developer_was_told() {
        let deny = rec(0, EventKind::AuthOpen, Answer::Deny, Verdict::Deny, 1);
        assert_eq!(Outcome::of(&deny), Outcome::Deny);
        let mut told = rec(1, EventKind::AuthCreate, Answer::Allow, Verdict::Log, 1);
        told.agent = Some(tag());
        told.rule = Some("R-013".into());
        assert_eq!(Outcome::of(&told), Outcome::Told);
        // A session's exec is logged with no rule: allowed, not told.
        let mut exec = rec(2, EventKind::AuthExec, Answer::Allow, Verdict::Log, 1);
        exec.agent = Some(tag());
        assert_eq!(Outcome::of(&exec), Outcome::Allow);
        // An exception's open is allowed by the developer's guard, not told.
        let mut excepted = rec(3, EventKind::AuthOpen, Answer::Allow, Verdict::Log, 1);
        excepted.agent = Some(tag());
        excepted.rule = Some("R-001".into());
        excepted.guard = Some(Guard::Exception);
        assert_eq!(Outcome::of(&excepted), Outcome::Allow);
        let mut observed = rec(4, EventKind::AuthOpen, Answer::Allow, Verdict::Deny, 1);
        observed.mode = Mode::Observe;
        assert_eq!(Outcome::of(&observed), Outcome::WouldDeny);
        assert_eq!(Outcome::of(&rec(5, EventKind::AuthOpen, Answer::Allow, Verdict::Allow, 1)), Outcome::Allow);
        assert_eq!(event_name(EventKind::AuthUipcConnect), Some("connect"));
        assert_eq!(event_name(EventKind::NotifyFork), None);
    }

    /// No notify event is timed, as no AUTH message was answered for it, the
    /// notices of other processes and of the system's services among them; and
    /// each AUTH event has a name to be timed by.
    #[test]
    fn no_notice_is_timed_and_every_auth_event_is() {
        for kind in [
            EventKind::NotifyExec,
            EventKind::NotifyFork,
            EventKind::NotifyOpensshLogin,
            EventKind::NotifyOpensshLogout,
            EventKind::NotifyRemoteLogin,
            EventKind::NotifyRemoteLogout,
            EventKind::NotifyTrace,
            EventKind::NotifyBulkChange,
            EventKind::NotifySent,
            EventKind::NotifyRemoteThreadCreate,
            EventKind::NotifyXpcConnect,
            EventKind::NotifyIokitOpen,
            EventKind::NotifyDeleteextattr,
            EventKind::NotifySignal,
            EventKind::NotifyBtmLaunchItemAdd,
            EventKind::NotifyBtmLaunchItemRemove,
            EventKind::NotifyGuardChange,
            EventKind::NotifySessionEnd,
        ] {
            assert!(!kind.is_auth() && event_name(kind).is_none(), "{kind:?}");
        }
        for kind in [EventKind::AuthOpen, EventKind::AuthGetTask, EventKind::AuthProcSuspendResume, EventKind::AuthSignal, EventKind::AuthModuleRequest] {
            assert!(kind.is_auth() && event_name(kind).is_some(), "{kind:?}");
        }
    }

    /// The same log, plain and gzip-compressed, reads to the same records,
    /// and only its AUTH records are measured.
    #[test]
    fn reads_plain_and_gzip_logs_and_measures_only_auth_records() {
        let mut told = rec(4, EventKind::AuthRename, Answer::Allow, Verdict::Log, 900);
        told.agent = Some(tag());
        told.rule = Some("R-013".into());
        let records = vec![
            rec(0, EventKind::NotifyFork, Answer::Allow, Verdict::Allow, 5_000_000),
            rec(1, EventKind::AuthOpen, Answer::Allow, Verdict::Allow, 10),
            rec(2, EventKind::AuthOpen, Answer::Deny, Verdict::Deny, 30),
            rec(3, EventKind::AuthExec, Answer::Allow, Verdict::Allow, 20),
            told,
        ];
        let lines: Vec<String> = records.iter().map(|r| serde_json::to_string(r).unwrap()).collect();
        let plain = temp_path("plain.jsonl");
        std::fs::write(&plain, lines.join("\n") + "\n").unwrap();
        let gz = temp_path("log.jsonl.gz");
        let compressed = Command::new("gzip").arg("-c").stdin(File::open(&plain).unwrap()).output().unwrap();
        assert!(compressed.status.success());
        assert!(compressed.stdout.starts_with(&GZIP_MAGIC));
        std::fs::write(&gz, &compressed.stdout).unwrap();

        for path in [&plain, &gz] {
            let report = read(path).unwrap();
            assert!(report.bad.is_empty(), "{:?}", report.bad);
            assert_eq!(report.records, records, "{}", path.display());
        }
        // A bad line is reported from a gzip log too.
        let torn = temp_path("torn.jsonl.gz");
        let broken = Command::new("gzip")
            .arg("-c")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .and_then(|mut c| {
                use std::io::Write;
                c.stdin.take().unwrap().write_all(format!("{}\nnot json\n", lines[1]).as_bytes())?;
                c.wait_with_output()
            })
            .unwrap();
        std::fs::write(&torn, &broken.stdout).unwrap();
        let report = read(&torn).unwrap();
        assert_eq!((report.records.len(), report.bad.len(), report.bad[0].line), (1, 1, 2));
        // gzip's magic number on a file that is not gzip is an error, not an
        // empty log.
        std::fs::write(&torn, [0x1f, 0x8b, 0, 0, 1]).unwrap();
        assert!(read(&torn).is_err());

        let mut l = Latencies::default();
        l.add_log("guardd.jsonl.gz", &read(&gz).unwrap().records);
        let text = l.render();
        assert!(text.starts_with("guardd.jsonl.gz: 5 records\n5 records, 4 of them AUTH\n"), "{text}");
        let lines: Vec<&str> = text.lines().collect();
        let at = |label: &str| *lines.iter().find(|l| l.starts_with(label)).unwrap_or_else(|| panic!("no {label} in\n{text}"));
        assert_eq!(at("all AUTH"), format!("{:<22}{:>9}{:>9}{:>9}{:>9}{:>9}{:>9}", "all AUTH", 4, 20, 900, 900, 900, 900));
        assert!(at("  open ").ends_with(&format!("{:>9}{:>9}{:>9}{:>9}{:>9}{:>9}", 2, 10, 30, 30, 30, 30)), "{text}");
        assert!(at("  told ").ends_with(&format!("{:>9}{:>9}", 900, 900)), "{text}");
        assert!(at("  deny ").contains(&format!("{:>9}{:>9}", 1, 30)), "{text}");
        assert!(!text.contains("would deny") && !text.contains("fork"), "{text}");
        // Events with most records first.
        let open = lines.iter().position(|l| l.starts_with("  open ")).unwrap();
        let exec = lines.iter().position(|l| l.starts_with("  exec ")).unwrap();
        assert!(open < exec, "{text}");
        // An outcome that never happened still has its row.
        let mut l = Latencies::default();
        l.add_log("a.jsonl", &records[..3]);
        let text = l.render();
        let none = format!("{:<22}{:>9}{:>9}{:>9}{:>9}{:>9}{:>9}", "  told", 0, "-", "-", "-", "-", "-");
        assert!(text.lines().any(|l| l == none), "{text}");
        assert!(!text.contains("would deny"), "{text}");
        let mut l = Latencies::default();
        l.add_log("none.jsonl", &records[..1]);
        assert!(l.render().ends_with("1 records, 0 of them AUTH\nNo AUTH record, so no latency to report.\n"));
        for p in [plain, gz, torn] {
            std::fs::remove_file(p).unwrap();
        }
    }
}
