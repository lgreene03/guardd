//! The decision log read back from any bytes, and written on after any
//! file a crash, a full disk or another program may have left.

#[path = "../../model/src/fuzz.rs"]
mod fuzz;

#[global_allocator]
static COUNTING: fuzz::counting::Counting = fuzz::counting::Counting;

use dlog::{DEFAULT_MODE, Rotation, Writer, read_from};
use fuzz::Target;
use model::{Answer, EventKind, Mode, ProcessInfo, ProcessToken, Record, SCHEMA, Target as Of, Verdict};

fn record(seq: u64) -> Record {
    let actor = ProcessInfo { pid: 100, token: ProcessToken::for_test(100, 1), path: "/bin/sh".into(), signing_id: None, team_id: None, code: None };
    Record {
        late: false,
        mach_time: None,
        project: None,
        claimed_package: None,
        wrote: false,
        trunc: false,
        schema: SCHEMA,
        ts: "2026-12-18T10:15:00Z".into(),
        run: "test".into(),
        seq,
        mode: Mode::Observe,
        event: EventKind::AuthExec,
        msg_version: 8,
        actor: actor.clone(),
        target: Of::Process(actor),
        parent_token: None,
        responsible_token: None,
        agent: None,
        marker: None,
        would: Verdict::Allow,
        sent: Answer::Allow,
        cache: false,
        credential_env: Vec::new(),
        tripwire: Vec::new(),
        npm_lifecycle_event: None,
        build_env: None,
        args: Vec::new(),
        rule: None,
        guard: None,
        latency_us: 3,
        case: None,
        canary: None,
    }
}

fn corpus() -> Vec<Vec<u8>> {
    let line = |seq| serde_json::to_string(&record(seq)).unwrap();
    vec![
        format!("{}\n{}\n{}\n", line(1), line(2), line(3)).into_bytes(),
        format!("{}\r\n\n{}", line(1), &line(2)[..40]).into_bytes(),
        [line(1).as_bytes(), b"\n\xff\xfe\n", line(2).as_bytes(), b"\n"].concat(),
        Vec::new(),
    ]
}

/// Every line that is not blank is a record or a bad line, once, whatever
/// it holds, and a record read is one that may be written.
#[test]
fn any_bytes_read_back_as_records_and_bad_lines() {
    fuzz::run(Target::new("dlog-read", corpus()), |bytes| {
        let read = read_from(bytes).expect("bytes in memory do not fail");
        let blank = |l: &&[u8]| std::str::from_utf8(l).is_ok_and(|l| l.trim().is_empty());
        let lines = bytes.split(|&b| b == b'\n').filter(|l| !blank(l)).count();
        assert_eq!(read.records.len() + read.bad.len(), lines);
        assert!(read.bad.windows(2).all(|w| w[0].line < w[1].line));
        assert!(read.records.iter().all(|r| r.validate().is_ok()));
    });
}

/// A writer opened on what a file was left as, cut anywhere, loses nothing
/// that was there and has its own records read back, across a rotation too.
#[test]
fn a_writer_carries_on_after_whatever_was_there() {
    let dir = std::env::temp_dir().join(format!("dlog-fuzz-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let folder = dir.clone();
    fuzz::run(Target::new("dlog-append", corpus()).cases(400), move |bytes| {
        let path = folder.join("log.jsonl");
        let older = folder.join("log.jsonl.1");
        let _ = std::fs::remove_file(&older);
        std::fs::write(&path, bytes).unwrap();
        let was = read_from(bytes).unwrap();
        // Past its size at the first record for the longer half of them.
        let w = Writer::spawn_with_mode(&path, 16, Some(Rotation { max_bytes: 1500, keep: 1 }), DEFAULT_MODE).unwrap();
        assert!(w.log(record(1_000_001)));
        let stats = w.finish().unwrap();
        assert_eq!((stats.written, stats.dropped, stats.failed), (1, 0, 0));
        let mut whole = std::fs::read(&older).unwrap_or_default();
        whole.extend(std::fs::read(&path).unwrap());
        assert!(whole.starts_with(bytes), "what was there is as it was");
        let now = read_from(&whole[..]).unwrap();
        assert_eq!((now.records.len(), now.bad.len()), (was.records.len() + 1, was.bad.len()));
        assert_eq!(now.records.last().map(|r| r.seq), Some(1_000_001));
    });
    let _ = std::fs::remove_dir_all(&dir);
}
