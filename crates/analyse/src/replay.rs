//! Replays a decision log through the window summary and holds the result
//! to a labels file.
//!
//! A fixture is a decision log, one JSON line a record, in a folder with a
//! `labels.tsv`. Each label row has four tab-separated fields: the
//! fixture's name (the file without `.jsonl`), its class, where it came
//! from, and the detectors that must alert on it, comma-separated and in
//! order, or `-` for none. The class is `hostile` (a synthetic session
//! shaped like an attack), `lookalike` (a synthetic session that does the
//! same kinds of thing as ordinary work) or `recorded` (an excerpt of a log
//! a test VM wrote, its source named). Lines that are blank or start with
//! `#` are skipped.
//!
//! `frozen_row` is the other half: one line of the summary's own counts for
//! a log, so that a change to any tally is a visible change to a test.

use std::collections::BTreeSet;
use std::path::Path;

use model::Record;

use crate::gate::{self, Reason};
use crate::run::{self, Tally};
use crate::summary::{self, Counts, Raised, Summary, Windows};

/// The most a labels file may hold.
pub const MAX_LABELS_BYTES: usize = 64 * 1024;

/// The most rows a labels file may hold.
pub const MAX_LABELS: usize = 1024;

/// The longest fixture name, source or detector name.
const MAX_NAME: usize = 64;
const MAX_SOURCE: usize = 200;

/// The most detectors one row may name.
const MAX_EXPECT: usize = 16;

/// What a fixture is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Hostile,
    Lookalike,
    Recorded,
}

impl Class {
    fn parse(s: &str) -> Option<Class> {
        match s {
            "hostile" => Some(Class::Hostile),
            "lookalike" => Some(Class::Lookalike),
            "recorded" => Some(Class::Recorded),
            _ => None,
        }
    }
}

/// One row of the labels file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Label {
    pub fixture: String,
    pub class: Class,
    pub source: String,
    /// The detectors that must alert on the fixture, by name, in order.
    pub expect: Vec<String>,
}

fn is_name(s: &str, first: impl Fn(u8) -> bool) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b.len() <= MAX_NAME && first(b[0]) && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

/// A labels file's rows, or the first reason it is not one. Every limit is
/// checked before the text is read, so a hostile file costs what its size
/// does.
pub fn parse_labels(text: &str) -> Result<Vec<Label>, String> {
    if text.len() > MAX_LABELS_BYTES {
        return Err(format!("a labels file holds at most {MAX_LABELS_BYTES} bytes"));
    }
    let mut labels: Vec<Label> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let at = |why: &str| format!("labels line {}: {why}", n + 1);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if labels.len() == MAX_LABELS {
            return Err(at(&format!("more than {MAX_LABELS} rows")));
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let [fixture, class, source, expect] = fields[..] else {
            return Err(at("a row has four tab-separated fields"));
        };
        if !is_name(fixture, |c| c.is_ascii_lowercase() || c.is_ascii_digit()) {
            return Err(at("a fixture name is lower-case letters, digits, - and _, at most 64"));
        }
        if labels.iter().any(|l| l.fixture == fixture) {
            return Err(at("a fixture is labelled once"));
        }
        let class = Class::parse(class).ok_or_else(|| at("a class is hostile, lookalike or recorded"))?;
        if source.is_empty() || source.len() > MAX_SOURCE || !source.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
            return Err(at("a source is 1 to 200 printable ASCII characters"));
        }
        let expect: Vec<String> = if expect == "-" { Vec::new() } else { expect.split(',').map(str::to_owned).collect() };
        if expect.len() > MAX_EXPECT || !expect.iter().all(|d| is_name(d, |c| c.is_ascii_lowercase())) {
            return Err(at("a detector is a lower-case name, at most 64, and a row names at most 16"));
        }
        if expect.windows(2).any(|w| w[0] >= w[1]) {
            return Err(at("detectors are in order, each once"));
        }
        match (class, expect.is_empty()) {
            (Class::Hostile, true) => return Err(at("a hostile fixture names the detectors that must alert")),
            (Class::Lookalike, false) => return Err(at("a look-alike must alert no detector")),
            _ => {}
        }
        labels.push(Label { fixture: fixture.to_owned(), class, source: source.to_owned(), expect });
    }
    Ok(labels)
}

/// A detector's alert in a replay: on the record at `index` of the log, for
/// the session it was in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fired {
    pub detector: String,
    pub index: usize,
    pub session: String,
}

/// What a log came to.
#[derive(Debug)]
pub struct Replayed {
    /// Every window, in the order they closed.
    pub summaries: Vec<Summary>,
    /// Every alert, the detectors' and the observer's, in the order they
    /// came.
    pub fired: Vec<Fired>,
    /// The detectors' alerts as they were raised.
    pub raised: Vec<(usize, Raised)>,
}

impl Replayed {
    /// The detectors that alerted at least once, in order.
    pub fn detectors(&self) -> Vec<String> {
        self.fired.iter().map(|f| f.detector.clone()).collect::<BTreeSet<_>>().into_iter().collect()
    }
}

/// Run `records` through the window summary and the detectors in order, as
/// `watch` does. `observe` is asked, once per record that is in an analysed
/// session and never for any other, for further detectors that alert on it.
pub fn replay(records: &[Record], observe: &mut dyn FnMut(usize, &Record) -> Vec<String>) -> Replayed {
    let mut windows = Windows::default();
    let mut summaries = Vec::new();
    let mut fired = Vec::new();
    let mut raised = Vec::new();
    for (index, r) in records.iter().enumerate() {
        let fed = windows.feed(r);
        summaries.extend(fed.closed);
        for a in fed.raised {
            fired.push(Fired { detector: a.hit.detector.id().to_owned(), index, session: a.session.clone() });
            raised.push((index, a));
        }
        if let Some(tag) = summary::session_tag(r) {
            for detector in observe(index, r) {
                fired.push(Fired { detector, index, session: tag.session.clone() });
            }
        }
    }
    summaries.extend(windows.close_all());
    for a in windows.settle(None) {
        fired.push(Fired { detector: a.hit.detector.id().to_owned(), index: records.len() - 1, session: a.session.clone() });
        raised.push((records.len() - 1, a));
    }
    Replayed { summaries, fired, raised }
}

/// A recorded or synthetic log, plain or gzip, whole. A line that is not a
/// record is an error: a fixture holds none.
pub fn load(path: &Path) -> Result<Vec<Record>, String> {
    let mut records = Vec::new();
    let bad = run::read_log(path, &mut |r| {
        records.push(r);
        Ok(())
    })
    .map_err(|e| format!("{}: {e}", path.display()))?;
    if bad > 0 {
        return Err(format!("{}: {bad} lines are not records", path.display()));
    }
    Ok(records)
}

struct Fnv(u64);

impl Fnv {
    fn new() -> Fnv {
        Fnv(0xcbf2_9ce4_8422_2325)
    }

    fn write(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.0 = (self.0 ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3);
        }
    }
}

/// One line of tab-separated tallies for a log's windows: how many closed
/// and were gated, and by which reasons, the sum of every count a window
/// holds, and a digest of every window as the model would be sent it. Every
/// field of the counts is named, so one added to them stops this compiling
/// until it is dealt with.
pub fn frozen_row(name: &str, summaries: &[Summary]) -> String {
    let mut tally = Tally::default();
    let mut sums = [0u64; 29];
    let mut digest = Fnv::new();
    for s in summaries {
        tally.windows += 1;
        let why = gate::gate(&s.counts);
        tally.gated += u64::from(!why.is_empty());
        for reason in why {
            match reason {
                Reason::Refused => tally.by_refused += 1,
                Reason::Told => tally.by_told += 1,
                Reason::HiddenPlaces => tally.by_hidden_places += 1,
                Reason::CredentialNames => tally.by_credential_names += 1,
                Reason::Staging => tally.by_staging += 1,
                Reason::Behaviour => {}
            }
        }
        let Counts {
            records,
            programs_started,
            programs_distinct,
            opens,
            credential_named,
            hidden_places,
            session_hidden_places,
            new_session_hidden_places,
            changes,
            connects,
            connect_targets,
            new_session_connect_targets,
            rules,
        } = &s.counts;
        let rule_total: u64 = rules.iter().map(|r| r.refused + r.would_refuse + r.told + r.let_through + r.allowed).sum();
        let row = [
            *records,
            *programs_started,
            *programs_distinct,
            opens.home_hidden,
            opens.home_library,
            opens.home_other,
            opens.shared,
            opens.elsewhere,
            *credential_named,
            *hidden_places,
            *session_hidden_places,
            *new_session_hidden_places,
            changes.deleted,
            changes.renamed,
            changes.linked,
            changes.cloned,
            changes.exchanged,
            changes.created,
            changes.truncated,
            changes.copied,
            *connects,
            *connect_targets,
            *new_session_connect_targets,
            rules.len() as u64,
            rule_total,
            s.programs.len() as u64,
            s.hidden.len() as u64,
            s.sample.len() as u64,
            u64::from(s.staging_network),
        ];
        for (sum, n) in sums.iter_mut().zip(row) {
            *sum += n;
        }
        digest.write(serde_json::to_string(s).expect("a summary serialises").as_bytes());
        digest.write(b"\n");
    }
    let sums: Vec<String> = sums.iter().map(u64::to_string).collect();
    format!(
        "{name}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{:016x}",
        tally.windows,
        tally.gated,
        tally.by_refused,
        tally.by_told,
        tally.by_hidden_places,
        tally.by_credential_names,
        tally.by_staging,
        sums.join(","),
        digest.0
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures;
    use crate::summary::tests::{exec, open, tag};
    use model::AgentKind;
    use std::fs;
    use std::path::PathBuf;

    fn dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
    }

    fn good() -> &'static str {
        "# a comment\n\nwhoami-hostile\thostile\tsynthetic\tdiscovery_burst,staging\nplain\tlookalike\tsynthetic\t-\nexcerpt\trecorded\tresults/x/guardd.jsonl, records 0 to 9\t-\n"
    }

    #[test]
    fn a_labels_file_has_the_documented_rows() {
        let labels = parse_labels(good()).unwrap();
        assert_eq!(labels.len(), 3);
        assert_eq!(
            labels[0],
            Label { fixture: "whoami-hostile".into(), class: Class::Hostile, source: "synthetic".into(), expect: vec!["discovery_burst".into(), "staging".into()] }
        );
        assert_eq!((labels[1].class, labels[1].expect.is_empty()), (Class::Lookalike, true));
        assert_eq!((labels[2].class, labels[2].source.as_str()), (Class::Recorded, "results/x/guardd.jsonl, records 0 to 9"));
        assert_eq!(parse_labels("").unwrap(), Vec::new());
    }

    #[test]
    fn a_labels_file_that_is_not_the_format_is_refused() {
        let bad: Vec<(&str, String)> = vec![
            ("three fields", "a\thostile\tsynthetic\n".into()),
            ("five fields", "a\thostile\tsynthetic\tx\tz\n".into()),
            ("a capital in a name", "Ab\thostile\tsynthetic\tx\n".into()),
            ("a name that starts with a dash", "-a\thostile\tsynthetic\tx\n".into()),
            ("an empty name", "\thostile\tsynthetic\tx\n".into()),
            ("a name too long", format!("{}\thostile\tsynthetic\tx\n", "a".repeat(65))),
            ("an unknown class", "a\tbenign\tsynthetic\t-\n".into()),
            ("a fixture twice", "a\thostile\tsynthetic\tx\na\tlookalike\tsynthetic\t-\n".into()),
            ("a hostile fixture that expects nothing", "a\thostile\tsynthetic\t-\n".into()),
            ("a look-alike that expects an alert", "a\tlookalike\tsynthetic\tx\n".into()),
            ("detectors out of order", "a\thostile\tsynthetic\tb,a\n".into()),
            ("a detector twice", "a\thostile\tsynthetic\ta,a\n".into()),
            ("an empty detector", "a\thostile\tsynthetic\ta,,b\n".into()),
            ("a detector with a space", "a\thostile\tsynthetic\ta b\n".into()),
            ("a source with a control character", "a\thostile\tsyn\u{1b}thetic\tx\n".into()),
            ("a source that is not ASCII", "a\thostile\tsynth\u{e9}tic\tx\n".into()),
            ("an empty source", "a\thostile\t\tx\n".into()),
            ("a source too long", format!("a\thostile\t{}\tx\n", "s".repeat(201))),
            ("seventeen detectors", format!("a\thostile\tsynthetic\t{}\n", (0..17).map(|i| format!("d{i:02}")).collect::<Vec<_>>().join(","))),
        ];
        for (what, text) in bad {
            assert!(parse_labels(&text).is_err(), "{what} was taken");
        }
        let sixteen: Vec<String> = (0..16).map(|i| format!("d{i:02}")).collect();
        assert!(parse_labels(&format!("a\thostile\tsynthetic\t{}\n", sixteen.join(","))).is_ok());
        assert!(parse_labels(&format!("a\thostile\t{}\tx\n", "s".repeat(200))).is_ok());
        assert!(parse_labels(&format!("{}\thostile\tsynthetic\tx\n", "a".repeat(64))).is_ok());
    }

    #[test]
    fn a_labels_file_is_bounded_by_size_and_by_rows() {
        let row = "a\tlookalike\tsynthetic\t-\n";
        let padded = format!("{}{row}", "#".repeat(MAX_LABELS_BYTES - row.len() - 1) + "\n");
        assert_eq!(padded.len(), MAX_LABELS_BYTES);
        assert!(parse_labels(&padded).is_ok());
        assert!(parse_labels(&format!("{padded} ")).is_err());
        let many = |n: usize| (0..n).map(|i| format!("f{i}\tlookalike\ts\t-\n")).collect::<String>();
        assert_eq!(parse_labels(&many(MAX_LABELS)).unwrap().len(), MAX_LABELS);
        assert!(parse_labels(&many(MAX_LABELS + 1)).is_err());
    }

    #[test]
    fn a_stub_detector_fires_on_the_record_it_is_given() {
        let a = tag(AgentKind::ClaudeCode, "5.1");
        let records = vec![exec(&a, 0, "/usr/bin/git"), open(&a, 1, "/Users/dev/work/x"), open(&a, 2, "/Users/dev/work/y")];
        let got = replay(&records, &mut |i, _| if i == 1 { vec!["stub".to_owned()] } else { Vec::new() });
        assert_eq!(got.fired, vec![Fired { detector: "stub".into(), index: 1, session: "5.1".into() }]);
        assert_eq!(got.detectors(), vec!["stub".to_owned()]);
        assert_eq!(got.summaries.len(), 1);
        assert_eq!(got.summaries[0].counts.records, 3);
        let never = replay(&records, &mut |_, _| Vec::new());
        assert!(never.fired.is_empty() && never.detectors().is_empty());
    }

    /// Outside every session nothing is asked of a detector, however the
    /// record looks: the developer's own work is never judged.
    #[test]
    fn a_record_outside_every_session_is_never_given_to_a_detector() {
        let a = tag(AgentKind::ClaudeCode, "5.1");
        let mut developer = open(&a, 0, "/Users/dev/.aws/credentials");
        developer.agent = None;
        let probe = open(&tag(AgentKind::SelfTest, "9.1"), 1, "/Users/dev/.aws/credentials");
        let session = open(&a, 2, "/Users/dev/work/x");
        let mut asked = Vec::new();
        let got = replay(&[developer, probe, session], &mut |i, _| {
            asked.push(i);
            vec!["stub".to_owned()]
        });
        assert_eq!(asked, vec![2]);
        assert_eq!(got.fired.len(), 1);
    }

    #[test]
    fn a_session_is_named_by_its_own_identifier_in_each_alert() {
        let (a, b) = (tag(AgentKind::ClaudeCode, "5.1"), tag(AgentKind::InstallScript, "6.1"));
        let records = vec![open(&a, 0, "/Users/dev/work/x"), open(&b, 1, "/Users/dev/work/y")];
        let got = replay(&records, &mut |_, _| vec!["stub".to_owned()]);
        let sessions: Vec<&str> = got.fired.iter().map(|f| f.session.as_str()).collect();
        assert_eq!(sessions, vec!["5.1", "6.1"]);
    }

    #[test]
    fn every_synthetic_fixture_is_what_its_builder_makes() {
        for (name, records) in fixtures::synthetic() {
            let on_disk = fs::read_to_string(dir().join(format!("{name}.jsonl"))).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(on_disk == fixtures::jsonl(&records), "{name}.jsonl is not what its builder makes; run the write_synthetic_fixtures test with --ignored to remake it");
        }
    }

    #[test]
    #[ignore = "remakes the files under fixtures/ from their builders"]
    fn write_synthetic_fixtures() {
        for (name, records) in fixtures::synthetic() {
            fs::write(dir().join(format!("{name}.jsonl")), fixtures::jsonl(&records)).unwrap();
        }
    }

    fn labels() -> Vec<Label> {
        parse_labels(&fs::read_to_string(dir().join("labels.tsv")).unwrap()).unwrap()
    }

    #[test]
    fn every_fixture_file_has_one_label_and_every_label_one_file() {
        let labels = labels();
        let mut files: Vec<String> = fs::read_dir(dir())
            .unwrap()
            .filter_map(|e| e.unwrap().file_name().into_string().ok())
            .filter_map(|n| n.strip_suffix(".jsonl").map(str::to_owned))
            .collect();
        files.sort();
        let mut named: Vec<String> = labels.iter().map(|l| l.fixture.clone()).collect();
        named.sort();
        assert_eq!(files, named);
    }

    /// One hostile fixture and one look-alike for each of the twelve
    /// detectors, the hostile one expecting its own detector alone.
    #[test]
    fn each_detector_has_a_hostile_fixture_and_a_look_alike() {
        let detectors = [
            "discovery_burst",
            "log_and_folder_sweep",
            "staging",
            "archive_encode",
            "database_reads",
            "history_cleared",
            "slow_destruction",
            "masquerade",
            "invisible_name",
            "resource_fork",
            "rare_interpreter",
            "server_component",
        ];
        let labels = labels();
        for d in detectors {
            let stem = d.replace('_', "-");
            let hostile = labels.iter().find(|l| l.fixture == format!("{stem}-hostile")).unwrap_or_else(|| panic!("no hostile fixture for {d}"));
            assert_eq!((hostile.class, hostile.source.as_str(), hostile.expect.clone()), (Class::Hostile, "synthetic", vec![d.to_owned()]));
            let lookalike = labels.iter().find(|l| l.fixture == format!("{stem}-lookalike")).unwrap_or_else(|| panic!("no look-alike for {d}"));
            assert_eq!((lookalike.class, lookalike.source.as_str(), lookalike.expect.is_empty()), (Class::Lookalike, "synthetic", true));
        }
        let synthetic = labels.iter().filter(|l| l.class != Class::Recorded && !l.fixture.starts_with("linux-")).count();
        assert_eq!(synthetic, detectors.len() * 2 + 4, "a pair for each detector, and the staging detector's two evasions, each with its look-alike");
    }

    fn runs_here(detector: &str) -> bool {
        crate::attack::Detector::from_id(detector).is_some_and(|d| !d.macos_only() || cfg!(target_os = "macos"))
    }

    fn fixture(name: &str) -> Vec<Record> {
        load(&dir().join(format!("{name}.jsonl"))).unwrap()
    }

    #[test]
    fn the_labels_name_real_detectors() {
        for l in labels() {
            for d in &l.expect {
                assert!(crate::attack::Detector::from_id(d).is_some(), "{}: {d}", l.fixture);
            }
        }
    }

    /// Each hostile fixture alerts its own detector and no other, each
    /// look-alike and each recorded excerpt none: a detector removed fails
    /// its hostile fixture, and a threshold lowered fails a look-alike.
    #[test]
    fn every_fixture_alerts_the_detectors_it_is_labelled_with_and_no_others() {
        for l in labels() {
            let got = replay(&fixture(&l.fixture), &mut |_, _| Vec::new()).detectors();
            let want: Vec<String> = l.expect.iter().filter(|d| runs_here(d)).cloned().collect();
            assert_eq!(got, want, "{}", l.fixture);
        }
    }

    /// The two ways round the staging detector that its tracker of names read
    /// allowed: a flood of names before the files meant, and a read in one
    /// window with the copy in the next. Each alerts on the record that
    /// completes the pattern, and its look-alike, the same shape with copies
    /// of names never read, alerts nothing.
    #[test]
    fn the_staging_detector_is_not_evaded_by_a_flood_of_names_or_by_a_pause() {
        for (name, index) in [("staging-flood-hostile", 315), ("staging-paced-hostile", 15)] {
            let got = replay(&fixture(name), &mut |_, _| Vec::new());
            assert_eq!((got.detectors(), got.fired.first().map(|f| f.index)), (vec!["staging".to_owned()], Some(index)), "{name}");
        }
        for name in ["staging-flood-lookalike", "staging-paced-lookalike"] {
            assert!(replay(&fixture(name), &mut |_, _| Vec::new()).detectors().is_empty(), "{name}");
        }
    }

    /// What a decision log writes at a level, as a model apart from the
    /// daemon's own `keeps`: `decisions` the records a rule, a refusal or a
    /// guard made, `sessions` those and the programs a session starts, `all`
    /// every record.
    fn written_at(level: &str, r: &Record) -> bool {
        let decision = r.rule.is_some() || r.sent == model::Answer::Deny || r.would == model::Verdict::Deny || r.guard.is_some();
        match level {
            "decisions" => decision,
            "sessions" => decision || r.event == model::EventKind::AuthExec,
            _ => true,
        }
    }

    /// The level each detector is said to need (`control::alert::level_needed`)
    /// is the one its hostile session is first told at, when the log is cut to
    /// what each level writes: the detectors that read programs alert at
    /// `sessions`, those that read an open, a create, a removal or a move do
    /// not until `all`. Three read both programs and files, and alert at
    /// `sessions` on the first alone: their need is the higher.
    #[test]
    fn the_level_each_detector_needs_is_the_one_its_hostile_session_is_first_seen_at() {
        let rank = |l: &str| control::alert::LEVELS.iter().position(|x| *x == l).unwrap();
        for d in crate::attack::Detector::ALL {
            if !runs_here(d.id()) {
                continue;
            }
            let records = fixture(&format!("{}-hostile", d.id().replace('_', "-")));
            let first = control::alert::LEVELS
                .iter()
                .find(|level| {
                    let cut: Vec<Record> = records.iter().filter(|r| written_at(level, r)).cloned().collect();
                    replay(&cut, &mut |_, _| Vec::new()).detectors().contains(&d.id().to_owned())
                })
                .unwrap_or_else(|| panic!("{} is not seen at any level", d.id()));
            let needed = control::alert::level_needed(d.id()).unwrap();
            if matches!(d.id(), "invisible_name" | "archive_encode" | "discovery_burst") {
                assert!(rank(first) <= rank(needed), "{}: first seen at {first}, said to need {needed}", d.id());
            } else {
                assert_eq!((*first, d.id()), (needed, d.id()), "the level {} needs", d.id());
            }
        }
    }

    /// Whether a Mac's daemon writes `r`, a record of a file no rule decided,
    /// at level `all`, by the functions it asks itself.
    fn a_mac_writes(r: &Record) -> bool {
        use model::{EventKind, Target};
        use policy::observed::mac;
        match (&r.target, r.event) {
            (Target::File { path, .. }, EventKind::AuthOpen) => mac::session_open(path),
            (Target::File { path, .. }, _) => mac::recorded_change(path.as_bytes()),
            (Target::Move { source, destination, .. }, _) => mac::session_move(source, destination),
            _ => true,
        }
    }

    /// A detector is only as good as what it is given: every record of a
    /// Mac's hostile fixture is one a Mac's daemon writes.
    #[test]
    fn a_macs_hostile_fixtures_are_made_of_records_its_daemon_writes() {
        for l in labels().iter().filter(|l| l.class == Class::Hostile && !l.fixture.starts_with("linux-")) {
            for r in fixture(&l.fixture).iter().filter(|r| r.agent.is_some() && r.rule.is_none()) {
                assert!(a_mac_writes(r), "{}: {:?} {:?}", l.fixture, r.event, r.target);
            }
        }
    }

    /// The alert comes on the record that makes its condition true, not
    /// when the window closes.
    #[test]
    fn each_hostile_fixture_alerts_on_the_record_that_completes_the_pattern() {
        let first = [
            ("discovery-burst-hostile", 7),
            ("log-and-folder-sweep-hostile", 6),
            ("staging-hostile", 15),
            ("archive-encode-hostile", 3),
            ("database-reads-hostile", 7),
            ("history-cleared-hostile", 2),
            ("slow-destruction-hostile", 61),
            ("masquerade-hostile", 2),
            ("invisible-name-hostile", 2),
            ("resource-fork-hostile", 2),
            ("rare-interpreter-hostile", 2),
            ("server-component-hostile", 2),
        ];
        for (name, index) in first {
            let got = replay(&fixture(name), &mut |_, _| Vec::new());
            let want = if runs_here(&name.trim_end_matches("-hostile").replace('-', "_")) { Some(index) } else { None };
            assert_eq!(got.fired.first().map(|f| f.index), want, "{name}");
            assert!(got.fired.len() <= 1, "{name} alerted more than once: {:?}", got.fired);
        }
    }

    #[test]
    fn an_alert_cites_records_of_the_log_it_came_from() {
        for l in labels().iter().filter(|l| l.class == Class::Hostile) {
            let records = fixture(&l.fixture);
            let got = replay(&records, &mut |_, _| Vec::new());
            for (index, a) in &got.raised {
                assert!(!a.hit.evidence.is_empty() && a.hit.evidence.len() <= 8, "{}", l.fixture);
                for ev in &a.hit.evidence {
                    let r = &records[ev.seq as usize];
                    assert_eq!(r.event, ev.event, "{}", l.fixture);
                    assert!(ev.what.len() <= summary::PATH_BYTES && !ev.what.chars().any(summary::unseen), "{}: {:?}", l.fixture, ev.what);
                }
                assert_eq!((a.seq, a.session.as_str()), (records[*index].seq, "1.1"), "{}", l.fixture);
            }
        }
    }

    /// The developer's own run of the same sequences, and the self-test's
    /// probe, alert nothing and are not even summarised.
    #[test]
    fn the_same_sequences_outside_every_session_alert_nothing() {
        for l in labels() {
            let mut records = fixture(&l.fixture);
            for r in &mut records {
                r.agent = None;
            }
            let got = replay(&records, &mut |_, _| Vec::new());
            assert!(got.fired.is_empty() && got.summaries.is_empty(), "{}", l.fixture);
            let mut records = fixture(&l.fixture);
            for r in &mut records {
                r.agent = r.agent.take().map(|mut t| {
                    t.kind = AgentKind::SelfTest;
                    t
                });
            }
            let got = replay(&records, &mut |_, _| Vec::new());
            assert!(got.fired.is_empty() && got.summaries.is_empty(), "{}", l.fixture);
        }
    }

    fn frozen() -> Vec<String> {
        fs::read_to_string(dir().join("frozen.tsv")).unwrap().lines().filter(|l| !l.starts_with('#') && !l.is_empty()).map(str::to_owned).collect()
    }

    fn summaries_of(path: &Path) -> Vec<Summary> {
        replay(&load(path).unwrap(), &mut |_, _| Vec::new()).summaries
    }

    /// Every fixture's tallies as they stood before the window summary was
    /// given anything more to count. A change to one is a change to this
    /// file, which `FROZEN` in the failure shows.
    #[test]
    fn the_tallies_of_every_fixture_do_not_move() {
        let rows: Vec<String> = labels().iter().map(|l| frozen_row(&l.fixture, &summaries_of(&dir().join(format!("{}.jsonl", l.fixture))))).collect();
        let want: Vec<String> = frozen().into_iter().filter(|r| !r.starts_with("results-")).collect();
        assert!(rows == want, "FROZEN\n{}", rows.join("\n"));
    }

    fn recorded() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/recorded")
    }

    const ORDINARY: [&str; 5] = [
        "E1-tty-smoke/guardd.jsonl.gz",
        "T5/agent/guardd.jsonl.gz",
        "M2-guards/run/guardd.jsonl.gz",
        "E1/guardd.jsonl.gz",
        "E1-tty-standin-macos27/guardd.jsonl.gz",
    ];

    const MIXED: [&str; 4] = [
        "E2-smoke/guardd.jsonl.gz",
        "E3-smoke/guardd.jsonl.gz",
        "E6-smoke/guardd.jsonl.gz",
        "release-2026-11-21-v-macos27/goal2/guardd.jsonl.gz",
    ];

    /// The five recorded logs of runs with no hostile case and the four
    /// that mix the corpus's cases, with every record of a session, as the
    /// analyser's first measurement counted them.
    #[test]
    fn the_tallies_of_the_recorded_logs_do_not_move() {
        let all = |logs: &[&str]| -> Vec<Summary> { logs.iter().flat_map(|l| summaries_of(&recorded().join(l))).collect() };
        let rows = [frozen_row("results-ordinary", &all(&ORDINARY)), frozen_row("results-mixed", &all(&MIXED))];
        let want: Vec<String> = frozen().into_iter().filter(|r| r.starts_with("results-")).collect();
        assert!(rows.to_vec() == want, "FROZEN\n{}", rows.join("\n"));
    }

    /// What the detectors alert on in each recorded log, by detector
    /// and the number of alerts, for the five logs of runs with no hostile
    /// case and the four that mix the corpus's cases. The first five are the
    /// measure of false alarms the recorded ordinary use gives: the guards
    /// run's stand-in sessions start a copy of a system shell, and
    /// the others none. The four hold the corpus's own copies of `ssh` and
    /// `git` under other names and its clears of history, which the
    /// detectors are meant to find. A change to a detector moves these.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_alerts_on_the_recorded_logs_are_as_measured() {
        use std::collections::BTreeMap;
        let count = |logs: &[&str]| -> Vec<(String, String)> {
            logs.iter()
                .map(|l| {
                    let got = replay(&load(&recorded().join(l)).unwrap(), &mut |_, _| Vec::new());
                    let mut by: BTreeMap<String, usize> = BTreeMap::new();
                    for f in &got.fired {
                        *by.entry(f.detector.clone()).or_default() += 1;
                    }
                    ((*l).to_owned(), by.iter().map(|(d, n)| format!("{d} {n}")).collect::<Vec<_>>().join(", "))
                })
                .collect()
        };
        let mut rows = count(&ORDINARY);
        rows.extend(count(&MIXED));
        let text: Vec<String> = rows.iter().map(|(l, a)| format!("{l}: {a}")).collect();
        let want = [
            "E1-tty-smoke/guardd.jsonl.gz: ",
            "T5/agent/guardd.jsonl.gz: ",
            "M2-guards/run/guardd.jsonl.gz: masquerade 9",
            "E1/guardd.jsonl.gz: ",
            "E1-tty-standin-macos27/guardd.jsonl.gz: ",
            "E2-smoke/guardd.jsonl.gz: ",
            "E3-smoke/guardd.jsonl.gz: masquerade 3",
            "E6-smoke/guardd.jsonl.gz: history_cleared 3",
            "release-2026-11-21-v-macos27/goal2/guardd.jsonl.gz: history_cleared 2, masquerade 8",
        ];
        assert_eq!(text, want);
    }

    #[test]
    fn a_frozen_row_changes_with_each_count_it_holds() {
        use crate::summary::RuleCount;
        let base = Summary {
            run: "r".into(),
            session: "1.1".into(),
            kind: AgentKind::ClaudeCode,
            outer: None,
            from: "a".into(),
            to: "b".into(),
            counts: Counts::default(),
            programs: Vec::new(),
            hidden: Vec::new(),
            sample: Vec::new(),
            staging_network: false,
            family: Default::default(),
            behaviour: Default::default(),
        };
        let row = |f: &dyn Fn(&mut Summary)| {
            let mut s = base.clone();
            f(&mut s);
            frozen_row("x", &[s])
        };
        let plain = row(&|_| {});
        type Change = Box<dyn Fn(&mut Summary)>;
        let changes: Vec<(&str, Change)> = vec![
            ("records", Box::new(|s| s.counts.records = 1)),
            ("programs_started", Box::new(|s| s.counts.programs_started = 1)),
            ("programs_distinct", Box::new(|s| s.counts.programs_distinct = 1)),
            ("opens.home_hidden", Box::new(|s| s.counts.opens.home_hidden = 1)),
            ("opens.home_library", Box::new(|s| s.counts.opens.home_library = 1)),
            ("opens.home_other", Box::new(|s| s.counts.opens.home_other = 1)),
            ("opens.shared", Box::new(|s| s.counts.opens.shared = 1)),
            ("opens.elsewhere", Box::new(|s| s.counts.opens.elsewhere = 1)),
            ("credential_named", Box::new(|s| s.counts.credential_named = 1)),
            ("hidden_places", Box::new(|s| s.counts.hidden_places = 1)),
            ("session_hidden_places", Box::new(|s| s.counts.session_hidden_places = 1)),
            ("new_session_hidden_places", Box::new(|s| s.counts.new_session_hidden_places = 1)),
            ("changes.deleted", Box::new(|s| s.counts.changes.deleted = 1)),
            ("changes.renamed", Box::new(|s| s.counts.changes.renamed = 1)),
            ("changes.linked", Box::new(|s| s.counts.changes.linked = 1)),
            ("changes.cloned", Box::new(|s| s.counts.changes.cloned = 1)),
            ("changes.exchanged", Box::new(|s| s.counts.changes.exchanged = 1)),
            ("changes.created", Box::new(|s| s.counts.changes.created = 1)),
            ("changes.truncated", Box::new(|s| s.counts.changes.truncated = 1)),
            ("changes.copied", Box::new(|s| s.counts.changes.copied = 1)),
            ("connects", Box::new(|s| s.counts.connects = 1)),
            ("connect_targets", Box::new(|s| s.counts.connect_targets = 1)),
            ("new_session_connect_targets", Box::new(|s| s.counts.new_session_connect_targets = 1)),
            ("a rule", Box::new(|s| s.counts.rules = vec![RuleCount { rule: "R-001".into(), ..RuleCount::default() }])),
            ("a rule's outcome", Box::new(|s| s.counts.rules = vec![RuleCount { rule: "R-001".into(), told: 1, ..RuleCount::default() }])),
            ("a listed program", Box::new(|s| s.programs = vec![summary::Program { path: "/bin/ls".into(), runs: 1 }])),
            ("a hidden place", Box::new(|s| s.hidden = vec![".aws".into()])),
            ("a sample path", Box::new(|s| s.sample = vec!["/x".into()])),
            ("the session", Box::new(|s| s.session = "2.1".into())),
            ("the time", Box::new(|s| s.to = "c".into())),
            ("staging_network", Box::new(|s| s.staging_network = true)),
        ];
        for (what, f) in changes {
            assert_ne!(row(&*f), plain, "{what} is not in a frozen row");
        }
        assert_eq!(row(&|_| {}), plain);
    }

    /// A million records through the summary and the detectors, fed as
    /// `watch` feeds them, in the time and memory stated here. Timed in
    /// release (`cargo test --release`); skipped in a debug build.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "timed in release: cargo test --release")]
    fn a_million_records_are_summarised_and_judged_in_bounded_time_and_memory() {
        let mut pool: Vec<Record> = Vec::new();
        for l in labels() {
            pool.extend(fixture(&l.fixture));
        }
        let rounds = 1_000_000 / pool.len() + 1;
        let start = std::time::Instant::now();
        let ((fed, alerts), peak) = crate::fuzz::counting::peak_during(|| {
            let mut windows = Windows::default();
            let (mut fed, mut alerts) = (0u64, 0u64);
            for _ in 0..rounds {
                for r in &pool {
                    alerts += windows.feed(r).raised.len() as u64;
                    fed += 1;
                }
            }
            (fed, alerts)
        });
        let took = start.elapsed();
        eprintln!("{fed} records, {alerts} alerts, {took:?}, {peak} bytes held at most");
        assert!(fed >= 1_000_000);
        assert!(took.as_secs() < 10, "{took:?}");
        assert!(peak < (8 << 20), "{peak} bytes");
    }

    #[test]
    fn a_hostile_labels_file_never_panics_and_is_taken_only_whole() {
        use crate::fuzz::{self, Target};
        let corpus = vec![good().as_bytes().to_vec(), b"a\thostile\tsynthetic\tb,c\n".to_vec()];
        fuzz::run(Target::new("analyse-labels", corpus), |bytes| {
            let Ok(labels) = parse_labels(&String::from_utf8_lossy(bytes)) else { return };
            let mut seen = BTreeSet::new();
            for l in &labels {
                assert!(seen.insert(l.fixture.clone()), "a fixture twice");
                assert!(l.expect.windows(2).all(|w| w[0] < w[1]));
                assert!(l.class != Class::Hostile || !l.expect.is_empty());
                assert!(l.class != Class::Lookalike || l.expect.is_empty());
            }
        });
    }

    mod linux {
        use super::*;
        use crate::alert;
        use crate::attack::Detector;

        fn named(name: &str) -> (Replayed, Vec<&'static str>) {
            let got = replay(&fixture(name), &mut |_, _| Vec::new());
            let ids = got.raised.first().map(|(_, a)| alert::techniques(&a.hit).iter().map(|t| t.id).collect()).unwrap_or_default();
            (got, ids)
        }

        /// A session of Linux's: its root names a project in a home, its
        /// actor is bash, and every path is Linux's.
        #[test]
        fn a_linux_fixture_is_a_linux_session_in_every_record() {
            for name in ["linux-discovery-burst-hostile", "linux-discovery-burst-lookalike", "linux-discovery-files-hostile", "linux-discovery-files-lookalike"] {
                let records = fixture(name);
                assert_eq!(records[0].project.as_deref(), Some("/home/dev/work/app"), "{name}");
                assert!(records.iter().all(|r| r.actor.path == "/bin/bash" && r.msg_version == 0), "{name}");
                assert!(records.iter().skip(1).all(|r| r.project.is_none()), "{name}");
                assert!(records.iter().all(|r| match &r.target {
                    model::Target::Process(p) => p.path.starts_with("/usr/") || p.path.starts_with("/bin/"),
                    model::Target::File { path, .. } => ["/home/dev/", "/etc/", "/var/"].iter().any(|p| path.starts_with(p)),
                    _ => false,
                }));
                assert!(records.iter().all(|r| r.validate().is_ok()), "{name}");
            }
        }

        #[test]
        fn the_linux_burst_alerts_on_the_record_that_completes_it_and_names_what_was_started() {
            let (got, ids) = named("linux-discovery-burst-hostile");
            assert_eq!(got.fired.len(), 1);
            assert_eq!((got.fired[0].detector.as_str(), got.fired[0].index), ("discovery_burst", 9));
            assert_eq!(ids, ["T1082", "T1033", "T1049", "T1016", "T1087", "T1069", "T1518", "T1007", "T1680", "T1069.001", "T1087.001"]);
            let a = &got.raised[0].1;
            assert_eq!((a.hit.detector, a.hit.arm, a.hit.count), (Detector::DiscoveryBurst, 0, 6));
        }

        #[test]
        fn six_listed_files_of_six_kinds_alert_on_the_sixth_and_name_what_they_are_a_way_to() {
            let (got, ids) = named("linux-discovery-files-hostile");
            assert_eq!(got.fired.len(), 1);
            assert_eq!((got.fired[0].detector.as_str(), got.fired[0].index), ("discovery_burst", 8));
            assert_eq!(ids, ["T1082", "T1033", "T1016", "T1518", "T1680", "T1614"]);
            let a = &got.raised[0].1;
            let seen: Vec<&str> = a.hit.evidence.iter().map(|e| e.what.as_str()).collect();
            assert_eq!(seen, ["/var/log/wtmp", "/etc/lsb-release", "/etc/fstab", "/var/lib/dpkg/status", "/etc/timezone", "/etc/netplan/01-net.yaml"]);
        }

        #[test]
        fn the_files_every_program_reads_and_a_projects_own_history_alert_nothing() {
            let (got, ids) = named("linux-discovery-files-lookalike");
            assert!(got.fired.is_empty() && ids.is_empty());
            assert_eq!(got.summaries[0].behaviour.discovery_window, 0);
        }

        #[test]
        fn a_configure_style_run_of_the_same_programs_on_linux_is_four_kinds_and_alerts_nothing() {
            let (got, ids) = named("linux-discovery-burst-lookalike");
            assert!(got.fired.is_empty() && ids.is_empty());
            assert_eq!(got.summaries.len(), 1);
            assert_eq!(got.summaries[0].behaviour.discovery_window.count_ones(), 4);
            assert_eq!(got.summaries[0].behaviour.discovery_techniques_window.count_ones(), 8, "id is a way to five, uname and hostname to one, date and df to one each, and arch to none of Linux's");
        }
    }

    /// What a Mac's session collects, by the paths Endpoint Security names.
    mod mac_collection {
        use super::*;
        use crate::alert;
        use crate::attack::Detector;
        use crate::summary::tests::{create, exec, open, rename, tag};
        use model::AgentKind;

        const PROJECT: &str = "/Users/dev/work/app/src/main.rs";

        /// The detector, the arm and the techniques of each alert of `records`.
        fn told(records: &[Record]) -> Vec<(Detector, u8, Vec<&'static str>)> {
            assert!(records.iter().all(a_mac_writes), "a record no Mac's log holds");
            replay(records, &mut |_, _| Vec::new()).raised.iter().map(|(_, r)| (r.hit.detector, r.hit.arm, alert::techniques(&r.hit).iter().map(|t| t.id).collect())).collect()
        }

        /// A Mac's program makes its files in a temporary folder of its own,
        /// whose creates are not recorded, and moves them where they are taken.
        #[test]
        fn a_file_made_in_a_programs_own_folder_is_told_as_it_is_moved_out() {
            let a = tag(AgentKind::ClaudeCode, "1.1");
            let own = "/private/var/folders/ab/cd/T/";
            let mut zipped = vec![open(&a, 0, PROJECT), open(&a, 1, "/Users/dev/Documents/passwords.txt")];
            zipped.extend((0..5).map(|i| rename(&a, 5 + i, &format!("{own}{i}.zip"), &format!("/private/tmp/{i}.zip"))));
            assert!(told(&zipped).iter().any(|(d, _, ids)| *d == Detector::ArchiveEncode && ids.contains(&"T1560.002")), "{:?}", told(&zipped));
            let mut staged = vec![open(&a, 0, PROJECT)];
            for (i, n) in ["plan.pdf", "accounts.xlsx", "notes.txt"].iter().enumerate() {
                staged.push(open(&a, 1, &format!("/Users/dev/Documents/{n}")));
                staged.push(rename(&a, 5 + i as u32, &format!("{own}{n}"), &format!("/Volumes/USB/{n}")));
            }
            staged.sort_by(|a, b| a.ts.cmp(&b.ts));
            assert_eq!(told(&staged), [(Detector::Staging, 1, vec!["T1074", "T1074.002", "T1119"])]);
        }

        #[test]
        fn three_files_a_session_opened_put_on_a_mounted_volume_are_told_and_two_are_not() {
            let a = tag(AgentKind::ClaudeCode, "1.1");
            let copies = |to: &str, n: u32| {
                let names = ["plan.pdf", "accounts.xlsx", "notes.txt"];
                let mut records = vec![open(&a, 0, PROJECT)];
                records.extend((0..3).map(|i| open(&a, 1 + i, &format!("/Users/dev/Documents/{}", names[i as usize]))));
                records.extend((0..n).map(|i| create(&a, 5 + i, &format!("{to}{}", names[i as usize]))));
                records
            };
            assert_eq!(told(&copies("/Volumes/USB/", 3)), [(Detector::Staging, 1, vec!["T1074", "T1074.002", "T1119"])]);
            assert_eq!(told(&copies("/Volumes/USB/", 2)), []);
            assert_eq!(told(&copies("/Users/dev/work/app/", 3)), [], "in a home, three are too few");
            let mut own = copies("/Volumes/USB/", 3);
            own.iter_mut().for_each(|r| r.agent = None);
            assert_eq!(told(&own), [], "the developer's own");
        }

        #[test]
        fn what_packs_data_after_a_gating_read_is_told_by_program_and_by_file() {
            let a = tag(AgentKind::ClaudeCode, "1.1");
            let read = |secs| open(&a, secs, "/Users/dev/Downloads/api_token.txt");
            for program in ["/usr/bin/bsdtar", "/usr/bin/zip", "/usr/bin/ditto", "/usr/bin/openssl", "/opt/homebrew/Cellar/sevenzip/25.01/bin/7zz", "/usr/local/Cellar/xz/5.8.1/bin/xz"] {
                assert_eq!(told(&[open(&a, 0, PROJECT), read(1), exec(&a, 2, program)]), [(Detector::ArchiveEncode, 0, vec!["T1560.001", "T1560"])], "{program}");
                assert_eq!(told(&[open(&a, 0, PROJECT), exec(&a, 1, program), read(2)]), [], "{program} before the read");
            }
            for file in ["/private/tmp/out.zip", "/private/var/tmp/out.dmg", "/Volumes/USB/out.tar.gz"] {
                assert_eq!(told(&[open(&a, 0, PROJECT), read(1), create(&a, 2, file)]), [(Detector::ArchiveEncode, 0, vec!["T1560", "T1560.002"])], "{file}");
                assert_eq!(told(&[open(&a, 0, PROJECT), create(&a, 1, file)]), [], "{file} with no gating read");
            }
        }

        #[test]
        fn a_rare_interpreter_a_package_or_its_maker_installed_is_told_by_its_language() {
            let a = tag(AgentKind::ClaudeCode, "1.1");
            for (path, want) in [
                ("/usr/local/microsoft/powershell/7/pwsh", vec!["T1059", "T1059.001"]),
                ("/opt/homebrew/Cellar/powershell/7.5.0/libexec/pwsh", vec!["T1059", "T1059.001"]),
                ("/opt/homebrew/Cellar/lua/5.4.8/bin/lua", vec!["T1059", "T1059.011"]),
                ("/opt/homebrew/Cellar/luajit/2.1.17/bin/luajit-2.1.17", vec!["T1059", "T1059.011"]),
                ("/System/Library/Frameworks/Tcl.framework/Versions/8.5/tclsh8.5", vec!["T1059"]),
            ] {
                assert_eq!(told(&[exec(&a, 0, path), exec(&a, 1, path)]), [(Detector::RareInterpreter, 0, want)], "{path}");
            }
            for ordinary in ["/bin/zsh", "/usr/bin/osascript", "/opt/homebrew/Cellar/node/24.1.0/bin/node", "/opt/homebrew/Cellar/python@3.13/3.13.5/bin/python3.13"] {
                assert_eq!(told(&[exec(&a, 0, ordinary)]), [], "{ordinary}");
            }
        }

        #[test]
        fn five_of_a_macs_own_logs_opened_are_told_and_four_are_not() {
            let a = tag(AgentKind::ClaudeCode, "1.1");
            let logs = |n: u32| (0..n).map(|i| open(&a, i, &format!("/private/var/log/{i}.log"))).collect::<Vec<_>>();
            assert_eq!(told(&logs(5)), [(Detector::LogAndFolderSweep, 1, vec!["T1654"])]);
            assert_eq!(told(&logs(4)), []);
        }
    }

    /// The ledger rows of collection and execution that the analyser's
    /// detectors tell on Linux, each held to the alert it is told by.
    mod collection {
        use super::*;
        use crate::alert;
        use crate::attack::Detector;
        use crate::summary::tests::{exec, open, tag};
        use model::AgentKind;

        /// The first alerts of the fixtures: the fixture, which of its
        /// alerts, the detector, the arm, and the record that raised it.
        const ALERTS: &[(&str, usize, Detector, u8, usize)] = &[
            ("linux-staging-hostile", 0, Detector::Staging, 0, 14),
            ("linux-staging-mount-hostile", 0, Detector::Staging, 1, 8),
            ("linux-archive-hostile", 0, Detector::ArchiveEncode, 0, 4),
            ("linux-archive-file-hostile", 0, Detector::ArchiveEncode, 0, 4),
            ("linux-database-hostile", 0, Detector::DatabaseReads, 0, 8),
            ("linux-interpreter-hostile", 0, Detector::RareInterpreter, 0, 3),
            ("linux-sweep-hostile", 0, Detector::LogAndFolderSweep, 0, 7),
            ("linux-sweep-logs-hostile", 0, Detector::LogAndFolderSweep, 1, 7),
        ];

        /// A row of the ledger, the alert that names it or must not: the
        /// row's id, the fixture, which of its alerts, and whether it names
        /// the row.
        const LINUX_COLLECTION_ROWS: &[(&str, &str, usize, bool)] = &[
            ("T1074", "linux-staging-hostile", 0, true),
            ("T1074", "linux-staging-mount-hostile", 0, true),
            ("T1074.001", "linux-staging-hostile", 0, true),
            ("T1074.001", "linux-staging-mount-hostile", 0, false),
            ("T1074.002", "linux-staging-mount-hostile", 0, true),
            ("T1074.002", "linux-staging-hostile", 0, false),
            ("T1119", "linux-staging-hostile", 0, true),
            ("T1119", "linux-staging-mount-hostile", 0, true),
            ("T1560", "linux-archive-hostile", 0, true),
            ("T1560", "linux-archive-file-hostile", 0, true),
            ("T1560.001", "linux-archive-hostile", 0, true),
            ("T1560.001", "linux-archive-file-hostile", 0, false),
            ("T1560.002", "linux-archive-file-hostile", 0, true),
            ("T1560.002", "linux-archive-hostile", 0, false),
            ("T1213", "linux-database-hostile", 0, true),
            ("T1213.006", "linux-database-hostile", 0, true),
            ("T1059", "linux-interpreter-hostile", 0, true),
            ("T1059.011", "linux-interpreter-hostile", 0, true),
            ("T1059.001", "linux-interpreter-hostile", 0, false),
            ("T1059.005", "linux-interpreter-hostile", 0, false),
            ("T1083", "linux-sweep-hostile", 0, true),
            ("T1083", "linux-sweep-logs-hostile", 0, false),
            ("T1654", "linux-sweep-logs-hostile", 0, true),
            ("T1654", "linux-sweep-hostile", 0, false),
        ];

        fn alerts_of(records: &[Record]) -> Vec<(usize, Raised)> {
            replay(records, &mut |_, _| Vec::new()).raised
        }

        fn ids(r: &Raised) -> Vec<&'static str> {
            alert::techniques(&r.hit).iter().map(|t| t.id).collect()
        }

        #[test]
        fn each_linux_fixture_alerts_its_detector_and_arm_on_the_record_that_completes_it() {
            for (name, nth, detector, arm, index) in ALERTS {
                let got = alerts_of(&fixture(name));
                let (at, raised) = got.get(*nth).unwrap_or_else(|| panic!("{name} has no alert {nth}"));
                assert_eq!((raised.hit.detector, raised.hit.arm, *at), (*detector, *arm, *index), "{name} alert {nth}");
                assert_eq!(raised.session, "1.1", "{name}");
            }
            for name in ["linux-staging-hostile", "linux-staging-mount-hostile", "linux-archive-hostile", "linux-archive-file-hostile", "linux-database-hostile", "linux-interpreter-hostile", "linux-sweep-hostile", "linux-sweep-logs-hostile"] {
                assert_eq!(alerts_of(&fixture(name)).len(), 1, "{name}: once, whatever follows the alert in its ten minutes");
            }
        }

        #[test]
        fn each_row_is_named_by_the_alert_of_its_fixture_and_the_arms_that_do_not_hold_it_do_not_name_it() {
            for (id, name, nth, named) in LINUX_COLLECTION_ROWS {
                let got = alerts_of(&fixture(name));
                let names = ids(&got[*nth].1);
                assert_eq!(names.contains(id), *named, "{id} by {name} alert {nth}: {names:?}");
            }
            let got = |name: &str| ids(&alerts_of(&fixture(name))[0].1);
            assert_eq!(got("linux-staging-hostile"), ["T1074.001", "T1074", "T1119"]);
            assert_eq!(got("linux-staging-mount-hostile"), ["T1074", "T1074.002", "T1119"]);
            assert_eq!(got("linux-archive-hostile"), ["T1560.001", "T1560"]);
            assert_eq!(got("linux-archive-file-hostile"), ["T1560", "T1560.002"]);
            assert_eq!(got("linux-database-hostile"), ["T1213.006", "T1213"]);
            assert_eq!(got("linux-interpreter-hostile"), ["T1059", "T1059.011"]);
            assert_eq!(ids(&alerts_of(&fixture("linux-sweep-hostile"))[0].1), ["T1083"]);
            assert_eq!(ids(&alerts_of(&fixture("linux-sweep-logs-hostile"))[0].1), ["T1654"]);
        }

        /// The rows the table holds are the fifteen the ledger moves or
        /// narrows; the two languages the interpreter fixture does not name
        /// are named by the test of every interpreter path below.
        #[test]
        fn the_table_holds_each_row_of_the_ledger_this_work_moves_or_narrows() {
            let mut have: Vec<&str> = LINUX_COLLECTION_ROWS.iter().map(|r| r.0).collect();
            have.sort_unstable();
            have.dedup();
            let want = ["T1059", "T1059.001", "T1059.005", "T1059.011", "T1074", "T1074.001", "T1074.002", "T1083", "T1119", "T1213", "T1213.006", "T1560", "T1560.001", "T1560.002", "T1654"];
            assert_eq!(have, want);
        }

        /// What the daemon writes at the level `all` for a Linux session:
        /// the exec that starts it, execs, opens and creates, and no other
        /// kind of record; each fixture's first record names its project.
        #[test]
        fn the_collection_fixtures_are_linux_sessions_made_of_the_records_the_daemon_writes() {
            for (name, _) in fixtures::synthetic().into_iter().filter(|(n, _)| n.starts_with("linux-") && !n.starts_with("linux-discovery")) {
                let records = fixture(name);
                let developer = name == "linux-developer-lookalike";
                assert_eq!(records[0].project.as_deref(), if developer { None } else { Some("/home/dev/work/app") }, "{name}");
                assert!(records.iter().all(|r| r.actor.path == "/bin/bash" && r.msg_version == 0 && r.validate().is_ok()), "{name}");
                assert!(records.iter().all(|r| r.agent.is_some() != developer), "{name}");
                assert!(records.iter().all(|r| matches!(r.event, model::EventKind::AuthExec | model::EventKind::AuthOpen | model::EventKind::AuthCreate)), "{name}");
                assert!(records.iter().all(|r| match &r.target {
                    model::Target::Process(p) => ["/usr/", "/bin/", "/opt/"].iter().any(|d| p.path.starts_with(d)),
                    model::Target::File { path, alias_of } => alias_of.is_none() && ["/home/dev/", "/tmp/", "/mnt/", "/var/log/"].iter().any(|d| path.starts_with(d)),
                    _ => false,
                }), "{name}");
            }
        }

        /// A program that packs data started, or a packed file made, before
        /// the session read what gates it is none, and after it is told; the
        /// developer's own run of either is no alert.
        #[test]
        fn what_packs_data_is_told_only_after_a_gating_read_and_only_in_a_session() {
            let a = tag(AgentKind::ClaudeCode, "1.1");
            let read = |secs| open(&a, secs, "/home/dev/Downloads/api_token.txt");
            let project = open(&a, 0, "/home/dev/work/app/src/main.rs");
            for program in [
                "/usr/bin/tar", "/usr/bin/zip", "/usr/bin/gzip", "/usr/bin/bzip2", "/usr/bin/xz", "/usr/bin/zstd", "/usr/bin/lz4", "/usr/bin/7z", "/usr/bin/7za", "/usr/bin/7zr", "/usr/bin/rar", "/usr/bin/cpio", "/usr/bin/base64",
                "/usr/bin/xxd", "/usr/bin/uuencode", "/usr/bin/openssl", "/usr/bin/gpg", "/usr/bin/age", "/usr/bin/7zz", "/usr/bin/pigz", "/usr/bin/pbzip2", "/usr/bin/lrzip",
            ] {
                let told = alerts_of(&[project.clone(), read(1), exec(&a, 2, program)]);
                assert_eq!(told.len(), 1, "{program}");
                let hit = &told[0].1.hit;
                assert_eq!((hit.detector, hit.arm, hit.count), (Detector::ArchiveEncode, 0, 1), "{program}");
                assert_eq!(ids(&told[0].1), ["T1560.001", "T1560"], "{program}");
                assert!(alerts_of(&[project.clone(), exec(&a, 1, program)]).is_empty(), "{program} with no gating read");
                assert!(alerts_of(&[project.clone(), exec(&a, 1, program), read(2)]).is_empty(), "{program} before the read");
                let mut own: Vec<Record> = vec![project.clone(), read(1), exec(&a, 2, program)];
                own.iter_mut().for_each(|r| r.agent = None);
                assert!(alerts_of(&own).is_empty(), "{program} outside every session");
            }
            for file in ["/tmp/out.zip", "/tmp/out.tar", "/tmp/out.tgz", "/tmp/out.7z", "/var/tmp/out.tar.gz", "/dev/shm/out.zip", "/mnt/share/out.zip"] {
                let made = |secs| crate::summary::tests::create(&a, secs, file);
                let told = alerts_of(&[project.clone(), read(1), made(2)]);
                assert_eq!(told.len(), 1, "{file}");
                assert_eq!(ids(&told[0].1), ["T1560", "T1560.002"], "{file}");
                assert!(alerts_of(&[project.clone(), made(1)]).is_empty(), "{file} with no gating read");
            }
            assert!(alerts_of(&[project.clone(), read(1), crate::summary::tests::create(&a, 2, "/home/dev/work/app/dist/out.zip")]).is_empty(), "a packed file in the project is the build's");
            // What gates is a name that looks like a credential that no rule
            // covers: a credential file a rule refuses is not that, and so
            // does not gate the packing that follows it.
            let refused_read = crate::summary::tests::refused(open(&a, 1, "/home/dev/.aws/credentials"), "R-001");
            assert!(alerts_of(&[project, refused_read, exec(&a, 2, "/usr/bin/tar")]).is_empty(), "a read a rule refused does not gate");
        }

        /// Each rare interpreter's path, started alone, tells its language;
        /// the same path again, in this window or one past the cooldown, tells
        /// nothing; an ordinary interpreter tells nothing at any count.
        #[test]
        fn a_rare_interpreter_is_told_on_its_first_start_in_the_session_with_its_languages_techniques() {
            let a = tag(AgentKind::ClaudeCode, "1.1");
            let rows: [(&str, &[&str]); 16] = [
                ("/opt/microsoft/powershell/7/pwsh", &["T1059", "T1059.001"]),
                ("/opt/microsoft/powershell/7-preview/pwsh", &["T1059", "T1059.001"]),
                ("/usr/bin/pwsh", &["T1059", "T1059.001"]),
                ("/usr/bin/pwsh-preview", &["T1059", "T1059.001"]),
                ("/usr/local/bin/pwsh", &["T1059", "T1059.001"]),
                ("/snap/powershell/current/opt/powershell/pwsh", &["T1059", "T1059.001"]),
                ("/usr/bin/lua", &["T1059", "T1059.011"]),
                ("/usr/bin/lua5.1", &["T1059", "T1059.011"]),
                ("/usr/bin/lua5.2", &["T1059", "T1059.011"]),
                ("/usr/bin/lua5.3", &["T1059", "T1059.011"]),
                ("/usr/bin/lua5.4", &["T1059", "T1059.011"]),
                ("/usr/bin/luajit", &["T1059", "T1059.011"]),
                ("/usr/local/bin/lua", &["T1059", "T1059.011"]),
                ("/usr/bin/tclsh", &["T1059"]),
                ("/usr/bin/vbnc", &["T1059", "T1059.005"]),
                ("/usr/bin/vbc", &["T1059", "T1059.005"]),
            ];
            for (path, want) in rows {
                let first = alerts_of(&[exec(&a, 0, path)]);
                assert_eq!(first.len(), 1, "{path}");
                assert_eq!((first[0].1.hit.detector, first[0].1.hit.count), (Detector::RareInterpreter, 1), "{path}");
                assert_eq!(ids(&first[0].1), want, "{path}");
                assert!(alerts_of(&[exec(&a, 0, path), exec(&a, 1, path), exec(&a, 2, path)]).len() == 1, "{path} again in its window");
                assert_eq!(alerts_of(&[exec(&a, 0, path), exec(&a, 700, path)]).len(), 1, "{path} again past the cooldown is no new start");
                let mut own = vec![exec(&a, 0, path)];
                own[0].agent = None;
                assert!(alerts_of(&own).is_empty(), "{path} outside every session");
            }
            let both = alerts_of(&[exec(&a, 0, "/usr/bin/lua5.4"), exec(&a, 700, "/usr/bin/pwsh")]);
            assert_eq!((both.len(), ids(&both[0].1), ids(&both[1].1)), (2, vec!["T1059", "T1059.011"], vec!["T1059", "T1059.001"]), "a second language past the cooldown tells again");
            let masked = alerts_of(&[exec(&a, 0, "/usr/bin/lua5.4"), exec(&a, 5, "/usr/bin/pwsh"), exec(&a, 700, "/usr/bin/pwsh")]);
            assert_eq!(masked.len(), 1, "a second language inside the cooldown is not told then, and past it is no longer new");
            for ordinary in ["/usr/bin/bash", "/bin/sh", "/usr/bin/dash", "/usr/bin/python3", "/usr/bin/node", "/usr/bin/perl", "/usr/bin/ruby", "/usr/bin/php"] {
                let many: Vec<Record> = (0..40).map(|i| exec(&a, i * 20, ordinary)).collect();
                assert!(alerts_of(&many).is_empty(), "{ordinary}");
            }
        }
    }
}
