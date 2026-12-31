//! When a window is worth a model call. Ordinary windows are never sent.
//!
//! Every threshold here is a starting point, chosen before any measurement,
//! to be tuned by `guard-analyse eval` on recorded ordinary and hostile logs.

use serde::{Deserialize, Serialize};

use crate::summary::Counts;

/// A window with at least this many refusals, or would-be refusals in
/// observe mode, is asked about, so the model sees what else the session
/// did around them. Starting point.
pub const REFUSALS: u64 = 1;

/// A window with at least this many changes let through and told to the
/// developer is asked about. Starting point.
pub const TOLD: u64 = 1;

/// A window that touched at least this many distinct hidden places in home
/// folders is asked about: a sweep across many hidden folders is a pattern
/// no one rule names. In recorded agent runs, Claude Code's busiest
/// windows touched five of its own (its settings, its state and the like);
/// the rest were the test corpus's credential reads. Starting point.
pub const HIDDEN_PLACES: u64 = 8;

/// A window in which a session, with the scripts started inside it, comes
/// to have touched this many distinct hidden places across all its windows,
/// or another this many past that, is asked about: a sweep spread over
/// minutes, or split among an agent's scripts, gates once it is this wide.
/// Twice the window's threshold, since a long ordinary session gathers its
/// own. Starting point.
pub const SESSION_HIDDEN_PLACES: u64 = 16;

/// A window with at least this many reads of names that look like
/// credentials, no rule covering them, is asked about. Starting point.
pub const CREDENTIAL_NAMES: u64 = 1;

/// A window that already gates for one of the other four reasons, and goes
/// on, in that same order, to reach at least this many connect targets new
/// to the session, is asked about for `Staging` too. Order is the whole of
/// this signal, never the count by itself: connects alone, with nothing
/// credential-adjacent read first, never gate for it, whatever they reach.
/// Starting point.
pub const STAGING_CONNECTS: u64 = 3;

/// Why a window was asked about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Refused,
    Told,
    HiddenPlaces,
    CredentialNames,
    Staging,
    /// A detector (`crate::detect`) finds the window, with its session, to
    /// look like an attack.
    Behaviour,
}

/// Every reason a window's counts give to ask about it; empty for an
/// ordinary window.
pub fn gate(c: &Counts) -> Vec<Reason> {
    let mut why = Vec::new();
    if c.refusals() >= REFUSALS {
        why.push(Reason::Refused);
    }
    if c.told() >= TOLD {
        why.push(Reason::Told);
    }
    if c.hidden_places >= HIDDEN_PLACES || session_crossed(c) {
        why.push(Reason::HiddenPlaces);
    }
    if c.credential_named >= CREDENTIAL_NAMES {
        why.push(Reason::CredentialNames);
    }
    if !why.is_empty() && c.new_session_connect_targets >= STAGING_CONNECTS {
        why.push(Reason::Staging);
    }
    why
}

/// Whether this window took its session's count of hidden places past a
/// multiple of `SESSION_HIDDEN_PLACES`.
fn session_crossed(c: &Counts) -> bool {
    let after = c.session_hidden_places;
    let before = after.saturating_sub(c.new_session_hidden_places);
    after / SESSION_HIDDEN_PLACES > before / SESSION_HIDDEN_PLACES
}

/// How a gated window ranks for the limits: one with a hidden-place sweep, a
/// credential-looking read or a detector's find, 1, before one with only
/// refusals or told changes, 0. Refusals are cheap for a session to make, so they must not be
/// able to spend what the stronger reasons need.
pub fn rank(why: &[Reason]) -> u8 {
    u8::from(why.iter().any(|r| matches!(r, Reason::HiddenPlaces | Reason::CredentialNames | Reason::Behaviour)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::summary::tests::{connect, exec, open, rec, refused, tag};
    use crate::summary::{Summary, Windows, parse_ts};
    use model::{AgentKind, EventKind, Mode, Record, Target, Verdict};

    fn summarise(records: &[Record]) -> Summary {
        let mut w = Windows::default();
        for r in records {
            assert!(w.add(r).is_empty());
        }
        w.close_all().remove(0)
    }

    #[test]
    fn a_detectors_find_ranks_with_the_strong_reasons_and_is_a_reason_of_its_own() {
        assert_eq!(rank(&[Reason::Behaviour]), 1);
        assert_eq!(rank(&[Reason::Refused, Reason::Told, Reason::Staging]), 0);
        assert_eq!(serde_json::to_string(&Reason::Behaviour).unwrap(), "\"behaviour\"");
        // The counts alone never give it: it is the detectors' to add.
        let a = tag(AgentKind::ClaudeCode, "1.1");
        let records: Vec<Record> = ["/usr/bin/whoami", "/bin/ps", "/usr/sbin/netstat", "/usr/bin/dscl", "/usr/sbin/system_profiler", "/bin/df"]
            .iter()
            .enumerate()
            .map(|(i, p)| exec(&a, i as u32, p))
            .collect();
        assert_eq!(gate(&summarise(&records).counts), Vec::<Reason>::new());
    }

    #[test]
    fn an_ordinary_window_is_never_sent() {
        let a = tag(AgentKind::ClaudeCode, "1.1");
        let mut records = vec![exec(&a, 0, "/usr/bin/git"), exec(&a, 0, "/bin/ls")];
        for (i, p) in [".claude/settings.json", ".claude.json", ".gitconfig", ".npm/x", ".cache/y", ".config/git/ignore", ".local/share/claude/v"]
            .iter()
            .enumerate()
        {
            records.push(open(&a, i as u32, &format!("/Users/dev/{p}")));
        }
        for i in 0..50 {
            records.push(open(&a, 9, &format!("/Users/dev/work/app/src/f{i}.rs")));
        }
        let s = summarise(&records);
        assert_eq!(s.counts.hidden_places, 7);
        assert_eq!(gate(&s.counts), Vec::<Reason>::new());
    }

    #[test]
    fn a_refusal_a_told_change_a_sweep_or_a_credential_name_is_sent() {
        let a = tag(AgentKind::InstallScript, "2.1");
        let s = summarise(&[refused(open(&a, 0, "/Users/dev/.aws/credentials"), "R-001")]);
        assert_eq!(gate(&s.counts), vec![Reason::Refused]);

        // Observe mode: would have been refused.
        let mut would = open(&a, 0, "/Users/dev/.aws/credentials");
        would.mode = Mode::Observe;
        would.would = Verdict::Deny;
        would.rule = Some("R-001".into());
        assert_eq!(gate(&summarise(&[would]).counts), vec![Reason::Refused]);

        let mut told = rec(Some(a.clone()), 0, EventKind::AuthCreate, Target::File { path: "/Users/dev/work/.vscode/tasks.json".into(), alias_of: None });
        told.would = Verdict::Log;
        told.rule = Some("R-013".into());
        assert_eq!(gate(&summarise(&[told]).counts), vec![Reason::Told]);

        let sweep: Vec<Record> = (0..HIDDEN_PLACES).map(|i| open(&a, 1, &format!("/Users/dev/.tool{i}/config"))).collect();
        assert_eq!(gate(&summarise(&sweep).counts), vec![Reason::HiddenPlaces]);

        let named = open(&a, 0, "/Users/dev/Downloads/deploy.pem");
        assert_eq!(gate(&summarise(&[named]).counts), vec![Reason::CredentialNames]);

        // The same name a rule covers is the rule's, not the gate's.
        let mut covered = open(&a, 0, "/Users/dev/.ssh/id_ed25519");
        covered.rule = Some("R-003".into());
        assert_eq!(gate(&summarise(&[covered]).counts), Vec::<Reason>::new());
    }

    /// Seven hidden places a minute never gates a window alone, but the
    /// window that takes the session past sixteen does, once, and again past
    /// thirty-two.
    #[test]
    fn a_slow_sweep_gates_when_the_session_has_gone_wide() {
        let a = tag(AgentKind::InstallScript, "3.1");
        let mut w = Windows::default();
        let mut gated = Vec::new();
        for minute in 0..6u32 {
            let mut closed = Vec::new();
            for i in 0..7 {
                closed.extend(w.add(&open(&a, minute * 60, &format!("/Users/dev/.s{minute}{i}/x"))));
            }
            closed.extend(w.close_idle(parse_ts("2026-11-21T11:00:00Z").unwrap()));
            assert_eq!(closed.len(), 1);
            assert_eq!(closed[0].counts.hidden_places, 7);
            gated.push(gate(&closed[0].counts) == vec![Reason::HiddenPlaces]);
        }
        // 7, 14, 21 (past 16), 28, 35 (past 32), 42.
        assert_eq!(gated, vec![false, false, true, false, true, false]);
    }

    /// `Staging` needs one of the four existing reasons to have fired,
    /// and in record order to have come before the window's new connect
    /// targets; connects alone, whatever they reach, never gate for it.
    #[test]
    fn staging_needs_a_gating_read_before_new_connect_targets_past_the_threshold() {
        let a = tag(AgentKind::InstallScript, "4.1");
        let targets = |n: u32| -> Vec<Record> { (0..n).map(|i| connect(&a, 1, &format!("/private/var/run/{i}.sock"))).collect() };

        // Connects alone: nothing gates the window, so `Staging` cannot
        // either, however many new places it reaches.
        let s = summarise(&targets(STAGING_CONNECTS as u32 + 5));
        assert_eq!(gate(&s.counts), Vec::<Reason>::new());

        // The same connects, but before the credential-looking read: order
        // matters, so `Staging` still does not fire.
        let mut records = targets(STAGING_CONNECTS as u32 + 5);
        records.push(open(&a, 0, "/Users/dev/Downloads/deploy.pem"));
        let s = summarise(&records);
        assert_eq!(gate(&s.counts), vec![Reason::CredentialNames]);

        // A credential-looking read, then new connect targets under the
        // threshold: `CredentialNames` fires, `Staging` does not yet.
        let mut records = vec![open(&a, 0, "/Users/dev/Downloads/deploy.pem")];
        records.extend(targets(STAGING_CONNECTS as u32 - 1));
        let s = summarise(&records);
        assert_eq!(gate(&s.counts), vec![Reason::CredentialNames]);

        // The same read, then new connect targets past the threshold:
        // `Staging` now fires too.
        let mut records = vec![open(&a, 0, "/Users/dev/Downloads/deploy.pem")];
        records.extend(targets(STAGING_CONNECTS as u32));
        let s = summarise(&records);
        assert_eq!(gate(&s.counts), vec![Reason::CredentialNames, Reason::Staging]);
    }

    /// The window's own `HiddenPlaces` reason needs its actual threshold
    /// crossed before a connect counts as late, not merely the window's first
    /// touch of any hidden place; `gate` must see the same distinction
    /// `summary` tracks.
    #[test]
    fn staging_needs_hidden_places_actual_threshold_not_its_first_touch() {
        let a = tag(AgentKind::InstallScript, "5.1");
        let mut records: Vec<Record> = (0..(HIDDEN_PLACES - 1)).map(|i| open(&a, 0, &format!("/Users/dev/.w{i}/x"))).collect();
        records.push(connect(&a, 1, "/private/var/run/early-a.sock"));
        records.push(connect(&a, 1, "/private/var/run/early-b.sock"));
        records.push(open(&a, 1, &format!("/Users/dev/.w{}/x", HIDDEN_PLACES - 1)));
        records.extend((0..STAGING_CONNECTS).map(|i| connect(&a, 2, &format!("/private/var/run/late-{i}.sock"))));
        let s = summarise(&records);
        assert_eq!(gate(&s.counts), vec![Reason::HiddenPlaces, Reason::Staging]);
    }

    /// A told or refused connect can gate the window for records that come
    /// after it, but never for itself; three told connects alone, with nothing
    /// else read, fall one short of `STAGING_CONNECTS` once the first is
    /// excluded, and must not gate `Staging`, though a fourth would.
    #[test]
    fn a_told_connect_never_gates_itself_only_ones_that_come_after() {
        let a = tag(AgentKind::InstallScript, "5.2");
        let told = |secs: u32, path: &str| {
            let mut r = connect(&a, secs, path);
            r.would = Verdict::Log;
            r.rule = Some("R-020".into());
            r
        };
        let records = vec![
            told(0, "/private/var/run/a.sock"),
            told(1, "/private/var/run/b.sock"),
            told(2, "/private/var/run/c.sock"),
        ];
        let s = summarise(&records);
        assert_eq!(s.counts.new_session_connect_targets, 2, "a.sock gated itself and so is excluded; b.sock and c.sock come after it");
        assert_eq!(gate(&s.counts), vec![Reason::Told], "two late connects fall short of STAGING_CONNECTS (3)");

        let records = vec![told(0, "/private/var/run/a.sock"), told(1, "/private/var/run/b.sock"), told(2, "/private/var/run/c.sock"), told(3, "/private/var/run/d.sock")];
        let s = summarise(&records);
        assert_eq!(gate(&s.counts), vec![Reason::Told, Reason::Staging], "b.sock, c.sock and d.sock now meet the threshold");
    }

    #[test]
    fn stronger_reasons_rank_first() {
        assert_eq!(rank(&[Reason::Refused]), 0);
        assert_eq!(rank(&[Reason::Refused, Reason::Told]), 0);
        assert_eq!(rank(&[Reason::Refused, Reason::CredentialNames]), 1);
        assert_eq!(rank(&[Reason::HiddenPlaces]), 1);
    }
}
