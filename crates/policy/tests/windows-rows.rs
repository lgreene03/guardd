//! Every row of the attack map that the Windows tables answer for is named by a
//! table entry, or by a list that says why none can.
//!
//! The rows are the fixture's, written from the map by `scripts/windows-rows.py`,
//! which fails when the map and the fixture differ. The groups are the map's
//! own: the rows a process start, a registry key, a file place or a handle would
//! judge.

use std::collections::{BTreeMap, BTreeSet};

use policy::win::{places, reach, regplaces, tools};

const FIXTURE: &str = include_str!("windows-row-ids.txt");

/// The groups the tables answer for.
const GROUPS: [&str; 4] = ["PROC", "REG", "FILE", "HANDLE"];

fn fixture() -> BTreeMap<&'static str, &'static str> {
    FIXTURE
        .lines()
        .map(|l| {
            let (id, group) = l.split_once('\t').unwrap_or_else(|| panic!("{l:?} is not an id and a group"));
            (id, group)
        })
        .collect()
}

/// Every table that names rows, and every list that says none can.
fn named() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![("places", places::rows()), ("regplaces", regplaces::rows()), ("tools", tools::rows()), ("reach", reach::rows())]
}

fn no_mechanism() -> Vec<(&'static str, &'static [(&'static str, &'static str)])> {
    vec![("places", places::NO_MECHANISM), ("regplaces", regplaces::NO_KEY), ("tools", tools::NO_MECHANISM), ("reach", reach::NO_MECHANISM)]
}

#[test]
fn the_fixture_is_the_maps_rows_by_group() {
    let f = fixture();
    assert_eq!(f.len(), FIXTURE.lines().count(), "an id twice");
    let count = |g: &str| f.values().filter(|v| **v == g).count();
    assert_eq!(GROUPS.map(count), [42, 40, 25, 19]);
    assert_eq!(f.len(), 479);
    for g in f.values() {
        assert!(["PROC", "REG", "FILE", "HANDLE", "WFP", "NET", "ANALYSER", "RULES", "PRECOMP", "NONE"].contains(g), "{g}");
    }
}

/// Every row of the four groups is named by a table entry, or by a list that
/// says none can. A table that names a row and says in its own list that it has
/// none for it contradicts itself; another table's list may say what that table
/// cannot name while a second names the row, as the registry's does of a WMI
/// subscription that the tools' table names. The tools' list and the handles'
/// are tighter: they hold no row any table names.
#[test]
fn every_row_is_named_or_said_to_have_no_mechanism() {
    let f = fixture();
    let named = named();
    let none = no_mechanism();
    let mut left: Vec<String> = Vec::new();
    let mut how: BTreeMap<&str, usize> = BTreeMap::new();
    for (id, group) in &f {
        if !GROUPS.contains(group) {
            continue;
        }
        let by: Vec<&str> = named.iter().filter(|(_, rows)| rows.contains(id)).map(|(t, _)| *t).collect();
        let no: Vec<&str> = none.iter().filter(|(_, l)| l.iter().any(|(r, _)| r == id)).map(|(t, _)| *t).collect();
        if let Some(t) = by.iter().find(|t| no.contains(t)) {
            left.push(format!("{id} ({group}): the {t} table names it and says it has none"));
        }
        if let Some(t) = no.iter().find(|t| ["tools", "reach"].contains(t) && !by.is_empty()) {
            left.push(format!("{id} ({group}): the {t} list says no table can, and {by:?} names it"));
        }
        match (by.is_empty(), no.is_empty()) {
            (true, true) => left.push(format!("{id} ({group}): named by no table and on no list")),
            (false, _) => *how.entry("named").or_default() += 1,
            (true, false) => *how.entry("no mechanism").or_default() += 1,
        }
    }
    assert!(left.is_empty(), "{}", left.join("\n"));
    assert_eq!(how.values().sum::<usize>(), 126);
    assert!(how.get("named").copied().unwrap_or(0) > 60 && how.get("no mechanism").copied().unwrap_or(0) > 15, "{how:?}");
}

/// A row a table names exists, so a mistyped one is found.
#[test]
fn every_row_a_table_names_is_in_the_map() {
    let f = fixture();
    for (table, rows) in named() {
        for r in rows {
            assert!(f.contains_key(r), "{table} names {r}, which the map does not hold as not built");
        }
    }
    for (table, list) in no_mechanism() {
        for (r, why) in list {
            assert!(f.contains_key(r), "{table} says {r} has no mechanism, which the map does not hold as not built");
            assert!(GROUPS.contains(&f[r]), "{table} lists {r}, which is not of the four groups: {}", f[r]);
            assert!(!why.is_empty() && why.is_ascii() && !why.contains("  "), "{r}: {why}");
        }
    }
}

/// The lists a person is to review: how many rows each says have no mechanism,
/// so that a row added to one changes this test and is seen.
#[test]
fn the_no_mechanism_lists_are_pinned() {
    let counts: Vec<(&str, usize)> = no_mechanism().iter().map(|(t, l)| (*t, l.len())).collect();
    assert_eq!(counts, [("places", 14), ("regplaces", 7), ("tools", 20), ("reach", 2)]);
    // No row is on two of them.
    let mut seen = BTreeSet::new();
    for (_, l) in no_mechanism() {
        for (r, _) in l {
            assert!(seen.insert(*r), "{r} on two lists");
        }
    }
}

/// The fixture is the map's, checked by the script that writes it, so that it cannot drift:
/// the script's `--check` fails if they differ. Where no `python3` is, it fails where `CI` is set, since a
/// fixture that drifted must not pass there, and is skipped on a developer machine with a named message.
#[test]
fn the_script_finds_the_fixture_the_maps() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let run = std::process::Command::new("python3").arg("-I").arg("scripts/windows-rows.py").arg("--check").current_dir(&root).output();
    match run {
        Ok(out) => assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            assert!(std::env::var_os("CI").is_none(), "windows-rows: python3 is not installed, and CI is set, so the fixture was not checked against the map");
            eprintln!("windows-rows: SKIPPED, python3 is not installed, so the fixture was not checked against the map");
        }
        Err(e) => panic!("python3 would not run: {e}"),
    }
}
