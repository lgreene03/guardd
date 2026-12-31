//! The crate builds for the host and calls no system of any kind: nothing in a
//! source file but the description of the real one reaches an operating
//! system, and the crate has the three dependencies it is allowed.

use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn sources() -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).expect("a source folder reads") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let mut out = Vec::new();
    walk(&root().join("src"), &mut out);
    out.sort();
    out
}

/// What a source may not hold: a call into an operating system, a target
/// switch or the crate that would make one.
const FORBIDDEN: &[&str] = &["std::os", "libc", "cfg(unix)", "cfg(windows)", "target_os", "target_family", "windows_sys", "windows-sys", "extern \"system\"", "std::process::Command"];

#[test]
fn no_source_but_the_description_of_the_real_one_reaches_a_system() {
    let files = sources();
    assert!(files.len() >= 3, "{files:?}");
    for file in &files {
        if file.file_name().is_some_and(|n| n == "real.rs") {
            continue;
        }
        let text = fs::read_to_string(file).expect("a source reads");
        for bad in FORBIDDEN {
            let at = text.lines().position(|l| l.contains(bad));
            assert!(at.is_none(), "{} line {}: {bad}", file.display(), at.map_or(0, |i| i + 1));
        }
    }
}

/// The real system is described and not written: the file holds comments only,
/// and no item.
#[test]
fn the_real_system_is_described_and_not_written() {
    let text = fs::read_to_string(root().join("src/real.rs")).expect("real.rs reads");
    assert!(text.lines().count() > 3);
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        assert!(line.is_empty() || line.starts_with("//!") || line.starts_with("//"), "line {}: {line}", i + 1);
    }
    let lib = fs::read_to_string(root().join("src/lib.rs")).expect("lib.rs reads");
    assert!(lib.lines().any(|l| l.trim() == "mod real;"), "real.rs is declared, and private");
}

/// The tables of a manifest that name a dependency, with the names in them.
fn dependencies(manifest: &str) -> Vec<(String, String)> {
    let mut table = String::new();
    let mut out = Vec::new();
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            table = line.trim_matches(['[', ']']).to_owned();
        } else if table.contains("dependencies") && !line.is_empty() && !line.starts_with('#') {
            let name = line.split(['=', '.', ' ']).next().unwrap_or("");
            out.push((table.clone(), name.to_owned()));
        }
    }
    out
}

#[test]
fn the_crate_depends_on_the_workspace_crates_it_reads_and_on_nothing_else() {
    let manifest = fs::read_to_string(root().join("Cargo.toml")).expect("the manifest reads");
    let found = dependencies(&manifest);
    assert_eq!(found, [("dependencies".to_owned(), "model".to_owned()), ("dependencies".to_owned(), "lineage".to_owned()), ("dependencies".to_owned(), "policy".to_owned())]);
    assert!(!manifest.contains("target."), "no target-specific table");
    assert!(!manifest.contains("[features]"));
    assert!(!manifest.contains("version = \""), "no dependency has a version of its own");
}

/// The reader of a manifest sees a dependency in any of the tables.
#[test]
fn the_reader_of_the_manifest_sees_every_table() {
    let m = "[package]\nname = \"x\"\n[dependencies]\nmodel.workspace = true\n# a note\nlibc = \"0.2\"\n[dev-dependencies]\nserde_json = \"1\"\n[target.'cfg(windows)'.dependencies]\nwindows-sys = \"0\"\n";
    let found = dependencies(m);
    let names: Vec<&str> = found.iter().map(|(_, n)| n.as_str()).collect();
    assert_eq!(names, ["model", "libc", "serde_json", "windows-sys"]);
}
