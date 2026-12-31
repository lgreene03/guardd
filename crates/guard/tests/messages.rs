//! What Guard's programs and installers print, held to stand alone: an
//! installed copy has none of the repository's pages.

use std::path::{Path, PathBuf};

fn sources(at: &Path, found: &mut Vec<PathBuf>) {
    if at.is_dir() {
        for e in std::fs::read_dir(at).unwrap_or_else(|e| panic!("{}: {e}", at.display())) {
            sources(&e.unwrap().path(), found);
        }
    } else if at.extension().is_some_and(|x| ["rs", "txt", "sh", "swift", "js"].iter().any(|e| x == *e)) {
        found.push(at.to_owned());
    }
}

/// Whether `text` names a page of `docs/`, however it is quoted or ended.
fn names_a_page(text: &str) -> bool {
    text.match_indices("docs/").any(|(at, _)| {
        let name = text[at..].split(|c: char| !(c.is_ascii_alphanumeric() || "._/-".contains(c))).next();
        name.is_some_and(|n| n.contains(".md"))
    })
}

/// The lines of `source` a reader may be shown, each with its number: not a
/// comment, nor one that reads or packs a page. A string carried over to the
/// next line is one line, as it is printed.
fn shown(source: &str, comment: &str) -> Vec<(usize, String)> {
    let mut lines: Vec<(usize, String)> = vec![];
    let mut carried = false;
    for (n, line) in source.lines().enumerate() {
        let text = line.trim_start();
        if !carried && text.starts_with(comment) {
            continue;
        }
        let (text, on) = text.strip_suffix('\\').map_or((text, false), |t| (t, true));
        match lines.last_mut().filter(|_| carried) {
            Some((_, last)) => last.push_str(text),
            None => lines.push((n + 1, text.to_owned())),
        }
        carried = on;
    }
    lines.retain(|(_, l)| !["include_str!", "read_to_string", "gzip -9n"].iter().any(|r| l.contains(r)));
    lines
}

#[test]
fn a_page_is_seen_however_a_message_names_it() {
    for said in [
        "told by its address alone (docs/linux-network.md, section 8)\";",
        "See docs/ci.md.",
        "\\\"docs/ci.md\\\"",
        "docs/ci.md\\n",
        "docs/ci.md's words",
        "docs/ci.md\u{2019}s words",
        "[docs/ci.md#part]",
        "\u{201c}docs/ci.md\u{201d}",
    ] {
        assert!(names_a_page(said), "{said}");
    }
    assert!(!names_a_page("the docs/ folder") && !names_a_page("docs/img/logo.png"));
    let split = shown("say(\"alone (docs/linux-\\\n     network.md)\");\n// docs/ci.md\nlet d = include_str!(\"docs/ci.md\");\n", "//");
    assert_eq!(split.len(), 1, "{split:?}");
    assert!(split[0].0 == 1 && names_a_page(&split[0].1), "{split:?}");
}

#[test]
fn no_message_sends_its_reader_to_a_page_they_do_not_have() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).unwrap();
    let mut files = vec![];
    for e in std::fs::read_dir(root.join("crates")).unwrap() {
        let src = e.unwrap().path().join("src");
        if src.is_dir() {
            sources(&src, &mut files);
        }
    }
    let crates = files.len();
    for other in ["app/Sources", "action/lib", "action/main.js", "action/pre.js", "action/post.js", "packaging/guard-setup.sh", "packaging/linux/guard-setup.sh", "packaging/linux/selfhosted/install.sh"] {
        let before = files.len();
        sources(&root.join(other), &mut files);
        assert!(files.len() > before, "{other}");
    }
    assert!(crates > 100, "{crates} files");
    let mut named = vec![];
    for f in files {
        let comment = if f.extension().is_some_and(|x| x == "sh") { "#" } else { "//" };
        for (n, line) in shown(&std::fs::read_to_string(&f).unwrap(), comment) {
            if names_a_page(&line) {
                named.push(format!("{}:{n}: {line}", f.display()));
            }
        }
    }
    assert!(named.is_empty(), "say it in the message instead:\n{}", named.join("\n"));
}
