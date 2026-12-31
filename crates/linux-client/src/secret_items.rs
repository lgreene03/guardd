//! The Secret Service items each credential's own tool owns,
//! `--secret-items-file`: one line a mapping, `NAME ATTRIBUTE=VALUE...`,
//! NAME a consumer's, as the
//! consumers file names it, and each pair a lookup attribute an item of
//! that tool's has, matched by case-sensitive equality as the Secret
//! Service matches them (the Secret Service API, "Lookup Attributes"). An
//! item, or a search, is the tool's when it has every attribute of one of
//! its lines. A space, `%` or `=` in a name, and a space or `%` in a value,
//! is written `%XX`. Blank lines and lines starting with `#` are passed
//! over. The installer writes the file empty, so no item is any tool's and
//! every session is refused the Secret Service until the developer, as
//! root, maps one. Whoever can write it says which programs may read which
//! secrets from a session, so it is taken only while it and every folder
//! above it are root's alone, as the consumers file is (`consumers.rs`).

use crate::bus_wire::{Attributes, MAX_ATTRIBUTES, MAX_TEXT};
use crate::binding::{Meta, ProcFiles, Reader};

/// The most mappings taken; the rest are left out, said.
pub const MAX_MAPPINGS: usize = 64;

/// One line: a consumer, by its name, and the attributes its items have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapped {
    pub consumer: String,
    pub attributes: Attributes,
}

/// What the file gave, and a line each for the log of what was left out.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Loaded {
    pub mapped: Vec<Mapped>,
    pub notes: Vec<String>,
}

// ---- implementation ----

/// `%XX` read as the byte it stands for; the rest as it is.
fn unescape(s: &str) -> Result<String, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = b.get(i + 1..i + 3).and_then(|h| std::str::from_utf8(h).ok()).filter(|h| h.bytes().all(|c| c.is_ascii_hexdigit()));
            let Some(hex) = hex else {
                return Err(format!("{} is not an escape", &s[i..(i + 3).min(s.len())]));
            };
            out.push(u8::from_str_radix(hex, 16).map_err(|_| format!("%{hex} is not an escape"))?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| format!("{s} is not UTF-8 once read"))
}

/// One line's mapping, or why it maps nothing.
fn line(text: &str) -> Result<Mapped, String> {
    let mut words = text.split_whitespace();
    let name = words.next().unwrap_or_default();
    match policy::Consumer::parse(&format!("{name}:platform:x")) {
        Ok(c) if c.credential == policy::Credential::SshKey => {
            return Err("ssh is never mapped: sessions use SSH keys only through the developer's SSH agent".into());
        }
        Ok(_) => {}
        Err(_) => return Err(format!("{name:?} is no consumer (git, gh, aws, npm, netrc, registry, kubectl, docker or terraform)")),
    }
    let mut attributes: Attributes = Vec::new();
    for pair in words {
        let Some((n, v)) = pair.split_once('=') else {
            return Err(format!("{pair:?} is not ATTRIBUTE=VALUE"));
        };
        let (n, v) = (unescape(n)?, unescape(v)?);
        if n.is_empty() {
            return Err("an attribute with no name".into());
        }
        if n.len() > MAX_TEXT || v.len() > MAX_TEXT {
            return Err(format!("an attribute longer than {MAX_TEXT} bytes"));
        }
        if attributes.iter().any(|(m, _)| *m == n) {
            return Err(format!("attribute {n:?} twice"));
        }
        attributes.push((n, v));
    }
    if attributes.is_empty() {
        return Err(format!("a line with no attribute would make every item {name}'s, so it maps nothing"));
    }
    if attributes.len() > MAX_ATTRIBUTES {
        return Err(format!("more than {MAX_ATTRIBUTES} attributes"));
    }
    Ok(Mapped { consumer: name.to_owned(), attributes })
}

/// The mappings in the file's text; each line that cannot be taken maps
/// nothing and is said.
pub fn parse(text: &str) -> Loaded {
    let mut out = Loaded::default();
    let mut past = 0usize;
    for (i, l) in text.lines().enumerate() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        match line(l) {
            Ok(_) if out.mapped.len() == MAX_MAPPINGS => past += 1,
            Ok(m) if out.mapped.contains(&m) => {}
            Ok(m) => out.mapped.push(m),
            Err(why) => out.notes.push(format!("line {}: {why}", i + 1)),
        }
    }
    if past > 0 {
        out.notes.push(format!("{past} mappings past the first {MAX_MAPPINGS} left out"));
    }
    out
}

/// The consumers whose items `set`, an item's attributes or a search's,
/// are: each with a line whose every attribute `set` has, equal. Sorted,
/// each once.
pub fn owners_of<'a>(mapped: &'a [Mapped], set: &Attributes) -> Vec<&'a str> {
    let mut v: Vec<&str> = mapped
        .iter()
        .filter(|m| m.attributes.iter().all(|(n, want)| set.iter().any(|(k, got)| k == n && got == want)))
        .map(|m| m.consumer.as_str())
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// The file at `path`, taken only while it and every folder above it are
/// root's alone; `read` gives at most `consumers::MAX_BYTES` and one more.
pub fn load(path: &str, lstat: impl Fn(&str) -> Option<Meta>, read: impl Fn(&str) -> Option<Vec<u8>>) -> Result<Loaded, String> {
    if let Some(why) = crate::consumers::not_roots_alone(path, &lstat) {
        return Err(why);
    }
    let bytes = read(path).ok_or_else(|| format!("{path} could not be read"))?;
    if bytes.len() as u64 > crate::consumers::MAX_BYTES {
        return Err(format!("{path} is longer than {} bytes", crate::consumers::MAX_BYTES));
    }
    let text = String::from_utf8(bytes).map_err(|_| format!("{path} is not UTF-8"))?;
    Ok(parse(&text))
}

/// The file at `path` on this machine, as [`load`] takes it.
pub fn load_from_disk(path: &str) -> Result<Loaded, String> {
    use std::io::Read;
    load(
        path,
        |p| ProcFiles.lstat(p),
        |p| {
            let mut out = Vec::new();
            std::fs::File::open(p).ok()?.take(crate::consumers::MAX_BYTES + 1).read_to_end(&mut out).ok()?;
            Some(out)
        },
    )
}

// ---- end of implementation ----

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn attrs(p: &[(&str, &str)]) -> Attributes {
        p.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())).collect()
    }

    #[test]
    fn each_line_maps_a_consumer_to_its_items_attributes() {
        let text = "# Written by guard-setup.sh\n\n\
                    gh service=gh:github.com\n\
                    git xdg:schema=org.git.Password server=github.com\n\
                    gh  service=gh%3agitlab.com   user=a%20b%25\n";
        let l = parse(text);
        assert!(l.notes.is_empty(), "{:?}", l.notes);
        assert_eq!(
            l.mapped,
            vec![
                Mapped { consumer: "gh".into(), attributes: attrs(&[("service", "gh:github.com")]) },
                Mapped { consumer: "git".into(), attributes: attrs(&[("xdg:schema", "org.git.Password"), ("server", "github.com")]) },
                Mapped { consumer: "gh".into(), attributes: attrs(&[("service", "gh:gitlab.com"), ("user", "a b%")]) },
            ]
        );
        assert_eq!(parse("").mapped, vec![], "the installer's file, empty: no item is any tool's");
    }

    /// A line that cannot be taken maps nothing and is said: an unknown
    /// consumer, ssh, a line with no attribute, which would make every item
    /// a tool's, a pair with no name, an attribute twice, a bad escape.
    #[test]
    fn a_line_that_cannot_be_taken_maps_nothing_and_is_said() {
        let text = "gh service=gh:github.com\nnobody service=x\nssh service=x\ngh\ngh =x\ngh a=1 a=2\ngh a=%zz\ngh a\n";
        let l = parse(text);
        assert_eq!(l.mapped.len(), 1);
        assert_eq!(l.notes.len(), 7, "{:?}", l.notes);
        for (i, n) in l.notes.iter().enumerate() {
            assert!(n.starts_with(&format!("line {}: ", i + 2)), "{n}");
        }
        assert!(l.notes[1].contains("SSH agent"), "{:?}", l.notes[1]);
        assert!(l.notes[2].contains("every item"), "{:?}", l.notes[2]);
        let many: String = (0..MAX_MAPPINGS + 1).map(|i| format!("gh n={i}\n")).collect();
        let l = parse(&many);
        assert_eq!(l.mapped.len(), MAX_MAPPINGS);
        assert!(l.notes[0].contains("left out"), "{:?}", l.notes);
        let wide = format!("gh {}\n", (0..=MAX_ATTRIBUTES).map(|i| format!("a{i}=x")).collect::<Vec<_>>().join(" "));
        assert!(parse(&wide).mapped.is_empty());
        assert!(parse(&format!("gh a={}\n", "x".repeat(MAX_TEXT + 1))).mapped.is_empty());
    }

    /// An item, or a search, is a tool's when it has every attribute of one
    /// of the tool's lines, each value equal, case and all.
    #[test]
    fn an_item_is_a_tools_when_it_has_every_attribute_of_one_of_its_lines() {
        let m = parse("gh service=gh:github.com\ngit xdg:schema=org.git.Password server=github.com\naws a=1\naws b=2\n").mapped;
        assert_eq!(owners_of(&m, &attrs(&[("service", "gh:github.com"), ("username", "dev")])), vec!["gh"]);
        assert_eq!(owners_of(&m, &attrs(&[("xdg:schema", "org.git.Password"), ("server", "github.com"), ("user", "dev")])), vec!["git"]);
        assert!(owners_of(&m, &attrs(&[("server", "github.com")])).is_empty(), "one attribute of git's two");
        assert!(owners_of(&m, &attrs(&[("service", "GH:github.com")])).is_empty(), "matched with case");
        assert!(owners_of(&m, &attrs(&[])).is_empty(), "an empty search, which finds every item, is no tool's");
        assert_eq!(owners_of(&m, &attrs(&[("b", "2")])), vec!["aws"]);
        assert_eq!(owners_of(&m, &attrs(&[("a", "1"), ("service", "gh:github.com")])), vec!["aws", "gh"]);
    }

    /// Taken only while it and every folder above it are root's alone.
    #[test]
    fn a_file_another_could_write_is_not_taken() {
        const DIR: u32 = 0o040_000;
        const FILE: u32 = 0o100_000;
        const PATH: &str = "/etc/guard-linux/secret-items";
        let m = |uid, mode| Meta { uid, mode, ..Meta::default() };
        let tree = HashMap::from([
            ("/".to_owned(), m(0, DIR | 0o755)),
            ("/etc".to_owned(), m(0, DIR | 0o755)),
            ("/etc/guard-linux".to_owned(), m(0, DIR | 0o755)),
            (PATH.to_owned(), m(0, FILE | 0o644)),
        ]);
        let text = b"gh service=gh:github.com\n".to_vec();
        let ok = load(PATH, |p| tree.get(p).copied(), |_| Some(text.clone())).unwrap();
        assert_eq!(ok.mapped.len(), 1);
        let mut open = tree.clone();
        open.insert("/etc/guard-linux".into(), m(1000, DIR | 0o755));
        assert!(load(PATH, |p| open.get(p).copied(), |_| Some(text.clone())).is_err());
        let mut writable = tree.clone();
        writable.insert(PATH.into(), m(0, FILE | 0o666));
        assert!(load(PATH, |p| writable.get(p).copied(), |_| Some(text.clone())).is_err());
        assert!(load(PATH, |p| tree.get(p).copied(), |_| Some(vec![0xff])).is_err(), "not UTF-8");
    }
}
