//! The consumers file, `--consumers-file`: each credential's own tool bound
//! by its file, one `NAME:file:/PATH:sha256:HEX` a line, as the installer
//! for a developer's machine records them (`packaging/linux/guard-setup.sh`)
//! and its apt hook records them again once a package has changed a tool.
//! `guardd-linux` reads it at its start and again when it is sent SIGHUP,
//! as `systemctl reload` does, so a tool recorded again binds with no
//! restart. Whoever can write the file names the programs that may read the
//! developer's credentials from a session, so it is taken only while it and
//! every folder above it are root's alone, as the guards file is on macOS.
//! A file that cannot be taken binds
//! nothing from it; a line that cannot be read binds nothing from that line.

use std::io::Read;

use policy::{Consumer, Credential, Identity};

use crate::binding::{Meta, ProcFiles, Reader, plain};

/// The most bytes of the file read; a longer one is not taken.
pub const MAX_BYTES: u64 = 64 * 1024;

/// The most consumers taken from the file; the rest are left out, said.
pub const MAX_CONSUMERS: usize = 64;

/// Interpreters, by the name of their program: each runs code it reads,
/// which is never mapped executable, so the facts a binding judges say
/// nothing of it, and none is bound by its file.
const INTERPRETERS: [&str; 25] = [
    "python", "perl", "ruby", "node", "nodejs", "deno", "bun", "php", "lua", "luajit", "sh", "bash", "dash", "zsh", "ksh", "mksh",
    "fish", "tcsh", "csh", "tclsh", "wish", "java", "pwsh", "Rscript", "R",
];

/// Whether the program at `path` is an interpreter: its name one of
/// [`INTERPRETERS`], alone or followed by a version of digits and dots.
pub fn interpreter(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    INTERPRETERS.iter().any(|i| {
        name.strip_prefix(i).is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_digit() || b == b'.') && !rest.starts_with('.'))
    })
}

/// What the file gave: its consumers, and a line each for the log saying
/// what was left out and why.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Loaded {
    pub consumers: Vec<Consumer>,
    pub notes: Vec<String>,
}

/// Whether a reload is already waiting for the worker, so that a burst of
/// SIGHUPs asks for one reload rather than filling the worker's queue.
#[derive(Debug, Default)]
pub struct Pending(std::sync::atomic::AtomicBool);

impl Pending {
    /// Whether this ask is to reach the worker: none is waiting.
    pub fn ask(&self) -> bool {
        !self.0.swap(true, std::sync::atomic::Ordering::SeqCst)
    }

    /// The worker has begun a reload, so a SIGHUP from now asks again.
    pub fn begun(&self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Why the file at `path` may not be taken, or None when it may: it must be
/// a plain absolute path to a regular file, it and every folder above it
/// root's and writable by no group and no other user, none a link.
/// `lstat` gives a path's own metadata, with no link followed.
pub fn not_roots_alone(path: &str, lstat: impl Fn(&str) -> Option<Meta>) -> Option<String> {
    if !plain(path) {
        return Some(format!("{path:?} is not a plain absolute path"));
    }
    // Each folder from the root down, the first that is not root's alone
    // refusing the path before anything below it is looked up.
    let folders = std::iter::once("/").chain(path.match_indices('/').skip(1).map(|(i, _)| &path[..i]));
    for folder in folders {
        match lstat(folder) {
            Some(m) if m.is_dir() && m.roots_alone() => {}
            Some(m) if !m.is_dir() => return Some(format!("{folder}, above {path}, is not a folder")),
            Some(m) => return Some(format!("{folder}, above {path}, is not root's alone: owner {}, mode {:o}", m.uid, m.mode & 0o7777)),
            None => return Some(format!("{folder}, above {path}, cannot be read")),
        }
    }
    match lstat(path) {
        None => Some(format!("{path} is not there, or cannot be read")),
        Some(m) if !m.is_file() => Some(format!("{path} is not a regular file")),
        Some(m) if !m.roots_alone() => Some(format!("{path} is not root's alone: owner {}, mode {:o}", m.uid, m.mode & 0o7777)),
        Some(_) => None,
    }
}

/// The consumers in the file's text: blank lines and lines starting with
/// `#` are passed over; each other line is one consumer by its file.
pub fn parse(text: &str) -> Loaded {
    let mut out = Loaded::default();
    let mut past = 0usize;
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let n = i + 1;
        match crate::config::parse_consumer(line) {
            Ok(c) if c.credential == Credential::SshKey => {
                out.notes.push(format!("line {n}: ssh is never bound: sessions use SSH keys only through the developer's SSH agent"));
            }
            Ok(Consumer { identity: Identity::File { path, .. }, .. }) if interpreter(&path) => {
                out.notes.push(format!(
                    "line {n}: {path} is an interpreter, which runs code it reads rather than maps, so it is never bound by its file"
                ));
            }
            Ok(c) if out.consumers.contains(&c) => {}
            Ok(_) if out.consumers.len() == MAX_CONSUMERS => past += 1,
            Ok(c) => out.consumers.push(c),
            Err(e) => out.notes.push(format!("line {n}: {e}")),
        }
    }
    if past > 0 {
        out.notes.push(format!("{past} consumers past the first {MAX_CONSUMERS} left out"));
    }
    out
}

/// The agent clients in the agent clients file's text (`--agent-clients-file`,
/// `agent_ask.rs`): `ssh` by its file, which binds to the SSH agent alone and
/// never to a key file, so only an `ssh` line is taken; blank lines and
/// lines starting with `#` are passed over, and any other line is left out
/// and said.
pub fn parse_agent_clients(text: &str) -> Loaded {
    let mut out = Loaded::default();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let n = i + 1;
        match crate::config::parse_agent_client(line) {
            Ok(c) if out.consumers.contains(&c) => {}
            Ok(_) if out.consumers.len() == MAX_CONSUMERS => out.notes.push(format!("line {n}: past the first {MAX_CONSUMERS}, left out")),
            Ok(c) => out.consumers.push(c),
            Err(e) => out.notes.push(format!("line {n}: {e}")),
        }
    }
    out
}

/// The file at `path`, taken only if [`not_roots_alone`] finds nothing;
/// `read` gives at most [`MAX_BYTES`] and one more of it.
pub fn load(path: &str, lstat: impl Fn(&str) -> Option<Meta>, read: impl Fn(&str) -> Option<Vec<u8>>) -> Result<Loaded, String> {
    load_with(path, lstat, read, parse)
}

/// [`load`], with the lines read by `parse_text`.
fn load_with(path: &str, lstat: impl Fn(&str) -> Option<Meta>, read: impl Fn(&str) -> Option<Vec<u8>>, parse_text: fn(&str) -> Loaded) -> Result<Loaded, String> {
    if let Some(why) = not_roots_alone(path, &lstat) {
        return Err(why);
    }
    let bytes = read(path).ok_or_else(|| format!("{path} could not be read"))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(format!("{path} is longer than {MAX_BYTES} bytes"));
    }
    let text = String::from_utf8(bytes).map_err(|_| format!("{path} is not UTF-8"))?;
    Ok(parse_text(&text))
}

/// Read at most [`MAX_BYTES`] and one more of the file at `p`.
fn read_capped(p: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    std::fs::File::open(p).ok()?.take(MAX_BYTES + 1).read_to_end(&mut out).ok()?;
    Some(out)
}

/// The file at `path` on this machine, as [`load`] takes it. Only root's
/// folders are looked up, and the file is read once they and it are judged
/// root's alone, so nothing a session made is opened.
pub fn load_from_disk(path: &str) -> Result<Loaded, String> {
    load(path, |p| ProcFiles.lstat(p), read_capped)
}

/// The agent clients file at `path` on this machine, taken as the
/// consumers file is ([`load_from_disk`]).
pub fn load_agent_clients_from_disk(path: &str) -> Result<Loaded, String> {
    load_with(path, |p| ProcFiles.lstat(p), read_capped, parse_agent_clients)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const DIR: u32 = 0o040_000;
    const FILE: u32 = 0o100_000;
    const LINK: u32 = 0o120_000;
    const PATH: &str = "/etc/guard-linux/consumers";

    fn sha(b: &str) -> String {
        b.repeat(32)
    }

    fn git_line() -> String {
        format!("git:file:/usr/bin/git:sha256:{}", sha("ab"))
    }

    fn gh_line() -> String {
        format!("gh:file:/usr/bin/gh:sha256:{}", sha("cd"))
    }

    /// Root's folders down to the file, root's 0644, unless changed.
    fn tree() -> HashMap<String, Meta> {
        let m = |uid, mode| Meta { uid, mode, ..Meta::default() };
        HashMap::from([
            ("/".to_owned(), m(0, DIR | 0o755)),
            ("/etc".to_owned(), m(0, DIR | 0o755)),
            ("/etc/guard-linux".to_owned(), m(0, DIR | 0o755)),
            (PATH.to_owned(), m(0, FILE | 0o644)),
        ])
    }

    fn load_from(tree: &HashMap<String, Meta>, text: &[u8]) -> Result<Loaded, String> {
        load(PATH, |p| tree.get(p).copied(), |p| (p == PATH).then(|| text.to_vec()))
    }

    #[test]
    fn a_file_of_roots_alone_gives_its_consumers() {
        let text = format!("# Written by guard-setup.sh\n\n# git: /usr/bin/git, package git\n{}\n  {}  \n", git_line(), gh_line());
        let loaded = load_from(&tree(), text.as_bytes()).expect("taken");
        assert_eq!(loaded.consumers, vec![Consumer::parse(&git_line()).unwrap(), Consumer::parse(&gh_line()).unwrap()]);
        assert!(loaded.notes.is_empty(), "{:?}", loaded.notes);
    }

    #[test]
    fn a_file_another_could_write_is_not_taken() {
        let cases: [(&str, u32, u32, &str); 6] = [
            ("/etc/guard-linux", 1000, DIR | 0o755, "/etc/guard-linux"),
            ("/etc/guard-linux", 0, DIR | 0o775, "/etc/guard-linux"),
            ("/etc", 0, DIR | 0o757, "/etc"),
            (PATH, 1000, FILE | 0o644, PATH),
            (PATH, 0, FILE | 0o664, PATH),
            (PATH, 0, LINK | 0o777, PATH),
        ];
        for (at, uid, mode, named) in cases {
            let mut t = tree();
            t.insert(at.to_owned(), Meta { uid, mode, ..Meta::default() });
            let why = load_from(&t, git_line().as_bytes()).expect_err(at);
            assert!(why.contains(named), "{at}: {why}");
            assert!(not_roots_alone(PATH, |p| t.get(p).copied()).is_some(), "{at}");
        }
        assert_eq!(not_roots_alone(PATH, |p| tree().get(p).copied()), None);
        // A folder that is a link, or missing, or a file in the folder's place.
        for (at, mode) in [("/etc/guard-linux", LINK | 0o777), ("/etc/guard-linux", FILE | 0o644)] {
            let mut t = tree();
            t.insert(at.to_owned(), Meta { mode, ..Meta::default() });
            assert!(load_from(&t, git_line().as_bytes()).is_err(), "{at} {mode:o}");
        }
        let mut t = tree();
        t.remove(PATH);
        assert!(load_from(&t, b"").unwrap_err().contains(PATH));
        for bad in ["etc/guard-linux/consumers", "/etc/guard-linux/../consumers", "/etc//consumers", "/"] {
            assert!(not_roots_alone(bad, |p| tree().get(p).copied()).is_some(), "{bad}");
        }
    }

    #[test]
    fn a_file_too_long_or_unread_is_not_taken() {
        let long = vec![b'#'; MAX_BYTES as usize + 1];
        assert!(load_from(&tree(), &long).unwrap_err().contains("longer than"));
        let exact = vec![b'#'; MAX_BYTES as usize];
        assert_eq!(load_from(&tree(), &exact), Ok(Loaded::default()));
        let t = tree();
        assert!(load(PATH, |p| t.get(p).copied(), |_| None).is_err());
        assert!(load_from(&t, &[0xff, b'\n']).unwrap_err().contains("UTF-8"));
    }

    /// A line that cannot be taken is left out and said; the rest are
    /// taken. ssh is never bound: sessions use
    /// keys only through the developer's SSH agent.
    #[test]
    fn a_line_that_cannot_be_taken_binds_nothing_and_is_said() {
        let text = format!(
            "{}\nnot a consumer\nssh:file:/usr/bin/ssh:sha256:{}\ngh:cdhash:{}\n{}\n{}\n",
            git_line(),
            sha("ef"),
            "ab".repeat(20),
            gh_line(),
            git_line()
        );
        let loaded = parse(&text);
        assert_eq!(loaded.consumers, vec![Consumer::parse(&git_line()).unwrap(), Consumer::parse(&gh_line()).unwrap()]);
        assert_eq!(loaded.notes.len(), 3, "{:?}", loaded.notes);
        assert!(loaded.notes[0].starts_with("line 2: "), "{:?}", loaded.notes);
        assert!(loaded.notes[1].starts_with("line 3: ") && loaded.notes[1].contains("SSH agent"), "{:?}", loaded.notes);
        assert!(loaded.notes[2].starts_with("line 4: ") && loaded.notes[2].contains("by its file"), "{:?}", loaded.notes);
        assert!(loaded.consumers.iter().all(|c| c.credential != Credential::SshKey));
    }

    /// An interpreter runs code it reads, which the facts judged never see, so
    /// the file binds none, by its name with or without a version, and says
    /// why; a tool whose name only begins as an interpreter's does not count as
    /// one.
    #[test]
    fn an_interpreter_is_never_taken_from_the_file() {
        let lines: Vec<String> = ["/usr/bin/python3", "/usr/bin/python3.12", "/usr/bin/perl5.38.2", "/usr/bin/node", "/usr/bin/bash", "/usr/local/bin/ruby3.2"]
            .iter()
            .map(|p| format!("aws:file:{p}:sha256:{}", sha("ab")))
            .collect();
        let text = format!("{}\n{}\ngit:file:/usr/bin/shred:sha256:{}\n", lines.join("\n"), git_line(), sha("cd"));
        let loaded = parse(&text);
        let paths: Vec<String> = loaded
            .consumers
            .iter()
            .map(|c| match &c.identity {
                policy::Identity::File { path, .. } => path.clone(),
                _ => String::new(),
            })
            .collect();
        assert_eq!(paths, ["/usr/bin/git", "/usr/bin/shred"], "{:?}", loaded.notes);
        assert_eq!(loaded.notes.len(), lines.len(), "{:?}", loaded.notes);
        assert!(loaded.notes.iter().all(|n| n.contains("an interpreter")), "{:?}", loaded.notes);
    }

    /// The agent clients file takes ssh alone, by its file, and says every
    /// other line it leaves out; it is judged root's alone as the consumers
    /// file is.
    #[test]
    fn the_agent_clients_file_takes_ssh_alone() {
        let ssh = format!("ssh:file:/usr/bin/ssh:sha256:{}", sha("ef"));
        let text = format!("# ssh, for the SSH agent alone\n{ssh}\n{}\nssh:platform:com.apple.ssh\nnot a client\n{ssh}\n", git_line());
        let loaded = parse_agent_clients(&text);
        assert_eq!(loaded.consumers, vec![Consumer::parse(&ssh).unwrap()]);
        assert_eq!(loaded.notes.len(), 3, "{:?}", loaded.notes);
        assert!(loaded.notes[0].starts_with("line 3: ") && loaded.notes[0].contains("only ssh"), "{:?}", loaded.notes);
        assert!(loaded.notes[1].starts_with("line 4: "), "{:?}", loaded.notes);
        let t = tree();
        let taken = load_with(PATH, |p| t.get(p).copied(), |p| (p == PATH).then(|| text.clone().into_bytes()), parse_agent_clients).expect("taken");
        assert_eq!(taken.consumers.len(), 1);
        let mut open = tree();
        open.insert("/etc/guard-linux".to_owned(), Meta { uid: 1000, mode: DIR | 0o755, ..Meta::default() });
        assert!(load_with(PATH, |p| open.get(p).copied(), |_| Some(text.clone().into_bytes()), parse_agent_clients).is_err());
        // The consumers file still never takes ssh.
        assert!(parse(&text).consumers.iter().all(|c| c.credential != Credential::SshKey));
    }

    #[test]
    fn a_burst_of_signals_asks_for_one_reload() {
        let p = Pending::default();
        assert!(p.ask());
        assert!(!p.ask(), "one is waiting already");
        assert!(!p.ask());
        p.begun();
        assert!(p.ask(), "asked again once the worker has begun");
    }

    #[test]
    fn at_most_so_many_consumers_are_taken() {
        let text: String = (0..MAX_CONSUMERS + 2).map(|i| format!("git:file:/usr/bin/git{i}:sha256:{}\n", sha("ab"))).collect();
        let loaded = parse(&text);
        assert_eq!(loaded.consumers.len(), MAX_CONSUMERS);
        assert_eq!(loaded.notes.len(), 1, "{:?}", loaded.notes);
        assert!(loaded.notes[0].contains(&format!("{MAX_CONSUMERS}")), "{:?}", loaded.notes);
    }
}
