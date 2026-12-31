//! R-002's keys named by `IdentityFile` (ssh_config(5)) outside `~/.ssh`,
//! read from a real account's SSH configuration as OpenSSH reads it, its
//! own `~/.ssh/config` and the system's `/etc/ssh/ssh_config` with every
//! file either includes, and bounded at every step ([`read_keys`]). The
//! daemons keep each key by its path, by each file it has been and by the
//! folders between it and its home ([`Keys`]), only ever adding, so a key
//! renamed, or moved with its folder, stays known.
//!
//! A value is kept only where it names one file for the account: the tilde,
//! `%d`, `%u`, `%i`, `%%` and `${HOME}` are expanded, and a value with any
//! other token or variable, or a relative one, names no one file and is
//! left out, as are a public key and `none`. A key one of the named tools
//! keeps for its own `ssh`, named in that tool's own configuration included
//! from outside `~/.ssh`, is left to the tool and said ([`tools_own`]).

use std::collections::{HashMap, HashSet};

/// The system's configuration, which every account's `ssh` reads after its
/// own, and where its relative includes lie.
pub const SYSTEM_CONFIG: &str = "/etc/ssh/ssh_config";
const SYSTEM_DIR: &str = "/etc/ssh";
/// The longest name and path a value may give: no file system takes a
/// longer name, nor `open` a longer path.
pub const MAX_NAME: usize = 255;
pub const MAX_PATH: usize = 1024;
/// How deep `Include` is followed, as OpenSSH's `READCONF_MAX_DEPTH`.
const MAX_DEPTH: usize = 16;
/// The most names a folder's listing gives the reader; a folder with more
/// cuts the reading short.
pub const MAX_LISTED: usize = 4096;

/// What one account's reading may cost, every step counted whether it
/// succeeds or not: configuration files tried, folders listed, names
/// matched, files waiting to be read, distinct values and keys kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    pub files: usize,
    pub listings: usize,
    pub listed: usize,
    pub pending: usize,
    pub values: usize,
    pub keys: usize,
}

pub const BOUNDS: Bounds = Bounds { files: 64, listings: 32, listed: 4 * MAX_LISTED, pending: 256, values: 1024, keys: 64 };

/// The account whose keys are read, as its record gives it.
#[derive(Clone, Copy, Debug)]
pub struct Account<'a> {
    pub home: &'a str,
    pub user: &'a str,
    pub uid: u32,
}

/// What the reader is given of the disk.
pub trait Disk {
    /// Whether the reading may go on, its time not yet spent.
    fn more(&mut self) -> bool;
    /// A configuration file's text; None where it cannot be read.
    fn read(&mut self, path: &str) -> Option<String>;
    /// The names in the folder `dir`, at most [`MAX_LISTED`] and one more;
    /// None where it cannot be listed.
    fn list(&mut self, dir: &str) -> Option<Vec<String>>;
    /// Whether the key at `path` is kept for `a`: `Some(Some(file))` for a
    /// regular file, by its device and inode, `Some(None)` for one not there
    /// yet, None for neither.
    fn key(&mut self, path: &str, a: &Account<'_>) -> Option<Option<(u64, u64)>>;
    /// Whether the key at `path`, the file `file` if it is one, is known
    /// already, so it takes none of a reading's slots.
    fn known(&mut self, _path: &str, _file: Option<(u64, u64)>) -> bool {
        false
    }
}

/// One account's keys, each by its path and the file it is, if it is one,
/// and what cut the reading short, if anything did: keys named past that
/// are not known.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reading {
    pub keys: Vec<(String, Option<(u64, u64)>)>,
    pub cut: Option<&'static str>,
    /// Keys left to the tools that keep them ([`tools_own`]).
    pub tools: Vec<String>,
    /// Keys named only in configuration outside `~/.ssh` and `/etc/ssh`,
    /// which a session may write, held against a small pool of their own
    /// ([`Keys::add_from`]).
    pub open: HashSet<String>,
}

/// A line's keyword, lower-cased, and its arguments, as OpenSSH's
/// `process_config_line` takes them (readconf.c, `strdelim` and
/// `argv_split`): the keyword up to a space, a tab, a quote or one `=`;
/// each argument split at unquoted spaces and tabs, double or single quotes
/// taken off, a backslash escaping a quote, a backslash or, unquoted, a
/// space, and a `#` that starts an argument ending the line. None for a
/// blank line, a comment, one with no argument, or one whose quote is not
/// closed, which `ssh` refuses.
pub fn parse_line(line: &str) -> Option<(String, Vec<String>)> {
    let ws = |c: char| matches!(c, ' ' | '\t' | '\r' | '\n');
    let line = line.trim_end_matches(|c: char| ws(c) || c == '\x0c').trim_start_matches(ws);
    let end = line.find(|c: char| ws(c) || c == '"' || c == '=').unwrap_or(line.len());
    let (keyword, rest) = match line[end..].chars().next() {
        Some('"') => {
            let inner = &line[end + 1..];
            let close = inner.find('"')?;
            (format!("{}{}", &line[..end], &inner[..close]), inner[close + 1..].trim_start_matches(ws))
        }
        Some(c) => {
            let after = line[end + c.len_utf8()..].trim_start_matches(ws);
            let after = if c != '=' { after.strip_prefix('=').map_or(after, |a| a.trim_start_matches(ws)) } else { after };
            (line[..end].to_owned(), after)
        }
        None => (line.to_owned(), ""),
    };
    if keyword.is_empty() || keyword.starts_with('#') || rest.is_empty() {
        return None;
    }
    Some((keyword.to_ascii_lowercase(), arguments(rest)?))
}

/// `argv_split` with comments ending the line (OpenSSH's misc.c).
fn arguments(s: &str) -> Option<Vec<String>> {
    let b: Vec<char> = s.chars().collect();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        if matches!(b[i], ' ' | '\t') {
            i += 1;
            continue;
        }
        if b[i] == '#' {
            break;
        }
        let (mut arg, mut quote) = (String::new(), None);
        while i < b.len() {
            let c = b[i];
            let escaped = c == '\\' && b.get(i + 1).is_some_and(|&n| matches!(n, '\'' | '"' | '\\') || (quote.is_none() && n == ' '));
            if escaped {
                arg.push(b[i + 1]);
                i += 2;
                continue;
            }
            match (quote, c) {
                (None, ' ' | '\t') => break,
                (None, '"' | '\'') => quote = Some(c),
                (Some(q), _) if q == c => quote = None,
                _ => arg.push(c),
            }
            i += 1;
        }
        if quote.is_some() {
            return None;
        }
        out.push(arg);
    }
    Some(out)
}

/// The `IdentityFile` and `Include` values in an SSH configuration's text,
/// as [`parse_line`] reads them: each `IdentityFile`'s first argument, every
/// `Include` argument.
pub fn values(text: &str) -> (Vec<String>, Vec<String>) {
    let (mut ids, mut includes) = (Vec::new(), Vec::new());
    for (keyword, args) in text.lines().filter_map(parse_line) {
        match keyword.as_str() {
            "identityfile" => ids.extend(args.into_iter().next()),
            "include" => includes.extend(args),
            _ => {}
        }
    }
    (ids, includes)
}

/// `value` with a leading tilde read as the account's home: `~` and `~/`,
/// and `~NAME/` for the account's own name. None for another account's.
fn tilde<'v>(value: &'v str, a: &Account<'_>) -> Option<(bool, &'v str)> {
    let Some(after) = value.strip_prefix('~') else {
        return Some((false, value));
    };
    let (name, rest) = after.split_once('/').unwrap_or((after, ""));
    (name.is_empty() || name == a.user).then_some((true, rest))
}

/// Whether `path` is no longer than a path, nor any name in it longer than
/// a name, can be.
fn fits(path: &str) -> bool {
    path.len() <= MAX_PATH && path.split('/').all(|n| n.len() <= MAX_NAME)
}

/// The one file an `IdentityFile` value names for `a`, as an absolute
/// path; None if it names none (`none`), a public key, or no one file.
pub fn expand(value: &str, a: &Account<'_>) -> Option<String> {
    if value.eq_ignore_ascii_case("none") || value.len() > MAX_PATH {
        return None;
    }
    let (home, rest) = tilde(value, a)?;
    let mut out = String::new();
    if home {
        out.push_str(a.home.trim_end_matches('/'));
        out.push('/');
    }
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '%' => match chars.next()? {
                '%' => out.push('%'),
                'd' => out.push_str(a.home),
                'u' => out.push_str(a.user),
                'i' => out.push_str(&a.uid.to_string()),
                _ => return None,
            },
            '$' if chars.peek() == Some(&'{') => {
                chars.next();
                let name: String = chars.by_ref().take_while(|&c| c != '}').collect();
                if name != "HOME" {
                    return None;
                }
                out.push_str(a.home);
            }
            c => out.push(c),
        }
    }
    let public = out.rsplit('/').next().is_some_and(|name| name.to_ascii_lowercase().ends_with(".pub"));
    (out.starts_with('/') && !public && fits(&out)).then_some(out)
}

/// A pattern's character, as glob(3) reads it: one character, any run,
/// any one, or one of a class.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Glob {
    Char(char),
    Any,
    One,
    Class { negated: bool, ranges: Vec<(char, char)> },
}

/// A name's pattern parsed, a backslash taking the next character as
/// itself, a `[` with no closing `]` as itself, and each run of `*`
/// collapsed to one, so matching never repeats work for a run.
fn compile(pattern: &str) -> Vec<Glob> {
    let c: Vec<char> = pattern.chars().collect();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < c.len() {
        let g = match c[i] {
            '\\' if i + 1 < c.len() => {
                i += 1;
                Glob::Char(c[i])
            }
            '*' => Glob::Any,
            '?' => Glob::One,
            '[' => match class(&c[i + 1..]) {
                Some((g, used)) => {
                    i += used;
                    g
                }
                None => Glob::Char('['),
            },
            ch => Glob::Char(ch),
        };
        if !(g == Glob::Any && out.last() == Some(&Glob::Any)) {
            out.push(g);
        }
        i += 1;
    }
    out
}

/// A class after its `[`: `!` or `^` negating it, a `]` first taken as
/// itself, ranges `a-z`; with how many characters it took, its `]`
/// included. None with no closing `]`.
fn class(c: &[char]) -> Option<(Glob, usize)> {
    let mut i = 0;
    let negated = matches!(c.first(), Some('!' | '^'));
    if negated {
        i += 1;
    }
    let mut ranges = Vec::new();
    let start = i;
    while i < c.len() {
        if c[i] == ']' && i > start {
            return Some((Glob::Class { negated, ranges }, i + 1));
        }
        if i + 2 < c.len() && c[i + 1] == '-' && c[i + 2] != ']' {
            ranges.push((c[i], c[i + 2]));
            i += 3;
        } else {
            ranges.push((c[i], c[i]));
            i += 1;
        }
    }
    None
}

/// Whether `name` matches the compiled `pattern`, without recursion: a
/// failed match goes back only to the last `*`, so the work is at most the
/// pattern's length times the name's.
fn matches(pattern: &[Glob], name: &[char]) -> bool {
    let (mut p, mut n) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        let step = match pattern.get(p) {
            Some(Glob::Any) => {
                star = Some((p, n));
                p += 1;
                continue;
            }
            Some(Glob::One) => true,
            Some(Glob::Char(c)) => *c == name[n],
            Some(Glob::Class { negated, ranges }) => ranges.iter().any(|&(lo, hi)| lo <= name[n] && name[n] <= hi) != *negated,
            None => false,
        };
        if step {
            p += 1;
            n += 1;
        } else if let Some((sp, sn)) = star {
            p = sp + 1;
            n = sn + 1;
            star = Some((sp, sn + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|g| *g == Glob::Any)
}

/// Whether a name holds a pattern character.
fn has_pattern(name: &str) -> bool {
    name.contains(['*', '?', '['])
}

/// `name` with each backslash escape taken as the character it escapes.
fn unescaped(name: &str) -> String {
    let mut out = String::new();
    let mut chars = name.chars();
    while let Some(c) = chars.next() {
        out.push(if c == '\\' { chars.next().unwrap_or('\\') } else { c });
    }
    out
}

/// What a reading has cost so far, and what cut it short.
#[derive(Default)]
struct Cost {
    files: usize,
    listings: usize,
    listed: usize,
    cut: Option<&'static str>,
}

/// The files an `Include` pattern names, as glob(3) gives them, sorted: a
/// pattern in any name, a name starting with a dot matched only by a
/// pattern that starts with one. Each folder is listed once per reading
/// (`listed`), and every listing and name counted.
fn glob(path: &str, disk: &mut dyn Disk, listed: &mut HashMap<String, Option<Vec<String>>>, cost: &mut Cost, bounds: &Bounds) -> Vec<String> {
    if !fits(path) {
        return Vec::new();
    }
    if !has_pattern(path) {
        return vec![unescaped(path)];
    }
    let mut at = vec![String::new()];
    for name in path.split('/').filter(|n| !n.is_empty()) {
        if !has_pattern(name) {
            let name = unescaped(name);
            at.iter_mut().for_each(|a| {
                a.push('/');
                a.push_str(&name);
            });
            continue;
        }
        let pattern = compile(name);
        let dotted = name.starts_with('.');
        let mut next = Vec::new();
        for dir in &at {
            cost.listings += 1;
            if cost.listings > bounds.listings {
                cost.cut = Some("more folders listed than are read");
                return Vec::new();
            }
            let folder = if dir.is_empty() { "/" } else { dir.as_str() };
            let names = listed.entry(folder.to_owned()).or_insert_with(|| disk.list(folder));
            let Some(names) = names else { continue };
            if names.len() > MAX_LISTED {
                cost.cut = Some("a folder holds more names than are listed");
            }
            for n in names.iter().take(MAX_LISTED) {
                cost.listed += 1;
                if cost.listed > bounds.listed {
                    cost.cut = Some("more names listed than are matched");
                    return Vec::new();
                }
                if n.starts_with('.') && !dotted {
                    continue;
                }
                if n.len() <= MAX_NAME && matches(&pattern, &n.chars().collect::<Vec<_>>()) {
                    next.push(format!("{dir}/{n}"));
                }
            }
            if next.len() > bounds.pending {
                cost.cut = Some("more files included than wait to be read");
                next.truncate(bounds.pending);
            }
        }
        at = next;
    }
    at.sort();
    at
}

/// Whether `path` lies in the folder `dir`, at any depth.
fn inside(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir).is_some_and(|rest| rest.starts_with('/'))
}

/// `path` with `.`, `..` and doubled slashes taken as they read, links not
/// followed: where a file named by an include lies, however the include
/// spelt it. The file is still opened as spelt.
fn lexical(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for name in path.split('/') {
        match name {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            name => out.push(name),
        }
    }
    format!("/{}", out.join("/"))
}

/// Whether the key at `key`, named in the account's configuration `file`
/// outside its `~/.ssh`, is one a tool keeps for its own `ssh` and names in
/// its own configuration, as each tool's documentation gives
/// them, recalled and unverified here: OrbStack's `~/.orbstack/ssh/config`
/// and its keys in `~/.orbstack/ssh`; Colima's `~/.colima/ssh_config` and
/// its keys below `~/.colima`; Lima's `~/.lima/NAME/ssh.config` and its
/// keys below `~/.lima`; and Vagrant's machine keys, `.vagrant/machines/
/// NAME/PROVIDER/private_key` in a project and `~/.vagrant.d`'s insecure
/// keys, which `vagrant ssh-config` names, wherever its output is kept. No
/// other folder is a tool's, so the developer's own configuration kept
/// beside its keys outside `~/.ssh` protects them.
fn tools_own(file: &str, key: &str, a: &Account<'_>) -> bool {
    let home = a.home.trim_end_matches('/');
    let rel = |p: &str| p.strip_prefix(home).and_then(|r| r.strip_prefix('/')).map(|r| r.split('/').map(str::to_owned).collect::<Vec<_>>());
    let k: Vec<&str> = key.split('/').collect();
    let vagrant = matches!(k.as_slice(), [.., ".vagrant", "machines", _, _, "private_key"])
        || rel(key).is_some_and(|r| matches!(r.iter().map(String::as_str).collect::<Vec<_>>().as_slice(), [".vagrant.d", "insecure_private_key"] | [".vagrant.d", "insecure_private_keys", _]));
    if vagrant {
        return true;
    }
    let (Some(f), Some(r)) = (rel(file), rel(key)) else {
        return false;
    };
    let f: Vec<&str> = f.iter().map(String::as_str).collect();
    let r: Vec<&str> = r.iter().map(String::as_str).collect();
    match f.as_slice() {
        [".orbstack", "ssh", "config"] => r.starts_with(&[".orbstack", "ssh"]) && r.len() > 2,
        [".colima", "ssh_config"] => r.first() == Some(&".colima") && r.len() > 1,
        [".lima", _, "ssh.config"] => r.first() == Some(&".lima") && r.len() > 1,
        _ => false,
    }
}

/// Every key an `IdentityFile` line names for `a`, in its own configuration
/// and the system's and every file they include, in the order `ssh` reads
/// them, each once, kept as `disk` says before any is counted against
/// [`Bounds::keys`], so a flood of names that are no key's pushes none
/// out; a key only a tool's own configuration names is left out. Folders
/// are listed through `listed`, kept for a whole poll by the caller.
pub fn read_keys(a: &Account<'_>, disk: &mut dyn Disk, listed: &mut HashMap<String, Option<Vec<String>>>, bounds: Bounds) -> Reading {
    let home = a.home.trim_end_matches('/');
    let own = format!("{home}/.ssh");
    // A stack: the account's own configuration first, then the system's,
    // each file's includes read before the files after it.
    let mut todo: Vec<(String, bool, usize)> = vec![(SYSTEM_CONFIG.to_owned(), false, 0), (format!("{own}/config"), true, 0)];
    let mut read: HashSet<String> = HashSet::new();
    let mut named: Vec<(String, bool, bool)> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let mut cost = Cost::default();
    while let Some((file, user, depth)) = todo.pop() {
        if !disk.more() {
            cost.cut = Some("its time ran out");
            break;
        }
        if !read.insert(file.clone()) {
            continue;
        }
        cost.files += 1;
        if cost.files > bounds.files {
            cost.cut = Some("more configuration files than are read");
            break;
        }
        let Some(text) = disk.read(&file) else { continue };
        let place = lexical(&file);
        let tool_file = user && !inside(&place, &own);
        let open_file = !inside(&place, &own) && !inside(&place, SYSTEM_DIR);
        let mut includes = Vec::new();
        for (keyword, args) in text.lines().filter_map(parse_line) {
            match keyword.as_str() {
                "identityfile" => {
                    let Some(path) = args.first().and_then(|v| expand(v, a)) else { continue };
                    let tool = tool_file && tools_own(&place, &path, a);
                    match at.get(&path) {
                        Some(&n) => {
                            named[n].1 &= tool;
                            named[n].2 &= open_file;
                        }
                        None if named.len() < bounds.values => {
                            at.insert(path.clone(), named.len());
                            named.push((path, tool, open_file));
                        }
                        None => cost.cut = Some("more keys named than are read"),
                    }
                }
                "include" if depth < MAX_DEPTH => includes.extend(args),
                _ => {}
            }
        }
        // The first includes, in order, as many as there is room to wait for;
        // a file that names more says the reading is cut, and the work of
        // the rest, which a megabyte of lines makes thousands, is not done.
        let room = bounds.pending.saturating_sub(todo.len());
        if includes.len() > room {
            cost.cut = Some("more files included than wait to be read");
        }
        let mut found = Vec::new();
        for arg in includes.into_iter().take(room) {
            let path = match tilde(&arg, a) {
                Some((true, rest)) if user => format!("{home}/{rest}"),
                Some((false, rest)) if rest.starts_with('/') => rest.to_owned(),
                Some((false, rest)) => format!("{}/{rest}", if user { own.as_str() } else { SYSTEM_DIR }),
                _ => continue,
            };
            found.extend(glob(&path, disk, listed, &mut cost, &bounds));
        }
        todo.extend(found.into_iter().rev().map(|f| (f, user, depth + 1)));
        if todo.len() > bounds.pending {
            cost.cut = Some("more files included than wait to be read");
            todo.truncate(bounds.pending);
        }
    }
    let (mut keys, mut new) = (Vec::new(), 0);
    let (tools, named): (Vec<_>, Vec<_>) = named.into_iter().partition(|(_, tool, _)| *tool);
    let tools = tools.into_iter().map(|(p, ..)| p).collect();
    let mut open = HashSet::new();
    for (path, _, only_open) in named {
        if only_open {
            open.insert(path.clone());
        }
        if !disk.more() {
            cost.cut = Some("its time ran out");
            break;
        }
        let Some(file) = disk.key(&path, a) else { continue };
        if disk.known(&path, file) {
            keys.push((path, file));
            continue;
        }
        if new == bounds.keys {
            cost.cut = Some("more keys than are kept");
            break;
        }
        new += 1;
        keys.push((path, file));
    }
    Reading { keys, cut: cost.cut, tools, open }
}

/// What one pool of an account's share may hold, for as long as a daemon
/// runs: keys with a file, keys not made yet, files and held folders. Past
/// any, no more are added to that pool and it is said to be full. Each
/// account's share is its own, so one account's names never stop
/// another's keys, root's included.
#[derive(Clone, Copy, Debug)]
struct Limits {
    keys: usize,
    absent: usize,
    files: usize,
    folders: usize,
}

/// The pool for keys named in configuration no session may write, in
/// `~/.ssh` and `/etc/ssh`. Keys not made yet have an allowance apart, so
/// names of files that are not there never fill what real keys need.
const PROTECTED: Limits = Limits { keys: 256, absent: 16, files: 512, folders: 1024 };
/// The pool for keys named only in configuration a session may write, an
/// include outside `~/.ssh`, small, so such a configuration, naming files
/// it makes or chains of folders, never fills the developer's own share.
const OPEN: Limits = Limits { keys: 32, absent: 16, files: 64, folders: 128 };
pub const MAX_KEYS_EACH: usize = PROTECTED.keys;
pub const MAX_ABSENT_EACH: usize = PROTECTED.absent;
/// The most folders held for one key, those nearest it: a key deeper below
/// its home has the rest above them movable, though it stays known by its
/// file.
pub const MAX_DEPTH_HELD: usize = 32;

/// What one account holds of the store.
#[derive(Debug, Default)]
struct Share {
    keys: usize,
    absent: usize,
    files: usize,
    folders: usize,
    full: bool,
    absent_full: bool,
}

/// The keys known, only ever added to: each by its path, by every file it
/// has been, and by the folders between it and its account's home, or
/// `/` for one outside it, which a session may not move.
#[derive(Debug, Default)]
pub struct Keys {
    paths: Vec<String>,
    by_path: HashMap<Vec<String>, usize>,
    by_file: HashMap<(u64, u64), usize>,
    folders: HashSet<Vec<String>>,
    /// Each pool of each account's share, by its home and whether it is
    /// the open pool, and whether each key is in the open pool.
    each: HashMap<(Vec<String>, bool), Share>,
    open: Vec<bool>,
}

impl Keys {
    /// Know the key at `path`, the account's whose home is `home`, and the
    /// file it is now, if it is one, against that account's share alone;
    /// only folders not held already count against it. Whether anything
    /// was new; when the share is full nothing known is let go, and
    /// [`Keys::full`] names the account.
    pub fn add(&mut self, path: &str, file: Option<(u64, u64)>, home: &str) -> bool {
        self.add_from(path, file, home, false)
    }

    /// [`Keys::add`] against the account's open pool where `open`, for a
    /// key named only in configuration a session may write, else its protected one. A key known already, named in
    /// protected configuration, is moved to the protected pool for what it
    /// is given from then on, never back; what it was
    /// given before stays counted where it was.
    pub fn add_from(&mut self, path: &str, file: Option<(u64, u64)>, home: &str, open: bool) -> bool {
        let Some(key) = crate::place(path) else {
            return false;
        };
        let home = crate::place(home).unwrap_or_default();
        let mut new = false;
        let n = match self.by_path.get(&key) {
            Some(&n) => {
                if !open {
                    self.open[n] = false;
                }
                n
            }
            None => {
                let mut folders = between(&key, home.clone());
                let deep = folders.len().saturating_sub(MAX_DEPTH_HELD);
                folders.drain(..deep);
                folders.retain(|f| !self.folders.contains(f));
                let limits = if open { OPEN } else { PROTECTED };
                let share = self.each.entry((home.clone(), open)).or_default();
                if file.is_none() && share.absent >= limits.absent {
                    share.absent_full = true;
                    return false;
                }
                if (file.is_some() && share.keys >= limits.keys) || share.folders + folders.len() > limits.folders {
                    share.full = true;
                    return false;
                }
                match file {
                    Some(_) => share.keys += 1,
                    None => share.absent += 1,
                }
                share.folders += folders.len();
                self.folders.extend(folders);
                self.paths.push(path.to_owned());
                self.open.push(open);
                self.by_path.insert(key, self.paths.len() - 1);
                new = true;
                self.paths.len() - 1
            }
        };
        if let Some(id) = file
            && !self.by_file.contains_key(&id)
        {
            let open = self.open[n];
            let limits = if open { OPEN } else { PROTECTED };
            let share = self.each.entry((home, open)).or_default();
            if share.files >= limits.files {
                share.full = true;
                return new;
            }
            share.files += 1;
            self.by_file.insert(id, n);
            new = true;
        }
        new
    }

    /// Know the key at `path`, known already, by its real path `real` too,
    /// a link along its way followed, with the folders between that and
    /// `home`, its account's real home, against the account's share: the
    /// real folders are those Endpoint Security names in a move or a clone.
    /// Whether anything was new.
    pub fn add_real(&mut self, path: &str, real: &str, home: &str) -> bool {
        let (Some(named), Some(key)) = (crate::place(path), crate::place(real)) else {
            return false;
        };
        let Some(&n) = self.by_path.get(&named) else {
            return false;
        };
        if self.by_path.contains_key(&key) {
            return false;
        }
        let home = crate::place(home).unwrap_or_default();
        let mut folders = between(&key, home.clone());
        let deep = folders.len().saturating_sub(MAX_DEPTH_HELD);
        folders.drain(..deep);
        folders.retain(|f| !self.folders.contains(f));
        let open = self.open[n];
        let limits = if open { OPEN } else { PROTECTED };
        let share = self.each.entry((home, open)).or_default();
        if share.keys >= limits.keys || share.folders + folders.len() > limits.folders {
            share.full = true;
            return false;
        }
        share.keys += 1;
        share.folders += folders.len();
        self.folders.extend(folders);
        self.by_path.insert(key, n);
        true
    }

    /// The key the file `id` has been, by its path.
    pub fn of_file(&self, id: (u64, u64)) -> Option<&str> {
        self.by_file.get(&id).map(|&n| self.paths[n].as_str())
    }

    /// The key at `path`, by its path as named.
    pub fn at(&self, path: &str) -> Option<&str> {
        if self.paths.is_empty() {
            return None;
        }
        self.by_path.get(&crate::place(path)?).map(|&n| self.paths[n].as_str())
    }

    /// Whether the folder `dir` lies between a key and its home.
    pub fn holds(&self, dir: &str) -> bool {
        !self.folders.is_empty() && crate::place(dir).is_some_and(|d| self.folders.contains(&d))
    }

    /// Each key inside the folder `dir`: its path below `dir`, as named
    /// there, and the key's own path.
    pub fn below(&self, dir: &str) -> Vec<(String, String)> {
        let Some(d) = crate::place(dir) else {
            return Vec::new();
        };
        self.by_path
            .iter()
            .filter(|(p, _)| p.len() > d.len() && p[..d.len()] == d[..])
            .map(|(p, &n)| (p[d.len()..].join("/"), self.paths[n].clone()))
            .collect()
    }

    /// Keys known by path, and files known.
    pub fn counts(&self) -> (usize, usize) {
        (self.paths.len(), self.by_file.len())
    }

    /// The homes whose pools are said full by `which`, sorted, each once.
    fn homes(&self, which: impl Fn(bool, &Share) -> bool) -> Vec<String> {
        let mut out: Vec<String> = self.each.iter().filter(|((_, open), s)| which(*open, s)).map(|((h, _), _)| format!("/{}", h.join("/"))).collect();
        out.sort();
        out.dedup();
        out
    }

    /// The homes of the accounts whose protected pool is full.
    pub fn full(&self) -> Vec<String> {
        self.homes(|open, s| !open && s.full)
    }

    /// The homes of the accounts whose open pool, for keys named only in
    /// configuration a session may write, is full.
    pub fn open_full(&self) -> Vec<String> {
        self.homes(|open, s| open && s.full)
    }

    /// The homes of the accounts whose allowance of keys not made yet is
    /// used up, in either pool.
    pub fn absent_full(&self) -> Vec<String> {
        self.homes(|_, s| s.absent_full)
    }
}

/// The folders between `key` and `home`, both as [`crate::place`] gives
/// them, neither included; for a key outside `home`, every folder above it
/// but `/`.
fn between(key: &[String], home: Vec<String>) -> Vec<Vec<String>> {
    let from = if !home.is_empty() && key.len() > home.len() && key[..home.len()] == home[..] { home.len() + 1 } else { 1 };
    (from..key.len()).map(|n| key[..n].to_vec()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEV: Account<'static> = Account { home: "/Users/dev", user: "dev", uid: 501 };

    /// A disk of files and folders by path, every key there kept as a file
    /// numbered by its place in `keys`, every read and listing counted.
    #[derive(Default)]
    struct Fake {
        files: HashMap<String, String>,
        folders: HashMap<String, Vec<String>>,
        keys: Vec<String>,
        known: Vec<String>,
        reads: usize,
        lists: usize,
        left: Option<usize>,
    }

    impl Disk for Fake {
        fn known(&mut self, path: &str, _: Option<(u64, u64)>) -> bool {
            self.known.iter().any(|k| k == path)
        }
        fn more(&mut self) -> bool {
            match &mut self.left {
                Some(0) => false,
                Some(n) => {
                    *n -= 1;
                    true
                }
                None => true,
            }
        }
        fn read(&mut self, path: &str) -> Option<String> {
            self.reads += 1;
            self.files.get(path).cloned()
        }
        fn list(&mut self, dir: &str) -> Option<Vec<String>> {
            self.lists += 1;
            self.folders.get(dir).cloned()
        }
        fn key(&mut self, path: &str, _: &Account<'_>) -> Option<Option<(u64, u64)>> {
            let n = self.keys.iter().position(|k| k == path)?;
            Some(Some((1, n as u64)))
        }
    }

    fn fake(files: &[(&str, &str)], folders: &[(&str, &[&str])], keys: &[&str]) -> Fake {
        Fake {
            files: files.iter().map(|(p, t)| ((*p).to_owned(), (*t).to_owned())).collect(),
            folders: folders.iter().map(|(d, n)| ((*d).to_owned(), n.iter().map(|s| (*s).to_owned()).collect())).collect(),
            keys: keys.iter().map(|s| (*s).to_owned()).collect(),
            ..Fake::default()
        }
    }

    fn paths(r: &Reading) -> Vec<&str> {
        r.keys.iter().map(|(p, _)| p.as_str()).collect()
    }

    /// Each line as OpenSSH 10.2's `ssh -G` read it on
    /// the development host, from a configuration of these lines: a
    /// trailing comment ends the value, quotes are taken off and keep
    /// spaces, a backslash escapes, `=` and spaces part the keyword, and a
    /// `#` inside a value is part of it.
    #[test]
    fn lines_are_read_as_openssh_reads_them() {
        for (line, want) in [
            ("IdentityFile /k/a # a trailing comment", Some(("identityfile", vec!["/k/a"]))),
            ("IdentityFile=/k/b", Some(("identityfile", vec!["/k/b"]))),
            ("  identityfile   =  /k/c", Some(("identityfile", vec!["/k/c"]))),
            ("IdentityFile \"/k/My Keys/d\"", Some(("identityfile", vec!["/k/My Keys/d"]))),
            ("IdentityFile '/k/e f'", Some(("identityfile", vec!["/k/e f"]))),
            ("IdentityFile /k/g\\ h", Some(("identityfile", vec!["/k/g h"]))),
            ("IdentityFile /k/i#j", Some(("identityfile", vec!["/k/i#j"]))),
            ("IdentityFile /k/\"x y\"z", Some(("identityfile", vec!["/k/x yz"]))),
            ("Include a b # c", Some(("include", vec!["a", "b"]))),
            ("Include \"x y\" z", Some(("include", vec!["x y", "z"]))),
            ("IdentityFile \"/k/open", None),
            ("IdentityFile", None),
            ("# IdentityFile /k/z", None),
            ("", None),
            ("IdentityFile #/k/z", None),
        ] {
            let got = parse_line(line);
            let want = want.map(|(k, a): (&str, Vec<&str>)| (k.to_owned(), a.into_iter().map(str::to_owned).collect::<Vec<_>>()));
            match (&got, &want) {
                (Some((k, a)), Some((wk, wa))) => assert_eq!((k, a), (wk, wa), "{line}"),
                _ => assert_eq!(got.is_none() || got.as_ref().is_some_and(|(_, a)| a.is_empty()), want.is_none(), "{line}: {got:?}"),
            }
        }
    }

    #[test]
    fn an_identity_file_names_one_file_or_none() {
        for (value, want) in [
            ("~/keys/deploy", Some("/Users/dev/keys/deploy")),
            ("~dev/k", Some("/Users/dev/k")),
            ("~/My Keys/prod", Some("/Users/dev/My Keys/prod")),
            ("%d/work/id_ci", Some("/Users/dev/work/id_ci")),
            ("/opt/keys/%u-%i", Some("/opt/keys/dev-501")),
            ("${HOME}/k", Some("/Users/dev/k")),
            ("/srv/100%%.key", Some("/srv/100%.key")),
            ("/Volumes/Keys/a*b", Some("/Volumes/Keys/a*b")),
        ] {
            assert_eq!(expand(value, &DEV).as_deref(), want, "{value}");
        }
        let long_name = format!("/k/{}", "n".repeat(MAX_NAME + 1));
        let long_path = format!("/k{}", "/n".repeat(MAX_PATH / 2 + 1));
        for value in [
            "none", "NONE", "~/keys/deploy.pub", "~/keys/deploy.PUB", "~/.ssh/%h", "%d/keys/%r@%h", "${KEYS}/k", "~other/k", "keys/deploy", "id_ed25519", "%", "~/k%",
            &long_name, &long_path,
        ] {
            assert_eq!(expand(value, &DEV), None, "{value}");
        }
    }

    /// Patterns are matched without recursion, runs of
    /// `*` collapsed, so a long or star-heavy pattern costs little and never
    /// overflows a stack; classes and escapes as glob(3) reads them.
    #[test]
    fn patterns_match_as_glob_reads_them_at_little_cost() {
        let m = |p: &str, n: &str| matches(&compile(p), &n.chars().collect::<Vec<_>>());
        for (p, n) in [("*", "a"), ("*.conf", "x.conf"), ("a?c", "abc"), ("[ab]x", "bx"), ("[!a]x", "bx"), ("[a-c]1", "b1"), ("\\*", "*"), ("[", "["), ("**a**", "xay"), ("", "")] {
            assert!(m(p, n), "{p} {n}");
        }
        for (p, n) in [("*.conf", "x.txt"), ("a?c", "ac"), ("[ab]x", "cx"), ("[!a]x", "ax"), ("\\*", "a"), ("a", "")] {
            assert!(!m(p, n), "{p} {n}");
        }
        assert_eq!(compile(&"*".repeat(200_000)), [Glob::Any]);
        let name: Vec<char> = "x".repeat(MAX_NAME).chars().collect();
        let started = std::time::Instant::now();
        let hard = format!("{}y", "*x".repeat(120));
        assert!(!matches(&compile(&hard), &name));
        assert!(started.elapsed() < std::time::Duration::from_secs(1), "{:?}", started.elapsed());
        let on_a_small_stack = std::thread::Builder::new().stack_size(64 * 1024).spawn(move || m(&"*".repeat(200_000), "a")).unwrap().join().unwrap();
        assert!(on_a_small_stack);
    }

    #[test]
    fn the_keys_are_read_from_both_configurations_and_what_they_include() {
        let mut disk = fake(
            &[
                ("/Users/dev/.ssh/config", "Host *\n  IdentityFile ~/.ssh/id_ed25519\n  IdentityFile ~/keys/work # work\nInclude config.d/* ~/extra.conf\n# IdentityFile ~/keys/commented\n"),
                ("/Users/dev/.ssh/config.d/a", "Host a\n identityfile=%d/keys/a\n identityfile ~/keys/a.pub\n"),
                ("/Users/dev/.ssh/config.d/b", "Match host b\n IdentityFile \"~/keys/b key\"\n Include /Users/dev/.ssh/config\n"),
                ("/Users/dev/extra.conf", "IdentityFile /opt/keys/%u\nIdentityFile ~/keys/%h\n"),
                ("/etc/ssh/ssh_config", "Include /etc/ssh/ssh_config.d/*.conf ~/nope.conf\nIdentityFile ~/keys/system\n"),
                ("/etc/ssh/ssh_config.d/x.conf", "IdentityFile ~/keys/from-etc\n"),
            ],
            &[("/Users/dev/.ssh/config.d", &["b", "a", ".hidden"]), ("/etc/ssh/ssh_config.d", &["x.conf", "y.txt"])],
            &["/Users/dev/.ssh/id_ed25519", "/Users/dev/keys/a", "/Users/dev/keys/b key", "/Users/dev/keys/from-etc", "/Users/dev/keys/system", "/Users/dev/keys/work", "/opt/keys/dev"],
        );
        let r = read_keys(&DEV, &mut disk, &mut HashMap::new(), BOUNDS);
        assert_eq!(
            paths(&r),
            ["/Users/dev/.ssh/id_ed25519", "/Users/dev/keys/work", "/Users/dev/keys/a", "/Users/dev/keys/b key", "/opt/keys/dev", "/Users/dev/keys/system", "/Users/dev/keys/from-etc"]
        );
        assert_eq!(r.cut, None);
        assert!(read_keys(&DEV, &mut fake(&[], &[], &[]), &mut HashMap::new(), BOUNDS).keys.is_empty());
    }

    /// A folder's pattern, a class and a quoted name with a
    /// space are followed as glob(3) follows them; the system's own
    /// configuration's tilde is not expanded, as OpenSSH refuses it there.
    #[test]
    fn includes_follow_glob_in_every_name() {
        let mut disk = fake(
            &[
                ("/Users/dev/.ssh/config", "Include ~/.lima/*/ssh.config \"~/My Conf/c\" ~/conf.d/[ab].conf\n"),
                ("/Users/dev/.lima/vm1/ssh.config", "IdentityFile ~/keys/lima-dev\n"),
                ("/Users/dev/My Conf/c", "IdentityFile ~/keys/spaced\n"),
                ("/Users/dev/conf.d/a.conf", "IdentityFile ~/keys/a\n"),
                ("/Users/dev/conf.d/c.conf", "IdentityFile ~/keys/c\n"),
                ("/etc/ssh/ssh_config", "Include ~/sys.conf\n"),
                ("/Users/dev/sys.conf", "IdentityFile ~/keys/sys\n"),
            ],
            &[("/Users/dev/.lima", &["vm1", "_config"]), ("/Users/dev/conf.d", &["a.conf", "c.conf"])],
            &["/Users/dev/keys/lima-dev", "/Users/dev/keys/spaced", "/Users/dev/keys/a", "/Users/dev/keys/c", "/Users/dev/keys/sys"],
        );
        assert_eq!(paths(&read_keys(&DEV, &mut disk, &mut HashMap::new(), BOUNDS)), ["/Users/dev/keys/lima-dev", "/Users/dev/keys/spaced", "/Users/dev/keys/a"]);
    }

    /// A key a named tool keeps, in its own
    /// configuration, is the tool's, left out and said; the same key named
    /// in the developer's own configuration is kept, as is one a tool's
    /// configuration names elsewhere, and one in any other folder of the
    /// developer's own beside its configuration.
    #[test]
    fn a_tools_own_key_in_its_own_configuration_is_left_to_it() {
        let own = [
            ("/Users/dev/.ssh/config", "Include ~/.config/ssh/config ~/.secrets/ssh_config ~/proj/ssh-config\n"),
            ("/Users/dev/.config/ssh/config", "IdentityFile ~/.config/ssh/id_work\n"),
            ("/Users/dev/.secrets/ssh_config", "IdentityFile ~/.secrets/id_prod\n"),
            ("/Users/dev/proj/ssh-config", "IdentityFile /Users/dev/proj/.vagrant/machines/default/virtualbox/private_key\nIdentityFile ~/.vagrant.d/insecure_private_key\n"),
        ];
        let keys = ["/Users/dev/.config/ssh/id_work", "/Users/dev/.secrets/id_prod"];
        let r = read_keys(&DEV, &mut fake(&own, &[], &keys), &mut HashMap::new(), BOUNDS);
        assert_eq!(paths(&r), keys, "the developer's own folders");
        assert_eq!(r.tools, ["/Users/dev/proj/.vagrant/machines/default/virtualbox/private_key", "/Users/dev/.vagrant.d/insecure_private_key"]);
        let lima = [("/Users/dev/.ssh/config", "Include ~/.lima/*/ssh.config\n"), ("/Users/dev/.lima/vm/ssh.config", "IdentityFile \"/Users/dev/.lima/_config/user\"\n")];
        let r = read_keys(&DEV, &mut fake(&lima, &[("/Users/dev/.lima", &["vm"])], &["/Users/dev/.lima/_config/user"]), &mut HashMap::new(), BOUNDS);
        assert!(paths(&r).is_empty());
        assert_eq!(r.tools, ["/Users/dev/.lima/_config/user"]);
        let files = [
            ("/Users/dev/.ssh/config", "Include ~/.orbstack/ssh/config ~/.colima/ssh_config\n"),
            ("/Users/dev/.orbstack/ssh/config", "IdentityFile ~/.orbstack/ssh/id_ed25519\nIdentityFile ~/keys/shared\n"),
            ("/Users/dev/.colima/ssh_config", "IdentityFile \"/Users/dev/.colima/_lima/_config/user\"\n"),
        ];
        let keys = ["/Users/dev/.orbstack/ssh/id_ed25519", "/Users/dev/keys/shared", "/Users/dev/.colima/_lima/_config/user"];
        assert_eq!(paths(&read_keys(&DEV, &mut fake(&files, &[], &keys), &mut HashMap::new(), BOUNDS)), ["/Users/dev/keys/shared"]);
        let mut named = files;
        named[0].1 = "Include ~/.orbstack/ssh/config\nIdentityFile ~/.orbstack/ssh/id_ed25519\n";
        assert_eq!(paths(&read_keys(&DEV, &mut fake(&named, &[], &keys), &mut HashMap::new(), BOUNDS)), ["/Users/dev/.orbstack/ssh/id_ed25519", "/Users/dev/keys/shared"]);
    }

    /// Names that are no key's do not count against the keys'
    /// bound, so a flood of them pushes no real key out; and a bound
    /// reached says so.
    #[test]
    fn a_flood_of_absent_names_pushes_no_key_out() {
        let flood: String = (0..500).map(|n| format!("IdentityFile /a/{n:04}\n")).collect();
        let files = [("/Users/dev/.ssh/config", "Include ~/flood.conf\nIdentityFile ~/keys/prod\n"), ("/Users/dev/flood.conf", flood.as_str())];
        let r = read_keys(&DEV, &mut fake(&files, &[], &["/Users/dev/keys/prod"]), &mut HashMap::new(), BOUNDS);
        assert_eq!((paths(&r), r.cut), (vec!["/Users/dev/keys/prod"], None));
        let many: String = (0..100).map(|n| format!("IdentityFile /k/{n:03}\n")).collect();
        let keys: Vec<String> = (0..100).map(|n| format!("/k/{n:03}")).collect();
        let mut disk = fake(&[("/Users/dev/.ssh/config", many.as_str())], &[], &[]);
        disk.keys = keys;
        let r = read_keys(&DEV, &mut disk, &mut HashMap::new(), BOUNDS);
        assert_eq!((r.keys.len(), r.cut), (BOUNDS.keys, Some("more keys than are kept")));
        // Those known already take no slot, so the next reading
        // reaches the keys after them.
        disk.known = disk.keys[..BOUNDS.keys].to_vec();
        let r = read_keys(&DEV, &mut disk, &mut HashMap::new(), BOUNDS);
        assert_eq!((r.keys.len(), r.cut), (100, None));
    }

    /// Every step is bounded, failed reads, listings
    /// and names included, and each folder is listed once; a bound reached
    /// cuts the reading short and says so.
    #[test]
    fn includes_files_listings_and_names_are_bounded() {
        let wide: String = (0..200).map(|n| format!("Include /a/f{n}\n")).collect();
        let mut disk = fake(&[("/Users/dev/.ssh/config", wide.as_str())], &[], &[]);
        let r = read_keys(&DEV, &mut disk, &mut HashMap::new(), BOUNDS);
        assert_eq!((disk.reads, r.cut.is_some()), (BOUNDS.files, true), "failed reads count");
        let patterns: String = (0..100).map(|n| format!("Include /d/*{n}\n")).collect();
        let names: Vec<String> = (0..300).map(|n| format!("n{n}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut disk = fake(&[("/Users/dev/.ssh/config", patterns.as_str())], &[("/d", &names)], &[]);
        let r = read_keys(&DEV, &mut disk, &mut HashMap::new(), BOUNDS);
        assert_eq!(disk.lists, 1, "each folder listed once");
        assert!(r.cut.is_some());
        let deep = |n: usize| format!("Include /d{}\nIdentityFile /k/{n}\n", n + 1);
        let chain: Vec<(String, String)> = (0..40).map(|n| (if n == 0 { "/Users/dev/.ssh/config".to_owned() } else { format!("/d{n}") }, deep(n))).collect();
        let chain: Vec<(&str, &str)> = chain.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let keys: Vec<String> = (0..40).map(|n| format!("/k/{n}")).collect();
        let mut disk = fake(&chain, &[], &[]);
        disk.keys = keys;
        assert_eq!(read_keys(&DEV, &mut disk, &mut HashMap::new(), BOUNDS).keys.len(), MAX_DEPTH + 1);
        let huge = format!("Include /x/{}\n", "*".repeat(200_000));
        let mut disk = fake(&[("/Users/dev/.ssh/config", huge.as_str())], &[("/x", &["a"])], &[]);
        assert_eq!(read_keys(&DEV, &mut disk, &mut HashMap::new(), BOUNDS).cut, None);
        assert_eq!(disk.lists, 0, "a name longer than a name can be is matched against nothing");
        let mut slow = fake(&[("/Users/dev/.ssh/config", "IdentityFile /k/a\n")], &[], &["/k/a"]);
        slow.left = Some(0);
        assert_eq!(read_keys(&DEV, &mut slow, &mut HashMap::new(), BOUNDS).cut, Some("its time ran out"));
    }

    /// Keys are only ever added, by path, by every file each has
    /// been and by the folders between each and its home, or `/`; bounded,
    /// and full, nothing known is let go.
    #[test]
    fn keys_are_only_added_and_their_folders_held() {
        let mut k = Keys::default();
        assert!(k.add("/Users/e2/keys/work/deploy", Some((1, 7)), "/Users/e2"));
        assert!(!k.add("/Users/e2/keys/work/deploy", Some((1, 7)), "/Users/e2"));
        assert!(k.add("/Users/e2/keys/work/deploy", Some((1, 8)), "/Users/e2"), "made anew");
        assert!(k.add("/opt/keys/e2", None, "/Users/e2"));
        assert!(k.add("/tmp/k", Some((2, 2)), "/Users/e2"));
        assert_eq!((k.of_file((1, 7)), k.of_file((1, 8))), (Some("/Users/e2/keys/work/deploy"), Some("/Users/e2/keys/work/deploy")));
        assert_eq!(k.at("/Users/e2/Keys/WORK/../work/deploy"), Some("/Users/e2/keys/work/deploy"));
        assert_eq!(k.at("/private/tmp/k"), Some("/tmp/k"));
        for dir in ["/Users/e2/keys", "/Users/e2/keys/work", "/opt/keys", "/opt", "/private/tmp"] {
            assert!(k.holds(dir), "{dir}");
        }
        for dir in ["/Users/e2", "/Users", "/", "/Users/e2/keys/work/deploy", "/Users/e2/other"] {
            assert!(!k.holds(dir), "{dir}");
        }
        assert_eq!(k.below("/Users/e2/keys"), [("work/deploy".to_owned(), "/Users/e2/keys/work/deploy".to_owned())]);
        assert_eq!(k.counts(), (3, 3));
        for n in 0..1000 {
            k.add(&format!("/Users/e2/f/{n}"), Some((9, n)), "/Users/e2");
        }
        assert_eq!(k.full(), ["/users/e2"]);
        assert_eq!(k.at("/Users/e2/keys/work/deploy"), Some("/Users/e2/keys/work/deploy"), "nothing let go");
        assert_eq!(k.counts().0, MAX_KEYS_EACH + 1, "one account's share, and its one key not made yet");
        assert!(k.add("/Users/dev/keys/k", Some((3, 3)), "/Users/dev"), "another account's share is its own");
    }

    /// Keys named only in an include a session may write,
    /// files it made or chains of deep folders, fill only that account's
    /// small open pool, so the developer's own share still takes the keys
    /// its protected configuration names; a key named in both is the
    /// protected pool's.
    #[test]
    fn a_writable_include_fills_only_its_own_small_pool() {
        let flood: String = (0..300).map(|n| format!("IdentityFile ~/junk/{n:03}\n")).collect();
        let files = [("/Users/dev/.ssh/config", "Include ~/.config/x/config\nIdentityFile ~/keys/prod\n"), ("/Users/dev/.config/x/config", flood.as_str())];
        let mut keys: Vec<String> = (0..300).map(|n| format!("/Users/dev/junk/{n:03}")).collect();
        keys.push("/Users/dev/keys/prod".to_owned());
        let mut disk = fake(&files, &[], &[]);
        disk.keys = keys;
        let mut bounds = BOUNDS;
        bounds.keys = 400;
        let r = read_keys(&DEV, &mut disk, &mut HashMap::new(), bounds);
        assert!(!r.open.contains("/Users/dev/keys/prod") && r.open.contains("/Users/dev/junk/000"));
        let mut k = Keys::default();
        for (path, file) in &r.keys {
            k.add_from(path, *file, "/Users/dev", r.open.contains(path));
        }
        assert_eq!((k.open_full(), k.full()), (vec!["/users/dev".to_owned()], Vec::<String>::new()));
        assert!(k.at("/Users/dev/keys/prod").is_some(), "the developer's own key");
        assert!(k.add_from("/Users/dev/keys/next", Some((5, 5)), "/Users/dev", false), "and the next");
        let mut deep = Keys::default();
        for n in 0..40u64 {
            let chain: String = (0..33).map(|d| format!("/c{n}d{d}")).collect();
            deep.add_from(&format!("/Users/dev{chain}/k"), Some((6, n)), "/Users/dev", true);
        }
        assert_eq!(deep.open_full(), ["/users/dev"], "deep chains fill the open pool's folders");
        assert!(deep.add_from("/Users/dev/keys/prod", Some((6, 99)), "/Users/dev", false));
    }

    /// A writable include, which the developer's `~/.ssh/config` includes,
    /// includes `spelt`, which the disk reads as `read_as` and which names 300
    /// keys: they must fill only the open pool, and the developer's own key
    /// and the next one must still fit the protected one.
    fn a_writable_include_names_a_flood_by(spelt: &str, read_as: &str) {
        let flood: String = (0..300).map(|n| format!("IdentityFile ~/junk/{n:03}\n")).collect();
        let junk: Vec<String> = (0..300).map(|n| format!("/Users/dev/junk/{n:03}")).collect();
        let mut disk = fake(
            &[("/Users/dev/.ssh/config", "Include ~/.config/x/config\nIdentityFile ~/keys/prod\n"), ("/Users/dev/.config/x/config", &format!("Include {spelt}\n")), (read_as, flood.as_str())],
            &[],
            &[],
        );
        disk.keys = junk.clone();
        disk.keys.push("/Users/dev/keys/prod".to_owned());
        let mut bounds = BOUNDS;
        bounds.keys = 400;
        let r = read_keys(&DEV, &mut disk, &mut HashMap::new(), bounds);
        assert_eq!(r.keys.len(), 301, "{spelt}: every key read");
        assert!(junk.iter().all(|k| r.open.contains(k)), "{spelt}: each key a session names is open");
        assert!(!r.open.contains("/Users/dev/keys/prod"), "{spelt}");
        let mut k = Keys::default();
        for (path, file) in &r.keys {
            k.add_from(path, *file, "/Users/dev", r.open.contains(path));
        }
        assert_eq!((k.open_full(), k.full()), (vec!["/users/dev".to_owned()], Vec::<String>::new()), "{spelt}");
        assert!(k.at("/Users/dev/keys/prod").is_some() && k.add_from("/Users/dev/keys/next", Some((5, 5)), "/Users/dev", false), "{spelt}: the developer's own share is not full");
    }

    /// An include is judged by where its file lies once `.`
    /// and `..` are resolved, so a path that climbs out of `~/.ssh` or
    /// `/etc/ssh` into a folder a session writes fills the open pool, however
    /// it is spelt.
    #[test]
    fn a_relative_include_that_climbs_out_of_ssh_is_open() {
        a_writable_include_names_a_flood_by("../junk/flood", "/Users/dev/.ssh/../junk/flood");
    }

    #[test]
    fn a_tilde_include_that_climbs_out_of_ssh_is_open() {
        a_writable_include_names_a_flood_by("~/.ssh/../junk/flood", "/Users/dev/.ssh/../junk/flood");
    }

    #[test]
    fn an_absolute_include_that_climbs_out_of_etc_ssh_is_open() {
        a_writable_include_names_a_flood_by("/etc/ssh/../../tmp/flood", "/etc/ssh/../../tmp/flood");
    }

    #[test]
    fn dots_and_doubled_slashes_do_not_hide_where_an_include_lies() {
        a_writable_include_names_a_flood_by("~/.ssh/./../junk/./flood", "/Users/dev/.ssh/./../junk/./flood");
        a_writable_include_names_a_flood_by("~/.ssh//../junk/flood", "/Users/dev/.ssh//../junk/flood");
    }

    #[test]
    fn an_include_that_stays_in_ssh_is_protected_whatever_dots_it_has() {
        let kept =[("/Users/dev/.ssh/config", "Include config.d/../more ./here ../.ssh/there\n"), ("/Users/dev/.ssh/config.d/../more", "IdentityFile ~/keys/a\n"), ("/Users/dev/.ssh/./here", "IdentityFile ~/keys/b\n"), ("/Users/dev/.ssh/../.ssh/there", "IdentityFile ~/keys/c\n")];
        let r = read_keys(&DEV, &mut fake(&kept, &[], &["/Users/dev/keys/a", "/Users/dev/keys/b", "/Users/dev/keys/c"]), &mut HashMap::new(), BOUNDS);
        assert_eq!(paths(&r), ["/Users/dev/keys/a", "/Users/dev/keys/b", "/Users/dev/keys/c"]);
        assert!(r.open.is_empty(), "a path that stays in ~/.ssh is the protected pool's");
    }

    /// A key a session names in its include before the
    /// developer names it in protected configuration is parked in the open
    /// pool, which the session then fills. Once a protected file names it the
    /// key's later files and real path are held against the protected pool,
    /// and a later naming in the open pool never moves it back.
    #[test]
    fn a_key_named_first_in_an_open_include_moves_to_the_protected_pool() {
        let mut k = Keys::default();
        assert!(k.add_from("/Users/dev/keys/prod", None, "/Users/dev", true), "parked, not made yet");
        for n in 0..200u64 {
            k.add_from(&format!("/Users/dev/junk/{}", n % 40), Some((8, n)), "/Users/dev", true);
        }
        assert_eq!(k.open_full(), ["/users/dev"], "the session has filled the open pool");
        assert!(k.add_from("/Users/dev/keys/prod", Some((9, 1)), "/Users/dev", false), "the developer's naming holds its file");
        assert_eq!(k.of_file((9, 1)), Some("/Users/dev/keys/prod"));
        assert!(k.add_real("/Users/dev/keys/prod", "/Users/dev/Dropbox/keys/prod", "/Users/dev"), "and its real path");
        assert!(k.holds("/Users/dev/Dropbox/keys"));
        assert!(k.add_from("/Users/dev/keys/prod", Some((9, 2)), "/Users/dev", true), "a later naming in the open pool leaves it in the protected one");
        assert_eq!((k.of_file((9, 2)), k.full()), (Some("/Users/dev/keys/prod"), Vec::<String>::new()));
    }

    /// Names of files not there count against a small
    /// allowance of their own, so however many an included configuration
    /// gives, the account's real keys are still added, and a name not held
    /// is held once its file is made.
    #[test]
    fn absent_names_never_fill_the_share_real_keys_need() {
        let mut k = Keys::default();
        for n in 0..1000 {
            k.add(&format!("/Users/dev/flood/{n}"), None, "/Users/dev");
        }
        assert_eq!((k.absent_full(), k.full()), (vec!["/users/dev".to_owned()], Vec::<String>::new()));
        assert_eq!(k.counts().0, MAX_ABSENT_EACH);
        assert!(k.add("/Users/dev/keys/prod", Some((1, 1)), "/Users/dev"), "a real key still added");
        assert!(!k.add("/Users/dev/keys/later", None, "/Users/dev"), "no allowance left for another not made yet");
        assert!(k.add("/Users/dev/keys/later", Some((1, 2)), "/Users/dev"), "held once it is made");
    }

    /// A key named through a link is known by its real path
    /// too, with the real folders between it and its home held, and found
    /// below the real folder, as a clone of that folder names it.
    #[test]
    fn a_key_named_through_a_link_is_held_by_its_real_folders_too() {
        let mut k = Keys::default();
        assert!(k.add("/Users/dev/Keys/deploy", Some((1, 1)), "/Users/dev"));
        assert!(k.add_real("/Users/dev/Keys/deploy", "/Users/dev/Dropbox/keys/deploy", "/Users/dev"));
        assert!(!k.add_real("/Users/dev/Keys/deploy", "/Users/dev/Dropbox/keys/deploy", "/Users/dev"), "known already");
        assert!(!k.add_real("/Users/dev/none", "/Users/dev/x", "/Users/dev"), "no such key");
        assert!(k.holds("/Users/dev/Keys") && k.holds("/Users/dev/Dropbox") && k.holds("/Users/dev/Dropbox/keys"));
        assert_eq!(k.at("/Users/dev/Dropbox/keys/deploy"), Some("/Users/dev/Keys/deploy"));
        assert_eq!(k.below("/Users/dev/Dropbox/keys"), [("deploy".to_owned(), "/Users/dev/Keys/deploy".to_owned())]);
        assert!(k.add_real("/Users/dev/Keys/deploy", "/Volumes/Work/keys/deploy", "/Users/dev"));
        assert!(k.holds("/Volumes/Work/keys") && k.holds("/Volumes"));
    }

    /// Another account's keys, however deep and many, fill only
    /// that account's share of held folders, each key holding at most the
    /// folders nearest it, and folders held already count for no one; the
    /// developer's and root's keys are added after it.
    #[test]
    fn another_accounts_deep_keys_fill_only_its_own_share() {
        let mut k = Keys::default();
        let deep = |n: usize| format!("/Users/evil/{}/k{n}", (0..500).map(|d| format!("d{d}")).collect::<Vec<_>>().join("/"));
        for n in 0..100 {
            k.add(&deep(n), None, "/Users/evil");
        }
        assert!(k.holds(&format!("/Users/evil/{}", (0..500).map(|d| format!("d{d}")).collect::<Vec<_>>().join("/"))));
        assert!(!k.holds("/Users/evil/d0"), "past the depth held");
        assert!(k.add("/Users/dev/keys/prod", Some((1, 1)), "/Users/dev"));
        assert!(k.add("/var/root/keys/r", Some((1, 2)), "/var/root"));
        assert!(k.holds("/Users/dev/keys") && k.holds("/private/var/root/keys"));
        assert_eq!(k.full(), Vec::<String>::new(), "one key's 32 folders, shared by the others");
        for n in 0..=MAX_KEYS_EACH as u64 {
            k.add(&format!("/Users/evil/w{n}/x/k"), Some((7, n)), "/Users/evil");
        }
        assert_eq!(k.full(), ["/users/evil"]);
        assert!(k.add("/Users/dev/keys/next", Some((1, 3)), "/Users/dev"), "the developer's share untouched");
    }
}
