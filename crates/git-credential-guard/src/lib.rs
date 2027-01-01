//! Guard's own credential helper for git on Linux, `git-credential-guard`.
//!
//! It speaks git's credential-helper protocol (`git-credential(1)`) for the
//! two files `git-credential-store(1)` keeps logins in, the developer's
//! `~/.git-credentials` and `~/.config/git/credentials`, in the format it
//! gives them, and for nothing else: `get` prints
//! the first stored credential that matches git's request, `store` puts a
//! credential first and drops the line it replaces, and `erase` removes
//! the lines that match. It runs no other program and reads no git
//! configuration. The installer makes it root's, set-group-ID to a group no
//! account holds, mode 2755, so that `guardd-linux` lets it, and no other
//! program, read the store from an agent's session, with no `sudo` from the
//! developer day to day. Splitting,
//! matching and writing follow git 2.43's `builtin/credential-store.c` and
//! `credential.c`, but for refusals of its own: a request with no protocol
//! or no host is answered with nothing; the store is judged by what was
//! opened at its name, never written from a read that failed, never grown
//! past what it will read, and rewritten in place, so that no other file
//! ever holds it.

use std::fmt::Write as _;
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(test)]
mod tests;

/// The most of git's request read; a longer one is refused. git writes
/// lines of up to 64 KiB, one for each of a server's `WWW-Authenticate`
/// headers among them.
pub const MAX_REQUEST: usize = 256 * 1024;

/// The most of the store read; a longer one is neither read nor written.
pub const MAX_STORE: usize = 1024 * 1024;

/// A credential, as git's request and the store's lines give it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Credential {
    pub protocol: Option<String>,
    pub host: Option<String>,
    pub path: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
}

/// git's request as it comes on `from`: up to the blank line that ends it,
/// or the stream's end if that comes first, so that a caller that sends the
/// blank line and waits for its answer has it. No more than a little past
/// [`MAX_REQUEST`] is read, which [`read_request`] then refuses.
pub fn take_request(from: &mut dyn Read) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let mut line = 0;
    while out.len() <= MAX_REQUEST {
        match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
        while let Some(n) = out[line..].iter().position(|b| *b == b'\n') {
            if matches!(&out[line..line + n], b"" | b"\r") {
                out.truncate(line);
                return Ok(out);
            }
            line += n + 1;
        }
    }
    Ok(out)
}

/// git's request, `key=value` lines up to a blank line or the end, each
/// split at its first `=`, a carriage return before a newline dropped, as
/// git's `credential_read()` reads them. `url` sets every part, clearing
/// what came before it; any key it does not know is passed over, whatever
/// bytes its value holds, as git's own helpers pass over keys added after
/// them. A line with no `=` or with a NUL, a value used that is not UTF-8,
/// or a request longer than [`MAX_REQUEST`] is refused. No value is
/// repeated in an error.
pub fn read_request(input: &[u8]) -> Result<Credential, String> {
    if input.len() > MAX_REQUEST {
        return Err(format!("the request is longer than {MAX_REQUEST} bytes"));
    }
    let mut c = Credential::default();
    for line in input.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if line.contains(&0) {
            return Err("the request holds a NUL".to_owned());
        }
        let Some(at) = line.iter().position(|b| *b == b'=') else {
            return Err("the request holds a line with no =".to_owned());
        };
        let (key, value) = (&line[..at], &line[at + 1..]);
        let text = || String::from_utf8(value.to_vec()).map_err(|_| "a part of the request that is used is not UTF-8".to_owned());
        match key {
            b"protocol" => c.protocol = Some(text()?),
            b"host" => c.host = Some(text()?),
            b"path" => c.path = Some(text()?),
            b"username" => c.username = Some(text()?),
            b"password" => c.password = Some(text()?),
            b"url" => c = from_url(&text()?).ok_or_else(|| "the request's url is not one".to_owned())?,
            _ => {}
        }
    }
    Ok(c)
}

/// One of the store's lines as a credential, split as git's
/// `credential_from_url_gently()` splits it: the scheme before `://`; then,
/// if an `@` comes before the first `/`, `?` or `#`, a username before it,
/// up to a `:` before it if there is one, which starts the password; the
/// host from there to that `/`, `?` or `#`; and the path after it, its
/// leading slashes skipped and its trailing ones trimmed. Every part but
/// the scheme is percent-decoded, a `%` not followed by two hex digits kept
/// as it is. None for a line with no scheme, or a part that holds a newline
/// or a NUL once decoded, or is not UTF-8.
pub fn from_url(url: &str) -> Option<Credential> {
    let (protocol, rest) = url.split_once("://")?;
    if protocol.is_empty() || protocol.contains(['\n', '\0']) {
        return None;
    }
    let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (username, password, host_start) = match (rest.find('@'), rest.find(':')) {
        (Some(at), Some(colon)) if at < host_end && colon < at => {
            (Some(decode(&rest[..colon])?), Some(decode(&rest[colon + 1..at])?), at + 1)
        }
        (Some(at), _) if at < host_end => (Some(decode(&rest[..at])?), None, at + 1),
        _ => (None, None, 0),
    };
    let host = decode(&rest[host_start..host_end])?;
    let path = match rest[host_end..].trim_start_matches('/') {
        "" => None,
        p => {
            let mut p = decode(p)?;
            while p.len() > 1 && p.ends_with('/') {
                p.pop();
            }
            Some(p)
        }
    };
    Some(Credential { protocol: Some(protocol.to_owned()), host: Some(host), path, username, password })
}

/// Percent-decoding as git's `url_decode_mem()` does it, with no `+` read
/// as a space; None if the result holds a newline or a NUL, or is not
/// UTF-8.
fn decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).ok().filter(|s| !s.contains(['\n', '\0']))
}

/// The store's line for a credential, as git-credential-store writes it:
/// `PROTOCOL://USERNAME:PASSWORD@HOST`, then `/PATH` if it has one; the
/// username, password and host percent-encoded but for RFC 3986's
/// unreserved characters, the path but for its reserved and unreserved
/// ones, in lowercase hex.
pub fn to_url(c: &Credential) -> String {
    let mut s = format!("{}://", c.protocol.as_deref().unwrap_or(""));
    encode(&mut s, c.username.as_deref().unwrap_or(""), false);
    s.push(':');
    encode(&mut s, c.password.as_deref().unwrap_or(""), false);
    s.push('@');
    encode(&mut s, c.host.as_deref().unwrap_or(""), false);
    if let Some(p) = &c.path {
        s.push('/');
        encode(&mut s, p, true);
    }
    s
}

fn encode(out: &mut String, s: &str, reserved_too: bool) {
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) || (reserved_too && b":/?#[]@!$&'()*+,;=".contains(&b)) {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02x}");
        }
    }
}

/// git's `credential_match()`: each of the protocol, host, path and
/// username, and the password only when `match_password`, that `want`
/// gives must be the same in `have`; one `want` leaves out matches any.
pub fn matches(want: &Credential, have: &Credential, match_password: bool) -> bool {
    let check = |w: &Option<String>, h: &Option<String>| w.is_none() || w == h;
    check(&want.protocol, &have.protocol)
        && check(&want.host, &have.host)
        && check(&want.path, &have.path)
        && check(&want.username, &have.username)
        && (!match_password || check(&want.password, &have.password))
}

/// The store's lines, each without its newline, or a carriage return before
/// it, as git reads them; a last line with no newline is a line too.
fn lines(store: &[u8]) -> impl Iterator<Item = &[u8]> {
    let body = store.strip_suffix(b"\n").unwrap_or(store);
    (!store.is_empty()).then(|| body.split(|b| *b == b'\n')).into_iter().flatten().map(|l| l.strip_suffix(b"\r").unwrap_or(l))
}

/// A line that is a credential with a username and a password, as only
/// such lines are matched; None for any other, which a rewrite keeps.
fn entry(line: &[u8]) -> Option<Credential> {
    std::str::from_utf8(line).ok().and_then(from_url).filter(|c| c.username.is_some() && c.password.is_some())
}

/// `get`: the first credential in the store, with a username and a
/// password, that matches `want`. A request with no protocol or no host is
/// answered with nothing, where git's own helper would give the first line
/// of all.
pub fn lookup(store: &[u8], want: &Credential) -> Option<Credential> {
    if want.protocol.is_none() || want.host.is_none() {
        return None;
    }
    lines(store).filter_map(entry).find(|e| matches(want, e, false))
}

/// What `get` prints for a credential found.
pub fn answer(c: &Credential) -> Vec<u8> {
    format!("username={}\npassword={}\n", c.username.as_deref().unwrap_or(""), c.password.as_deref().unwrap_or("")).into_bytes()
}

/// `store`: the store's new text, the credential's line first and every
/// other line after it as it was, but for any credential with the same
/// protocol, host, path and username, which it replaces. None, so nothing
/// written, for a credential with no protocol, no host and no path, no
/// username or no password, as git-credential-store stores none of them;
/// and for a protocol that is not a URL's scheme, letters, digits and `+`,
/// `-` or `.`, which git's own writes as it is, so a request could have a
/// line written that reads as another host's. None too for one [`settled`]
/// already.
pub fn stored(store: &[u8], c: &Credential) -> Option<Vec<u8>> {
    if c.protocol.is_none() || (c.host.is_none() && c.path.is_none()) || c.username.is_none() || c.password.is_none() {
        return None;
    }
    let scheme = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b));
    if !c.protocol.as_deref().is_some_and(scheme) {
        return None;
    }
    let mut out = to_url(c).into_bytes();
    if settled(store, c, &out) {
        return None;
    }
    out.push(b'\n');
    for line in lines(store).filter(|l| !entry(l).is_some_and(|e| matches(c, &e, false))) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    Some(out)
}

/// Whether storing `c`, whose line is `line`, would change no answer: it is
/// the first of its protocol and host, and the only one it would replace.
/// git stores a login again after each use of it, and each rewrite in place
/// is a moment in which a loss of power could damage the store.
fn settled(store: &[u8], c: &Credential, line: &[u8]) -> bool {
    let entries = || lines(store).filter_map(|l| entry(l).map(|e| (l, e)));
    entries().find(|(_, e)| e.protocol == c.protocol && e.host == c.host).is_some_and(|(l, _)| l == line)
        && entries().filter(|(_, e)| matches(c, e, false)).count() == 1
}

/// `erase`: the store's new text with every credential that matches `c`
/// removed, its password judged when given. None, so nothing written, when
/// `c` names no protocol, host, path or username, or nothing matches.
pub fn erased(store: &[u8], c: &Credential) -> Option<Vec<u8>> {
    if c.protocol.is_none() && c.host.is_none() && c.path.is_none() && c.username.is_none() {
        return None;
    }
    let mut out = Vec::new();
    let mut removed = false;
    for line in lines(store) {
        if entry(line).is_some_and(|e| matches(c, &e, true)) {
            removed = true;
        } else {
            out.extend_from_slice(line);
            out.push(b'\n');
        }
    }
    removed.then_some(out)
}

/// The store opened at its name, for reading or for writing too, with no
/// link followed at its end and no wait on a FIFO, and judged by what was
/// opened, not by the name: a regular file, the real user's, with one name,
/// since a second name is what a link to another credential would give it. With
/// `create`, a store not there is made at its name, the real user's alone. None
/// for no store there.
fn open_store(path: &Path, write: bool, create: bool) -> io::Result<Option<std::fs::File>> {
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;
    let opened = std::fs::OpenOptions::new().read(true).write(write).custom_flags(flags).open(path);
    let file = match opened {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound && create => {
            match std::fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).custom_flags(flags).open(path) {
                Ok(f) => f,
                // Made meanwhile by another: judged as any store there.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    std::fs::OpenOptions::new().read(true).write(true).custom_flags(flags).open(path)?
                }
                Err(e) => return Err(e),
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let m = file.metadata()?;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    if !m.file_type().is_file() {
        let what = if m.file_type().is_fifo() { "a FIFO" } else { "another kind of file" };
        return Err(io::Error::other(format!("it is not a regular file but {what}")));
    }
    // SAFETY: reads this process's real user ID.
    if m.uid() != unsafe { libc::getuid() } {
        return Err(io::Error::other("it is not the real user's"));
    }
    if m.nlink() != 1 {
        return Err(io::Error::other("it has more than one name, as a link to another file would give it"));
    }
    Ok(Some(file))
}

/// Lock the store's own descriptor, shared or alone, waiting up to `wait`
/// for another run to let it go. The lock goes when its holder ends,
/// however it ends, so none is ever left behind.
fn lock(file: &std::fs::File, alone: bool, wait: Duration) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let how = if alone { libc::LOCK_EX } else { libc::LOCK_SH } | libc::LOCK_NB;
    let started = Instant::now();
    loop {
        // SAFETY: locks this process's own descriptor.
        if unsafe { libc::flock(file.as_raw_fd(), how) } == 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EWOULDBLOCK) || started.elapsed() >= wait {
            return Err(if e.raw_os_error() == Some(libc::EWOULDBLOCK) { io::Error::other("another run is writing it") } else { e });
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The whole of the opened store, up to [`MAX_STORE`]; longer is an error,
/// so that nothing is written from a store not read whole.
fn read_all(file: &std::fs::File) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    file.take(MAX_STORE as u64 + 1).read_to_end(&mut out)?;
    if out.len() > MAX_STORE {
        return Err(io::Error::other(format!("it is longer than {MAX_STORE} bytes")));
    }
    Ok(out)
}

/// A file the store is rewritten in: written at an offset, its length set,
/// and made durable. The store's own descriptor, or a stand-in in tests.
pub trait Sink {
    fn write_at(&mut self, buf: &[u8], off: u64) -> io::Result<usize>;
    fn set_len(&mut self, len: u64) -> io::Result<()>;
    fn sync(&mut self) -> io::Result<()>;
}

impl Sink for std::fs::File {
    fn write_at(&mut self, buf: &[u8], off: u64) -> io::Result<usize> {
        std::os::unix::fs::FileExt::write_at(self, buf, off)
    }
    fn set_len(&mut self, len: u64) -> io::Result<()> {
        std::fs::File::set_len(self, len)
    }
    fn sync(&mut self) -> io::Result<()> {
        self.sync_all()
    }
}

/// `data` written from the start, a short write written on, then the file
/// cut to its length and made durable.
fn write_whole(sink: &mut impl Sink, data: &[u8]) -> io::Result<()> {
    let mut off = 0;
    while off < data.len() {
        match sink.write_at(&data[off..], off as u64) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(n) => off += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    sink.set_len(data.len() as u64)?;
    sink.sync()
}

/// Rewrite the store in place, `old` to `new`, through its own descriptor,
/// so that no other file ever holds it. A write that fails is put back as it
/// was from `old`, which is kept in memory. A write ended part way by `SIGKILL`
/// or a loss of power may still leave the store damaged; nothing is disclosed
/// so, and a process of the account could delete or rename over the store as it
/// is.
pub fn rewrite(sink: &mut impl Sink, old: &[u8], new: &[u8]) -> Result<(), String> {
    let Err(e) = write_whole(sink, new) else {
        return Ok(());
    };
    match write_whole(sink, old) {
        Ok(()) => Err(format!("it could not be written ({e}), so it is put back as it was")),
        Err(e2) => Err(format!("it could not be written ({e}), and could not be put back as it was ({e2})")),
    }
}

/// Every signal that can be held is held while the store is written, so
/// that no signal its caller sends cuts the write short, and given back
/// after; `SIGKILL` and `SIGSTOP` cannot be.
fn holding_signals<T>(f: impl FnOnce() -> T) -> T {
    // SAFETY: fills a signal set and swaps this thread's mask, which is put
    // back below; nothing else is touched.
    unsafe {
        let mut all: libc::sigset_t = std::mem::zeroed();
        let mut was: libc::sigset_t = std::mem::zeroed();
        libc::sigfillset(&mut all);
        libc::pthread_sigmask(libc::SIG_BLOCK, &all, &mut was);
        let out = f();
        libc::pthread_sigmask(libc::SIG_SETMASK, &was, std::ptr::null_mut());
        out
    }
}

/// Whether this process's file size limit lets it write `len` bytes, so
/// that a limit its caller set cannot cut the write short.
fn size_allowed(len: usize) -> bool {
    let mut r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: reads one of this process's own limits into `r`.
    if unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &mut r) } != 0 {
        return false;
    }
    r.rlim_cur == libc::RLIM_INFINITY || r.rlim_cur >= len as libc::rlim_t
}

/// One run: the operation `op`, git's request `input`, the store at
/// `store`, another run writing it waited for up to `wait`. Gives what is
/// to be printed; an error says what failed, and for `store` and `erase`
/// that the store is not changed. An operation git may add later does
/// nothing, as git-credential-store does.
pub fn run(op: &str, input: &[u8], store: &Path, wait: Duration) -> Result<Vec<u8>, String> {
    let shown = store.display();
    match op {
        "get" => {
            let c = read_request(input)?;
            let text = match open_store(store, false, false).map_err(|e| format!("cannot read {shown}: {e}"))? {
                None => return Ok(Vec::new()),
                Some(f) => {
                    lock(&f, false, wait).map_err(|e| format!("cannot read {shown}: {e}"))?;
                    read_all(&f).map_err(|e| format!("cannot read {shown}: {e}"))?
                }
            };
            Ok(lookup(&text, &c).map(|f| answer(&f)).unwrap_or_default())
        }
        "store" | "erase" => {
            let c = read_request(input)?;
            let not = |e: String| format!("{shown}: {e}, so it is not changed");
            // Nothing to erase from a store not there.
            let Some(mut file) = open_store(store, true, op == "store").map_err(|e| not(e.to_string()))? else {
                return Ok(Vec::new());
            };
            lock(&file, true, wait).map_err(|e| not(e.to_string()))?;
            let old = read_all(&file).map_err(|e| not(e.to_string()))?;
            if lines(&old).any(|l| !l.is_empty() && std::str::from_utf8(l).ok().and_then(from_url).is_none()) {
                return Err(not("it holds a line that is not a credential, as another file put at its name would".to_owned()));
            }
            let new = if op == "store" { stored(&old, &c) } else { erased(&old, &c) };
            let Some(new) = new else {
                return Ok(Vec::new());
            };
            if new.len() > MAX_STORE {
                return Err(not(format!("it would be longer than {MAX_STORE} bytes, which it could not then read")));
            }
            if !size_allowed(new.len().max(old.len())) {
                return Err(not("this process's file size limit would cut the write short".to_owned()));
            }
            holding_signals(|| rewrite(&mut file, &old, &new)).map_err(not)?;
            Ok(Vec::new())
        }
        _ => Ok(Vec::new()),
    }
}

/// git's two stores in `home`, in the order git looks in them. The second is
/// where `XDG_CONFIG_HOME` puts it when unset: a caller's setting is not
/// followed.
pub fn stores_in(home: &Path) -> [PathBuf; 2] {
    [home.join(".git-credentials"), home.join(".config/git/credentials")]
}

/// [`run`] over `stores`, as git-credential-store runs over its own: the first
/// answer is given, a login is erased from each, and is stored in the first
/// store there is, or the first of all with none.
pub fn run_in(op: &str, input: &[u8], stores: &[PathBuf], wait: Duration) -> Result<Vec<u8>, String> {
    let there = |s: &&PathBuf| s.symlink_metadata().is_ok();
    let used = match op {
        "store" => stores.iter().find(there).or(stores.first()).into_iter().collect::<Vec<_>>(),
        _ => stores.iter().collect(),
    };
    let mut failed = None;
    for store in used {
        match run(op, input, store, wait) {
            Ok(out) if !out.is_empty() => return Ok(out),
            Ok(_) => {}
            // A store that cannot be read hides no login in the next, nor
            // keeps one there from being erased.
            Err(e) => failed = Some(failed.map_or(e.clone(), |f: String| format!("{f}; {e}"))),
        }
    }
    failed.map_or(Ok(Vec::new()), Err)
}
