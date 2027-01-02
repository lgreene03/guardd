//! `guard broker`: the developer's own store of credentials, which
//! `guard-broker` reads to answer the developer's own tools. A root-owned
//! file beside the guards file,
//! `control::paths::BROKER_STORE`, which R-008 (`policy::tamper::secret`,
//! `policy::tamper::BROKER_STORE`) refuses a session's read of, root
//! included. `add` and `remove` run as root, through `sudo -k`, exactly as
//! `guard allow` and `guard canaries on`/`off` do, and are refused the same
//! way from inside a session (`admin::refuse_in_session`). The store's
//! shape, parse, checks and seal are `control::broker_store`, which
//! `guard-broker` shares; this module writes the store, sealed with the key
//! the first write makes at `control::paths::BROKER_KEY`, and alone reads a
//! store from before stores were sealed ([`read_store_allowing_legacy`]).
//!
//! `add`'s own secret never travels as a plain argument: it is read from
//! standard input, after the root stage of the `sudo -k` re-exec is
//! reached, so it is never visible in `ps` or shell history (another account's
//! `ps -axo user=,args=` can read a root process's own argv
//! while `sudo -k` waits on its password prompt). `man sudo`'s own `-S`
//! entry confirms the mechanism this relies on: absent `-S`, which
//! `admin::as_root` never passes, sudo reads the password from the
//! terminal device, never from standard input, so standard input is
//! untouched by the time the re-exec'd root stage reads it.
//!
//! The secret itself is never shown back as it is typed, at a real
//! terminal: [`NoEcho`] turns the terminal's own local echo off before
//! `add_cmd` even prints its own prompt, for as long as it takes to
//! read one line, always restoring it afterward, an early return, a
//! panic, or a caught signal all included. `NoEcho::on` also discards whatever
//! typeahead is already queued the moment it runs, forces canonical mode and
//! `ICRNL` back on whatever state it found them in, and installs its own
//! handler for `SIGINT`, `SIGTERM`, `SIGHUP` and `SIGTSTP`, each restoring the
//! terminal before letting the signal happen for real (folding that discard
//! into the same `tcsetattr` call as `TCSAFLUSH` hangs forever with even one
//! already-queued byte, so it is its own separate `tcflush` instead).
//! A real terminal also has nowhere to put a secret spanning more than
//! one line: typing or pasting a multi-line secret such as an SSH
//! private key or a pretty-printed service-account JSON there leaves
//! every line after the first still queued, to be read, and run, by
//! whatever reads that terminal next (shown live with a real pty, and with two
//! further shapes: a paste whose last line has no trailing newline at all, and
//! one split across two writes a few milliseconds apart). [`read_secret`]'s own
//! one-line read is therefore refused outright, not silently truncated, if
//! [`waiting`] finds anything still queued once the first line ends, measured
//! with a brief, bounded settle first and canonical mode briefly left to
//! count every byte actually there, not only a completed line's worth;
//! a multi-line secret must be piped in from a file instead (`guard
//! broker add LABEL --scope JSON < key.pem`), read whole to end of file by
//! [`read_secret_to_eof`], which standard input not being a terminal at
//! all is how this tells the two cases apart. A bare `\r` ends
//! `read_secret`'s own line exactly as `\n` does, for a terminal that
//! somehow still has `ICRNL` off; `read_secret_to_eof`'s own trailing
//! `\r`, left once its trailing `\n` is trimmed, is stripped the same
//! forgiving way a CRLF paste or file always was.
//!
//! `remove` hands its one credential back the same way, before the store
//! loses it, so moving a secret in is never one-way.
//!
//! Uninstall never destroys a credential with nothing handed back: every
//! credential still in the store is written out, as the account that added
//! it, to a fresh folder in that account's home, looked up by its user ID,
//! before `guard-setup` ever removes Guard's own folder. Whoever runs
//! `remove` or uninstall gets only what is theirs, or what has no owner
//! left to go to ([`shares`]); nothing is ever written into root's own
//! home. Only once the hand-back reads back whole are the store and then
//! its key removed ([`uninstall_locked`]). The write itself runs with this
//! program's own privileges dropped to that account's uid and gid, the
//! same shape `canaries::as_developer` already established for the same
//! problem
//! (root must read something only root can read, then hand the result to
//! an account that is not root), kept self-contained here rather than
//! reaching into that module for one more, unrelated use.

use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use control::broker_store::{Credential, Generated, MAX_BYTES, MAX_SEALED_BYTES, MAX_SECRET_BYTES, Owner, Store, StoreKey, VERSION, is_sealed, open_store, parse, seal};
use policy::broker::Scope;

use crate::admin;

/// Write the store at `path` in one step, sealed with the key at `key`,
/// which the first write makes ([`make_key_at`]). The temporary name while this runs (`.NAME.PID`)
/// is itself refused a session's read, the same as the finished file
/// (`policy::tamper::BROKER_STORE`'s own doc comment).
pub fn write_store_at(path: &Path, key: &Path, s: &Store) -> Result<(), String> {
    let json = s.to_json();
    // Measured directly against this store's own byte cap, not only left
    // to `parse`, which checks the credential count and each field's shape but
    // not the rendered JSON's own length, so a store over the cap would be
    // refused unread on its very next open.
    if json.len() as u64 > MAX_BYTES {
        return Err(format!("{} bytes, more than {MAX_BYTES}; not writing a store that would be refused on its next read", json.len()));
    }
    parse(&json).map_err(|e| format!("not writing a store that would be refused on its next read: {e}"))?;
    let key = match read_key(key)? {
        Some(k) => k,
        None => make_key_at(key)?,
    };
    let sealed = seal(&json, &key)?;
    let dir = path.parent().ok_or("the broker store has no folder")?;
    let name = path.file_name().and_then(|n| n.to_str()).ok_or("the broker store's name is not valid")?;
    let tmp = dir.join(format!(".{name}.{}", std::process::id()));
    control::trust::replace(path, &tmp, &sealed, 0o600).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Make the broker key at `path`, where there is none: 32 bytes from the
/// system's random source, in a file made only if nothing is there
/// (`O_EXCL`, never following a link), mode 600, in a folder of its own,
/// mode 700, both flushed to disk. One that fails partway is removed, since
/// nothing is sealed with it yet. None is made in a folder with an access
/// control list, or whose list cannot be read, which every read of the key
/// refuses.
fn make_key_at(path: &Path) -> Result<StoreKey, String> {
    let dir = path.parent().ok_or("the broker key has no folder")?;
    let failed = |e: std::io::Error| format!("cannot make the broker key {}: {e}", path.display());
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(failed(e)),
        _ => {}
    }
    let folder = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY).open(dir).map_err(failed)?;
    folder.set_permissions(fs::Permissions::from_mode(0o700)).map_err(failed)?;
    if control::trust::acl_or_refuse(&folder, |e| format!("cannot make the broker key {}: its folder {}: {e}", path.display(), dir.display()))? {
        let why = control::broker_store::key_refusal(path, control::trust::Owner { uid: 0, mode: 0o100600 }, false, true).unwrap_or_default();
        return Err(format!("cannot make the broker key {}: {why}", path.display()));
    }
    let key = StoreKey::generate()?;
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(path).map_err(failed)?;
    let written = (|| -> std::io::Result<()> {
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
        f.write_all(key.as_bytes())?;
        f.sync_all()?;
        folder.sync_all()
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(path);
        return Err(failed(e));
    }
    Ok(key)
}

/// What uninstall finds in the store: every credential, or a sealed store
/// it cannot open, as it is, with its key where that is there, and why.
#[derive(Debug)]
enum Found {
    Credentials(Vec<Credential>),
    Unopened { bytes: Vec<u8>, key: Option<StoreKey>, why: String },
}

/// Every credential still in the store at `path`, sealed with the key at
/// `key` or from before stores were sealed, its label and secret untouched.
/// A sealed store is found as it is where its key is missing, and with
/// its key where that key does not open it, so that uninstall can still
/// keep it and lose nothing. A key that is there but cannot be used
/// may be all that opens the store, so it stops uninstall before anything
/// is removed.
fn restore_all(path: &Path, key: &Path) -> Result<Found, String> {
    let credentials = match read_store_bytes(path)? {
        None => Vec::new(),
        Some(bytes) if is_sealed(&bytes) => match read_key(key) {
            Ok(Some(k)) => match open_store(&bytes, Some(&k)) {
                Ok(store) => store.credentials,
                Err(why) => return Ok(Found::Unopened { bytes, key: Some(k), why }),
            },
            Ok(None) => return Ok(Found::Unopened { bytes, key: None, why: format!("the broker key {} is missing", key.display()) }),
            Err(why) => {
                return Err(format!(
                    "{why}. Uninstall removes nothing while the key is there but cannot be used, since it may be all that opens the \
                     store, so Guard's own store and its key are kept. Put the key right, then run the uninstall again; only if it \
                     is truly lost, remove it yourself first, and the store is then kept for root as it is"
                ));
            }
        },
        Some(bytes) => parse(std::str::from_utf8(&bytes).map_err(|_| "the broker store is neither sealed nor text".to_owned())?)?.credentials,
    };
    Ok(Found::Credentials(credentials))
}

/// Refused inside a session, as every change to Guard is; guardd must
/// answer, to say whether this is one (`canaries::outside_every_session`'s
/// own pattern).
fn outside_every_session() -> Result<(), String> {
    outside_given(admin::status())
}

/// [`outside_every_session`] on `guardd`'s answer `status`: apart so that a
/// host test can stand in for `guardd`.
fn outside_given(status: Result<control::protocol::Status, String>) -> Result<(), String> {
    let st = status.map_err(|e| format!("{e}; guardd must answer to tell whether this runs in a session"))?;
    admin::refuse_in_session(&st)
}

/// Read one line from `r`, meant for a secret entered at a terminal:
/// capped at `cap` bytes, so a mistake or an unterminated paste cannot
/// make this read forever, and refusing a NUL anywhere in it, the same
/// discipline `crates/broker-wire`'s own wire reads already hold free
/// text to, at a different trust boundary (a socket, there; a
/// developer's own terminal, here). The newline that ends the line is
/// consumed but never part of the secret returned; a last line with no
/// trailing newline at all (standard input closed right after) is still
/// taken whole, so a paste without a final Return still works. A bare
/// `\r` ends the line exactly as `\n` already does: `NoEcho::on` forces
/// `ICRNL` on, so a real terminal's own Return key is ordinarily already
/// translated to `\n` long before this ever sees it, but a terminal
/// somehow still in an unusual mode where that translation does not
/// happen would otherwise send a bare `\r` this read never recognised
/// as ending anything, hanging forever with echo already off.
fn read_secret(mut r: impl std::io::BufRead, cap: usize) -> Result<String, String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = r.read(&mut byte).map_err(|e| e.to_string())?;
        if n == 0 {
            if buf.is_empty() {
                return Err("nothing was read before the end of input".to_owned());
            }
            break;
        }
        match byte[0] {
            b'\n' | b'\r' => break,
            0 => return Err("the secret contains a NUL byte".to_owned()),
            _ if buf.len() >= cap => return Err(format!("the secret is longer than {cap} bytes")),
            b => buf.push(b),
        }
    }
    String::from_utf8(buf).map_err(|_| "the secret is not valid UTF-8 text".to_owned())
}

/// Reads every byte of `r` up to end of file, meant for a secret piped
/// in from a file rather than typed (`guard broker add LABEL --scope JSON < key.pem`),
/// `add_cmd`'s own documented way to enter a secret spanning more than
/// one line: a real SSH private key or a pretty-printed service-account
/// JSON, neither of which [`read_secret`]'s own one-line read could ever
/// hold without truncating the rest (shown live with a real pty: a pasted three-line
/// key would store only its first line, with the remaining two then read, and run, by
/// whatever started next). Capped at `cap` bytes, the same discipline
/// [`read_secret`] already holds a typed secret to, refused outright
/// rather than silently truncated. Exactly one trailing newline is
/// trimmed if present, its own trailing `\r` with it
/// ([`strip_trailing_cr`]); every other byte, line and character is
/// kept exactly as it was piped in.
fn read_secret_to_eof(mut r: impl Read, cap: usize) -> Result<String, String> {
    let mut buf = Vec::new();
    // One byte more than the cap, read in a single call, the same shape
    // `hand_back_stage` already reads its own JSON input with: enough to
    // tell "exactly at the cap" from "over it" without ever reading an
    // unbounded amount first.
    r.by_ref().take(cap as u64 + 1).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    if buf.len() as u64 > cap as u64 {
        return Err(format!("the secret is longer than {cap} bytes"));
    }
    if buf.is_empty() {
        return Err("nothing was read before the end of input".to_owned());
    }
    if buf.contains(&0) {
        return Err("the secret contains a NUL byte".to_owned());
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    strip_trailing_cr(&mut buf);
    String::from_utf8(buf).map_err(|_| "the secret is not valid UTF-8 text".to_owned())
}

/// Strips exactly one trailing `\r` from `buf`, if there is one, once
/// [`read_secret_to_eof`]'s own trailing `\n` is already trimmed: a
/// CRLF-terminated file piped in whole leaves one behind otherwise (a file
/// ending `"hunter2\r\n"` would be stored as `"hunter2\r"`, the carriage return
/// kept as if it were part of the secret). `read_secret`'s own terminal path
/// never needs this at all, since a bare `\r` ends its line the same
/// way `\n` already does, so a CRLF line there never reaches this far
/// in the first place. Chosen over refusing outright: a CRLF line
/// ending is the ordinary, unremarkable shape of text copied from
/// Windows or from many a password manager, not a sign of anything
/// wrong, so stripping it is the forgiving reading, the same as the
/// `\n` itself is never kept either. Only the very last byte is ever
/// touched, so a `\r` anywhere else in a real multi-line secret is left
/// exactly as it was.
fn strip_trailing_cr(buf: &mut Vec<u8>) {
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
}

/// Whether file descriptor `fd` is a real terminal at all: [`NoEcho`]'s
/// own echo suppression and the one-line, refuse-if-more discipline
/// below both apply only when it is. A piped file has no termios to
/// turn an echo off on at all, and is `add_cmd`'s own documented way to
/// enter a secret spanning more than one line instead
/// ([`read_secret_to_eof`]).
fn is_tty(fd: libc::c_int) -> bool {
    // SAFETY: isatty only ever reads fd's own kernel state; given a
    // closed or otherwise invalid descriptor it simply answers false
    // (through errno, never read here), never undefined behaviour.
    unsafe { libc::isatty(fd) != 0 }
}

/// `fd`'s own current termios: shared by [`NoEcho::on`] (to capture what
/// it must put back) and [`waiting`] (to see whether canonical mode is
/// even on right now, before deciding whether to leave it briefly).
fn get_termios(fd: libc::c_int) -> Result<libc::termios, String> {
    let mut term: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `term` is a local, writable termios of the right size;
    // `fd` is the caller's own, already open descriptor.
    if unsafe { libc::tcgetattr(fd, &mut term) } != 0 {
        return Err(format!("cannot read the terminal's own settings: {}", std::io::Error::last_os_error()));
    }
    Ok(term)
}

/// The signals a developer might send while a secret's own prompt has
/// the terminal's echo turned off: an interactive Ctrl-C (`SIGINT`), a
/// plain kill (`SIGTERM`), the terminal going away (`SIGHUP`), and
/// Ctrl-Z (`SIGTSTP`). `Drop` never runs at all when one of these ends or stops
/// the process outright, so a developer who cancelled this way would be left
/// with a terminal that echoes nothing typed into it, with nothing said about
/// why.
const NOECHO_SIGNALS: [libc::c_int; 4] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGTSTP];

/// The descriptor [`NoEcho::on`] currently holds quiet, `-1` when none
/// is: read by [`restore_terminal_on_signal`] below, which may run at
/// any moment on this same thread, interrupting whatever it was doing,
/// so this has to be something that handler can read without calling
/// anything that is not itself safe to call from inside one.
/// `NoEcho::on` writes [`NOECHO_ORIGINAL`] first and only publishes this
/// afterward, with `Release`, paired with the handler's own `Acquire`
/// load of it, so the handler can never see a valid `fd` here before
/// the termios it belongs to is already there for it to read.
static NOECHO_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// Holds `NOECHO_FD`'s own terminal settings from before echo was
/// turned off, for [`restore_terminal_on_signal`] to put back. A plain
/// `static`, not a `static mut`: a signal handler can only read through
/// a shared reference, which only an ordinary, `Sync` static ever gives
/// out; the cell inside is the one piece of genuinely shared mutable
/// state in this whole file, written by [`NoEcho::on`] and read by the
/// handler, the two of which can never actually run at once, only one
/// interrupting the other on the one thread either ever runs on.
struct TermiosCell(std::cell::UnsafeCell<std::mem::MaybeUninit<libc::termios>>);
// SAFETY: see the struct's own doc comment above.
unsafe impl Sync for TermiosCell {}
static NOECHO_ORIGINAL: TermiosCell = TermiosCell(std::cell::UnsafeCell::new(std::mem::MaybeUninit::uninit()));

/// Installed by [`NoEcho::on`] for each of [`NOECHO_SIGNALS`] while
/// held: restores the terminal's own original settings, exactly what
/// `Drop` already does on every ordinary path, then lets the signal
/// happen for real. Installed with `SA_RESETHAND`, so the kernel itself
/// puts this signal's own disposition back to its default the instant
/// this handler is entered, before a single line of it has run: the
/// `raise` at the end therefore always reaches the real default action
/// (terminate, or for `SIGTSTP`, stop), never this handler again, with
/// nothing extra needed here first to put the default back. `tcsetattr`
/// and `raise` are both on POSIX's own async-signal-safe list, the
/// exact list `readpassphrase(3)` itself relies on to do this same
/// thing.
extern "C" fn restore_terminal_on_signal(signo: libc::c_int) {
    let fd = NOECHO_FD.load(std::sync::atomic::Ordering::Acquire);
    if fd >= 0 {
        // SAFETY: a non-negative `fd` was only ever published, with
        // `Release` above, after `NoEcho::on` had already written this
        // exact terminal's own original settings here, read now with
        // the paired `Acquire` load above; nothing else ever writes
        // this cell.
        let original = unsafe { (*NOECHO_ORIGINAL.0.get()).assume_init_read() };
        // SAFETY: `fd` is still open (nothing has closed it, and `Drop`
        // has not run, since that is what would have set `NOECHO_FD`
        // back to -1 first); `original` is a real termios this exact
        // descriptor already had.
        unsafe {
            libc::tcsetattr(fd, libc::TCSANOW, &original);
        }
    }
    // SAFETY: `signo` is one of `NOECHO_SIGNALS`, whose disposition
    // `SA_RESETHAND` has already put back to `SIG_DFL` before this
    // handler was even entered; raising it again now ends or stops the
    // process the normal way, exactly as if this handler had never
    // been installed.
    unsafe {
        libc::raise(signo);
    }
}

/// Turns a terminal's local echo off on `fd` while held, so a secret
/// typed there is never shown back as it is typed (the conventional
/// `getpass`-style shape). `ECHONL` stays set throughout, so the developer's
/// own Return key still moves the terminal to a new line even though nothing
/// typed before it was echoed. `ICANON` and `ICRNL` are forced ON, not only
/// left as found: with `ICANON` already off at entry, [`waiting`]'s own
/// line-based detection has nothing to count by, so a multi-line paste
/// would be silently stored as only its first chunk with no refusal at
/// all; with `ICRNL` off, Return sends a bare `\r`, which
/// [`read_secret`] ends a line on exactly as it does `\n`, so a terminal
/// already in this unusual a mode does not hang forever either. Always restores
/// the terminal's own FULL original settings when dropped, through
/// `Drop`, whichever of the two paths gets there: the ordinary one, or
/// a caught signal ([`restore_terminal_on_signal`]); an early return, a
/// `?`, or a panic cannot leave a developer's real terminal stuck with
/// echo off either.
struct NoEcho {
    fd: libc::c_int,
    original: libc::termios,
    old_handlers: [libc::sigaction; NOECHO_SIGNALS.len()],
}

impl NoEcho {
    /// Turns echo off on `fd`, which the caller has already confirmed is
    /// a real terminal ([`is_tty`]): `tcgetattr` on anything else would
    /// just fail, which this reports as an ordinary error rather than
    /// assuming either way. A secret typed quickly right after `sudo`'s
    /// own password prompt, before this function ever runs, would
    /// otherwise still be sitting in the input queue, echoed already by
    /// the terminal from before this call, with nothing this layer can
    /// do about text already shown; whatever is left queued is
    /// discarded outright once echo is off, closing the window as tight as this
    /// layer can, on top of `add_cmd` calling this before it even prints the
    /// prompt, closing the same window from the other end. The discard is its
    /// own separate `tcflush` call, below, deliberately never folded into
    /// this `tcsetattr` as `TCSAFLUSH` would: shown live, on macOS, that
    /// `tcsetattr(fd, TCSAFLUSH, ...)` can hang forever with
    /// already-queued input waiting to be discarded, as little as a
    /// single byte of it, while `TCSANOW` followed by a plain
    /// `tcflush(TCIFLUSH)` over the exact same queued byte does not.
    fn on(fd: libc::c_int) -> Result<NoEcho, String> {
        let original = get_termios(fd)?;
        let mut term = original;
        term.c_lflag &= !libc::ECHO;
        term.c_lflag |= libc::ECHONL | libc::ICANON;
        term.c_iflag |= libc::ICRNL;
        // SAFETY: `term` is this same terminal's settings, just edited;
        // `fd` is the same descriptor `get_termios` above just read
        // from.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &term) } != 0 {
            return Err(format!("cannot turn the terminal's echo off: {}", std::io::Error::last_os_error()));
        }
        // Discarded as its own, separate step, with the plain `tcflush`
        // [`discard_waiting`] already uses elsewhere in this file, not
        // folded into the `tcsetattr` call above as `TCSAFLUSH` would:
        // on macOS `tcsetattr(fd, TCSAFLUSH, ...)` can hang forever with
        // as little as one queued byte to discard, a newline or not,
        // while `TCSANOW` followed by `tcflush(TCIFLUSH)` does not.
        discard_waiting(fd);
        // Published for the signal handler only now that there is
        // something valid for it to read: `NOECHO_ORIGINAL` is written
        // first, then `NOECHO_FD` second, with `Release`, so the
        // handler's own `Acquire` load of `NOECHO_FD` can never see a
        // real fd before the termios it belongs to is already there.
        // SAFETY: nothing else ever writes this cell; see its own doc
        // comment above.
        unsafe {
            (*NOECHO_ORIGINAL.0.get()).write(original);
        }
        NOECHO_FD.store(fd, std::sync::atomic::Ordering::Release);

        let mut old_handlers = [original_action(); NOECHO_SIGNALS.len()];
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = restore_terminal_on_signal as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_RESETHAND;
        // SAFETY: `action.sa_mask` is a local, writable `sigset_t`.
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
        }
        for &sig in &NOECHO_SIGNALS {
            // SAFETY: `action.sa_mask` is this same, local, valid set.
            unsafe {
                libc::sigaddset(&mut action.sa_mask, sig);
            }
        }
        for (i, &sig) in NOECHO_SIGNALS.iter().enumerate() {
            // SAFETY: `action` is a fully built sigaction naming a real
            // `extern "C" fn(c_int)`; `old_handlers[i]` is this same
            // call's own local array, writable for one sigaction.
            if unsafe { libc::sigaction(sig, &action, &mut old_handlers[i]) } != 0 {
                // Undo whatever this call already installed before
                // refusing, so a failure partway through leaves no
                // handler behind that this call did not itself put
                // there; the terminal too, since the whole call failed.
                for (j, &sig2) in NOECHO_SIGNALS[..i].iter().enumerate() {
                    // SAFETY: `old_handlers[j]` is this same real
                    // sigaction `sig2`'s own handling held before this
                    // call touched it, read back a moment ago above.
                    unsafe {
                        libc::sigaction(sig2, &old_handlers[j], std::ptr::null_mut());
                    }
                }
                NOECHO_FD.store(-1, std::sync::atomic::Ordering::Release);
                // SAFETY: `original` is this exact terminal's own
                // settings, read moments ago, above.
                unsafe {
                    libc::tcsetattr(fd, libc::TCSANOW, &original);
                }
                return Err(format!("cannot handle a signal while reading a secret: {}", std::io::Error::last_os_error()));
            }
        }
        Ok(NoEcho { fd, original, old_handlers })
    }
}

/// A zeroed `sigaction`, valid as a starting value for one `on` is about
/// to overwrite with the real, previous handling `sigaction` itself
/// reports back.
fn original_action() -> libc::sigaction {
    unsafe { std::mem::zeroed() }
}

impl Drop for NoEcho {
    fn drop(&mut self) {
        // The terminal's own settings are restored before this call's
        // own signal handlers are taken back out: if a signal of
        // interest arrives in between, the handler still installed at
        // that moment finds the terminal already back to normal, so
        // its own restore is a harmless repeat rather than a step this
        // ordering could otherwise skip.
        // SAFETY: `original` is this exact terminal's own settings, read
        // by `on` moments before; putting them back can only return the
        // terminal to how it already was, so a failure here (the
        // terminal having since gone away, say) is silently best effort
        // rather than something worth a panic inside a `Drop`.
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
        }
        for (i, &sig) in NOECHO_SIGNALS.iter().enumerate() {
            // SAFETY: `self.old_handlers[i]` is this exact signal's own
            // handling from before `on` ever touched it.
            unsafe {
                libc::sigaction(sig, &self.old_handlers[i], std::ptr::null_mut());
            }
        }
        NOECHO_FD.store(-1, std::sync::atomic::Ordering::Release);
    }
}

/// A fast, multi-part paste, as a real paste over SSH often arrives, can
/// land in two or more separate writes a few milliseconds apart; waited
/// out here, bounded, before [`waiting`] measures anything, so the
/// second part of one still has a real chance to have already landed by
/// the time it is (shown live: a paste's own second write, a few milliseconds
/// behind its first, was not there yet when the check ran right after reading
/// the first line). An inherent limit of checking queued input at one instant,
/// not one any bound could close completely without an ordinary,
/// single-line secret waiting this same short while every time too.
const PASTE_SETTLE: std::time::Duration = std::time::Duration::from_millis(30);

/// How many bytes `fd` already has waiting to be read, without reading
/// any of them (`FIONREAD`): used once a terminal's first line is in, to
/// tell a genuine multi-line paste apart from an ordinary single line
/// with nothing typed yet (shown with a real pty: without this, a pasted
/// three-line key stored only its first line, and the remaining two were then
/// typed, as commands, by whatever ran next). Measured with canonical mode
/// (`ICANON`) briefly turned off, if it was on, rather than left alone:
/// canonical mode's own `FIONREAD` counts only bytes belonging to a COMPLETED
/// line, so a paste whose very last line has no trailing newline at all would
/// leave its own unterminated remainder invisible to this
/// (`"AKIAFIRSTLINE\nSECOND-HALF-SECRET"` would store only the first line, the
/// rest left queued, unterminated, for whatever read standard input
/// next to run as a command). Raw mode counts every byte actually
/// queued, terminated or not; switching back afterward leaves the data
/// itself exactly as it was, confirmed by a host test that reads it
/// correctly either way.
fn waiting(fd: libc::c_int) -> Result<usize, String> {
    waiting_after(fd, || std::thread::sleep(PASTE_SETTLE))
}

/// [`waiting`], measuring only once `settle` has returned, so a test can
/// land a write inside the settle rather than race a timer against it.
fn waiting_after(fd: libc::c_int, settle: impl FnOnce()) -> Result<usize, String> {
    settle();
    let mut term = get_termios(fd)?;
    let was_canonical = term.c_lflag & libc::ICANON != 0;
    if was_canonical {
        term.c_lflag &= !libc::ICANON;
        // SAFETY: `term` is this same terminal's settings, just edited;
        // `fd` is the same descriptor `get_termios` above read from.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &term) } != 0 {
            return Err(format!("cannot briefly leave canonical mode to see what is still queued: {}", std::io::Error::last_os_error()));
        }
    }
    let mut n: libc::c_int = 0;
    // SAFETY: `n` is a local, writable `c_int`; `FIONREAD` only ever
    // reads how much is queued, never writing anything of unknown size.
    let rc = unsafe { libc::ioctl(fd, libc::FIONREAD, &mut n) };
    if was_canonical {
        term.c_lflag |= libc::ICANON;
        // SAFETY: as above; best effort, since the count already taken
        // is reported below regardless of whether this succeeds.
        unsafe {
            libc::tcsetattr(fd, libc::TCSANOW, &term);
        }
    }
    if rc != 0 {
        return Err(format!("cannot tell whether more was typed: {}", std::io::Error::last_os_error()));
    }
    Ok(n.max(0) as usize)
}

/// Discards whatever `fd` still has waiting to be read, best effort,
/// once [`waiting`] has found more than one line was typed or pasted and
/// `add_cmd` is about to refuse: keeps the rest from leaking into
/// whatever reads the terminal next (the remaining lines of a pasted key, run
/// as shell commands by the next thing that reads standard input). Never the
/// mechanism that detects the extra input, only the one that clears it away
/// once refused.
fn discard_waiting(fd: libc::c_int) {
    // SAFETY: a plain, already-open descriptor and a fixed, valid flush
    // direction; a failure here leaves the terminal no worse off than a
    // refusal without this call would, so it is not worth propagating.
    unsafe {
        libc::tcflush(fd, libc::TCIFLUSH);
    }
}

/// The account a hand-back folder is made for, its home looked up by its
/// user ID ([`person`]), with what the user database gave for its
/// GeneratedUID.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Developer {
    uid: u32,
    gid: u32,
    home: String,
    guid: Generated,
}

/// A user ID as a hand-back judges it.
#[derive(Debug, PartialEq, Eq)]
enum Account {
    /// A person's account, which a hand-back may go to.
    Person(Developer),
    /// No account has it.
    Gone,
    /// An account a hand-back never goes to, and why.
    Refused(String),
    /// An account whose home cannot be found, and why: whether a hand-back
    /// may go to it cannot be told, so its credential goes to no other
    /// account instead, and nothing is handed back until it is put right.
    Unfound(String),
}

impl Account {
    /// The account `uid` names, or why a hand-back may not go to it.
    fn person(self, uid: u32) -> Result<Developer, String> {
        match self {
            Account::Person(d) => Ok(d),
            Account::Gone => Err(format!("no account has user ID {uid}")),
            Account::Refused(why) | Account::Unfound(why) => Err(why),
        }
    }
}

/// How an account whose home cannot be found is put right, so that a
/// hand-back can go on.
const HOME_WAYS: &str = "To go on, attach or restore that home, point the account at a home directly in /Users, or delete the \
                         account, whose credentials then go to the account named to have them instead; then run this again";

/// How an account a hand-back is going to, whose home cannot be found, is
/// put right.
const NAMED_HOME_WAYS: &str = "To go on, attach or restore that home, or point the account at a home directly in /Users, then run this again";

/// The account `uid`, named to have what its owner cannot, or why it cannot
/// have it: a home that cannot be found with how that is put right, or
/// another account named instead (`rerun`).
fn named(find: &Find<'_>, uid: u32, rerun: &str) -> Result<Developer, String> {
    match find(uid)? {
        Account::Unfound(why) => Err(format!("{why}. {NAMED_HOME_WAYS}, or name another account to have it. {rerun}")),
        other => other.person(uid),
    }
}

/// An account database entry: its group ID, its home if it names one, and
/// what the user database gave for its GeneratedUID.
struct Entry {
    gid: u32,
    home: Option<String>,
    guid: Generated,
}

/// The one rule an account is judged by, for a hand-back and for `add`,
/// which records no owner a hand-back would refuse: a person's own, uid
/// 500 or above on macOS, mirroring `canaries::person_uid_floor`, whose
/// home, where `real` says its links lead, as Endpoint Security reports the
/// paths opened there, is one the credential rule protects a hand-back
/// folder in ([`protected_home`]). Never root's: nothing is handed back
/// into root's own home. A home that cannot be followed is
/// [`Account::Unfound`].
fn person(uid: u32, entry: Option<Entry>, real: impl Fn(&str) -> Result<String, String>) -> Account {
    if uid == 0 {
        return Account::Refused("Guard never hands a credential back into root's own home".to_owned());
    }
    if uid < 500 {
        return Account::Refused(format!("user ID {uid} is no person's account"));
    }
    let Some(entry) = entry else {
        return Account::Gone;
    };
    let Some(named) = entry.home else {
        return Account::Refused(format!("user ID {uid}'s account names no home"));
    };
    let home = match real(&named) {
        Ok(home) => home,
        Err(e) => return Account::Unfound(format!("user ID {uid}'s home, {named}, cannot be found: {e}")),
    };
    if !protected_home(&home) {
        let shown = if home == named { home } else { format!("{named}, which is {home}") };
        return Account::Refused(format!("user ID {uid}'s home, {shown}, is not a folder directly in /Users, where Guard protects what it hands back"));
    }
    Account::Person(Developer { uid, gid: entry.gid, home, guid: entry.guid })
}

/// `home` with every symbolic link in it followed.
fn real_home(home: &str) -> Result<String, String> {
    let real = fs::canonicalize(home).map_err(|e| e.to_string())?;
    real.into_os_string().into_string().map_err(|_| "it is not text".to_owned())
}

/// Whether the credential rule protects a hand-back folder made in `home`:
/// as for every other credential in a home, only one directly in /Users.
fn protected_home(home: &str) -> bool {
    let folder = format!("{home}/{}", handback_name(0, 0, &[0; HANDBACK_RANDOM_BYTES]));
    policy::guarded_on(policy::Platform::MacOs, &format!("{folder}/credentials.json")) == Some(policy::BROKER_HAND_BACK)
}

/// The account `uid` names in the account database, judged by [`person`].
/// Only a lookup that fails is an error.
fn account(uid: u32) -> Result<Account, String> {
    let mut buf = vec![0 as libc::c_char; 1 << 14];
    // SAFETY: a passwd is plain data, and all zeroes is a valid one.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: `pw` and `found` are writable, and `buf` is writable for its
    // length, which the call is told.
    let rc = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut found) };
    if rc != 0 {
        return Err(format!("the account with user ID {uid} cannot be looked up: {}", std::io::Error::from_raw_os_error(rc)));
    }
    let entry = (!found.is_null()).then(|| Entry {
        gid: pw.pw_gid,
        // SAFETY: on success this points at a C string in `buf`.
        home: (!pw.pw_dir.is_null()).then(|| unsafe { std::ffi::CStr::from_ptr(pw.pw_dir) }.to_string_lossy().into_owned()),
        guid: control::broker_store::generated_uid(uid),
    });
    Ok(person(uid, entry, real_home))
}

/// Run this program again as `dev`, with every credential as JSON on its
/// standard input, so the hand-back folder that ends up on disk is made
/// by `dev`'s own uid and gid, never root's: the same shape
/// `canaries::as_developer` already established for exactly this "root
/// read something only root can read, then hand the result to an
/// account that is not root" problem, kept as a separate, self-contained
/// function here rather than reused from that module. Its standard
/// output, captured here and nowhere else, is only ever the path this
/// made ([`write_handback`]'s own doc comment): never a secret.
fn as_developer(dev: &Developer, contents: Contents<'_>) -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot find this program: {e}"))?;
    run_as(&exe, dev, contents)
}

/// [`as_developer`]'s run of `exe`, apart so that a host test can run a
/// stand-in and see whose user and group IDs it ran with.
fn run_as(exe: &Path, dev: &Developer, contents: Contents<'_>) -> Result<PathBuf, String> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    let Contents::Credentials(c) = contents;
    let input = serde_json::to_vec(c).map_err(|e| e.to_string())?;
    let mut child = Command::new(exe)
        .args(["broker", "hand-back-as-developer"])
        .uid(dev.uid)
        .gid(dev.gid)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("TMPDIR", "/private/tmp")
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("cannot write as uid {}: {e}", dev.uid))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&input).map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!("writing as uid {} ended with {}", dev.uid, out.status));
    }
    let path = String::from_utf8(out.stdout).map_err(|_| "the written path is not text".to_owned())?;
    Ok(PathBuf::from(path.trim_end_matches('\n')))
}

/// What a hand-back folder holds: credentials, as the store's own JSON, so
/// nothing new is invented to encode them. A sealed store that cannot be
/// opened names no owner, so is never handed back ([`keep_for_root`]).
#[derive(Clone, Copy)]
enum Contents<'a> {
    Credentials(&'a [Credential]),
}

impl Contents<'_> {
    /// The name of the folder's one file.
    fn file(self) -> &'static str {
        "credentials.json"
    }

    /// The folder's one file, by name, with what it holds.
    fn files(self) -> Vec<(&'static str, Vec<u8>)> {
        let Contents::Credentials(c) = self;
        vec![(self.file(), Store { version: VERSION, credentials: c.to_vec() }.to_json().into_bytes())]
    }
}

/// A sealed store's own file, kept for root.
const STORE_FILE: &str = "broker-store.sealed";

/// The key's own file, kept beside the store it is for.
const KEY_FILE: &str = "broker-key";

/// The random bytes in a hand-back folder's name.
const HANDBACK_RANDOM_BYTES: usize = 16;

/// How many fresh names a hand-back tries: each is random, so only a
/// folder someone else made first ever takes one.
const HANDBACK_TRIES: usize = 8;

/// A hand-back folder's name, as the credential rule matches it
/// (`policy::BROKER_HAND_BACK`): when, by which process, and random bytes,
/// so that no session can make it first.
fn handback_name(time: u64, pid: u32, random: &[u8; HANDBACK_RANDOM_BYTES]) -> String {
    format!("guard-broker-credentials-{time}-{pid}-{}", crate::update::format::hex(random))
}

/// A name for a new hand-back folder, its random bytes from the system's
/// random source.
fn fresh_handback_name() -> Result<String, String> {
    Ok(handback_name(unix_now(), std::process::id(), &random_bytes()?))
}

/// A name for a new folder kept for root ([`policy::tamper::BROKER_KEPT_PREFIX`]),
/// random as a hand-back's is, so that no name can be taken first.
fn fresh_kept_name() -> Result<String, String> {
    let random = crate::update::format::hex(&random_bytes()?);
    Ok(format!("guard-broker-kept-{}-{}-{random}", unix_now(), std::process::id()))
}

/// Random bytes for a folder's name, from the system's random source.
fn random_bytes() -> Result<[u8; HANDBACK_RANDOM_BYTES], String> {
    let mut random = [0u8; HANDBACK_RANDOM_BYTES];
    // SAFETY: `random` is writable for its whole length, which the call is told.
    if unsafe { libc::getentropy(random.as_mut_ptr().cast(), random.len()) } != 0 {
        return Err(format!("the system gave no random bytes: {}", std::io::Error::last_os_error()));
    }
    Ok(random)
}

/// A fresh, 0700 folder in `home`, holding each of `contents`' files, mode
/// 600, `O_EXCL` and `O_NOFOLLOW` (never following a link, never
/// overwriting anything already there). Prints nothing and returns only
/// the folder's own path; the caller, never this function, decides what of
/// that is safe to show.
fn write_handback(home: &str, contents: Contents<'_>) -> Result<PathBuf, String> {
    write_handback_named(home, contents, fresh_handback_name)
}

/// [`write_handback`], its folder named by `name`: a name already taken is
/// never used, and another is drawn instead.
fn write_handback_named(home: &str, contents: Contents<'_>, mut name: impl FnMut() -> Result<String, String>) -> Result<PathBuf, String> {
    let files = contents.files();
    let files: Vec<(&str, &[u8])> = files.iter().map(|(file, bytes)| (*file, bytes.as_slice())).collect();
    for _ in 0..HANDBACK_TRIES {
        let dir = PathBuf::from(home).join(name()?);
        if write_folder(&dir, &files)? {
            return Ok(dir);
        }
    }
    Err(format!("cannot make a hand-back folder in {home}: each of {HANDBACK_TRIES} fresh names was already taken"))
}

/// Makes the folder `dir`, mode 700, holding each of `files`, mode 600,
/// `O_EXCL` and `O_NOFOLLOW`, and flushed to disk. One that fails partway is
/// removed. `Ok(false)` only where something already has the name.
fn write_folder(dir: &Path, files: &[(&str, &[u8])]) -> Result<bool, String> {
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        Err(e) => return Err(format!("cannot make {}: {e}", dir.display())),
    }
    // The mode asked for is cut by the umask, never widened; set it whole,
    // through the folder's own descriptor, the same defence `make_folder`
    // in `canaries.rs` already takes for the folders it plants.
    let written = (|| -> std::io::Result<()> {
        let d = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY).open(dir)?;
        d.set_permissions(fs::Permissions::from_mode(0o700))?;
        write_into(&d, files)
    })();
    if let Err(e) = written {
        let _ = fs::remove_dir_all(dir);
        return Err(format!("cannot write into {}: {e}", dir.display()));
    }
    Ok(true)
}

/// Writes each of `files` into the open folder `d`, made by name within it
/// alone, `O_EXCL` and `O_NOFOLLOW`, mode 600, so that nothing put at the
/// folder's name since it was opened, another folder or a link, gets them.
fn write_into(d: &fs::File, files: &[(&str, &[u8])]) -> std::io::Result<()> {
    use std::os::fd::FromRawFd;
    for (file, bytes) in files {
        let name = std::ffi::CString::new(*file).ok().filter(|_| !file.contains('/')).ok_or(std::io::ErrorKind::InvalidInput)?;
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `d` is open and `name` is a C string, each for the call's length.
        let fd = unsafe { libc::openat(d.as_raw_fd(), name.as_ptr(), flags, 0o600 as libc::c_uint) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` was just opened here, and nothing else owns it.
        let mut f = unsafe { fs::File::from_raw_fd(fd) };
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    Ok(())
}

/// Keeps `bytes`, a sealed store that cannot be opened, and its `key` where
/// that is there, as they were, in a fresh folder of root's alone in
/// `beside`, read back whole. Nothing in such a store can be read to name
/// its owner, so it goes to no account.
fn keep_for_root(beside: &Path, bytes: &[u8], key: Option<&StoreKey>) -> Result<PathBuf, String> {
    keep_for_root_named(beside, bytes, key, fresh_kept_name, read_back)
}

/// [`keep_for_root`], its folder named by `name`, a name already taken
/// passed over for another, and each file read back by `read`. A copy that
/// does not read back whole is removed.
fn keep_for_root_named(
    beside: &Path,
    bytes: &[u8],
    key: Option<&StoreKey>,
    mut name: impl FnMut() -> Result<String, String>,
    read: impl Fn(&Path) -> Result<Vec<u8>, String>,
) -> Result<PathBuf, String> {
    let files: Vec<(&str, &[u8])> = std::iter::once((STORE_FILE, bytes)).chain(key.map(|k| (KEY_FILE, k.as_bytes().as_slice()))).collect();
    for _ in 0..HANDBACK_TRIES {
        let dir = beside.join(name()?);
        if !write_folder(&dir, &files)? {
            continue;
        }
        let whole = files.iter().try_for_each(|(file, bytes)| match read(&dir.join(file))? == *bytes {
            true => Ok(()),
            false => Err(format!("{} does not hold everything kept", dir.join(file).display())),
        });
        return match whole {
            Ok(()) => Ok(dir),
            Err(e) => Err(discard_kept(&dir, e)),
        };
    }
    Err(format!("cannot keep the broker store in {}: each of {HANDBACK_TRIES} fresh names was already taken", beside.display()))
}

/// `why`, once the copy kept for root in `dir` is removed again, or with why
/// it could not be: as a copy that does not read back whole is, and as one
/// is where uninstall stops before the store is removed. Once the store is
/// gone the copy is kept instead ([`still_gone`]).
fn discard_kept(dir: &Path, why: String) -> String {
    match fs::remove_dir_all(dir) {
        Ok(()) => format!("{why}; the copy made in {} is removed", dir.display()),
        Err(e) => format!("{why}; the copy made in {} could not be removed, so remove it yourself: {e}", dir.display()),
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Why a sealed store left the store's place unopened, and where it was
/// kept, root's alone.
#[derive(Debug, PartialEq, Eq)]
enum Unopened {
    /// Its key is missing, so the store was kept alone.
    KeyMissing { why: String, kept: PathBuf },
    /// Its key does not open it, so both were kept.
    KeyOpensNothing { why: String, kept: PathBuf },
}

impl Unopened {
    fn kept(&self) -> &Path {
        match self {
            Unopened::KeyMissing { kept, .. } | Unopened::KeyOpensNothing { kept, .. } => kept,
        }
    }
}

/// The folders a hand-back wrote, so that a stop after it names them.
trait Written {
    fn folders(&self) -> Vec<&Path>;
}

impl Written for PathBuf {
    fn folders(&self) -> Vec<&Path> {
        vec![self]
    }
}

impl Written for Vec<Given> {
    fn folders(&self) -> Vec<&Path> {
        self.iter().map(|g| g.dest.as_path()).collect()
    }
}

/// What uninstall did: the labels handed back, what `give_back` gave, why
/// a sealed store left unopened, and, where the store is gone but its key
/// or the key's folder is not, what was removed and why not the rest.
#[derive(Debug)]
struct Uninstalled<T> {
    labels: Vec<String>,
    given: Option<T>,
    unopened: Option<Unopened>,
    key_left: Option<String>,
}

/// Uninstall's own order, for `guard-setup`, under the store's lock: every
/// credential still in the store at `path` is handed back and read back
/// whole (`give_back`, never printed); a sealed store that
/// cannot be opened, its key missing or opening nothing, is kept with its
/// key, if any, in a fresh folder of root's alone beside the key's
/// ([`keep_for_root`]), a copy removed again where uninstall stops before
/// the store is removed, and kept once the store is gone ([`still_gone`]).
/// Only then is the store removed, and only once it is gone are its key and
/// the key's folder. Labels, never secrets, are returned to print, with
/// what `give_back` gave. Removing a file does not erase it from the disk.
fn uninstall_locked<T: Written>(path: &Path, key: &Path, give_back: impl FnOnce(Contents<'_>) -> Result<T, String>) -> Result<Uninstalled<T>, String> {
    let dir = path.parent().ok_or("the broker store has no folder")?;
    let _lock = admin::lock_broker_store_at(dir)?;
    let kept = |e: String| format!("{e}; Guard's own store and its key are kept");
    let (labels, given, unopened) = match restore_all(path, key)? {
        Found::Credentials(c) if c.is_empty() => (Vec::new(), None, None),
        Found::Credentials(c) => (c.iter().map(|c| c.label.clone()).collect(), Some(give_back(Contents::Credentials(&c)).map_err(kept)?), None),
        Found::Unopened { bytes, key: k, why } => {
            let beside = key.parent().and_then(Path::parent).ok_or("the broker key's folder has no folder")?;
            let kept = keep_for_root(beside, &bytes, k.as_ref()).map_err(kept)?;
            let unopened = match k {
                None => Unopened::KeyMissing { why, kept },
                Some(_) => Unopened::KeyOpensNothing { why, kept },
            };
            (Vec::new(), None, Some(unopened))
        }
    };
    let undo = |e: String| match &unopened {
        Some(u) => discard_kept(u.kept(), e),
        None => e,
    };
    let kept = |e: std::io::Error| format!("the broker store {} could not be removed, so it and its key are kept: {e}", path.display());
    remove_if_there(fs::remove_file(path)).map_err(|e| undo(kept(e)))?;
    still_gone(path, unopened.as_ref(), &given.as_ref().map(Written::folders).unwrap_or_default())?;
    let key_dir = key.parent().ok_or("the broker key has no folder")?;
    let key_left = match remove_if_there(fs::remove_file(key)) {
        Err(e) => Some(format!("the store is removed, but its key {} could not be: {e}", key.display())),
        Ok(()) => remove_if_there(fs::remove_dir(key_dir))
            .err()
            .map(|e| format!("the store and its key are removed, but the key's folder {} could not be: {e}", key_dir.display())),
    };
    Ok(Uninstalled { labels, given, unopened, key_left })
}

/// After the store at `path` is removed, an error where something is there
/// again: uninstall then stops, and keeps any copy for root it made, which
/// is now all that is left of the store it was made from, and names the
/// folders already `written`.
fn still_gone(path: &Path, unopened: Option<&Unopened>, written: &[&Path]) -> Result<(), String> {
    if fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    let e = format!("the broker store {} is still there, so it and its key are kept", path.display());
    Err(match (unopened, written) {
        (Some(u), _) => format!("{e}; the copy made in {} is kept too, as all that is left of the store", u.kept().display()),
        (_, []) => e,
        (_, written) => {
            let written: Vec<String> = written.iter().map(|p| p.display().to_string()).collect();
            format!("{e}; what the removed store held was already handed back, in {}", written.join(", "))
        }
    })
}

/// A removal's result, with nothing there to remove taken as done.
fn remove_if_there(r: std::io::Result<()>) -> std::io::Result<()> {
    match r {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

/// Whether the hand-back folder `dest` holds exactly `contents`, read back
/// as root without following a link. Its refusals name the file, never
/// what is in it.
fn verify_handback(dest: &Path, contents: Contents<'_>) -> Result<(), String> {
    if !fs::symlink_metadata(dest).map_err(|e| format!("{} cannot be read back: {e}", dest.display()))?.is_dir() {
        return Err(format!("{} is not a folder", dest.display()));
    }
    let Contents::Credentials(c) = contents;
    for (name, _) in contents.files() {
        let file = dest.join(name);
        let back = read_back(&file)?;
        if !std::str::from_utf8(&back).ok().and_then(|text| parse(text).ok()).is_some_and(|s| s.credentials == c) {
            return Err(format!("{} does not hold everything handed back", file.display()));
        }
    }
    Ok(())
}

/// The file at `file`, read without following a link, at most one byte
/// past the largest sealed store. Its refusals name the file alone.
fn read_back(file: &Path) -> Result<Vec<u8>, String> {
    let unreadable = |e: std::io::Error| format!("{} cannot be read back: {e}", file.display());
    let mut back = Vec::new();
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(file)
        .map_err(unreadable)?
        .take(MAX_SEALED_BYTES + 1)
        .read_to_end(&mut back)
        .map_err(unreadable)?;
    Ok(back)
}

/// How a hand-back reaches an account: the account looked up by user ID,
/// the folder written as it, and read back. Apart so that a host test can
/// stand in for the account database and the privilege drop.
struct Hands<'a> {
    find: &'a Find<'a>,
    write: &'a WriteAs<'a>,
    verify: &'a ReadBack<'a>,
}

/// Looks an account up by user ID ([`account`]).
type Find<'a> = dyn Fn(u32) -> Result<Account, String> + 'a;

/// Writes a hand-back folder as an account, and gives back its path.
type WriteAs<'a> = dyn Fn(&Developer, Contents<'_>) -> Result<PathBuf, String> + 'a;

/// Whether a hand-back folder reads back whole.
type ReadBack<'a> = dyn Fn(&Path, Contents<'_>) -> Result<(), String> + 'a;

/// The real hands: the account database ([`account`]), a write with this
/// program's privileges dropped to the account's ([`as_developer`]), and a
/// read back as root ([`verify_handback`]).
const REAL_HANDS: Hands<'static> = Hands { find: &account, write: &as_developer, verify: &verify_handback };

/// One account's share of a hand-back, and what is said of any credential
/// in it that is not its recorded owner's.
struct Share {
    to: Developer,
    credentials: Vec<Credential>,
    said: Vec<String>,
}

/// One hand-back folder, written and read back whole: where, its one
/// file's name, for whom, the labels in it, and what is said of how they
/// came to that account.
#[derive(Debug)]
struct Given {
    dest: PathBuf,
    file: &'static str,
    uid: u32,
    labels: Vec<String>,
    said: Vec<String>,
}

impl AsRef<Path> for Given {
    fn as_ref(&self) -> &Path {
        &self.dest
    }
}

/// Whether `to`, the account the user database gives `c`'s owner's user ID
/// now, is the one that added `c`: always where `c` records no GeneratedUID,
/// and otherwise only where one was read and it is the one recorded. Where
/// one is recorded and none was read, the account cannot be told from
/// another, which is an error, not a different account.
fn added_by(to: &Developer, c: &Credential) -> Result<bool, String> {
    let cannot_tell = |why: String| format!("{} is not handed back: {why}, so that account cannot be told from the one that added it. Nothing was handed back", c.label);
    match &to.guid {
        Generated::Read(now) => Ok(c.same_owner(Some(now))),
        _ if c.owner_guid.is_none() => Ok(true),
        Generated::NoneOfItsOwn => Err(cannot_tell(format!("the user database gives user ID {} no GeneratedUID of its own", to.uid))),
        Generated::Failed(why) => Err(cannot_tell(why.clone())),
    }
}

/// `credentials` grouped by the account each goes back to: its recorded
/// owner's, while that account exists, is one a hand-back may go to
/// ([`person`]), and has the GeneratedUID recorded, where one is. One that
/// records no owner, from before owners were recorded, or whose owner's
/// account is gone, refused or another account now, goes to `fallback`, the
/// account the command was run for, unless that has the owner's user ID,
/// and that is said. An owner's lookup that fails refuses the whole
/// hand-back, as does a GeneratedUID that is recorded and that the user
/// database did not give, never taken for another account, as does no such
/// account, or root's, before anything is written, rather than write into
/// root's own home; `rerun` says how to recover.
fn shares(credentials: &[Credential], fallback: Option<u32>, find: &Find<'_>, rerun: &str) -> Result<Vec<Share>, String> {
    let mut out: Vec<Share> = Vec::new();
    for c in credentials {
        let owner = match c.owner_uid {
            Some(uid) => match find(uid)? {
                Account::Person(to) if added_by(&to, c)? => Ok(to),
                Account::Person(_) => Err(format!(
                    "{}'s owner, user ID {uid}, is not the account that added it: the user database gives that user ID another GeneratedUID now",
                    c.label
                )),
                Account::Gone => Err(format!("{}'s owner, user ID {uid}, no longer has an account on this Mac", c.label)),
                Account::Refused(why) => Err(format!("{}'s owner, user ID {uid}, is not an account Guard hands a credential back to ({why})", c.label)),
                Account::Unfound(why) => return Err(format!("{} is not handed back, since its owner, {why}. {HOME_WAYS}", c.label)),
            },
            None => Err(format!("{} records no owner, as it was added before owners were recorded", c.label)),
        };
        let (to, said) = match owner {
            Ok(to) => (to, None),
            Err(why) => {
                let Some(uid) = fallback.filter(|uid| *uid != 0) else {
                    return Err(format!(
                        "{why}, and no other account was named to have it. Guard never writes a credential into root's own home, so nothing was handed back. {rerun}"
                    ));
                };
                if c.owner_uid == Some(uid) {
                    return Err(format!("{why}, and the account named to have it instead has that same user ID, so nothing was handed back. {rerun}"));
                }
                let to = named(find, uid, rerun).map_err(|e| format!("{why}, and user ID {uid}, named to have it instead, cannot have it either: {e}"))?;
                (to, Some(format!("{why}, so it goes to user ID {uid} instead")))
            }
        };
        match out.iter_mut().find(|s| s.to.uid == to.uid) {
            Some(s) => {
                s.credentials.push(c.clone());
                s.said.extend(said);
            }
            None => out.push(Share { to, credentials: vec![c.clone()], said: said.into_iter().collect() }),
        }
    }
    Ok(out)
}

/// Writes `contents` to a fresh folder as `to`, and reads it back whole.
fn give(hands: &Hands<'_>, to: &Developer, contents: Contents<'_>) -> Result<PathBuf, String> {
    let dest = (hands.write)(to, contents)?;
    (hands.verify)(&dest, contents).map_err(|e| format!("the hand-back was written to {}, but did not read back whole: {e}", dest.display()))?;
    Ok(dest)
}

/// Hands each share of credentials ([`shares`]) back to a fresh folder in
/// its account's home, and reads it back whole. One that fails stops the
/// rest, and says which folders were already written.
fn hand_back(contents: Contents<'_>, fallback: Option<u32>, hands: &Hands<'_>, rerun: &str) -> Result<Vec<Given>, String> {
    let Contents::Credentials(credentials) = contents;
    let mut given: Vec<Given> = Vec::new();
    for share in shares(credentials, fallback, hands.find, rerun)? {
        let held = Contents::Credentials(&share.credentials);
        match give(hands, &share.to, held) {
            Ok(dest) => given.push(Given {
                dest,
                file: held.file(),
                uid: share.to.uid,
                labels: share.credentials.iter().map(|c| c.label.clone()).collect(),
                said: share.said,
            }),
            Err(e) if given.is_empty() => return Err(e),
            Err(e) => {
                let done: Vec<String> = given.iter().map(|g| g.dest.display().to_string()).collect();
                return Err(format!("{e}; already written: {}", done.join(", ")));
            }
        }
    }
    Ok(given)
}

/// `hand_back`'s own forked stage, run with this program's privileges
/// already dropped by [`as_developer`]: writes every credential it is given
/// as JSON on standard input with [`write_handback`] in the home its own
/// user ID names, never the environment's, and prints only the folder it
/// made. Reached only through [`run`]'s own "hand-back-as-developer" case,
/// never typed by a developer directly, the same as canaries' own
/// "-as-developer" stages, none of which its own `USAGE` lists either.
fn hand_back_stage() -> Result<(), String> {
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    let dir = stage_as(admin::is_root(), started_by_root(), uid, &account, || {
        let mut input = Vec::new();
        std::io::stdin().take(MAX_SEALED_BYTES + 1).read_to_end(&mut input).map_err(|e| e.to_string())?;
        Ok(input)
    })?;
    println!("{}", dir.display());
    Ok(())
}

/// [`hand_back_stage`] as `uid`, as root or not, started by root or with
/// what was seen instead, its input read only once it is known to run as no
/// one but the account it hands back to, started by root's `remove` or
/// uninstall: apart so that a host test can stand in for both and for the
/// account database.
fn stage_as(
    root: bool,
    by_root: Result<(), String>,
    uid: u32,
    find: &Find<'_>,
    input: impl FnOnce() -> Result<Vec<u8>, String>,
) -> Result<PathBuf, String> {
    if root {
        return Err("this stage runs with the developer's privileges dropped, never root's".into());
    }
    if let Err(seen) = by_root {
        return Err(format!("this stage is run only by Guard's own remove or uninstall, as root; {seen}"));
    }
    let credentials: Vec<Credential> = serde_json::from_slice(&input()?).map_err(|e| e.to_string())?;
    let me = match find(uid)? {
        Account::Unfound(why) => {
            let what: Vec<&str> = credentials.iter().map(|c| c.label.as_str()).collect();
            return Err(format!("{why}, so {} is not handed back to it. {NAMED_HOME_WAYS}", what.join(", ")));
        }
        other => other.person(uid)?,
    };
    write_handback(&me.home, Contents::Credentials(&credentials))
}

/// Whether this process was started by Guard's own `guard` as root, as
/// [`run_as`] starts a hand-back stage, or what was seen instead. The parent
/// is read again after, so one that ended meanwhile, leaving this to
/// launchd, never counts.
fn started_by_root() -> Result<(), String> {
    // SAFETY: getppid has no preconditions.
    let parent = unsafe { libc::getppid() };
    let read = process_of(parent);
    // SAFETY: as above.
    root_parent(parent, read.as_ref(), unsafe { libc::getppid() }, Path::new(control::paths::GUARD))
}

/// A process's effective and real users and its program, as a hand-back
/// stage reads its parent.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Process {
    euid: u32,
    ruid: u32,
    program: String,
}

/// The process `pid`, where it can be read, read as any account may read
/// another's: its users by the short BSD info, which unlike the full one
/// macOS gives across accounts, and its program by its path.
#[cfg(target_os = "macos")]
fn process_of(pid: i32) -> Option<Process> {
    // SAFETY: a plain C struct of integers and byte arrays, for which all
    // zeroes is a valid value.
    let mut info: libc::proc_bsdshortinfo = unsafe { std::mem::zeroed() };
    let size = i32::try_from(std::mem::size_of::<libc::proc_bsdshortinfo>()).ok()?;
    // SAFETY: `info` is writable for `size` bytes, as PROC_PIDT_SHORTBSDINFO needs.
    let got = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDT_SHORTBSDINFO, 0, (&raw mut info).cast(), size) };
    let mut path = vec![0u8; usize::try_from(libc::PROC_PIDPATHINFO_MAXSIZE).ok()?];
    // SAFETY: `path` is writable for its whole length, which the call is told.
    let n = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), u32::try_from(path.len()).ok()?) };
    let short = Short { got, size, pid: info.pbsi_pid, euid: info.pbsi_uid, ruid: info.pbsi_ruid };
    parse_process(pid, short, n, path)
}

/// Off macOS, where the broker is not, no process is read.
#[cfg(not(target_os = "macos"))]
fn process_of(_pid: i32) -> Option<Process> {
    None
}

/// What the short BSD info gave: how many bytes of how many asked for, and
/// the pid and users read.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
struct Short {
    got: i32,
    size: i32,
    pid: u32,
    euid: u32,
    ruid: u32,
}

/// The process `pid` from its short BSD info and the `n` bytes of `path`
/// its path read gave: none unless both reads are whole and of `pid`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_process(pid: i32, short: Short, n: i32, mut path: Vec<u8>) -> Option<Process> {
    if short.got != short.size || i64::from(short.pid) != i64::from(pid) {
        return None;
    }
    path.truncate(usize::try_from(n).ok().filter(|n| *n > 0)?);
    Some(Process { euid: short.euid, ruid: short.ruid, program: String::from_utf8(path).ok()? })
}

/// [`started_by_root`]'s judgement on the parent's pid, the parent if read,
/// and its pid read again: not launchd, root in both its effective and its
/// real user, which a set-uid program run by an account is not, and running
/// `guard`, the installed program's very file whichever of its names the
/// path read gives. Otherwise what was seen.
fn root_parent(parent: i32, read: Option<&Process>, again: i32, guard: &Path) -> Result<(), String> {
    if parent <= 1 || again != parent {
        return Err(format!("its parent, pid {parent}, is launchd or has ended"));
    }
    let Some(p) = read else {
        return Err(format!("its parent, pid {parent}, cannot be read"));
    };
    if p.euid != 0 || p.ruid != 0 || !same_file(Path::new(&p.program), guard) {
        return Err(format!("its parent, pid {parent}, runs {} as effective user {} and real user {}", p.program, p.euid, p.ruid));
    }
    Ok(())
}

/// Whether `a` and `b` name one file, by its device and inode.
fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
    }
}

pub const USAGE: &str = "usage: guard broker add LABEL --scope JSON\n       guard broker remove LABEL\n       guard broker uninstall";

/// `add`'s `--scope`, refused in fixed words so nothing decoded from it is
/// ever echoed back, as `broker_store::parse` refuses a store.
fn parse_scope(text: &str) -> Result<Scope, String> {
    let value: serde_json::Value = serde_json::from_str(text).map_err(|_| "--scope is not valid JSON".to_owned())?;
    if !value.get("provider").is_some_and(serde_json::Value::is_string) {
        return Err(r#"--scope names no provider: it must give "provider" as "aws", "github" or "ssh""#.to_owned());
    }
    serde_json::from_value(value).map_err(|_| {
        r#"--scope is not the shape of any provider's scope: "aws" takes "role" and "session_policy", "github" takes "repositories" and "permissions", and "ssh" takes "principals""#.to_owned()
    })
}

/// The owner `add` records: the account whose `sudo` this is, never root.
fn owner_from(sudo_uid: Result<String, std::env::VarError>) -> Result<u32, String> {
    let uid = sudo_uid.map_err(|_| "SUDO_UID is not set: run this with sudo from your own account, so the credential is yours".to_owned())?;
    match uid.parse::<u32>() {
        Ok(0) => Err("SUDO_UID is root's: run this with sudo from your own account, not root's, so the credential is yours".to_owned()),
        Ok(uid) => Ok(uid),
        Err(_) => Err("SUDO_UID is not a user ID".to_owned()),
    }
}

/// [`owner_from`], refused where a hand-back would refuse that account
/// ([`person`]), so that a credential is never added that could not be
/// handed back, with the GeneratedUID the user database gives it, so that
/// the account is known apart from a later one given its user ID.
fn owner_for_add(sudo_uid: Result<String, std::env::VarError>, find: &Find<'_>) -> Result<Owner, String> {
    let uid = owner_from(sudo_uid)?;
    let person = match find(uid)? {
        Account::Unfound(why) => return Err(format!("{why}, so no credential is added for it until that home is attached or restored")),
        found => found.person(uid).map_err(|why| {
            format!("{why}, so a credential added for it could never be handed back; run this with sudo from your own account, whose home is in /Users")
        })?,
    };
    match person.guid {
        Generated::Read(guid) => Ok(Owner { uid, guid: Some(guid) }),
        Generated::NoneOfItsOwn => Err(format!("the user database gives user ID {uid} no GeneratedUID of its own, so no credential is added for it")),
        Generated::Failed(why) => Err(format!("{why}, so no credential is added for it")),
    }
}

/// `add`'s scope is checked before `sudo` asks for a password, and again
/// as root; the secret is read only after both.
fn add_cmd(args: &[String]) -> Result<(), String> {
    let [label, flag, scope] = args else {
        return Err(USAGE.to_owned());
    };
    if flag != "--scope" {
        return Err(USAGE.to_owned());
    }
    let move_in = parse_scope(scope)?;
    if !admin::is_root() {
        crate::phrase::lead()?;
        println!(
            "This adds a credential named {label} to Guard's own store, for your own account and the scope given, from your \
             own terminal. guard-broker, installed with guard-setup install --broker, reads it to answer your own git and AWS \
             tools through guard-cred, outside every session, and refuses every session; for now it issues only stand-in \
             tokens, never this secret. Guard asks for your password next, \
             then, once that is done, for the secret itself: typed on its own line at a real terminal, never echoed back, or \
             piped in whole from a file for anything spanning more than one line, an SSH private key or a pretty-printed \
             service-account JSON included, for example `guard broker add {label} --scope JSON < key.pem`. A real terminal \
             cannot even take a single typed or pasted line much past a thousand bytes; pipe a long secret in from a file \
             too, the same way, rather than typing or pasting it."
        );
        return Err(admin::as_root(&["broker".into(), "add".into(), label.clone(), "--scope".into(), scope.clone()]));
    }
    let at = (Path::new(control::paths::BROKER_STORE), Path::new(control::paths::BROKER_KEY));
    let owner_uid = add_as_root(at, label, move_in, std::env::var("SUDO_UID"), &account, outside_every_session, || read_secret_for_add(label))?;
    println!("Done. {label} is in Guard's own store, for user ID {owner_uid}.");
    Ok(())
}

/// `add_cmd` past its root check, on the store and key `at`: the owner
/// ([`owner_for_add`]), then the session check (`outside`), and only then the
/// secret, then the add; gives the owner recorded. Apart so that a host test
/// can stand in for the account database, `guardd` and the terminal.
fn add_as_root(
    at: (&Path, &Path),
    label: &str,
    move_in: Scope,
    sudo_uid: Result<String, std::env::VarError>,
    find: &Find<'_>,
    outside: impl FnOnce() -> Result<(), String>,
    secret: impl FnOnce() -> Result<String, String>,
) -> Result<u32, String> {
    let owner = owner_for_add(sudo_uid, find)?;
    outside()?;
    let secret = secret()?;
    let uid = owner.uid;
    add_locked(at.0, at.1, label, &secret, owner, move_in)?;
    Ok(uid)
}

/// `add_cmd`'s own secret entry, after its root and session checks: a
/// real terminal gets its echo turned off ([`NoEcho`]) for one line
/// ([`read_secret`]), then refused outright, rather than silently
/// truncated, if more than that one line was already typed or pasted
/// ([`waiting`], [`discard_waiting`]). Anything else standing in for standard
/// input, a piped file above all, is read whole, to end of file
/// ([`read_secret_to_eof`]), which is how a real multi-line secret must be
/// entered instead. Echo is turned off before the prompt is even printed, not
/// after: a secret typed quickly right after `sudo`'s own password prompt,
/// while this function is still only getting as far as printing a prompt of
/// its own, would otherwise still be echoed for however long that
/// takes.
fn read_secret_for_add(label: &str) -> Result<String, String> {
    let fd = std::io::stdin().as_raw_fd();
    if !is_tty(fd) {
        return read_secret_to_eof(std::io::stdin().lock(), MAX_SECRET_BYTES);
    }
    let _no_echo = NoEcho::on(fd)?;
    eprint!("Secret for {label}: ");
    let secret = read_secret(std::io::stdin().lock(), MAX_SECRET_BYTES)?;
    if waiting(fd)? > 0 {
        discard_waiting(fd);
        return Err(format!(
            "more was typed or pasted than one line; a multi-line secret must be piped in from a file instead, for example \
             `guard broker add {label} --scope JSON < key.pem`"
        ));
    }
    Ok(secret)
}

/// A pause inserted only in test builds, between the store being read
/// and it being changed: long enough that a concurrent call to
/// [`add_locked`] or [`remove_locked`] is forced to attempt its own read
/// while the first call still holds the lock and has not yet written,
/// so a lock that has been removed, or moved to the wrong place, cannot
/// pass a concurrency test by luck alone (a test that called `admin`'s own lock
/// function directly, under its own lock file name, would exercise neither
/// function, and stay green with either lock deleted or misplaced). A no-op
/// outside test builds, so a real `add` or `remove` is never slowed by this at
/// all.
#[cfg(test)]
fn pause_for_test() {
    std::thread::sleep(std::time::Duration::from_millis(50));
}
#[cfg(not(test))]
fn pause_for_test() {}

/// The store's bytes and its key, read by `control::broker_store` in a real
/// build, which refuses either unless only root can have written it. A host
/// test's files are its own account's, so a test build reads them plainly,
/// its key judged as a real one is but for its owner; only these reads are
/// swapped, never the lock, the seal or the write, so a test still calls
/// [`add_locked`], [`remove_locked`] and [`uninstall_locked`] themselves.
/// The trust checks are proven on their own in `control::broker_store`'s
/// tests.
#[cfg(not(test))]
fn read_store_bytes(path: &Path) -> Result<Option<Vec<u8>>, String> {
    control::broker_store::read_store_bytes_at(path)
}
#[cfg(not(test))]
fn read_key(path: &Path) -> Result<Option<StoreKey>, String> {
    control::broker_store::read_key_at(path)
}
#[cfg(test)]
fn read_store_bytes(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}
#[cfg(test)]
fn read_key(path: &Path) -> Result<Option<StoreKey>, String> {
    use std::os::unix::fs::MetadataExt;
    let refused = |e: String| format!("the broker key {} cannot be used: {e}", path.display());
    let file = match fs::File::open(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        file => file.map_err(|e| refused(e.to_string()))?,
    };
    let mode = file.metadata().map_err(|e| refused(e.to_string()))?.mode();
    let acl = control::trust::acl_or_refuse(&file, refused)?;
    let folder_acl = control::broker_store::folder_has_acl(path, refused)?;
    if let Some(why) = control::broker_store::key_refusal(path, control::trust::Owner { uid: 0, mode }, acl, folder_acl) {
        return Err(refused(why));
    }
    let mut bytes = Vec::new();
    file.take(control::broker_store::KEY_BYTES as u64 + 1).read_to_end(&mut bytes).map_err(|e| refused(e.to_string()))?;
    StoreKey::from_bytes(&bytes).map(Some).map_err(refused)
}

/// The store at `path` as `guard`'s own commands read it: sealed with the
/// key at `key`, or still in the plaintext format from before stores were
/// sealed, so that such a store is handed back or sealed, never stranded.
/// Only `add` and `remove` ([`add_locked`], [`remove_locked`]), whose next
/// write seals it, and uninstall ([`uninstall_locked`]) read through this.
/// Anything else, `guard-broker` above all, reads with
/// `control::broker_store::read_store_at`, which refuses a plaintext store.
fn read_store_allowing_legacy(path: &Path, key: &Path) -> Result<Store, String> {
    let key = read_key(key)?;
    match read_store_bytes(path)? {
        None => Ok(Store::default()),
        Some(bytes) if is_sealed(&bytes) => open_store(&bytes, key.as_ref()),
        Some(bytes) => parse(std::str::from_utf8(&bytes).map_err(|_| "the broker store is neither sealed nor text".to_owned())?),
    }
}

/// `add_cmd`'s own lock, read, change and write, pulled out on its own
/// so a host test can call the exact sequence `add_cmd` runs after its
/// root and session checks, from two threads at once, and prove the
/// lock genuinely still guards it: `add_cmd` itself cannot be called
/// from a host test at all, since its own first line refuses outright
/// unless this process is root, which a test never is.
fn add_locked(path: &Path, key: &Path, label: &str, secret: &str, owner: impl Into<Owner>, move_in: Scope) -> Result<(), String> {
    let dir = path.parent().ok_or("the broker store has no folder")?;
    let _lock = admin::lock_broker_store_at(dir)?;
    let mut store = read_store_allowing_legacy(path, key)?;
    pause_for_test();
    store.add(label, secret, owner, move_in)?;
    write_store_at(path, key, &store)
}

/// [`add_locked`]'s own twin for `remove_cmd`. `give_back` writes the
/// removed credential out first; only once it has does the store lose it,
/// so a failed hand-back leaves the store as it was.
fn remove_locked<T: AsRef<Path>>(path: &Path, key: &Path, label: &str, give_back: impl FnOnce(&Credential) -> Result<T, String>) -> Result<T, String> {
    let dir = path.parent().ok_or("the broker store has no folder")?;
    let _lock = admin::lock_broker_store_at(dir)?;
    let mut store = read_store_allowing_legacy(path, key)?;
    pause_for_test();
    let removed = store.remove(label)?;
    let given = give_back(&removed).map_err(|e| format!("{label} could not be handed back, so it is still in Guard's own store: {e}"))?;
    write_store_at(path, key, &store)
        .map_err(|e| format!("{label} was handed back to {}, but is still in Guard's own store as well: {e}", given.as_ref().display()))?;
    Ok(given)
}

/// The account `remove` was run for, which has a credential with no
/// owner, or whose owner's account is gone: the account whose `sudo` this
/// is, or none.
fn hand_back_uid(sudo_uid: Result<String, std::env::VarError>) -> Result<Option<u32>, String> {
    match sudo_uid {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err("SUDO_UID is not a user ID".to_owned()),
        Ok(uid) => uid.parse::<u32>().map(Some).map_err(|_| "SUDO_UID is not a user ID".to_owned()),
    }
}

/// How to recover when `remove` has no account to hand a credential to.
const REMOVE_RERUN: &str = "Run guard broker remove again with sudo from the account that should have it.";

/// How to recover when uninstall has no account to hand a credential to.
const UNINSTALL_RERUN: &str =
    "Run the uninstall again with sudo from the account that should have it, or give guard-setup uninstall --owner UID.";

fn remove_cmd(args: &[String]) -> Result<(), String> {
    let [label] = args else {
        return Err(USAGE.to_owned());
    };
    if !admin::is_root() {
        crate::phrase::lead()?;
        println!("This removes {label} from Guard's own store, from your own terminal, and gives its secret back to the account that added it.");
        return Err(admin::as_root(&["broker".into(), "remove".into(), label.clone()]));
    }
    let at = (Path::new(control::paths::BROKER_STORE), Path::new(control::paths::BROKER_KEY));
    let given = remove_as_root(at, label, std::env::var("SUDO_UID"), outside_every_session, &REAL_HANDS)?;
    for said in &given.said {
        println!("{said}.");
    }
    println!(
        "Done. {label} is no longer in Guard's own store; its secret is in {}, for user ID {}. Move that file somewhere safe, then delete the \
         folder {}.",
        given.dest.join(given.file).display(),
        given.uid,
        given.dest.display()
    );
    Ok(())
}

/// `remove_cmd` past its root check, on the store and key `at`: the account
/// run for, then the session check (`outside`), then the hand-back of
/// `label` before the store loses it. Apart so that a host test can stand
/// in for `guardd` and the accounts.
fn remove_as_root(
    at: (&Path, &Path),
    label: &str,
    sudo_uid: Result<String, std::env::VarError>,
    outside: impl FnOnce() -> Result<(), String>,
    hands: &Hands<'_>,
) -> Result<Given, String> {
    let fallback = hand_back_uid(sudo_uid)?;
    outside()?;
    remove_locked(at.0, at.1, label, |c| {
        let mut given = hand_back(Contents::Credentials(std::slice::from_ref(c)), fallback, hands, REMOVE_RERUN)?;
        given.pop().ok_or_else(|| "nothing was handed back".to_owned())
    })
}

/// `guard-setup`'s own uninstall stage ([`uninstall_locked`]): every
/// credential still in the store is handed back to the account that owns
/// it, before the store and then its key are removed. `--user UID` is
/// `guard-setup`'s own already-resolved developer, 0 when it could not
/// resolve one, the same as omitting it: the account a credential with no
/// owner, or whose owner's account is gone, goes to instead ([`shares`]).
fn uninstall_cmd(args: &[String]) -> Result<(), String> {
    if !admin::is_root() {
        return Err("guard-setup runs this, as root".into());
    }
    let fallback = match args {
        [] => None,
        [flag, uid] if flag == "--user" => Some(uid.parse::<u32>().map_err(|_| format!("--user takes a user ID, not {uid:?}"))?),
        _ => return Err(USAGE.to_owned()),
    };
    let at = (Path::new(control::paths::BROKER_STORE), Path::new(control::paths::BROKER_KEY));
    uninstall_as_root(at, fallback, &REAL_HANDS, |line| println!("{line}"))
}

/// `uninstall_cmd` past its root check, on the store and key `at`: each line
/// of what it did is said with `say`; a key left behind, once all is said,
/// still fails the stage. Apart so that a host test can stand in for the
/// accounts and the output.
fn uninstall_as_root(at: (&Path, &Path), fallback: Option<u32>, hands: &Hands<'_>, mut say: impl FnMut(&str)) -> Result<(), String> {
    let done = uninstall_locked(at.0, at.1, |c| hand_back(c, fallback, hands, UNINSTALL_RERUN))?;
    for line in said_of(&done) {
        say(&line);
    }
    match done.key_left {
        None => Ok(()),
        Some(_) => Err(String::new()),
    }
}

/// What uninstall says it did, a line each, ending with what of the store
/// and its key is removed.
fn said_of(done: &Uninstalled<Vec<Given>>) -> Vec<String> {
    let mut out = Vec::new();
    match &done.unopened {
        Some(Unopened::KeyMissing { why, kept }) => {
            out.push(format!("broker: the credentials in the store could not be opened, because its key is missing: {why}"));
            out.push(format!(
                "broker: nothing in it can be read to name its owner, so it goes to no account: a copy of the sealed store, as it was, is \
                 kept in {}, which only root can read",
                kept.display()
            ));
        }
        Some(Unopened::KeyOpensNothing { why, kept }) => {
            out.push(format!("broker: the credentials in the store could not be opened with its key: {why}"));
            out.push(format!(
                "broker: nothing in it can be trusted to name its owner, so it goes to no account: a copy of the sealed store and its key, \
                 as they were, is kept in {}, which only root can read",
                kept.display()
            ));
        }
        None if done.labels.is_empty() => out.push("broker: no credential was kept".to_owned()),
        None => {}
    }
    let given = done.given.as_deref().unwrap_or_default();
    for g in given {
        let file = g.dest.join(g.file);
        out.push(format!("broker: {} credential(s) kept, written to {} for user ID {}", g.labels.len(), file.display(), g.uid));
        out.extend(g.said.iter().map(|said| format!("broker: {said}")));
        out.extend(g.labels.iter().map(|label| format!("broker: kept {label}")));
    }
    if !given.is_empty() {
        out.push("broker: move each file named above somewhere safe, then delete its folder; without Guard, any program run as that account can read it".to_owned());
    }
    out.push(match &done.key_left {
        None => "broker: the store and its key are removed".to_owned(),
        Some(said) => format!("broker: {said}"),
    });
    out
}

/// `guard broker` on macOS; refused outright on Linux before this is
/// reached (`linux::not_on_linux`), since the broker has no design there.
pub fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("add") => add_cmd(&args[1..]),
        Some("remove") => remove_cmd(&args[1..]),
        Some("uninstall") => uninstall_cmd(&args[1..]),
        Some("hand-back-as-developer") => hand_back_stage(),
        _ => Err(USAGE.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::FromRawFd;
    use std::os::unix::fs::MetadataExt;

    use policy::broker::{AwsScope, GitHubScope, SshScope};

    use super::*;

    const OWNER: u32 = 501;

    fn aws() -> Scope {
        Scope::Aws(AwsScope { role: "decoy-role".into(), session_policy: None })
    }

    fn github() -> Scope {
        Scope::GitHub(GitHubScope { repositories: vec!["acme/widgets".into()], permissions: vec!["contents:read".into()] })
    }

    fn ssh() -> Scope {
        Scope::Ssh(SshScope { principals: vec!["deploy".into()] })
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("guard-broker-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("broker-store.json")
    }

    /// The key beside a scratch store, in a folder of its own, as the real
    /// key is outside Guard's folder.
    fn key_of(path: &Path) -> PathBuf {
        path.parent().unwrap().join("db").join("broker-key")
    }

    /// The store at `path`, opened with the key beside it, read plainly as
    /// this test's own account wrote both.
    fn read_back(path: &Path) -> Store {
        let key = StoreKey::from_bytes(&fs::read(key_of(path)).unwrap()).unwrap();
        open_store(&fs::read(path).unwrap(), Some(&key)).unwrap()
    }

    /// No message may carry a secret or a byte of the key.
    fn assert_clean(e: &str, path: &Path) {
        assert!(!e.contains("DECOY-SECRET"), "{e}");
        if let Ok(key) = fs::read(key_of(path)) {
            for w in key.windows(4) {
                assert!(!e.as_bytes().windows(4).any(|x| x == w), "{e}");
            }
        }
    }

    #[test]
    fn writing_the_store_round_trips_through_its_own_parse() {
        let path = scratch("round-trip");
        assert_eq!(control::broker_store::read_store_at(&path, &key_of(&path)).unwrap(), Store::default(), "no file yet");
        let mut s = Store::default();
        s.add("aws-prod", "AKIA-decoy", OWNER, aws()).unwrap();
        write_store_at(&path, &key_of(&path), &s).unwrap();
        assert_eq!(read_back(&path), s);
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// The first write makes the key, root's alone in a folder of root's
    /// alone, apart from the store; every write seals with it and with a
    /// fresh nonce, so the file never holds a secret as it was given.
    #[test]
    fn a_written_store_is_sealed_with_a_key_made_once_apart_from_it() {
        let path = scratch("sealed");
        let key = key_of(&path);
        let mut s = Store::default();
        s.add("aws-prod", "DECOY-SECRET", OWNER, aws()).unwrap();
        write_store_at(&path, &key, &s).unwrap();
        let sealed = fs::read(&path).unwrap();
        assert!(is_sealed(&sealed));
        assert!(!sealed.windows(12).any(|w| w == b"DECOY-SECRET"));
        let made = fs::read(&key).unwrap();
        assert_eq!(made.len(), 32);
        assert!(!sealed.windows(32).any(|w| w == made.as_slice()), "the key is not in the store");
        assert_eq!(fs::metadata(&key).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(key.parent().unwrap()).unwrap().mode() & 0o777, 0o700);
        assert_ne!(key.parent(), path.parent());
        assert_eq!(read_back(&path), s);
        // The next write keeps the key and seals afresh.
        write_store_at(&path, &key, &s).unwrap();
        assert_eq!(fs::read(&key).unwrap(), made);
        assert_ne!(fs::read(&path).unwrap(), sealed);
        assert_eq!(read_back(&path), s);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// A store from before stores were sealed is read by `guard`'s own
    /// commands alone, refused by the reader everything else uses, and
    /// sealed by the next write; `remove` reads one as well.
    #[test]
    fn a_plaintext_store_is_read_only_by_guard_and_sealed_by_the_next_write() {
        let path = scratch("legacy");
        let key = key_of(&path);
        let mut old = Store::default();
        old.add("aws-prod", "DECOY-SECRET", OWNER, aws()).unwrap();
        fs::write(&path, old.to_json()).unwrap();
        assert_eq!(read_store_allowing_legacy(&path, &key).unwrap(), old);
        let e = open_store(&fs::read(&path).unwrap(), None).unwrap_err();
        assert!(e.contains("not sealed"), "{e}");
        add_locked(&path, &key, "gh", "x", OWNER, github()).unwrap();
        assert!(is_sealed(&fs::read(&path).unwrap()), "sealed by the next write");
        assert_eq!(read_back(&path).credentials.iter().map(|c| c.label.as_str()).collect::<Vec<_>>(), ["aws-prod", "gh"]);

        fs::write(&path, old.to_json()).unwrap();
        let home = scratch_home("legacy");
        remove_locked(&path, &key, "aws-prod", |c| write_handback(home.to_str().unwrap(), just(c))).unwrap();
        assert!(is_sealed(&fs::read(&path).unwrap()));
        assert!(read_back(&path).credentials.is_empty());
        let _ = fs::remove_dir_all(path.parent().unwrap());
        let _ = fs::remove_dir_all(&home);
    }

    /// No key is made in a folder with an access control list, which
    /// every later read refuses: the first write is refused as the read
    /// would be, saying how to take the list off, and nothing is written.
    #[cfg(target_os = "macos")]
    #[test]
    fn no_key_is_made_in_a_folder_with_an_access_control_list() {
        let path = scratch("key-folder-acl");
        let key = key_of(&path);
        let folder = key.parent().unwrap().to_owned();
        fs::create_dir_all(&folder).unwrap();
        let listed = std::process::Command::new("/bin/chmod").args(["+a", "everyone allow add_file,delete_child"]).arg(&folder).status();
        if !listed.is_ok_and(|s| s.success()) {
            eprintln!("skipped: this host's chmod could not grant an access control list");
            let _ = fs::remove_dir_all(path.parent().unwrap());
            return;
        }
        let mut s = Store::default();
        s.add("aws-prod", "DECOY-SECRET", OWNER, aws()).unwrap();
        let e = write_store_at(&path, &key, &s).unwrap_err();
        assert!(e.contains("its folder has an access control list") && e.contains(&format!("`sudo chmod -N {}`", folder.display())), "{e}");
        assert!(!key.exists() && !path.exists(), "{e}");
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// A sealed store whose key is gone is never sealed again under a new
    /// key, which would strand every secret in it; nothing is written.
    #[test]
    fn a_sealed_store_whose_key_is_gone_is_left_as_it_is() {
        let path = scratch("key-gone");
        let key = key_of(&path);
        one_store(&path);
        let before = fs::read(&path).unwrap();
        fs::remove_file(&key).unwrap();
        let e = add_locked(&path, &key, "ssh", "x", OWNER, ssh()).unwrap_err();
        assert!(e.contains("key is missing"), "{e}");
        assert_clean(&e, &path);
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(!key.exists(), "no new key was made");
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// A key file of the wrong size, or a store changed since it was
    /// sealed, fails every read and write and is never replaced.
    #[test]
    fn a_key_or_store_that_cannot_be_used_fails_closed_and_is_never_replaced() {
        let path = scratch("bad-key");
        let key = key_of(&path);
        fs::create_dir_all(key.parent().unwrap()).unwrap();
        fs::write(&key, [7u8; 31]).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let mut s = Store::default();
        s.add("aws-prod", "DECOY-SECRET", OWNER, aws()).unwrap();
        let e = write_store_at(&path, &key, &s).unwrap_err();
        assert!(e.contains("not 32 bytes long"), "{e}");
        assert!(!path.exists(), "nothing was written");
        assert_eq!(fs::read(&key).unwrap(), [7u8; 31], "the key file is left as it was");
        assert!(add_locked(&path, &key, "gh", "x", OWNER, github()).is_err());
        assert!(!path.exists());

        let path = scratch("damaged");
        let key = key_of(&path);
        one_store(&path);
        let mut damaged = fs::read(&path).unwrap();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        fs::write(&path, &damaged).unwrap();
        let e = add_locked(&path, &key, "ssh", "x", OWNER, ssh()).unwrap_err();
        assert!(e.contains("changed or damaged"), "{e}");
        assert_clean(&e, &path);
        assert_eq!(fs::read(&path).unwrap(), damaged, "left as it was");
        let _ = fs::remove_dir_all(path.parent().unwrap());
        let _ = fs::remove_dir_all(scratch("bad-key").parent().unwrap());
    }

    /// Uninstall's order: hand back, read the hand-back back, remove the
    /// store, then the key and its folder; never the key while the store
    /// is there.
    #[test]
    fn uninstall_hands_back_and_verifies_before_removing_the_store_then_its_key() {
        let path = scratch("uninstall");
        let key = key_of(&path);
        let home = scratch_home("uninstall");
        let s = one_store(&path);
        let steps = std::cell::RefCell::new(Vec::new());
        let done = uninstall_locked(&path, &key, |c| {
            assert!(path.exists() && key.exists());
            steps.borrow_mut().push("hand back");
            let dest = write_handback(home.to_str().unwrap(), c)?;
            assert!(path.exists() && key.exists());
            steps.borrow_mut().push("verify");
            verify_handback(&dest, c).map(|()| dest)
        })
        .unwrap();
        let dest = done.given.unwrap();
        assert_eq!(*steps.borrow(), ["hand back", "verify"]);
        assert_eq!(done.labels, ["aws-prod", "gh"]);
        assert_eq!(done.unopened, None);
        assert_eq!(parse(&fs::read_to_string(dest.join("credentials.json")).unwrap()).unwrap().credentials, s.credentials);
        assert!(!path.exists(), "the store is removed");
        assert!(!key.exists() && !key.parent().unwrap().exists(), "then its key and the key's folder");
        assert!(path.parent().unwrap().exists(), "Guard's folder itself is the installer's to remove");
        let _ = fs::remove_dir_all(path.parent().unwrap());
        let _ = fs::remove_dir_all(&home);
    }

    /// A step that fails leaves every later step undone: a failed hand-back
    /// or verify keeps the store and its key; a store that cannot be
    /// removed keeps its key.
    #[test]
    fn uninstall_keeps_the_store_and_its_key_when_an_earlier_step_fails() {
        let path = scratch("uninstall-fails");
        let key = key_of(&path);
        let home = scratch_home("uninstall-fails");
        let home2 = scratch_home("uninstall-fails-2");
        one_store(&path);
        let before = fs::read(&path).unwrap();
        let e = uninstall_locked::<PathBuf>(&path, &key, |_| Err("no home".to_owned())).unwrap_err();
        assert!(e.contains("no home"), "{e}");
        let e = uninstall_locked(&path, &key, |c| write_handback(home2.to_str().unwrap(), c).and_then(|_| Err::<PathBuf, _>("read back short".to_owned())))
            .unwrap_err();
        assert!(e.contains("read back short") && e.contains("kept"), "{e}");
        assert_clean(&e, &path);
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(key.exists());

        let dir = path.parent().unwrap().to_owned();
        let e = uninstall_locked(&path, &key, |c| {
            let dest = write_handback(home.to_str().unwrap(), c)?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
            verify_handback(&dest, c).map(|()| dest)
        })
        .unwrap_err();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(e.contains("its key are kept"), "{e}");
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(key.exists(), "the key stays while the store that needs it does");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&home2);
    }

    /// A plaintext store from before stores were sealed is handed back and
    /// removed the same way, with no key ever made for it.
    #[test]
    fn uninstall_hands_back_a_plaintext_store_too() {
        let path = scratch("uninstall-legacy");
        let key = key_of(&path);
        let home = scratch_home("uninstall-legacy");
        let mut old = Store::default();
        old.add("aws-prod", "DECOY-SECRET", OWNER, aws()).unwrap();
        fs::write(&path, old.to_json()).unwrap();
        let done = uninstall_locked(&path, &key, |c| write_handback(home.to_str().unwrap(), c)).unwrap();
        assert_eq!(done.labels, ["aws-prod"]);
        assert!(done.given.unwrap().starts_with(&home));
        assert!(!path.exists() && !key.exists());
        let _ = fs::remove_dir_all(path.parent().unwrap());
        let _ = fs::remove_dir_all(&home);
    }

    /// The hand-back must read back as exactly what was handed back.
    #[test]
    fn verify_handback_refuses_a_hand_back_that_does_not_read_back_whole() {
        let home = scratch_home("verify");
        let s = {
            let mut s = Store::default();
            s.add("aws-prod", "DECOY-SECRET", OWNER, aws()).unwrap();
            s.add("gh", "DECOY-SECRET-TWO", OWNER, github()).unwrap();
            s
        };
        let dest = write_handback(home.to_str().unwrap(), all(&s.credentials)).unwrap();
        verify_handback(&dest, all(&s.credentials)).unwrap();
        let file = dest.join("credentials.json");
        let short = Store { version: VERSION, credentials: s.credentials[..1].to_vec() };
        fs::write(&file, short.to_json()).unwrap();
        let e = verify_handback(&dest, all(&s.credentials)).unwrap_err();
        assert!(!e.contains("DECOY-SECRET"), "{e}");
        fs::write(&file, "DECOY-SECRET").unwrap();
        let e = verify_handback(&dest, all(&s.credentials)).unwrap_err();
        assert!(!e.contains("DECOY-SECRET"), "{e}");
        fs::remove_file(&file).unwrap();
        assert!(verify_handback(&dest, all(&s.credentials)).is_err(), "no file");
        let other_home = scratch_home("verify-2");
        let elsewhere = write_handback(other_home.to_str().unwrap(), all(&s.credentials)).unwrap();
        verify_handback(&elsewhere, all(&s.credentials)).unwrap();
        std::os::unix::fs::symlink(elsewhere.join("credentials.json"), &file).unwrap();
        assert!(verify_handback(&dest, all(&s.credentials)).is_err(), "a link is not followed");
        let linked = home.join("linked");
        std::os::unix::fs::symlink(&elsewhere, &linked).unwrap();
        assert!(verify_handback(&linked, all(&s.credentials)).is_err(), "nor a linked folder");
        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&other_home);
    }

    /// Uninstall's restoration round-trips a decoy credential's bytes exactly,
    /// including bytes JSON must escape, through the seal and back, so the
    /// write-then-read trip cannot quietly mangle anything.
    #[test]
    fn restore_all_gives_back_every_credential_byte_for_byte() {
        let tricky = "line one\nline two\twith a tab, \"quotes\", a backslash \\ and \u{00e9}\u{00f1}\u{00ee}\u{00e7}\u{00f8}d\u{00e9} text";
        let mut s = Store::default();
        s.add("aws-decoy", tricky, OWNER, aws()).unwrap();
        s.add("git-decoy", "token-with-no-surprises", OWNER, github()).unwrap();
        let path = scratch("restore-bytes");
        write_store_at(&path, &key_of(&path), &s).unwrap();
        let Found::Credentials(restored) = restore_all(&path, &key_of(&path)).unwrap() else { panic!("not opened") };
        assert_eq!(restored, s.credentials);
        assert_eq!(restored[0].secret.as_bytes(), tricky.as_bytes(), "byte for byte, not just structurally equal");
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// No store gives nothing, whatever the key: a key that cannot be used
    /// matters only to a sealed store.
    #[test]
    fn restore_all_of_a_missing_store_gives_nothing() {
        let path = scratch("restore-missing");
        assert!(matches!(restore_all(&path, &key_of(&path)).unwrap(), Found::Credentials(c) if c.is_empty()));
        fs::create_dir_all(key_of(&path).parent().unwrap()).unwrap();
        fs::write(key_of(&path), [7u8; 31]).unwrap();
        assert!(matches!(restore_all(&path, &key_of(&path)).unwrap(), Found::Credentials(c) if c.is_empty()));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn the_commands_usage_is_given_with_no_sub_command_or_an_unknown_one() {
        assert_eq!(run(&[]), Err(USAGE.to_owned()));
        assert_eq!(run(&["bogus".into()]), Err(USAGE.to_owned()));
        assert_eq!(run(&["add".into()]), Err(USAGE.to_owned()), "add needs a label");
        // LABEL and SECRET both as arguments is refused outright, since the
        // secret is read from standard input: two arguments must never be
        // silently taken as label and secret.
        assert_eq!(run(&["add".into(), "label".into(), "secret".into()]), Err(USAGE.to_owned()));
        assert_eq!(run(&["add".into(), "label".into()]), Err(USAGE.to_owned()), "add needs a scope");
        assert_eq!(run(&["add".into(), "label".into(), "--scope".into()]), Err(USAGE.to_owned()));
        assert_eq!(run(&["add".into(), "label".into(), "--other".into(), "{}".into()]), Err(USAGE.to_owned()));
        assert_eq!(run(&["remove".into()]), Err(USAGE.to_owned()), "remove needs a label");
    }

    /// A bad scope is refused before `sudo` is ever run, so this reaches
    /// no password prompt.
    #[test]
    fn add_refuses_a_bad_scope_before_asking_for_a_password() {
        let e = run(&["add".into(), "label".into(), "--scope".into(), r#"{"role":"DECOY-SECRET"}"#.into()]).unwrap_err();
        assert!(e.contains("names no provider"), "{e}");
        assert!(!e.contains("DECOY-SECRET"), "{e}");
    }

    #[test]
    fn parse_scope_takes_each_providers_shape_and_refuses_the_rest_in_fixed_words() {
        assert_eq!(parse_scope(r#"{"provider":"aws","role":"decoy-role","session_policy":null}"#).unwrap(), aws());
        assert_eq!(parse_scope(r#"{"provider":"aws","role":"decoy-role"}"#).unwrap(), aws());
        assert_eq!(parse_scope(r#"{"provider":"github","repositories":["acme/widgets"],"permissions":["contents:read"]}"#).unwrap(), github());
        assert!(matches!(parse_scope(r#"{"provider":"ssh","principals":["deploy"]}"#), Ok(Scope::Ssh(_))));
        for (text, says) in [
            ("DECOY-SECRET", "not valid JSON"),
            (r#"{"provider":"aws","role":"DECOY-SECRET""#, "not valid JSON"),
            (r#"{"role":"DECOY-SECRET"}"#, "names no provider"),
            (r#"["DECOY-SECRET"]"#, "names no provider"),
            (r#""DECOY-SECRET""#, "names no provider"),
            (r#"{"provider":5,"role":"DECOY-SECRET"}"#, "names no provider"),
            (r#"{"provider":"DECOY-SECRET"}"#, "not the shape"),
            (r#"{"provider":"aws","role":"r","DECOY-SECRET":1}"#, "not the shape"),
            (r#"{"provider":"aws","role":["DECOY-SECRET"]}"#, "not the shape"),
            (r#"{"provider":"ssh","principals":"DECOY-SECRET"}"#, "not the shape"),
        ] {
            let e = parse_scope(text).unwrap_err();
            assert!(e.contains(says), "{text}: {e}");
            assert!(!e.contains("DECOY-SECRET"), "{text}: {e}");
        }
    }

    #[test]
    fn the_owner_is_the_sudo_uid_and_never_absent_unreadable_or_root() {
        use std::env::VarError;
        assert_eq!(owner_from(Ok("501".into())), Ok(501));
        let e = owner_from(Err(VarError::NotPresent)).unwrap_err();
        assert!(e.contains("SUDO_UID"), "{e}");
        let e = owner_from(Ok("0".into())).unwrap_err();
        assert!(e.contains("root"), "{e}");
        for bad in [Err(VarError::NotUnicode("x".into())), Ok(String::new()), Ok("abc".into()), Ok("-1".into()), Ok("501 ".into()), Ok("4294967296".into())] {
            assert!(owner_from(bad.clone()).is_err(), "{bad:?}");
        }
    }

    fn just(c: &Credential) -> Contents<'_> {
        Contents::Credentials(std::slice::from_ref(c))
    }

    fn all(c: &[Credential]) -> Contents<'_> {
        Contents::Credentials(c)
    }

    fn scratch_home(name: &str) -> PathBuf {
        let home = std::env::temp_dir().join(format!("guard-broker-home-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        home
    }

    fn one_store(path: &Path) -> Store {
        let mut s = Store::default();
        s.add("aws-prod", "DECOY-SECRET", OWNER, aws()).unwrap();
        s.add("gh", "x", OWNER, github()).unwrap();
        write_store_at(path, &key_of(path), &s).unwrap();
        s
    }

    #[test]
    fn remove_hands_the_secret_back_then_takes_it_out_of_the_store() {
        let path = scratch("remove-hands-back");
        let home = scratch_home("remove-hands-back");
        let s = one_store(&path);
        let dest = remove_locked(&path, &key_of(&path), "aws-prod", |c| write_handback(home.to_str().unwrap(), just(c))).unwrap();
        assert!(dest.starts_with(&home), "{}", dest.display());
        assert_eq!(fs::metadata(&dest).unwrap().mode() & 0o777, 0o700);
        assert_eq!(fs::read_dir(&dest).unwrap().count(), 1, "one file");
        let file = dest.join("credentials.json");
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        let handed = parse(&fs::read_to_string(&file).unwrap()).unwrap().credentials;
        assert_eq!(handed, vec![s.credentials[0].clone()], "the one credential, its owner and scope included");
        let left = read_back(&path).credentials;
        assert_eq!(left.iter().map(|c| c.label.as_str()).collect::<Vec<_>>(), ["gh"]);
        let _ = fs::remove_dir_all(path.parent().unwrap());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn a_failed_hand_back_leaves_the_secret_in_the_store() {
        let path = scratch("remove-hand-back-fails");
        one_store(&path);
        let before = fs::read(&path).unwrap();
        let not_a_home = path.with_file_name("not-a-home");
        fs::write(&not_a_home, "a file, not a folder").unwrap();
        let e = remove_locked(&path, &key_of(&path), "aws-prod", |c| write_handback(not_a_home.to_str().unwrap(), just(c))).unwrap_err();
        assert!(!e.contains("DECOY-SECRET"), "{e}");
        assert_eq!(fs::read(&path).unwrap(), before, "the store is untouched");
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// The store cannot be written once the secret is handed back: it is
    /// then in both places, and the error says so.
    #[test]
    fn a_store_that_cannot_be_written_after_the_hand_back_still_holds_the_secret() {
        let path = scratch("remove-store-write-fails");
        let home = scratch_home("remove-store-write-fails");
        let dir = path.parent().unwrap().to_owned();
        one_store(&path);
        let before = fs::read(&path).unwrap();
        let e = remove_locked(&path, &key_of(&path), "aws-prod", |c| {
            let dest = write_handback(home.to_str().unwrap(), just(c));
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
            dest
        })
        .unwrap_err();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(e.contains("still in Guard's own store"), "{e}");
        assert!(!e.contains("DECOY-SECRET"), "{e}");
        assert_eq!(fs::read(&path).unwrap(), before, "the store is untouched");
        assert_eq!(fs::read_dir(&home).unwrap().count(), 1, "and the hand-back was written");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn remove_falls_back_to_the_sudo_account_or_to_none() {
        use std::env::VarError;
        assert_eq!(hand_back_uid(Ok("501".into())), Ok(Some(501)));
        assert_eq!(hand_back_uid(Err(VarError::NotPresent)), Ok(None));
        for bad in [Err(VarError::NotUnicode("x".into())), Ok("abc".into()), Ok("-1".into())] {
            let e = hand_back_uid(bad.clone()).unwrap_err();
            assert!(e.contains("SUDO_UID"), "{bad:?}: {e}");
        }
    }

    /// Stand-in accounts: each user ID given has a scratch home of its own,
    /// named for the test; any other has no account.
    fn accounts(name: &str, uids: &[u32]) -> Vec<(u32, PathBuf)> {
        uids.iter().map(|uid| (*uid, scratch_home(&format!("{name}-{uid}")))).collect()
    }

    fn find_in(homes: &[(u32, PathBuf)]) -> impl Fn(u32) -> Result<Account, String> + '_ {
        move |uid| {
            let found = homes.iter().find(|(u, _)| *u == uid);
            let person = |(u, h): &(u32, PathBuf)| Account::Person(Developer { uid: *u, gid: 20, home: h.to_str().unwrap().to_owned(), guid: Generated::Read(guid_for(*u)) });
            Ok(found.map_or(Account::Gone, person))
        }
    }

    /// The GeneratedUID a stand-in account with user ID `uid` has.
    fn guid_for(uid: u32) -> String {
        format!("0A1B2C3D-4E5F-4061-8728-{uid:012X}")
    }

    fn home_of(homes: &[(u32, PathBuf)], uid: u32) -> PathBuf {
        homes.iter().find(|(u, _)| *u == uid).unwrap().1.clone()
    }

    /// A write as the account, standing in for the privilege drop.
    fn write_as(dev: &Developer, contents: Contents<'_>) -> Result<PathBuf, String> {
        write_handback(&dev.home, contents)
    }

    /// The one folder a hand-back of one credential writes.
    fn one(given: Result<Vec<Given>, String>) -> Result<Given, String> {
        given?.pop().ok_or_else(|| "nothing was handed back".to_owned())
    }

    fn entries(dir: &Path) -> usize {
        fs::read_dir(dir).unwrap().count()
    }

    fn cleanup(path: &Path, homes: &[(u32, PathBuf)]) {
        let _ = fs::remove_dir_all(path.parent().unwrap());
        for (_, h) in homes {
            let _ = fs::remove_dir_all(h);
        }
    }

    /// Each credential goes back to the account that added it,
    /// whoever runs `remove` or uninstall, and nothing of it to the
    /// account that ran them.
    #[test]
    fn remove_and_uninstall_hand_each_credential_back_to_its_recorded_owner() {
        let runner = OWNER + 1;
        let homes = accounts("owner-remove", &[OWNER, runner]);
        let find = find_in(&homes);
        let hands = Hands { find: &find, write: &write_as, verify: &verify_handback };
        let path = scratch("owner-remove");
        let s = one_store(&path);
        let given = remove_locked(&path, &key_of(&path), "aws-prod", |c| one(hand_back(just(c), Some(runner), &hands, ""))).unwrap();
        assert_eq!((given.uid, given.labels.as_slice(), given.said.len()), (OWNER, &["aws-prod".to_owned()][..], 0));
        assert!(given.dest.starts_with(home_of(&homes, OWNER)), "{given:?}");
        assert_eq!(parse(&fs::read_to_string(given.dest.join("credentials.json")).unwrap()).unwrap().credentials, s.credentials[..1]);
        assert_eq!(entries(&home_of(&homes, runner)), 0, "nothing for whoever ran it");
        cleanup(&path, &homes);

        let other = OWNER + 2;
        let homes = accounts("owner-uninstall", &[OWNER, runner, other]);
        let find = find_in(&homes);
        let hands = Hands { find: &find, write: &write_as, verify: &verify_handback };
        let path = scratch("owner-uninstall");
        let mut s = Store::default();
        s.add("aws-prod", "DECOY-SECRET", OWNER, aws()).unwrap();
        s.add("gh", "DECOY-SECRET-TWO", other, github()).unwrap();
        write_store_at(&path, &key_of(&path), &s).unwrap();
        let done = uninstall_locked(&path, &key_of(&path), |c| hand_back(c, Some(runner), &hands, "")).unwrap();
        let given = done.given.unwrap();
        assert_eq!(done.labels, ["aws-prod", "gh"]);
        assert_eq!(given.iter().map(|g| (g.uid, g.labels.join(","))).collect::<Vec<_>>(), [(OWNER, "aws-prod".to_owned()), (other, "gh".to_owned())]);
        for (g, c) in given.iter().zip(&s.credentials) {
            assert!(g.dest.starts_with(home_of(&homes, g.uid)), "{g:?}");
            assert_eq!(parse(&fs::read_to_string(g.dest.join("credentials.json")).unwrap()).unwrap().credentials, std::slice::from_ref(c));
        }
        assert_eq!(entries(&home_of(&homes, runner)), 0, "nothing for the account uninstall was run for");
        assert!(!path.exists());
        cleanup(&path, &homes);
    }

    /// A credential from before owners were recorded goes where it
    /// always did, to the account the command was run for, and that is
    /// said.
    #[test]
    fn a_credential_with_no_owner_falls_back_to_the_account_run_for_and_says_so() {
        let runner = OWNER + 1;
        let homes = accounts("no-owner", &[runner]);
        let find = find_in(&homes);
        let hands = Hands { find: &find, write: &write_as, verify: &verify_handback };
        let path = scratch("no-owner");
        let old = Credential { label: "old".into(), secret: "DECOY-SECRET".into(), owner_uid: None, owner_guid: None, move_in: None };
        write_store_at(&path, &key_of(&path), &Store { version: VERSION, credentials: vec![old] }).unwrap();
        let given = remove_locked(&path, &key_of(&path), "old", |c| one(hand_back(just(c), Some(runner), &hands, ""))).unwrap();
        assert_eq!(given.uid, runner);
        assert!(given.dest.starts_with(home_of(&homes, runner)));
        let [said] = given.said.as_slice() else { panic!("{given:?}") };
        assert!(said.contains("old records no owner") && said.contains(&format!("user ID {runner}")), "{said}");
        assert!(!said.contains("DECOY-SECRET"), "{said}");
        cleanup(&path, &homes);
    }

    /// A credential whose owner's account is gone goes to the
    /// account the command was run for instead, and that is said.
    #[test]
    fn a_credential_whose_owners_account_is_gone_falls_back_and_says_so() {
        let runner = OWNER + 1;
        let homes = accounts("owner-gone", &[runner]);
        let find = find_in(&homes);
        let hands = Hands { find: &find, write: &write_as, verify: &verify_handback };
        let path = scratch("owner-gone");
        one_store(&path);
        let done = uninstall_locked(&path, &key_of(&path), |c| hand_back(c, Some(runner), &hands, "")).unwrap();
        let [g] = done.given.unwrap().try_into().unwrap();
        assert_eq!((g.uid, g.labels.join(",")), (runner, "aws-prod,gh".to_owned()));
        assert_eq!(g.said.len(), 2, "{g:?}");
        for (said, label) in g.said.iter().zip(["aws-prod", "gh"]) {
            assert!(said.starts_with(label) && said.contains(&format!("user ID {OWNER}, no longer has an account")), "{said}");
            assert!(said.contains(&format!("user ID {runner} instead")), "{said}");
        }
        cleanup(&path, &homes);
    }

    /// With no account to fall back to, or root's, a credential that
    /// needs one is refused, the store kept whole and nothing written,
    /// least of all into root's own home; the refusal says how to recover.
    #[test]
    fn nothing_is_ever_handed_back_into_roots_home() {
        let homes = accounts("roots-home", &[0, OWNER]);
        let find = find_in(&homes);
        let writes = std::cell::Cell::new(0);
        let write = |dev: &Developer, c: Contents<'_>| {
            writes.set(writes.get() + 1);
            write_as(dev, c)
        };
        let hands = Hands { find: &find, write: &write, verify: &verify_handback };
        let path = scratch("roots-home");
        let key = key_of(&path);
        let mut s = Store::default();
        s.add("aws-prod", "DECOY-SECRET", OWNER, aws()).unwrap();
        s.add("gone", "DECOY-SECRET-TWO", OWNER + 5, github()).unwrap();
        s.credentials.push(Credential { label: "old".into(), secret: "DECOY-SECRET-THREE".into(), owner_uid: None, owner_guid: None, move_in: None });
        write_store_at(&path, &key, &s).unwrap();
        let before = fs::read(&path).unwrap();
        for fallback in [None, Some(0)] {
            let e = uninstall_locked(&path, &key, |c| hand_back(c, fallback, &hands, UNINSTALL_RERUN)).unwrap_err();
            assert!(e.contains("root's own home") && e.contains(UNINSTALL_RERUN) && e.contains("kept"), "{e}");
            assert_clean(&e, &path);
            for label in ["gone", "old"] {
                let e = remove_locked(&path, &key, label, |c| one(hand_back(just(c), fallback, &hands, REMOVE_RERUN))).unwrap_err();
                assert!(e.contains("root's own home") && e.contains(REMOVE_RERUN) && e.contains("still in Guard's own store"), "{e}");
                assert_clean(&e, &path);
            }
            assert_eq!(fs::read(&path).unwrap(), before, "the store is kept whole");
            assert!(key.exists());
        }
        assert_eq!(writes.get(), 0, "nothing was written anywhere");
        assert_eq!(entries(&home_of(&homes, 0)), 0, "least of all in root's home");
        cleanup(&path, &homes);
    }

    /// A sealed store whose key is missing
    /// never blocks uninstall, and goes to no account, the one uninstall was
    /// run for included. It is kept, as it was, alone, in a fresh folder of
    /// root's beside the key's, which is said; then the store and the key's
    /// folder are removed.
    #[test]
    fn uninstall_keeps_a_sealed_store_whose_key_is_gone_for_root_alone() {
        let runner = OWNER + 1;
        for fallback in [Some(runner), Some(OWNER), None, Some(0)] {
            let homes = accounts("key-missing", &[OWNER, runner]);
            let find = find_in(&homes);
            let hands = Hands { find: &find, write: &write_as, verify: &verify_handback };
            let path = scratch("key-missing");
            let key = key_of(&path);
            one_store(&path);
            let sealed = fs::read(&path).unwrap();
            fs::remove_file(&key).unwrap();
            let done = uninstall_locked(&path, &key, |c| hand_back(c, fallback, &hands, UNINSTALL_RERUN)).unwrap();
            let Some(Unopened::KeyMissing { why, kept }) = &done.unopened else { panic!("{:?}", done.unopened) };
            assert!(why.contains("is missing"), "{why}");
            assert!(done.labels.is_empty() && done.given.is_none() && done.key_left.is_none(), "{done:?}");
            for (uid, home) in &homes {
                assert_eq!(entries(home), 0, "{fallback:?}: nothing for user ID {uid}");
            }
            assert_eq!(kept_in(key.parent().unwrap().parent().unwrap()), std::slice::from_ref(kept));
            assert_eq!(fs::metadata(kept).unwrap().mode() & 0o777, 0o700);
            assert_eq!(entries(kept), 1, "the store alone");
            let file = kept.join("broker-store.sealed");
            assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
            assert_eq!(fs::read(&file).unwrap(), sealed, "as it was");
            assert!(!path.exists() && !key.exists() && !key.parent().unwrap().exists());
            let said = said_of(&done);
            assert!(said.iter().any(|l| l.contains("goes to no account") && l.contains(&kept.display().to_string()) && l.contains("only root")), "{said:?}");
            assert!(!said.iter().any(|l| l.contains("move each file") || l.contains("written to")), "{said:?}");
            cleanup(&path, &homes);
        }
    }

    /// Only a key that is not there at all is lost. One that
    /// is there but refused, for its mode or an access control list,
    /// unreadable or the wrong length may be all that opens the store, so
    /// uninstall stops before removing anything, and says how to put the
    /// key right where a command does.
    #[test]
    fn uninstall_never_deletes_a_key_that_is_there_but_cannot_be_used() {
        let runner = OWNER + 1;
        let cases = [
            ("key-mode-000", 0o000, None, false, None),
            ("key-mode-644", 0o644, None, false, Some("sudo chmod 600")),
            ("key-mode-400", 0o400, None, false, Some("sudo chmod 600")),
            ("key-acl", 0o600, None, true, Some("sudo chmod -N")),
            ("key-short", 0o600, Some([7u8; 31].to_vec()), false, None),
        ];
        for (name, mode, bytes, acl, fix) in cases {
            if mode == 0 && unsafe { libc::geteuid() } == 0 {
                continue;
            }
            let homes = accounts(name, &[runner]);
            let find = find_in(&homes);
            let hands = Hands { find: &find, write: &write_as, verify: &verify_handback };
            let path = scratch(name);
            let key = key_of(&path);
            one_store(&path);
            if let Some(b) = &bytes {
                fs::write(&key, b).unwrap();
            }
            if acl && !std::process::Command::new("/bin/chmod").args(["+a", "everyone allow read"]).arg(&key).status().is_ok_and(|s| s.success()) {
                eprintln!("skipped {name}: this host's chmod could not grant an access control list");
                cleanup(&path, &homes);
                continue;
            }
            let (store_before, key_before) = (fs::read(&path).unwrap(), fs::read(&key).unwrap());
            fs::set_permissions(&key, fs::Permissions::from_mode(mode)).unwrap();
            let e = uninstall_locked(&path, &key, |c| hand_back(c, Some(runner), &hands, UNINSTALL_RERUN)).unwrap_err();
            fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(e.contains("cannot be used") && e.contains("removes nothing") && e.contains("kept"), "{name}: {e}");
            assert!(fix.is_none_or(|fix| e.contains(&format!("`{fix} {}`", key.display()))), "{name}: {e}");
            assert_clean(&e, &path);
            assert_eq!(fs::read(&path).unwrap(), store_before, "{name}: the store is untouched");
            assert_eq!(fs::read(&key).unwrap(), key_before, "{name}: the key is kept");
            assert_eq!(entries(&home_of(&homes, runner)), 0, "{name}: nothing was handed back");
            cleanup(&path, &homes);
        }
    }

    /// A store its key cannot open, sealed with another key, damaged
    /// since, or in a form this Guard refuses, names no owner that can be
    /// trusted, so none of it goes to any account, not even to one named to
    /// have it. Uninstall is not blocked and loses nothing: the store and
    /// its key are kept, as they were, in a fresh folder of root's alone
    /// beside the key's own, which is said; then both leave Guard.
    #[test]
    fn uninstall_hands_no_account_a_store_its_key_cannot_open_and_keeps_it_roots_alone() {
        let (runner, other) = (OWNER + 1, OWNER + 2);
        for name in ["key-replaced", "store-damaged", "version-refused"] {
            let homes = accounts(name, &[OWNER, runner, other]);
            let find = find_in(&homes);
            let hands = Hands { find: &find, write: &write_as, verify: &verify_handback };
            let path = scratch(name);
            let key = key_of(&path);
            let mut s = Store::default();
            s.add("aws-prod", "DECOY-SECRET", OWNER, aws()).unwrap();
            s.add("gh", "DECOY-SECRET-TWO", other, github()).unwrap();
            write_store_at(&path, &key, &s).unwrap();
            match name {
                "key-replaced" => fs::write(&key, [0x42u8; 32]).unwrap(),
                "store-damaged" => {
                    let mut damaged = fs::read(&path).unwrap();
                    let last = damaged.len() - 1;
                    damaged[last] ^= 1;
                    fs::write(&path, damaged).unwrap();
                }
                _ => {
                    let k = StoreKey::from_bytes(&fs::read(&key).unwrap()).unwrap();
                    let json = s.to_json();
                    assert!(json.starts_with(&format!(r#"{{"version":{VERSION},"#)), "{json}");
                    fs::write(&path, seal(&json.replacen(&format!(r#""version":{VERSION}"#), r#""version":999"#, 1), &k).unwrap()).unwrap();
                }
            }
            let (sealed, key_bytes) = (fs::read(&path).unwrap(), fs::read(&key).unwrap());
            let done = uninstall_locked(&path, &key, |c| hand_back(c, Some(runner), &hands, UNINSTALL_RERUN)).unwrap();
            assert!(done.labels.is_empty() && done.given.is_none() && done.key_left.is_none(), "{name}: {done:?}");
            for (uid, home) in &homes {
                assert_eq!(entries(home), 0, "{name}: nothing for user ID {uid}");
            }
            let kept = kept_in(key.parent().unwrap().parent().unwrap());
            let [kept] = kept.as_slice() else { panic!("{name}: {kept:?}") };
            assert_eq!(fs::metadata(kept).unwrap().mode() & 0o777, 0o700, "{name}");
            assert_eq!(entries(kept), 2, "{name}: the store and its key");
            for (file, bytes) in [("broker-store.sealed", &sealed), ("broker-key", &key_bytes)] {
                assert_eq!(fs::metadata(kept.join(file)).unwrap().mode() & 0o777, 0o600, "{name}: {file}");
                assert_eq!(&fs::read(kept.join(file)).unwrap(), bytes, "{name}: {file} as it was");
            }
            assert!(!path.exists() && !key.exists() && !key.parent().unwrap().exists(), "{name}");
            let said = said_of(&done);
            assert!(said.iter().any(|l| l.contains("no account") && l.contains(&kept.display().to_string())), "{name}: {said:?}");
            assert!(!said.iter().any(|l| l.contains("move each file")), "{name}: {said:?}");
            for line in &said {
                assert_clean(line, &path);
            }
            let _ = fs::remove_dir_all(kept);
            cleanup(&path, &homes);
        }
    }

    /// The folders kept for root in `beside`.
    fn kept_in(beside: &Path) -> Vec<PathBuf> {
        let mut kept: Vec<PathBuf> = fs::read_dir(beside)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().unwrap().to_str().unwrap().starts_with("guard-broker-kept-"))
            .collect();
        kept.sort();
        kept
    }

    /// Where uninstall stops once the copy for root is made,
    /// here with the store unremovable, the copy is removed again and the
    /// error names it, whether the key opens nothing or is missing; the
    /// store, and its key where there is one, are left as they were.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_copy_kept_for_root_is_removed_and_named_when_uninstall_then_stops() {
        use std::os::unix::ffi::OsStrExt;
        for (name, key_there) in [("kept-then-stops-wrong-key", true), ("kept-then-stops-no-key", false)] {
            let path = scratch(name);
            let key = key_of(&path);
            one_store(&path);
            match key_there {
                true => fs::write(&key, [0x42u8; 32]).unwrap(),
                false => fs::remove_file(&key).unwrap(),
            }
            let before = (fs::read(&path).unwrap(), fs::read(&key).ok());
            let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
            // SAFETY: `c` is a C string for the call's length.
            assert_eq!(unsafe { libc::chflags(c.as_ptr(), libc::UF_IMMUTABLE) }, 0);
            let e = uninstall_locked::<PathBuf>(&path, &key, |_| panic!("nothing is handed back")).unwrap_err();
            // SAFETY: as above.
            unsafe { libc::chflags(c.as_ptr(), 0) };
            assert!(e.contains("could not be removed") && e.contains("the copy made in") && e.contains("is removed"), "{name}: {e}");
            assert_eq!(kept_in(path.parent().unwrap()), Vec::<PathBuf>::new(), "{name}: {e}");
            assert_eq!((fs::read(&path).unwrap(), fs::read(&key).ok()), before, "{name}");
            assert_eq!(before.1.is_some(), key_there, "{name}: the key is as it was");
            let _ = fs::remove_dir_all(path.parent().unwrap());
        }
    }

    /// Where something is at the store's name once the store is
    /// removed, uninstall stops, and a copy made for root, now all that is
    /// left of the store, is kept and named, never removed.
    #[test]
    fn a_copy_for_root_is_kept_where_something_takes_the_removed_stores_place() {
        let dir = scratch_home("still-there");
        let path = dir.join("broker-store.json");
        let kept = dir.join("guard-broker-kept-1-2-3");
        fs::create_dir(&kept).unwrap();
        fs::write(kept.join(STORE_FILE), "GUARDBRK").unwrap();
        let unopened = Unopened::KeyOpensNothing { why: "the broker store was sealed with another key".into(), kept: kept.clone() };
        assert_eq!(still_gone(&path, Some(&unopened), &[]), Ok(()), "nothing there");
        fs::write(&path, "another file").unwrap();
        let e = still_gone(&path, Some(&unopened), &[]).unwrap_err();
        assert!(e.contains("is still there") && e.contains(&format!("the copy made in {} is kept too", kept.display())), "{e}");
        assert!(kept.join(STORE_FILE).exists(), "the copy is kept");
        let e = still_gone(&path, None, &[]).unwrap_err();
        assert!(e.contains("is still there") && !e.contains("copy") && !e.contains("handed back"), "{e}");
        let _ = fs::remove_dir_all(&dir);
        // Only the store's failed removal discards the copy; after it, the
        // check above, which never does, is made as it is.
        let body = code_of(include_str!("broker.rs"), "fn uninstall_locked<");
        let undone: Vec<&&str> = body.iter().filter(|l| l.contains("undo(")).collect();
        assert_eq!(undone, [&"remove_if_there(fs::remove_file(path)).map_err(|e| undo(kept(e)))?;"]);
        let checked = ["still_gone(path, unopened.as_ref(), &given.as_ref().map(Written::folders).unwrap_or_default())?;"];
        assert_eq!(body.iter().filter(|l| l.contains("still_gone(")).copied().collect::<Vec<_>>(), checked);
    }

    /// Where something takes the store's name once a hand-back has
    /// emptied and removed it, uninstall stops and names every folder it
    /// already wrote; where the store was kept for root instead, the copy.
    #[test]
    fn a_stop_after_a_hand_back_names_the_folders_already_written() {
        let dir = scratch_home("still-there-given");
        let path = dir.join("broker-store.json");
        fs::write(&path, "another file").unwrap();
        let (first, second) = (Path::new("/Users/dev/Guard-handback-1"), Path::new("/Users/other/Guard-handback-2"));
        let e = still_gone(&path, None, &[first, second]).unwrap_err();
        let held = "what the removed store held was already handed back, in /Users/dev/Guard-handback-1, /Users/other/Guard-handback-2";
        assert_eq!(e, format!("the broker store {} is still there, so it and its key are kept; {held}", path.display()));
        let missing = Unopened::KeyMissing { why: "its key is missing".into(), kept: dir.join("guard-broker-kept-1-2-3") };
        let e = still_gone(&path, Some(&missing), &[]).unwrap_err();
        assert!(e.ends_with(&format!("the copy made in {} is kept too, as all that is left of the store", missing.kept().display())), "{e}");
        let given = |dest: &Path| Given { dest: dest.to_owned(), file: "credentials.json", uid: OWNER, labels: Vec::new(), said: Vec::new() };
        assert_eq!(vec![given(first), given(second)].folders(), [first, second]);
        assert_eq!(first.to_path_buf().folders(), [first]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A copy for root that does not read back whole is removed
    /// and named; a name already taken, a folder or a link, is passed over
    /// for a fresh one and left alone; and every name drawn, where uninstall
    /// keeps it, is one the store gate keeps.
    #[test]
    fn a_copy_for_root_reads_back_whole_or_is_removed_and_takes_a_fresh_name() {
        let beside = scratch_home("kept-named");
        let key = StoreKey::from_bytes(&[0x42; 32]).unwrap();
        let sealed = b"GUARDBRK, a stand-in for a sealed store";
        let short = |_: &Path| Ok(b"GUARDBRK".to_vec());
        let e = keep_for_root_named(&beside, sealed, Some(&key), || Ok("guard-broker-kept-short".into()), short).unwrap_err();
        assert!(e.contains("does not hold everything kept") && e.contains(&format!("the copy made in {} is removed", beside.join("guard-broker-kept-short").display())), "{e}");
        assert_eq!(entries(&beside), 0, "{e}");
        let taken = beside.join("taken-folder");
        fs::create_dir(&taken).unwrap();
        std::os::unix::fs::symlink(&taken, beside.join("taken-link")).unwrap();
        let mut names = ["taken-folder", "taken-link", "guard-broker-kept-fresh"].into_iter();
        let dir = keep_for_root_named(&beside, sealed, Some(&key), || Ok(names.next().unwrap().to_owned()), super::read_back).unwrap();
        assert_eq!(dir, beside.join("guard-broker-kept-fresh"));
        assert_eq!((fs::read(dir.join(STORE_FILE)).unwrap(), fs::read(dir.join(KEY_FILE)).unwrap()), (sealed.to_vec(), vec![0x42; 32]));
        assert_eq!(entries(&taken), 0, "the folder taken first is left as it was");
        let alone = keep_for_root_named(&beside, sealed, None, || Ok("guard-broker-kept-alone".into()), super::read_back).unwrap();
        assert_eq!((entries(&alone), fs::read(alone.join(STORE_FILE)).unwrap()), (1, sealed.to_vec()), "with no key, the store alone");
        let e = keep_for_root_named(&beside, sealed, Some(&key), || Ok("taken-folder".into()), super::read_back).unwrap_err();
        assert!(e.contains("already taken"), "{e}");
        let at = Path::new(control::paths::BROKER_KEY).parent().and_then(Path::parent).unwrap();
        let (one, two) = (fresh_kept_name().unwrap(), fresh_kept_name().unwrap());
        assert_ne!(one, two, "each name drawn is new");
        for file in [STORE_FILE, KEY_FILE] {
            let kept = at.join(&one).join(file);
            assert!(policy::tamper::store_gated(policy::tamper::Act::Read, &[kept.to_str().unwrap()]), "{}", kept.display());
        }
        let _ = fs::remove_dir_all(&beside);
    }

    /// An owner already recorded that the hand-back refuses, an
    /// account below the person floor here, never blocks `remove` or
    /// uninstall: its credential goes to the account named instead, and
    /// that is said. With none named, it is kept.
    #[test]
    fn a_credential_whose_owner_is_refused_falls_back_and_says_so() {
        let (runner, hidden) = (OWNER + 1, 499);
        let homes = accounts("owner-refused", &[runner]);
        let stand_in = find_in(&homes);
        let find = |uid: u32| if uid == hidden { account(uid) } else { stand_in(uid) };
        let hands = Hands { find: &find, write: &write_as, verify: &verify_handback };
        let path = scratch("owner-refused");
        let key = key_of(&path);
        let mut s = Store::default();
        s.add("aws-prod", "DECOY-SECRET", hidden, aws()).unwrap();
        s.add("gh", "DECOY-SECRET-TWO", hidden, github()).unwrap();
        write_store_at(&path, &key, &s).unwrap();
        let e = remove_locked(&path, &key, "gh", |c| one(hand_back(just(c), None, &hands, REMOVE_RERUN))).unwrap_err();
        assert!(e.contains(REMOVE_RERUN) && e.contains("still in Guard's own store"), "{e}");
        let given = remove_locked(&path, &key, "gh", |c| one(hand_back(just(c), Some(runner), &hands, REMOVE_RERUN))).unwrap();
        assert_eq!(given.uid, runner);
        let [said] = given.said.as_slice() else { panic!("{given:?}") };
        assert!(said.contains(&format!("user ID {hidden}")) && said.contains(&format!("user ID {runner} instead")), "{said}");
        let done = uninstall_locked(&path, &key, |c| hand_back(c, Some(runner), &hands, UNINSTALL_RERUN)).unwrap();
        let [g] = done.given.unwrap().try_into().unwrap();
        assert_eq!((g.uid, g.labels.join(",")), (runner, "aws-prod".to_owned()));
        assert!(g.said[0].contains(&format!("user ID {runner} instead")), "{g:?}");
        assert!(!path.exists() && !key.exists());
        cleanup(&path, &homes);
    }

    /// A hand-back to several accounts that fails partway keeps the store
    /// and says which folders were already written.
    #[test]
    fn a_hand_back_that_fails_partway_names_what_was_already_written() {
        let other = OWNER + 2;
        let homes = accounts("partway", &[OWNER, other]);
        let find = find_in(&homes);
        let write = |dev: &Developer, c: Contents<'_>| if dev.uid == other { Err("no room".to_owned()) } else { write_as(dev, c) };
        let hands = Hands { find: &find, write: &write, verify: &verify_handback };
        let path = scratch("partway");
        let mut s = Store::default();
        s.add("aws-prod", "DECOY-SECRET", OWNER, aws()).unwrap();
        s.add("gh", "DECOY-SECRET-TWO", other, github()).unwrap();
        write_store_at(&path, &key_of(&path), &s).unwrap();
        let before = fs::read(&path).unwrap();
        let e = uninstall_locked(&path, &key_of(&path), |c| hand_back(c, None, &hands, "")).unwrap_err();
        let written = fs::read_dir(home_of(&homes, OWNER)).unwrap().next().unwrap().unwrap().path();
        assert!(e.contains("no room") && e.contains(&format!("already written: {}", written.display())) && e.contains("kept"), "{e}");
        assert_clean(&e, &path);
        assert_eq!(fs::read(&path).unwrap(), before);
        cleanup(&path, &homes);
    }

    #[test]
    fn add_locked_records_the_owner_and_scope_and_refuses_a_second_for_one_provider() {
        let path = scratch("add-owner");
        let key = key_of(&path);
        add_locked(&path, &key, "aws-prod", "DECOY-SECRET-ONE", OWNER, aws()).unwrap();
        let other_role = Scope::Aws(AwsScope { role: "another-role".into(), session_policy: None });
        let e = add_locked(&path, &key, "aws-other", "DECOY-SECRET-TWO", OWNER, other_role).unwrap_err();
        assert!(e.contains("aws-prod"), "{e}");
        assert!(!e.contains("DECOY-SECRET"), "{e}");
        let s = read_back(&path);
        assert_eq!(s.credentials.len(), 1);
        assert_eq!(s.credentials[0].secret, "DECOY-SECRET-ONE");
        assert_eq!(s.credentials[0].move_in_for(OWNER), Some(&aws()));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn read_secret_takes_one_line_capped_and_refuses_a_nul() {
        assert_eq!(read_secret(&b"hunter2\n"[..], 100).unwrap(), "hunter2");
        // Standard input closed right after, with no trailing newline at
        // all: the last line is still taken whole.
        assert_eq!(read_secret(&b"hunter2"[..], 100).unwrap(), "hunter2");
        // Only the first line is ever taken.
        assert_eq!(read_secret(&b"first\nsecond\n"[..], 100).unwrap(), "first");
        let e = read_secret(&b"abcdef\n"[..], 3).unwrap_err();
        assert!(e.contains("longer than 3"), "{e}");
        let e = read_secret(&b"ab\0cd\n"[..], 100).unwrap_err();
        assert!(e.contains("NUL"), "{e}");
        assert!(read_secret(&b""[..], 100).is_err());
    }

    /// A CRLF paste or file leaves a `\r` on the end of what was read once the
    /// `\n` itself is gone, `"hunter2\r\n"` becoming the stored secret
    /// `"hunter2\r"` unless something accounts for it. `read_secret` ends its
    /// line on the `\r` itself, directly, never even reaching the trailing
    /// `\n`; `read_secret_to_eof` still relies on [`strip_trailing_cr`] for
    /// the same result, since nothing there ends a line at all. An
    /// internal `\r`, not at the very end, is left exactly as it was.
    #[test]
    fn a_trailing_carriage_return_left_by_a_crlf_paste_is_stripped_not_kept() {
        assert_eq!(read_secret(&b"hunter2\r\n"[..], 100).unwrap(), "hunter2");
        assert_eq!(read_secret_to_eof(&b"hunter2\r\n"[..], 100).unwrap(), "hunter2");
        assert_eq!(read_secret_to_eof(&b"line one\r\nline two"[..], 100).unwrap(), "line one\r\nline two");
    }

    /// With `ICRNL` off at a real terminal, Return sends a bare `\r`, never
    /// translated to `\n` first; `read_secret` must end a line on that `\r`
    /// directly, the same way it already does `\n`, or a secret typed this way
    /// would hang forever with echo already turned off and no way to tell
    /// why. `read_secret` is checked directly, on a bare byte slice
    /// with no accompanying `\n` at all, rather than through a pty:
    /// `NoEcho::on` itself forces `ICRNL` back on, so this exact shape cannot
    /// reach a real terminal's own read in the first place; this proves
    /// `read_secret`'s own fallback for it regardless.
    #[test]
    fn a_bare_carriage_return_ends_the_line_the_same_way_a_newline_does() {
        assert_eq!(read_secret(&b"hunter2\r"[..], 100).unwrap(), "hunter2");
        assert_eq!(read_secret(&b"first\rsecond\r"[..], 100).unwrap(), "first", "only the first line, same as for \\n");
    }

    /// `add_cmd`'s own documented way to enter a secret spanning more
    /// than one line: a real, SSH-key-shaped decoy, read whole, byte for byte,
    /// with only the one trailing newline trimmed; a secret longer than the
    /// cap, or one carrying a NUL byte, refused outright rather than truncated.
    #[test]
    fn read_secret_to_eof_takes_a_real_multi_line_secret_byte_for_byte() {
        let decoy = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXkAAAAA\nMORE-DECOY-LINES-HERE==\n-----END OPENSSH PRIVATE KEY-----";
        let with_newline = format!("{decoy}\n");
        assert_eq!(read_secret_to_eof(with_newline.as_bytes(), MAX_SECRET_BYTES).unwrap(), decoy, "every line and character kept, only the one trailing newline trimmed");
        // No trailing newline at all: still taken whole.
        assert_eq!(read_secret_to_eof(decoy.as_bytes(), MAX_SECRET_BYTES).unwrap(), decoy);
        let e = read_secret_to_eof(&b"x".repeat(MAX_SECRET_BYTES + 1)[..], MAX_SECRET_BYTES).unwrap_err();
        assert!(e.contains("longer than"), "{e}");
        let e = read_secret_to_eof(&b"ab\0cd"[..], MAX_SECRET_BYTES).unwrap_err();
        assert!(e.contains("NUL"), "{e}");
        assert!(read_secret_to_eof(&b""[..], MAX_SECRET_BYTES).is_err());
    }

    /// Held for the whole of every test that opens a pty or turns echo off:
    /// [`NoEcho`] keeps its state in statics and in the signal table, which
    /// the whole process shares, so two such tests at once would race.
    static PTY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn pty_lock() -> std::sync::MutexGuard<'static, ()> {
        PTY_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Every test that opens a pty, turns echo off or reads a secret
    /// at a terminal holds [`PTY_LOCK`] from its first line to its end.
    #[test]
    fn every_terminal_test_holds_the_pty_lock_throughout() {
        let tests = include_str!("broker.rs").split("\n#[cfg(test)]\nmod tests {").nth(1).unwrap();
        let mut held = Vec::new();
        for chunk in tests.split("\n    #[test]\n").skip(1) {
            let start = chunk.find("fn ").unwrap();
            let end = chunk[start..].find("\n    }\n").map_or(chunk.len(), |e| start + e);
            let body = without_strings(&chunk[start..end]);
            let lines: Vec<&str> = body.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("//")).collect();
            if ["open_pty()", "NoEcho::on(", "read_secret_for_add("].iter().any(|t| body.contains(t)) {
                assert_eq!(lines.get(1), Some(&"let _pty = pty_lock();"), "{}", lines[0]);
                held.push(lines[0].to_owned());
            }
        }
        assert_eq!(held.len(), 15, "{held:#?}");
        let held = pty_lock();
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let _pty = pty_lock();
            tx.send(()).unwrap();
        });
        assert!(rx.recv_timeout(std::time::Duration::from_millis(200)).is_err(), "a second test took the lock while it was held");
        drop(held);
        assert!(rx.recv_timeout(std::time::Duration::from_secs(10)).is_ok(), "the lock, once let go, is taken");
        waiter.join().unwrap();
    }

    /// A real pseudo-terminal pair, master and slave, with no
    /// controlling terminal and no human at either end: the same kernel
    /// feature a real terminal emulator and `script` both sit on. Used
    /// below so this file's own tty-detection and echo-suppression code
    /// can be proven against an ACTUAL terminal, not only
    /// reasoned about, with no VM and no human needed to get one.
    fn open_pty() -> (libc::c_int, libc::c_int) {
        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        // SAFETY: all five arguments are either a valid, local `c_int`
        // or null, which openpty accepts for the name, termios and
        // winsize it is not being asked to report.
        let rc = unsafe { libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
        assert_eq!(rc, 0, "a real pty could not be opened on this host: {}", std::io::Error::last_os_error());
        (master, slave)
    }

    fn termios_of(fd: libc::c_int) -> libc::termios {
        let mut term: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `term` is local and writable for its own size; `fd` is
        // the caller's own, already open descriptor.
        assert_eq!(unsafe { libc::tcgetattr(fd, &mut term) }, 0);
        term
    }

    fn write_raw(fd: libc::c_int, bytes: &[u8]) {
        // SAFETY: `bytes` is valid and exactly this long.
        let n = unsafe { libc::write(fd, bytes.as_ptr() as *const libc::c_void, bytes.len()) };
        assert_eq!(n, bytes.len() as isize, "{}", std::io::Error::last_os_error());
    }

    /// `fd`'s own blocking flag, off: a nonblocking read either returns a
    /// byte at once or, with nothing waiting, `None`, rather than
    /// hanging the test forever.
    fn set_nonblocking(fd: libc::c_int) {
        // SAFETY: a plain, already-open descriptor; F_GETFL/F_SETFL only
        // ever read and write the flag word itself.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    fn read_nonblocking(fd: libc::c_int) -> Option<u8> {
        let mut buf = [0u8; 1];
        // SAFETY: `buf` is writable for exactly the length given.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, 1) };
        (n == 1).then_some(buf[0])
    }

    /// [`is_tty`] correctly tells a real terminal (one side of a real
    /// pty) apart from a plain file, the case `add_cmd`'s own choice
    /// between [`read_secret`] and [`read_secret_to_eof`] turns on.
    #[test]
    fn is_tty_tells_a_real_terminal_from_a_plain_file() {
        let _pty = pty_lock();
        let (master, slave) = open_pty();
        assert!(is_tty(slave), "a real pty's own slave side is a terminal");
        let path = scratch("is-tty-file");
        fs::write(&path, "not a terminal").unwrap();
        let f = fs::File::open(&path).unwrap();
        assert!(!is_tty(f.as_raw_fd()), "a plain file is never a terminal");
        unsafe {
            libc::close(master);
            libc::close(slave);
        }
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// The stand-in termios round trip the task itself asked for, proven
    /// on a real pty rather than a bare struct: a fresh pty starts with
    /// echo on, as a real terminal does; [`NoEcho::on`] turns it off and
    /// keeps `ECHONL` on, so the developer's own Return key still moves
    /// to a new line; dropping it restores exactly what was there
    /// before.
    #[test]
    fn no_echo_turns_a_real_terminals_echo_off_then_restores_it() {
        let _pty = pty_lock();
        let (master, slave) = open_pty();
        let before = termios_of(slave);
        assert_ne!(before.c_lflag & libc::ECHO, 0, "a fresh pty starts with echo on, as a real terminal does");
        {
            let _no_echo = NoEcho::on(slave).unwrap();
            let during = termios_of(slave);
            assert_eq!(during.c_lflag & libc::ECHO, 0, "echo is off while NoEcho is held");
            assert_ne!(during.c_lflag & libc::ECHONL, 0, "ECHONL stays on, so Return still moves to a new line");
        }
        let after = termios_of(slave);
        assert_eq!(after.c_lflag, before.c_lflag, "dropping NoEcho restores exactly what was there before");
        unsafe {
            libc::close(master);
            libc::close(slave);
        }
    }

    /// `NoEcho::on` also restores each of [`NOECHO_SIGNALS`]'s own,
    /// previous handling once dropped the ordinary way, not only the
    /// terminal itself: this process's own signal handling, outside
    /// this one guard, is genuinely its own business again afterward,
    /// not something this file still intercepts.
    #[test]
    fn no_echo_restores_each_signals_own_previous_handling_when_dropped() {
        let _pty = pty_lock();
        let (master, slave) = open_pty();
        let before: Vec<libc::sighandler_t> = NOECHO_SIGNALS
            .iter()
            .map(|&sig| {
                let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
                assert_eq!(unsafe { libc::sigaction(sig, std::ptr::null(), &mut old) }, 0);
                old.sa_sigaction
            })
            .collect();
        drop(NoEcho::on(slave).unwrap());
        for (&sig, &was) in NOECHO_SIGNALS.iter().zip(before.iter()) {
            let mut now: libc::sigaction = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::sigaction(sig, std::ptr::null(), &mut now) }, 0);
            assert_eq!(now.sa_sigaction, was, "signal {sig}'s own previous handling is back, dropping NoEcho the ordinary way");
        }
        unsafe {
            libc::close(master);
            libc::close(slave);
        }
    }

    /// Proven with a real signal sent to a real process holding `NoEcho`, not
    /// only reasoned about: `Drop` never runs at all when a signal ends or
    /// stops the process outright, the exact gap the signal handling closes.
    /// A genuine `SIGINT`, sent to a genuinely separate child process
    /// (the same `Command`/`Stdio`/pty technique the tests above
    /// already use, never a raw `fork` of this multi-threaded test
    /// binary itself, this file's own established reason why not), is
    /// what actually proves it: the terminal is back to normal, echo
    /// included, by the time that child has actually ended, not left
    /// stuck with echo off forever.
    #[test]
    fn a_caught_sigint_restores_the_terminal_before_the_process_actually_ends() {
        let _pty = pty_lock();
        use std::os::unix::process::ExitStatusExt;
        use std::process::{Command, Stdio};
        let (master, slave) = open_pty();
        // This test's own copy, kept open throughout, to read the
        // terminal's own state from outside the child that is about to
        // hold `slave` as its standard input: termios belongs to the
        // terminal device itself, not to any one descriptor or
        // process, so this sees the exact same state the child's own
        // `NoEcho::on` changes and the signal handler later restores.
        let slave_check = unsafe { libc::dup(slave) };
        assert!(slave_check >= 0, "{}", std::io::Error::last_os_error());
        let exe = std::env::current_exe().expect("this test binary's own path");
        // SAFETY: `slave` is this test's own open descriptor; the
        // standard library dups it onto the child's own standard input
        // and closes this copy once the child has its own, `slave_check`
        // above kept open under its own number throughout.
        let stdin_file = unsafe { std::fs::File::from_raw_fd(slave) };
        let mut child = Command::new(exe)
            .args(["broker::tests::read_secret_for_add_child_worker", "--exact", "--nocapture"])
            .env("BROKER_TEST_CHILD_LABEL", "sigint-test")
            .stdin(Stdio::from(stdin_file))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawning the child test process");

        // Generous, as the real-function tests above already are: time
        // enough for a whole fresh process to reach its own call to
        // `NoEcho::on` and start blocking on its own read, before the
        // signal below is sent.
        std::thread::sleep(std::time::Duration::from_millis(500));
        let during = termios_of(slave_check);
        assert_eq!(during.c_lflag & libc::ECHO, 0, "the child is already holding NoEcho by the time this signal is sent");

        // SAFETY: `child.id()` is this test's own child, still running.
        let rc = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGINT) };
        assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());

        let status = child.wait().expect("waiting for the signalled child");
        assert_eq!(status.signal(), Some(libc::SIGINT), "the real default action still ended the process by SIGINT, not this handler alone");

        let after = termios_of(slave_check);
        assert_ne!(after.c_lflag & libc::ECHO, 0, "echo is back on: the handler restored the terminal before the process actually ended");

        unsafe {
            libc::close(master);
            libc::close(slave_check);
        }
    }

    /// `NoEcho::on` must not leave `ICANON` and `ICRNL` exactly as it found
    /// them, assuming a normal, cooked terminal: with `ICANON` already off,
    /// `waiting`'s own line-based detection would have nothing to count by,
    /// silently storing only a multi-line paste's first chunk with no refusal
    /// at all. Proven here by setting both off by hand first, the terminal
    /// genuinely in that unusual mode before `NoEcho::on` ever runs, not
    /// only reasoned about.
    #[test]
    fn no_echo_forces_icanon_and_icrnl_on_even_if_they_started_off() {
        let _pty = pty_lock();
        let (master, slave) = open_pty();
        let mut term = termios_of(slave);
        term.c_lflag &= !libc::ICANON;
        term.c_iflag &= !libc::ICRNL;
        assert_eq!(unsafe { libc::tcsetattr(slave, libc::TCSANOW, &term) }, 0);
        let before = termios_of(slave);
        assert_eq!(before.c_lflag & libc::ICANON, 0, "set up with ICANON genuinely off");
        assert_eq!(before.c_iflag & libc::ICRNL, 0, "set up with ICRNL genuinely off");

        let no_echo = NoEcho::on(slave).unwrap();
        let during = termios_of(slave);
        assert_ne!(during.c_lflag & libc::ICANON, 0, "NoEcho::on forces ICANON back on");
        assert_ne!(during.c_iflag & libc::ICRNL, 0, "NoEcho::on forces ICRNL back on");
        drop(no_echo);

        unsafe {
            libc::close(master);
            libc::close(slave);
        }
    }

    /// `NoEcho::on` discards whatever typeahead is already queued
    /// before echo was ever turned off, without hanging doing it.
    /// `tcsetattr(fd, TCSAFLUSH, ...)`, which would fold the discard into the
    /// same call that turns echo off, hung forever on macOS with already-queued
    /// input waiting to be discarded, as little as a single byte of it
    /// (canonical-mode line completion is not the cause: a lone byte with no
    /// newline at all hung it identically to two full lines). `NoEcho::on` uses
    /// `TCSANOW` plus a separate, plain `tcflush` instead, which this test
    /// proves returns promptly even with input already queued: run on its own
    /// thread, with a bounded wait, so a change to `TCSAFLUSH` fails this test
    /// cleanly within a few seconds rather than hanging the whole suite.
    #[test]
    fn no_echo_on_discards_queued_typeahead_without_hanging() {
        let _pty = pty_lock();
        let (master, slave) = open_pty();
        // Queued before `NoEcho::on` ever runs: typeahead arriving
        // right after sudo's own password prompt, before this function
        // has even been called yet.
        write_raw(master, b"A");
        std::thread::sleep(std::time::Duration::from_millis(50));
        // The whole `NoEcho` (or the error), sent across once `on`
        // itself returns, rather than only a bool: this way, nothing
        // in the main thread touches `slave` until that value has
        // genuinely arrived, with `on`'s own discard already done and
        // nothing of this thread's own left to race against it.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(NoEcho::on(slave));
        });
        match rx.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(Ok(no_echo)) => {
                // `slave` is `Copy` (a plain `libc::c_int`), so moving
                // it into the thread above left this binding just as
                // usable: the queued "A" above is genuinely gone, not
                // merely harmless to a `tcsetattr` call that happened
                // not to hang on it.
                assert_eq!(waiting(slave).unwrap(), 0, "the typeahead queued before NoEcho::on ran is genuinely discarded, not just harmless to the hang it no longer causes");
                drop(no_echo);
            }
            Ok(Err(e)) => panic!("NoEcho::on itself refused outright, rather than hanging: {e}"),
            Err(_) => panic!("NoEcho::on did not return within 5 seconds with typeahead already queued"),
        }
        unsafe {
            libc::close(master);
        }
    }

    /// The real consequence of
    /// [`no_echo_forces_icanon_and_icrnl_on_even_if_they_started_off`],
    /// proven end to end: with `ICANON` off before `NoEcho::on` ever
    /// runs, a two-line paste is still refused outright, not silently
    /// stored as only its first line, because `NoEcho::on` itself has
    /// already put `ICANON` back on by the time `read_secret`/`waiting`
    /// run.
    #[test]
    fn a_multi_line_paste_is_still_refused_even_if_icanon_started_off() {
        let _pty = pty_lock();
        let (master, slave) = open_pty();
        let mut term = termios_of(slave);
        term.c_lflag &= !libc::ICANON;
        assert_eq!(unsafe { libc::tcsetattr(slave, libc::TCSANOW, &term) }, 0);

        // SAFETY: `slave` is an open descriptor this function now owns
        // through `file`; nothing else closes it from under this test.
        // Made before `NoEcho`, which is therefore dropped first: its
        // restore must reach this terminal before `file` closes it, never
        // a number another test's terminal has since been given.
        let file = unsafe { std::fs::File::from_raw_fd(slave) };
        let _no_echo = NoEcho::on(slave).unwrap();
        write_raw(master, b"line-one\nline-two\n");
        std::thread::sleep(std::time::Duration::from_millis(100));
        let first = read_secret(std::io::BufReader::new(&file), 100).unwrap();
        assert_eq!(first, "line-one");
        assert!(waiting(slave).unwrap() > 0, "the second line is still found waiting, even though ICANON started off");
        unsafe {
            libc::close(master);
        }
    }

    /// Real terminal-echo behaviour. A genuine kernel pty pair gives exactly
    /// that with no VM, so this proves it directly rather than only reasoning
    /// about what `ECHO` means: a byte "typed" at the master (standing in for a
    /// keystroke) is echoed straight back out of master while echo is on, and
    /// is NOT once `NoEcho` is held on the slave, the descriptor `add_cmd`
    /// actually reads from. What this still cannot show: the same
    /// behaviour through a real human-operated terminal emulator and a real
    /// `sudo` dance, both left to a run in a VM.
    #[test]
    fn turning_echo_off_genuinely_stops_a_real_terminal_echoing_a_keystroke_back() {
        let _pty = pty_lock();
        let (master, slave) = open_pty();
        set_nonblocking(master);

        write_raw(master, b"A");
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(read_nonblocking(master), Some(b'A'), "with echo on, a written byte is echoed straight back");

        let no_echo = NoEcho::on(slave).unwrap();
        write_raw(master, b"B");
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(read_nonblocking(master), None, "with echo off, nothing comes back at all");
        drop(no_echo);

        write_raw(master, b"C");
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(read_nonblocking(master), Some(b'C'), "restored afterward, echo is back on");

        unsafe {
            libc::close(master);
            libc::close(slave);
        }
    }

    /// Proven on a real pty: a second line already typed or pasted by the time
    /// the first one is read is refused outright, not silently dropped, and
    /// [`discard_waiting`] genuinely clears it so it cannot leak into whatever
    /// reads this terminal next (shown live: the remaining lines of a pasted
    /// key were run as shell commands by the next thing that read standard
    /// input).
    #[test]
    fn a_second_line_already_waiting_after_the_first_is_refused_not_dropped() {
        let _pty = pty_lock();
        let (master, slave) = open_pty();
        // SAFETY: `slave` is an open descriptor this function now owns
        // through `file`; nothing else closes it from under this test.
        // Made before `NoEcho`, so dropped after it, as above.
        let file = unsafe { std::fs::File::from_raw_fd(slave) };
        // Echo off first, exactly as `read_secret_for_add` always does
        // before it reads a byte, so writing the two lines below does
        // not also echo them back out of master and confuse this test.
        let _no_echo = NoEcho::on(slave).unwrap();
        write_raw(master, b"line-one\nline-two\n");
        std::thread::sleep(std::time::Duration::from_millis(100));

        let first = read_secret(std::io::BufReader::new(&file), 100).unwrap();
        assert_eq!(first, "line-one");
        let left = waiting(slave).unwrap();
        assert!(left > 0, "the second line is already waiting: {left}");
        discard_waiting(slave);
        assert_eq!(waiting(slave).unwrap(), 0, "discarding actually clears it, so it cannot leak to whatever reads this terminal next");

        unsafe {
            libc::close(master);
        }
        // `file`'s own drop closes `slave`.
    }

    /// A paste whose very LAST line has no trailing newline at all
    /// (`"AKIAFIRSTLINE\nSECOND-HALF-SECRET"`) leaves its own unterminated
    /// remainder invisible to a canonical-mode `FIONREAD`, which counts only
    /// bytes belonging to a COMPLETED line: shown live, that stored only the
    /// first line and queued the second half, unterminated, for whatever read
    /// standard input next to run as a shell command. `waiting` measures with
    /// `ICANON` briefly off instead, which counts every byte actually
    /// queued, terminated or not.
    #[test]
    fn an_unterminated_last_line_is_still_found_waiting() {
        let _pty = pty_lock();
        let (master, slave) = open_pty();
        // SAFETY: `slave` is an open descriptor this function now owns
        // through `file`; nothing else closes it from under this test.
        // Made before `NoEcho`, so dropped after it, as above.
        let file = unsafe { std::fs::File::from_raw_fd(slave) };
        let _no_echo = NoEcho::on(slave).unwrap();
        write_raw(master, b"AKIAFIRSTLINE\nSECOND-HALF-SECRET");
        std::thread::sleep(std::time::Duration::from_millis(100));
        let first = read_secret(std::io::BufReader::new(&file), 200).unwrap();
        assert_eq!(first, "AKIAFIRSTLINE");
        assert!(waiting(slave).unwrap() > 0, "the unterminated second half is still found, not hidden by canonical mode's own line counting");
        discard_waiting(slave);
        assert_eq!(waiting(slave).unwrap(), 0, "discarding it still genuinely clears it");
        unsafe {
            libc::close(master);
        }
    }

    /// A real paste over SSH often arrives in two or more separate writes a few
    /// milliseconds apart, not one. The second write lands after
    /// `read_secret` has returned with the first line, inside
    /// `waiting_after`'s settle, put there by the test rather than raced
    /// against a timer, which under load could land it after the
    /// measuring. The real settle is then shown to last at least
    /// [`PASTE_SETTLE`], so a write that far behind the first is caught too:
    /// removing the settle from `waiting_after`, or the sleep from
    /// `waiting`, fails this test.
    #[test]
    fn a_second_write_a_few_milliseconds_behind_the_first_is_still_caught() {
        let _pty = pty_lock();
        let (master, slave) = open_pty();
        // SAFETY: as above, and made before `NoEcho` for the same reason.
        let file = unsafe { std::fs::File::from_raw_fd(slave) };
        let _no_echo = NoEcho::on(slave).unwrap();
        write_raw(master, b"line-one\n");
        let first = read_secret(std::io::BufReader::new(&file), 200).unwrap();
        assert_eq!(first, "line-one");
        let caught = waiting_after(slave, || {
            write_raw(master, b"line-two\n");
            // Linux hands a pty's write to the other end a moment after
            // the write returns, so the landing is waited for, bounded.
            let mut p = libc::pollfd { fd: slave, events: libc::POLLIN, revents: 0 };
            // SAFETY: `p` is one local, writable `pollfd`.
            let n = unsafe { libc::poll(&mut p, 1, 10_000) };
            assert!(n == 1 && p.revents & libc::POLLIN != 0, "the second write never reached the terminal: {n}, {}", p.revents);
        })
        .unwrap();
        assert!(caught > 0, "the second write, landing while the settle is still waiting, is still caught");
        let started = std::time::Instant::now();
        waiting(slave).unwrap();
        assert!(started.elapsed() >= PASTE_SETTLE, "the real settle waits at least PASTE_SETTLE before measuring");
        unsafe {
            libc::close(master);
        }
    }

    /// The negative control for the test above: an ordinary single-line
    /// secret, with nothing typed after it yet, is never wrongly
    /// refused.
    #[test]
    fn a_single_line_with_nothing_more_waiting_is_not_refused() {
        let _pty = pty_lock();
        let (master, slave) = open_pty();
        // SAFETY: as above, and made before `NoEcho` for the same reason.
        let file = unsafe { std::fs::File::from_raw_fd(slave) };
        let _no_echo = NoEcho::on(slave).unwrap();
        write_raw(master, b"only-one-line\n");
        std::thread::sleep(std::time::Duration::from_millis(100));
        let secret = read_secret(std::io::BufReader::new(&file), 100).unwrap();
        assert_eq!(secret, "only-one-line");
        assert_eq!(waiting(slave).unwrap(), 0, "nothing left waiting, so an ordinary single-line secret is never wrongly refused");
        unsafe {
            libc::close(master);
        }
    }

    /// Real proof of the mechanism `add_cmd`'s own stdin read after the root
    /// re-exec relies on: a chain of two `exec`s (standing in for
    /// `admin::as_root`'s own `sudo -k -- guard ...`, which a test cannot run)
    /// leaves standard input exactly as it was for whatever runs last, neither
    /// `/bin/sh` here touching its own. `man sudo`'s own `-S` entry
    /// independently confirms the other half: absent `-S`, which
    /// `admin::as_root` never passes, sudo itself reads its
    /// password prompt from the terminal device, never from standard input, so
    /// together these two facts are what the real flow relies on. What this
    /// cannot prove: sudo's own authentication dance, and the full flow through
    /// a real, human-operated terminal.
    #[test]
    fn exec_chains_leave_standard_input_untouched_for_whatever_runs_last() {
        use std::process::{Command, Stdio};
        let mut child = Command::new("/bin/sh")
            .args(["-c", "exec /bin/sh -c 'exec /bin/cat'"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"the-secret-value\n").unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.stdout, b"the-secret-value\n");
    }

    /// [`read_secret_for_add`]'s own child-process worker, for the two tests
    /// below: every other pty test in this file calls `NoEcho::on`,
    /// `read_secret` or `waiting` directly, never `read_secret_for_add` itself,
    /// so removing its own call to either `NoEcho::on` or `waiting`
    /// would pass every one of them unchanged. This test does nothing at all
    /// under an ordinary `cargo test` run, since `BROKER_TEST_CHILD_LABEL` is
    /// unset then; only the two tests below, which spawn a fresh
    /// process naming this one test by its own exact path and setting
    /// that variable first, ever actually reach the call below.
    /// Printing to this process's own standard output, with a fixed
    /// prefix, is its only way back to its own parent, which reads it
    /// once this process has exited.
    #[test]
    fn read_secret_for_add_child_worker() {
        let _pty = pty_lock();
        let Ok(label) = std::env::var("BROKER_TEST_CHILD_LABEL") else {
            return;
        };
        match read_secret_for_add(&label) {
            Ok(secret) => println!("READ_SECRET_FOR_ADD_OK:{secret}"),
            Err(e) => println!("READ_SECRET_FOR_ADD_ERR:{e}"),
        }
    }

    /// Proves [`read_secret_for_add`] itself, the real function
    /// `add_cmd` actually calls, not only its own component helpers
    /// called directly: deleting its own call to [`NoEcho::on`] would leave a
    /// byte "typed" at the master echoed straight back, exactly as the plain
    /// `NoEcho` test above already shows for `NoEcho::on` called directly, now
    /// proven through the real function instead, in a genuinely separate
    /// process reached only through its own real standard input (`Stdio`,
    /// `fork`, `dup2` and `exec` all handled inside the standard library
    /// itself, never a raw `fork` this file would have to make its own
    /// child run arbitrary Rust after, this codebase's own established
    /// rule for using `fork` from a multi-threaded test binary at all,
    /// `es-client::tripwire`'s own: a forked child may only run
    /// async-signal-safe calls before it `_exit`s; `exec`, which every
    /// `Command::spawn` ends with, resets that risk completely, so the
    /// process that actually calls `read_secret_for_add` is wholly
    /// fresh, never the forked image of this very test binary).
    #[test]
    fn real_read_secret_for_add_suppresses_echo_and_returns_a_single_line_secret() {
        let _pty = pty_lock();
        use std::process::{Command, Stdio};
        let (master, slave) = open_pty();
        set_nonblocking(master);
        let exe = std::env::current_exe().expect("this test binary's own path");
        // SAFETY: `slave` is this test's own open descriptor; the
        // standard library dups it onto the child's own standard input
        // and closes this copy once the child has its own.
        let stdin_file = unsafe { std::fs::File::from_raw_fd(slave) };
        let child = Command::new(exe)
            .args(["broker::tests::read_secret_for_add_child_worker", "--exact", "--nocapture"])
            .env("BROKER_TEST_CHILD_LABEL", "real-fn-echo-test")
            .stdin(Stdio::from(stdin_file))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawning the child test process");

        // Generous: a whole fresh process, running this same test
        // binary's own harness afresh, has real startup cost well past
        // this file's usual 100ms settle elsewhere; this is how long it
        // needs to reach its own call to `NoEcho::on` and start
        // blocking on its own read, before anything is typed at it.
        std::thread::sleep(std::time::Duration::from_millis(500));

        // A single probe byte, checked for an echo before the line
        // typed at it is ever completed: with echo genuinely off,
        // nothing comes back at all, the exact behaviour the plain
        // `NoEcho` test above already proves for `NoEcho::on` called
        // directly.
        write_raw(master, b"X");
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert_eq!(read_nonblocking(master), None, "nothing is echoed back: NoEcho::on genuinely ran inside the real function");
        // That probe byte is now the first (and only) byte of the
        // secret itself; ending its line lets the child actually finish
        // reading it, rather than leaving the child blocked on it
        // forever.
        write_raw(master, b"\n");

        let out = child.wait_with_output().expect("waiting for the child test process");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let secret = stdout.lines().find_map(|l| l.strip_prefix("READ_SECRET_FOR_ADD_OK:")).unwrap_or_else(|| {
            panic!("the child never reported a secret (stdout {stdout:?}, stderr {:?})", String::from_utf8_lossy(&out.stderr));
        });
        assert_eq!(secret, "X", "the real function still read the secret correctly with its own echo held off");
        unsafe {
            libc::close(master);
        }
    }

    /// The same real function, [`read_secret_for_add`], proving its other call:
    /// deleting its call to [`waiting`] (or moving it so it never actually
    /// runs) would let a second, already-waiting line through
    /// silently, exactly the gap the plain `waiting`-based tests above
    /// already prove against `NoEcho::on`/`read_secret`/`waiting`
    /// called directly, now proven through the real function instead.
    #[test]
    fn real_read_secret_for_add_refuses_a_second_line_already_waiting() {
        let _pty = pty_lock();
        use std::process::{Command, Stdio};
        let (master, slave) = open_pty();
        let exe = std::env::current_exe().expect("this test binary's own path");
        // SAFETY: as the test above.
        let stdin_file = unsafe { std::fs::File::from_raw_fd(slave) };
        let child = Command::new(exe)
            .args(["broker::tests::read_secret_for_add_child_worker", "--exact", "--nocapture"])
            .env("BROKER_TEST_CHILD_LABEL", "real-fn-refusal-test")
            .stdin(Stdio::from(stdin_file))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawning the child test process");

        // A settle first, the same generous one the test above uses and for the
        // same reason: `NoEcho::on` itself discards whatever is already queued
        // the moment it runs, matching `readpassphrase(3)`'s own established
        // convention: stray typeahead from before a passphrase prompt is
        // discarded, not silently taken as part of it. Two lines written before
        // that discard are both wiped out before `read_secret` ever gets to
        // them, leaving the child blocked waiting for a line that never comes,
        // not the refusal this test means to prove. Settling first means these
        // two lines land only once the child is already past its own discard
        // and genuinely reading, the realistic shape of a paste made once a
        // prompt is already up, not one arriving before the program has even
        // started.
        std::thread::sleep(std::time::Duration::from_millis(500));
        write_raw(master, b"line-one\nline-two\n");

        let out = child.wait_with_output().expect("waiting for the child test process");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let reason = stdout.lines().find_map(|l| l.strip_prefix("READ_SECRET_FOR_ADD_ERR:")).unwrap_or_else(|| {
            panic!("the child never reported a refusal (stdout {stdout:?}, stderr {:?})", String::from_utf8_lossy(&out.stderr));
        });
        assert!(reason.contains("more was typed or pasted than one line"), "{reason}");
        unsafe {
            libc::close(master);
        }
    }

    /// Root's own account is never one to hand back to, and a user ID no
    /// account has is told apart from a lookup that failed.
    #[test]
    fn root_is_never_an_account_to_hand_back_to_and_a_missing_one_is_none() {
        let Ok(Account::Refused(e)) = account(0) else { panic!("root's account was not refused") };
        assert!(e.contains("root's own home"), "{e}");
        assert!(matches!(account(499), Ok(Account::Refused(e)) if e.contains("no person's account")));
        assert_eq!(account(4_000_000_000), Ok(Account::Gone));
    }

    /// A hand-back goes only to a home the credential rule
    /// protects it in, directly in /Users, as every credential rule's
    /// home is; a nested, relocated or missing home is refused, as are
    /// root and the accounts below the person floor, whatever the home.
    #[test]
    fn a_person_is_judged_by_user_id_and_by_a_home_the_rule_protects() {
        let entry = |home: &str| Some(Entry { gid: 20, guid: Generated::NoneOfItsOwn, home: Some(home.to_owned()) });
        let as_named = |home: &str| Ok(home.to_owned());
        assert_eq!(person(OWNER, entry("/Users/dev"), as_named), Account::Person(Developer { uid: OWNER, gid: 20, home: "/Users/dev".into(), guid: Generated::NoneOfItsOwn }));
        for home in ["/Users/dev/sub", "/Users/a/b", "/Volumes/Data/Users/dev", "/var/empty", "/Users", "/Users/", "/Users/..", "/private/var/root", "/home/dev"] {
            let Account::Refused(e) = person(OWNER, entry(home), as_named) else { panic!("{home} was not refused") };
            assert!(e.contains("not a folder directly in /Users"), "{home}: {e}");
        }
        let Account::Refused(e) = person(OWNER, Some(Entry { gid: 20, guid: Generated::NoneOfItsOwn, home: None }), as_named) else { panic!("no home was not refused") };
        assert!(e.contains("names no home"), "{e}");
        assert_eq!(person(OWNER, None, as_named), Account::Gone);
        for (uid, says) in [(0, "root's own home"), (499, "no person's account"), (1, "no person's account")] {
            let Account::Refused(e) = person(uid, entry("/Users/dev"), as_named) else { panic!("{uid} was not refused") };
            assert!(e.contains(says), "{uid}: {e}");
        }
    }

    /// A home that is a link is judged, and handed back to, where it leads; one
    /// that cannot be followed is its own answer, never a refusal another
    /// account takes the place of, and `add` says so in its own words.
    #[test]
    fn a_persons_home_is_judged_where_its_links_lead() {
        let entry = |home: &str| Some(Entry { gid: 20, guid: Generated::NoneOfItsOwn, home: Some(home.to_owned()) });
        let moved = |home: &str| Ok(home.replace("/Users/", "/Volumes/Data/"));
        let Account::Refused(e) = person(OWNER, entry("/Users/dev"), moved) else { panic!("a home moved off /Users was not refused") };
        assert!(e.contains("/Users/dev, which is /Volumes/Data/dev, is not a folder directly in /Users"), "{e}");
        let renamed = |_: &str| Ok("/Users/dev".to_owned());
        assert_eq!(person(OWNER, entry("/Users/old"), renamed), Account::Person(Developer { uid: OWNER, gid: 20, home: "/Users/dev".into(), guid: Generated::NoneOfItsOwn }));
        let missing = |_: &str| Err("No such file or directory (os error 2)".to_owned());
        let unfound = person(OWNER, entry("/Users/dev"), missing);
        assert_eq!(unfound, Account::Unfound(format!("user ID {OWNER}'s home, /Users/dev, cannot be found: No such file or directory (os error 2)")));
        let find = |uid: u32| Ok(person(uid, entry("/Users/dev"), missing));
        let e = owner_for_add(Ok(OWNER.to_string()), &find).unwrap_err();
        assert!(e.ends_with("so no credential is added for it until that home is attached or restored") && !e.contains("handed back"), "{e}");
    }

    /// A credential whose recorded owner's home cannot be found stops
    /// `remove` and uninstall, the store kept whole; it never goes to the
    /// account named instead.
    #[test]
    fn a_credential_whose_owners_home_cannot_be_found_is_kept_never_given_to_another() {
        let runner = OWNER + 1;
        let homes = accounts("home-unfound", &[runner]);
        let stand_in = find_in(&homes);
        let missing = |_: &str| Err("No such file or directory (os error 2)".to_owned());
        let find = |uid: u32| match uid == OWNER {
            true => Ok(person(uid, Some(Entry { gid: 20, guid: Generated::NoneOfItsOwn, home: Some("/Users/gone".into()) }), missing)),
            false => stand_in(uid),
        };
        let hands = Hands { find: &find, write: &write_as, verify: &verify_handback };
        let path = scratch("home-unfound");
        let s = one_store(&path);
        let before = fs::read(&path).unwrap();
        let ways = "attach or restore that home, point the account at a home directly in /Users, or delete the account";
        let e = uninstall_locked(&path, &key_of(&path), |c| hand_back(c, Some(runner), &hands, UNINSTALL_RERUN)).unwrap_err();
        assert!(e.contains("aws-prod is not handed back") && e.contains("/Users/gone, cannot be found") && e.contains(ways), "{e}");
        assert!(e.contains("then run this again") && e.contains("kept"), "{e}");
        let e = remove_locked(&path, &key_of(&path), &s.credentials[0].label, |c| one(hand_back(just(c), Some(runner), &hands, REMOVE_RERUN))).unwrap_err();
        assert!(e.contains("aws-prod is not handed back") && e.contains(ways) && e.contains("still in Guard's own store"), "{e}");
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(entries(&home_of(&homes, runner)), 0, "nothing went to the account named instead");
        cleanup(&path, &homes);
    }

    /// Where the account named to have a credential, or a stage's own
    /// account, has a home that cannot be found, the refusal names what is
    /// not handed back and how to go on.
    #[test]
    fn an_unfound_home_for_the_account_named_says_what_is_not_handed_back_and_how_to_go_on() {
        let missing = |_: &str| Err("No such file or directory (os error 2)".to_owned());
        let find = |uid: u32| Ok(person(uid, Some(Entry { gid: 20, guid: Generated::NoneOfItsOwn, home: Some("/Users/gone".into()) }), missing));
        let home = format!("user ID {OWNER}'s home, /Users/gone, cannot be found: No such file or directory (os error 2)");
        let unowned = vec![
            Credential { label: "aws-prod".into(), secret: "DECOY-SECRET".into(), owner_uid: None, owner_guid: None, move_in: Some(aws()) },
            Credential { label: "gh".into(), secret: "DECOY-SECRET-TWO".into(), owner_uid: None, owner_guid: None, move_in: Some(github()) },
        ];
        let Err(e) = shares(&unowned, Some(OWNER), &find, UNINSTALL_RERUN) else { panic!("an unfound home was given a share") };
        let instead = format!("user ID {OWNER}, named to have it instead, cannot have it either: {home}. {NAMED_HOME_WAYS}, or name another account to have it.");
        assert!(e.starts_with("aws-prod records no owner") && e.contains(&instead) && e.ends_with(UNINSTALL_RERUN), "{e}");
        let unwritten = |_: &Developer, _: Contents<'_>| -> Result<PathBuf, String> { panic!("a hand-back was written to an unfound home") };
        let hands = Hands { find: &find, write: &unwritten, verify: &verify_handback };
        let e = hand_back(Contents::Credentials(&unowned), Some(OWNER), &hands, REMOVE_RERUN).unwrap_err();
        assert!(e.contains(&instead) && e.ends_with(REMOVE_RERUN), "{e}");
        let e = stage_as(false, Ok(()), OWNER, &find, || Ok(serde_json::to_vec(&unowned).unwrap())).unwrap_err();
        assert_eq!(e, format!("{home}, so aws-prod, gh is not handed back to it. {NAMED_HOME_WAYS}"));
    }

    /// An account's home is judged where its links lead, as Endpoint
    /// Security reports the paths a session opens there: `nobody`'s home,
    /// `/var/empty`, behind the `/var` link, is judged as `/private/var/empty`.
    #[cfg(target_os = "macos")]
    #[test]
    fn an_accounts_home_is_judged_where_its_links_lead() {
        let Ok(Account::Refused(e)) = account(4_294_967_294) else { panic!("nobody's account was not refused") };
        assert!(e.contains("/var/empty, which is /private/var/empty,") && e.contains("not a folder directly in /Users"), "{e}");
    }

    /// `add` records no owner a hand-back would refuse, by the same
    /// rule ([`person`]), so nothing is added that could never be handed
    /// back; one a hand-back takes is recorded.
    #[test]
    fn add_refuses_an_owner_a_hand_back_would_refuse() {
        let homes = accounts("add-owner", &[OWNER]);
        let stand_in = find_in(&homes);
        assert_eq!(owner_for_add(Ok(OWNER.to_string()), &stand_in), Ok(Owner { uid: OWNER, guid: Some(guid_for(OWNER)) }));
        let e = owner_for_add(Ok("499".into()), &account).unwrap_err();
        assert!(e.contains("no person's account") && e.contains("could never be handed back"), "{e}");
        let relocated = |uid: u32| Ok(person(uid, Some(Entry { gid: 20, guid: Generated::NoneOfItsOwn, home: Some("/Volumes/Data/Users/dev".into()) }), |h: &str| Ok(h.to_owned())));
        let e = owner_for_add(Ok(OWNER.to_string()), &relocated).unwrap_err();
        assert!(e.contains("not a folder directly in /Users") && e.contains("could never be handed back"), "{e}");
        let e = owner_for_add(Ok((OWNER + 1).to_string()), &stand_in).unwrap_err();
        assert!(e.contains(&format!("no account has user ID {}", OWNER + 1)), "{e}");
        let failed = |_| Err::<Account, _>("the lookup failed".to_owned());
        assert_eq!(owner_for_add(Ok(OWNER.to_string()), &failed), Err("the lookup failed".to_owned()));
        assert!(owner_for_add(Ok("0".into()), &stand_in).unwrap_err().contains("root"));
        let _ = fs::remove_dir_all(home_of(&homes, OWNER));
    }

    /// `add` past its root check records no owner a hand-back
    /// would refuse, nor reads a secret for one or from inside a session;
    /// an owner a hand-back takes is recorded, as `add_cmd` runs it.
    #[test]
    fn add_as_root_judges_the_owner_and_the_session_before_reading_the_secret() {
        let homes = accounts("add-as-root", &[OWNER]);
        let find = find_in(&homes);
        let path = scratch("add-as-root");
        let key = key_of(&path);
        let unread = || -> Result<String, String> { panic!("the secret was read") };
        let outside = || Ok(());
        let e = add_as_root((&path, &key), "aws-prod", aws(), Ok("499".into()), &account, outside, unread).unwrap_err();
        assert!(e.contains("no person's account") && e.contains("could never be handed back"), "{e}");
        let e = add_as_root((&path, &key), "aws-prod", aws(), Ok((OWNER + 1).to_string()), &find, outside, unread).unwrap_err();
        assert!(e.contains(&format!("no account has user ID {}", OWNER + 1)), "{e}");
        let e = add_as_root((&path, &key), "aws-prod", aws(), Ok(OWNER.to_string()), &find, || Err("in a session".into()), unread).unwrap_err();
        assert_eq!(e, "in a session");
        assert!(!path.exists(), "nothing was added");
        let added = add_as_root((&path, &key), "aws-prod", aws(), Ok(OWNER.to_string()), &find, outside, || Ok("DECOY-SECRET".into()));
        assert_eq!(added, Ok(OWNER));
        let stored = read_back(&path);
        assert_eq!(stored.credentials[0].move_in_for(OWNER), Some(&aws()));
        assert_eq!((stored.version, stored.credentials[0].owner_guid.clone()), (VERSION, Some(guid_for(OWNER))), "its GeneratedUID beside its user ID");
        let _ = fs::remove_dir_all(path.parent().unwrap());
        let _ = fs::remove_dir_all(home_of(&homes, OWNER));
    }

    /// The real account lookup gives this account the GeneratedUID the
    /// user database gives it.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_account_lookup_reads_the_generated_uid_from_the_user_database() {
        // SAFETY: getuid has no preconditions.
        let me = unsafe { libc::getuid() };
        let Ok(Account::Person(d)) = account(me) else {
            eprintln!("skipped: this test's own account is not one a hand-back goes to");
            return;
        };
        assert_eq!(d.guid, control::broker_store::generated_uid(me));
        assert!(matches!(d.guid, Generated::Read(_)), "{:?}", d.guid);
    }

    /// `add` records no owner whose
    /// GeneratedUID the user database did not give, whether it gives none of
    /// its own or the read failed, says which, and reads no secret for one.
    #[test]
    fn add_records_no_owner_without_a_generated_uid_read() {
        let homes = accounts("add-no-guid", &[OWNER]);
        let path = scratch("add-no-guid");
        let key = key_of(&path);
        let unread = || -> Result<String, String> { panic!("the secret was read") };
        let cases = [
            (Generated::NoneOfItsOwn, format!("the user database gives user ID {OWNER} no GeneratedUID of its own, so no credential is added for it")),
            (Generated::Failed("the read timed out".into()), "the read timed out, so no credential is added for it".to_owned()),
        ];
        for (guid, said) in cases {
            let find = gave(&homes, guid);
            let e = add_as_root((&path, &key), "aws-prod", aws(), Ok(OWNER.to_string()), &find, || Ok(()), unread).unwrap_err();
            assert_eq!(e, said);
            assert!(!path.exists(), "nothing was added");
        }
        let _ = fs::remove_dir_all(path.parent().unwrap());
        let _ = fs::remove_dir_all(home_of(&homes, OWNER));
    }

    /// A credential that records its owner's
    /// GeneratedUID is handed back only to the account that still has it.
    /// Where the owner's user ID now names another account, it goes to the
    /// account named instead, which is said, and never to one with that
    /// same user ID. A credential from before GeneratedUIDs were recorded
    /// goes to its owner's user ID.
    #[test]
    fn a_hand_back_goes_only_to_the_account_with_the_recorded_generated_uid() {
        let runner = OWNER + 1;
        let homes = accounts("guid-handback", &[OWNER, runner]);
        let find = find_in(&homes);
        let hands = Hands { find: &find, write: &write_as, verify: &verify_handback };
        let recorded = |guid: String| vec![Credential { label: "aws-prod".into(), secret: "DECOY-SECRET".into(), owner_uid: Some(OWNER), owner_guid: Some(guid), move_in: Some(aws()) }];
        let [g] = hand_back(all(&recorded(guid_for(OWNER))), Some(runner), &hands, UNINSTALL_RERUN).unwrap().try_into().unwrap();
        assert_eq!((g.uid, g.said.len()), (OWNER, 0), "the same account");
        let reused = recorded(guid_for(OWNER + 7));
        let [g] = hand_back(all(&reused), Some(runner), &hands, UNINSTALL_RERUN).unwrap().try_into().unwrap();
        assert_eq!(g.uid, runner);
        assert_eq!(g.said, [format!("aws-prod's owner, user ID {OWNER}, is not the account that added it: the user database gives that user ID another GeneratedUID now, so it goes to user ID {runner} instead")]);
        for fallback in [Some(OWNER), None] {
            let e = hand_back(all(&reused), fallback, &hands, UNINSTALL_RERUN).unwrap_err();
            assert!(e.contains("another GeneratedUID now") && e.contains("nothing was handed back"), "{fallback:?}: {e}");
        }
        assert_eq!(entries(&home_of(&homes, OWNER)), 1, "only the first, to the same account");
        let old = vec![Credential { owner_guid: None, ..recorded(String::new()).remove(0) }];
        let [g] = hand_back(all(&old), Some(runner), &hands, UNINSTALL_RERUN).unwrap().try_into().unwrap();
        assert_eq!(g.uid, OWNER, "no GeneratedUID recorded, so by user ID alone");
        for (_, home) in &homes {
            let _ = fs::remove_dir_all(home);
        }
    }

    /// The stand-in accounts of `homes`, but with the owner's GeneratedUID as
    /// the user database gave it, whatever that was.
    fn gave<'a>(homes: &'a [(u32, PathBuf)], guid: Generated) -> impl Fn(u32) -> Result<Account, String> + 'a {
        let stand_in = find_in(homes);
        move |uid| match stand_in(uid)? {
            Account::Person(d) if uid == OWNER => Ok(Account::Person(Developer { guid: guid.clone(), ..d })),
            other => Ok(other),
        }
    }

    /// A GeneratedUID the user database did not give, because the read
    /// failed or it has none of its own, is never taken for another
    /// account. Where the credential records one, the whole hand-back
    /// stops with nothing written, whoever is named to have it instead;
    /// where it records none, the user ID decides alone.
    #[test]
    fn a_generated_uid_the_user_database_did_not_give_is_never_another_account() {
        let runner = OWNER + 1;
        let homes = accounts("guid-unread", &[OWNER, runner]);
        let unwritten = |_: &Developer, _: Contents<'_>| -> Result<PathBuf, String> { panic!("a hand-back was written") };
        let recorded = vec![Credential { label: "aws-prod".into(), secret: "DECOY-SECRET".into(), owner_uid: Some(OWNER), owner_guid: Some(guid_for(OWNER)), move_in: Some(aws()) }];
        let failed = Generated::Failed(format!("user ID {OWNER}'s GeneratedUID cannot be read from the user database: Operation timed out (os error 60)"));
        for (guid, cause) in [(failed, "cannot be read from the user database: Operation timed out"), (Generated::NoneOfItsOwn, "no GeneratedUID of its own")] {
            let find = gave(&homes, guid);
            let hands = Hands { find: &find, write: &unwritten, verify: &verify_handback };
            for fallback in [Some(runner), Some(OWNER), None] {
                let e = hand_back(all(&recorded), fallback, &hands, UNINSTALL_RERUN).unwrap_err();
                assert!(e.starts_with("aws-prod is not handed back") && e.contains(cause) && e.ends_with("so that account cannot be told from the one that added it. Nothing was handed back"), "{fallback:?}: {e}");
                assert!(!e.contains("another GeneratedUID") && !e.contains(UNINSTALL_RERUN) && !e.contains("DECOY-SECRET"), "{fallback:?}: {e}");
            }
            let old = vec![Credential { owner_guid: None, ..recorded[0].clone() }];
            let hands = Hands { find: &find, write: &write_as, verify: &verify_handback };
            let [g] = hand_back(all(&old), Some(runner), &hands, UNINSTALL_RERUN).unwrap().try_into().unwrap();
            assert_eq!((g.uid, g.said.len()), (OWNER, 0), "no GeneratedUID recorded, so by user ID alone");
        }
        for (_, home) in &homes {
            let _ = fs::remove_dir_all(home);
        }
    }

    /// The owner's GeneratedUID cannot be read while an admin runs `remove`, or
    /// uninstall, for another account. Each stops with the store kept whole,
    /// and nothing is written in that account's home, or the owner's.
    #[test]
    fn an_unread_generated_uid_keeps_the_store_and_writes_nothing_for_the_account_named() {
        let runner = OWNER + 1;
        let homes = accounts("guid-unread-store", &[OWNER, runner]);
        let find = gave(&homes, Generated::Failed(format!("user ID {OWNER}'s GeneratedUID cannot be read from the user database: Operation timed out (os error 60)")));
        let hands = Hands { find: &find, write: &write_as, verify: &verify_handback };
        let path = scratch("guid-unread-store");
        let key = key_of(&path);
        let mut s = Store::default();
        s.add("aws-prod", "DECOY-SECRET", Owner { uid: OWNER, guid: Some(guid_for(OWNER)) }, aws()).unwrap();
        write_store_at(&path, &key, &s).unwrap();
        let before = fs::read(&path).unwrap();
        let e = uninstall_locked(&path, &key, |c| hand_back(c, Some(runner), &hands, UNINSTALL_RERUN)).unwrap_err();
        assert!(e.contains("cannot be told from the one that added it") && e.contains("Guard's own store and its key are kept"), "{e}");
        assert_clean(&e, &path);
        let e = remove_locked(&path, &key, "aws-prod", |c| one(hand_back(just(c), Some(runner), &hands, REMOVE_RERUN))).unwrap_err();
        assert!(e.contains("cannot be told from the one that added it") && e.contains("still in Guard's own store"), "{e}");
        assert_clean(&e, &path);
        assert_eq!(fs::read(&path).unwrap(), before, "the store is kept whole");
        assert!(key.exists());
        for (uid, home) in &homes {
            assert_eq!(entries(home), 0, "nothing for user ID {uid}");
        }
        cleanup(&path, &homes);
    }

    /// A store sealed in the format from before GeneratedUIDs were
    /// recorded still opens: `add` writes it in the new format, the old
    /// entry as it was, and `remove` and uninstall hand each back.
    #[test]
    fn a_store_from_before_generated_uids_still_opens_and_works() {
        let runner = OWNER + 1;
        let homes = accounts("store-v1", &[OWNER, runner]);
        let find = find_in(&homes);
        let hands = Hands { find: &find, write: &write_as, verify: &verify_handback };
        let path = scratch("store-v1");
        let key = key_of(&path);
        let old = r#"{"version":1,"credentials":[{"label":"aws-prod","secret":"DECOY-SECRET","owner_uid":501,"move_in":{"provider":"aws","role":"decoy-role","session_policy":null}}]}"#;
        let mut s = parse(old).unwrap();
        write_store_at(&path, &key, &s).unwrap();
        assert_eq!(read_back(&path).version, control::broker_store::VERSION_WITHOUT_GUID);
        add_as_root((&path, &key), "gh", github(), Ok(runner.to_string()), &find, || Ok(()), || Ok("DECOY-SECRET-TWO".into())).unwrap();
        let stored = read_back(&path);
        assert_eq!(stored.version, VERSION);
        assert_eq!(stored.credentials[0], s.credentials.remove(0), "the old entry as it was");
        assert_eq!(stored.credentials[1].owner_guid, Some(guid_for(runner)));
        let given = remove_locked(&path, &key, "aws-prod", |c| one(hand_back(just(c), Some(runner), &hands, REMOVE_RERUN))).unwrap();
        assert_eq!(given.uid, OWNER);
        let done = uninstall_locked(&path, &key, |c| hand_back(c, None, &hands, UNINSTALL_RERUN)).unwrap();
        assert_eq!(done.given.unwrap().iter().map(|g| (g.uid, g.labels.clone())).collect::<Vec<_>>(), [(runner, vec!["gh".to_owned()])]);
        cleanup(&path, &homes);
    }

    /// A store right at `write_store_at`'s own byte cap still writes, one byte
    /// more is refused before anything touches disk. The 17 credentials here
    /// each sit comfortably under their own per-field cap
    /// (`MAX_SECRET_BYTES`), so this proves the AGGREGATE cap alone,
    /// never the per-field one. ASCII-only labels and secrets, so
    /// every byte added to a secret below is exactly one byte of
    /// rendered JSON, with no escaping to account for.
    #[test]
    fn a_store_right_at_the_byte_cap_writes_but_one_byte_more_is_refused() {
        let n = 17i64;
        let build = |extra_total: i64| -> Store {
            let per = extra_total / n;
            let rem = extra_total % n;
            let credentials = (0..n)
                .map(|i| {
                    let len = (1 + per + if i == 0 { rem } else { 0 }).max(1) as usize;
                    Credential { label: format!("c{i}"), secret: "x".repeat(len), owner_uid: None, owner_guid: None, move_in: None }
                })
                .collect();
            Store { version: VERSION, credentials }
        };
        let base = build(0).to_json().len() as i64;

        let path = scratch("byte-cap-fits");
        let fits = build(MAX_BYTES as i64 - base);
        assert_eq!(fits.to_json().len() as u64, MAX_BYTES);
        assert!(write_store_at(&path, &key_of(&path), &fits).is_ok(), "exactly at the cap must still write");
        let _ = fs::remove_dir_all(path.parent().unwrap());

        let path = scratch("byte-cap-over");
        let over = build(MAX_BYTES as i64 + 1 - base);
        assert_eq!(over.to_json().len() as u64, MAX_BYTES + 1);
        let e = write_store_at(&path, &key_of(&path), &over).unwrap_err();
        assert!(e.contains("more than"), "{e}");
        assert!(!path.exists(), "nothing was written when it would be over the cap");
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// A real concurrent-thread proof that the lock [`add_locked`] takes
    /// (the exact function `add_cmd` calls after its own root and
    /// session checks, since a test calling `admin::lock_in` directly, under
    /// its own lock file name, would only prove some OTHER, hand-rolled lock
    /// call works, never the one `add_cmd` actually takes) holds
    /// the whole read-modify-write span: two threads each call
    /// `add_locked` against the same store, [`pause_for_test`] forcing
    /// the interleave a missing or misplaced lock would lose work to.
    #[test]
    fn the_lock_stops_two_concurrent_adds_from_losing_one_another() {
        let path = scratch("lock-race-add");
        write_store_at(&path, &key_of(&path), &Store::default()).unwrap();
        let run_one = |label: &'static str, scope: Scope| {
            let path = path.clone();
            std::thread::spawn(move || add_locked(&path, &key_of(&path), label, "x", OWNER, scope).unwrap())
        };
        let a = run_one("one", aws());
        std::thread::sleep(std::time::Duration::from_millis(10));
        let b = run_one("two", github());
        a.join().unwrap();
        b.join().unwrap();
        let s = read_back(&path);
        let mut labels: Vec<_> = s.credentials.iter().map(|c| c.label.clone()).collect();
        labels.sort();
        assert_eq!(labels, vec!["one".to_owned(), "two".to_owned()]);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// The same proof as above, but across `add_locked` and
    /// [`remove_locked`] together, since there is a SECOND, separate way to
    /// lose the lock's protection: moving `remove_cmd`'s own lock to after its
    /// read, rather than deleting it outright. Starting from a store already
    /// holding "one" and "two", one thread adds "three" while another removes
    /// "one", at the same time; whichever genuinely runs first, the
    /// lock holding the other one out until it is done means the final
    /// store is "two" and "three" either way. Were either function's
    /// lock missing or misplaced, both threads would read the store
    /// before either had written it back, and whichever wrote last
    /// would silently overwrite the other's own change: either "three"
    /// is lost (the add's write never happened, by the remove's stale
    /// read of a store that never had "three" in it yet) or "one" comes
    /// back (the remove's write is overwritten by the add's own stale
    /// read, which still had "one" in it).
    #[test]
    fn the_lock_stops_a_concurrent_add_and_remove_from_losing_one_another() {
        let path = scratch("lock-race-add-remove");
        let mut s = Store::default();
        s.add("one", "x", OWNER, aws()).unwrap();
        s.add("two", "x", OWNER, github()).unwrap();
        write_store_at(&path, &key_of(&path), &s).unwrap();
        let add_path = path.clone();
        let add_thread = std::thread::spawn(move || add_locked(&add_path, &key_of(&add_path), "three", "x", OWNER, ssh()).unwrap());
        std::thread::sleep(std::time::Duration::from_millis(10));
        let remove_path = path.clone();
        let home = scratch_home("lock-race-add-remove");
        let remove_home = home.clone();
        let remove_thread = std::thread::spawn(move || {
            remove_locked(&remove_path, &key_of(&remove_path), "one", |c| write_handback(remove_home.to_str().unwrap(), just(c))).unwrap()
        });
        add_thread.join().unwrap();
        remove_thread.join().unwrap();
        let s = read_back(&path);
        let mut labels: Vec<_> = s.credentials.iter().map(|c| c.label.clone()).collect();
        labels.sort();
        assert_eq!(labels, vec!["three".to_owned(), "two".to_owned()], "neither call's own write was lost to the other's");
        let _ = fs::remove_dir_all(path.parent().unwrap());
        let _ = fs::remove_dir_all(&home);
    }

    /// The hand-back, proven directly on the writing function itself: every
    /// credential still in a decoy store is written out byte for byte, into a
    /// folder that is fresh and 0700, its one file mode 600.
    #[test]
    fn write_handback_writes_every_credential_byte_for_byte_into_a_fresh_0700_folder() {
        let home = std::env::temp_dir().join(format!("guard-broker-handback-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let credentials = vec![
            Credential { label: "aws-prod".into(), secret: "AKIA-decoy".into(), owner_uid: Some(OWNER), owner_guid: None, move_in: Some(aws()) },
            Credential { label: "git-decoy".into(), secret: "token-with-a-\ttab-and-\u{00e9}".into(), owner_uid: None, owner_guid: None, move_in: None },
        ];
        let dir = write_handback(home.to_str().unwrap(), all(&credentials)).unwrap();
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        let file = dir.join("credentials.json");
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        let restored = parse(&fs::read_to_string(&file).unwrap()).unwrap().credentials;
        assert_eq!(restored, credentials, "byte for byte, not just structurally equal");
        assert_eq!(restored[1].secret.as_bytes(), credentials[1].secret.as_bytes());
        let _ = fs::remove_dir_all(&home);
    }

    /// The folder `write_handback` makes, under its real,
    /// random name, and every file directly in it, those it writes and any
    /// the developer's own tools write beside them, are what the credential
    /// table protects, so a session's read of any is refused.
    #[test]
    fn the_hand_back_written_is_what_the_credential_table_protects() {
        use policy::Platform;
        let home = scratch_home("table");
        let credentials = vec![Credential { label: "aws-prod".into(), secret: "DECOY-SECRET".into(), owner_uid: Some(OWNER), owner_guid: None, move_in: Some(aws()) }];
        for contents in [all(&credentials)] {
            let dest = write_handback(home.to_str().unwrap(), contents).unwrap();
            let name = dest.file_name().unwrap().to_str().unwrap();
            let random = name.rsplit('-').next().unwrap();
            assert!(random.len() == 2 * HANDBACK_RANDOM_BYTES && random.bytes().all(|b| b.is_ascii_hexdigit()), "{name}");
            let at = format!("/Users/e2/{name}");
            let written: Vec<&str> = contents.files().iter().map(|(file, _)| *file).collect();
            assert_eq!(entries(&dest), written.len());
            for file in written.iter().copied().chain([".credentials.json.swp", "credentials.bak", "broker-store.sealed.sb-1234"]) {
                assert_eq!(policy::guarded_on(Platform::MacOs, &format!("{at}/{file}")), Some(policy::BROKER_HAND_BACK), "{at}/{file}");
            }
            assert_eq!(policy::holds_protected_on(Platform::MacOs, &at), Some(policy::BROKER_HAND_BACK), "{at}");
            assert_eq!(policy::guarded_on(Platform::MacOs, &format!("{at}/sub/credentials.json")), None, "only directly in it");
            fs::remove_dir_all(&dest).unwrap();
        }
        assert!(protected_home("/Users/e2"));
        let _ = fs::remove_dir_all(&home);
    }

    /// A name already taken, a folder or a link a session made first,
    /// is never used or touched; a fresh name is drawn and the hand-back
    /// goes ahead. Only a home where every name drawn is taken fails.
    #[test]
    fn a_hand_back_name_already_taken_is_passed_over_for_a_fresh_one() {
        let home = scratch_home("taken");
        let credentials = vec![Credential { label: "aws-prod".into(), secret: "DECOY-SECRET".into(), owner_uid: Some(OWNER), owner_guid: None, move_in: Some(aws()) }];
        let taken = home.join("taken-folder");
        fs::create_dir(&taken).unwrap();
        std::os::unix::fs::symlink(&taken, home.join("taken-link")).unwrap();
        let mut names = ["taken-folder", "taken-link", "fresh"].into_iter();
        let dest = write_handback_named(home.to_str().unwrap(), all(&credentials), || Ok(names.next().unwrap().to_owned())).unwrap();
        assert_eq!(dest, home.join("fresh"));
        verify_handback(&dest, all(&credentials)).unwrap();
        assert_eq!(entries(&taken), 0, "the folder taken first is left as it was");
        let e = write_handback_named(home.to_str().unwrap(), all(&credentials), || Ok("taken-folder".to_owned())).unwrap_err();
        assert!(e.contains("already taken"), "{e}");
        assert_ne!(fresh_handback_name().unwrap(), fresh_handback_name().unwrap(), "each name drawn is new");
        let _ = fs::remove_dir_all(&home);
    }

    /// A hand-back's files are made in the folder it opened, never at
    /// its name: one swapped for another, or for a link, after it was
    /// opened gets nothing.
    #[test]
    fn a_hand_backs_files_go_into_the_folder_it_opened() {
        let home = scratch_home("opened");
        let made = home.join("made");
        fs::create_dir(&made).unwrap();
        let d = fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY).open(&made).unwrap();
        let moved = home.join("moved");
        fs::rename(&made, &moved).unwrap();
        let elsewhere = home.join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        for swap in ["folder", "link"] {
            match swap {
                "folder" => fs::create_dir(&made).unwrap(),
                _ => std::os::unix::fs::symlink(&elsewhere, &made).unwrap(),
            }
            let file = format!("credentials-{swap}.json");
            write_into(&d, &[(file.as_str(), b"DECOY-SECRET")]).unwrap();
            assert_eq!(fs::read(moved.join(&file)).unwrap(), b"DECOY-SECRET", "{swap}");
            assert_eq!(fs::metadata(moved.join(&file)).unwrap().mode() & 0o777, 0o600, "{swap}");
            assert!(!made.join(&file).exists() && entries(&elsewhere) == 0, "{swap}: nothing at the name");
            let _ = fs::remove_dir(&made);
            let _ = fs::remove_file(&made);
        }
        let _ = fs::remove_dir_all(&home);
    }

    /// A new folder's files are made through [`write_into`], by
    /// name within the folder alone: a name that would leave it is refused,
    /// nothing is made outside, and the folder is removed.
    #[test]
    fn a_new_folders_files_are_made_within_it_alone() {
        let home = scratch_home("within");
        let dir = home.join("made");
        let e = write_folder(&dir, &[("../escaped", b"DECOY-SECRET")]).unwrap_err();
        assert!(e.contains("cannot write into") && !e.contains("DECOY-SECRET"), "{e}");
        assert!(!home.join("escaped").exists() && !dir.exists(), "{e}");
        let _ = fs::remove_dir_all(&home);
    }

    /// `src` with each string literal's text taken out, its quotes kept.
    fn without_strings(src: &str) -> String {
        let mut out = String::new();
        let mut chars = src.chars();
        let mut inside = false;
        while let Some(c) = chars.next() {
            match (inside, c) {
                (true, '\\') => {
                    chars.next();
                }
                (_, '"') => {
                    inside = !inside;
                    out.push(c);
                }
                (true, _) => {}
                (false, _) => out.push(c),
            }
        }
        out
    }

    /// The words in `s`.
    fn words(s: &str) -> Vec<&str> {
        s.split(|c: char| !c.is_alphanumeric() && c != '_').filter(|w| !w.is_empty()).collect()
    }

    /// Whether `line` binds `name`: by `let`, `if let` or `while let`, as a
    /// closure's parameter, in a match arm's pattern, or as a loop's.
    fn binds(line: &str, name: &str) -> bool {
        let has = |part: &str| words(part).contains(&name);
        let by_let = line.find("let ").is_some_and(|i| has(line[i + 4..].split(" = ").next().unwrap_or_default()));
        let by_closure = line.split('|').skip(1).step_by(2).any(has);
        let by_arm = line.contains("=>") && has(line.split("=>").next().unwrap_or_default());
        let by_loop = line.strip_prefix("for ").is_some_and(|l| has(l.split(" in ").next().unwrap_or_default()));
        by_let || by_closure || by_arm || by_loop
    }

    /// `add_cmd`, `remove_cmd` and
    /// `uninstall_cmd` run only as root, which no host test is, so their
    /// source is read, their strings left out: each hands its seam the real
    /// account database, session check, secret and hands, on the one line
    /// that calls it, and no other line names those, nor binds again a value
    /// it hands, by any form.
    #[test]
    fn add_remove_and_uninstall_hand_their_seams_the_real_checks_and_answer_with_them() {
        let src = include_str!("broker.rs");
        let body = |head: &str| -> Vec<String> {
            let start = src.find(head).unwrap_or_else(|| panic!("no {head}"));
            let end = src[start..].find("\n}\n").map_or(src.len(), |e| start + e);
            without_strings(&src[start..end]).lines().map(|l| l.trim().to_owned()).filter(|l| !l.is_empty() && !l.starts_with("//")).collect()
        };
        let at = "let at = (Path::new(control::paths::BROKER_STORE), Path::new(control::paths::BROKER_KEY));";
        type Seam<'a> = (&'a str, &'a str, &'a [&'a str], &'a [&'a str], &'a [&'a str]);
        let seams: [Seam<'_>; 3] = [
            (
                "fn add_cmd(",
                "let owner_uid = add_as_root(at, label, move_in, std::env::var(\"SUDO_UID\"), &account, outside_every_session, || read_secret_for_add(label))?;",
                &["account", "outside_every_session", "read_secret_for_add", "add_as_root"],
                &["at", "label", "move_in"],
                &["let [label, flag, scope] = args else {", "let move_in = parse_scope(scope)?;", at],
            ),
            (
                "fn remove_cmd(",
                "let given = remove_as_root(at, label, std::env::var(\"SUDO_UID\"), outside_every_session, &REAL_HANDS)?;",
                &["remove_as_root", "outside_every_session", "REAL_HANDS"],
                &["at", "label"],
                &["let [label] = args else {", at],
            ),
            (
                "fn uninstall_cmd(",
                "uninstall_as_root(at, fallback, &REAL_HANDS, |line| println!(\"{line}\"))",
                &["uninstall_as_root", "REAL_HANDS"],
                &["at", "fallback"],
                &["let fallback = match args {", at],
            ),
        ];
        for (head, call, functions, values, bindings) in seams {
            let lines = body(head);
            let call = without_strings(call);
            assert_eq!(lines.iter().filter(|l| **l == call).count(), 1, "{head}: {call}");
            for binding in bindings {
                assert_eq!(lines.iter().filter(|l| *l == binding).count(), 1, "{head}: {binding}");
            }
            for line in lines.iter().skip(1).filter(|l| **l != call && !bindings.contains(&l.as_str())) {
                assert!(!functions.iter().any(|f| words(line).contains(f)), "{head} names what it hands its seam elsewhere: {line}");
                assert!(!values.iter().any(|v| binds(line, v)), "{head} binds again what it hands its seam: {line}");
            }
        }
        assert_eq!(body("fn uninstall_cmd(").last(), Some(&without_strings("uninstall_as_root(at, fallback, &REAL_HANDS, |line| println!(\"{line}\"))")));
        // This shape names the function, and each binding form is seen.
        assert!(words("if let Some(outside_every_session) = Some(|| -> Result<(), String> { Ok(()) }) {").contains(&"outside_every_session"));
        for (line, name) in [
            ("if let Some(label) = other {", "label"),
            ("while let Some(label) = next() {", "label"),
            ("let f = |at| at;", "at"),
            ("Some(label) => go(label),", "label"),
            ("for label in labels {", "label"),
        ] {
            assert!(binds(line, name), "{line}");
        }
        assert!(!binds("println!(\"{label}\");", "label") && !binds("go(label) || stop(at)", "label"));
    }

    /// The session check refuses a caller in a session and a
    /// `guardd` that does not answer, and lets through one outside every
    /// session; `outside_every_session` asks the real `guardd` for it.
    #[test]
    fn the_session_check_refuses_a_session_and_a_guardd_that_does_not_answer() {
        use control::protocol::{Caller, GuardsSource, GuardsView, Status};
        let status = |session: Option<&str>| Status {
            pid: 812,
            version: "0.0.1".into(),
            started_unix: 1,
            run: "r".into(),
            mode: "enforce".into(),
            roots: Vec::new(),
            consumers: Vec::new(),
            protected_known: None,
            guards: GuardsView {
                file: None,
                source: GuardsSource::None,
                note: String::new(),
                exceptions: Vec::new(),
                pause_until_unix: None,
                unattributed: None,
                hosts: Vec::new(),
            },
            blocks_seen: 0,
            blocks_since_start: 0,
            caller: Caller { uid: OWNER, session: session.map(str::to_owned), kind: session.map(|_| model::AgentKind::ClaudeCode) },
            self_protection: true,
            self_protection_note: String::new(),
            listing: None,
            canaries: None,
            linux: None,
            network: None,
            identity_keys: None,
            other_process: None,
            session_root: None,
            path_lookalike: None,
            session_tools: None,
            disguise: None,
            records: None,
            analyser: None,
            handover: None,
            decision_log: None,
            hooks: None,
        };
        assert_eq!(outside_given(Ok(status(None))), Ok(()));
        let e = outside_given(Ok(status(Some("800.2")))).unwrap_err();
        assert!(e.contains("from inside an agent session") && e.contains("800.2"), "{e}");
        assert_eq!(outside_given(Err("no answer".into())), Err("no answer; guardd must answer to tell whether this runs in a session".to_owned()));
        let body = code_of(include_str!("broker.rs"), "fn outside_every_session(");
        assert_eq!(body, ["fn outside_every_session() -> Result<(), String> {", "outside_given(admin::status())"]);
    }

    /// `remove`, past its root check, judges the session before
    /// it hands anything back: refused there, the store is untouched and
    /// nothing is written; let through, the credential goes to its owner.
    #[test]
    fn remove_as_root_judges_the_session_before_it_hands_anything_back() {
        let homes = accounts("remove-as-root", &[OWNER]);
        let find = find_in(&homes);
        let hands = Hands { find: &find, write: &write_as, verify: &verify_handback };
        let path = scratch("remove-as-root");
        let key = key_of(&path);
        one_store(&path);
        let before = fs::read(&path).unwrap();
        let e = remove_as_root((&path, &key), "aws-prod", Ok(OWNER.to_string()), || Err("in a session".into()), &hands).unwrap_err();
        assert_eq!(e, "in a session");
        assert_eq!(fs::read(&path).unwrap(), before, "the store is untouched");
        assert_eq!(entries(&home_of(&homes, OWNER)), 0, "nothing was handed back");
        let given = remove_as_root((&path, &key), "aws-prod", Ok(OWNER.to_string()), || Ok(()), &hands).unwrap();
        assert_eq!((given.uid, given.labels.as_slice()), (OWNER, &["aws-prod".to_owned()][..]));
        assert_eq!(read_back(&path).credentials.iter().map(|c| c.label.as_str()).collect::<Vec<_>>(), ["gh"]);
        cleanup(&path, &homes);
    }

    /// The stage runs with the developer's user and group IDs, set
    /// before it starts: a stand-in run as this test's own account says
    /// whose IDs it has, and one given any other user or group ID is never
    /// started at all, since only root may take them.
    #[test]
    fn the_hand_back_stage_runs_with_the_developers_own_user_and_group_ids() {
        // SAFETY: getuid, geteuid and getgid have no preconditions.
        let (uid, euid, gid) = unsafe { (libc::getuid(), libc::geteuid(), libc::getgid()) };
        if euid == 0 {
            return;
        }
        let dir = scratch_home("run-as");
        let exe = dir.join("stage");
        fs::write(&exe, "#!/bin/sh\n/bin/cat > /dev/null\necho \"$(/usr/bin/id -u):$(/usr/bin/id -g)\"\n").unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
        let me = Developer { uid, gid, home: dir.to_str().unwrap().to_owned(), guid: Generated::NoneOfItsOwn };
        assert_eq!(run_as(&exe, &me, Contents::Credentials(&[])), Ok(PathBuf::from(format!("{uid}:{gid}"))));
        for dev in [Developer { uid: uid + 1, ..me.clone() }, Developer { gid: 4_000_000_000, ..me.clone() }] {
            let e = run_as(&exe, &dev, Contents::Credentials(&[])).unwrap_err();
            assert!(e.contains("cannot write as uid"), "{dev:?}: {e}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// The stage refuses to run as root before it reads anything, and
    /// writes nothing; run as the developer, it writes their hand-back.
    #[test]
    fn the_hand_back_stage_refuses_to_run_as_root() {
        let homes = accounts("stage-root", &[OWNER]);
        let find = find_in(&homes);
        let credentials = vec![Credential { label: "aws-prod".into(), secret: "DECOY-SECRET".into(), owner_uid: Some(OWNER), owner_guid: None, move_in: Some(aws()) }];
        let input = || Ok(serde_json::to_vec(&credentials).unwrap());
        let unread = || -> Result<Vec<u8>, String> { panic!("the stage read its input as root") };
        let e = stage_as(true, Ok(()), OWNER, &find, unread).unwrap_err();
        assert!(e.contains("never root's"), "{e}");
        assert_eq!(entries(&home_of(&homes, OWNER)), 0, "nothing was written");
        let dest = stage_as(false, Ok(()), OWNER, &find, input).unwrap();
        assert!(dest.starts_with(home_of(&homes, OWNER)));
        verify_handback(&dest, all(&credentials)).unwrap();
        let _ = fs::remove_dir_all(home_of(&homes, OWNER));
    }

    /// The stage, run by anyone but root's own
    /// `remove` or uninstall, a session included, is refused before it reads
    /// anything, writes nothing, and says what it saw. Its parent must run
    /// the installed `guard`'s very file, by any of its names, be root in
    /// both its effective and real user, not launchd, and still its parent
    /// once read.
    #[test]
    fn a_hand_back_stage_not_started_by_root_is_refused() {
        let homes = accounts("stage-not-by-root", &[OWNER]);
        let find = find_in(&homes);
        let seen = "its parent, pid 4242, runs /bin/zsh as effective user 0 and real user 0";
        let unread = || -> Result<Vec<u8>, String> { panic!("the stage read its input though root did not start it") };
        let e = stage_as(false, Err(seen.to_owned()), OWNER, &find, unread).unwrap_err();
        assert_eq!(e, format!("this stage is run only by Guard's own remove or uninstall, as root; {seen}"));
        assert_eq!(entries(&home_of(&homes, OWNER)), 0, "nothing was written");
        let dir = scratch_home("parent-identity");
        let installed = dir.join("guard");
        fs::write(&installed, "a stand-in for the installed guard").unwrap();
        let (link, copy) = (dir.join("other-name"), dir.join("copy-of-guard"));
        fs::hard_link(&installed, &link).unwrap();
        fs::copy(&installed, &copy).unwrap();
        let runs = |program: &Path, euid, ruid| Process { euid, ruid, program: program.to_str().unwrap().to_owned() };
        assert_eq!(root_parent(4242, Some(&runs(&installed, 0, 0)), 4242, &installed), Ok(()));
        assert_eq!(root_parent(4242, Some(&runs(&link, 0, 0)), 4242, &installed), Ok(()), "the same file by a hard link's name");
        for (p, why) in [
            (runs(&installed, OWNER, OWNER), "a parent not root's"),
            (runs(&installed, 0, OWNER), "a parent a set-uid program made root"),
            (runs(&installed, OWNER, 0), "root's, acting as another account"),
            (runs(&copy, 0, 0), "a copy of guard"),
            (runs(Path::new("/bin/zsh"), 0, 0), "another program of root's"),
            (runs(&dir.join("gone"), 0, 0), "a program whose name is gone"),
        ] {
            let e = root_parent(4242, Some(&p), 4242, &installed).unwrap_err();
            assert_eq!(e, format!("its parent, pid 4242, runs {} as effective user {} and real user {}", p.program, p.euid, p.ruid), "{why}");
        }
        assert_eq!(root_parent(4242, None, 4242, &installed), Err("its parent, pid 4242, cannot be read".to_owned()));
        for (parent, again) in [(4242, 1), (1, 1)] {
            let e = root_parent(parent, Some(&runs(&installed, 0, 0)), again, &installed).unwrap_err();
            assert_eq!(e, format!("its parent, pid {parent}, is launchd or has ended"));
        }
        let _ = fs::remove_dir_all(&dir);
        // SAFETY: geteuid, getuid and getppid have no preconditions.
        let (me, real, parent) = unsafe { (libc::geteuid(), libc::getuid(), libc::getppid()) };
        if cfg!(target_os = "macos") {
            let launchd = process_of(1);
            assert_eq!(launchd.as_ref().map(|p| p.euid), Some(0), "root's launchd, read from another account");
            assert_eq!(launchd, Some(Process { euid: 0, ruid: 0, program: "/sbin/launchd".into() }));
            assert_eq!(process_of(parent).map(|p| (p.euid, p.ruid)), Some((me, real)), "this test's own parent");
        }
        if me != 0 {
            let e = started_by_root().unwrap_err();
            assert!(e.starts_with(&format!("its parent, pid {parent}, ")), "this test's own parent is not root's guard: {e}");
        }
        let src = include_str!("broker.rs");
        let start = src.find("fn hand_back_stage(").unwrap();
        let body = &src[start..start + src[start..].find("\n}\n").unwrap()];
        assert!(body.contains("let dir = stage_as(admin::is_root(), started_by_root(), uid, &account, || {"), "the stage judges its real parent");
        let _ = fs::remove_dir_all(home_of(&homes, OWNER));
    }

    /// The code lines of `src`'s function whose head is `head`, its comments
    /// and blank lines left out, trimmed.
    fn code_of(src: &'static str, head: &str) -> Vec<&'static str> {
        let start = src.find(head).unwrap_or_else(|| panic!("no {head}"));
        let end = src[start..].find("\n}\n").map_or(src.len(), |e| start + e);
        src[start..end].lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("//")).collect()
    }

    /// For each call of the function `name` in `code`, not its definition, the
    /// first character after its closing parenthesis, blanks skipped.
    fn after_calls(code: &str, name: &str) -> Vec<char> {
        let mut out = Vec::new();
        let mut from = 0;
        while let Some(at) = code[from..].find(name).map(|i| from + i) {
            let open = at + name.len();
            from = open;
            let joined = code[..at].chars().next_back().is_some_and(|c| c.is_alphanumeric() || c == '_');
            if joined || !code[open..].starts_with('(') || code[..at].trim_end().ends_with("fn") {
                continue;
            }
            let mut depth = 0usize;
            let close = code[open..].char_indices().find_map(|(i, c)| {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(open + i + 1);
                        }
                    }
                    _ => {}
                }
                None
            });
            out.push(close.and_then(|c| code[c..].trim_start().chars().next()).unwrap_or('!'));
        }
        out
    }

    /// The stage reads its parent once, takes nothing for it
    /// where it cannot be read, and reads its pid twice; every list
    /// read in this module is `control::trust::acl_or_refuse`'s, tested by
    /// behaviour there, its answer, and the key folder's, taken whole by `?`
    /// straight after the call.
    #[test]
    fn the_parent_and_every_access_control_list_are_read_failing_closed() {
        let src = include_str!("broker.rs");
        let body = code_of(src, "fn started_by_root(");
        assert_eq!(
            body,
            [
                "fn started_by_root() -> Result<(), String> {",
                "let parent = unsafe { libc::getppid() };",
                "let read = process_of(parent);",
                "root_parent(parent, read.as_ref(), unsafe { libc::getppid() }, Path::new(control::paths::GUARD))",
            ]
        );
        let code = src.split("\n#[cfg(test)]\nmod tests {").next().unwrap();
        assert_eq!(after_calls(code, "has_acl"), Vec::<char>::new(), "no list is read another way");
        assert_eq!(after_calls(code, "acl_or_refuse"), ['?', '?']);
        assert_eq!(after_calls(code, "folder_has_acl"), ['?']);
        assert_eq!(after_calls("acl_or_refuse(&f, r).or_else(|_| Ok::<bool, String>(false))?", "acl_or_refuse"), ['.']);
    }

    /// A process is read only where both its short BSD info and its path
    /// are read whole and are its own; a path that cannot be read is no
    /// program, never another's.
    #[test]
    fn a_process_is_read_only_where_every_read_of_it_is_whole() {
        let short = |got, pid| Short { got, size: 64, pid, euid: 0, ruid: 0 };
        let path = || b"/sbin/launchd\0\0\0".to_vec();
        assert_eq!(parse_process(1, short(64, 1), 13, path()), Some(Process { euid: 0, ruid: 0, program: "/sbin/launchd".into() }));
        for (why, n) in [("a path read that failed", 0), ("a path read that errs", -1)] {
            assert_eq!(parse_process(1, short(64, 1), n, path()), None, "{why}");
        }
        assert_eq!(parse_process(1, short(32, 1), 13, path()), None, "a short info read short");
        assert_eq!(parse_process(1, short(64, 2), 13, path()), None, "another process's info");
        assert_eq!(parse_process(1, short(64, 1), 2, vec![0xff, 0xfe]), None, "a path that is not text");
    }

    /// A parent a set-uid program made root, `top` run by this test's
    /// own account, reads as effective root but real user this account's,
    /// and is refused as a stage's parent.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_parent_a_set_uid_program_made_root_is_refused() {
        use std::os::unix::fs::MetadataExt;
        let top = Path::new("/usr/bin/top");
        // SAFETY: getuid has no preconditions.
        let me = unsafe { libc::getuid() };
        if me == 0 || !fs::metadata(top).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o4000 != 0) {
            eprintln!("skipped: /usr/bin/top is not set-uid root here, or this test runs as root");
            return;
        }
        let mut child = std::process::Command::new(top)
            .args(["-l", "30", "-s", "1"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = i32::try_from(child.id()).unwrap();
        let read = process_of(pid);
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(read, Some(Process { euid: 0, ruid: me, program: "/usr/bin/top".into() }));
        let e = root_parent(pid, read.as_ref(), pid, top).unwrap_err();
        assert!(e.ends_with(&format!("as effective user 0 and real user {me}")), "not root in its real user, though running the program asked for: {e}");
    }

    /// An owner's lookup that fails is not taken for a missing account,
    /// so a credential never falls back to another account by a fault of
    /// the account database: the hand-back is refused, nothing written.
    #[test]
    fn an_owner_whose_lookup_fails_is_refused_never_given_to_another() {
        let runner = OWNER + 1;
        let homes = accounts("lookup-fails", &[runner]);
        let stand_in = find_in(&homes);
        let find = |uid: u32| if uid == OWNER { Err("the account database did not answer".to_owned()) } else { stand_in(uid) };
        let hands = Hands { find: &find, write: &write_as, verify: &verify_handback };
        let path = scratch("lookup-fails");
        let s = one_store(&path);
        let before = fs::read(&path).unwrap();
        let e = uninstall_locked(&path, &key_of(&path), |c| hand_back(c, Some(runner), &hands, UNINSTALL_RERUN)).unwrap_err();
        assert!(e.contains("did not answer") && e.contains("kept"), "{e}");
        let e = remove_locked(&path, &key_of(&path), &s.credentials[0].label, |c| one(hand_back(just(c), Some(runner), &hands, REMOVE_RERUN))).unwrap_err();
        assert!(e.contains("did not answer"), "{e}");
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(entries(&home_of(&homes, runner)), 0, "nothing went to the account named instead");
        cleanup(&path, &homes);
    }

    /// A key left behind once the store is handed back and removed
    /// is said as exactly that, after where everything went, never as a
    /// hand-back that did not finish.
    #[test]
    fn uninstall_says_exactly_what_is_removed_when_the_key_is_left() {
        let runner = OWNER + 1;
        let homes = accounts("key-left", &[OWNER]);
        let find = find_in(&homes);
        let hands = Hands { find: &find, write: &write_as, verify: &verify_handback };
        let path = scratch("key-left");
        let key = key_of(&path);
        one_store(&path);
        let key_dir = key.parent().unwrap().to_owned();
        let other = key_dir.join("other");
        fs::write(&other, "not the key").unwrap();
        let done = uninstall_locked(&path, &key, |c| hand_back(c, Some(runner), &hands, UNINSTALL_RERUN)).unwrap();
        let left = done.key_left.clone().unwrap();
        assert!(left.starts_with("the store and its key are removed, but the key's folder") && left.contains(&key_dir.display().to_string()), "{left}");
        assert!(!path.exists() && !key.exists() && other.exists());
        let said = said_of(&done);
        let dest = &done.given.as_ref().unwrap()[0].dest;
        assert!(said[0].contains(&dest.join("credentials.json").display().to_string()), "{said:?}");
        assert_eq!(said.last().unwrap(), &format!("broker: {left}"));
        assert!(!said.iter().any(|l| l == "broker: the store and its key are removed"), "{said:?}");
        cleanup(&path, &homes);
    }

    /// The uninstall stage says every line, then fails where the key or
    /// its folder is left, so that `guard-setup` stops; with nothing left, it
    /// succeeds.
    #[test]
    fn the_uninstall_stage_fails_once_all_is_said_where_the_key_is_left() {
        let homes = accounts("stage-key-left", &[OWNER]);
        let find = find_in(&homes);
        let hands = Hands { find: &find, write: &write_as, verify: &verify_handback };
        for left in [true, false] {
            let path = scratch(&format!("stage-key-left-{left}"));
            let key = key_of(&path);
            one_store(&path);
            if left {
                fs::write(key.parent().unwrap().join("other"), "not the key").unwrap();
            }
            let mut said = Vec::new();
            let result = uninstall_as_root((&path, &key), None, &hands, |line| said.push(line.to_owned()));
            assert_eq!(result.is_err(), left, "{said:?}");
            assert!(!path.exists() && !key.exists(), "{left}");
            assert!(said[0].contains("credential(s) kept"), "{said:?}");
            let last = said.last().unwrap();
            assert_eq!(last.contains("the key's folder") && last.contains("could not be"), left, "{said:?}");
            let _ = fs::remove_dir_all(path.parent().unwrap());
        }
        let _ = fs::remove_dir_all(home_of(&homes, OWNER));
    }

    /// Whatever goes wrong while writing a hand-back folder, the message
    /// that comes back must never carry a secret's own text: forced here
    /// by giving `write_handback` a file, not a folder, as `home`, so
    /// `DirBuilder::create` fails before anything is written.
    #[test]
    fn write_handback_errors_never_contain_a_secret_value() {
        let home = std::env::temp_dir().join(format!("guard-broker-handback-err-test-{}", std::process::id()));
        let _ = fs::remove_file(&home);
        fs::write(&home, "not a folder").unwrap();
        let credentials = vec![Credential { label: "l".into(), secret: "VERY-SECRET-VALUE".into(), owner_uid: Some(OWNER), owner_guid: None, move_in: Some(aws()) }];
        let e = write_handback(home.to_str().unwrap(), all(&credentials)).unwrap_err();
        assert!(!e.contains("VERY-SECRET-VALUE"), "{e}");
        let _ = fs::remove_file(&home);
    }
}
