//! Who is at the other end of a loopback connection, and whether it is the
//! model server the configuration names.
//!
//! Loopback is not an identity. Any process on the Mac, a session's among
//! them, can listen on a loopback port the server has left free, and would
//! then read every window sent and choose every verdict. So after the
//! connection is made and before a byte is sent, the analyser finds every
//! process that holds the server's end of this very connection: the TCP
//! socket whose local address is the connection's peer and whose foreign
//! address is the connection's own, found by listing every process's sockets
//! with the reader `guardd` shares (`crates/sockets`). A listing that does
//! not read every process whole, in time, finds no holder. Each holder's
//! audit token is read, and each must:
//!
//! - run as the configured account, by effective and real user ID;
//! - have code the kernel counts valid, under the hardened runtime, never
//!   debugged and not debuggable (`csops` status flags);
//! - satisfy a code requirement checked by the Security framework against
//!   the running image (`SecCodeCheckValidity`): signed through Apple's
//!   certificate authority by the configured team, with the configured
//!   signing identifier, and holding no entitlement that lets a library or a
//!   `DYLD_` variable load other code into it or lets another process debug
//!   it.
//!
//! On Linux there is no code signing, so the server is named by the account
//! it runs as and the SHA-256 of the file it runs, and its holders are found
//! in `/proc` (`crate::proc_peer`).
//!
//! The holders are then listed again, and the check passes only when a
//! listing finds holders and every one of them is an image already judged
//! (same pid and pidversion). Anything that cannot be read, or a deadline
//! that passes first, fails the call, and nothing is sent. The check
//! proves only that every holder at the time ran as the configured
//! account under a signature it verified, so nothing else can read a
//! window or choose a verdict; it does not prove that the same process
//! still holds the socket afterwards, which model the server runs, or
//! what the server does with a request once it has it.

use std::net::SocketAddr;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use model::ProcessToken;

/// What the configuration says the model server is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expected {
    /// The account it runs as, by name, and that account's user ID.
    pub user: String,
    pub uid: u32,
    /// The Apple team that signed it: ten capital letters and digits.
    pub team_id: String,
    /// Its signing identifier.
    pub signing_id: String,
    /// On Linux, instead of the two before: the SHA-256 of the file it runs.
    pub sha256: Option<[u8; 32]>,
}

/// Entitlements that let other code into a process, or let another process
/// debug it: a `DYLD_` variable, a library not signed by the same team, a
/// debugger. A server that holds any of them is refused, since a session
/// running as the server's account could then load its own code into a
/// genuine server.
const LOADS_OTHER_CODE: [&str; 3] = [
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.get-task-allow",
];

/// The user ID of the account named `user`, from the account database.
pub fn uid_of(user: &str) -> Result<u32, String> {
    sys::uid_of(user)
}

impl Expected {
    /// The server's identity, with `user` looked up in the account database.
    pub fn new(user: &str, team_id: &str, signing_id: &str) -> Result<Expected, String> {
        let uid = sys::uid_of(user)?;
        Expected::with_uid(user, uid, team_id, signing_id)
    }

    /// The server's identity, with the account's user ID given.
    pub fn with_uid(user: &str, uid: u32, team_id: &str, signing_id: &str) -> Result<Expected, String> {
        if user.is_empty() || user.len() > 255 || !user.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(format!("server user {user:?} is not an account name"));
        }
        if team_id.len() != 10 || !team_id.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) {
            return Err(format!("server team_id {team_id:?} is not ten capital letters and digits"));
        }
        if signing_id.is_empty() || signing_id.len() > 255 || !signing_id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
            return Err(format!("server signing_id {signing_id:?} is not a signing identifier (letters, digits, dot, dash, underscore)"));
        }
        Ok(Expected { user: user.to_owned(), uid, team_id: team_id.to_owned(), signing_id: signing_id.to_owned(), sha256: None })
    }

    /// The server's identity as a file's digest, 64 hex digits, with the
    /// account's user ID given.
    pub fn with_digest(user: &str, uid: u32, sha256: &str) -> Result<Expected, String> {
        if user.is_empty() || user.len() > 255 || !user.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(format!("server user {user:?} is not an account name"));
        }
        let digest = crate::proc_peer::from_hex(sha256).ok_or_else(|| format!("server sha256 {sha256:?} is not 64 hex digits"))?;
        Ok(Expected { user: user.to_owned(), uid, team_id: String::new(), signing_id: String::new(), sha256: Some(digest) })
    }

    /// The code requirement the server's running image must satisfy, in
    /// Apple's code requirement language. The team and identifier hold only
    /// the characters `with_uid` allows, so they cannot end the quotes.
    pub fn requirement(&self) -> String {
        let mut r = format!(
            "anchor apple generic and certificate leaf[subject.OU] = \"{}\" and identifier \"{}\"",
            self.team_id, self.signing_id
        );
        for e in LOADS_OTHER_CODE {
            r.push_str(&format!(" and !(entitlement[\"{e}\"] exists)"));
        }
        r
    }
}

/// Why the check did not pass.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// The deadline passed before it could finish.
    Deadline,
    /// The server's end is held by a process that is not the configured
    /// server, or could not be judged.
    NotTheServer(String),
}

/// Check the server's end of the connection from `local` to `peer` against
/// `expected`, by `deadline`.
pub fn verify(local: SocketAddr, peer: SocketAddr, expected: &Expected, deadline: Instant) -> Result<(), Refused> {
    let expected = expected.clone();
    verify_with(local, peer, deadline, move |token| sys::judge(token, &expected))
}

/// As `verify`, with each holder judged by `judge`. The work runs on a
/// thread of its own, so that a Security framework call that blocks holds
/// only that thread: the call gives up at the deadline, and the thread is
/// left to finish alone.
pub fn verify_with(
    local: SocketAddr,
    peer: SocketAddr,
    deadline: Instant,
    judge: impl Fn(ProcessToken) -> Result<(), String> + Send + 'static,
) -> Result<(), Refused> {
    let (tx, rx) = mpsc::channel();
    thread::Builder::new()
        .name("analyse-peer".into())
        .spawn(move || {
            let _ = tx.send(scan_and_judge(local, peer, deadline, &judge));
        })
        .map_err(|e| Refused::NotTheServer(format!("cannot start the check: {e}")))?;
    rx.recv_timeout(deadline.saturating_duration_since(Instant::now())).unwrap_or(Err(Refused::Deadline))
}

/// The longest wait between listings while the server has not yet taken the
/// connection off its listening socket.
const MAX_WAIT: Duration = Duration::from_millis(50);

fn scan_and_judge(local: SocketAddr, peer: SocketAddr, deadline: Instant, judge: &dyn Fn(ProcessToken) -> Result<(), String>) -> Result<(), Refused> {
    let mut judged: Vec<ProcessToken> = Vec::new();
    let mut wait = Duration::from_millis(1);
    loop {
        if Instant::now() >= deadline {
            return Err(Refused::Deadline);
        }
        // Until the server accepts the connection, its end is in the
        // listening socket's queue, in no process's table.
        let holders = sys::holders(peer, local, deadline).unwrap_or_default();
        let mut settled = !holders.is_empty();
        let mut judged_now = false;
        for pid in holders {
            // A process that ended, or changed, since it was listed is read
            // again in the next listing.
            let Some(token) = sys::token(pid) else {
                settled = false;
                continue;
            };
            if judged.iter().any(|t| t.key == token.key) {
                continue;
            }
            settled = false;
            judge(token).map_err(|why| Refused::NotTheServer(format!("process {pid} holds the server's end of the connection: {why}")))?;
            judged.push(token);
            judged_now = true;
        }
        if settled {
            return Ok(());
        }
        if judged_now {
            // List again at once, so the judgement is bracketed by listings.
            continue;
        }
        thread::sleep(wait.min(deadline.saturating_duration_since(Instant::now())));
        wait = (wait * 2).min(MAX_WAIT);
    }
}

/// Every process holding a TCP socket whose local address is `local` and
/// foreign address is `foreign`, listed by `deadline`. None if the
/// processes cannot be listed, or a listing does not read every one whole
/// in time, so that a holder it missed is never taken for none. A process
/// this one may not read, as another account's is to anyone but root,
/// shows no sockets.
#[cfg(target_os = "macos")]
fn sockets_holders(local: SocketAddr, foreign: SocketAddr, deadline: Instant) -> Option<Vec<i32>> {
    let scan = sockets::internet(sockets::Whose::All, deadline)?;
    if !scan.whole() {
        return None;
    }
    let mut out: Vec<i32> = scan
        .held
        .iter()
        .filter(|h| h.socket.proto == sockets::Proto::Tcp && (h.socket.local, h.socket.foreign) == (local, foreign))
        .map(|h| h.pid)
        .collect();
    out.dedup();
    Some(out)
}

#[cfg(target_os = "macos")]
mod sys {
    use std::ffi::{CString, c_char, c_int, c_uint, c_void};
    use std::net::SocketAddr;
    use std::ptr;
    use std::time::Instant;

    use model::ProcessToken;

    use super::Expected;

    /// The user ID of the account named `user`.
    pub(super) fn uid_of(user: &str) -> Result<u32, String> {
        super::account_uid(user)
    }

    /// Every process holding the server's end of the connection.
    pub(super) fn holders(local: SocketAddr, foreign: SocketAddr, deadline: Instant) -> Option<Vec<i32>> {
        super::sockets_holders(local, foreign, deadline)
    }

    /// A key for `pid` that changes when another process takes its number.
    pub(super) fn token(pid: i32) -> Option<ProcessToken> {
        sockets::pid_token(pid)
    }

    /// From `kern/cs_blobs.h` in the macOS 26 SDK's Kernel framework: the
    /// code-signing status flags of a running image.
    const CS_OPS_STATUS: c_uint = 0;
    const CS_VALID: u32 = 0x0000_0001;
    const CS_GET_TASK_ALLOW: u32 = 0x0000_0004;
    const CS_RUNTIME: u32 = 0x0001_0000;
    const CS_DEBUGGED: u32 = 0x1000_0000;

    unsafe extern "C" {
        /// libsystem_kernel's wrapper of the `csops_audittoken` system call,
        /// as `es-client`'s seed uses it. It answers only for the image
        /// `token` names.
        fn csops_audittoken(pid: libc::pid_t, ops: c_uint, useraddr: *mut c_void, usersize: usize, token: *mut [u32; 8]) -> c_int;
    }

    /// The kernel's code-signing status flags for the image `token` names.
    fn cs_status(token: ProcessToken) -> Option<u32> {
        let mut flags: u32 = 0;
        let mut raw = token.fields();
        // SAFETY: `flags` is writable for its four bytes, the size of the
        // status CS_OPS_STATUS copies out, and `raw` is an audit token,
        // which the call only reads.
        let rc = unsafe { csops_audittoken(token.key.pid as libc::pid_t, CS_OPS_STATUS, (&raw mut flags).cast(), size_of::<u32>(), &mut raw) };
        (rc == 0).then_some(flags)
    }

    /// Whether the image `token` names is the server `expected` describes.
    pub(super) fn judge(token: ProcessToken, expected: &Expected) -> Result<(), String> {
        if expected.sha256.is_some() {
            return Err("a Mac checks a signing identity, not the digest of a file".into());
        }
        let ruid = token.users.ruid;
        if token.users.euid != expected.uid || ruid != expected.uid {
            return Err(format!("it runs as user ID {} (real {ruid}), not {}'s, {}", token.users.euid, expected.user, expected.uid));
        }
        let flags = cs_status(token).ok_or("its code-signing status cannot be read")?;
        if flags & CS_VALID == 0 {
            return Err("the kernel does not count its code valid".into());
        }
        if flags & CS_RUNTIME == 0 {
            return Err("it does not run under the hardened runtime, so other code may have been loaded into it".into());
        }
        if flags & (CS_DEBUGGED | CS_GET_TASK_ALLOW) != 0 {
            return Err("it may be debugged, or has been".into());
        }
        satisfies(token, &expected.requirement())
    }

    // The Security framework's interface to a running process's code
    // signature, and the Core Foundation calls it needs, as `es-client`'s
    // seed declares them.

    type CFTypeRef = *const c_void;
    type CFIndex = isize;

    /// A dictionary's callbacks, only ever passed by address.
    #[repr(C)]
    struct CallBacks {
        _opaque: [u8; 0],
    }

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFTypeDictionaryKeyCallBacks: CallBacks;
        static kCFTypeDictionaryValueCallBacks: CallBacks;
        fn CFDataCreate(allocator: CFTypeRef, bytes: *const u8, length: CFIndex) -> CFTypeRef;
        fn CFDictionaryCreate(
            allocator: CFTypeRef,
            keys: *const CFTypeRef,
            values: *const CFTypeRef,
            count: CFIndex,
            key_callbacks: *const CallBacks,
            value_callbacks: *const CallBacks,
        ) -> CFTypeRef;
        fn CFStringCreateWithCString(allocator: CFTypeRef, s: *const c_char, encoding: u32) -> CFTypeRef;
        fn CFRelease(cf: CFTypeRef);
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecGuestAttributeAudit: CFTypeRef;
        fn SecCodeCopyGuestWithAttributes(host: CFTypeRef, attributes: CFTypeRef, flags: u32, guest: *mut CFTypeRef) -> i32;
        fn SecRequirementCreateWithString(text: CFTypeRef, flags: u32, requirement: *mut CFTypeRef) -> i32;
        fn SecCodeCheckValidity(code: CFTypeRef, flags: u32, requirement: CFTypeRef) -> i32;
    }

    /// A Core Foundation object this code holds a reference to, released
    /// when dropped.
    struct Owned(CFTypeRef);

    impl Owned {
        /// Null is no object. Built only when not null: an `Owned` of null,
        /// even one built and dropped at once, would release null, and
        /// CFRelease stops the process on that.
        fn new(r: CFTypeRef) -> Option<Owned> {
            if r.is_null() { None } else { Some(Owned(r)) }
        }
    }

    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: the reference came from a Create or Copy call, which
            // gave it to this code, and is released only here.
            unsafe { CFRelease(self.0) }
        }
    }

    /// The running code of the image `token` names.
    fn guest(token: ProcessToken) -> Option<Owned> {
        let raw = token.fields();
        let length = CFIndex::try_from(size_of_val(&raw)).ok()?;
        // SAFETY: `raw` is readable for `length` bytes, which the data
        // copies; a null allocator is the default one.
        let data = Owned::new(unsafe { CFDataCreate(ptr::null(), raw.as_ptr().cast(), length) })?;
        // SAFETY: a framework constant, set when the framework loads.
        let keys = [unsafe { kSecGuestAttributeAudit }];
        let values = [data.0];
        // SAFETY: one key and one value, both valid objects; the standard
        // callbacks retain them for the dictionary.
        let attributes = Owned::new(unsafe {
            CFDictionaryCreate(
                ptr::null(),
                keys.as_ptr(),
                values.as_ptr(),
                1,
                &raw const kCFTypeDictionaryKeyCallBacks,
                &raw const kCFTypeDictionaryValueCallBacks,
            )
        })?;
        let mut code: CFTypeRef = ptr::null();
        // SAFETY: a null host asks the kernel, `attributes` is a valid
        // dictionary, and on success `code` holds a reference this code
        // owns.
        if unsafe { SecCodeCopyGuestWithAttributes(ptr::null(), attributes.0, 0, &mut code) } != 0 {
            return None;
        }
        Owned::new(code)
    }

    /// Whether the running code of the image `token` names is valid and
    /// satisfies `requirement`, by `SecCodeCheckValidity` with the default
    /// flags, which checks the signature, the kernel's dynamic validity and
    /// the requirement, and which the SDK's header says is secure against
    /// changes to the code's file on disk.
    pub(super) fn satisfies(token: ProcessToken, requirement: &str) -> Result<(), String> {
        let text = CString::new(requirement).map_err(|_| "the requirement holds a NUL".to_owned())?;
        // SAFETY: `text` is a C string in UTF-8; a null allocator is the
        // default one.
        let text = Owned::new(unsafe { CFStringCreateWithCString(ptr::null(), text.as_ptr(), K_CF_STRING_ENCODING_UTF8) })
            .ok_or("the requirement cannot be made a string")?;
        let mut req: CFTypeRef = ptr::null();
        // SAFETY: `text` is a valid string, and on success `req` holds a
        // reference this code owns.
        let rc = unsafe { SecRequirementCreateWithString(text.0, 0, &mut req) };
        let req = Owned::new(req);
        let req = req.filter(|_| rc == 0).ok_or_else(|| format!("the code requirement does not compile (status {rc})"))?;
        let code = guest(token).ok_or("its running code cannot be read")?;
        // SAFETY: `code` and `req` are valid objects this code owns.
        match unsafe { SecCodeCheckValidity(code.0, 0, req.0) } {
            0 => Ok(()),
            rc => Err(format!("its code is not the configured server's (Security framework status {rc})")),
        }
    }

    #[cfg(test)]
    pub(super) fn name_of(uid: u32) -> String {
        let mut buf = vec![0 as c_char; 1 << 14];
        // SAFETY: as in `uid_of`.
        let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::passwd = ptr::null_mut();
        // SAFETY: `pw` and `found` are writable, and `buf` is writable for
        // its length, which the call is told.
        let rc = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut found) };
        assert!(rc == 0 && !found.is_null(), "no account for uid {uid}");
        // SAFETY: on success pw_name points at a C string in `buf`.
        unsafe { std::ffi::CStr::from_ptr(pw.pw_name) }.to_string_lossy().into_owned()
    }
}

/// Elsewhere there is no way to identify the server, so every call fails.
/// The user ID of the account named `user`, from the account database.
fn account_uid(user: &str) -> Result<u32, String> {
    use std::ffi::{CString, c_char};
    let name = CString::new(user).map_err(|_| format!("server user {user:?} is not an account name"))?;
    let mut room = 4096;
    while room <= 1 << 16 {
        let mut buf = vec![0 as c_char; room];
        // SAFETY: a passwd is plain data, and all zeroes is a valid one.
        let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: `name` is a C string, `pw` and `found` are writable, and
        // `buf` is writable for `room` bytes, which the call is told.
        let rc = unsafe { libc::getpwnam_r(name.as_ptr(), &mut pw, buf.as_mut_ptr(), room, &mut found) };
        if rc == libc::ERANGE {
            room *= 2;
            continue;
        }
        if rc != 0 || found.is_null() {
            return Err(format!("there is no account named {user:?}"));
        }
        return Ok(pw.pw_uid);
    }
    Err(format!("the account {user:?} could not be read"))
}

#[cfg(not(target_os = "macos"))]
mod sys {
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    use model::ProcessToken;

    use super::Expected;
    use crate::proc_peer::Proc;

    /// The longest the digest of one holder's file is waited for.
    const JUDGE_LIMIT: Duration = Duration::from_secs(30);

    pub(super) fn uid_of(user: &str) -> Result<u32, String> {
        super::account_uid(user)
    }

    pub(super) fn holders(local: SocketAddr, foreign: SocketAddr, deadline: Instant) -> Option<Vec<i32>> {
        let proc = Proc::system();
        let inodes = proc.inodes(local, foreign)?;
        if inodes.is_empty() {
            return Some(Vec::new());
        }
        proc.holders(&inodes, deadline)
    }

    pub(super) fn token(pid: i32) -> Option<ProcessToken> {
        Proc::system().token(pid)
    }

    pub(super) fn judge(token: ProcessToken, expected: &Expected) -> Result<(), String> {
        let digest = expected.sha256.ok_or("this server is named by a signing identity, which only a Mac can check; name the file's sha256")?;
        Proc::system().judge(token.key.pid as i32, expected.uid, &digest, Instant::now() + JUDGE_LIMIT)
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    #[test]
    fn a_server_named_by_a_digest_is_not_something_a_mac_checks() {
        let token = sockets::pid_token(std::process::id() as i32).unwrap();
        let expected = Expected::with_digest("dev", 501, &"ab".repeat(32)).unwrap();
        let why = sys::judge(token, &expected).unwrap_err();
        assert!(why.contains("signing identity, not the digest"), "{why}");
    }

    #[test]
    fn a_digest_names_a_server_in_64_hex_digits_and_an_account() {
        let e = Expected::with_digest("dev", 501, &"AB".repeat(32)).unwrap();
        assert_eq!((e.uid, e.sha256, e.team_id.as_str(), e.signing_id.as_str()), (501, crate::proc_peer::from_hex(&"ab".repeat(32)), "", ""));
        for bad in ["", &"a".repeat(63), &"a".repeat(65), &"g".repeat(64)] {
            assert!(Expected::with_digest("dev", 501, bad).is_err(), "{bad:?}");
        }
        assert!(Expected::with_digest("", 501, &"ab".repeat(32)).is_err());
        assert!(Expected::with_digest("a b", 501, &"ab".repeat(32)).is_err());
        assert_eq!(Expected::with_uid("dev", 501, "3MU9H2V9Y9", "x").unwrap().sha256, None);
    }

    use super::*;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};

    fn me() -> u32 {
        std::process::id()
    }

    fn my_uid() -> u32 {
        // SAFETY: getuid has no arguments and cannot fail.
        unsafe { libc::getuid() }
    }

    /// A connection to a listener of this process's own, accepted.
    fn pair(ip: std::net::IpAddr) -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind((ip, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    /// The scan reads the far end of a connection where the kernel keeps it,
    /// at the offsets measured from the SDK: this process holds both ends.
    #[test]
    fn the_scan_finds_the_process_holding_the_server_end_of_a_connection() {
        let _spawn = crate::testing::spawn_lock();
        let soon = || Instant::now() + Duration::from_secs(30);
        for ip in [std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), std::net::IpAddr::V6(Ipv6Addr::LOCALHOST)] {
            let (client, _server) = pair(ip);
            let (local, peer) = (client.local_addr().unwrap(), client.peer_addr().unwrap());
            // This process holds the ends; a child that another test starts
            // at that moment may hold them too, since std marks a socket
            // close-on-exec only after making it on macOS, so this asks for
            // this process among the holders, not alone.
            let found = sockets_holders(peer, local, soon()).unwrap();
            assert!(found.contains(&(me() as i32)), "{ip}: {found:?}");
            // The client's own end is the other way round, held here too.
            let back = sockets_holders(local, peer, soon()).unwrap();
            assert!(back.contains(&(me() as i32)), "{ip}: {back:?}");
            // No socket has these ends.
            let elsewhere = SocketAddr::new(peer.ip(), local.port().wrapping_add(1));
            assert!(sockets_holders(peer, elsewhere, soon()).unwrap().is_empty());
            // A listing out of time finds no holder, never none.
            assert_eq!(sockets_holders(peer, local, Instant::now()), None);
        }
    }

    #[test]
    fn this_processs_own_token_is_read() {
        let t = sockets::pid_token(me() as i32).unwrap();
        assert_eq!((t.key.pid, t.users.euid), (me(), my_uid()));
    }

    /// The test binary is signed ad hoc by the linker: no team, no hardened
    /// runtime. It is never the configured server, whoever it runs as.
    #[test]
    fn the_test_process_is_not_a_configured_server() {
        let t = sockets::pid_token(me() as i32).unwrap();
        let user = sys::name_of(my_uid());
        let as_me = Expected::new(&user, "3MU9H2V9Y9", "ai.ollama.ollama").unwrap();
        assert_eq!(as_me.uid, my_uid());
        let why = sys::judge(t, &as_me).unwrap_err();
        assert!(why.contains("hardened runtime"), "{why}");
        // Another account: refused on the user alone.
        let other = Expected::with_uid("someone", my_uid().wrapping_add(1), "3MU9H2V9Y9", "ai.ollama.ollama").unwrap();
        assert!(sys::judge(t, &other).unwrap_err().contains("runs as user ID"));
        // The Security framework reads this process's code and checks a
        // requirement against it: the configured one fails, and `always`,
        // the requirement every valid signature satisfies, passes, so a
        // failure is the requirement's, not the call's.
        let why = sys::satisfies(t, &as_me.requirement()).unwrap_err();
        assert!(why.contains("not the configured server's"), "{why}");
        sys::satisfies(t, "always").unwrap();
        assert!(sys::satisfies(t, "anchor apple generic and (").unwrap_err().contains("does not compile"));
    }

    #[test]
    fn a_server_identity_is_checked_for_shape() {
        assert!(Expected::with_uid("dev", 501, "3MU9H2V9Y9", "ai.ollama.ollama").is_ok());
        for (team, id) in [
            ("3mu9h2v9y9", "ai.ollama.ollama"),
            ("3MU9H2V9Y", "ai.ollama.ollama"),
            ("3MU9H2V9Y9", "ai.ollama.\"ollama"),
            ("3MU9H2V9Y9", "a b"),
            ("3MU9H2V9Y9", ""),
        ] {
            assert!(Expected::with_uid("dev", 501, team, id).is_err(), "{team} {id}");
        }
        assert!(Expected::with_uid("", 501, "3MU9H2V9Y9", "x").is_err());
        assert!(Expected::new("no-such-account-here", "3MU9H2V9Y9", "x").unwrap_err().contains("no account"));
        let r = Expected::with_uid("dev", 501, "3MU9H2V9Y9", "ai.ollama.ollama").unwrap().requirement();
        assert!(r.starts_with("anchor apple generic and certificate leaf[subject.OU] = \"3MU9H2V9Y9\" and identifier \"ai.ollama.ollama\""), "{r}");
        assert!(r.contains("!(entitlement[\"com.apple.security.cs.disable-library-validation\"] exists)"));
    }

    /// With a judge that takes this process, the check passes once the
    /// server's end is accepted; with one that refuses it, it fails at once.
    #[test]
    fn the_check_judges_whoever_holds_the_server_end() {
        // A child another test starts must not hold the server's end too.
        let _spawn = crate::testing::spawn_lock();
        let (client, _server) = pair(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST));
        let (local, peer) = (client.local_addr().unwrap(), client.peer_addr().unwrap());
        let soon = Instant::now() + Duration::from_secs(10);
        let pid = me();
        assert_eq!(verify_with(local, peer, soon, move |t| if t.key.pid == pid { Ok(()) } else { Err("other".into()) }), Ok(()));
        let started = Instant::now();
        let refused = verify_with(local, peer, soon, |_| Err("not the server".into())).unwrap_err();
        assert!(matches!(&refused, Refused::NotTheServer(m) if m.contains("not the server")), "{refused:?}");
        assert!(started.elapsed() < Duration::from_secs(2));
        // And the real judge refuses the test process.
        let user = sys::name_of(my_uid());
        let expected = Expected::new(&user, "3MU9H2V9Y9", "ai.ollama.ollama").unwrap();
        assert!(matches!(verify(local, peer, &expected, soon), Err(Refused::NotTheServer(_))));
    }

    /// A connection no process has accepted has no holder yet: the check
    /// waits, and fails at the deadline, never passing.
    #[test]
    fn a_connection_never_accepted_fails_at_the_deadline() {
        let _spawn = crate::testing::spawn_lock();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (local, peer) = (client.local_addr().unwrap(), client.peer_addr().unwrap());
        let started = Instant::now();
        let r = verify_with(local, peer, Instant::now() + Duration::from_millis(300), |_| Ok(()));
        assert_eq!(r, Err(Refused::Deadline));
        assert!(started.elapsed() < Duration::from_millis(1500));
        // Nothing was sent: the server reads nothing but the close.
        let (mut server, _) = listener.accept().unwrap();
        client.flush().unwrap();
        drop(client);
        let mut got = Vec::new();
        server.read_to_end(&mut got).unwrap();
        assert!(got.is_empty());
    }

    /// The host's own Ollama, if it runs as the developer on 127.0.0.1:11434
    /// from Ollama.app (`codesign -dv`: identifier `ai.ollama.ollama`, team
    /// 3MU9H2V9Y9, hardened runtime), passes. Run by hand with `--ignored`.
    #[test]
    #[ignore]
    fn live_ollama_passes_the_identity_check() {
        let client = TcpStream::connect((Ipv4Addr::LOCALHOST, 11434)).unwrap();
        let (local, peer) = (client.local_addr().unwrap(), client.peer_addr().unwrap());
        let expected = Expected::new(&sys::name_of(my_uid()), "3MU9H2V9Y9", "ai.ollama.ollama").unwrap();
        assert_eq!(verify(local, peer, &expected, Instant::now() + Duration::from_secs(10)), Ok(()));
    }
}

/// The check on Linux, on a real connection, in a test process that is the
/// server itself: its own account and the digest of its own file. These run
/// on Linux only; the rest of the Linux half is held on the host by
/// `proc_peer`'s own tests over a copy of `/proc`.
#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::*;
    use crate::proc_peer::{digest_of, hex};
    use std::net::{TcpListener, TcpStream};

    fn me() -> (u32, [u8; 32]) {
        // SAFETY: geteuid has no arguments and cannot fail.
        let uid = unsafe { libc::geteuid() };
        let exe = std::fs::File::open("/proc/self/exe").unwrap();
        (uid, digest_of(exe, crate::proc_peer::MAX_FILE, Instant::now() + Duration::from_secs(60)).unwrap())
    }

    /// A connection to this process's own listener, accepted.
    fn connected() -> (TcpStream, TcpStream, SocketAddr, SocketAddr) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = l.local_addr().unwrap();
        let client = TcpStream::connect(server).unwrap();
        let (accepted, _) = l.accept().unwrap();
        let local = client.local_addr().unwrap();
        (client, accepted, local, server)
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(10)
    }

    #[test]
    fn a_server_that_runs_as_the_account_from_the_file_is_the_server() {
        let (uid, digest) = me();
        let (_client, _accepted, local, server) = connected();
        let expected = Expected::with_digest("server", uid, &hex(&digest)).unwrap();
        assert_eq!(verify(local, server, &expected, soon()), Ok(()));
    }

    #[test]
    fn the_same_account_running_another_file_is_not_the_server() {
        let (uid, mut digest) = me();
        digest[0] ^= 1;
        let (_client, _accepted, local, server) = connected();
        let expected = Expected::with_digest("server", uid, &hex(&digest)).unwrap();
        let Err(Refused::NotTheServer(why)) = verify(local, server, &expected, soon()) else { panic!("it was taken for the server") };
        assert!(why.contains("not the configured one"), "{why}");
    }

    #[test]
    fn another_account_running_the_file_is_not_the_server() {
        let (uid, digest) = me();
        let (_client, _accepted, local, server) = connected();
        let expected = Expected::with_digest("server", uid.wrapping_add(1), &hex(&digest)).unwrap();
        let Err(Refused::NotTheServer(why)) = verify(local, server, &expected, soon()) else { panic!("it was taken for the server") };
        assert!(why.contains("runs as account"), "{why}");
    }

    #[test]
    fn a_connection_nobody_has_accepted_has_no_holder_and_fails_at_its_deadline() {
        let (uid, digest) = me();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = l.local_addr().unwrap();
        let client = TcpStream::connect(server).unwrap();
        let expected = Expected::with_digest("server", uid, &hex(&digest)).unwrap();
        let started = Instant::now();
        assert_eq!(verify(client.local_addr().unwrap(), server, &expected, Instant::now() + Duration::from_millis(300)), Err(Refused::Deadline));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_signing_identity_is_not_something_linux_can_check() {
        let (uid, _) = me();
        let (_client, _accepted, local, server) = connected();
        let expected = Expected::with_uid("server", uid, "3MU9H2V9Y9", "ai.ollama.ollama").unwrap();
        let Err(Refused::NotTheServer(why)) = verify(local, server, &expected, soon()) else { panic!("it was taken for the server") };
        assert!(why.contains("only a Mac can check"), "{why}");
    }
}
