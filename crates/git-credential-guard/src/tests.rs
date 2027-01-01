use super::*;
use std::time::Duration;

fn cred(protocol: &str, host: &str, path: Option<&str>, username: Option<&str>, password: Option<&str>) -> Credential {
    Credential {
        protocol: Some(protocol.into()),
        host: Some(host.into()),
        path: path.map(Into::into),
        username: username.map(Into::into),
        password: password.map(Into::into),
    }
}

/// git's request on standard input (`git-credential(1)`, “INPUT/OUTPUT
/// FORMAT”): `key=value` lines up to a blank line or the end, split at the
/// first `=`; `url` sets every part and clears what came before it, as
/// git's own reader does; other keys are passed over; a line with no `=`
/// is refused.
#[test]
fn a_request_is_read_as_git_writes_it() {
    let c = read_request(b"protocol=https\nhost=example.com\nusername=dev\n\nprotocol=ignored\n").unwrap();
    assert_eq!(c, cred("https", "example.com", None, Some("dev"), None));
    let c = read_request(b"protocol=https\r\nhost=h\r\npassword=a=b=c\r\n").unwrap();
    assert_eq!(c.password.as_deref(), Some("a=b=c"), "split at the first =, a CR before the newline dropped");
    let c = read_request(b"host=other\nurl=https://u@example.com/repo.git\ncapability[]=authtype\nwwwauth[]=Basic\n").unwrap();
    assert_eq!(c, cred("https", "example.com", Some("repo.git"), Some("u"), None), "url clears what came before");
    assert!(read_request(b"protocol=https\nhost\n").is_err(), "a line with no =");
    assert!(read_request(b"url=example.com\n").is_err(), "a url with no scheme");
    assert!(read_request(b"host=a\0b\n").is_err(), "a NUL");
    assert!(read_request(b"host=\xff\n").is_err(), "not UTF-8");
    assert!(read_request(&vec![b'a'; MAX_REQUEST + 1]).is_err(), "too long");
    assert_eq!(read_request(b"").unwrap(), Credential::default());
}

/// A store line, as git's `credential_from_url_gently` splits it: the
/// scheme, then user and password before the first `@` within the host
/// part, the host up to the first `/`, `?` or `#`, and the path with its
/// leading and trailing slashes trimmed; all but the scheme
/// percent-decoded; a part holding a newline once decoded, or a line with
/// no scheme, is no credential.
/// A request ends at its blank line, the stream still open after it, or at
/// the stream's end, however it is cut up on the way.
#[test]
fn a_request_is_taken_up_to_its_blank_line_or_the_end() {
    /// Gives its pieces one read at a time, then fails: a read past the
    /// blank line would wait for good.
    struct Open(Vec<&'static [u8]>);
    impl Read for Open {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Err(std::io::Error::other("read past the request"));
            }
            let piece = self.0.remove(0);
            buf[..piece.len()].copy_from_slice(piece);
            Ok(piece.len())
        }
    }
    let taken = |pieces: &[&'static [u8]]| take_request(&mut Open(pieces.to_vec())).ok();
    assert_eq!(taken(&[b"protocol=https\nho", b"st=h\n", b"\n"]).as_deref(), Some(&b"protocol=https\nhost=h\n"[..]));
    assert_eq!(taken(&[b"host=h\r\n\r", b"\nafter"]).as_deref(), Some(&b"host=h\r\n"[..]));
    assert_eq!(taken(&[b"\n"]).as_deref(), Some(&b""[..]));
    assert_eq!(taken(&[b"host=h\n"]), None, "still to come");
    assert_eq!(take_request(&mut &b"protocol=https\nhost=h"[..]).unwrap(), b"protocol=https\nhost=h", "no newline at the end");
    let long = take_request(&mut std::io::repeat(b'a')).unwrap();
    assert!(long.len() <= MAX_REQUEST + 4096 && read_request(&long).is_err(), "never more than a little past the most");
}

/// git's own longest line, twice over, among what a request holds.
#[test]
fn a_request_with_gits_longest_lines_is_read() {
    let header = format!("wwwauth[]={}\n", "n".repeat(65_535 - 11));
    let c = read_request(format!("{header}{header}protocol=https\nhost=h\n").as_bytes()).unwrap();
    assert_eq!(c, cred("https", "h", None, None, None));
}

/// A server's `WWW-Authenticate` header reaches a helper as the server sent
/// it, and git's own values are any bytes but a newline and a NUL: what is
/// not used here is passed over whatever it holds, and what is used is not.
#[test]
fn an_attribute_that_is_not_used_may_hold_any_bytes() {
    let c = read_request(b"capability[]=authtype\nprotocol=https\nhost=example.com\nwwwauth[]=Basic realm=\"caf\xe9\"\nstate[]=\xff\n\nafter\xff").unwrap();
    assert_eq!(c, cred("https", "example.com", None, None, None));
    for used in [&b"host=\xff\n"[..], b"username=\xff\n", b"password=\xff\n", b"url=https://\xff\n"] {
        assert!(read_request(used).is_err(), "{used:?}");
    }
    assert!(read_request(b"protocol=https\nstate[]=a\0b\n").is_err(), "no request of git's holds a NUL");
}

#[test]
fn a_store_line_is_split_as_git_splits_it() {
    assert_eq!(from_url("https://dev:s3cret@example.com"), Some(cred("https", "example.com", None, Some("dev"), Some("s3cret"))));
    assert_eq!(from_url("https://dev@example.com"), Some(cred("https", "example.com", None, Some("dev"), None)));
    assert_eq!(from_url("https://example.com"), Some(cred("https", "example.com", None, None, None)));
    assert_eq!(
        from_url("https://u:p@127.0.0.1:8443//a/b.git//"),
        Some(cred("https", "127.0.0.1:8443", Some("a/b.git"), Some("u"), Some("p"))),
        "the port is the host's, the path trimmed"
    );
    assert_eq!(
        from_url("https://us%40er:p%3Ass%2F@h%3a1"),
        Some(cred("https", "h:1", None, Some("us@er"), Some("p:ss/"))),
        "percent-decoded, as git-credential-store writes them"
    );
    assert_eq!(from_url("ht%74ps://h").and_then(|c| c.protocol), Some("ht%74ps".into()), "the scheme is not decoded");
    assert_eq!(from_url("https://h/a?b").and_then(|c| c.path), Some("a?b".into()));
    assert_eq!(from_url("https://u:p@h/x@y").and_then(|c| c.username), Some("u".into()));
    assert_eq!(from_url("https://h/p@q").and_then(|c| c.username), None, "an @ after the host's end is the path's");
    assert_eq!(from_url("https://u%zz+@h").and_then(|c| c.username), Some("u%zz+".into()), "kept as it is, as git keeps it");
    for not in ["example.com", "://h", "https://u:p%0a@h", "https://h/%0Apath"] {
        assert_eq!(from_url(not), None, "{not}");
    }
}

/// The fuzzer's failing input: a scheme holding a NUL was taken, where
/// git, reading the line as a C string, ends it there and finds no scheme.
#[test]
fn a_scheme_holding_a_nul_is_no_scheme() {
    assert_eq!(from_url("htt\0ps://dev:decoy-tok-214748364"), None);
}

/// A credential written as git-credential-store writes it: username,
/// password and host encoded but for RFC 3986's unreserved characters, in
/// lowercase hex, and the path but for its reserved and unreserved ones;
/// read back, it is the same credential.
#[test]
fn a_credential_is_written_as_git_credential_store_writes_it() {
    let c = cred("https", "127.0.0.1:18443", None, Some("standin-user"), Some("p@ss:w/rd~"));
    assert_eq!(to_url(&c), "https://standin-user:p%40ss%3aw%2frd~@127.0.0.1%3a18443");
    assert_eq!(from_url(&to_url(&c)), Some(c));
    let c = cred("https", "example.com", Some("a b/c.git"), Some("u"), Some("p"));
    assert_eq!(to_url(&c), "https://u:p@example.com/a%20b/c.git");
    assert_eq!(from_url(&to_url(&c)), Some(c));
}

/// git's `credential_match`: a part the request leaves out matches any,
/// a part it gives must be the same, and the password counts only when
/// asked.
#[test]
fn a_credential_matches_as_git_matches_it() {
    let have = cred("https", "example.com", None, Some("dev"), Some("p"));
    assert!(matches(&cred("https", "example.com", None, None, None), &have, false));
    assert!(matches(&Credential::default(), &have, false));
    assert!(!matches(&cred("https", "other.com", None, None, None), &have, false));
    assert!(!matches(&cred("http", "example.com", None, None, None), &have, false));
    assert!(!matches(&cred("https", "example.com", Some("repo"), None, None), &have, false), "a path asked for, none stored");
    assert!(!matches(&cred("https", "example.com", None, Some("other"), None), &have, false));
    assert!(matches(&cred("https", "example.com", None, Some("dev"), Some("q")), &have, false), "the password not asked");
    assert!(!matches(&cred("https", "example.com", None, Some("dev"), Some("q")), &have, true));
    assert!(matches(&cred("https", "example.com", None, Some("dev"), Some("p")), &have, true));
}

const STORE: &[u8] = b"https://old:one@example.com\n\
                       not a url\n\
                       https://nopassword@example.com\n\
                       https://dev:two@example.com\n\
                       https://dev:three@other.com\n";

/// get: the first line that holds a username and a password and matches.
/// A request with no protocol or no host is answered with nothing, where
/// git's own would give the first line of all.
#[test]
fn get_answers_the_first_matching_line_with_a_username_and_password() {
    let got = lookup(STORE, &cred("https", "example.com", None, None, None)).unwrap();
    assert_eq!((got.username.as_deref(), got.password.as_deref()), (Some("old"), Some("one")));
    assert_eq!(answer(&got), b"username=old\npassword=one\n");
    let got = lookup(STORE, &cred("https", "example.com", None, Some("dev"), None)).unwrap();
    assert_eq!(got.password.as_deref(), Some("two"));
    assert_eq!(lookup(STORE, &cred("https", "example.com", None, Some("nopassword"), None)), None);
    assert_eq!(lookup(STORE, &cred("https", "nowhere.com", None, None, None)), None);
    assert_eq!(lookup(STORE, &Credential { host: None, ..cred("https", "x", None, None, None) }), None);
    assert_eq!(lookup(STORE, &Credential { protocol: None, ..cred("https", "example.com", None, None, None) }), None);
}

/// store: the new line first, then every other line as it was, but for a
/// line with the same protocol, host, path and username, which it
/// replaces; a credential with no protocol, no host and path, no username
/// or no password is not stored. erase: every matching line removed, the
/// password judged when given; nothing to remove, nothing written.
#[test]
fn store_and_erase_rewrite_the_store_as_git_credential_store_does() {
    let new = stored(STORE, &cred("https", "example.com", None, Some("dev"), Some("four"))).unwrap();
    assert_eq!(
        String::from_utf8(new).unwrap(),
        "https://dev:four@example.com\n\
         https://old:one@example.com\n\
         not a url\n\
         https://nopassword@example.com\n\
         https://dev:three@other.com\n"
    );
    assert_eq!(stored(STORE, &cred("https", "example.com", None, Some("dev"), None)), None);
    assert_eq!(stored(STORE, &Credential { host: None, ..cred("https", "x", None, Some("u"), Some("p")) }), None);
    assert_eq!(stored(b"", &cred("https", "h", None, Some("u"), Some("p"))), Some(b"https://u:p@h\n".to_vec()));
    let less = erased(STORE, &cred("https", "example.com", None, Some("dev"), Some("two"))).unwrap();
    assert_eq!(
        String::from_utf8(less).unwrap(),
        "https://old:one@example.com\nnot a url\nhttps://nopassword@example.com\nhttps://dev:three@other.com\n"
    );
    assert_eq!(erased(STORE, &cred("https", "example.com", None, Some("dev"), Some("wrong"))), None, "the password judged");
    assert_eq!(erased(STORE, &Credential::default()), None, "nothing named");
    let all = erased(STORE, &cred("https", "example.com", None, None, None)).unwrap();
    assert_eq!(String::from_utf8(all).unwrap(), "not a url\nhttps://nopassword@example.com\nhttps://dev:three@other.com\n");
    // A last line with no newline, and lines that are not UTF-8, kept.
    let odd = b"\xffbinary\nhttps://u:p@h";
    assert_eq!(stored(odd, &cred("https", "h", None, Some("u"), Some("q"))).unwrap(), b"https://u:q@h\n\xffbinary\n");
}

/// A fresh folder for one test's files.
fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("git-credential-guard-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a scratch folder");
    dir
}

/// The whole of one run, as `main` makes it, against a store in a scratch
/// folder: store, then get; erase; get with none stored; an operation git
/// does not know does nothing.
#[test]
fn a_run_stores_gets_and_erases_through_the_file() {
    let dir = scratch("run");
    let store = dir.join(".git-credentials");
    let wait = Duration::from_millis(50);
    let ask = b"protocol=https\nhost=example.com\n\n";
    assert_eq!(run("get", ask, &store, wait).unwrap(), b"", "no store yet");
    assert!(!store.exists());
    run("store", b"protocol=https\nhost=example.com\nusername=dev\npassword=s3cret\n", &store, wait).unwrap();
    assert_eq!(std::fs::read(&store).unwrap(), b"https://dev:s3cret@example.com\n");
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&store).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert_eq!(run("get", ask, &store, wait).unwrap(), b"username=dev\npassword=s3cret\n");
    run("erase", b"protocol=https\nhost=example.com\nusername=dev\n", &store, wait).unwrap();
    assert_eq!(std::fs::read(&store).unwrap(), b"");
    assert_eq!(run("get", ask, &store, wait).unwrap(), b"");
    assert_eq!(run("list", ask, &store, wait).unwrap(), b"", "an operation it does not know");
    assert!(!dir.join(".git-credentials.lock").exists());
    std::fs::remove_dir_all(&dir).expect("removed");
}

/// The store is never written from what could not be read: a store it
/// cannot read, as one the daemon refuses it, leaves store and erase
/// failing with nothing written, as git's own would have written the new
/// line alone over every other (`builtin/credential-store.c`, for
/// `EACCES`); and get says so. A store too long to read whole is not
/// read either.
#[test]
fn nothing_is_written_from_a_store_that_could_not_be_read() {
    let dir = scratch("unread");
    let store = dir.join(".git-credentials");
    let wait = Duration::from_millis(50);
    // A folder at the store's path cannot be read as a file.
    std::fs::create_dir(&store).expect("a folder in its place");
    std::fs::write(store.join("kept"), b"x").expect("a file in it");
    for op in ["store", "erase"] {
        let e = run(op, b"protocol=https\nhost=h\nusername=u\npassword=p\n", &store, wait).unwrap_err();
        assert!(e.contains("not changed"), "{op}: {e}");
        assert!(store.join("kept").exists() && !dir.join(".git-credentials.lock").exists(), "{op}");
    }
    assert!(run("get", b"protocol=https\nhost=h\n", &store, wait).unwrap_err().contains(".git-credentials"));
    std::fs::remove_dir_all(&store).expect("removed");
    std::fs::write(&store, vec![b'#'; MAX_STORE + 1]).expect("a long store");
    let e = run("store", b"protocol=https\nhost=h\nusername=u\npassword=p\n", &store, wait).unwrap_err();
    assert!(e.contains("not changed"), "{e}");
    assert_eq!(std::fs::metadata(&store).unwrap().len(), (MAX_STORE + 1) as u64);
    std::fs::remove_dir_all(&dir).expect("removed");
}

/// The store is rewritten in place, through the descriptor opened at its name,
/// so no other file ever holds it: its inode stays the same, and nothing else
/// appears in its folder, no lock and no new file, through store and erase
/// alike.
#[test]
fn the_store_is_rewritten_in_place_and_no_other_file_holds_it() {
    use std::os::unix::fs::MetadataExt;
    let dir = scratch("inplace");
    let store = dir.join(".git-credentials");
    let wait = Duration::from_millis(50);
    std::fs::write(&store, b"https://old:one@example.com\nhttps://dev:two@other.com\n").expect("a store");
    let ino = std::fs::metadata(&store).unwrap().ino();
    run("store", b"protocol=https\nhost=new.example\nusername=u\npassword=p\n", &store, wait).unwrap();
    assert_eq!(std::fs::read(&store).unwrap(), b"https://u:p@new.example\nhttps://old:one@example.com\nhttps://dev:two@other.com\n");
    run("erase", b"protocol=https\nhost=example.com\n", &store, wait).unwrap();
    assert_eq!(std::fs::read(&store).unwrap(), b"https://u:p@new.example\nhttps://dev:two@other.com\n", "shorter, cut to its length");
    assert_eq!(std::fs::metadata(&store).unwrap().ino(), ino, "the same inode");
    let names: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names, [std::ffi::OsString::from(".git-credentials")], "no other file in its folder");
    std::fs::remove_dir_all(&dir).expect("removed");
}

/// git stores a login again after every use of it. One already where a
/// store of it would leave it, for any request there may be, is not
/// written again: the file is not touched, so nothing can cut the write
/// short.
#[test]
fn a_login_stored_already_is_not_written_again() {
    let store = b"https://other:pw@other.com\nhttps://dev:two@example.com\nhttps://old:one@example.com\n";
    let login = |user, password| cred("https", "example.com", None, Some(user), Some(password));
    assert_eq!(stored(store, &login("dev", "two")), None);
    assert!(stored(store, &login("dev", "new")).is_some(), "another password");
    assert!(stored(store, &login("old", "one")).unwrap().starts_with(b"https://old:one@"), "not its host's first, so `get` with no username would give another");
    let twice = b"https://dev:two@example.com\nhttps://dev:old@example.com/a\n";
    assert_eq!(stored(twice, &login("dev", "two")).unwrap(), b"https://dev:two@example.com\n", "one it replaces is still there");
    let dir = scratch("again");
    let at = dir.join(".git-credentials");
    std::fs::write(&at, store).unwrap();
    let then = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    std::fs::File::options().write(true).open(&at).unwrap().set_modified(then).unwrap();
    run("store", b"protocol=https\nhost=example.com\nusername=dev\npassword=two\n", &at, Duration::from_millis(50)).unwrap();
    assert_eq!(std::fs::metadata(&at).unwrap().modified().unwrap(), then);
    std::fs::remove_dir_all(&dir).expect("removed");
}

/// A write that fails part way is put back as it was, from memory, and so
/// is one whose length could not be set.
#[test]
fn a_write_that_fails_is_put_back_from_memory() {
    /// A stand-in file that fails its `fail`th write, or its first change
    /// of length when `fail` is 0.
    struct Failing {
        data: Vec<u8>,
        writes: usize,
        fail: usize,
    }
    impl Sink for Failing {
        fn write_at(&mut self, buf: &[u8], off: u64) -> std::io::Result<usize> {
            self.writes += 1;
            if self.writes == self.fail {
                return Err(std::io::Error::other("no space"));
            }
            // A short write, three bytes at a time, as a write may be.
            let n = buf.len().min(3);
            let off = off as usize;
            if self.data.len() < off + n {
                self.data.resize(off + n, 0);
            }
            self.data[off..off + n].copy_from_slice(&buf[..n]);
            Ok(n)
        }
        fn set_len(&mut self, len: u64) -> std::io::Result<()> {
            if self.fail == 0 && self.writes > 0 && self.data.len() != len as usize {
                self.fail = usize::MAX;
                return Err(std::io::Error::other("cannot cut"));
            }
            self.data.resize(len as usize, 0);
            Ok(())
        }
        fn sync(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let old = b"https://a:b@one.example\nhttps://c:d@two.example\n".to_vec();
    for (new, fail) in [(&b"https://x:y@three.example\nhttps://a:b@one.example\n"[..], 4), (b"https://x:y@3.example\n", 0)] {
        let mut f = Failing { data: old.clone(), writes: 0, fail };
        assert!(rewrite(&mut f, &old, new).unwrap_err().contains("put back as it was"), "fail at {fail}");
        assert_eq!(f.data, old, "fail at {fail}: as it was");
    }
    let mut f = Failing { data: old.clone(), writes: 0, fail: usize::MAX };
    rewrite(&mut f, &old, b"https://x:y@3.example\n").unwrap();
    assert_eq!(f.data, b"https://x:y@3.example\n", "short writes all made, then cut to its length");
}

/// A store that would grow past what the helper will read is not written.
#[test]
fn a_store_that_would_grow_too_long_is_not_written() {
    let dir = scratch("long");
    let store = dir.join(".git-credentials");
    let wait = Duration::from_millis(50);
    let mut text = Vec::new();
    while text.len() + 40 < MAX_STORE {
        text.extend_from_slice(format!("https://u{}:p@h.example\n", text.len()).as_bytes());
    }
    std::fs::write(&store, &text).expect("a store near its limit");
    let big = format!("protocol=https\nhost=new.example\nusername=u\npassword={}\n", "p".repeat(100));
    let e = run("store", big.as_bytes(), &store, wait).unwrap_err();
    assert!(e.contains("longer than") && e.contains("not changed"), "{e}");
    assert_eq!(std::fs::read(&store).unwrap(), text);
    std::fs::remove_dir_all(&dir).expect("removed");
}

/// The store is judged by what was opened at its name, not by the name: a
/// second name for its file, as a link to another credential would be, a
/// symbolic link, a FIFO, which would hold the helper for ever, or a folder, is
/// refused before anything is read or written, and promptly.
#[test]
fn what_is_at_the_stores_name_is_judged_by_what_was_opened() {
    let dir = scratch("opened");
    let store = dir.join(".git-credentials");
    let other = dir.join("other-credential");
    let wait = Duration::from_millis(50);
    let ask = b"protocol=https\nhost=h.example\n\n";
    let put = b"protocol=https\nhost=h.example\nusername=u\npassword=q\n";
    std::fs::write(&other, b"https://u:p@h.example\n").expect("another credential");
    std::fs::hard_link(&other, &store).expect("a second name for it");
    for op in ["get", "store", "erase"] {
        let input: &[u8] = if op == "get" { ask } else { put };
        let e = run(op, input, &store, wait).unwrap_err();
        assert!(e.contains("more than one name"), "{op}: {e}");
    }
    assert_eq!(std::fs::read(&other).unwrap(), b"https://u:p@h.example\n", "left as it was");
    std::fs::remove_file(&store).expect("removed");
    std::os::unix::fs::symlink(&other, &store).expect("a symbolic link");
    assert!(run("get", ask, &store, wait).is_err(), "a symbolic link");
    assert!(run("store", put, &store, wait).is_err(), "a symbolic link");
    assert_eq!(std::fs::read(&other).unwrap(), b"https://u:p@h.example\n");
    std::fs::remove_file(&store).expect("removed");
    let c = std::ffi::CString::new(store.to_str().unwrap()).unwrap();
    // SAFETY: makes a FIFO at a path in this test's own folder.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0, "a FIFO");
    let started = std::time::Instant::now();
    for op in ["get", "store"] {
        let input: &[u8] = if op == "get" { ask } else { put };
        assert!(run(op, input, &store, wait).unwrap_err().contains("not a regular file"), "{op}");
    }
    assert!(started.elapsed() < Duration::from_secs(5), "not held");
    std::fs::remove_dir_all(&dir).expect("removed");
}

/// A store another run is writing is waited for, then given up with
/// nothing written, by a lock on the store's own descriptor, which goes
/// when its holder ends, however it ends; so no lock left behind stops a
/// later write.
#[test]
fn a_store_another_run_holds_is_waited_for_then_left() {
    use std::os::fd::AsRawFd;
    let dir = scratch("flock");
    let store = dir.join(".git-credentials");
    std::fs::write(&store, b"https://u:p@h.example\n").expect("a store");
    let held = std::fs::File::open(&store).expect("opened");
    // SAFETY: locks this test's own descriptor.
    assert_eq!(unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX) }, 0);
    let e = run("store", b"protocol=https\nhost=h.example\nusername=u\npassword=q\n", &store, Duration::from_millis(100)).unwrap_err();
    assert!(e.contains("another run") && e.contains("not changed"), "{e}");
    assert_eq!(std::fs::read(&store).unwrap(), b"https://u:p@h.example\n");
    drop(held);
    run("store", b"protocol=https\nhost=h.example\nusername=u\npassword=q\n", &store, Duration::from_millis(100)).unwrap();
    assert_eq!(std::fs::read(&store).unwrap(), b"https://u:q@h.example\n");
    std::fs::remove_dir_all(&dir).expect("removed");
}

/// A store holding a line that is neither a credential nor empty, as another
/// credential file put at its name would, is not rewritten, so none of it is
/// copied; get still answers from the lines that are credentials.
#[test]
fn a_store_with_a_line_that_is_no_credential_is_not_rewritten() {
    let dir = scratch("junk");
    let store = dir.join(".git-credentials");
    let wait = Duration::from_millis(50);
    let text = b"https://u:p@h.example\n\n[default]\naws_secret_access_key = stand-in\n";
    std::fs::write(&store, text).expect("a store with other lines");
    let e = run("store", b"protocol=https\nhost=n.example\nusername=u\npassword=q\n", &store, wait).unwrap_err();
    assert!(e.contains("not a credential") && e.contains("not changed"), "{e}");
    assert_eq!(std::fs::read(&store).unwrap(), text);
    assert_eq!(run("get", b"protocol=https\nhost=h.example\n", &store, wait).unwrap(), b"username=u\npassword=p\n");
    std::fs::remove_dir_all(&dir).expect("removed");
}

/// A protocol is a URL's scheme, letters, digits and `+`, `-` or `.`, so a
/// request cannot have a line written that reads as another host's or user's.
#[test]
fn a_protocol_that_is_not_a_scheme_is_not_stored() {
    let bad = Credential { protocol: Some("https://evil@other.example/x".into()), ..cred("https", "h", None, Some("u"), Some("p")) };
    assert_eq!(stored(b"", &bad), None);
    assert!(stored(b"", &cred("git+ssh", "h", None, Some("u"), Some("p"))).is_some());
}

/// git keeps a login in `~/.config/git/credentials` too: a login is looked for
/// in each store, erased from each, and stored in the first there is.
#[test]
fn both_of_gits_stores_are_used_as_git_uses_them() {
    let dir = scratch("two");
    std::fs::create_dir_all(dir.join(".config/git")).expect("a folder");
    let stores = stores_in(&dir);
    assert_eq!(stores, [dir.join(".git-credentials"), dir.join(".config/git/credentials")]);
    let wait = Duration::from_millis(50);
    let get = |host: &str| run_in("get", format!("protocol=https\nhost={host}\n").as_bytes(), &stores, wait).unwrap();
    let store = |login: &str| run_in("store", format!("protocol=https\nhost=new.com\nusername=n\npassword={login}\n").as_bytes(), &stores, wait).unwrap();
    assert_eq!(get("a.com"), b"", "no store yet");

    std::fs::write(&stores[1], "https://dev:two@a.com\n").unwrap();
    assert_eq!(get("a.com"), b"username=dev\npassword=two\n");
    store("x");
    assert!(!stores[0].exists(), "stored in the one there is");
    assert_eq!(get("new.com"), b"username=n\npassword=x\n");

    std::fs::write(&stores[0], "https://dev:one@a.com\n").unwrap();
    assert_eq!(get("a.com"), b"username=dev\npassword=one\n", "the first store first");
    run_in("erase", b"protocol=https\nhost=a.com\n", &stores, wait).unwrap();
    assert_eq!(get("a.com"), b"", "erased from both");
    assert_eq!(std::fs::read(&stores[1]).unwrap(), b"https://n:x@new.com\n");

    // A first store that cannot be read hides no login in the second.
    std::fs::remove_file(&stores[0]).unwrap();
    std::fs::create_dir(&stores[0]).unwrap();
    assert_eq!(get("new.com"), b"username=n\npassword=x\n");
    assert!(run_in("get", b"protocol=https\nhost=none.com\n", &stores, wait).is_err(), "said where no other answers");
    assert!(run_in("erase", b"protocol=https\nhost=new.com\n", &stores, wait).is_err(), "said");
    assert_eq!(std::fs::read(&stores[1]).unwrap(), b"", "and erased from the second all the same");
    std::fs::remove_dir(&stores[0]).unwrap();
    std::fs::write(&stores[0], "").unwrap();

    for s in &stores {
        std::fs::remove_file(s).unwrap();
    }
    store("y");
    assert!(stores[0].exists() && !stores[1].exists(), "with none, the first is made");
    std::fs::remove_dir_all(&dir).expect("removed");
}
