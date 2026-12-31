//! git's credential request and the store's lines, fed mutated input: what
//! `git-credential-guard` reads from git inside a session, and the store it
//! reads and rewrites.

#[path = "../../model/src/fuzz.rs"]
mod fuzz;

#[global_allocator]
static COUNTING: fuzz::counting::Counting = fuzz::counting::Counting;

use std::time::Duration;

use fuzz::Target;
use git_credential_guard::{Credential, MAX_REQUEST, erased, from_url, lookup, read_request, run, stored, to_url};

fn requests() -> Vec<Vec<u8>> {
    [
        "protocol=https\nhost=example.com\n",
        "protocol=https\nhost=github.com\npath=acme/widgets.git\nusername=dev\npassword=decoy-token\n\n",
        "url=https://dev:decoy%20token@github.com/acme/widgets\n",
        "protocol=https\r\nhost=example.com\r\nwwwauth[]=Basic realm=\"x\"\r\n\r\nignored",
        "capability[]=authtype\ncapability[]=state\nauthtype=Bearer\ncredential=decoy\nephemeral=1\npassword_expiry_utc=1\noauth_refresh_token=decoy\nstate[]=x\nprotocol=https\nhost=example.com:8443\n",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .chain([b"protocol=https\nhost=example.com\nwwwauth[]=Basic realm=\"caf\xe9\"\n".to_vec()])
    .collect()
}

fn stores() -> Vec<Vec<u8>> {
    [
        "https://dev:decoy-token@github.com\nhttps://other:pw@example.com/path/to/repo\n",
        "https://user%40corp:p%3Ass%2Fw%25rd@git.example.com:8443/a/b\r\nhttp://x:y@10.0.0.1\n",
        "https://dev:decoy-token@github.com",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect()
}

/// The request's lines up to a blank one: this test's own reading, for the
/// requests that name no `url`.
fn read_plainly(input: &[u8]) -> Option<Result<Credential, ()>> {
    if input.len() > MAX_REQUEST {
        return Some(Err(()));
    }
    // Every byte as one character, so that a value's own bytes are given
    // back by the opposite.
    let text: String = input.iter().map(|&b| b as char).collect();
    let mut c = Credential::default();
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let Some((key, value)) = line.split_once('=').filter(|_| !line.contains('\0')) else { return Some(Err(())) };
        let part = match key {
            "url" => return None,
            "protocol" => &mut c.protocol,
            "host" => &mut c.host,
            "path" => &mut c.path,
            "username" => &mut c.username,
            "password" => &mut c.password,
            _ => continue,
        };
        let Ok(value) = String::from_utf8(value.chars().map(|x| x as u8).collect()) else { return Some(Err(())) };
        *part = Some(value);
    }
    Some(Ok(c))
}

#[test]
fn a_request_is_read_as_git_reads_it() {
    fuzz::run(Target::new("git-credential-request", requests()), |bytes| {
        let got = read_request(bytes);
        if let Some(want) = read_plainly(bytes) {
            assert_eq!(got.clone().map_err(|_| ()), want);
        }
        let Ok(c) = got else { return };
        assert!(bytes.len() <= MAX_REQUEST);
        for v in [&c.protocol, &c.host, &c.path, &c.username, &c.password].into_iter().flatten() {
            assert!(!v.contains(['\n', '\0']), "{v:?}");
        }
    });
}

/// A store's line is read, and written again, as git-credential-store
/// does: never a part holding a newline or a NUL, and once written again
/// it reads back the same.
#[test]
fn a_stores_line_reads_back_once_written_again() {
    fuzz::run(Target::new("git-credential-url", stores()), |bytes| {
        // Long lines are the store test's; writing one out three times here
        // would only time the test.
        let line = String::from_utf8_lossy(&bytes[..bytes.len().min(64 * 1024)]);
        let Some(c) = from_url(&line) else { return };
        assert!(c.protocol.as_deref().is_some_and(|p| !p.is_empty()));
        for v in [&c.protocol, &c.host, &c.path, &c.username, &c.password].into_iter().flatten() {
            assert!(!v.contains(['\n', '\0']), "{v:?}");
        }
        let once = from_url(&to_url(&c)).expect("written, so read");
        assert_eq!(from_url(&to_url(&once)), Some(once.clone()), "written twice from {line:?}");
    });
}

/// `get`, `store` and `erase` on any store and any request: `store` puts
/// the credential's line first, keeps every other line but the one it
/// replaces, and then finds it; `erase` leaves no line it matches.
#[test]
fn store_get_and_erase_keep_the_store_as_git_does() {
    let corpus: Vec<Vec<u8>> = stores().into_iter().zip(requests()).map(|(s, r)| [s, vec![0xfe], r].concat()).collect();
    fuzz::run(Target::new("git-credential-store", corpus), |bytes| {
        let (store, request) = bytes.split_at(bytes.iter().position(|&b| b == 0xfe).unwrap_or(bytes.len()));
        let store = &store[..store.len().min(git_credential_guard::MAX_STORE)];
        let Ok(c) = read_request(request.get(1..).unwrap_or_default()) else { return };
        let _ = lookup(store, &c);
        if let Some(new) = stored(store, &c) {
            let line = to_url(&c);
            assert!(new.starts_with(line.as_bytes()) && new.len() <= store.len() + line.len() + 2 + store.iter().filter(|&&b| b == b'\n').count());
            // Looked up as the stored line reads back: git trims a path's
            // leading and trailing slashes there, so a request whose path
            // has them does not find its own line, in git as here.
            if let Some(back) = from_url(&line).filter(|b| b.host.is_some()) {
                let want = Credential { password: None, ..back };
                assert!(lookup(&new, &want).is_some(), "stored, then not found: {}", fuzz::show(&new, 512));
            }
        }
        if let Some(new) = erased(store, &c) {
            for l in new.split(|&b| b == b'\n') {
                let e = std::str::from_utf8(l).ok().map(|l| l.strip_suffix('\r').unwrap_or(l)).and_then(from_url).filter(|e| e.username.is_some() && e.password.is_some());
                assert!(!e.is_some_and(|e| git_credential_guard::matches(&c, &e, true)), "erased, and still there");
            }
        }
    });
}

/// The whole helper, on a store in a folder of this test's own: whatever
/// the store and the request, it answers or refuses, and a store it
/// changes holds what `stored` or `erased` gives.
#[test]
fn the_helper_runs_on_any_store_and_request() {
    let dir = std::env::temp_dir().join(format!("git-credential-guard-fuzz-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let corpus: Vec<Vec<u8>> = stores().into_iter().zip(requests()).map(|(s, r)| [s, vec![0xfe], r].concat()).collect();
    let folder = dir.clone();
    fuzz::run(Target::new("git-credential-run", corpus).cases(600), move |bytes| {
        let (store, request) = bytes.split_at(bytes.iter().position(|&b| b == 0xfe).unwrap_or(bytes.len()));
        let request = request.get(1..).unwrap_or_default();
        let op = ["get", "store", "erase"][usize::from(bytes.first().copied().unwrap_or(0)) % 3];
        let path = folder.join("store");
        std::fs::write(&path, store).unwrap();
        let out = run(op, request, &path, Duration::from_millis(100));
        let after = std::fs::read(&path).unwrap_or_default();
        match (op, out) {
            ("get", Ok(printed)) => assert!(printed.is_empty() || (printed.starts_with(b"username=") && printed.ends_with(b"\n")), "{}", fuzz::show(&printed, 256)),
            (_, Err(_)) => assert_eq!(after, store, "refused, so unchanged"),
            (_, Ok(printed)) => {
                assert!(printed.is_empty());
                let c = read_request(request).unwrap();
                let want = if op == "store" { stored(store, &c) } else { erased(store, &c) };
                assert_eq!(after, want.unwrap_or_else(|| store.to_vec()));
            }
        }
    });
    let _ = std::fs::remove_dir_all(&dir);
}
