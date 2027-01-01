//! `guard-broker` on macOS, the credential broker's root daemon: it
//! answers `guard-cred` on `broker_wire::socket::SOCKET`, asking `guardd`
//! who each asker is (`broker::daemon`).

fn main() {
    std::process::exit(run());
}

#[cfg(target_os = "macos")]
fn run() -> i32 {
    use std::path::Path;
    use std::sync::Arc;

    use broker::daemon::{self, Daemon, LocalPeerToken, Log, Logged};
    use broker::deps::{GrantsFile, GuarddSocket, SealedStore, SystemClock, UserDatabase};

    let log = Arc::new(broker::lines::stderr());
    let counting = Arc::clone(&log);
    // Without the thread, a count is written when the next line is said.
    let _ = std::thread::Builder::new().name("guard-broker-log".into()).spawn(move || counting.count_forever());
    if daemon::forbid_core_files().is_err() {
        log.say(Logged::NoCoreLimit);
        return 1;
    }
    sockets::stderr::follow();
    let (current, config) = broker::config::Current::start(control::paths::BROKER_CONFIG.into());
    let listener = match daemon::open_socket(Path::new(broker_wire::socket::SOCKET)) {
        Ok(l) => l,
        Err(e) => {
            log.say(Logged::NotListening(e.raw_os_error()));
            return 1;
        }
    };
    log.say(Logged::Started(config));
    let guardd = GuarddSocket::new(control::broker::SOCKET.into());
    let store = SealedStore { store: control::paths::BROKER_STORE.into(), key: control::paths::BROKER_KEY.into() };
    let grants = GrantsFile { path: control::paths::BROKER_GRANTS.into() };
    let d = Daemon {
        helper_cdhash: &|| {
            let (helper, changed) = current.helper();
            if let Some(c) = changed {
                log.say(Logged::Reread(c));
            }
            helper
        },
        guardd: &guardd,
        store: &store,
        accounts: &UserDatabase,
        grants: &grants,
        issuer: &broker::StandIn,
        clock: &SystemClock,
        peer: &LocalPeerToken,
        log: &*log,
        request_time: daemon::REQUEST_TIME,
    };
    daemon::serve(&listener, &d);
    1
}

#[cfg(not(target_os = "macos"))]
fn run() -> i32 {
    model::stderr_line!("guard-broker: the credential broker runs on macOS alone");
    2
}
