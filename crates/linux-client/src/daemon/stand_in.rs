//! The stand-in: a second `guardd-linux`, run beside the first for the
//! length of a restart, so that a session's opens are refused while no
//! daemon judges them. A refusal from either of two fanotify groups wins, so
//! the two need no word of each other.
//!
//! It makes no socket, log or lineage and loads no BPF program: a second
//! daemon that did would take the first's from it. It knows a session by
//! Guard's cgroup hierarchy alone, which outlives the daemon, and judges only
//! what one asks for, by the fail-closed path's rules. So it is stricter than
//! the daemon: a tool the daemon would let read its own credential in a
//! session is refused it for that moment. Whatever asks from outside every
//! session is let through, the starting daemon among it, whose own opens
//! would otherwise wait on this one. A session that opens meanwhile is not
//! known to it until the daemon has put it in the hierarchy.
//!
//! It does not know a file an environment variable located as a credential
//! (R-032), nor tell a decoy's touch (R-030), and a session whose reads the
//! daemon only tells, as a remote login's may be, is refused them here, since
//! the hierarchy does not say a session's kind.
//!
//! One thread reads and answers, and opens nothing on a marked file system.
//!
//! A daemon whose worker is stuck starts one too, before it ends itself
//! ([`ahead`], `cover.rs`). It is that daemon's child, with its confinement
//! and its place in its unit's cgroup, which the unit's `KillMode=process`
//! lets it outlive.

use super::*;

/// How long it stands in at most, whoever forgot it: longer than the
/// installer waits for a daemon to start, so that it covers one that hangs
/// until the one before is back.
const LONGEST: Duration = Duration::from_secs(180);

/// The words the installer waits for.
const READY: &str = "standing in for a restart";

/// Start one for a daemon stuck and about to end itself, whose groups are
/// `ending`'s, and wait until it stands, or no longer than `cover::WITHIN`;
/// whether it does. Its process's number is kept in `child`, for the reader to
/// let its opens through, until it is known not to stand. Started on a thread
/// of its own, since the start waits for its program's exec, which waits for
/// an answer. The child is never waited for, so that its number is no other
/// process's while this one runs.
pub fn ahead(ending: &crate::watchdog::Ending, child: &std::sync::atomic::AtomicU32) -> bool {
    if let Err(e) = crate::cover::sign(Path::new(LINEAGE_DIR)) {
        model::stderr_line!("guardd-linux: no stand-in could be started: {e}");
        return false;
    }
    let Ok((ours, theirs)) = std::io::pipe() else { return false };
    let groups = ending.kept();
    let started = std::thread::Builder::new().name("stand-in".into()).spawn(move || {
        use std::os::unix::process::CommandExt;
        // Its own file, though an upgrade has put another at its path.
        let mut c = std::process::Command::new("/proc/self/exe");
        c.arg0("guardd-linux").args(crate::cover::flags(std::env::args_os().skip(1))).stdin(theirs);
        // SAFETY: calls a child may make before its exec.
        unsafe {
            c.pre_exec(move || {
                crate::cover::in_the_child(&groups);
                Ok(())
            });
        }
        if let Err(e) = c.spawn() {
            model::stderr_line!("guardd-linux: no stand-in could be started: {e}");
        }
    });
    started.is_ok() && crate::cover::wait(ours.into(), child, crate::cover::WITHIN)
}

pub fn run(config: &Config) -> i32 {
    if config.mode != Mode::Enforce || config.marks != Marks::Filesystem {
        model::stderr_line!("guardd-linux: --stand-in is for --enforce with file system marks: nothing to stand in for");
        return 1;
    }
    let hierarchy = match crate::membership::kept_name(Path::new(LINEAGE_DIR)) {
        Ok(n) => n,
        Err(e) => {
            model::stderr_line!("guardd-linux: cannot stand in, since no session can be told: {e}");
            return 1;
        }
    };
    // Where the hierarchy could not be mounted its name is kept all the same,
    // and no process has a line of it, so none could be told outside.
    let own = std::fs::read("/proc/self/cgroup").ok();
    if own.and_then(|c| crate::membership::path_in(&c, &hierarchy)).is_none() {
        model::stderr_line!("guardd-linux: cannot stand in, since no session can be told: Guard's cgroup hierarchy {hierarchy} is not mounted");
        return 1;
    }
    let group = match Group::new() {
        Ok(g) => Arc::new(g),
        Err(e) => {
            model::stderr_line!("guardd-linux: cannot stand in: fanotify_init for permission events failed: {e}");
            return 1;
        }
    };
    // Before anything is read, so that nothing slow to read outlasts it.
    let began = std::time::Instant::now();
    let for_stall = config.stand_in_for_stall;
    std::thread::Builder::new()
        .name("limit".into())
        .spawn(move || {
            while !(if for_stall { crate::cover::over(began.elapsed(), Path::new(LINEAGE_DIR)) } else { began.elapsed() >= LONGEST }) {
                std::thread::sleep(crate::cover::LOOK);
            }
            std::process::exit(0);
        })
        .expect("the limit's thread starts");
    if for_stall {
        // Told from the daemon by its name where both run.
        // SAFETY: a string of this program's, copied by the call.
        unsafe { libc::prctl(libc::PR_SET_NAME, c"guard-stand-in".as_ptr()) };
    }
    let log = Log::start(Records::Lost);
    let table = crate::shares::Table::read();
    let guard = crate::shares::Guard::of(table.clone());
    let (homes, _) = homes_placed(config, &table);
    let (reads_real, reads_pairs) = reads_homes_placed(config, &table);
    let reads_homes = Arc::new(script_reads::Homes::new(reads_pairs));
    let closed = with_real_paths(&config.closed, |p| match crate::shares::place(&table, &crate::shares::RealFs, p) {
        crate::shares::Placed::Local { real, .. } | crate::shares::Placed::Share(real) => Some(real),
        crate::shares::Placed::Gone => None,
    });
    let index = Arc::new(Mutex::new(Index::default()));
    let idents: Arc<Idents> = Arc::default();
    scan_homes(&homes, &index, &idents, &group, config.marks, &guard);
    scan_system(config.system_secrets.on(), &index, &idents, &group, config.marks, &guard, &config.test_system_places);
    // The keys `IdentityFile` lines name (R-002), read once, for the homes on
    // local file systems, since a share may never answer. Each is marked by
    // itself below, as one may be on a file system with no other mark.
    let named: Arc<Mutex<Vec<NamedKey>>> = Arc::default();
    let hooks = {
        let (idents, files, folders) = (Arc::clone(&idents), Arc::clone(&named), Arc::clone(&named));
        crate::identity_keys::Hooks {
            mark_file: Box::new(move |path, key| {
                files.lock().unwrap_or_else(PoisonError::into_inner).push((path.to_owned(), Some(key)));
                true
            }),
            mark_folder: Box::new(move |dir| {
                folders.lock().unwrap_or_else(PoisonError::into_inner).push((dir.to_owned(), None));
                true
            }),
            ident: Box::new(move |path, key| {
                idents.lock().unwrap_or_else(PoisonError::into_inner).insert(key, notes::ident_at_key(path, key));
            }),
            say: Box::new(|_| ()),
        }
    };
    let mut accounts = crate::identity_keys::accounts_in_passwd(&std::fs::read_to_string("/etc/passwd").unwrap_or_default());
    accounts.retain(|a| homes.contains(&a.home));
    crate::identity_keys::poll(&accounts, &index, &hooks, &mut crate::identity_keys::Unmarked::new());
    // The files scripts may not read (R-022), as the daemon's start finds them.
    let mut secrets = notes::Known::with_limits(script_reads::PINNED, script_reads::LEARNT);
    for h in &reads_real {
        script_reads::walk_home(h, script_reads::PER_HOME_WALK, &|p| reads_homes.is_secret(p), &|p| reads_homes.walk_enters(p), &notes::ident_at, &mut secrets, &guard);
    }
    // Lineage counts as current for every process, so that one on the
    // hierarchy's root is outside.
    let counters = Arc::new(Counters::default());
    counters.lineage_to.store(u64::MAX, Ordering::Release);
    let judge = FailClosed {
        group: Arc::clone(&group),
        index,
        guard_inodes: Arc::new(Mutex::new(guard_snapshot())),
        idents,
        roots: Vec::new(),
        closed: closed.clone(),
        located: Arc::default(),
        gids: selfprotect::gids().0,
        system_secrets: config.system_secrets,
        held: Some(Arc::new(Mutex::new(held_view(read_held(&config.held_file))))),
        secrets: Some(secrets.view()),
        homes: reads_homes,
        counters,
        hierarchy: Some(hierarchy.clone()),
        mode: config.mode,
        // Its line for each refusal goes nowhere: they are counted below.
        log: Log::to(mpsc::sync_channel(0).0, Records::Lost),
        late: Arc::default(),
        members: Mutex::new(script_reads::MemberCache::default()),
    };

    let me = std::process::id();
    let mut needed = homes;
    needed.push("/".into());
    needed.extend(closed);
    let mut on = needed.clone();
    on.extend(notes::local_mount_points(&crate::procfs::read_mountinfo().unwrap_or_default()));
    on.sort();
    on.dedup();
    on.retain(|p| matches!(crate::shares::place(&table, &crate::shares::RealFs, p), crate::shares::Placed::Local { .. }));
    // The marks are placed beside the reader, since an open made between two
    // of them waits for an answer.
    let marker = {
        let (group, log) = (Arc::clone(&group), log.clone());
        move || {
            let mut marked = 0;
            for p in &on {
                if let Err(e) = group.mark_filesystem(p, FAN_OPEN_PERM | FAN_OPEN_EXEC_PERM) {
                    model::stderr_line!("guardd-linux: standing in: could not mark the file system of {p}: {e}");
                    if needed.contains(p) {
                        std::process::exit(1);
                    }
                } else {
                    marked += 1;
                }
            }
            for (path, key) in named.lock().unwrap_or_else(PoisonError::into_inner).iter() {
                let mask = if key.is_some() { FAN_OPEN_PERM } else { FAN_OPEN_PERM | FAN_EVENT_ON_CHILD };
                if !mark_checked(&group, path, *key, mask) {
                    model::stderr_line!("guardd-linux: standing in: could not mark a key an IdentityFile line names");
                }
            }
            let longest = if for_stall { crate::cover::FOR_A_STALL } else { LONGEST };
            if for_stall && let Err(e) = crate::cover::stands_now() {
                model::stderr_line!("guardd-linux: standing in: could not say so to the daemon: {e}");
            }
            log.info(format!("{READY}: {marked} paths' file systems marked in {} ms, for {} s at most", began.elapsed().as_millis(), longest.as_secs()));
        }
    };
    std::thread::Builder::new().name("marks".into()).spawn(marker).expect("the marks' thread starts");

    let mut buf = vec![0u8; 64 * 1024];
    let mut count = 0u64;
    loop {
        let events = match group.read(&mut buf, &mut |_| ()) {
            Ok(e) => e,
            Err(e) => {
                model::stderr_line!("guardd-linux: standing in ended: reading fanotify failed: {e}");
                return 1;
            }
        };
        let now = Instant::now();
        for ev in events {
            if ev.fd < 0 {
                continue;
            }
            let tid = u32::try_from(ev.tid).unwrap_or(0);
            let w = Watch::new(ev.fd, tid, ev.mask, now);
            let pid = selfprotect::tgid_of(tid).unwrap_or(tid);
            let exec = ev.mask & FAN_OPEN_EXEC_PERM != 0;
            if pid == me {
                let _ = group.respond(ev.fd, true);
                judge.release(ev.fd);
                continue;
            }
            let cgroup = std::fs::read(format!("/proc/{pid}/task/{tid}/cgroup")).ok();
            let at = cgroup.and_then(|c| crate::membership::path_in(&c, &hierarchy));
            let refused = match decide::stand_in_judges(at.as_deref(), exec) {
                decide::StandIn::LetThrough => {
                    let _ = group.respond(ev.fd, true);
                    false
                }
                decide::StandIn::ByPrivilege => {
                    let raises = selfprotect::exec_run(ev.fd, None, judge.gids).raises();
                    let _ = group.respond(ev.fd, !raises);
                    raises
                }
                // Answers it too, by the fail-closed path's rules.
                decide::StandIn::ByFile => judge.late(&w),
            };
            judge.release(ev.fd);
            if refused {
                count += 1;
                if count.ilog10() != (count - 1).checked_ilog10().unwrap_or(u32::MAX) {
                    log.info(format!("standing in: {count} asks of sessions refused so far, none in the decision log"));
                }
            }
        }
    }
}

/// A key an `IdentityFile` line names, by its path, with its device and inode;
/// or, for one not made yet, the folder it will be in, with none.
type NamedKey = (String, Option<(u64, u64)>);

/// The held files as the record gives them, each found by its path now and
/// known by its handle; a record that cannot be read holds every place, as it
/// does for the daemon.
fn held_view(record: HeldRecord) -> notes::HeldView {
    use std::os::unix::fs::MetadataExt;
    match record {
        HeldRecord::Absent => notes::HeldView::default(),
        HeldRecord::Failed(_) => notes::HeldView { failed: true, ..Default::default() },
        HeldRecord::Holds(files) => {
            let at = |f: &HeldFile| std::fs::symlink_metadata(&f.path).ok().map(|m| ((m.dev(), m.ino()), f.fid.clone()));
            notes::HeldView { keys: files.iter().filter_map(at).collect(), failed: false }
        }
    }
}
