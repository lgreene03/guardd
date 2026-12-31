//! What covers the gap when the daemon ends itself: its overseer, about to
//! end a daemon whose worker is stuck, first starts a stand-in
//! (`daemon/stand_in.rs`), which refuses each session already in Guard's
//! cgroup hierarchy its files until the next daemon judges. The stuck
//! daemon's watchdog answers for as long as the stand-in takes to start, or
//! for [`WITHIN`]: one that takes longer, or cannot start, leaves the gap open
//! until it stands or the next daemon does.
//!
//! It is told of over a pipe, its standard input: its process's number, so
//! that the stuck daemon's reader lets its opens through at once, then a byte
//! once its marks are placed. The next daemon has no such pipe, so the stuck
//! one makes a sign, an empty folder in a folder of root's alone, before it
//! starts the stand-in, which ends once the next daemon has removed it, or
//! after its own limit. The stand-in makes nothing itself: while lineage is
//! behind, Guard's BPF programs judge a process just started as a script's.
//!
//! Only a stuck worker is covered. A watchdog that is stuck answers nothing,
//! so nothing could start under it and no wait would be safe; a panic, a
//! failed read of fanotify and a kill end the daemon at once.

use std::ffi::OsString;
use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use crate::watchdog::Stall;

/// The flag that makes a stand-in one for this, beside the daemon's own.
pub const FLAG: &str = "--stand-in-for-a-stall";

/// The folder that says it stands in, in the hierarchy's.
pub const SIGN: &str = "standing-in";

/// How long the overseer waits for it before it ends the daemon all the
/// same: half of what the stand-in then stands for, so that the rest is left
/// for the next daemon's start.
pub const WITHIN: Duration = Duration::from_secs(15);

/// How often it looks for it.
pub const LOOK: Duration = Duration::from_millis(100);

/// How long a stand-in started for a stall stands, its own start included.
pub const FOR_A_STALL: Duration = Duration::from_secs(45);

/// Whether a daemon ended for `stall` has a stand-in started first, one that
/// can stand in for it, `standable`.
pub fn covers(stall: Stall, standable: bool) -> bool {
    match stall {
        Stall::Worker | Stall::Endless | Stall::Lineage | Stall::Moving => standable,
        Stall::Watchdog => false,
    }
}

/// The stand-in's flags: the daemon's own, `own`, and [`FLAG`].
pub fn flags(own: impl Iterator<Item = OsString>) -> Vec<OsString> {
    own.chain([OsString::from(FLAG)]).collect()
}

/// Before the stand-in's program is loaded, in its process, by calls a child
/// between fork and exec may make: let go of the daemon's fanotify groups,
/// `groups`, and say which process it is on its standard input.
///
/// A group's file is released only once nobody holds it. A child that held one
/// while the daemon ended would wait in its own exec for an answer nobody
/// gives, and so would every open on the machine.
pub fn in_the_child(groups: &[i32]) {
    let pid = std::process::id().to_ne_bytes();
    // SAFETY: closes this process's own copies and writes a local buffer.
    unsafe {
        for fd in groups.iter().filter(|fd| **fd >= 0) {
            libc::close(*fd);
        }
        libc::write(0, pid.as_ptr().cast(), pid.len());
    }
}

/// The stand-in's marks are placed.
pub fn stands_now() -> std::io::Result<()> {
    // SAFETY: writes a local buffer to its standard input, the pipe.
    match unsafe { libc::write(0, [1u8].as_ptr().cast(), 1) } {
        1 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// Wait at the pipe `from` for the stand-in's process number, kept in `child`,
/// and its word that it stands, for `within`; whether it came. A stand-in
/// that has ended is not waited for. One that does not stand is no longer in
/// `child`, so that nothing is let through by its number.
pub fn wait(from: OwnedFd, child: &AtomicU32, within: Duration) -> bool {
    let stands = told(from, child, within);
    if !stands {
        child.store(0, Ordering::Release);
    }
    stands
}

fn told(from: OwnedFd, child: &AtomicU32, within: Duration) -> bool {
    let until = Instant::now() + within;
    let mut from = std::fs::File::from(from);
    let mut got = Vec::new();
    while got.len() <= 4 {
        let left = i32::try_from(until.saturating_duration_since(Instant::now()).as_millis()).unwrap_or(i32::MAX);
        let mut p = libc::pollfd { fd: from.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: waits on one descriptor this function owns.
        match unsafe { libc::poll(&mut p, 1, left) } {
            0 => return false,
            n if n < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted => return false,
            n if n < 0 => continue,
            _ => {}
        }
        let mut byte = [0];
        match from.read(&mut byte) {
            Ok(1) => got.push(byte[0]),
            _ => return false,
        }
        if let Ok(pid) = <[u8; 4]>::try_from(&got[..]) {
            child.store(u32::from_ne_bytes(pid), Ordering::Release);
        }
    }
    true
}

/// Whether a stand-in begun `for_now` ago ends: its limit has passed, or
/// [`SIGN`] is gone from `dir`, since the next daemon judges, or the one that
/// started it went on.
pub fn over(for_now: Duration, dir: &Path) -> bool {
    for_now >= FOR_A_STALL || std::fs::symlink_metadata(dir.join(SIGN)).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

/// Make the sign in `dir`; one left there by an earlier is as good.
pub fn sign(dir: &Path) -> std::io::Result<()> {
    match std::fs::create_dir(dir.join(SIGN)) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => Err(e),
        _ => Ok(()),
    }
}

/// Have every stand-in in `dir` end: a daemon judges.
pub fn end(dir: &Path) {
    let _ = std::fs::remove_dir(dir.join(SIGN));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("guard-cover-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        end(&d);
        d
    }

    /// A stuck worker is covered, its watchdog answering still; a stuck
    /// watchdog, which answers nothing, is not; nor is a daemon that refuses
    /// nothing, or whose sessions a stand-in could not tell.
    #[test]
    fn only_a_stuck_worker_is_covered() {
        assert!(covers(Stall::Worker, true) && covers(Stall::Endless, true) && covers(Stall::Lineage, true) && covers(Stall::Moving, true));
        assert!(!covers(Stall::Watchdog, true) && !covers(Stall::Worker, false));
    }

    /// It runs with the daemon's own flags, so that it knows the same files.
    #[test]
    fn it_has_the_daemons_flags_and_its_own() {
        let own = ["--enforce", "--closed", "/srv/kept"].map(OsString::from);
        assert_eq!(flags(own.into_iter()), ["--enforce", "--closed", "/srv/kept", FLAG].map(OsString::from));
    }

    /// The overseer waits for the word that it stands, with its process's
    /// number before; not for one that has ended, nor past its bound, whose
    /// number is then kept no longer.
    #[test]
    fn the_wait_ends_when_it_stands_or_ends_or_takes_too_long() {
        use std::io::Write;
        let long = Duration::from_secs(600);
        let child = AtomicU32::new(0);
        let pipe = || std::io::pipe().unwrap();
        let (r, mut w) = pipe();
        w.write_all(&77u32.to_ne_bytes()).unwrap();
        w.write_all(&[1]).unwrap();
        assert!(wait(r.into(), &child, long));
        assert_eq!(child.load(Ordering::Acquire), 77);
        let (r, mut w) = pipe();
        w.write_all(&78u32.to_ne_bytes()).unwrap();
        drop(w);
        assert!(!wait(r.into(), &child, long), "it ended");
        assert_eq!(child.load(Ordering::Acquire), 0);
        let (r, mut w) = pipe();
        w.write_all(&79u32.to_ne_bytes()).unwrap();
        assert!(!told(r.try_clone().unwrap().into(), &child, Duration::from_millis(5)), "too long");
        assert_eq!(child.load(Ordering::Acquire), 79, "its opens are let through meanwhile");
        assert!(!wait(r.into(), &child, Duration::from_millis(5)));
        assert_eq!(child.load(Ordering::Acquire), 0, "and no longer");
    }

    /// The child holds none of the daemon's fanotify groups once it says who
    /// it is, before its program is loaded: a pipe stands for one here, whose
    /// other end is told once nobody holds it.
    #[test]
    fn the_child_lets_the_daemons_groups_go_before_its_exec() {
        use std::os::unix::process::CommandExt;
        for closes in [false, true] {
            let (mut gone, group) = std::io::pipe().unwrap();
            let (ours, theirs) = std::io::pipe().unwrap();
            // Held past an exec too, as it would be before one.
            // SAFETY: a flag of this process's own descriptor.
            assert_eq!(unsafe { libc::fcntl(group.as_raw_fd(), libc::F_SETFD, 0) }, 0);
            let groups = [if closes { group.as_raw_fd() } else { -1 }, -1];
            let mut c = std::process::Command::new("/bin/sleep");
            c.arg("600").stdin(theirs);
            // SAFETY: calls a child may make before its exec.
            unsafe {
                c.pre_exec(move || {
                    in_the_child(&groups);
                    Ok(())
                });
            }
            let mut child = c.spawn().unwrap();
            drop(c);
            let pid = AtomicU32::new(0);
            assert!(!told(ours.into(), &pid, Duration::from_millis(200)), "it never stands");
            assert_eq!(pid.load(Ordering::Acquire), child.id());
            drop(group);
            // SAFETY: a flag of this process's own descriptor.
            assert_eq!(unsafe { libc::fcntl(gone.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) }, 0);
            let let_go = matches!(gone.read(&mut [0]), Ok(0));
            child.kill().unwrap();
            child.wait().unwrap();
            assert_eq!(let_go, closes);
        }
    }

    /// The sign, made before the stand-in starts: it ends once the next daemon
    /// has removed it, or the one that made it has, or at its limit.
    #[test]
    fn it_ends_once_the_next_daemon_judges() {
        let d = folder("sign");
        sign(&d).unwrap();
        sign(&d).unwrap();
        assert!(!over(Duration::ZERO, &d));
        assert!(!over(FOR_A_STALL - LOOK, &d) && over(FOR_A_STALL, &d));
        end(&d);
        assert!(over(Duration::ZERO, &d));
        end(&d);
        std::fs::remove_dir(&d).unwrap();
        assert!(sign(&d).is_err(), "no folder to make it in");
    }

    /// The daemon's side, which no host build compiles, held by its text: the
    /// stand-in stands before the BPF programs' word is withdrawn and the
    /// groups let go, is started on a thread of its own, which an open nobody
    /// answers would hold, and is ended only once the next daemon judges.
    #[test]
    fn the_overseer_has_it_stand_before_the_daemon_ends() {
        let daemon = include_str!("daemon.rs");
        let oversee = daemon.split("impl crate::watchdog::Oversees for Overseer {").nth(1).and_then(|r| r.split("\n}\n").next()).expect("the overseer");
        let at = |text: &str| oversee.find(text).unwrap_or_else(|| panic!("{text}"));
        assert!(at("fn before(") < at("crate::cover::covers(stall, self.standable)") && at("crate::cover::covers(") < at("stand_in::ahead(") && at("stand_in::ahead(") < at("fn end("), "{oversee}");
        assert!(at("fn end(") < at("end_daemon(") && at("end_daemon(") < at("keep::withdraw()"));
        // One that went on ends the stand-in it started.
        assert!(at("fn went_on(") < at("crate::cover::end("));
        assert!(at("crate::cover::end(") < at("self.stand_in_pid.store(0, Ordering::Release);"));
        assert_eq!(oversee.matches("stand_in::ahead(").count(), 1, "started before an end alone");
        assert!(daemon.contains("standable: config.mode == Mode::Enforce && config.marks == Marks::Filesystem && membership.hierarchy.is_some(),"));
        assert!(at("fn each(") < at("keep::say_again("));
        assert!(daemon.contains("    watchdog.end();\n    watchdog.lineage_at(monotonic_ns(), Instant::now());\n    crate::cover::end(Path::new(LINEAGE_DIR));\n    loop {\n"), "once the start is over");
        let reader = daemon.split(".name(\"reader\".into())").nth(1).expect("the reader");
        assert!(reader.find("stand_in_pid.load(").expect("its opens") < reader.find("watchdog.arm(").expect("the rest"));
        assert!(reader.contains("|| (stand_in != 0 && selfprotect::in_group(stand_in, tid)) {"), "its threads alone, once it is known");
        let stand_in = include_str!("daemon/stand_in.rs");
        let ahead = stand_in.split("pub fn ahead(").nth(1).and_then(|r| r.split("\n}\n").next()).expect("ahead");
        let at = |text: &str| ahead.find(text).unwrap_or_else(|| panic!("{text}"));
        assert!(at("crate::cover::sign(") < at("crate::cover::in_the_child(&groups)") && at("crate::cover::in_the_child(") < at(".spawn()") && at(".spawn()") < at("crate::cover::wait("));
        assert!(ahead.contains("\"/proc/self/exe\"") && ahead.contains("let groups = ending.kept();"));
        // It says that it stands once every mark is placed, never before.
        let marker = stand_in.split("let marker = {").nth(1).expect("the marks");
        let at = |text: &str| marker.find(text).unwrap_or_else(|| panic!("{text}"));
        assert!(at("mark_checked(") < at("crate::cover::stands_now(") && at("crate::cover::stands_now(") < at("{READY}:"));
        assert!(stand_in.contains("if for_stall { crate::cover::over(began.elapsed(), Path::new(LINEAGE_DIR)) } else { began.elapsed() >= LONGEST }"));
    }
}
