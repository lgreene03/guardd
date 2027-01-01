//! fanotify's permission events: a group, its marks, its events and their
//! answers. Constants and layouts are those of the kernel's UAPI header
//! `linux/fanotify.h`, as Ubuntu 24.04 ships it.

/// `FAN_OPEN_PERM`: a file is being opened.
pub const FAN_OPEN_PERM: u64 = 0x0001_0000;
/// `FAN_OPEN_EXEC_PERM`: a file is being opened to run it.
pub const FAN_OPEN_EXEC_PERM: u64 = 0x0004_0000;
/// `FAN_EVENT_ON_CHILD`: on a folder's mark, its files' events too.
pub const FAN_EVENT_ON_CHILD: u64 = 0x0800_0000;

/// `struct fanotify_event_metadata`'s length, and `FANOTIFY_METADATA_VERSION`.
const METADATA_LEN: usize = 24;
const METADATA_VERSION: u8 = 3;

/// One event as read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub mask: u64,
    /// The opened file, open for Guard; -1 for none.
    pub fd: i32,
    /// The asking thread's ID, since the group reports threads
    /// (`FAN_REPORT_TID`): the thread that opens, which R-008's Linux form
    /// reads the call of; its process is looked up from it.
    pub tid: i32,
}

/// The events in one read, in order: `event_len`, `vers`, `reserved`,
/// `metadata_len`, `mask`, `fd`, `pid`, each event `event_len` long; with
/// `FAN_REPORT_TID` the `pid` field holds the thread's ID.
pub fn parse(buf: &[u8]) -> Vec<Event> {
    let mut out = Vec::new();
    let mut at = 0;
    while buf.len() >= at + METADATA_LEN {
        let b = &buf[at..];
        let len = u32::from_ne_bytes([b[0], b[1], b[2], b[3]]) as usize;
        if len < METADATA_LEN || len > b.len() || b[4] != METADATA_VERSION {
            break;
        }
        let mask = u64::from_ne_bytes(b[8..16].try_into().unwrap_or([0; 8]));
        let fd = i32::from_ne_bytes([b[16], b[17], b[18], b[19]]);
        let tid = i32::from_ne_bytes([b[20], b[21], b[22], b[23]]);
        out.push(Event { mask, fd, tid });
        at += len;
    }
    out
}

/// Whether an error from a read of the group is of the one file the kernel
/// could not open for it, whose open it has then refused, and not of the
/// group or this process: a lease another program holds on the file
/// (`EAGAIN`, since the group's opens do not wait for one), a locked encrypted
/// folder, a damaged file, or any other a file system gives.
pub fn of_one_file(e: &std::io::Error) -> bool {
    e.raw_os_error().is_some_and(|n| !matches!(n, libc::EBADF | libc::EFAULT | libc::EMFILE | libc::ENFILE | libc::ENOMEM))
}

/// The most errors the group itself could give too, in a row with no event
/// between them, that are taken as of files: a security module that keeps this
/// process from the group gives the same one, and for ever.
const REFUSED_IN_A_ROW: u32 = 100_000;

/// The files the kernel could not open for the group, said once a minute.
#[derive(Default)]
pub struct Unopened {
    count: u64,
    said: Option<std::time::Instant>,
}

impl Unopened {
    /// One more at `now`: how many there have been, where it is to be said.
    pub fn one(&mut self, now: std::time::Instant) -> Option<u64> {
        self.count += 1;
        if self.said.is_some_and(|at| now.saturating_duration_since(at) < std::time::Duration::from_secs(60)) {
            return None;
        }
        self.said = Some(now);
        Some(self.count)
    }
}

#[cfg(target_os = "linux")]
pub use group::{Group, dev_ino, path_of, unlinked};

#[cfg(target_os = "linux")]
mod group {
    use std::ffi::CString;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::{Event, REFUSED_IN_A_ROW, of_one_file, parse};

    const FAN_CLOEXEC: libc::c_uint = 0x0000_0001;
    const FAN_CLASS_CONTENT: libc::c_uint = 0x0000_0004;
    /// No limit on events waiting. Without it a full queue lets every new
    /// permission event through unasked: `fsnotify_insert_event` refuses
    /// the event and `fanotify_handle_event` then allows it (the kernel's
    /// `fs/notify/notification.c` and `fs/notify/fanotify/fanotify.c`).
    /// Each waiting event holds one blocked thread, so the queue is bounded
    /// by the threads there are.
    const FAN_UNLIMITED_QUEUE: libc::c_uint = 0x0000_0010;
    const FAN_UNLIMITED_MARKS: libc::c_uint = 0x0000_0020;
    /// Each event names the thread that asked, not its process, so that
    /// R-008's Linux form reads the call of the thread that opens alone; the
    /// daemon looks the process up from it.
    const FAN_REPORT_TID: libc::c_uint = 0x0000_0100;
    const FAN_MARK_ADD: libc::c_uint = 0x0000_0001;
    const FAN_MARK_FILESYSTEM: libc::c_uint = 0x0000_0100;
    const FAN_ALLOW: u32 = 0x01;
    const FAN_DENY: u32 = 0x02;

    /// A fanotify group for permission events.
    pub struct Group {
        fd: OwnedFd,
    }

    impl Group {
        pub fn new() -> io::Result<Group> {
            let flags = FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_UNLIMITED_QUEUE | FAN_UNLIMITED_MARKS | FAN_REPORT_TID;
            // Without `O_NONBLOCK` a read waits, for up to 45 seconds, for
            // the holder of a lease on the file to give it up, and no other
            // open is answered meanwhile (`break_lease` in `do_dentry_open`).
            let event_flags = (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC | libc::O_NONBLOCK) as libc::c_uint;
            // SAFETY: a system call that returns a new descriptor or -1.
            let raw = unsafe { libc::fanotify_init(flags, event_flags) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `raw` is a descriptor this process now owns alone.
            Ok(Group { fd: unsafe { OwnedFd::from_raw_fd(raw) } })
        }

        /// Its descriptor, which the daemon's end lets go first
        /// (`watchdog::Ending`).
        pub fn raw_fd(&self) -> i32 {
            self.fd.as_raw_fd()
        }

        fn mark(&self, flags: libc::c_uint, mask: u64, path: &str) -> io::Result<()> {
            let c = CString::new(path).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            // SAFETY: a system call on this group with a NUL-terminated path.
            let r = unsafe { libc::fanotify_mark(self.fd.as_raw_fd(), FAN_MARK_ADD | flags, mask, libc::AT_FDCWD, c.as_ptr()) };
            if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
        }

        /// Every open on the file system that holds `path`.
        pub fn mark_filesystem(&self, path: &str, mask: u64) -> io::Result<()> {
            self.mark(FAN_MARK_FILESYSTEM, mask, path)
        }

        /// Every open on the file system of the folder the descriptor `fd`
        /// holds, so the mark lands on the file system the descriptor was
        /// checked to be on. `fd` is an `O_PATH` descriptor, which
        /// `fanotify_mark(2)` refuses as the object itself when no path is
        /// given (`EBADF`, as seen in an Ubuntu VM), but takes
        /// as the folder a path is looked up from; so the path is `.`, the
        /// descriptor's own folder. A point that is not a folder, as a file
        /// bound over another, is not marked this way and is told so.
        pub fn mark_filesystem_fd(&self, fd: i32, mask: u64) -> io::Result<()> {
            // SAFETY: a system call on this group with a descriptor the
            // caller holds open and a NUL-terminated path.
            let r = unsafe { libc::fanotify_mark(self.fd.as_raw_fd(), FAN_MARK_ADD | FAN_MARK_FILESYSTEM, mask, fd, c".".as_ptr()) };
            if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
        }

        /// Opens of the file or folder at `path`; with `FAN_EVENT_ON_CHILD`
        /// in `mask`, of the files directly in a folder too.
        pub fn mark_inode(&self, path: &str, mask: u64) -> io::Result<()> {
            self.mark(0, mask, path)
        }

        /// Wait for events and read those waiting. `unopened` is told of each
        /// file the kernel could not open for the group ([`of_one_file`]).
        pub fn read(&self, buf: &mut [u8], unopened: &mut dyn FnMut(&io::Error)) -> io::Result<Vec<Event>> {
            let mut refused = 0;
            loop {
                // SAFETY: reads into a buffer the caller owns.
                let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    refused += u32::from(matches!(e.raw_os_error(), Some(libc::EACCES | libc::EPERM | libc::EINVAL)));
                    if of_one_file(&e) && refused < REFUSED_IN_A_ROW {
                        unopened(&e);
                        continue;
                    }
                    return Err(e);
                }
                return Ok(parse(&buf[..n as usize]));
            }
        }

        /// Answer the event whose descriptor is `fd`.
        pub fn respond(&self, fd: i32, allow: bool) -> io::Result<()> {
            let response = libc::fanotify_response { fd, response: if allow { FAN_ALLOW } else { FAN_DENY } };
            let len = std::mem::size_of::<libc::fanotify_response>();
            // SAFETY: writes one response struct this function owns.
            let n = unsafe { libc::write(self.fd.as_raw_fd(), (&response as *const libc::fanotify_response).cast(), len) };
            if n < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
        }
    }

    /// The path an event's descriptor was opened at, from `/proc`, which is
    /// never marked, as the kernel gives it: a name need not be UTF-8. A
    /// file removed since ends ` (deleted)`. None if it cannot be read, as
    /// for a path longer than the kernel gives.
    pub fn path_of(fd: i32) -> Option<std::ffi::OsString> {
        std::fs::read_link(format!("/proc/self/fd/{fd}")).ok().map(std::path::PathBuf::into_os_string)
    }

    /// The device and inode of an event's file.
    pub fn dev_ino(fd: i32) -> Option<(u64, u64)> {
        // SAFETY: fstat into a zeroed struct this function owns.
        unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            (libc::fstat(fd, &mut st) == 0).then_some((st.st_dev, st.st_ino))
        }
    }

    /// Whether an event's file has no name left, by its count of names, which
    /// a name a session chooses does not change. False if it cannot be read.
    /// A file system that gives every file a count of 0 reads as removed
    /// here, so a refusal on it is recorded by its place alone: the record
    /// is all that is affected.
    pub fn unlinked(fd: i32) -> bool {
        // SAFETY: fstat into a zeroed struct this function owns.
        unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            libc::fstat(fd, &mut st) == 0 && st.st_nlink == 0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(mask: u64, fd: i32, pid: i32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&(METADATA_LEN as u32).to_ne_bytes());
        b.push(METADATA_VERSION);
        b.push(0);
        b.extend_from_slice(&(METADATA_LEN as u16).to_ne_bytes());
        b.extend_from_slice(&mask.to_ne_bytes());
        b.extend_from_slice(&fd.to_ne_bytes());
        b.extend_from_slice(&pid.to_ne_bytes());
        b
    }

    #[test]
    fn events_parse_in_order_and_a_short_or_foreign_one_stops() {
        let mut two = event(FAN_OPEN_PERM, 7, 300);
        two.extend(event(FAN_OPEN_EXEC_PERM, 8, 301));
        assert_eq!(
            parse(&two),
            vec![Event { mask: FAN_OPEN_PERM, fd: 7, tid: 300 }, Event { mask: FAN_OPEN_EXEC_PERM, fd: 8, tid: 301 }]
        );
        assert_eq!(parse(&two[..30]), vec![Event { mask: FAN_OPEN_PERM, fd: 7, tid: 300 }]);
        let mut old = event(FAN_OPEN_PERM, 7, 300);
        old[4] = 2;
        assert_eq!(parse(&old), vec![]);
        assert_eq!(parse(&[]), vec![]);
    }

    #[test]
    fn a_file_the_kernel_cannot_open_ends_no_reader_and_a_broken_group_does() {
        let one = |code| of_one_file(&std::io::Error::from_raw_os_error(code));
        assert!([libc::EAGAIN, libc::ENXIO, libc::ESTALE, libc::ETXTBSY, libc::EACCES, libc::EIO, libc::EINVAL, libc::ENOTCONN, libc::EHOSTDOWN].into_iter().all(one));
        assert!(![libc::EBADF, libc::EFAULT, libc::EMFILE, libc::ENFILE, libc::ENOMEM].into_iter().any(one));
        assert!(!of_one_file(&std::io::Error::other("no number")));
    }

    #[test]
    fn files_not_opened_are_said_once_a_minute_with_their_count() {
        let (mut u, t) = (Unopened::default(), std::time::Instant::now());
        let after = |s| t + std::time::Duration::from_secs(s);
        assert_eq!([u.one(t), u.one(after(1)), u.one(after(59)), u.one(after(60)), u.one(after(61))], [Some(1), None, None, Some(4), None]);
    }

    /// The group's opens never wait for a lease's holder.
    #[test]
    fn the_groups_opens_do_not_wait() {
        let code = include_str!("fanotify.rs").split("#[cfg(test)]").next().unwrap();
        let made = code.split("pub fn new() -> io::Result<Group>").nth(1).unwrap().split("fanotify_init").next().unwrap();
        assert!(made.contains("O_NONBLOCK) as libc::c_uint;"));
    }

    /// A file is told removed by its count of names, whatever its path says:
    /// one a name of which was removed while another stays is not, and one
    /// named ` (deleted)` that is still there is not. Run on Linux only,
    /// where `unlinked` is.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_file_with_no_name_left_is_unlinked_by_its_count_of_names() {
        use std::os::fd::AsRawFd;
        let dir = std::env::temp_dir().join(format!("guard-unlinked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b, odd) = (dir.join("a"), dir.join("b"), dir.join("c (deleted)"));
        std::fs::write(&a, "x").unwrap();
        std::fs::write(&odd, "x").unwrap();
        let f = std::fs::File::open(&a).unwrap();
        let o = std::fs::File::open(&odd).unwrap();
        assert!(!unlinked(f.as_raw_fd()) && !unlinked(o.as_raw_fd()), "named, even ` (deleted)`");
        std::fs::hard_link(&a, &b).unwrap();
        std::fs::remove_file(&a).unwrap();
        assert!(!unlinked(f.as_raw_fd()), "one name removed, another stays");
        std::fs::remove_file(&b).unwrap();
        assert!(unlinked(f.as_raw_fd()), "no name left");
        assert!(!unlinked(-1), "unreadable");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
