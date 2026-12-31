//! The kernel's process events connector (`CONFIG_PROC_EVENTS`): fork,
//! exec and exit, over a netlink socket, for lineage; and, with the remote
//! switch on, a process's change of user IDs, from which a login's own sshd
//! process is known.
//!
//! Each event is queued on the socket before the process it is about can
//! do anything more: the kernel sends a fork's from `copy_process`, before
//! `kernel_clone` wakes the child, and an exec's from `exec_binprm`, before
//! the new image runs (`kernel/fork.c` and `fs/exec.c` in the kernel's
//! source); a netlink broadcast queues the message on the socket at once
//! when it has room (`netlink_broadcast_deliver` in
//! `net/netlink/af_netlink.c`). So a fanotify event read after it is never
//! ahead of the lineage that explains it, if the socket is read first.
//! With no room the message is dropped and the next read fails with
//! `ENOBUFS`: lineage must then be read again from `/proc`.
//!
//! The layouts are those of the kernel's UAPI headers, `linux/netlink.h`,
//! `linux/connector.h` and `linux/cn_proc.h`, as Ubuntu 24.04 ships them.

/// `NLMSG_DONE`, the type of a message carrying a connector payload.
const NLMSG_DONE: u16 = 3;
/// `CN_IDX_PROC` and `CN_VAL_PROC`: the process events connector.
pub const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
/// `PROC_CN_MCAST_LISTEN`.
const MCAST_LISTEN: u32 = 1;
const PROC_EVENT_FORK: u32 = 0x0000_0001;
const PROC_EVENT_EXEC: u32 = 0x0000_0002;
const PROC_EVENT_UID: u32 = 0x0000_0004;
const PROC_EVENT_EXIT: u32 = 0x8000_0000;

/// `struct nlmsghdr`: length, type, flags, sequence, port.
const NLMSG_HDR: usize = 16;
/// `struct cn_msg` before its data: id (idx, val), seq, ack, len, flags.
const CN_MSG_HDR: usize = 20;
/// `struct proc_event` before its union: what, cpu, timestamp_ns.
const PROC_EVENT_HDR: usize = 16;

/// One process event, by thread group (process) ID where it matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcEvent {
    /// A new process: `child` forked from `parent`. A new thread is not
    /// one, and is never reported as a fork here.
    Fork { parent: u32, child: u32 },
    /// The process `pid` ran a new image.
    Exec { pid: u32 },
    /// The process `pid` ended: its thread group leader exited.
    Exit { pid: u32 },
    /// The process `pid` changed its user IDs, its first thread's now its
    /// real `ruid` and effective `euid`: parsed only where asked for
    /// ([`parse_timed_with`]), as with the remote switch on.
    Uid { pid: u32, ruid: u32, euid: u32 },
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// The process events in one datagram read from the socket: every netlink
/// message in it that carries one, in order. A thread's start and end,
/// and every other kind of event, are left out.
#[cfg(test)]
pub fn parse(buf: &[u8]) -> Vec<ProcEvent> {
    parse_timed(buf).into_iter().map(|(ev, _)| ev).collect()
}

/// As [`parse`], with each change of a process's user IDs too where `uids`.
#[cfg(test)]
pub fn parse_with(buf: &[u8], uids: bool) -> Vec<ProcEvent> {
    parse_timed_with(buf, uids).into_iter().map(|(ev, _)| ev).collect()
}

/// As [`parse`], each event with when the kernel made it, in nanoseconds on
/// the monotonic clock (`ktime_get_ns` in `drivers/connector/cn_proc.c`),
/// the clock `CLOCK_MONOTONIC` reads.
#[cfg(test)]
pub fn parse_timed(buf: &[u8]) -> Vec<(ProcEvent, u64)> {
    parse_timed_with(buf, false)
}

/// As [`parse_timed`], with each change of a process's user IDs too where
/// `uids`, the remote switch on: none is parsed otherwise, so with the
/// switch off the events read, and their times, are those of before.
pub fn parse_timed_with(buf: &[u8], uids: bool) -> Vec<(ProcEvent, u64)> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(len) = u32_at(buf, at).map(|l| l as usize) {
        if len < NLMSG_HDR || at + len > buf.len() {
            break;
        }
        if let Some(ev) = parse_message(&buf[at..at + len], uids) {
            out.push(ev);
        }
        // Each message is padded to four bytes.
        at += (len + 3) & !3;
    }
    out
}

fn parse_message(m: &[u8], uids: bool) -> Option<(ProcEvent, u64)> {
    let cn = NLMSG_HDR;
    if u32_at(m, cn)? != CN_IDX_PROC || u32_at(m, cn + 4)? != CN_VAL_PROC {
        return None;
    }
    let data_len = usize::from(u16_at(m, cn + 16)?);
    let ev = m.get(cn + CN_MSG_HDR..cn + CN_MSG_HDR + data_len)?;
    let what = u32_at(ev, 0)?;
    let ts = u64_at(ev, 8)?;
    event(ev, what, uids).map(|e| (e, ts))
}

fn event(ev: &[u8], what: u32, uids: bool) -> Option<ProcEvent> {
    let d = PROC_EVENT_HDR;
    match what {
        PROC_EVENT_FORK => {
            let (parent_tgid, child_pid, child_tgid) = (u32_at(ev, d + 4)?, u32_at(ev, d + 8)?, u32_at(ev, d + 12)?);
            (child_pid == child_tgid).then_some(ProcEvent::Fork { parent: parent_tgid, child: child_tgid })
        }
        PROC_EVENT_EXEC => Some(ProcEvent::Exec { pid: u32_at(ev, d + 4)? }),
        PROC_EVENT_EXIT => {
            let (pid, tgid) = (u32_at(ev, d)?, u32_at(ev, d + 4)?);
            (pid == tgid).then_some(ProcEvent::Exit { pid: tgid })
        }
        // `struct id_proc_event`: pid, tgid, the real user, the effective.
        // A thread's own change is not its process's: each thread takes
        // a process's change, and the first thread's is the one read.
        PROC_EVENT_UID if uids => {
            let (pid, tgid, ruid, euid) = (u32_at(ev, d)?, u32_at(ev, d + 4)?, u32_at(ev, d + 8)?, u32_at(ev, d + 12)?);
            (pid == tgid).then_some(ProcEvent::Uid { pid: tgid, ruid, euid })
        }
        _ => None,
    }
}

/// The message that asks the connector for every process event, from the
/// listening port `port`.
pub fn listen_message(port: u32) -> Vec<u8> {
    let len = NLMSG_HDR + CN_MSG_HDR + 4;
    let mut m = Vec::with_capacity(len);
    m.extend_from_slice(&(len as u32).to_ne_bytes());
    m.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
    m.extend_from_slice(&0u16.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&port.to_ne_bytes());
    m.extend_from_slice(&CN_IDX_PROC.to_ne_bytes());
    m.extend_from_slice(&CN_VAL_PROC.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&4u16.to_ne_bytes());
    m.extend_from_slice(&0u16.to_ne_bytes());
    m.extend_from_slice(&MCAST_LISTEN.to_ne_bytes());
    m
}

/// The most reads of the socket one drain makes, each a datagram of one
/// event or a few. It bounds what is read, not how long that
/// takes, since applying an event reads `/proc`, which a starved machine can
/// hold up for tens of milliseconds each time: the worker's drains are bounded
/// by time too ([`crate::step::DRAIN_FOR`]). What is left waits on the socket
/// for the next drain, in order; a backlog the socket cannot hold is dropped
/// by the kernel, and that drop read again from `/proc`.
pub const MAX_DATAGRAMS: usize = 256;

/// Drain with `drain`, which gives whether more may be waiting and the
/// latest time an event it applied carried, until nothing is, until it has
/// applied an event made at or after `until`, the time the event to be
/// decided was read, or until `waiting` says that event no longer waits for
/// the worker, since the watchdog has answered it; gives whether more may
/// still be waiting. A drain whose moves are not all made says more may be,
/// and that it reached no time, so the event is not decided on it. So every
/// process event made before the event to be decided is applied first, and
/// lineage, and each session's cgroup, explain it; and no more, so a stream
/// of process events a session keeps up cannot hold the worker on one event.
/// Each drain is bounded by its count and its time, and the
/// event's own wait bounds the whole: its deadline or, for one the
/// fail-closed path holds, `watchdog::HOLD`. Only an event is drained for so:
/// a request waits its turn ([`crate::step::Parked`]).
pub fn drain_until(mut drain: impl FnMut() -> (bool, u64), mut waiting: impl FnMut() -> bool, until: u64) -> bool {
    loop {
        let (more, last) = drain();
        if !more || last >= until || !waiting() {
            return more;
        }
    }
}

/// What one drain of the socket found.
#[derive(Debug, Default)]
pub struct Drained {
    pub events: usize,
    /// The kernel dropped events since the last read.
    pub lost: bool,
    /// The drain stopped at `MAX_DATAGRAMS`, or its time was out: more may be
    /// waiting.
    pub more: bool,
    /// A read failed with an error that says nothing of what waits, so the
    /// drain proves nothing past its last event.
    pub failed: bool,
    /// The latest time an event it applied carried, 0 for none.
    pub last: u64,
}

/// What one read of the socket gave.
pub enum Read {
    Data(usize),
    Interrupted,
    /// `ENOBUFS`: the kernel dropped events.
    Lost,
    /// Nothing more waiting: `EAGAIN`.
    Empty,
    /// Any other error, which ends the drain.
    Failed,
}

/// Read up to `max` times with `read`, handing each event to `f` in order,
/// with its time ([`parse_timed_with`], changes of user IDs where `uids`),
/// while `more_time`, asked after each datagram is applied, says so.
pub fn drain_with(mut read: impl FnMut(&mut [u8]) -> Read, mut f: impl FnMut(ProcEvent, u64), max: usize, uids: bool, mut more_time: impl FnMut() -> bool) -> Drained {
    let mut buf = [0u8; 4096];
    let mut out = Drained::default();
    for _ in 0..max {
        match read(&mut buf) {
            Read::Data(n) => {
                for (ev, ts) in parse_timed_with(&buf[..n.min(buf.len())], uids) {
                    out.events += 1;
                    out.last = out.last.max(ts);
                    f(ev, ts);
                }
                if !more_time() {
                    break;
                }
            }
            Read::Interrupted => {}
            Read::Lost => out.lost = true,
            Read::Empty => return out,
            Read::Failed => {
                out.failed = true;
                return out;
            }
        }
    }
    out.more = true;
    out
}

#[cfg(target_os = "linux")]
pub use socket::{Connector, RECEIVE_BUFFER};

#[cfg(target_os = "linux")]
mod socket {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::{CN_IDX_PROC, Drained, MAX_DATAGRAMS, ProcEvent, Read, drain_with, listen_message};

    /// `NETLINK_CONNECTOR`, from `linux/netlink.h`.
    const NETLINK_CONNECTOR: libc::c_int = 11;
    /// `SO_RCVBUFFORCE`, from `asm-generic/socket.h`: a receive buffer past
    /// the system's limit, which root may set.
    const SO_RCVBUFFORCE: libc::c_int = 33;
    /// How much the socket holds before an event is dropped: at about 70
    /// bytes a message, over a hundred thousand events.
    pub const RECEIVE_BUFFER: libc::c_int = 8 << 20;

    /// `struct sockaddr_nl`.
    #[repr(C)]
    struct SockaddrNl {
        nl_family: libc::sa_family_t,
        nl_pad: libc::c_ushort,
        nl_pid: u32,
        nl_groups: u32,
    }

    /// A socket subscribed to every process event.
    pub struct Connector {
        fd: OwnedFd,
        /// Whether changes of user IDs are read, as with the remote switch
        /// on.
        uids: bool,
    }

    impl Connector {
        /// Listen for every process event, the socket's buffer `size` bytes,
        /// [`RECEIVE_BUFFER`] but for a check's; with each change of a
        /// process's user IDs read too where `uids`.
        pub fn open(size: libc::c_int, uids: bool) -> io::Result<Connector> {
            Connector::open_at(size, uids, Some(std::process::id()))
        }

        /// A second subscription in this process, for the remote kind's own
        /// reader, reading changes of user IDs: bound with no port of its
        /// own, so the kernel gives it one, since the first holds the
        /// process's number (a second bind of that number is refused,
        /// `EADDRINUSE`).
        pub fn open_beside(size: libc::c_int) -> io::Result<Connector> {
            Connector::open_at(size, true, None)
        }

        fn open_at(size: libc::c_int, uids: bool, port: Option<u32>) -> io::Result<Connector> {
            // SAFETY: plain system calls on a socket this function owns.
            unsafe {
                let raw = libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, NETLINK_CONNECTOR);
                if raw < 0 {
                    return Err(io::Error::last_os_error());
                }
                let fd = OwnedFd::from_raw_fd(raw);
                // Best effort: the default buffer still works, only sooner full.
                libc::setsockopt(
                    raw,
                    libc::SOL_SOCKET,
                    SO_RCVBUFFORCE,
                    (&size as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                let addr = SockaddrNl { nl_family: libc::AF_NETLINK as libc::sa_family_t, nl_pad: 0, nl_pid: port.unwrap_or(0), nl_groups: CN_IDX_PROC };
                if libc::bind(raw, (&addr as *const SockaddrNl).cast(), std::mem::size_of::<SockaddrNl>() as libc::socklen_t) < 0 {
                    return Err(io::Error::last_os_error());
                }
                // With no port asked for, the one the kernel gave.
                let port = match port {
                    Some(p) => p,
                    None => {
                        let mut got = SockaddrNl { nl_family: 0, nl_pad: 0, nl_pid: 0, nl_groups: 0 };
                        let mut len = std::mem::size_of::<SockaddrNl>() as libc::socklen_t;
                        if libc::getsockname(raw, (&mut got as *mut SockaddrNl).cast(), &mut len) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                        got.nl_pid
                    }
                };
                let msg = listen_message(port);
                if libc::send(raw, msg.as_ptr().cast(), msg.len(), 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Connector { fd, uids })
            }
        }

        /// Wait until an event can be read, however long that is.
        pub fn wait(&self) -> io::Result<()> {
            let mut p = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            loop {
                // SAFETY: polls one descriptor this connector owns, with no timeout.
                let n = unsafe { libc::poll(&mut p, 1, -1) };
                if n > 0 {
                    return Ok(());
                }
                let e = io::Error::last_os_error();
                if n < 0 && e.raw_os_error() != Some(libc::EINTR) {
                    return Err(e);
                }
            }
        }

        /// Read the events waiting, without blocking, at most
        /// `MAX_DATAGRAMS` reads, handing each to `f` in order, with its
        /// time.
        pub fn drain(&self, f: impl FnMut(ProcEvent, u64)) -> Drained {
            self.drain_while(f, || true)
        }

        /// The same, while `more_time`, asked after each datagram, says so.
        pub fn drain_while(&self, f: impl FnMut(ProcEvent, u64), more_time: impl FnMut() -> bool) -> Drained {
            let fd = self.fd.as_raw_fd();
            let read = |buf: &mut [u8]| {
                // SAFETY: reads into a buffer the caller owns, at most its length.
                let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
                if n > 0 {
                    return Read::Data(n as usize);
                }
                if n == 0 {
                    return Read::Empty;
                }
                match io::Error::last_os_error().raw_os_error() {
                    Some(libc::EINTR) => Read::Interrupted,
                    Some(libc::ENOBUFS) => Read::Lost,
                    Some(libc::EAGAIN) => Read::Empty,
                    _ => Read::Failed,
                }
            };
            drain_with(read, f, MAX_DATAGRAMS, self.uids, more_time)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A fork's datagram, and an exec's, made at `ts`.
    pub(crate) fn fork_at(parent: u32, child: u32, ts: u64) -> Vec<u8> {
        message_at(PROC_EVENT_FORK, &[parent, parent, child, child], ts)
    }

    pub(crate) fn exec_at(pid: u32, ts: u64) -> Vec<u8> {
        message_at(PROC_EVENT_EXEC, &[pid, pid], ts)
    }

    fn message(what: u32, fields: &[u32]) -> Vec<u8> {
        message_at(what, fields, 123_456_789)
    }

    /// A datagram as the kernel sends it: header, connector header, event.
    fn message_at(what: u32, fields: &[u32], ts: u64) -> Vec<u8> {
        let mut ev = Vec::new();
        ev.extend_from_slice(&what.to_ne_bytes());
        ev.extend_from_slice(&3u32.to_ne_bytes()); // cpu
        ev.extend_from_slice(&ts.to_ne_bytes()); // timestamp
        for f in fields {
            ev.extend_from_slice(&f.to_ne_bytes());
        }
        let len = NLMSG_HDR + CN_MSG_HDR + ev.len();
        let mut m = Vec::new();
        m.extend_from_slice(&(len as u32).to_ne_bytes());
        m.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
        m.extend_from_slice(&[0; 10]);
        m.extend_from_slice(&CN_IDX_PROC.to_ne_bytes());
        m.extend_from_slice(&CN_VAL_PROC.to_ne_bytes());
        m.extend_from_slice(&[0; 8]);
        m.extend_from_slice(&(ev.len() as u16).to_ne_bytes());
        m.extend_from_slice(&[0; 2]);
        m.extend_from_slice(&ev);
        m
    }

    #[test]
    fn forks_execs_and_exits_of_processes_parse_and_threads_do_not() {
        // fork: parent_pid, parent_tgid, child_pid, child_tgid.
        assert_eq!(parse(&message(PROC_EVENT_FORK, &[10, 10, 20, 20])), vec![ProcEvent::Fork { parent: 10, child: 20 }]);
        // A thread of 10 started from its thread 11: no process.
        assert_eq!(parse(&message(PROC_EVENT_FORK, &[11, 10, 12, 10])), vec![]);
        // A process forked by a thread other than its leader.
        assert_eq!(parse(&message(PROC_EVENT_FORK, &[11, 10, 30, 30])), vec![ProcEvent::Fork { parent: 10, child: 30 }]);
        assert_eq!(parse(&message(PROC_EVENT_EXEC, &[20, 20])), vec![ProcEvent::Exec { pid: 20 }]);
        // exit: pid, tgid, code, signal, parent pid, parent tgid.
        assert_eq!(parse(&message(PROC_EVENT_EXIT, &[20, 20, 0, 17, 10, 10])), vec![ProcEvent::Exit { pid: 20 }]);
        assert_eq!(parse(&message(PROC_EVENT_EXIT, &[12, 10, 0, 0, 1, 1])), vec![], "a thread's end");
        // A uid change, and the connector's acknowledgement, are not wanted.
        assert_eq!(parse(&message(0x4, &[20, 20, 1000, 1000])), vec![]);
        assert_eq!(parse(&message(0, &[0])), vec![]);
    }

    /// The remote kind: a change of a process's user IDs, its real and
    /// its effective, is parsed only where
    /// asked for, as with the remote switch on, and a thread's own is not
    /// its process's. With the switch off none is, and a drain gives what it
    /// gave before, its times among them.
    #[test]
    fn a_change_of_user_ids_is_parsed_only_where_asked() {
        // id: pid, tgid, the real user, the effective.
        let uid = message(PROC_EVENT_UID, &[20, 20, 1003, 1003]);
        assert_eq!(parse(&uid), vec![]);
        assert_eq!(parse_with(&uid, false), vec![]);
        assert_eq!(parse_with(&uid, true), vec![ProcEvent::Uid { pid: 20, ruid: 1003, euid: 1003 }]);
        assert_eq!(parse_with(&message(PROC_EVENT_UID, &[21, 20, 1003, 1003]), true), vec![], "a thread's own");
        assert_eq!(parse_with(&message(PROC_EVENT_UID, &[20, 20, 0, 1003]), true), vec![ProcEvent::Uid { pid: 20, ruid: 0, euid: 1003 }], "the effective alone, as told");
        assert_eq!(parse_with(&uid[..uid.len() - 4], true), vec![], "cut short");
        let mut both = message(PROC_EVENT_EXEC, &[2, 2]);
        both.extend(uid.clone());
        for (uids, want) in [(false, 1), (true, 2)] {
            let mut once = Some(both.clone());
            let mut seen = Vec::new();
            let d = drain_with(
                |buf: &mut [u8]| match once.take() {
                    Some(m) => {
                        buf[..m.len()].copy_from_slice(&m);
                        Read::Data(m.len())
                    }
                    None => Read::Empty,
                },
                |ev, _| seen.push(ev),
                MAX_DATAGRAMS,
                uids,
                || true,
            );
            assert_eq!((d.events, seen.len()), (want, want), "uids {uids}");
        }
    }

    /// Each event comes with the time the kernel made it, from the event's
    /// header, so a fork can be placed before or after a move.
    #[test]
    fn each_event_carries_the_time_the_kernel_made_it() {
        let mut two = message(PROC_EVENT_FORK, &[1, 1, 2, 2]);
        two.extend(message(PROC_EVENT_EXEC, &[2, 2]));
        assert_eq!(
            parse_timed(&two),
            vec![(ProcEvent::Fork { parent: 1, child: 2 }, 123_456_789), (ProcEvent::Exec { pid: 2 }, 123_456_789)]
        );
        let mut seen = Vec::new();
        let mut once = Some(two.clone());
        drain_with(
            |buf: &mut [u8]| match once.take() {
                Some(m) => {
                    buf[..m.len()].copy_from_slice(&m);
                    Read::Data(m.len())
                }
                None => Read::Empty,
            },
            |ev, ts| seen.push((ev, ts)),
            MAX_DATAGRAMS,
            false,
            || true,
        );
        assert_eq!(seen, parse_timed(&two));
    }

    #[test]
    fn several_messages_in_one_datagram_parse_in_order_and_a_short_one_stops() {
        let mut two = message(PROC_EVENT_FORK, &[1, 1, 2, 2]);
        two.extend(message(PROC_EVENT_EXEC, &[2, 2]));
        assert_eq!(parse(&two), vec![ProcEvent::Fork { parent: 1, child: 2 }, ProcEvent::Exec { pid: 2 }]);
        let whole = message(PROC_EVENT_EXEC, &[2, 2]);
        assert_eq!(parse(&whole[..whole.len() - 3]), vec![]);
        assert_eq!(parse(&[]), vec![]);
        // Another connector's message is not ours.
        let mut other = message(PROC_EVENT_EXEC, &[2, 2]);
        other[NLMSG_HDR] = 7;
        assert_eq!(parse(&other), vec![]);
    }

    /// One drain reads at most `MAX_DATAGRAMS`, however many
    /// wait, and says more may wait; the rest are read by the next, in
    /// order. A drop is noted and the reading goes on; an empty socket ends
    /// it.
    #[test]
    fn a_drain_reads_a_bounded_number_and_says_more_may_wait() {
        let one = message(PROC_EVENT_EXEC, &[2, 2]);
        let mut sent = 0usize;
        let mut seen = 0usize;
        let endless = |buf: &mut [u8]| {
            sent += 1;
            buf[..one.len()].copy_from_slice(&one);
            Read::Data(one.len())
        };
        let d = drain_with(endless, |_, _| seen += 1, MAX_DATAGRAMS, false, || true);
        assert_eq!((d.events, d.more, d.lost), (MAX_DATAGRAMS, true, false));
        assert_eq!((sent, seen), (MAX_DATAGRAMS, MAX_DATAGRAMS));
        let mut script = vec![Read::Lost, Read::Interrupted, Read::Data(one.len()), Read::Empty].into_iter();
        let d = drain_with(
            |buf: &mut [u8]| {
                buf[..one.len()].copy_from_slice(&one);
                script.next().unwrap_or(Read::Empty)
            },
            |_, _| (),
            MAX_DATAGRAMS,
            false,
            || true,
        );
        assert_eq!((d.events, d.more, d.lost, d.failed), (1, false, true, false));
        // An error that is not `EAGAIN` ends the drain too, but says so, since
        // it proves nothing waits no longer.
        let mut script = vec![Read::Data(one.len()), Read::Failed, Read::Data(one.len())].into_iter();
        let d = drain_with(
            |buf: &mut [u8]| {
                buf[..one.len()].copy_from_slice(&one);
                script.next().unwrap_or(Read::Empty)
            },
            |_, _| (),
            MAX_DATAGRAMS,
            false,
            || true,
        );
        assert_eq!((d.events, d.more, d.lost, d.failed), (1, false, false, true));
    }

    /// A drain whose time is out stops after the datagram it is on, never
    /// before one, and says more may wait, its last time that of the last
    /// event applied; one that ends with its socket empty is whole, however
    /// long it took.
    #[test]
    fn a_drain_stops_when_its_time_is_out_and_always_reads_one() {
        let one = message(PROC_EVENT_EXEC, &[2, 2]);
        let endless = |buf: &mut [u8]| {
            buf[..one.len()].copy_from_slice(&one);
            Read::Data(one.len())
        };
        for asked in [1usize, 3] {
            let mut left = asked;
            let mut seen = 0;
            let d = drain_with(endless, |_, _| seen += 1, MAX_DATAGRAMS, false, || {
                left -= 1;
                left > 0
            });
            assert_eq!((d.events, seen, d.more, d.last), (asked, asked, true, 123_456_789));
        }
        let d = drain_with(|_: &mut [u8]| Read::Empty, |_, _| (), MAX_DATAGRAMS, false, || false);
        assert_eq!((d.events, d.more), (0, false), "nothing waited");
    }

    /// Before an event is decided the connector is drained until nothing
    /// more waits, however many drains that takes, unless the event has
    /// been answered meanwhile by the watchdog; and only as
    /// far as the event itself: once a drain has applied a process event
    /// made at or after the event was read, no more is drained for it, so a
    /// stream of process events never ending cannot hold the worker.
    #[test]
    fn the_connector_is_drained_to_empty_while_the_event_waits() {
        let mut left = 3;
        let mut drains = 0;
        let more = drain_until(
            || {
                drains += 1;
                left -= 1;
                (left > 0, 10)
            },
            || true,
            100,
        );
        assert_eq!((drains, more), (3, false), "three drains, the last finding the socket empty");
        let mut drains = 0;
        let mut asked = 0;
        let more = drain_until(
            || {
                drains += 1;
                (true, 10)
            },
            || {
                asked += 1;
                asked < 2
            },
            100,
        );
        assert_eq!((drains, more), (2, true), "the event answered after the second drain: no third");
        // An endless stream: each drain applies later events; the third
        // reaches one made after the event was read at 100.
        let mut drains = 0u64;
        let more = drain_until(
            || {
                drains += 1;
                (true, drains * 40)
            },
            || true,
            100,
        );
        assert_eq!((drains, more), (3, true), "stopped at the event's own time, more still waiting");
    }

    #[test]
    fn the_listen_message_asks_for_process_events() {
        let m = listen_message(4242);
        assert_eq!(m.len(), 40);
        assert_eq!(u32_at(&m, 0), Some(40));
        assert_eq!(u16_at(&m, 4), Some(NLMSG_DONE));
        assert_eq!(u32_at(&m, 12), Some(4242));
        assert_eq!((u32_at(&m, 16), u32_at(&m, 20)), (Some(CN_IDX_PROC), Some(CN_VAL_PROC)));
        assert_eq!(u16_at(&m, 32), Some(4));
        assert_eq!(u32_at(&m, 36), Some(MCAST_LISTEN));
    }
}
