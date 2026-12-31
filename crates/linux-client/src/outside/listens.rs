//! The exposed kind's records: each listen on an IPv4 or IPv6 socket
//! by a process outside every session, which the `exposed` program writes,
//! with the exposed switch on, to a ring buffer of its own that the worker
//! reads after each read of the connector and before any decision, so that a
//! listener is marked before an exec it makes later is judged. One fixed
//! layout of 72 bytes, little-endian but for the address, which is in the
//! network's order as the kernel keeps it:
//!
//! | Offset | Size | What |
//! |---|---|---|
//! | 0 | 4 | The socket's family: `AF_INET` or `AF_INET6` |
//! | 4 | 4 | Its network namespace, by the inode `/proc/PID/ns/net` names |
//! | 8 | 8 | The caller's process (high 32 bits) and thread (low 32) |
//! | 16 | 8 | The caller's thread group's start after boot, in nanoseconds |
//! | 24 | 8 | When it listened, on the clock the connector's events carry |
//! | 32 | 8 | The socket's cookie |
//! | 40 | 4 | The bound port, in the host's order, 0 where none is bound yet |
//! | 44 | 4 | The device of its program's file, as the kernel encodes it |
//! | 48 | 8 | Its program's file's inode |
//! | 56 | 16 | The bound address: an IPv4 address in its first four bytes, or an IPv6 address |
//!
//! The socket is bound by then, since a listen follows a bind, and the hook
//! runs before the protocol's own listen (`__sys_listen` in
//! `net/socket.c`); one never bound reads as every address and port 0, as
//! the protocol then binds it to every address, which fails closed.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::progs::{AF_INET, AF_INET6};

pub const SIZE: usize = 72;
pub const FAMILY: usize = 0;
pub const NET: usize = 4;
pub const PID_TGID: usize = 8;
pub const START: usize = 16;
pub const AT: usize = 24;
pub const COOKIE: usize = 32;
pub const PORT: usize = 40;
pub const DEV: usize = 44;
pub const INO: usize = 48;
pub const ADDR: usize = 56;

/// The ring buffer's data, a power of two and a whole number of pages:
/// room for over 900 records, which a listen makes one of.
pub const RING_SIZE: u32 = 64 * 1024;

/// One listen, read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listen {
    pub pid: u32,
    pub tid: u32,
    /// The caller's thread group's start after boot, in nanoseconds.
    pub start_ns: u64,
    /// When it listened, on the connector's clock.
    pub at: u64,
    pub cookie: u64,
    /// Its network namespace's inode; 0 where it was not read.
    pub net: u32,
    pub local: SocketAddr,
    /// Its program's file, by the kernel's device and inode; none where the
    /// program read none, as for a task with no memory of its own.
    pub file: Option<lineage::FileId>,
}

impl Listen {
    /// Whether it listens beyond loopback (`policy::listen::beyond_loopback`).
    pub fn exposed(&self) -> bool {
        policy::listen::beyond_loopback(self.local.ip())
    }
}

/// Read one record; one not whole, or of a family the program never
/// records, is refused.
pub fn parse(b: &[u8]) -> Result<Listen, String> {
    if b.len() < SIZE {
        return Err(format!("a listen's record of {} bytes, not {SIZE}", b.len()));
    }
    let u32_at = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
    let u64_at = |at: usize| u64::from(u32_at(at)) | (u64::from(u32_at(at + 4)) << 32);
    let port = (u32_at(PORT) & 0xffff) as u16;
    let ip = match i32::try_from(u32_at(FAMILY)) {
        Ok(AF_INET) => IpAddr::V4(Ipv4Addr::new(b[ADDR], b[ADDR + 1], b[ADDR + 2], b[ADDR + 3])),
        Ok(AF_INET6) => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&b[ADDR..ADDR + 16]);
            IpAddr::V6(Ipv6Addr::from(a))
        }
        _ => return Err(format!("a listen's record of family {}, which the program never records", u32_at(FAMILY))),
    };
    let pid_tgid = u64_at(PID_TGID);
    let (dev, ino) = (u32_at(DEV), u64_at(INO));
    Ok(Listen {
        pid: (pid_tgid >> 32) as u32,
        tid: pid_tgid as u32,
        start_ns: u64_at(START),
        at: u64_at(AT),
        cookie: u64_at(COOKIE),
        net: u32_at(NET),
        local: SocketAddr::new(ip, port),
        file: (dev != 0 || ino != 0).then_some((u64::from(dev), ino)),
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A record as the program writes it.
    #[allow(clippy::too_many_arguments)]
    pub fn record(family: i32, ip: IpAddr, port: u16, net: u32, pid: u32, start_ns: u64, at: u64, file: (u32, u64)) -> Vec<u8> {
        let mut b = vec![0u8; SIZE];
        b[FAMILY..FAMILY + 4].copy_from_slice(&(family as u32).to_le_bytes());
        b[NET..NET + 4].copy_from_slice(&net.to_le_bytes());
        b[PID_TGID..PID_TGID + 8].copy_from_slice(&((u64::from(pid) << 32) | u64::from(pid)).to_le_bytes());
        b[START..START + 8].copy_from_slice(&start_ns.to_le_bytes());
        b[AT..AT + 8].copy_from_slice(&at.to_le_bytes());
        b[COOKIE..COOKIE + 8].copy_from_slice(&77u64.to_le_bytes());
        b[PORT..PORT + 4].copy_from_slice(&u32::from(port).to_le_bytes());
        b[DEV..DEV + 4].copy_from_slice(&file.0.to_le_bytes());
        b[INO..INO + 8].copy_from_slice(&file.1.to_le_bytes());
        match ip {
            IpAddr::V4(v4) => b[ADDR..ADDR + 4].copy_from_slice(&v4.octets()),
            IpAddr::V6(v6) => b[ADDR..ADDR + 16].copy_from_slice(&v6.octets()),
        }
        b
    }

    /// Each field where the layout puts it, the address in the network's
    /// order; and whether it listens beyond loopback, an IPv4 loopback
    /// address mapped into IPv6 being loopback too.
    #[test]
    fn a_listens_record_is_read_field_by_field() {
        let l = parse(&record(AF_INET, "192.168.64.5".parse().unwrap(), 8000, 4026531840, 4300, 9_000_000, 77_000, (0x0080_0002, 1234))).unwrap();
        assert_eq!((l.pid, l.tid, l.start_ns, l.at, l.cookie, l.net), (4300, 4300, 9_000_000, 77_000, 77, 4026531840));
        assert_eq!(l.local, "192.168.64.5:8000".parse().unwrap());
        assert_eq!(l.file, Some((0x0080_0002, 1234)));
        assert!(l.exposed());
        let any = parse(&record(AF_INET6, "::".parse().unwrap(), 0, 1, 1, 1, 1, (0, 0))).unwrap();
        assert!(any.exposed(), "never bound: every address");
        assert_eq!(any.file, None, "no program's file read");
        for (family, ip) in [(AF_INET, "127.0.0.1"), (AF_INET, "127.8.9.10"), (AF_INET6, "::1"), (AF_INET6, "::ffff:127.0.0.1")] {
            assert!(!parse(&record(family, ip.parse().unwrap(), 80, 1, 1, 1, 1, (1, 1))).unwrap().exposed(), "{ip}");
        }
        assert!(parse(&record(AF_INET6, "::ffff:10.0.0.2".parse().unwrap(), 80, 1, 1, 1, 1, (1, 1))).unwrap().exposed());
    }

    #[test]
    fn a_record_not_whole_or_of_another_family_is_refused() {
        let ok = record(AF_INET, "10.0.0.1".parse().unwrap(), 80, 1, 1, 1, 1, (1, 1));
        assert!(parse(&ok[..SIZE - 1]).is_err());
        let mut unix = ok.clone();
        unix[..4].copy_from_slice(&1u32.to_le_bytes());
        assert!(parse(&unix).is_err());
    }
}
