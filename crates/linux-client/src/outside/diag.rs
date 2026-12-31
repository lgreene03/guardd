//! The kernel's own list of bound Unix sockets, through `sock_diag`
//! (`net/unix/diag.c`): each socket's inode, the device and inode of the
//! file it is bound to (`UNIX_DIAG_VFS`), and its bound name. The start's
//! survey reads it to keep the socket files made before the place programs
//! were loaded, and the daemon to name a place it refused.
//!
//! Netlink's numbers and `unix_diag`'s, which BTF does not carry, are
//! Linux's own and stable: `include/uapi/linux/netlink.h`,
//! `include/uapi/linux/sock_diag.h` and `include/uapi/linux/unix_diag.h`.

/// `NLMSG_ERROR`, `NLMSG_DONE`, and `SOCK_DIAG_BY_FAMILY`.
const ERROR: u16 = 2;
const DONE: u16 = 3;
const BY_FAMILY: u16 = 20;
/// `NLM_F_REQUEST | NLM_F_DUMP`.
const DUMP: u16 = 0x1 | 0x300;
/// `UDIAG_SHOW_NAME | UDIAG_SHOW_VFS`, and the attributes they give.
const SHOW: u32 = 0x1 | 0x2;
const ATTR_NAME: u16 = 0;
const ATTR_VFS: u16 = 1;

/// One bound socket.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bound {
    /// The socket's own inode, as `/proc/PID/fd` names it.
    pub sock: u32,
    /// The file it is bound to: its device, in the kernel's own encoding,
    /// and its inode, which `unix_diag_vfs` holds in 32 bits alone.
    pub vfs: Option<(u32, u32)>,
    /// Its bound name, up to its first NUL; abstract, an empty first byte.
    pub name: Vec<u8>,
    /// Its state, `TCP_LISTEN` (10) for a listener.
    pub state: u8,
    /// Its cookie, `udiag_cookie`, the number `bpf_get_socket_cookie` gives
    /// the same socket, by which the listen program records a named
    /// program's listener (`progs::listen`).
    pub cookie: u64,
}

/// A listening socket's state in `unix_diag_msg` (`include/net/tcp_states.h`).
pub const LISTEN: u8 = 10;

/// The request for every Unix socket, with its name and file: a netlink
/// header, then a `unix_diag_req` for every state.
pub fn request(seq: u32) -> Vec<u8> {
    request_for(seq, u32::MAX, SHOW)
}

/// The request for the Unix sockets in the states `states`, a mask, with
/// the attributes `show` asks for.
fn request_for(seq: u32, states: u32, show: u32) -> Vec<u8> {
    let mut r = Vec::with_capacity(40);
    r.extend_from_slice(&40u32.to_le_bytes());
    r.extend_from_slice(&BY_FAMILY.to_le_bytes());
    r.extend_from_slice(&DUMP.to_le_bytes());
    r.extend_from_slice(&seq.to_le_bytes());
    r.extend_from_slice(&0u32.to_le_bytes());
    // Family, protocol and a pad; every state; no inode; what to show; no
    // cookie.
    r.extend_from_slice(&[libc::AF_UNIX as u8, 0, 0, 0]);
    r.extend_from_slice(&states.to_le_bytes());
    r.extend_from_slice(&0u32.to_le_bytes());
    r.extend_from_slice(&show.to_le_bytes());
    r.extend_from_slice(&[0u8; 8]);
    r
}

/// The request for the listening Unix sockets alone, with no attribute:
/// the cookies of a remote login's listeners are all a move needs, so the
/// kernel sends no connected socket and no name.
pub fn request_listening(seq: u32) -> Vec<u8> {
    request_for(seq, 1 << LISTEN, 0)
}

fn u16_at(b: &[u8], at: usize) -> Result<u16, String> {
    b.get(at..at + 2).map(|x| u16::from_le_bytes([x[0], x[1]])).ok_or_else(|| "a sock_diag reply cut short".to_owned())
}

fn u32_at(b: &[u8], at: usize) -> Result<u32, String> {
    b.get(at..at + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]])).ok_or_else(|| "a sock_diag reply cut short".to_owned())
}

/// `udiag_cookie`, two 32-bit halves, the low first, as one number.
fn u64_at(b: &[u8], at: usize) -> Result<u64, String> {
    Ok(u64::from(u32_at(b, at)?) | u64::from(u32_at(b, at + 4)?) << 32)
}

/// What one reply holds: each socket, and whether the dump is done.
pub fn parse(buf: &[u8]) -> Result<(Vec<Bound>, bool), String> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < buf.len() {
        let len = u32_at(buf, at)? as usize;
        if len < 16 || at + len > buf.len() {
            return Err("a sock_diag message cut short".into());
        }
        let body = &buf[at + 16..at + len];
        match u16_at(buf, at + 4)? {
            DONE => return Ok((out, true)),
            ERROR => {
                let code = u32_at(body, 0)? as i32;
                return Err(format!("sock_diag refused the dump: {}", std::io::Error::from_raw_os_error(-code)));
            }
            BY_FAMILY => {
                let mut b = Bound { sock: u32_at(body, 4)?, state: *body.get(2).ok_or("a sock_diag message cut short")?, cookie: u64_at(body, 8)?, ..Bound::default() };
                let mut a = 16;
                while a + 4 <= body.len() {
                    let alen = u16_at(body, a)? as usize;
                    if alen < 4 || a + alen > body.len() {
                        return Err("a sock_diag attribute cut short".into());
                    }
                    let data = &body[a + 4..a + alen];
                    match u16_at(body, a + 2)? {
                        ATTR_NAME if data.first() == Some(&0) => b.name = data.to_vec(),
                        ATTR_NAME => b.name = data.iter().position(|c| *c == 0).map_or(data, |e| &data[..e]).to_vec(),
                        ATTR_VFS => b.vfs = Some((u32_at(data, 4)?, u32_at(data, 0)?)),
                        _ => {}
                    }
                    a += (alen + 3) & !3;
                }
                out.push(b);
            }
            _ => {}
        }
        at += (len + 3) & !3;
    }
    Ok((out, false))
}

/// The cookies of the listening sockets among `bounds` whose inodes are
/// `inodes`, a process's own as its `/proc/PID/fd` names them: those the
/// listen program may have recorded as a named program's listener outside
/// every session, for a remote login's root once it is in its session.
pub fn listening_cookies(bounds: &[Bound], inodes: &[u32]) -> Vec<u64> {
    bounds.iter().filter(|b| b.state == LISTEN && inodes.contains(&b.sock)).map(|b| b.cookie).collect()
}

#[cfg(target_os = "linux")]
pub use linux::{dump, dump_listening};

#[cfg(target_os = "linux")]
mod linux {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::{Bound, parse, request, request_listening};

    /// Every bound Unix socket in this network namespace.
    pub fn dump() -> Result<Vec<Bound>, String> {
        dump_by(&request(1))
    }

    /// Every listening Unix socket in this network namespace, with no name.
    pub fn dump_listening() -> Result<Vec<Bound>, String> {
        dump_by(&request_listening(1))
    }

    fn dump_by(req: &[u8]) -> Result<Vec<Bound>, String> {
        // SAFETY: a new descriptor, owned below.
        let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, libc::NETLINK_SOCK_DIAG) };
        if raw < 0 {
            return Err(format!("cannot open sock_diag: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: the descriptor the kernel has just given.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: sends the request's bytes, which outlive the call.
        if unsafe { libc::send(fd.as_raw_fd(), req.as_ptr().cast(), req.len(), 0) } < 0 {
            return Err(format!("cannot ask sock_diag: {}", std::io::Error::last_os_error()));
        }
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            // SAFETY: reads into a buffer of its own length.
            let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(format!("cannot read sock_diag: {e}"));
            }
            if n == 0 {
                return Err("sock_diag ended its reply early".into());
            }
            let (found, done) = parse(&buf[..n as usize])?;
            out.extend(found);
            if done {
                return Ok(out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut a = Vec::new();
        a.extend_from_slice(&(4 + data.len() as u16).to_le_bytes());
        a.extend_from_slice(&kind.to_le_bytes());
        a.extend_from_slice(data);
        while a.len() % 4 != 0 {
            a.push(0);
        }
        a
    }

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&(16 + body.len() as u32).to_le_bytes());
        m.extend_from_slice(&kind.to_le_bytes());
        m.extend_from_slice(&0x2u16.to_le_bytes());
        m.extend_from_slice(&1u32.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(body);
        m
    }

    fn socket(ino: u32, attrs: &[Vec<u8>]) -> Vec<u8> {
        // unix_diag_msg: family, type, state, a pad byte, inode, cookie.
        let mut b = vec![1u8, 1, 10, 0];
        b.extend_from_slice(&ino.to_le_bytes());
        b.extend_from_slice(&(u64::from(ino) << 32 | 7).to_le_bytes());
        for a in attrs {
            b.extend_from_slice(a);
        }
        message(BY_FAMILY, &b)
    }

    /// The request is a netlink header and a `unix_diag_req` for every
    /// state, asking for each socket's name and file.
    #[test]
    fn the_request_asks_for_every_sockets_name_and_file() {
        let r = request(7);
        assert_eq!(r.len(), 16 + 24);
        assert_eq!(u32::from_le_bytes(r[0..4].try_into().unwrap()), 40, "its length");
        assert_eq!(u16::from_le_bytes(r[4..6].try_into().unwrap()), BY_FAMILY);
        assert_eq!(u16::from_le_bytes(r[6..8].try_into().unwrap()), DUMP);
        assert_eq!(u32::from_le_bytes(r[8..12].try_into().unwrap()), 7, "its sequence number");
        assert_eq!(r[16], 1, "AF_UNIX");
        assert_eq!(u32::from_le_bytes(r[20..24].try_into().unwrap()), u32::MAX, "every state");
        assert_eq!(u32::from_le_bytes(r[28..32].try_into().unwrap()), SHOW);
    }

    /// The request a remote login's move makes asks for listening sockets
    /// alone, `1 << TCP_LISTEN`, and for no attribute.
    #[test]
    fn the_listening_request_asks_for_listeners_alone_and_no_attribute() {
        let r = request_listening(9);
        assert_eq!(r.len(), 16 + 24);
        assert_eq!(u32::from_le_bytes(r[8..12].try_into().unwrap()), 9);
        assert_eq!(r[16], 1, "AF_UNIX");
        assert_eq!(u32::from_le_bytes(r[20..24].try_into().unwrap()), 1 << LISTEN, "listening alone");
        assert_eq!(u32::from_le_bytes(r[28..32].try_into().unwrap()), 0, "no attribute");
        let (found, _) = parse(&socket(904, &[])).unwrap();
        assert_eq!((found[0].sock, found[0].cookie, found[0].name.len()), (904, 904 << 32 | 7, 0), "a reply with no attribute");
    }

    /// Each socket's inode, file and name are read, a name to its first
    /// NUL; a socket bound to no file has none; the dump's end is seen;
    /// netlink's error is an error.
    #[test]
    fn a_reply_gives_each_sockets_file_and_name() {
        let mut vfs = Vec::new();
        vfs.extend_from_slice(&30u32.to_le_bytes());
        vfs.extend_from_slice(&0x19u32.to_le_bytes());
        let mut buf = socket(900, &[attr(ATTR_NAME, b"/run/user/1000/bus\0"), attr(ATTR_VFS, &vfs)]);
        buf.extend(socket(901, &[attr(ATTR_NAME, b"\0abstract")]));
        buf.extend(socket(902, &[attr(7, &[1, 2, 3, 4]), attr(ATTR_NAME, b"/tmp/x.sock\0")]));
        let (found, done) = parse(&buf).expect("a reply");
        assert!(!done);
        assert_eq!(
            found,
            vec![
                Bound { sock: 900, vfs: Some((0x19, 30)), name: b"/run/user/1000/bus".to_vec(), state: LISTEN, cookie: 900 << 32 | 7 },
                Bound { sock: 901, vfs: None, name: b"\0abstract".to_vec(), state: LISTEN, cookie: 901 << 32 | 7 },
                Bound { sock: 902, vfs: None, name: b"/tmp/x.sock".to_vec(), state: LISTEN, cookie: 902 << 32 | 7 },
            ]
        );
        let (found, done) = parse(&message(DONE, &0i32.to_le_bytes())).unwrap();
        assert!(found.is_empty() && done);
        assert!(parse(&message(ERROR, &(-2i32).to_le_bytes())).is_err(), "netlink's error");
        let mut cut = socket(903, &[attr(ATTR_NAME, b"/a\0")]);
        cut.truncate(cut.len() - 3);
        assert!(parse(&cut).is_err(), "a message cut short");
    }

    /// A remote login's root, once in its session: the cookies of the
    /// sockets it listens on, by their inodes, a forwarded agent's among
    /// them, so the listen program's record of them as a named program's
    /// listener outside every session goes; one not listening, or another
    /// process's, is left.
    #[test]
    fn a_processs_listening_sockets_are_found_by_inode_with_their_cookies() {
        let b = |sock: u32, state: u8, cookie: u64| Bound { sock, state, cookie, name: b"/tmp/ssh-AbCdEf1234/agent.4242".to_vec(), vfs: None };
        let bounds = [b(10, LISTEN, 0xa), b(11, 1, 0xb), b(12, LISTEN, 0xc), b(13, LISTEN, 0xd)];
        assert_eq!(listening_cookies(&bounds, &[10, 11, 13, 99]), vec![0xa, 0xd]);
        assert!(listening_cookies(&bounds, &[]).is_empty());
    }
}
