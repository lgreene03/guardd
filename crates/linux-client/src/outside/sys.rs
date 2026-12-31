//! The `bpf` system call, made directly through libc's `syscall`: maps,
//! program loads, links, pins, and maps' own facts. Its argument, `union
//! bpf_attr`, is laid out field by field from the running kernel's BTF, as
//! every command's number and every map, program and attach type is, so
//! nothing here is a number written by hand but the system call's own
//! number, which libc gives.

use std::collections::HashMap;

use super::btf::{Btf, Layout};

/// The commands, types and argument layouts these calls use, read from BTF.
pub struct Sys {
    numbers: HashMap<&'static str, u32>,
    layouts: HashMap<&'static str, Layout>,
    attr_size: usize,
    /// `struct bpf_map_info`'s fields and its size.
    info: Layout,
    info_size: usize,
    /// Where `struct bpf_prog_info` holds `recursion_misses`, the runs of a
    /// tracing program its trampoline skipped, and its size.
    misses_at: usize,
    /// Where it holds `xlated_prog_len`, the length in bytes of the program
    /// as the kernel keeps it once the verifier has had it.
    xlated_at: usize,
    prog_info_size: usize,
}

const NAMES: [&str; 36] = [
    // The flag of a map the daemon maps into its memory (R-014's counters).
    "BPF_F_MMAPABLE",
    // The network layer's (`net.rs`): the ranges' trie, made with no
    // preallocation as the kernel asks of one; the per-processor count of
    // refusals; and the way to Guard's forwarder of names, at the unified
    // hierarchy's root.
    "BPF_F_NO_PREALLOC",
    "BPF_MAP_TYPE_LPM_TRIE",
    "BPF_MAP_TYPE_PERCPU_HASH",
    "BPF_CGROUP_INET4_CONNECT",
    "BPF_CGROUP_INET6_CONNECT",
    "BPF_CGROUP_UDP4_SENDMSG",
    "BPF_CGROUP_UDP6_SENDMSG",
    "BPF_CGROUP_UDP4_RECVMSG",
    "BPF_CGROUP_UDP6_RECVMSG",
    "BPF_CGROUP_INET4_GETPEERNAME",
    "BPF_CGROUP_INET6_GETPEERNAME",
    "BPF_MAP_CREATE",
    "BPF_MAP_LOOKUP_ELEM",
    "BPF_MAP_UPDATE_ELEM",
    "BPF_MAP_DELETE_ELEM",
    "BPF_MAP_GET_NEXT_KEY",
    "BPF_PROG_LOAD",
    "BPF_OBJ_PIN",
    "BPF_OBJ_GET",
    "BPF_OBJ_GET_INFO_BY_FD",
    "BPF_LINK_CREATE",
    "BPF_RAW_TRACEPOINT_OPEN",
    "BPF_MAP_TYPE_HASH",
    "BPF_MAP_TYPE_LRU_HASH",
    "BPF_MAP_TYPE_RINGBUF",
    "BPF_MAP_TYPE_PERCPU_ARRAY",
    "BPF_MAP_TYPE_ARRAY",
    "BPF_PROG_TYPE_TRACING",
    "BPF_PROG_TYPE_CGROUP_SOCK_ADDR",
    "BPF_PROG_TYPE_LSM",
    "BPF_LSM_MAC",
    "BPF_MODIFY_RETURN",
    "BPF_TRACE_FENTRY",
    "BPF_TRACE_FEXIT",
    "BPF_CGROUP_UNIX_CONNECT",
];

/// The commands the calls below make, each among [`NAMES`].
#[cfg(test)]
const COMMANDS: [&str; 11] = [
    "BPF_MAP_CREATE",
    "BPF_MAP_LOOKUP_ELEM",
    "BPF_MAP_UPDATE_ELEM",
    "BPF_MAP_DELETE_ELEM",
    "BPF_MAP_GET_NEXT_KEY",
    "BPF_PROG_LOAD",
    "BPF_OBJ_PIN",
    "BPF_OBJ_GET",
    "BPF_OBJ_GET_INFO_BY_FD",
    "BPF_LINK_CREATE",
    "BPF_RAW_TRACEPOINT_OPEN",
];

/// Each command's part of the argument, by the fields it holds: a name of
/// Guard's own, the fields, and the part's name for a named one.
const PARTS: [(&str, &[&str], Option<&str>); 8] = [
    ("map_create", &["map_type", "key_size", "value_size", "max_entries", "map_flags", "map_name"], None),
    ("elem", &["map_fd", "key", "value", "flags"], None),
    ("next", &["map_fd", "key", "next_key"], None),
    ("prog_load", &["prog_type", "insn_cnt", "insns", "license", "log_level", "log_size", "log_buf", "prog_name", "expected_attach_type", "attach_btf_id"], None),
    ("obj", &["pathname", "bpf_fd", "file_flags"], None),
    ("info", &["bpf_fd", "info_len", "info"], Some("info")),
    ("link", &["prog_fd", "target_fd", "attach_type", "flags"], Some("link_create")),
    ("raw_tp", &["name", "prog_fd"], Some("raw_tracepoint")),
];

/// One call's argument, filled by field name.
pub struct Attr {
    buf: Vec<u8>,
    layout: Layout,
}

impl Attr {
    /// Put `v` in the field `name`, little-endian, in the field's own size;
    /// a value that does not fit, or a field this part lacks, is refused.
    pub fn set(&mut self, name: &str, v: u64) -> Result<&mut Attr, String> {
        let (off, size) = *self.layout.get(name).ok_or_else(|| format!("bpf_attr has no field {name} here"))?;
        if size < 8 && v >> (8 * size) != 0 {
            return Err(format!("{v} does not fit bpf_attr's {name}"));
        }
        let n = size.min(8);
        self.buf[off..off + n].copy_from_slice(&v.to_le_bytes()[..n]);
        Ok(self)
    }

    /// Put a short name in the character array `name`, ended by a NUL:
    /// letters, digits and `_` alone, as the kernel takes them.
    pub fn set_name(&mut self, name: &str, text: &str) -> Result<&mut Attr, String> {
        let (off, size) = *self.layout.get(name).ok_or_else(|| format!("bpf_attr has no field {name} here"))?;
        if text.len() >= size || !text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(format!("{text:?} is no name for bpf_attr's {name}"));
        }
        self.buf[off..off + text.len()].copy_from_slice(text.as_bytes());
        Ok(self)
    }

    pub fn bytes(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

/// A map's facts, as the kernel gives them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapInfo {
    pub kind: u32,
    pub key: u32,
    pub value: u32,
    pub max_entries: u32,
    pub flags: u32,
}

impl Sys {
    /// Every number and layout from `btf`; every name it lacks, listed.
    pub fn new(btf: &Btf) -> Result<Sys, Vec<String>> {
        let mut missing = Vec::new();
        let mut numbers = HashMap::new();
        for n in NAMES {
            match btf.enum_value(n).and_then(|v| u32::try_from(v).ok()) {
                Some(v) => {
                    numbers.insert(n, v);
                }
                None => missing.push(n.to_owned()),
            }
        }
        let mut layouts = HashMap::new();
        for (key, fields, part) in PARTS {
            match btf.attr_layout(fields, part) {
                Ok(l) => {
                    layouts.insert(key, l);
                }
                Err(e) => missing.push(e),
            }
        }
        let attr_size = btf.attr_size().unwrap_or_else(|| {
            missing.push("union bpf_attr".to_owned());
            0
        });
        let mut info = Layout::new();
        for f in ["type", "key_size", "value_size", "max_entries", "map_flags"] {
            match btf.offset("bpf_map_info", f) {
                Some(o) => {
                    info.insert(f.to_owned(), (o as usize, 4));
                }
                None => missing.push(format!("bpf_map_info.{f}")),
            }
        }
        let info_size = btf.struct_size("bpf_map_info").unwrap_or(0) as usize;
        let misses_at = btf.offset("bpf_prog_info", "recursion_misses").unwrap_or_else(|| {
            missing.push("bpf_prog_info.recursion_misses".to_owned());
            0
        }) as usize;
        let xlated_at = btf.offset("bpf_prog_info", "xlated_prog_len").unwrap_or_else(|| {
            missing.push("bpf_prog_info.xlated_prog_len".to_owned());
            0
        }) as usize;
        let prog_info_size = btf.struct_size("bpf_prog_info").unwrap_or(0) as usize;
        if missing.is_empty() { Ok(Sys { numbers, layouts, attr_size, info, info_size, misses_at, xlated_at, prog_info_size }) } else { Err(missing) }
    }

    /// The number of a command, a map, program or attach type, by name: an
    /// error for one not read, never a panic, so that a name the start asks
    /// for and [`NAMES`] lacks ends the BPF layer's start alone.
    pub fn number(&self, name: &str) -> Result<u32, String> {
        self.numbers.get(name).copied().ok_or_else(|| format!("{name}'s number was not read from the kernel's BTF"))
    }

    /// An empty argument for the part `key` of [`PARTS`].
    pub fn attr(&self, key: &str) -> Result<Attr, String> {
        let layout = self.layouts.get(key).cloned().ok_or_else(|| format!("bpf_attr's part {key} was not read from the kernel's BTF"))?;
        Ok(Attr { buf: vec![0; self.attr_size], layout })
    }

    /// A map's facts from the bytes of its `struct bpf_map_info`.
    pub fn map_info_from(&self, b: &[u8]) -> Option<MapInfo> {
        let get = |f: &str| -> Option<u32> {
            let (o, _) = *self.info.get(f)?;
            Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
        };
        Some(MapInfo { kind: get("type")?, key: get("key_size")?, value: get("value_size")?, max_entries: get("max_entries")?, flags: get("map_flags")? })
    }
}

#[cfg(target_os = "linux")]
mod calls {
    use std::ffi::CString;
    use std::io;
    use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

    use super::{Attr, MapInfo, Sys};
    use crate::outside::asm::{Insn, encode};

    /// The verifier's log asked for when a load fails, to say why.
    const LOG_SIZE: usize = 4 << 20;

    impl Sys {
        fn call(&self, cmd: &str, a: &mut Attr) -> io::Result<i64> {
            let n = self.number(cmd).map_err(Sys::err)?;
            let buf = a.bytes();
            // SAFETY: the argument is a buffer of union bpf_attr's size,
            // which every pointer in it outlives, as the callers keep them.
            let r = unsafe { libc::syscall(libc::SYS_bpf, libc::c_long::from(n as i32), buf.as_mut_ptr(), buf.len() as libc::c_uint) };
            if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
        }

        fn fd(&self, cmd: &str, a: &mut Attr) -> io::Result<OwnedFd> {
            let r = self.call(cmd, a)?;
            // SAFETY: a descriptor the kernel has just given this process.
            Ok(unsafe { OwnedFd::from_raw_fd(r as i32) })
        }

        fn err(e: String) -> io::Error {
            io::Error::other(e)
        }

        pub fn map_create(&self, kind: &str, key: u32, value: u32, max: u32, flags: u32, name: &str) -> io::Result<OwnedFd> {
            let mut a = self.attr("map_create").map_err(Sys::err)?;
            a.set("map_type", u64::from(self.number(kind).map_err(Sys::err)?))
                .and_then(|a| a.set("key_size", u64::from(key)))
                .and_then(|a| a.set("value_size", u64::from(value)))
                .and_then(|a| a.set("max_entries", u64::from(max)))
                .and_then(|a| a.set("map_flags", u64::from(flags)))
                .and_then(|a| a.set_name("map_name", name))
                .map_err(Sys::err)?;
            self.fd("BPF_MAP_CREATE", &mut a)
        }

        pub fn update(&self, map: BorrowedFd<'_>, key: &[u8], value: &[u8]) -> io::Result<()> {
            self.update_with(map, key, value, 0)
        }

        /// [`Sys::update`] with the update's `flags`: only where the key is
        /// not there, or only where it is.
        pub fn update_with(&self, map: BorrowedFd<'_>, key: &[u8], value: &[u8], flags: u64) -> io::Result<()> {
            let mut a = self.attr("elem").map_err(Sys::err)?;
            a.set("map_fd", map.as_raw_fd() as u64)
                .and_then(|a| a.set("key", key.as_ptr() as u64))
                .and_then(|a| a.set("value", value.as_ptr() as u64))
                .and_then(|a| a.set("flags", flags))
                .map_err(Sys::err)?;
            self.call("BPF_MAP_UPDATE_ELEM", &mut a).map(drop)
        }

        /// The value at `key`, of `value_size` bytes (a per-CPU map's
        /// for every possible CPU), or none.
        pub fn lookup(&self, map: BorrowedFd<'_>, key: &[u8], value_size: usize) -> io::Result<Option<Vec<u8>>> {
            let mut value = vec![0u8; value_size];
            let mut a = self.attr("elem").map_err(Sys::err)?;
            a.set("map_fd", map.as_raw_fd() as u64)
                .and_then(|a| a.set("key", key.as_ptr() as u64))
                .and_then(|a| a.set("value", value.as_mut_ptr() as u64))
                .map_err(Sys::err)?;
            match self.call("BPF_MAP_LOOKUP_ELEM", &mut a) {
                Ok(_) => Ok(Some(value)),
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
                Err(e) => Err(e),
            }
        }

        /// Whether the map holds `key`.
        pub fn contains(&self, map: BorrowedFd<'_>, key: &[u8], value_size: usize) -> io::Result<bool> {
            self.lookup(map, key, value_size).map(|v| v.is_some())
        }

        /// Remove `key`; one not there is no fault.
        pub fn delete(&self, map: BorrowedFd<'_>, key: &[u8]) -> io::Result<()> {
            let mut a = self.attr("elem").map_err(Sys::err)?;
            a.set("map_fd", map.as_raw_fd() as u64).and_then(|a| a.set("key", key.as_ptr() as u64)).map_err(Sys::err)?;
            match self.call("BPF_MAP_DELETE_ELEM", &mut a) {
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
                r => r.map(drop),
            }
        }

        /// Every key in the map, at most `limit`.
        pub fn keys(&self, map: BorrowedFd<'_>, key_size: usize, limit: usize) -> io::Result<Vec<Vec<u8>>> {
            let mut out: Vec<Vec<u8>> = Vec::new();
            while out.len() < limit {
                let mut next = vec![0u8; key_size];
                let mut a = self.attr("next").map_err(Sys::err)?;
                a.set("map_fd", map.as_raw_fd() as u64).and_then(|a| a.set("next_key", next.as_mut_ptr() as u64)).map_err(Sys::err)?;
                if let Some(k) = out.last() {
                    a.set("key", k.as_ptr() as u64).map_err(Sys::err)?;
                }
                match self.call("BPF_MAP_GET_NEXT_KEY", &mut a) {
                    Ok(_) => out.push(next),
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => break,
                    Err(e) => return Err(e),
                }
            }
            Ok(out)
        }

        /// Load a program; on a refusal, the verifier's last lines say why.
        pub fn prog_load(&self, prog_type: &str, attach: &str, insns: &[Insn], attach_btf_id: u32, name: &str) -> Result<OwnedFd, String> {
            let code = encode(insns);
            let license = CString::new(crate::outside::progs::LICENSE).expect("no NUL in the licence");
            let load = |log: Option<&mut Vec<u8>>| -> io::Result<OwnedFd> {
                let mut a = self.attr("prog_load").map_err(Sys::err)?;
                let (prog_type, attach) = (self.number(prog_type).map_err(Sys::err)?, self.number(attach).map_err(Sys::err)?);
                a.set("prog_type", u64::from(prog_type))
                    .and_then(|a| a.set("expected_attach_type", u64::from(attach)))
                    .and_then(|a| a.set("insn_cnt", insns.len() as u64))
                    .and_then(|a| a.set("insns", code.as_ptr() as u64))
                    .and_then(|a| a.set("license", license.as_ptr() as u64))
                    .and_then(|a| a.set("attach_btf_id", u64::from(attach_btf_id)))
                    .and_then(|a| a.set_name("prog_name", name))
                    .map_err(Sys::err)?;
                if let Some(buf) = log {
                    a.set("log_level", 1).and_then(|a| a.set("log_size", buf.len() as u64)).and_then(|a| a.set("log_buf", buf.as_mut_ptr() as u64)).map_err(Sys::err)?;
                }
                self.fd("BPF_PROG_LOAD", &mut a)
            };
            match load(None) {
                Ok(fd) => Ok(fd),
                Err(first) => {
                    let mut log = vec![0u8; LOG_SIZE];
                    let _ = load(Some(&mut log));
                    let end = log.iter().position(|b| *b == 0).unwrap_or(log.len());
                    let text = String::from_utf8_lossy(&log[..end]);
                    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
                    let tail = lines[lines.len().saturating_sub(6)..].join(" | ");
                    Err(format!("{first}; the verifier said: {tail}"))
                }
            }
        }

        /// A program attached by a link: to its kernel function, for a
        /// tracing program (`target` none), or to a cgroup.
        pub fn link(&self, prog: BorrowedFd<'_>, target: Option<BorrowedFd<'_>>, attach: &str) -> io::Result<OwnedFd> {
            let mut a = self.attr("link").map_err(Sys::err)?;
            let attach = self.number(attach).map_err(Sys::err)?;
            a.set("prog_fd", prog.as_raw_fd() as u64)
                .and_then(|a| a.set("target_fd", target.map_or(0, |t| t.as_raw_fd() as u64)))
                .and_then(|a| a.set("attach_type", u64::from(attach)))
                .map_err(Sys::err)?;
            match (self.fd("BPF_LINK_CREATE", &mut a), target) {
                // A tracing program, by the older way, as the probe found.
                (Err(_), None) => {
                    let mut r = self.attr("raw_tp").map_err(Sys::err)?;
                    r.set("prog_fd", prog.as_raw_fd() as u64).map_err(Sys::err)?;
                    self.fd("BPF_RAW_TRACEPOINT_OPEN", &mut r)
                }
                (r, _) => r,
            }
        }

        pub fn pin(&self, fd: BorrowedFd<'_>, path: &str) -> io::Result<()> {
            let p = CString::new(path).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            let mut a = self.attr("obj").map_err(Sys::err)?;
            a.set("pathname", p.as_ptr() as u64).and_then(|a| a.set("bpf_fd", fd.as_raw_fd() as u64)).map_err(Sys::err)?;
            self.call("BPF_OBJ_PIN", &mut a).map(drop)
        }

        pub fn get(&self, path: &str) -> io::Result<OwnedFd> {
            let p = CString::new(path).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            let mut a = self.attr("obj").map_err(Sys::err)?;
            a.set("pathname", p.as_ptr() as u64).map_err(Sys::err)?;
            self.fd("BPF_OBJ_GET", &mut a)
        }

        pub fn map_info(&self, fd: BorrowedFd<'_>) -> io::Result<MapInfo> {
            let mut info = vec![0u8; self.info_size.max(64)];
            let mut a = self.attr("info").map_err(Sys::err)?;
            a.set("bpf_fd", fd.as_raw_fd() as u64)
                .and_then(|a| a.set("info_len", info.len() as u64))
                .and_then(|a| a.set("info", info.as_mut_ptr() as u64))
                .map_err(Sys::err)?;
            self.call("BPF_OBJ_GET_INFO_BY_FD", &mut a)?;
            self.map_info_from(&info).ok_or_else(|| io::Error::other("bpf_map_info cut short"))
        }

        /// The `struct bpf_prog_info` of the program `fd`.
        fn prog_info(&self, fd: BorrowedFd<'_>) -> io::Result<Vec<u8>> {
            let mut info = vec![0u8; self.prog_info_size.max(self.misses_at + 8).max(self.xlated_at + 4)];
            let mut a = self.attr("info").map_err(Sys::err)?;
            a.set("bpf_fd", fd.as_raw_fd() as u64)
                .and_then(|a| a.set("info_len", info.len() as u64))
                .and_then(|a| a.set("info", info.as_mut_ptr() as u64))
                .map_err(Sys::err)?;
            self.call("BPF_OBJ_GET_INFO_BY_FD", &mut a)?;
            Ok(info)
        }

        /// The runs of the program `fd` its trampoline skipped since it was
        /// loaded, from its `struct bpf_prog_info`.
        pub fn prog_misses(&self, fd: BorrowedFd<'_>) -> io::Result<u64> {
            super::u64_at(&self.prog_info(fd)?, self.misses_at).ok_or_else(|| io::Error::other("bpf_prog_info cut short"))
        }

        /// The length in bytes of the program `fd` as the kernel keeps it
        /// after the verifier: what a program the verifier cut down to
        /// nothing like what was submitted shows.
        pub fn prog_len(&self, fd: BorrowedFd<'_>) -> io::Result<u64> {
            super::u32_at(&self.prog_info(fd)?, self.xlated_at).map(u64::from).ok_or_else(|| io::Error::other("bpf_prog_info cut short"))
        }
    }
}

/// The little-endian eight bytes at `at`, if `b` holds them.
pub fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

/// The little-endian four bytes at `at`, if `b` holds them.
pub fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outside::btf::tests::sample;

    fn attr() -> Attr {
        let b = Btf::parse(&sample()).unwrap();
        Attr { buf: vec![0; b.attr_size().unwrap()], layout: b.attr_layout(&["x", "y"], None).unwrap() }
    }

    #[test]
    fn an_argument_is_filled_field_by_field_in_each_fields_size() {
        let mut a = attr();
        a.set("x", 0x0102_0304).unwrap().set("y", 7).unwrap();
        assert_eq!(a.bytes(), &[4, 3, 2, 1, 7, 0, 0, 0]);
        assert!(a.set("x", 1 << 32).is_err(), "too wide for four bytes");
        assert!(a.set("z", 1).is_err(), "not in this part");
    }

    /// A program's skipped runs, read from where BTF puts them in its facts,
    /// or none from facts cut short.
    #[test]
    fn eight_bytes_are_read_where_they_lie() {
        let mut b = vec![0u8; 16];
        b[8..].copy_from_slice(&7u64.to_le_bytes());
        assert_eq!(u64_at(&b, 8), Some(7));
        assert_eq!(u64_at(&b, 9), None, "cut short");
        assert_eq!(u64_at(&b, usize::MAX), None);
    }

    /// A program's length in bytes, read where BTF puts it in its facts.
    #[test]
    fn four_bytes_are_read_where_they_lie() {
        let mut b = vec![0u8; 24];
        b[20..].copy_from_slice(&96u32.to_le_bytes());
        assert_eq!(u32_at(&b, 20), Some(96));
        assert_eq!(u32_at(&b, 21), None, "cut short");
        assert_eq!(u32_at(&b, usize::MAX), None);
    }

    /// Every number the start asks `Sys` for, each map's kind, each program's
    /// type and attach type in either form, and each command, is one
    /// `Sys::new` reads from BTF, so that no start meets a name it has not
    /// read; and one not read is an error, never a panic.
    #[test]
    fn every_number_the_start_asks_for_is_one_sys_reads() {
        use crate::outside::load::{Form, MAPS, PROGS};
        let mut wanted: Vec<&str> = MAPS.iter().map(|m| m.kind).collect();
        wanted.extend(MAPS.iter().map(|m| m.flags).filter(|f| !f.is_empty()));
        for p in PROGS {
            for form in [Form::Lsm, Form::Tracing] {
                let (prog_type, attach, _) = p.loaded(form);
                wanted.extend([prog_type, attach]);
            }
        }
        wanted.extend(COMMANDS);
        let missing: Vec<&str> = wanted.into_iter().filter(|n| !NAMES.contains(n)).collect();
        assert!(missing.is_empty(), "asked for and not read: {missing:?}");
        let s = Sys { numbers: HashMap::new(), layouts: HashMap::new(), attr_size: 0, info: Layout::new(), info_size: 0, misses_at: 0, xlated_at: 0, prog_info_size: 0 };
        assert!(s.number("BPF_MAP_TYPE_ARRAY").is_err() && s.attr("map_create").is_err(), "an error, not a panic");
    }

    #[test]
    fn a_name_is_short_and_plain() {
        let b = Btf::parse(&sample()).unwrap();
        let mut a = Attr { buf: vec![0; 8], layout: b.attr_layout(&["x", "y"], None).unwrap() };
        assert!(a.set_name("y", "ab_1").is_err(), "no room for the NUL in four bytes");
        let mut wide = Attr { buf: vec![0; 24], layout: [("n".to_owned(), (4, 16))].into_iter().collect() };
        wide.set_name("n", "guard_names").unwrap();
        assert_eq!(&wide.bytes()[4..16], b"guard_names\0");
        assert!(wide.set_name("n", "a-b").is_err(), "a dash");
        assert!(wide.set_name("n", "sixteen_letters_").is_err(), "no room for the NUL");
    }
}
