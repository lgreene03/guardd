//! The Linux half of the check on the model server: who holds the server's
//! end of a connection, found in `/proc`, and whether the one that does is
//! the configured server, by the account it runs as and the digest of the
//! file it runs.
//!
//! Linux has no code signing, so identity is what `guardd-linux` uses for a
//! credential's own tool: the account and the SHA-256 of the file. The
//! server's end of the connection is a TCP socket whose local address is the
//! connection's peer and whose foreign address is the connection's own,
//! found in `net/tcp` and `net/tcp6` by its inode and joined to the
//! processes that hold it by the links in each `fd` folder. A process that
//! cannot be read whole, or a listing that passes its deadline, finds no
//! holder. The digest is of the file the kernel opens through `exe`, which
//! is the running program whatever its path now names. The check proves
//! only that, when it was made, every holder ran as the configured account
//! from a file with the configured digest; the server must run as an
//! account no session runs as, or a session could run a copy of it.
//!
//! Every read is of a folder or a file of the `Proc`'s root, so a test
//! builds a root of its own.

#![allow(clippy::chunks_exact_to_as_chunks)]

use std::fs::{self, File};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Instant;

use model::ProcessToken;

/// The most a `net/tcp` file is read to, in bytes.
const MAX_TABLE: u64 = 64 << 20;

/// The most processes, and descriptors of one, looked at.
const MAX_PROCESSES: usize = 4_194_304;
const MAX_DESCRIPTORS: usize = 1 << 20;

/// The most of a file hashed: past it the file is not the server.
pub const MAX_FILE: u64 = 4 << 30;

/// A SHA-256 hash, as FIPS 180-4 gives it.
pub struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    held: usize,
    total: u64,
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7,
    0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
    0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Default for Sha256 {
    fn default() -> Sha256 {
        Sha256 { state: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19], block: [0; 64], held: 0, total: 0 }
    }
}

impl Sha256 {
    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, c) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.held > 0 {
            let take = (64 - self.held).min(data.len());
            self.block[self.held..self.held + take].copy_from_slice(&data[..take]);
            self.held += take;
            data = &data[take..];
            if self.held < 64 {
                return;
            }
            let block = self.block;
            Sha256::compress(&mut self.state, &block);
            self.held = 0;
        }
        let mut chunks = data.chunks_exact(64);
        for c in &mut chunks {
            let mut block = [0u8; 64];
            block.copy_from_slice(c);
            Sha256::compress(&mut self.state, &block);
        }
        let rest = chunks.remainder();
        self.block[..rest.len()].copy_from_slice(rest);
        self.held = rest.len();
    }

    pub fn finish(mut self) -> [u8; 32] {
        let bits = self.total.wrapping_mul(8);
        let mut pad = vec![0x80u8];
        pad.resize(1 + (119usize.wrapping_sub(self.held)) % 64, 0);
        pad.extend_from_slice(&bits.to_be_bytes());
        let total = self.total;
        self.update(&pad);
        debug_assert_eq!(self.held, 0);
        self.total = total;
        let mut out = [0u8; 32];
        for (o, s) in out.chunks_exact_mut(4).zip(self.state) {
            o.copy_from_slice(&s.to_be_bytes());
        }
        out
    }
}

/// A digest as 64 lower-case hex digits.
pub fn hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// The 32 bytes 64 hex digits (either case) name, or None.
pub fn from_hex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (o, pair) in out.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        *o = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// The digest of the first `limit` bytes of `input`, or None if it holds more.
pub fn digest_of(mut input: impl Read, limit: u64, deadline: Instant) -> Option<[u8; 32]> {
    let mut h = Sha256::default();
    let mut buf = vec![0u8; 1 << 16];
    let mut seen = 0u64;
    loop {
        if Instant::now() >= deadline {
            return None;
        }
        let n = input.read(&mut buf).ok()?;
        if n == 0 {
            return Some(h.finish());
        }
        seen += n as u64;
        if seen > limit {
            return None;
        }
        h.update(&buf[..n]);
    }
}

/// `/proc`, or a copy of its shape.
pub struct Proc {
    root: PathBuf,
}

/// One socket of a `net/tcp` table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpRow {
    pub local: SocketAddr,
    pub foreign: SocketAddr,
    pub inode: u64,
}

fn hex_u32(s: &str) -> Option<u32> {
    (s.len() == 8 && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| u32::from_str_radix(s, 16).ok()).flatten()
}

/// An address as `net/tcp` and `net/tcp6` print it: each 32-bit word of the
/// address in the host's byte order, a colon, and the port in hex.
pub fn parse_address(s: &str) -> Option<SocketAddr> {
    let (addr, port) = s.split_once(':')?;
    if port.len() != 4 || !port.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = match addr.len() {
        8 => IpAddr::V4(Ipv4Addr::from(hex_u32(addr)?.to_ne_bytes())),
        32 => {
            let mut bytes = [0u8; 16];
            for (i, chunk) in bytes.chunks_exact_mut(4).enumerate() {
                chunk.copy_from_slice(&hex_u32(&addr[i * 8..i * 8 + 8])?.to_ne_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// The sockets a `net/tcp` or `net/tcp6` table lists. A line that is not a
/// socket's, as the header is, is skipped.
pub fn parse_table(text: &str) -> Vec<TcpRow> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (local, foreign, inode) = (parse_address(f.get(1)?)?, parse_address(f.get(2)?)?, f.get(9)?.parse().ok()?);
            Some(TcpRow { local, foreign, inode })
        })
        .collect()
}

/// What the kernel says a process is: when it began, in ticks since boot,
/// and the four user IDs it runs as.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub started: u64,
    pub uids: [u32; 4],
}

/// A process's `stat` text's start time: the 22nd field, counted after the
/// `)` that ends its name, which may hold spaces and brackets of its own.
pub fn started(stat: &str) -> Option<u64> {
    let after = &stat[stat.rfind(')')? + 1..];
    after.split_whitespace().nth(19)?.parse().ok()
}

/// A process's `status` text's real, effective, saved and file-system user
/// IDs.
pub fn uids(status: &str) -> Option<[u32; 4]> {
    let line = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    let v: Vec<u32> = line.split_whitespace().map(|n| n.parse().ok()).collect::<Option<_>>()?;
    v.try_into().ok()
}

impl Proc {
    pub fn system() -> Proc {
        Proc { root: PathBuf::from("/proc") }
    }

    pub fn at(root: impl Into<PathBuf>) -> Proc {
        Proc { root: root.into() }
    }

    fn read(&self, path: &Path, limit: u64) -> Option<String> {
        let mut text = String::new();
        File::open(self.root.join(path)).ok()?.take(limit + 1).read_to_string(&mut text).ok()?;
        (text.len() as u64 <= limit).then_some(text)
    }

    /// The inodes of the TCP sockets whose local address is `local` and
    /// foreign address `foreign`. None if either table cannot be read whole.
    pub fn inodes(&self, local: SocketAddr, foreign: SocketAddr) -> Option<Vec<u64>> {
        let mut out = Vec::new();
        for table in ["net/tcp", "net/tcp6"] {
            let text = self.read(Path::new(table), MAX_TABLE)?;
            out.extend(parse_table(&text).into_iter().filter(|r| r.local == local && r.foreign == foreign).map(|r| r.inode));
        }
        out.sort_unstable();
        out.dedup();
        Some(out)
    }

    /// Every process holding a socket of one of `inodes`. None if a process
    /// cannot be read whole, or a listing is not done by `deadline`, so that
    /// a holder it missed is never taken for none. A process that ends
    /// while it is listed was not a holder.
    pub fn holders(&self, inodes: &[u64], deadline: Instant) -> Option<Vec<i32>> {
        let wanted: Vec<String> = inodes.iter().map(|i| format!("socket:[{i}]")).collect();
        let mut out = Vec::new();
        let procs = fs::read_dir(&self.root).ok()?;
        for (n, entry) in procs.enumerate() {
            if n >= MAX_PROCESSES || Instant::now() >= deadline {
                return None;
            }
            let entry = entry.ok()?;
            let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<i32>().ok()).filter(|p| *p > 0) else { continue };
            let fds = match fs::read_dir(entry.path().join("fd")) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return None,
            };
            for (i, fd) in fds.enumerate() {
                if i >= MAX_DESCRIPTORS {
                    return None;
                }
                let fd = match fd {
                    Ok(fd) => fd,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                    Err(_) => return None,
                };
                match fs::read_link(fd.path()) {
                    Ok(target) => {
                        if target.to_str().is_some_and(|t| wanted.iter().any(|w| w == t)) {
                            out.push(pid);
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return None,
                }
            }
        }
        Some(out)
    }

    /// What `pid` is, now.
    pub fn seen(&self, pid: i32) -> Option<Seen> {
        let dir = PathBuf::from(pid.to_string());
        Some(Seen { started: started(&self.read(&dir.join("stat"), 1 << 16)?)?, uids: uids(&self.read(&dir.join("status"), 1 << 16)?)? })
    }

    /// A key for `pid` that changes when another process takes its number.
    pub fn token(&self, pid: i32) -> Option<ProcessToken> {
        let s = self.seen(pid)?;
        Some(ProcessToken::from_fields([u32::MAX, s.uids[1], 0, s.uids[0], 0, u32::try_from(pid).ok()?, 0, s.started as u32]))
    }

    /// Whether `pid` runs as `uid` in every one of its user IDs, from a file
    /// whose digest is `digest`, as it was at the start and still is at the
    /// end of the reading.
    pub fn judge(&self, pid: i32, uid: u32, digest: &[u8; 32], deadline: Instant) -> Result<(), String> {
        self.judge_with(pid, uid, digest, deadline, || {})
    }

    /// As `judge`, with `after_reading` run once the file has been read, so
    /// that a test can change the process before it is looked at again.
    fn judge_with(&self, pid: i32, uid: u32, digest: &[u8; 32], deadline: Instant, after_reading: impl FnOnce()) -> Result<(), String> {
        let before = self.seen(pid).ok_or("it cannot be read")?;
        if before.uids != [uid; 4] {
            return Err(format!("it runs as account {} (real {}, saved {}), not {uid}", before.uids[1], before.uids[0], before.uids[2]));
        }
        let exe = File::open(self.root.join(pid.to_string()).join("exe")).map_err(|e| format!("the file it runs cannot be opened: {e}"))?;
        let got = digest_of(exe, MAX_FILE, deadline).ok_or("the file it runs cannot be read whole in time")?;
        if &got != digest {
            return Err(format!("the file it runs has digest {}, not the configured one", hex(&got)));
        }
        after_reading();
        if self.seen(pid) != Some(before) {
            return Err("it changed while it was read".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::time::Duration;

    fn far() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    fn sha(data: &[u8]) -> String {
        let mut h = Sha256::default();
        h.update(data);
        hex(&h.finish())
    }

    #[test]
    fn the_hash_is_sha_256() {
        assert_eq!(sha(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(sha(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
        assert_eq!(sha(&vec![b'a'; 1_000_000]), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }

    /// Lengths either side of each block boundary, against the digests the
    /// system's `shasum` gives.
    #[test]
    fn the_hash_is_right_at_every_edge_of_a_block() {
        let want = [
            (55, "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"),
            (56, "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"),
            (63, "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"),
            (64, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"),
            (65, "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0"),
            (119, "31eba51c313a5c08226adf18d4a359cfdfd8d2e816b13f4af952f7ea6584dcfb"),
            (120, "2f3d335432c70b580af0e8e1b3674a7c020d683aa5f73aaaedfdc55af904c21c"),
            (128, "6836cf13bac400e9105071cd6af47084dfacad4e5e302c94bfed24e013afb73e"),
        ];
        for (len, digest) in want {
            assert_eq!(sha(&vec![b'a'; len]), digest, "{len} bytes");
        }
    }

    #[test]
    fn the_hash_does_not_depend_on_how_the_bytes_arrive() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 % 251) as u8).collect();
        let whole = sha(&data);
        for step in [1, 3, 17, 63, 64, 65, 127, 500] {
            let mut h = Sha256::default();
            for c in data.chunks(step) {
                h.update(c);
            }
            assert_eq!(hex(&h.finish()), whole, "{step} at a time");
        }
    }

    #[test]
    fn hex_digests_are_read_either_case_and_nothing_else() {
        let d = from_hex(&"ab".repeat(32)).unwrap();
        assert_eq!(hex(&d), "ab".repeat(32));
        assert_eq!(from_hex(&"AB".repeat(32)), Some(d));
        for bad in ["", &"a".repeat(63), &"a".repeat(65), &format!("{}g", "a".repeat(63)), &format!("{} ", "a".repeat(63)), &"é".repeat(32)] {
            assert_eq!(from_hex(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_digest_of_a_stream_is_bounded_in_size_and_in_time() {
        let d = digest_of(&b"abc"[..], 3, far()).unwrap();
        assert_eq!(hex(&d), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(digest_of(&b"abcd"[..], 3, far()), None, "one byte over");
        assert_eq!(digest_of(&b"abc"[..], 3, Instant::now() - Duration::from_secs(1)), None, "past its deadline");
        struct Fails;
        impl Read for Fails {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("no"))
            }
        }
        assert_eq!(digest_of(Fails, 10, far()), None);
    }

    #[test]
    fn addresses_are_read_as_the_kernel_prints_them() {
        let le = cfg!(target_endian = "little");
        let v4 = |hex: &str| parse_address(hex);
        if le {
            assert_eq!(v4("0100007F:1F90"), Some("127.0.0.1:8080".parse().unwrap()));
            assert_eq!(v4("00000000:0000"), Some("0.0.0.0:0".parse().unwrap()));
            assert_eq!(v4("00000000000000000000000001000000:2C7A"), Some("[::1]:11386".parse().unwrap()));
            assert_eq!(v4("0000000000000000FFFF00000100007F:0050"), Some("[::ffff:127.0.0.1]:80".parse().unwrap()));
        }
        for bad in ["", "0100007F", "0100007F:1F9", "0100007F:1F900", "0100007G:1F90", "0100007F1F90", "01007F:1F90", "0100007F:1F9G", ":1F90", "0100007F:"] {
            assert_eq!(v4(bad), None, "{bad:?}");
        }
    }

    const TABLE: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:2C7A 00000000:0000 0A 00000000:00000000 00:00000000 00000000   501        0 11111 1 0000000000000000 100 0 0 10 0\n\
   1: 0100007F:2C7A 0100007F:D6B0 01 00000000:00000000 00:00000000 00000000   501        0 22222 1 0000000000000000 20 4 30 10 -1\n\
   2: 0100007F:D6B0 0100007F:2C7A 01 00000000:00000000 00:00000000 00000000   501        0 33333 1 0000000000000000 20 4 30 10 -1\n\
   3: not a row\n\
   4: 0100007F:2C7A 0100007F:D6B0 01 00000000:00000000 00:00000000 00000000   501        0 x 1\n";

    #[test]
    fn a_table_lists_each_socket_and_skips_what_is_not_one() {
        if !cfg!(target_endian = "little") {
            return;
        }
        let rows = parse_table(TABLE);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1], TcpRow { local: "127.0.0.1:11386".parse().unwrap(), foreign: "127.0.0.1:54960".parse().unwrap(), inode: 22222 });
        assert_eq!(parse_table("").len(), 0);
        assert_eq!(parse_table(&"x\n".repeat(100_000)).len(), 0);
    }

    /// A copy of `/proc`'s shape in a folder of the test's own.
    struct Fake {
        dir: PathBuf,
    }

    impl Fake {
        fn new(name: &str) -> Fake {
            let dir = std::env::temp_dir().join(format!("analyse-proc-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("net")).unwrap();
            fs::write(dir.join("net/tcp"), TABLE).unwrap();
            fs::write(dir.join("net/tcp6"), "  sl  local_address\n").unwrap();
            Fake { dir }
        }

        fn proc(&self) -> Proc {
            Proc::at(&self.dir)
        }

        fn process(&self, pid: i32, uid: u32, started: u64, sockets: &[u64], exe: Option<&Path>) {
            let p = self.dir.join(pid.to_string());
            fs::create_dir_all(p.join("fd")).unwrap();
            for (i, inode) in sockets.iter().enumerate() {
                let link = p.join("fd").join(i.to_string());
                let _ = fs::remove_file(&link);
                symlink(format!("socket:[{inode}]"), link).unwrap();
            }
            fs::write(p.join("status"), format!("Name:\tserver\nUmask:\t0022\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t20\t20\t20\t20\n")).unwrap();
            fs::write(p.join("stat"), format!("{pid} (ser ver) ) S 1 {pid} {pid} 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 4 0 {started} 1000 100 18446744073709551615 0\n")).unwrap();
            if let Some(exe) = exe {
                let _ = fs::remove_file(p.join("exe"));
                symlink(exe, p.join("exe")).unwrap();
            }
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn local() -> SocketAddr {
        "127.0.0.1:11386".parse().unwrap()
    }

    fn foreign() -> SocketAddr {
        "127.0.0.1:54960".parse().unwrap()
    }

    #[test]
    fn the_servers_end_of_a_connection_is_found_by_its_two_addresses() {
        if !cfg!(target_endian = "little") {
            return;
        }
        let f = Fake::new("inodes");
        assert_eq!(f.proc().inodes(local(), foreign()), Some(vec![22222]));
        assert_eq!(f.proc().inodes(foreign(), local()), Some(vec![33333]));
        assert_eq!(f.proc().inodes(local(), "127.0.0.1:1".parse().unwrap()), Some(vec![]));
        fs::remove_file(f.dir.join("net/tcp6")).unwrap();
        assert_eq!(f.proc().inodes(local(), foreign()), None, "a table that cannot be read is no table");
    }

    #[test]
    fn a_table_past_the_most_that_is_read_is_no_table() {
        let f = Fake::new("hugetable");
        let file = File::create(f.dir.join("net/tcp")).unwrap();
        file.set_len(MAX_TABLE + 1).unwrap();
        assert_eq!(f.proc().inodes(local(), foreign()), None);
        file.set_len(MAX_TABLE).unwrap();
        assert_eq!(f.proc().inodes(local(), foreign()), Some(vec![]));
    }

    #[test]
    fn every_process_that_holds_the_socket_is_found_and_no_other() {
        let f = Fake::new("holders");
        f.process(100, 270, 5, &[1, 22222], None);
        f.process(200, 270, 5, &[33333], None);
        f.process(300, 270, 5, &[22222, 22222], None);
        f.process(400, 270, 5, &[], None);
        fs::create_dir_all(f.dir.join("self")).unwrap();
        fs::create_dir_all(f.dir.join("sys")).unwrap();
        fs::write(f.dir.join("uptime"), "1 1").unwrap();
        let mut got = f.proc().holders(&[22222], far()).unwrap();
        got.sort_unstable();
        assert_eq!(got, vec![100, 300]);
        assert_eq!(f.proc().holders(&[99999], far()), Some(vec![]));
        assert_eq!(f.proc().holders(&[], far()), Some(vec![]));
    }

    #[test]
    fn a_process_that_cannot_be_read_whole_means_no_holder_is_known() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let f = Fake::new("unreadable");
        f.process(100, 270, 5, &[22222], None);
        f.process(200, 270, 5, &[], None);
        let fd = f.dir.join("200/fd");
        fs::set_permissions(&fd, fs::Permissions::from_mode(0o000)).unwrap();
        let got = f.proc().holders(&[22222], far());
        fs::set_permissions(&fd, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(got, None);
        assert!(f.proc().holders(&[22222], far()).is_some());
    }

    #[test]
    fn a_process_that_ended_is_not_a_holder_and_a_listing_past_its_time_is_none() {
        let f = Fake::new("ended");
        f.process(100, 270, 5, &[22222], None);
        fs::remove_dir_all(f.dir.join("100/fd")).unwrap();
        assert_eq!(f.proc().holders(&[22222], far()), Some(vec![]));
        assert_eq!(f.proc().holders(&[22222], Instant::now() - Duration::from_secs(1)), None);
    }

    #[test]
    fn a_process_is_known_by_when_it_began_and_who_it_runs_as() {
        let f = Fake::new("seen");
        f.process(100, 270, 12345, &[], None);
        assert_eq!(f.proc().seen(100), Some(Seen { started: 12345, uids: [270; 4] }));
        let t = f.proc().token(100).unwrap();
        assert_eq!((t.key.pid, t.key.generation, t.users.euid, t.users.ruid), (100, 12345, 270, 270));
        f.process(100, 270, 12346, &[], None);
        assert_ne!(f.proc().token(100).unwrap().key, t.key, "another process under the number is another key");
        assert_eq!(f.proc().seen(999), None);
        assert_eq!(started("1 (a) b) c) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 777 1 1"), Some(777));
        assert_eq!(started("1 (a) S 1"), None);
        assert_eq!(started("no brackets"), None);
        assert_eq!(uids("Uid:\t1\t2\t3\t4\n"), Some([1, 2, 3, 4]));
        for bad in ["", "Uid:\t1\t2\t3\n", "Uid:\t1\t2\t3\t4\t5\n", "Uid:\t1\tx\t3\t4\n", "Gid:\t1\t2\t3\t4\n"] {
            assert_eq!(uids(bad), None, "{bad:?}");
        }
    }

    fn server_file(f: &Fake, bytes: &[u8]) -> (PathBuf, [u8; 32]) {
        let path = f.dir.join("server-binary");
        fs::write(&path, bytes).unwrap();
        let mut h = Sha256::default();
        h.update(bytes);
        (path, h.finish())
    }

    #[test]
    fn the_server_is_the_account_and_the_file_and_nothing_less() {
        let f = Fake::new("judge");
        let (exe, digest) = server_file(&f, b"the genuine server");
        f.process(100, 270, 5, &[22222], Some(&exe));
        assert_eq!(f.proc().judge(100, 270, &digest, far()), Ok(()));
        let other = f.proc().judge(100, 271, &digest, far()).unwrap_err();
        assert!(other.contains("runs as account 270"), "{other}");
        let mut wrong = digest;
        wrong[0] ^= 1;
        let err = f.proc().judge(100, 270, &wrong, far()).unwrap_err();
        assert!(err.contains(&hex(&digest)) && err.contains("not the configured one"), "{err}");
        assert!(f.proc().judge(999, 270, &digest, far()).unwrap_err().contains("cannot be read"));
    }

    #[test]
    fn any_one_of_the_four_user_ids_being_another_is_refused() {
        let f = Fake::new("uids");
        let (exe, digest) = server_file(&f, b"the genuine server");
        f.process(100, 270, 5, &[], Some(&exe));
        for (i, (a, b, c, d)) in [(0, 270, 270, 270), (270, 0, 270, 270), (270, 270, 0, 270), (270, 270, 270, 0)].into_iter().enumerate() {
            fs::write(f.dir.join("100/status"), format!("Uid:\t{a}\t{b}\t{c}\t{d}\n")).unwrap();
            assert!(f.proc().judge(100, 270, &digest, far()).is_err(), "case {i}");
        }
    }

    #[test]
    fn the_same_account_running_another_binary_is_refused_and_so_is_one_that_cannot_be_opened() {
        let f = Fake::new("binary");
        let (_, digest) = server_file(&f, b"the genuine server");
        let impostor = f.dir.join("impostor");
        fs::write(&impostor, b"a copy a session made").unwrap();
        f.process(100, 270, 5, &[], Some(&impostor));
        assert!(f.proc().judge(100, 270, &digest, far()).is_err());
        f.process(200, 270, 5, &[], Some(&f.dir.join("not-there")));
        assert!(f.proc().judge(200, 270, &digest, far()).unwrap_err().contains("cannot be opened"));
        f.process(300, 270, 5, &[], None);
        assert!(f.proc().judge(300, 270, &digest, far()).is_err());
        let (exe, d) = server_file(&f, b"x");
        f.process(400, 270, 5, &[], Some(&exe));
        assert!(f.proc().judge(400, 270, &d, Instant::now() - Duration::from_secs(1)).unwrap_err().contains("in time"));
    }

    #[test]
    fn a_process_that_is_another_by_the_time_it_has_been_read_is_refused() {
        let f = Fake::new("changed");
        let (exe, digest) = server_file(&f, b"the genuine server");
        f.process(100, 270, 5, &[], Some(&exe));
        let err = f.proc().judge_with(100, 270, &digest, far(), || f.process(100, 270, 6, &[], Some(&exe))).unwrap_err();
        assert!(err.contains("changed while it was read"), "{err}");
        let err = f.proc().judge_with(100, 270, &digest, far(), || fs::write(f.dir.join("100/status"), "Uid:\t0\t0\t0\t0\n").unwrap()).unwrap_err();
        assert!(err.contains("changed while it was read"), "{err}");
        f.process(100, 270, 5, &[], Some(&exe));
        assert_eq!(f.proc().judge_with(100, 270, &digest, far(), || {}), Ok(()));
    }

    #[test]
    fn a_hostile_listing_is_read_in_bounded_time() {
        let f = Fake::new("many");
        for pid in 1..=2_000 {
            f.process(pid, 270, 5, &[1, 2, 3], None);
        }
        let big = f.dir.join("net/tcp");
        let mut text = String::from(TABLE);
        text.push_str(&"   9: 0100007F:2C7A 0100007F:D6B0 01 00000000:00000000 00:00000000 00000000   501        0 7 1\n".repeat(200_000));
        fs::write(&big, text).unwrap();
        let start = Instant::now();
        let inodes = f.proc().inodes(local(), foreign());
        let holders = f.proc().holders(&[22222], far());
        eprintln!("a table of 200,000 sockets and 2,000 processes of three descriptors each: {:?}", start.elapsed());
        assert_eq!(holders, Some(vec![]));
        assert!(inodes.is_some());
        assert!(start.elapsed() < Duration::from_secs(if cfg!(debug_assertions) { 20 } else { 5 }), "{:?}", start.elapsed());
    }
}
