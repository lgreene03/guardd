//! Keeping the programs' maps current: the names, programs, ports,
//! addresses and proxies maps from the machine's own files every few
//! seconds, on a thread of their own; the window map from lineage after
//! each drain, on the worker; and the ring buffer read on a thread of its
//! own, its records handed to the worker to tell. Each map is brought to
//! what is wanted by the difference from what was last put there, so a
//! restart's first pass also takes away what the last run left that is
//! no longer wanted.

use std::collections::BTreeMap;

/// What to put in a map, or change there, and what to take away, to bring
/// it from `last` to `now`.
pub fn diff<K: Ord + Clone, V: PartialEq + Clone>(last: &BTreeMap<K, V>, now: &BTreeMap<K, V>) -> (Vec<(K, V)>, Vec<K>) {
    let add = now.iter().filter(|(k, v)| last.get(*k) != Some(*v)).map(|(k, v)| (k.clone(), v.clone())).collect();
    let remove = last.keys().filter(|k| !now.contains_key(*k)).cloned().collect();
    (add, remove)
}

/// What a map holds after a pass from `last` towards `now`: `now`, but
/// for each key in `failed_add`, whose update the kernel refused, its value
/// in `last` or nothing, and each in `failed_remove` still there.
pub fn held<K: Ord + Clone, V: Clone>(last: &BTreeMap<K, V>, now: &BTreeMap<K, V>, failed_add: &[K], failed_remove: &[K]) -> BTreeMap<K, V> {
    let mut out = now.clone();
    for k in failed_add {
        match last.get(k) {
            Some(v) => out.insert(k.clone(), v.clone()),
            None => out.remove(k),
        };
    }
    for k in failed_remove {
        if let Some(v) = last.get(k) {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

/// Bring a map from `last` to `now`, `last` then what it holds, and give what
/// could not be done: what goes first, so that a map with room for `now` has
/// room at each step.
pub fn bring<K: Ord + Clone, V: PartialEq + Clone>(last: &mut BTreeMap<K, V>, now: BTreeMap<K, V>, delete: impl Fn(&K) -> Result<(), String>, update: impl Fn(&K, &V) -> Result<(), String>) -> Vec<String> {
    let (add, remove) = diff(last, &now);
    let (mut errors, mut failed_add, mut failed_remove) = (Vec::new(), Vec::new(), Vec::new());
    for k in remove {
        if let Err(e) = delete(&k) {
            errors.push(e);
            failed_remove.push(k);
        }
    }
    for (k, v) in add {
        if let Err(e) = update(&k, &v) {
            errors.push(e);
            failed_add.push(k);
        }
    }
    // Only what the kernel took, so the next pass tries the rest again.
    *last = held(last, &now, &failed_add, &failed_remove);
    errors
}

/// The programs' keys put before that are neither at a program's path now
/// nor run by any process: to be taken away.
pub fn stale<K: Ord + Clone>(put: &std::collections::BTreeSet<K>, at_paths: &std::collections::BTreeSet<K>, running: &std::collections::BTreeSet<K>) -> Vec<K> {
    put.iter().filter(|k| !at_paths.contains(*k) && !running.contains(*k)).cloned().collect()
}

/// R-022's homes by their keys, `key` giving each from the mount table
/// read at the pass's start and `again` from one read afresh, asked only for
/// a home `key` gave none, as one mounted since gives none; at most `max`,
/// those past it counted; and each that `is_dir` says is a folder but gave no
/// key either way, named, so it is said.
pub fn home_keys<K: Ord>(homes: &[String], max: usize, key: impl Fn(&str) -> Option<K>, again: impl Fn(&str) -> Option<K>, is_dir: impl Fn(&str) -> bool) -> (std::collections::BTreeSet<K>, usize, Vec<String>) {
    let (mut keys, mut dropped, mut unread) = (std::collections::BTreeSet::new(), 0, Vec::new());
    for h in homes {
        let Some(k) = key(h).or_else(|| again(h)) else {
            if is_dir(h) {
                unread.push(h.clone());
            }
            continue;
        };
        if keys.len() >= max {
            dropped += 1;
            continue;
        }
        keys.insert(k);
    }
    (keys, dropped, unread)
}

/// The ids of the groups named `names` in `/etc/group`'s text.
pub fn group_ids(etc_group: &str, names: &[&str]) -> Vec<u32> {
    etc_group
        .lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            let gid = f.nth(1)?.parse().ok()?;
            names.contains(&name).then_some(gid)
        })
        .collect()
}

/// The accounts whose runtime folders the names map covers: every account
/// in `/etc/passwd`'s text from uid 1000 on but `nobody`'s, and every
/// numbered folder in `/run/user`, `run_user`.
pub fn accounts(etc_passwd: &str, run_user: &[String]) -> Vec<u32> {
    let mut out: Vec<u32> = etc_passwd.lines().filter_map(|l| l.split(':').nth(2)?.parse().ok()).filter(|u| (1000..65534).contains(u)).collect();
    out.extend(run_user.iter().filter_map(|d| d.parse::<u32>().ok()));
    out.sort_unstable();
    out.dedup();
    out
}

/// How far the daemon's lineage is applied after a read of the connector,
/// on the clock its events carry, for the lineage map: the time before which
/// every fork and exec the kernel sent it has been applied, given when the
/// read began, `read_start`, the time the last event read carried, `last`,
/// whether more may be waiting, and when lineage was read again from `/proc`
/// after events were dropped. The kernel takes an event's time before it
/// queues it (`proc_fork_connector` and `proc_exec_connector` in
/// `drivers/connector/cn_proc.c`, Linux 6.8), the queue is read in order, and
/// a stamp is taken once it is queued: so a stamp before the last event read
/// is of an event read, and one before a read that found the queue empty is of
/// an event queued before it began. Never earlier than `before`, what was said
/// already.
pub fn applied_to(before: u64, read_start: u64, last: u64, more: bool, reread_at: Option<u64>) -> u64 {
    let now = match reread_at {
        Some(t) => t,
        None if !more => read_start.max(last),
        None => last,
    };
    before.max(now)
}

/// The lineage map's one value: lineage applied before `applied`, said at
/// `said`, on the connector's clock.
pub fn lineage_value(applied: u64, said: u64) -> [u8; crate::outside::progs::LINEAGE_SIZE] {
    let mut v = [0u8; crate::outside::progs::LINEAGE_SIZE];
    v[..8].copy_from_slice(&applied.to_le_bytes());
    v[8..].copy_from_slice(&said.to_le_bytes());
    v
}

/// The word of a daemon that no longer writes the lineage map, or of one that
/// cannot be read: no process judged by its stamp, whatever the time.
pub const WITHDRAWN: (u64, u64) = (crate::outside::progs::APPLIED_ALL, 0);

/// The word withdrawn at the start and at the daemon's end, from what the
/// lineage map holds, `now`: said by nobody, so no process outside every
/// session is judged by its stamp, and lineage applied as far as it was, so
/// one in a session still is (`progs::unapplied`). [`WITHDRAWN`] where it
/// could not be read.
pub fn withdrawn(now: Option<&[u8]>) -> [u8; crate::outside::progs::LINEAGE_SIZE] {
    let applied = now.and_then(|v| v.get(..8)?.try_into().ok()).map_or(WITHDRAWN.0, u64::from_le_bytes);
    lineage_value(applied, WITHDRAWN.1)
}

/// What a word said at `now` leaves to be said again: how far it said lineage
/// is applied, or nothing where it withdrew.
pub fn stands(applied: u64, now: u64) -> Option<u64> {
    (now != WITHDRAWN.1).then_some(applied)
}

/// The word said again at `now` by a daemon at work, whose last left
/// `stands`: as far as before and no further. None once the daemon has
/// `ended`, whose end withdrew it.
pub fn word_again(stands: Option<u64>, ended: bool, now: u64) -> Option<[u8; crate::outside::progs::LINEAGE_SIZE]> {
    stands.filter(|_| !ended).map(|applied| lineage_value(applied, now))
}

/// What the start says of the closed paths' folders: held, with how many, only
/// where every folder wanted is in the place programs' map and the programs
/// refuse; else why not, each folder not held named. `wanted` folders, those
/// in `not_held` not held.
pub fn closed_held(wanted: usize, not_held: &[String], observe: bool) -> Result<usize, String> {
    if observe {
        return Err("in observe mode a session's renaming of them is recorded, not refused".to_owned());
    }
    if wanted == 0 {
        return Err("none of them could be found to hold".to_owned());
    }
    if !not_held.is_empty() {
        return Err(format!("{} of {wanted} could not be held: {}", not_held.len(), not_held.join(", ")));
    }
    Ok(wanted)
}

/// How long the scan of every process's descriptors, for who holds the
/// listeners, is reused: it is made again at once where a listener is new.
pub const HOLDERS_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// Whether the scan is due: none made, the set of listening sockets
/// changed since it was, or [`HOLDERS_EVERY`] passed. `last` is when the
/// last scan was made and the listening sockets it saw.
pub fn scan_due(last: Option<(std::time::Instant, &std::collections::BTreeSet<u32>)>, now: std::time::Instant, socks: &std::collections::BTreeSet<u32>) -> bool {
    last.is_none_or(|(at, seen)| seen != socks || now.saturating_duration_since(at) >= HOLDERS_EVERY)
}

/// What the start says of Guard's own places the programs for them judge:
/// how many are held, or why not all are: each one not held is named, and a
/// survey that found more than the map holds says how many it left out.
pub fn guard_held(wanted: usize, not_held: &[String], cut: usize) -> Result<usize, String> {
    if wanted == 0 {
        return Err("none of Guard's own files could be found to hold".to_owned());
    }
    if !not_held.is_empty() || cut > 0 {
        let cut = if cut > 0 { format!("; {cut} more than the map holds were left out") } else { String::new() };
        return Err(format!("{} of {wanted} could not be held: {}{cut}", not_held.len(), not_held.join(", ")));
    }
    Ok(wanted)
}

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::os::fd::{AsFd, OwnedFd};
    use std::sync::{Arc, Mutex, PoisonError};

    use crate::outside::kept;
    use crate::outside::load::dup;
    use crate::outside::reads::{HOME_KEY, HOME_SIZE, HOMES_FULL, HOMES_MAX, HOMES_UNREAD, WINDOW_SIZE};
    use crate::outside::sys::Sys;
    use crate::outside::tables::{self, KEY_LEN, Settings};

    /// A present entry's value in the ports and addresses maps.
    const ONE: [u8; 4] = 1u32.to_le_bytes();

    /// What the tables' thread keeps, and the reasons the worker tells by.
    pub struct Keeper {
        sys: Arc<Sys>,
        names: OwnedFd,
        programs: OwnedFd,
        ports: OwnedFd,
        addrs: OwnedFd,
        proxies: OwnedFd,
        homes: OwnedFd,
        settings: Settings,
        proxy: Option<String>,
        last_names: BTreeMap<[u8; KEY_LEN], [u8; 4]>,
        last_ports: BTreeMap<[u8; 4], [u8; 4]>,
        last_addrs: BTreeMap<[u8; 16], [u8; 4]>,
        last_proxies: BTreeMap<[u8; 4], Vec<u8>>,
        last_homes: BTreeMap<[u8; HOME_KEY], [u8; HOME_SIZE]>,
        /// How many homes had no room at the last pass, and which gave no
        /// identity.
        homes_dropped: usize,
        homes_unread: Vec<String>,
        programs_put: BTreeSet<[u8; 16]>,
        /// Why each name is judged, by its key, for the worker's words.
        pub reasons: Arc<Mutex<HashMap<Vec<u8>, &'static str>>>,
        /// Guard's hierarchy, for who holds a listener.
        hid: i32,
        /// The last good listing of bound sockets.
        last_bounds: Vec<crate::outside::diag::Bound>,
        /// How many names had no room at the last pass.
        last_dropped: usize,
        /// The last scan of every process's descriptors: when, the sockets
        /// listening then, and the ones a process outside every session held.
        scan: Option<(std::time::Instant, BTreeSet<u32>, std::collections::HashSet<u32>)>,
    }

    /// Read a file whole, or nothing.
    fn text(path: &str) -> String {
        std::fs::read_to_string(path).unwrap_or_default()
    }

    /// Each `*.conf` file's text in a folder.
    fn confs(dir: &str) -> Vec<String> {
        let mut paths: Vec<std::path::PathBuf> = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "conf")).collect();
        paths.sort();
        paths.iter().filter_map(|p| std::fs::read_to_string(p).ok()).collect()
    }

    /// The listening ports of every running sshd, by its program's file.
    fn sshd_listening() -> Vec<u16> {
        let mut inodes = BTreeSet::new();
        for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
            let pid = e.file_name();
            let Some(pid) = pid.to_str().filter(|p| p.bytes().all(|b| b.is_ascii_digit())) else { continue };
            if std::fs::read_link(format!("/proc/{pid}/exe")).ok().as_deref() != Some(std::path::Path::new("/usr/sbin/sshd")) {
                continue;
            }
            for fd in std::fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten() {
                if let Some(ino) = std::fs::read_link(fd.path()).ok().and_then(|l| l.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()) {
                    inodes.insert(ino);
                }
            }
        }
        let mut ports = tables::tcp_listeners(&text("/proc/net/tcp"), &inodes);
        ports.extend(tables::tcp_listeners(&text("/proc/net/tcp6"), &inodes));
        ports
    }

    /// This machine's addresses, every interface's.
    fn local_addresses() -> Vec<std::net::IpAddr> {
        let mut out = Vec::new();
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: fills a list this function frees below.
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            return out;
        }
        let mut at = head;
        while !at.is_null() {
            // SAFETY: a node of the list getifaddrs gave.
            let ifa = unsafe { &*at };
            if !ifa.ifa_addr.is_null() {
                // SAFETY: an address of the family it says.
                match i32::from(unsafe { (*ifa.ifa_addr).sa_family }) {
                    libc::AF_INET => {
                        let a = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                        out.push(std::net::IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr))));
                    }
                    libc::AF_INET6 => {
                        let a = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                        out.push(std::net::IpAddr::V6(std::net::Ipv6Addr::from(a.sin6_addr.s6_addr)));
                    }
                    _ => {}
                }
            }
            at = ifa.ifa_next;
        }
        // SAFETY: the list getifaddrs gave.
        unsafe { libc::freeifaddrs(head) };
        out
    }

    fn put<K: AsRef<[u8]> + Ord + Clone, V: AsRef<[u8]> + PartialEq + Clone>(sys: &Sys, fd: &OwnedFd, last: &mut BTreeMap<K, V>, now: BTreeMap<K, V>) -> Vec<String> {
        let full = |e: std::io::Error| if e.raw_os_error() == Some(libc::E2BIG) { format!("the map is full: {e}") } else { e.to_string() };
        super::bring(last, now, |k| sys.delete(fd.as_fd(), k.as_ref()).map_err(|e| e.to_string()), |k, v| sys.update(fd.as_fd(), k.as_ref(), v.as_ref()).map_err(full))
    }

    /// The map of what no session may move, brought to what the walks of the
    /// homes last gave ([`kept`]).
    pub struct KeptMap {
        sys: Arc<Sys>,
        map: OwnedFd,
        last: BTreeMap<[u8; kept::KEY_SIZE], [u8; kept::VALUE_SIZE]>,
        done: u64,
        said: kept::Said,
    }

    impl KeptMap {
        /// The map, with the keys a run before left, each to be taken away
        /// or written anew at the first pass that has a walk to go by.
        pub fn new(sys: Arc<Sys>, maps: &HashMap<&'static str, OwnedFd>) -> std::io::Result<KeptMap> {
            let map = dup(&maps["kept"])?;
            let keys = sys.keys(map.as_fd(), kept::KEY_SIZE, 1 << 16)?;
            let value = |k: &[u8]| sys.lookup(map.as_fd(), k, kept::VALUE_SIZE).ok().flatten()?.try_into().ok();
            kept::left(keys.iter().filter_map(|k| Some((k.as_slice().try_into().ok()?, value(k)?))).collect());
            let last = keys.into_iter().filter_map(|k| Some((k.try_into().ok()?, [0xff; kept::VALUE_SIZE]))).collect();
            Ok(KeptMap { sys, map, last, done: 0, said: kept::Said::default() })
        }

        /// Gives what to say of it ([`kept::Said`]).
        pub fn sync(&mut self) -> Vec<String> {
            let Some((turn, now, dropped)) = kept::wanted(self.done) else { return Vec::new() };
            let errors = put(&self.sys, &self.map, &mut self.last, now);
            if errors.is_empty() {
                self.done = turn;
            }
            self.said.lines(errors.into_iter().next(), dropped)
        }
    }

    impl Keeper {
        pub fn new(sys: Arc<Sys>, maps: &HashMap<&'static str, OwnedFd>, settings: Settings, proxy: Option<String>, hid: i32) -> std::io::Result<Keeper> {
            let d = |n: &str| dup(&maps[n]);
            let mut k = Keeper {
                names: d("names")?,
                programs: d("programs")?,
                ports: d("ports")?,
                addrs: d("addrs")?,
                proxies: d("proxies")?,
                homes: d("homes")?,
                sys,
                settings,
                proxy,
                last_names: BTreeMap::new(),
                last_ports: BTreeMap::new(),
                last_addrs: BTreeMap::new(),
                last_proxies: BTreeMap::new(),
                last_homes: BTreeMap::new(),
                homes_dropped: 0,
                homes_unread: Vec::new(),
                programs_put: BTreeSet::new(),
                reasons: Arc::new(Mutex::new(HashMap::new())),
                hid,
                last_bounds: Vec::new(),
                last_dropped: 0,
                scan: None,
            };
            // What a run before left: taken away at the first pass unless
            // still wanted.
            let keys = |fd: &OwnedFd, n| k.sys.keys(fd.as_fd(), n, 1 << 16).unwrap_or_default();
            // Each with a value no table gives, so a key still wanted is put
            // again with its value now.
            k.last_names = keys(&k.names, KEY_LEN).into_iter().filter_map(|v| Some((v.try_into().ok()?, [0xff; 4]))).collect();
            k.last_ports = keys(&k.ports, 4).into_iter().filter_map(|v| Some((v.try_into().ok()?, [0xff; 4]))).collect();
            k.last_addrs = keys(&k.addrs, 16).into_iter().filter_map(|v| Some((v.try_into().ok()?, [0xff; 4]))).collect();
            k.last_proxies = keys(&k.proxies, 4).into_iter().filter_map(|v| Some((v.try_into().ok()?, Vec::new()))).collect();
            k.last_homes = keys(&k.homes, HOME_KEY).into_iter().filter_map(|v| Some((v.try_into().ok()?, [0xff; HOME_SIZE]))).collect();
            // A run before's programs, so that one nothing runs any more is
            // taken away too.
            k.programs_put = keys(&k.programs, 16).into_iter().filter_map(|v| v.try_into().ok()).collect();
            Ok(k)
        }

        /// Bring every table to what the machine's files now say. Gives
        /// what could not be put in the maps, for the log.
        pub fn sync(&mut self) -> Vec<String> {
            let mut errors = Vec::new();
            let run_user: Vec<String> = std::fs::read_dir("/run/user").into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok()).collect();
            let passwd = text("/etc/passwd");
            let uids = super::accounts(&passwd, &run_user);
            let root_gids = super::group_ids(&text("/etc/group"), &tables::ROOT_GROUPS);
            let gid = |p: &[u8]| {
                use std::os::unix::ffi::OsStrExt;
                use std::os::unix::fs::MetadataExt;
                std::fs::symlink_metadata(std::ffi::OsStr::from_bytes(p)).ok().map(|m| m.gid())
            };
            // The listeners from the kernel's own list, each name as its
            // bytes; on a failure the last good listing kept, never none.
            match crate::outside::diag::dump() {
                Ok(b) => self.last_bounds = b,
                Err(e) => errors.push(format!("the listeners could not be listed, so the last listing is kept: {e}")),
            }
            let own: BTreeSet<Vec<u8>> = uids.iter().flat_map(|u| tables::account_names(*u, &self.settings)).map(|n| n.path.into_bytes()).collect();
            // Only a listener a process outside every session holds counts,
            // and the scan of every process's descriptors is made only for a
            // name that would be judged and is not an account's own.
            let candidates = tables::listener_names(&tables::listening(&self.last_bounds, |_| true), gid, &root_gids, &self.settings);
            let mut found = if candidates.iter().all(|n| own.contains(n.path.as_bytes())) {
                Vec::new()
            } else {
                // A desktop always has such a name, so the scan is reused for
                // HOLDERS_EVERY unless a listener is new.
                let socks: BTreeSet<u32> = self.last_bounds.iter().filter(|b| b.state == crate::outside::diag::LISTEN).map(|b| b.sock).collect();
                let now = std::time::Instant::now();
                if super::scan_due(self.scan.as_ref().map(|(t, s, _)| (*t, s)), now, &socks) {
                    let h = crate::outside::places::holders(self.hid, &[]);
                    let took = now.elapsed();
                    if took >= std::time::Duration::from_millis(250) {
                        errors.push(format!(
                            "the scan of every process's descriptors, for who holds the listeners, took {} ms; it is made again after {} s, or at once where a listener is new",
                            took.as_millis(),
                            super::HOLDERS_EVERY.as_secs()
                        ));
                    }
                    self.scan = Some((now, socks, h.outside));
                }
                let outside = self.scan.as_ref().map(|(_, _, o)| o);
                tables::listener_names(&tables::listening(&self.last_bounds, |s| outside.is_some_and(|o| o.contains(&s))), gid, &root_gids, &self.settings)
            };
            // The container engines' other sockets, with the exposed switch
            // on.
            found.extend(tables::engine_names(&tables::homes_of(&self.settings.homes, &passwd, &uids), &self.settings));
            let (names, dropped) = tables::names(&uids, &found, &self.settings);
            if dropped != self.last_dropped {
                self.last_dropped = dropped;
                if dropped > 0 {
                    errors.push(format!("THE NAMES MAP IS FULL: {dropped} listeners' names have no room among its {}, the accounts' own put first", tables::NAMES_MAX));
                }
            }
            *self.reasons.lock().unwrap_or_else(PoisonError::into_inner) = names.iter().map(|(k, (_, r))| (k.iter().take_while(|b| **b != 0).copied().collect(), *r)).collect();
            errors.extend(put(&self.sys, &self.names, &mut self.last_names, names.into_iter().map(|(k, (c, _))| (k, c.to_le_bytes())).collect()).into_iter().map(|e| format!("names: {e}")));
            let mut configs = vec![text("/etc/ssh/sshd_config")];
            configs.extend(confs("/etc/ssh/sshd_config.d"));
            let mut units: Vec<String> = ["/usr/lib/systemd/system/ssh.socket", "/lib/systemd/system/ssh.socket", "/etc/systemd/system/ssh.socket", "/run/systemd/system/ssh.socket"].into_iter().map(text).collect();
            for d in ["/usr/lib/systemd/system/ssh.socket.d", "/etc/systemd/system/ssh.socket.d", "/run/systemd/system/ssh.socket.d", "/run/systemd/generator/ssh.socket.d"] {
                units.extend(confs(d));
            }
            // Each port in network order, as the program reads it from the
            // address, in a four-byte key.
            let ports: BTreeMap<[u8; 4], [u8; 4]> = tables::ssh_ports(&configs, &units, &sshd_listening())
                .into_iter()
                .map(|p| {
                    let b = p.to_be_bytes();
                    ([b[0], b[1], 0, 0], ONE)
                })
                .collect();
            errors.extend(put(&self.sys, &self.ports, &mut self.last_ports, ports).into_iter().map(|e| format!("ports: {e}")));
            let addrs: BTreeMap<[u8; 16], [u8; 4]> = local_addresses().into_iter().map(|a| (tables::addr_key(a), ONE)).collect();
            errors.extend(put(&self.sys, &self.addrs, &mut self.last_addrs, addrs).into_iter().map(|e| format!("addresses: {e}")));
            // Each program's file as the kernel holds it, its superblock's
            // device and inode, which `stat` does not give on btrfs
            // (`ident.rs`).
            let table = crate::outside::ident::Table::read();
            let mut at_paths = BTreeSet::new();
            for (path, p) in tables::PROGRAMS {
                let Some(f) = table.of_path(path.as_bytes(), true) else { continue };
                let key = tables::program_key(f.id.dev, f.id.ino);
                at_paths.insert(key);
                // Each program's file as it is now, kept with those seen
                // before, so a server still running an upgraded program's
                // old file is still known.
                if self.programs_put.insert(key)
                    && let Err(e) = self.sys.update(self.programs.as_fd(), &key, &(p as u32).to_le_bytes())
                {
                    // Not taken: tried again at the next pass.
                    self.programs_put.remove(&key);
                    errors.push(format!("programs: {e}"));
                }
            }
            // An old program's key, once nothing runs its file, taken away;
            // each process's program looked at only while there is such a key.
            if self.programs_put.iter().any(|k| !at_paths.contains(k)) {
                let running: BTreeSet<[u8; 16]> = std::fs::read_dir("/proc")
                    .into_iter()
                    .flatten()
                    .flatten()
                    .filter(|e| e.file_name().to_str().is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit())))
                    .filter_map(|e| table.of_path(format!("/proc/{}/exe", e.file_name().to_string_lossy()).as_bytes(), true))
                    .map(|f| tables::program_key(f.id.dev, f.id.ino))
                    .collect();
                for key in super::stale(&self.programs_put, &at_paths, &running) {
                    match self.sys.delete(self.programs.as_fd(), &key) {
                        Ok(()) => {
                            self.programs_put.remove(&key);
                        }
                        Err(e) => errors.push(format!("programs: an old program's key could not be taken away: {e}")),
                    }
                }
            }
            // The homes, for R-022's programs: each by its identity as the
            // kernel holds it (`ident.rs`), read again each pass as the names
            // are.
            let in_home: Vec<String> = std::fs::read_dir("/home").into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok()).collect();
            let candidates = crate::outside::reads::homes_of(&text("/etc/passwd"), &self.settings.homes, &in_home);
            // A home whose mount the table read at the pass's start lacks,
            // one mounted since, looked up again in the table read afresh.
            let fresh = std::cell::OnceCell::new();
            let key_in = |t: &crate::outside::ident::Table, h: &str| t.of_path(h.as_bytes(), true).filter(|f| f.dir).map(|f| tables::program_key(f.id.dev, f.id.ino));
            let (keys, dropped, unread) = super::home_keys(
                &candidates,
                HOMES_MAX,
                |h| key_in(&table, h),
                |h| key_in(fresh.get_or_init(crate::outside::ident::Table::read), h),
                |h| std::fs::metadata(h).is_ok_and(|m| m.is_dir()),
            );
            if dropped != self.homes_dropped {
                self.homes_dropped = dropped;
                if dropped > 0 {
                    errors.push(format!("{HOMES_FULL}: {dropped} homes have no room among its {HOMES_MAX}"));
                }
            }
            // A home with no identity, said each time the set changes, as a
            // full map is.
            if unread != self.homes_unread {
                if !unread.is_empty() {
                    errors.push(format!("{HOMES_UNREAD}: {}", unread.join(", ")));
                }
                self.homes_unread = unread;
            }
            let homes: BTreeMap<[u8; 16], [u8; 4]> = keys.into_iter().map(|k| (k, 1u32.to_le_bytes())).collect();
            errors.extend(put(&self.sys, &self.homes, &mut self.last_homes, homes).into_iter().map(|e| format!("homes: {e}")));
            if let Some(template) = &self.proxy {
                let proxies: BTreeMap<[u8; 4], Vec<u8>> = uids
                    .iter()
                    .filter_map(|u| Some((u.to_le_bytes(), tables::proxy_entry(tables::bus_path(*u).as_bytes(), tables::proxy_path(template, *u).as_bytes())?)))
                    .collect();
                errors.extend(put(&self.sys, &self.proxies, &mut self.last_proxies, proxies).into_iter().map(|e| format!("proxies: {e}")));
            }
            errors
        }
    }

    /// The window map, brought to lineage's processes judged in a session
    /// before their move ([`crate::procs::Procs::unmoved`]), each with its
    /// start, so that a number given to another process since is not taken
    /// for it, and its session (`reads::window_entry`).
    pub struct WindowMap {
        sys: Arc<Sys>,
        fd: OwnedFd,
        last: BTreeMap<[u8; 4], [u8; WINDOW_SIZE]>,
        said_full: Option<std::time::Instant>,
    }

    impl WindowMap {
        pub fn new(sys: Arc<Sys>, maps: &HashMap<&'static str, OwnedFd>) -> std::io::Result<WindowMap> {
            let fd = dup(&maps["window"])?;
            let last = sys.keys(fd.as_fd(), 4, 1 << 16).unwrap_or_default().into_iter().filter_map(|k| Some((k.try_into().ok()?, [0xff; WINDOW_SIZE]))).collect();
            Ok(WindowMap { sys, fd, last, said_full: None })
        }

        /// The map brought to `entries`, each a process and its entry.
        pub fn sync(&mut self, entries: &[(u32, [u8; WINDOW_SIZE])]) -> Vec<String> {
            let now: BTreeMap<[u8; 4], [u8; WINDOW_SIZE]> = entries.iter().map(|(p, e)| (p.to_le_bytes(), *e)).collect();
            let errors = put(&self.sys, &self.fd, &mut self.last, now);
            // A full map said loudly, once a minute at most; each entry it
            // could not take is tried again at the next pass.
            if errors.is_empty() || self.said_full.is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(60)) {
                return Vec::new();
            }
            self.said_full = Some(std::time::Instant::now());
            vec![format!("THE WINDOW MAP IS FULL OR REFUSED AN ENTRY, so a process a window holds is seen in no session by the BPF programs until it is moved: {}", errors.join("; "))]
        }
    }

    /// The listen program's record of named programs' listeners outside
    /// every session, by cookie (`progs::listen`): a remote login's root,
    /// sshd's process for the login, may listen before its move into its
    /// session, as for an agent forwarded in, and is then recorded as
    /// outside every session, so that its own shell would be refused the
    /// login's own agent; once it is moved, its listeners' records go, and
    /// each connection to them is judged by its process's session, as the
    /// stream program judges one made after the move.
    pub struct ListenersMap {
        sys: Arc<Sys>,
        fd: OwnedFd,
    }

    impl ListenersMap {
        pub fn new(sys: Arc<Sys>, maps: &HashMap<&'static str, OwnedFd>) -> std::io::Result<ListenersMap> {
            Ok(ListenersMap { sys, fd: dup(&maps["listeners"])? })
        }

        /// The records of the process `pid`'s listening Unix sockets taken
        /// away: their cookies from `sock_diag`, by the inodes its
        /// descriptors name. Gives how many went, or why none could.
        pub fn forget_held_by(&self, pid: u32) -> Result<usize, String> {
            let inodes = socket_inodes(pid);
            if inodes.is_empty() {
                return Ok(0);
            }
            let bounds = crate::outside::diag::dump_listening()?;
            let mut gone = 0;
            for cookie in crate::outside::diag::listening_cookies(&bounds, &inodes) {
                match self.sys.delete(self.fd.as_fd(), &cookie.to_le_bytes()) {
                    Ok(()) => gone += 1,
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
                    Err(e) => return Err(format!("its listener's record could not be taken away: {e}")),
                }
            }
            Ok(gone)
        }
    }

    /// The inodes of the sockets the process `pid` holds, as its
    /// descriptors' links name them, `socket:[INODE]`.
    fn socket_inodes(pid: u32) -> Vec<u32> {
        let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { return Vec::new() };
        dir.flatten()
            .filter_map(|e| std::fs::read_link(e.path()).ok())
            .filter_map(|l| l.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok())
            .collect()
    }

    /// The folders held for the paths closed to sessions (R-026),
    /// `places::closed_folders`: each in the place programs' folders map, for
    /// no inode in particular, as the start's survey keeps a socket's folders,
    /// and held open by an `O_PATH` descriptor, which raises no permission
    /// event, so that its inode is not freed while it is held and `gone` does
    /// not forget it. Brought to the paths as they are at each pass, so a
    /// folder made later at or above a closed path is held from then; one no
    /// longer there is let go, and its entry goes with its inode. Each named
    /// for the telling.
    pub struct ClosedHolds {
        sys: Arc<Sys>,
        folders: OwnedFd,
        closed: Vec<String>,
        held: BTreeMap<(u32, u64), OwnedFd>,
        /// What could not be held at the last pass, said when it changes.
        said: Vec<String>,
        /// How many folders the last pass wanted, and the paths of those it
        /// could not hold.
        wanted: usize,
        not_held: Vec<String>,
        pub known: Arc<Mutex<HashMap<(u32, u64), crate::outside::places::Known>>>,
    }

    impl ClosedHolds {
        pub fn new(sys: Arc<Sys>, maps: &HashMap<&'static str, OwnedFd>, closed: Vec<String>) -> std::io::Result<ClosedHolds> {
            Ok(ClosedHolds { sys, folders: dup(&maps["folders"])?, closed, held: BTreeMap::new(), said: Vec::new(), wanted: 0, not_held: Vec::new(), known: Arc::new(Mutex::new(HashMap::new())) })
        }

        /// How many folders the last pass wanted, and those it could not
        /// hold, for the start's line (`super::closed_held`).
        pub fn state(&self) -> (usize, &[String]) {
            (self.wanted, &self.not_held)
        }

        /// Each folder held as the paths are now. Gives what could not be,
        /// when that is not what the last pass gave.
        pub fn sync(&mut self) -> Vec<String> {
            use crate::outside::places;
            let table = crate::outside::ident::Table::read();
            let wanted = places::closed_folders(&self.closed, &|p| places::stat(&table, p));
            let mut errors = Vec::new();
            let mut held = BTreeMap::new();
            self.not_held.clear();
            self.wanted = wanted.len();
            for (key, k) in &wanted {
                let fd = match self.held.remove(key) {
                    Some(fd) => fd,
                    None => match open_folder(&k.path) {
                        // The folder named, still: the descriptor's own file.
                        Some(fd) if table.of_fd(&fd).is_some_and(|f| f.dir && (f.id.dev, f.id.ino) == *key) => fd,
                        _ => {
                            errors.push(format!("{} changed as it was held", crate::telling::visible(&k.path)));
                            self.not_held.push(crate::telling::visible(&k.path));
                            continue;
                        }
                    },
                };
                let map_key = tables::program_key(key.0, key.1);
                let put = match self.sys.contains(self.folders.as_fd(), &map_key, 8) {
                    Ok(true) => Ok(()),
                    Ok(false) => self.sys.update(self.folders.as_fd(), &map_key, &0u64.to_le_bytes()),
                    Err(e) => Err(e),
                };
                if let Err(e) = put {
                    // Not in the map, so not held, whatever the descriptor.
                    errors.push(format!("{}: {e}", crate::telling::visible(&k.path)));
                    self.not_held.push(crate::telling::visible(&k.path));
                    continue;
                }
                held.insert(*key, fd);
            }
            // Those no longer wanted are let go here.
            self.held = held;
            *self.known.lock().unwrap_or_else(PoisonError::into_inner) = wanted.into_iter().collect();
            if errors == self.said {
                return Vec::new();
            }
            self.said.clone_from(&errors);
            errors
        }
    }

    /// The paths of Guard's own places, by device and inode, as the last
    /// survey found them, for the telling.
    pub type GuardKnown = Arc<Mutex<HashMap<(u32, u64), Vec<u8>>>>;

    /// Guard's own files, folders and the folders above them (R-008), kept in
    /// the guard map for the programs that keep a session from renaming,
    /// removing or changing them, and each held open by an `O_PATH`
    /// descriptor, which raises no permission event, so that none of their
    /// inodes ends while it is held and its number is given to another. The
    /// map is the daemon's alone to write, but for an inode's end, which takes
    /// its entry away (`ggone`). Brought to the places as they are at each
    /// pass: one made since is judged from then, one gone is let go, its entry
    /// taken away before its descriptor is let go.
    pub struct GuardHolds {
        sys: Arc<Sys>,
        map: OwnedFd,
        decoys: Vec<Vec<u8>>,
        held: BTreeMap<(u32, u64), OwnedFd>,
        /// What could not be held at the last pass, said when it changes.
        said: Vec<String>,
        wanted: usize,
        not_held: Vec<String>,
        cut: usize,
        pub known: GuardKnown,
        /// Whether Guard's own places are in the map, which `--guard-files` or
        /// `--guard-signals` asks for.
        guard_on: bool,
        /// Whether the records of what happened are, `--trace-programs`, and
        /// the decoys a check names for them in place of the real ones.
        trace: Option<Vec<Vec<u8>>>,
    }

    impl GuardHolds {
        pub fn new(sys: Arc<Sys>, maps: &HashMap<&'static str, OwnedFd>, decoys: &[String]) -> std::io::Result<GuardHolds> {
            let decoys = decoys.iter().map(|d| d.clone().into_bytes()).collect();
            Ok(GuardHolds {
                sys,
                map: dup(&maps["gfiles"])?,
                decoys,
                held: BTreeMap::new(),
                said: Vec::new(),
                wanted: 0,
                not_held: Vec::new(),
                cut: 0,
                known: Arc::new(Mutex::new(HashMap::new())),
                guard_on: true,
                trace: None,
            })
        }

        /// Keep the map for what `--trace-programs` and the other two settings
        /// ask: Guard's own places only where `guard_on`; the records of what
        /// happened only where `trace` is some, the real ones where it is empty
        /// and else the decoys it names alone.
        pub fn with_trace(mut self, guard_on: bool, trace: Option<Vec<String>>) -> GuardHolds {
            self.guard_on = guard_on;
            self.trace = trace.map(|t| t.into_iter().map(String::into_bytes).collect());
            self
        }

        /// How many places the last pass wanted, those it could not hold, and
        /// how many more than the map holds it found.
        pub fn state(&self) -> (usize, &[String], usize) {
            (self.wanted, &self.not_held, self.cut)
        }

        /// Each place held as the files are now. Gives what could not be,
        /// and a survey cut short, when that is not what the last pass gave.
        pub fn sync(&mut self) -> Vec<String> {
            use crate::outside::places;
            let table = crate::outside::ident::Table::read();
            let files: Vec<Vec<u8>> = {
                use std::os::unix::ffi::OsStrExt;
                crate::selfprotect::guard_files(std::path::Path::new("/")).into_iter().map(|(_, p)| p.as_os_str().as_bytes().to_vec()).collect()
            };
            let folders: Vec<Vec<u8>> = policy::tamper::linux_folders().map(|f| f.as_bytes().to_vec()).collect();
            let mut survey = if self.guard_on { places::guard_survey(&files, &folders, &self.decoys, &|p| places::stat(&table, p)) } else { places::GuardSurvey::default() };
            // The records of what happened, beside Guard's own, never holding
            // an inode of Guard's and never held open.
            let traced = match &self.trace {
                Some(named) => {
                    let paths: Vec<Vec<u8>> = if named.is_empty() {
                        let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
                        policy::guardfs::trace_paths(&crate::config::homes_in_passwd(&passwd), crate::outside::progs::TRACE_MAX).into_iter().map(String::into_bytes).collect()
                    } else {
                        named.clone()
                    };
                    let taken = survey.places.iter().map(|p| (p.dev, p.ino)).collect();
                    places::trace_survey(&paths, &taken, &|p| places::stat(&table, p))
                }
                None => places::GuardSurvey::default(),
            };
            let mut errors = Vec::new();
            self.wanted = survey.places.len();
            self.cut = survey.cut;
            if survey.cut > 0 {
                errors.push(format!("{} places past the {} the map holds are not kept", survey.cut, crate::outside::progs::GUARD_MAX));
            }
            let (sys, map) = (&self.sys, self.map.as_fd());
            let made = places::guard_hold(
                &survey.places,
                std::mem::take(&mut self.held),
                &mut |p| open_place(&p.path).filter(|fd| table.of_fd(fd).is_some_and(|f| (f.id.dev, f.id.ino) == (p.dev, p.ino))),
                &mut |p| {
                    let map_key = tables::program_key(p.dev, p.ino);
                    match sys.lookup(map, &map_key, 4) {
                        Ok(have) if places::guard_current(have.as_deref(), p.bits) => Ok(()),
                        Ok(_) => sys.update(map, &map_key, &p.bits.to_le_bytes()),
                        Err(e) => Err(e),
                    }
                    .map_err(|e| e.to_string())
                },
                &|path| crate::telling::visible(path),
            );
            errors.extend(made.errors);
            self.not_held = made.not_held;
            let (held, left) = (made.held, made.left);
            // The records of what happened: each entry written where it is not
            // as wanted, none held.
            for p in &traced.places {
                let map_key = tables::program_key(p.dev, p.ino);
                let written = match self.sys.lookup(self.map.as_fd(), &map_key, 4) {
                    Ok(have) if places::guard_current(have.as_deref(), p.bits) => Ok(()),
                    Ok(_) => self.sys.update(self.map.as_fd(), &map_key, &p.bits.to_le_bytes()),
                    Err(e) => Err(e),
                };
                if let Err(e) = written {
                    errors.push(format!("{}: {e}", crate::telling::visible(&p.path)));
                }
            }
            if traced.cut > 0 {
                errors.push(format!("{} records of what happened past the {} the map holds are not kept", traced.cut, crate::outside::progs::TRACE_MAX));
            }
            survey.places.extend(traced.places);
            // What is no longer wanted: its entry first, then its descriptor.
            match self.sys.keys(self.map.as_fd(), 16, crate::outside::progs::GFILES_MAX + 64) {
                Ok(keys) => {
                    let keys: Vec<Vec<u8>> = keys.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
                    for k in places::guard_stale(&keys, &survey.places) {
                        if let Err(e) = self.sys.delete(self.map.as_fd(), &k) {
                            errors.push(format!("an entry no longer wanted could not be taken away: {e}"));
                        }
                    }
                }
                Err(e) => errors.push(format!("the guard map could not be read: {e}")),
            }
            self.held = held;
            drop(left);
            *self.known.lock().unwrap_or_else(PoisonError::into_inner) = survey.places.into_iter().map(|p| ((p.dev, p.ino), p.path)).collect();
            if errors == self.said {
                return Vec::new();
            }
            self.said.clone_from(&errors);
            errors
        }
    }

    /// A file or folder at `path`, opened `O_PATH`, its last name's link not
    /// followed.
    fn open_place(path: &[u8]) -> Option<OwnedFd> {
        use std::os::fd::FromRawFd;
        let c = std::ffi::CString::new(path).ok()?;
        // SAFETY: opens a path given as a C string; the descriptor is owned below.
        let raw = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        // SAFETY: the descriptor the kernel has just given.
        (raw >= 0).then(|| unsafe { OwnedFd::from_raw_fd(raw) })
    }

    /// The lineage map: how far the daemon's lineage is applied, and when it
    /// said so, written by the worker after each read of the connector, once
    /// that read's processes are moved and the window map written; withdrawn
    /// at the start ([`super::withdrawn`]), until the first read.
    pub struct LineageMap {
        sys: Arc<Sys>,
        fd: OwnedFd,
        applied: u64,
        /// Whether a write it refused has been said.
        said: bool,
    }

    impl LineageMap {
        pub fn new(sys: Arc<Sys>, maps: &HashMap<&'static str, OwnedFd>) -> std::io::Result<LineageMap> {
            Ok(LineageMap { sys, fd: dup(&maps["lineage"])?, applied: 0, said: false })
        }

        /// What it said last.
        pub fn applied(&self) -> u64 {
            self.applied
        }

        /// The word an earlier daemon left withdrawn, as at the start, until
        /// the next [`LineageMap::say`].
        pub fn off(&mut self) -> Option<String> {
            let mut stands = WRITING.lock().unwrap_or_else(PoisonError::into_inner);
            *stands = None;
            put_withdrawn(&self.sys, self.fd.as_fd()).err().map(|e| format!("the word an earlier guardd-linux left in the lineage map could not be withdrawn: {e}"))
        }

        /// Lineage applied to `applied`, said at `now`; a refusal said once.
        /// Nothing once the daemon is ending, its word withdrawn for good
        /// ([`withdraw`]), so the worker, which runs on until the exit, never
        /// says it again.
        pub fn say(&mut self, applied: u64, now: u64) -> Option<String> {
            let mut stands = WRITING.lock().unwrap_or_else(PoisonError::into_inner);
            if ENDED.load(std::sync::atomic::Ordering::Acquire) {
                return None;
            }
            let v = super::lineage_value(applied, now);
            match self.sys.update(self.fd.as_fd(), &0u32.to_le_bytes(), &v) {
                Ok(()) => {
                    self.applied = applied;
                    *stands = super::stands(applied, now);
                    None
                }
                Err(e) if !self.said => {
                    self.said = true;
                    Some(format!("the lineage map could not be written, so a process lineage has applied may be judged by stamps as one it has not: {e}"))
                }
                Err(_) => None,
            }
        }
    }

    /// The lineage map, for [`withdraw`], set once the programs run.
    static AT_END: std::sync::OnceLock<(Arc<Sys>, OwnedFd)> = std::sync::OnceLock::new();
    /// Whether the daemon is ending, its word withdrawn for good; and the
    /// lock each word is written under, so that none lands after the
    /// withdrawal: else the worker can say the word again in the moment before
    /// the exit.
    static ENDED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    /// Held while a word is written, with what the last said, if it stands.
    static WRITING: Mutex<Option<u64>> = Mutex::new(None);

    /// The last word said again at `now`, by a thread that is not the worker:
    /// the daemon is at work, so what the word does not cover is still judged
    /// a script's, however long the worker stands still. Nothing where none
    /// stands; and nothing while another thread is at a word, which says it
    /// itself, or is stuck there, which must not hold the caller. Whether the
    /// programs run.
    pub fn say_again(now: u64) -> bool {
        let Some((sys, fd)) = AT_END.get() else { return false };
        let Some(stands) = crate::watchdog::free(&WRITING) else { return true };
        if let Some(v) = super::word_again(*stands, ENDED.load(std::sync::atomic::Ordering::Acquire), now) {
            let _ = sys.update(fd.as_fd(), &0u32.to_le_bytes(), &v);
        }
        true
    }

    /// The lineage map's word at `fd` withdrawn ([`super::withdrawn`]).
    fn put_withdrawn(sys: &Sys, fd: std::os::fd::BorrowedFd<'_>) -> std::io::Result<()> {
        let key = 0u32.to_le_bytes();
        let now = sys.lookup(fd, &key, crate::outside::progs::LINEAGE_SIZE).ok().flatten();
        sys.update(fd, &key, &super::withdrawn(now.as_deref()))
    }

    /// Keep the lineage map in `maps` so that the daemon's end withdraws its
    /// word ([`withdraw`]).
    pub fn withdraw_at_end(sys: Arc<Sys>, maps: &HashMap<&'static str, OwnedFd>) -> std::io::Result<()> {
        let fd = dup(&maps["lineage"])?;
        let _ = AT_END.set((sys, fd));
        Ok(())
    }

    /// At the daemon's end, by a stop, a stall or a panic: the lineage
    /// map's word withdrawn, so the pinned programs, which outlive the
    /// daemon, judge no process outside every session by its stamp while it
    /// is gone. Else every process made after the last word, each command of
    /// an uninstall or a restart among them, would be judged a script's for
    /// [`LIVE_NS`] (`crate::outside::progs::LIVE_NS`), its removal of a
    /// socket made outside every session refused. Two system calls, nothing
    /// waited on.
    pub fn withdraw() {
        ENDED.store(true, std::sync::atomic::Ordering::Release);
        let Some((sys, fd)) = AT_END.get() else { return };
        // A word being written waited for, 100 ms at most, so that it lands
        // first; a thread that ended holding the lock is not waited for.
        let _writing = (0..100).find_map(|_| match WRITING.try_lock() {
            Ok(g) => Some(g),
            Err(std::sync::TryLockError::Poisoned(p)) => Some(p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => {
                std::thread::sleep(std::time::Duration::from_millis(1));
                None
            }
        });
        let _ = put_withdrawn(sys, fd.as_fd());
    }

    /// The word taken back by a daemon that goes on and can no longer say how
    /// far lineage is: no process judged by its stamp, in a session or out of
    /// one, since nothing would ever say that it is applied.
    pub fn give_up() {
        let Some((sys, fd)) = AT_END.get() else { return };
        let mut stands = WRITING.lock().unwrap_or_else(PoisonError::into_inner);
        *stands = None;
        let (applied, said) = super::WITHDRAWN;
        let _ = sys.update(fd.as_fd(), &0u32.to_le_bytes(), &super::lineage_value(applied, said));
    }

    /// [`withdraw`], or, before the programs run, [`withdraw_left`], so a
    /// stop during the start withdraws too.
    pub fn withdraw_any() {
        if AT_END.get().is_some() {
            withdraw();
        } else {
            ENDED.store(true, std::sync::atomic::Ordering::Release);
            let _ = withdraw_left();
        }
    }

    /// A word an earlier daemon left in the pinned lineage map, as one that
    /// was killed leaves it, withdrawn at the start before this daemon makes
    /// any file a stamp could judge it by, its own sockets among them; only
    /// where the pin is there. What could not be done, for the log.
    pub fn withdraw_left() -> Option<String> {
        let pin = crate::outside::load::pin("map", "lineage");
        if !std::path::Path::new(&pin).exists() {
            return None;
        }
        let blob = match std::fs::read("/sys/kernel/btf/vmlinux") {
            Ok(b) => b,
            Err(e) => return Some(format!("the kernel's BTF could not be read: {e}")),
        };
        let btf = match crate::outside::btf::Btf::parse(&blob) {
            Ok(b) => b,
            Err(e) => return Some(format!("the kernel's BTF could not be read: {e}")),
        };
        let sys = match Sys::new(&btf) {
            Ok(s) => s,
            Err(m) => return Some(format!("the kernel's BTF lacks {}", m.join(", "))),
        };
        let fd = match sys.get(&pin) {
            Ok(fd) => fd,
            Err(e) => return Some(format!("{pin} could not be opened: {e}")),
        };
        put_withdrawn(&sys, fd.as_fd()).err().map(|e| format!("{pin} could not be written: {e}"))
    }

    /// A folder at `path`, opened `O_PATH`, its last name's link not
    /// followed.
    fn open_folder(path: &[u8]) -> Option<OwnedFd> {
        use std::os::fd::FromRawFd;
        let c = std::ffi::CString::new(path).ok()?;
        // SAFETY: opens a path given as a C string; the descriptor is owned below.
        let raw = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        // SAFETY: the descriptor the kernel has just given.
        (raw >= 0).then(|| unsafe { OwnedFd::from_raw_fd(raw) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A full map brought to as many other entries has room for each, since
    /// what goes, goes first; and what the kernel would not take or give up
    /// is tried again at the next pass.
    #[test]
    fn a_full_map_is_brought_to_another_as_full() {
        use std::cell::RefCell;
        let map = |of: std::ops::Range<u32>, v: u8| of.map(|k| (k, v)).collect::<BTreeMap<u32, u8>>();
        let kernel = RefCell::new(map(0..8, 1));
        let stuck = RefCell::new(None::<u32>);
        let delete = |k: &u32| if *stuck.borrow() == Some(*k) { Err("held".to_owned()) } else { kernel.borrow_mut().remove(k).map(drop).ok_or("none".to_owned()) };
        let update = |k: &u32, v: &u8| {
            let mut m = kernel.borrow_mut();
            if m.len() >= 8 && !m.contains_key(k) { Err("full".to_owned()) } else { m.insert(*k, *v); Ok(()) }
        };
        let mut last = kernel.borrow().clone();
        assert_eq!(bring(&mut last, map(6..14, 2), delete, update), Vec::<String>::new());
        assert_eq!((&*kernel.borrow(), &last), (&map(6..14, 2), &map(6..14, 2)));
        *stuck.borrow_mut() = Some(13);
        assert_eq!(bring(&mut last, map(5..13, 2), delete, update), ["held", "full"]);
        assert_eq!(*kernel.borrow(), last);
        *stuck.borrow_mut() = None;
        assert_eq!(bring(&mut last, map(5..13, 2), delete, update), Vec::<String>::new());
        assert_eq!((&*kernel.borrow(), &last), (&map(5..13, 2), &map(5..13, 2)));
    }

    /// The scan of every process's descriptors, which a desktop's listeners
    /// make the keeper's every pass, is reused for [`HOLDERS_EVERY`] and made
    /// again at once where the listening sockets are not the ones it saw.
    #[test]
    fn the_scan_of_descriptors_is_made_again_after_a_time_or_a_changed_set_of_listeners_and_not_otherwise() {
        use std::collections::BTreeSet;
        use std::time::{Duration, Instant};
        let t0 = Instant::now();
        let a: BTreeSet<u32> = [1, 2].into();
        assert!(scan_due(None, t0, &a), "none made yet");
        assert!(!scan_due(Some((t0, &a)), t0 + Duration::from_secs(5), &a), "the same listeners, soon: the scan is reused");
        assert!(!scan_due(Some((t0, &a)), t0 + HOLDERS_EVERY - Duration::from_millis(1), &a), "up to its time");
        assert!(scan_due(Some((t0, &a)), t0 + HOLDERS_EVERY, &a), "after it");
        let b: BTreeSet<u32> = [1, 2, 3].into();
        assert!(scan_due(Some((t0, &a)), t0 + Duration::from_secs(1), &b), "a new listener: at once");
        let c: BTreeSet<u32> = [1].into();
        assert!(scan_due(Some((t0, &a)), t0 + Duration::from_secs(1), &c), "a listener gone: at once too");
        assert!(HOLDERS_EVERY > Duration::from_secs(5), "longer than the tables' own pass, which is the point");
        // The keeper asks before it scans, and scans in no other place.
        let keep = include_str!("keep.rs").split("#[cfg(test)]").next().unwrap_or("");
        assert_eq!(keep.matches("places::holders(").count(), 1, "one scan");
        assert!(keep.contains("if super::scan_due(self.scan.as_ref().map(|(t, s, _)| (*t, s)), now, &socks) {\n                    let h = crate::outside::places::holders("), "and only when it is due");
    }
    use std::collections::BTreeSet;

    /// The folders are said held only when every one wanted is, and only where
    /// the programs refuse.
    #[test]
    fn the_closed_paths_folders_are_said_held_only_when_all_are() {
        assert_eq!(closed_held(4, &[], false), Ok(4));
        let some = closed_held(4, &["/home/runner/r".to_owned()], false).unwrap_err();
        assert!(some.contains("1 of 4") && some.contains("/home/runner/r"), "{some}");
        assert!(closed_held(0, &[], false).unwrap_err().contains("none"), "nothing held is no hold");
        assert!(closed_held(4, &[], true).unwrap_err().contains("observe mode"), "observe mode refuses nothing");
    }

    /// The word said again under a worker that stands still is as fresh as
    /// the moment, and says lineage is applied no further; a word withdrawn,
    /// or the daemon's end, leaves none to say.
    #[test]
    fn the_word_said_again_is_fresh_and_claims_no_more() {
        let (applied, said) = (5, 10);
        let now = said + 3 * crate::outside::progs::LIVE_NS;
        assert_eq!(word_again(stands(applied, said), false, now), Some(lineage_value(applied, now)));
        assert_eq!(word_again(stands(applied, said), true, now), None);
        assert_eq!(word_again(stands(WITHDRAWN.0, WITHDRAWN.1), false, now), None);
    }

    /// The word withdrawn is said by nobody and keeps how far lineage was,
    /// again and again; one given up stays so; and where the map could not be
    /// read, no process is judged by it. The daemon that ends or starts
    /// withdraws it so, and one that goes on without the map gives it up.
    #[test]
    fn a_word_withdrawn_keeps_how_far_lineage_was() {
        let once = withdrawn(Some(&lineage_value(5, 10)));
        assert_eq!((once, withdrawn(Some(&once))), (lineage_value(5, 0), lineage_value(5, 0)));
        let none = lineage_value(WITHDRAWN.0, WITHDRAWN.1);
        assert_eq!((withdrawn(Some(&none)), withdrawn(None), withdrawn(Some(&[1; 7]))), (none, none, none));
        let keep = include_str!("keep.rs").split("#[cfg(test)]").next().unwrap_or("");
        let of = |name: &str| keep.split(&format!("pub fn {name}(")).nth(1).and_then(|r| r.split("\n    }\n").next()).unwrap_or_else(|| panic!("{name}"));
        for name in ["withdraw", "withdraw_left", "off"] {
            assert!(of(name).contains("put_withdrawn("), "{name}");
        }
        assert!(of("give_up").contains("= super::WITHDRAWN;") && of("give_up").contains("*stands = None;"));
        let daemon = include_str!("../daemon.rs");
        assert!(daemon.contains("give_up();\n                counters.outside_stopped.add(::control::protocol::OUTSIDE_STOPPED_LINEAGE);"));
    }

    /// Lineage is applied to the start of a read that found the queue empty,
    /// or the last event's own time if more may wait, or the time of a read
    /// again from `/proc`; never earlier than before.
    #[test]
    fn lineage_is_applied_to_what_the_read_proves() {
        assert_eq!(applied_to(0, 1_000, 900, false, None), 1_000, "read to its end: everything queued before the read began");
        assert_eq!(applied_to(0, 1_000, 1_200, false, None), 1_200, "an event read whose time is after the read began");
        assert_eq!(applied_to(0, 1_000, 900, true, None), 900, "more waiting: the last event read alone");
        assert_eq!(applied_to(0, 1_000, 900, true, Some(1_100)), 1_100, "events dropped: read again from /proc at 1,100");
        assert_eq!(applied_to(1_500, 1_000, 900, true, None), 1_500, "never earlier than said");
    }

    /// R-022's homes, each by its identity: one the mount table read at the
    /// pass's start does not cover is looked up again with the table read
    /// afresh; a folder that gives none either way is named, so it is said,
    /// and a path that is no folder is no home.
    #[test]
    fn a_home_whose_identity_cannot_be_read_is_named() {
        let homes: Vec<String> = ["/home/a", "/home/new", "/home/gone", "/home/b", "/nonexistent"].map(str::to_owned).to_vec();
        let first = |h: &str| ["/home/a", "/home/b"].contains(&h).then_some(h.len());
        let again = |h: &str| (h == "/home/new").then_some(99);
        let is_dir = |h: &str| h != "/nonexistent";
        let (keys, dropped, unread) = home_keys(&homes, 8, first, again, is_dir);
        assert_eq!(keys, BTreeSet::from([7, 99]), "a, b and the one mounted since");
        assert_eq!((dropped, unread), (0, vec!["/home/gone".to_owned()]), "the folder with no identity named, the missing path not");
        let (keys, dropped, _) = home_keys(&homes, 1, first, again, is_dir);
        assert_eq!((keys.len(), dropped), (1, 2), "past the map's room: counted");
        let never = |_: &str| -> Option<usize> { panic!("the table read again for a home found") };
        assert_eq!(home_keys(&homes[..1], 8, first, never, is_dir).0, BTreeSet::from([7]));
    }

    #[test]
    fn a_map_is_brought_to_what_is_wanted_by_its_difference() {
        let last: BTreeMap<u32, u32> = [(1, 10), (2, 20), (3, 30)].into_iter().collect();
        let now: BTreeMap<u32, u32> = [(2, 20), (3, 31), (4, 40)].into_iter().collect();
        let (add, remove) = diff(&last, &now);
        assert_eq!(add, [(3, 31), (4, 40)], "changed and new");
        assert_eq!(remove, [1]);
        assert_eq!(diff(&now, &now), (Vec::new(), Vec::new()));
    }

    /// A program's key put before is taken away once its file is no longer
    /// at its path and no running process runs it, so an old file's inode
    /// number given to another file is never judged a multiplexer.
    #[test]
    fn an_old_programs_key_goes_once_nothing_runs_it() {
        let put: BTreeSet<u32> = [1, 2, 3].into();
        let at_paths: BTreeSet<u32> = [1].into();
        let running: BTreeSet<u32> = [2].into();
        assert_eq!(stale(&put, &at_paths, &running), vec![3], "2 still runs an upgraded server; 3 nothing runs");
        assert!(stale(&put, &put, &BTreeSet::new()).is_empty());
    }

    /// What the map holds after a pass is only what the kernel took: an
    /// entry whose update failed keeps its old value, or none, and one whose
    /// removal failed stays, so the next pass tries each again.
    #[test]
    fn a_failed_update_is_tried_again_at_the_next_pass() {
        let last: BTreeMap<u32, u32> = [(1, 10), (2, 20), (3, 30)].into_iter().collect();
        let now: BTreeMap<u32, u32> = [(2, 21), (3, 30), (4, 40)].into_iter().collect();
        let kept = held(&last, &now, &[2, 4], &[1]);
        assert_eq!(kept, [(1, 10), (2, 20), (3, 30)].into_iter().collect(), "2 kept at 20, 4 not there, 1 still there");
        let (add, remove) = diff(&kept, &now);
        assert_eq!((add, remove), (vec![(2, 21), (4, 40)], vec![1]), "each tried again");
        assert_eq!(held(&last, &now, &[], &[]), now);
    }

    #[test]
    fn the_root_groups_ids_are_read_from_etc_group() {
        let g = "root:x:0:\ndocker:x:999:dev\nlxd:x:134:\n# odd\nlibvirt:x:notanumber:\nincus-admin:x:990:\n";
        assert_eq!(group_ids(g, &["docker", "lxd", "incus", "libvirt", "disk"]), [999, 134]);
    }

    #[test]
    fn the_accounts_are_the_developers_and_those_with_a_runtime_folder() {
        let p = "root:x:0:0:root:/root:/bin/bash\nadmin:x:1000:1000::/home/admin:/bin/bash\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\ngdev:x:1001:1001::/home/gdev:/bin/bash\nsyslog:x:104:110::/home/syslog:/usr/sbin/nologin\n";
        assert_eq!(accounts(p, &["1000".into(), "120".into(), "x".into()]), [120, 1000, 1001]);
    }

    /// What the start says of Guard's own places held: how many, or why not
    /// all, with each one that could not be held and how many more than the
    /// map holds a survey left out.
    #[test]
    fn the_start_says_how_many_of_guards_own_places_are_held_or_why_not_all() {
        assert_eq!(guard_held(41, &[], 0), Ok(41));
        assert!(guard_held(0, &[], 0).expect_err("none").contains("none of Guard's own files could be found"));
        let e = guard_held(41, &["/etc/guard-linux".to_owned(), "/opt/guard".to_owned()], 0).expect_err("two");
        assert_eq!(e, "2 of 41 could not be held: /etc/guard-linux, /opt/guard");
        let e = guard_held(1024, &[], 36).expect_err("cut");
        assert!(e.contains("0 of 1024 could not be held") && e.contains("36 more than the map holds were left out"), "{e}");
        assert!(guard_held(5, &["x".to_owned()], 3).expect_err("both").contains("1 of 5") );
    }
}
