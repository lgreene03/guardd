//! R-045 in the daemon: the setting it runs under, and how many tells each
//! session has had. The decision is `policy::disguise`'s; this holds what a
//! decision made one at a time cannot, a cap on the records one session may
//! make, so that a build that makes a thousand hidden folders in `/tmp` fills
//! no log. The worker's two paths ask it, the permission events' and the
//! notifications', both on the one worker thread.

use std::io::Read;
use std::sync::{Mutex, OnceLock, PoisonError, RwLock};

pub use policy::disguise::Told;
use policy::disguise::{BuildIds, MAX_HEAD, MAX_TOLD, Setting};

struct State {
    setting: Setting,
    told: Mutex<Told>,
}

static STATE: OnceLock<State> = OnceLock::new();

/// Sets the rule for this run, once. Until it is set the rule is off.
pub fn start(setting: Setting) {
    let _ = STATE.set(State { setting, told: Mutex::new(Told::default()) });
}

/// How the rule is set in this run.
pub fn setting() -> Setting {
    STATE.get().map_or(Setting::Off, |s| s.setting)
}

/// `f` on the counts of this run, if it was started.
pub fn with<R>(f: impl FnOnce(&mut Told) -> R) -> Option<R> {
    let s = STATE.get()?;
    Some(f(&mut s.told.lock().unwrap_or_else(PoisonError::into_inner)))
}

/// R-045 for an open from a session that nothing else decided
/// (`decide::after_open`), under this run's setting and counts.
pub fn open(decided: policy::Decision, tag: &model::AgentTag, path: Option<&[u8]>, access: impl FnOnce() -> crate::opener::Access) -> Option<crate::decide::Disguised> {
    with(|told| crate::decide::after_open(decided, tag, path, access, setting(), told)).flatten()
}

/// The session is told of what [`open`] gave (`decide::told_open`).
pub fn told_open(d: &crate::decide::Disguised, path: &[u8]) -> bool {
    with(|told| crate::decide::told_open(d, path, told)).unwrap_or(false)
}

/// R-045 for a note (`decide::disguise_note`), under this run's setting and
/// counts.
pub fn note(
    path: &[u8],
    moved: bool,
    writer: impl FnOnce() -> crate::procs::Writer,
    object: impl FnOnce() -> crate::notes::Object,
) -> crate::decide::NoteTell {
    with(|told| crate::decide::disguise_note(path, moved, writer, object, setting(), told)).unwrap_or(crate::decide::NoteTell::No)
}

/// What the shared temporary folders' file systems are marked for: program
/// runs alone, which wait once for each program started and not for each
/// open, whatever the mount's flags.
pub const MARK: u64 = crate::fanotify::FAN_OPEN_EXEC_PERM;

/// The folders to mark for program runs under `setting`: each shared
/// temporary folder, or the nearest folder above it that exists, so that a
/// file system made there later is covered by its parent's; each once, and
/// none while the rule is off.
pub fn marks(setting: Setting, exists: impl Fn(&str) -> bool) -> Vec<String> {
    if !setting.on() {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    for folder in policy::disguise::TEMP_FOLDERS {
        let near = crate::selfprotect::nearest_existing(folder, &exists);
        if !out.contains(&near) {
            out.push(near);
        }
    }
    out
}

/// The system programs whose build identifiers are read at start and on a
/// reload, by the name they are run as: what an intruder fetches, packs or
/// reads a machine with, and the tools a build runs. A program is looked for
/// in [`SURVEY_FOLDERS`] in order, and the first found is read.
pub const SURVEY: [&str; 40] = [
    "awk", "base64", "bash", "bzip2", "cat", "cp", "curl", "dash", "dig", "find", "gcc", "git", "grep", "gzip", "id", "ls", "make", "nc", "ncat", "node", "nslookup", "openssl", "perl",
    "ps", "python3", "rsync", "ruby", "scp", "sed", "sftp", "socat", "ssh", "tar", "uname", "unzip", "wget", "whoami", "xxd", "xz", "zip",
];

/// Where those programs are, in the order they are looked for.
pub const SURVEY_FOLDERS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

/// Other names a program of the survey is run under where a package gives it
/// more: a virtual environment's copy of Python is called `python`.
const ALSO: [(&str, &[&str]); 3] = [("awk", &["gawk", "mawk"]), ("gcc", &["cc"]), ("python3", &["python"])];

/// The names and the first bytes of each survey program that `resolve` finds
/// and `read` reads, by every name it has: the one it is run as, the one its
/// file has once links are followed, and those [`ALSO`] gives.
pub fn survey(resolve: impl Fn(&str) -> Option<String>, read: impl Fn(&str) -> Option<Vec<u8>>) -> Vec<(Vec<String>, Vec<u8>)> {
    let mut out = Vec::new();
    for name in SURVEY {
        for folder in SURVEY_FOLDERS {
            let Some(real) = resolve(&format!("{folder}/{name}")) else { continue };
            let Some(head) = read(&real) else { continue };
            let mut names = vec![name.to_owned()];
            let file = real.rsplit('/').next().unwrap_or_default();
            if !file.is_empty() && file != name {
                names.push(file.to_owned());
            }
            for (_, extra) in ALSO.iter().filter(|(of, _)| *of == name) {
                names.extend(extra.iter().map(|e| (*e).to_owned()));
            }
            out.push((names, head));
            break;
        }
    }
    out
}

/// The file systems whose files a read of their start could wait on: a
/// network's, a user-space one's. From `linux/magic.h`, written from memory
/// and not checked against it here: unverified.
const WAITING_FILE_SYSTEMS: [u64; 10] = [
    0x6969,      // NFS
    0x517B,      // SMB
    0xFF53_4D42, // CIFS
    0xFE53_4D42, // SMB2
    0x6573_5546, // FUSE
    0x7375_7245, // Coda
    0x5346_414F, // AFS
    0x0102_1997, // 9P
    0x00C3_6400, // Ceph
    0x0BD0_0BD0, // Lustre
];

/// The first bytes of a file a program is run from, for a copy's build
/// identifier and a packer's marker: one read of at most
/// [`MAX_HEAD`] bytes from its start, and only of a regular file on a file
/// system a read of does not wait on. A file that cannot be read, is no
/// regular file, or is on such a file system gives none, so no tell: a tell
/// on doubt would flood the log, and no wait on a share holds the worker.
pub fn head_with(regular: bool, file_system: Option<u64>, read: impl FnOnce(&mut [u8]) -> std::io::Result<usize>) -> Vec<u8> {
    if !regular || file_system.is_none_or(|t| WAITING_FILE_SYSTEMS.contains(&t)) {
        return Vec::new();
    }
    let mut buf = vec![0u8; MAX_HEAD];
    match read(&mut buf) {
        Ok(n) => {
            buf.truncate(n.min(MAX_HEAD));
            buf
        }
        Err(_) => Vec::new(),
    }
}

/// The head of the file an exec event's descriptor holds, by one read from
/// its start ([`head_with`]).
#[cfg(target_os = "linux")]
pub fn head_at(fd: i32) -> Vec<u8> {
    use std::os::fd::FromRawFd;
    use std::os::unix::fs::FileExt;
    // SAFETY: an event's descriptor, which the caller holds open; the File is
    // forgotten, never closed here.
    let file = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });
    let regular = file.metadata().is_ok_and(|m| m.is_file());
    // SAFETY: fstatfs into a zeroed struct this function owns.
    let file_system = unsafe {
        let mut st: libc::statfs = std::mem::zeroed();
        (libc::fstatfs(fd, &mut st) == 0).then_some(st.f_type as u64)
    };
    head_with(regular, file_system, |buf| file.read_at(buf, 0))
}

/// The start of the file at `path`, if it is a regular file.
fn read_start(path: &str) -> Option<Vec<u8>> {
    let f = std::fs::File::open(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.take(MAX_HEAD as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

static IDS: RwLock<BuildIds> = RwLock::new(BuildIds::EMPTY);

/// The identifiers of the survey's programs, read now and kept for the runs
/// decided after; said once with how many were read. Nothing is read while
/// the rule is off.
pub fn read_ids(log: &crate::logging::Log) {
    if !setting().on() {
        return;
    }
    let heads = survey(|p| std::fs::canonicalize(p).ok().map(|p| p.to_string_lossy().into_owned()), read_start);
    let ids = BuildIds::from_heads(&heads);
    log.info(format!(
        "read the build identifiers of {} of the {} system programs named, to tell a copy of one under another name ({})",
        ids.len(),
        SURVEY.len(),
        policy::disguise::RULE
    ));
    *IDS.write().unwrap_or_else(PoisonError::into_inner) = ids;
}

/// R-045 for a program a session runs that nothing else decided
/// (`decide::disguise_exec`), under this run's setting, counts and
/// identifiers.
pub fn exec(decided: policy::Decision, tag: &model::AgentTag, path: &[u8], head: impl FnOnce() -> Vec<u8>) -> Option<crate::decide::Disguised> {
    let ids = IDS.read().unwrap_or_else(PoisonError::into_inner);
    with(|told| crate::decide::disguise_exec(decided, tag, path, head, &ids, setting(), told)).flatten()
}

/// The counts the stats line gives: records made, tells past a session's
/// cap, and tells of an unknown writer.
pub fn counts() -> (u64, u64, u64) {
    with(|t| (t.made, t.over, t.unknown)).unwrap_or_default()
}

/// What the stats line says of the rule; nothing where it is off.
pub fn stats_words() -> String {
    let (made, over, unknown) = counts();
    format!("disguise_told={made} disguise_over_cap={over} disguise_unknown_writer={unknown}")
}

/// The line said once, when a session has had its last record.
pub fn capped_line(session: &str) -> String {
    format!(
        "R-045: session {session} has had {MAX_TOLD} tells of a disguised name or program; it is told no more, and the rest are counted in the stats line"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shared_folders_are_marked_for_program_runs_alone_and_only_while_the_rule_is_on() {
        let everywhere = |_: &str| true;
        assert_eq!(marks(Setting::Told, everywhere), ["/dev/shm", "/tmp", "/var/tmp"]);
        assert!(marks(Setting::Off, everywhere).is_empty());
        // A folder not made yet is covered by the nearest above it, once.
        let only_var = |p: &str| matches!(p, "/" | "/var" | "/dev" | "/tmp" | "/dev/shm");
        assert_eq!(marks(Setting::Told, only_var), ["/dev/shm", "/tmp", "/var"]);
        let nothing = |p: &str| p == "/";
        assert_eq!(marks(Setting::Told, nothing), ["/"]);
        assert_eq!(MARK, crate::fanotify::FAN_OPEN_EXEC_PERM);
        assert_eq!(MARK & crate::fanotify::FAN_OPEN_PERM, 0, "program runs alone: no open of a file there waits");
    }

    /// What the tells say of what sessions did in two of the Ubuntu VM's
    /// recorded runs: how many of the records of a session's runs and names a
    /// tell by name and place would have made, and which. Those runs are
    /// checks' stand-ins, never a developer's day, and a record holds no
    /// file's first bytes, so a copy and a packed program cannot be measured:
    /// this bounds what names and places tell, nothing more.
    #[test]
    fn the_recorded_linux_runs_tell_few_names_and_places() {
        use std::collections::BTreeMap;
        let logs = [include_str!("../../../testdata/recorded/linux/busproxy.jsonl"), include_str!("../../../testdata/recorded/linux/mailcap.jsonl")];
        let (mut runs, mut names, mut told) = (0u32, 0u32, BTreeMap::<String, u32>::new());
        for line in logs.iter().flat_map(|l| l.lines()) {
            let v: serde_json::Value = serde_json::from_str(line).expect("a record");
            if v["agent"].is_null() {
                continue;
            }
            let (Some(event), Some(path)) = (v["event"].as_str(), v["target"]["path"].as_str()) else { continue };
            let tell = match event {
                "auth_exec" | "notify_exec" => {
                    runs += 1;
                    policy::disguise::exec_tell(path.as_bytes(), &[], &policy::disguise::BuildIds::EMPTY)
                }
                "auth_open" | "auth_create" | "auth_rename" | "auth_link" => {
                    names += 1;
                    policy::disguise::name_tell(path.as_bytes())
                }
                _ => None,
            };
            if let Some(t) = tell {
                *told.entry(format!("{} {event} {}", t.name(), crate::telling::visible(path.as_bytes()))).or_default() += 1;
            }
        }
        assert_eq!((runs, names), (23, 2), "the sessions' records in the two logs");
        assert!(told.is_empty(), "{told:?}");
    }

    #[test]
    fn the_survey_names_forty_programs_once_each_and_its_extra_names_belong_to_them() {
        assert_eq!(SURVEY.len(), 40);
        let mut sorted = SURVEY.to_vec();
        sorted.sort_unstable();
        assert_eq!(sorted, SURVEY, "kept in order");
        sorted.dedup();
        assert_eq!(sorted.len(), SURVEY.len(), "no name twice");
        assert!(SURVEY.iter().all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric())));
        assert!(ALSO.iter().all(|(of, extra)| SURVEY.contains(of) && !extra.is_empty() && extra.iter().all(|e| !SURVEY.contains(e))));
        for want in ["curl", "wget", "nc", "ncat", "socat", "ssh", "scp", "python3", "perl", "ruby", "bash", "tar", "gzip", "base64", "openssl", "xxd", "gcc", "make", "git", "ls", "cp", "cat", "find", "grep", "sed", "awk"] {
            assert!(SURVEY.contains(&want), "{want}");
        }
        assert_eq!(SURVEY_FOLDERS, ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]);
    }

    #[test]
    fn the_survey_gives_each_program_every_name_it_has_and_skips_what_is_not_there() {
        let resolve = |p: &str| match p {
            "/usr/bin/curl" | "/bin/curl" => Some("/usr/bin/curl".to_owned()),
            "/usr/bin/python3" => Some("/usr/bin/python3.12".to_owned()),
            "/bin/ls" => Some("/usr/bin/ls".to_owned()),
            "/usr/bin/awk" => Some("/etc/alternatives/awk".to_owned()),
            "/usr/bin/git" => Some("/usr/bin/git".to_owned()),
            "/usr/sbin/id" => Some("/usr/bin/coreutils".to_owned()),
            _ => None,
        };
        let read = |p: &str| (p != "/usr/bin/git").then(|| p.as_bytes().to_vec());
        let got = survey(resolve, read);
        let names: Vec<(&str, Vec<&str>)> = got.iter().map(|(n, _)| (n[0].as_str(), n.iter().skip(1).map(String::as_str).collect())).collect();
        assert_eq!(
            names,
            [("awk", vec!["gawk", "mawk"]), ("curl", vec![]), ("id", vec!["coreutils"]), ("ls", vec![]), ("python3", vec!["python3.12", "python"])],
            "git is there but unreadable, the rest are not there"
        );
        let heads: Vec<&[u8]> = got.iter().map(|(_, h)| h.as_slice()).collect();
        assert_eq!(heads[1], b"/usr/bin/curl");
        assert_eq!(heads[3], b"/usr/bin/ls", "the file found by following the link is read, by its own path");
    }

    #[test]
    fn a_head_is_one_read_of_a_regular_file_on_a_local_file_system_and_nothing_else() {
        let calls = std::cell::Cell::new(0);
        let read = |buf: &mut [u8]| {
            calls.set(calls.get() + 1);
            buf[..3].copy_from_slice(b"abc");
            Ok(3)
        };
        assert_eq!(head_with(true, Some(0xEF53), read), b"abc");
        assert_eq!(calls.get(), 1);
        let none = |_: &mut [u8]| -> std::io::Result<usize> { panic!("a read that must not be made") };
        assert!(head_with(false, Some(0xEF53), none).is_empty(), "not a regular file");
        assert!(head_with(true, None, none).is_empty(), "no file system known");
        for t in WAITING_FILE_SYSTEMS {
            assert!(head_with(true, Some(t), none).is_empty(), "{t:#x}");
        }
        assert!(head_with(true, Some(0xEF53), |_| Err(std::io::Error::other("no"))).is_empty(), "an unreadable file");
        assert_eq!(head_with(true, Some(0xEF53), |buf| Ok(buf.len() + 10)).len(), MAX_HEAD, "no more than the bound, whatever a read claims");
        assert_eq!(head_with(true, Some(0xEF53), |buf| Ok(buf.len())).len(), MAX_HEAD);
        assert_eq!(WAITING_FILE_SYSTEMS.len(), 10);
    }

    #[test]
    fn the_start_of_a_file_is_read_to_the_bound_and_a_folder_is_none() {
        let dir = std::env::temp_dir().join(format!("guard-disguise-head-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let big = dir.join("big");
        std::fs::write(&big, vec![7u8; 3 * MAX_HEAD]).unwrap();
        assert_eq!(read_start(big.to_str().unwrap()).map(|h| h.len()), Some(MAX_HEAD));
        let small = dir.join("small");
        std::fs::write(&small, b"x").unwrap();
        assert_eq!(read_start(small.to_str().unwrap()), Some(b"x".to_vec()));
        assert_eq!(read_start(dir.to_str().unwrap()), None);
        assert_eq!(read_start(dir.join("none").to_str().unwrap()), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_rule_is_off_until_it_is_started_and_its_counts_are_read_whole() {
        assert_eq!(setting(), Setting::Off);
        assert_eq!(counts(), (0, 0, 0));
        assert_eq!(stats_words(), "disguise_told=0 disguise_over_cap=0 disguise_unknown_writer=0");
        assert!(capped_line("7.1").contains("session 7.1") && capped_line("7.1").contains("50 tells"));
    }
}
