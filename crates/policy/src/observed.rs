//! What the decision log records of a session beyond the homes, at log level
//! `all`: a file it opens in a system place listed here, and a file it
//! creates in a place listed here, on Linux and, in [`mac`], on a Mac. Every ordinary program opens hundreds of
//! files under `/usr` and `/etc` as it starts, so an open outside the homes
//! is recorded only for a short table of the files and folders that tell a
//! machine apart, never for the files every library reads.
//!
//! The analyser holds copies of these lists, since it has no run-time
//! dependency on this crate. The functions take bytes, since a path from the
//! kernel need not be text, look at no more than [`MAX_PATH`] of them,
//! allocate nothing and never normalise: a name matches as the kernel gave it
//! or not at all.

/// The most bytes of a path looked at, the kernel's longest name. A longer
/// one matches nothing.
pub const MAX_PATH: usize = 4096;

/// System files whose open is recorded, by whole name, sorted. Those under
/// `/var/log/` and `/etc/network/` are also under a folder below: they are
/// listed so that the analyser can name what each tells.
pub const FILES: &[&str] = &[
    // The Debian release number.
    "/etc/debian_version",
    // The keyboard layout, which tells the language in use.
    "/etc/default/keyboard",
    // The system language and locale.
    "/etc/default/locale",
    // The file systems the machine mounts, which tells its storage.
    "/etc/fstab",
    // The distribution's name, as shown before a login.
    "/etc/issue",
    // The locales the system builds.
    "/etc/locale.gen",
    // The defaults for password ageing and length.
    "/etc/login.defs",
    // The distribution's name and release.
    "/etc/lsb-release",
    // The machine's identifier.
    "/etc/machine-id",
    // Debian's static network settings.
    "/etc/network/interfaces",
    // Debian's rules for a new password.
    "/etc/pam.d/common-password",
    // The release of the Red Hat family of distributions.
    "/etc/redhat-release",
    // How many failed logins lock an account.
    "/etc/security/faillock.conf",
    // The strength a new password must have.
    "/etc/security/pwquality.conf",
    // Whether SELinux is on and enforcing.
    "/etc/selinux/config",
    // The time zone, which tells where the machine is.
    "/etc/timezone",
    // The packages Debian's tools know of.
    "/var/lib/dpkg/available",
    // The packages installed on a Debian machine.
    "/var/lib/dpkg/status",
    // The failed logins.
    "/var/log/btmp",
    // The last login of each account.
    "/var/log/lastlog",
    // The past logins.
    "/var/log/wtmp",
];

/// System folders whose files' open is recorded, each a prefix ending in `/`,
/// sorted, none below another. A file in one is a file below it: the folder
/// alone is no file in it. The web roots are where a created file is
/// recorded too.
pub const FOLDERS: &[&str] = &[
    // The network connections and their settings, Wi-Fi among them.
    "/etc/NetworkManager/",
    // The AppArmor profiles, which tell what protects the machine.
    "/etc/apparmor.d/",
    // The audit system's rules.
    "/etc/audit/",
    // The rules of Falco, a security monitor.
    "/etc/falco/",
    // The network settings on Ubuntu.
    "/etc/netplan/",
    // The network settings on Debian.
    "/etc/network/",
    // The Wi-Fi settings.
    "/etc/wpa_supplicant/",
    // What a web server serves.
    "/srv/http/",
    "/srv/www/",
    "/usr/lib/cgi-bin/",
    "/usr/local/apache2/htdocs/",
    "/usr/share/nginx/html/",
    // The database of the packages RPM installed.
    "/var/lib/rpm/",
    // The system's logs.
    "/var/log/",
    // What a web server serves.
    "/var/www/",
];

/// Where a copy of what a session read is put to be taken away, whose
/// creates are recorded: folders anyone may write and are cleared from time
/// to time, and where a volume is mounted. Each ends in `/`, sorted, none
/// below another.
pub const STASH: &[&str] = &[
    // Memory, so nothing of it is kept; recorded for the day it is marked.
    "/dev/shm/",
    // Where a volume is mounted for the person at the desk.
    "/media/",
    // Where a volume is mounted by hand.
    "/mnt/",
    // Where a desktop mounts a volume for an account.
    "/run/media/",
    // A folder anyone may write, cleared at boot or in days.
    "/tmp/",
    // A folder anyone may write, kept across a boot.
    "/var/tmp/",
];

/// Folders a build tool or a package manager makes and clears as a matter of
/// course, by whole name, sorted: a create inside one is not recorded. They
/// are the analyser's own list.
pub const BUILD_FOLDERS: &[&str] = &[
    ".build",
    ".cache",
    ".git",
    ".gradle",
    ".mypy_cache",
    ".next",
    ".nuxt",
    ".pytest_cache",
    ".tox",
    ".turbo",
    ".venv",
    "DerivedData",
    "Pods",
    "__pycache__",
    "build",
    "coverage",
    "dist",
    "node_modules",
    "out",
    "target",
    "temp",
    "tmp",
    "venv",
];

/// The part of `path` below the folder of `folders` it is in, if it is in one
/// and something is below it. The folders are sorted and none is below
/// another, so the only one that can be a prefix is the last that sorts at
/// or before `path`.
fn below<'a>(folders: &[&str], path: &'a [u8]) -> Option<&'a [u8]> {
    let at = folders.partition_point(|f| f.as_bytes() <= path);
    let folder = folders.get(at.checked_sub(1)?)?;
    path.strip_prefix(folder.as_bytes()).filter(|rest| !rest.is_empty())
}

/// The part of `path` below a home folder's own name: below `/home/NAME/`,
/// or below root's `/root/`, with something below it.
fn below_a_home(path: &[u8]) -> Option<&[u8]> {
    if let Some(rest) = path.strip_prefix(b"/root/") {
        return Some(rest).filter(|rest| !rest.is_empty());
    }
    let rest = path.strip_prefix(b"/home/")?;
    let at = rest.iter().position(|b| *b == b'/')?;
    Some(&rest[at + 1..]).filter(|below| at > 0 && !below.is_empty())
}

/// Whether the open of the file at `path`, the name the kernel gives an
/// opened file, is recorded at log level `all` though it is no file in a
/// home: one of [`FILES`] by its whole name, or a file below one of
/// [`FOLDERS`].
pub fn recorded_open(path: &[u8]) -> bool {
    path.len() <= MAX_PATH && (FILES.binary_search_by(|f| f.as_bytes().cmp(path)).is_ok() || below(FOLDERS, path).is_some())
}

/// Whether the creation of the file at `path` is recorded at log level
/// `all`: a file below a home folder, below one of [`STASH`], or below one of
/// [`FOLDERS`], and not inside a folder of [`BUILD_FOLDERS`] below that
/// place. The place's own names are not weighed, so `/tmp` is no build
/// folder for what is put in it.
pub fn recorded_create(path: &[u8]) -> bool {
    if path.len() > MAX_PATH {
        return false;
    }
    let rest = below_a_home(path).or_else(|| below(STASH, path)).or_else(|| below(FOLDERS, path));
    rest.is_some_and(|rest| !in_build_folder(rest))
}

/// Whether a folder in `path`, by whole name and not its last name, is one of
/// [`BUILD_FOLDERS`]. Empty names, from a doubled or a trailing `/`, are not
/// names.
pub fn in_build_folder(path: &[u8]) -> bool {
    if path.len() > MAX_PATH {
        return false;
    }
    let mut names = path.split(|b| *b == b'/').filter(|name| !name.is_empty()).peekable();
    while let Some(name) = names.next() {
        if names.peek().is_some() && BUILD_FOLDERS.binary_search_by(|f| f.as_bytes().cmp(name)).is_ok() {
            return true;
        }
    }
    false
}

/// The same for a Mac, by the paths Endpoint Security names, which has no
/// links in them: `/private/var`, never `/var`.
pub mod mac {
    use super::{MAX_PATH, below, in_build_folder};

    /// System files whose open is recorded, by whole name, sorted.
    pub const FILES: &[&str] = &[
        // The network interfaces.
        "/Library/Preferences/SystemConfiguration/NetworkInterfaces.plist",
        // The Wi-Fi settings.
        "/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist",
        // The network settings.
        "/Library/Preferences/SystemConfiguration/preferences.plist",
        // The Bluetooth devices paired.
        "/Library/Preferences/com.apple.Bluetooth.plist",
        // Where the Mac is backed up to.
        "/Library/Preferences/com.apple.TimeMachine.plist",
        // The Wi-Fi networks joined.
        "/Library/Preferences/com.apple.wifi.known-networks.plist",
        // What was installed, and when.
        "/Library/Receipts/InstallHistory.plist",
    ];

    /// System folders whose files' open is recorded, as [`super::FOLDERS`].
    pub const FOLDERS: &[&str] = &[
        // The system's logs.
        "/Library/Logs/",
        "/private/var/db/diagnostics/",
        // The groups and accounts of this Mac.
        "/private/var/db/dslocal/nodes/Default/groups/",
        "/private/var/db/dslocal/nodes/Default/users/",
        // The packages installed.
        "/private/var/db/receipts/",
        // The system's logs.
        "/private/var/log/",
    ];

    /// Folders anyone may write, cleared from time to time, in which every
    /// file made, removed, emptied or copied over is recorded: a build on a
    /// Mac has its own temporary folder, below `/private/var/folders/`, so a
    /// folder here called `out` is no build's.
    pub const TEMP: &[&str] = &["/private/tmp/", "/private/var/tmp/"];

    /// The other folders outside the homes in which one is recorded.
    pub const CHANGED: &[&str] = &[
        // What a web server serves.
        "/Library/Server/Web/Data/Sites/",
        "/Library/WebServer/CGI-Executables/",
        "/Library/WebServer/Documents/",
        // Where a volume is mounted.
        "/Volumes/",
        "/opt/homebrew/var/www/",
        // The accounts' mailboxes.
        "/private/var/mail/",
        "/usr/local/var/www/",
    ];

    /// Whether the open of the file at `path` is recorded though it is no
    /// file in a home.
    pub fn recorded_open(path: &[u8]) -> bool {
        path.len() <= MAX_PATH && (FILES.binary_search_by(|f| f.as_bytes().cmp(path)).is_ok() || below(FOLDERS, path).is_some())
    }

    /// Whether a change to the file at `path` is recorded: a file below one
    /// of [`TEMP`]; or below a home, `/Users/Shared` among them, or one of
    /// [`CHANGED`], and not inside a folder of [`super::BUILD_FOLDERS`] there.
    pub fn recorded_change(path: &[u8]) -> bool {
        if path.len() > MAX_PATH {
            return false;
        }
        below(TEMP, path).is_some() || below_a_home(path).or_else(|| below(CHANGED, path)).is_some_and(|rest| !in_build_folder(rest))
    }

    /// Whether a session's open of `path` that no rule decided is recorded.
    pub fn session_open(path: &str) -> bool {
        path.starts_with("/Users/") || recorded_open(path.as_bytes())
    }

    /// Whether a session's move, link, clone or exchange that no rule decided
    /// is recorded: one with an end below `/Users/`, or where a file made is,
    /// so that a file made elsewhere and then moved there is seen to arrive.
    pub fn session_move(source: &str, destination: &str) -> bool {
        [source, destination].iter().any(|p| p.starts_with("/Users/") || recorded_change(p.as_bytes()))
    }

    fn below_a_home(path: &[u8]) -> Option<&[u8]> {
        let rest = path.strip_prefix(b"/Users/")?;
        let at = rest.iter().position(|b| *b == b'/')?;
        Some(&rest[at + 1..]).filter(|below| at > 0 && !below.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn a_macs_tables_are_sorted_absolute_and_apart() {
        for (list, folders) in [(mac::FILES, false), (mac::FOLDERS, true), (mac::TEMP, true), (mac::CHANGED, true)] {
            sorted_and_apart(list);
            well_formed(list, folders);
        }
    }

    #[test]
    fn a_macs_listed_files_are_recorded_by_whole_name_and_what_every_program_reads_is_not() {
        for file in mac::FILES {
            assert!(mac::recorded_open(file.as_bytes()), "{file}");
            for no in [format!("{file}.bak"), format!("{file}/x"), format!("/x{file}"), file.to_lowercase()] {
                assert!(!mac::recorded_open(no.as_bytes()), "{no}");
            }
        }
        for folder in mac::FOLDERS {
            assert!(mac::recorded_open(format!("{folder}a/b").as_bytes()) && !mac::recorded_open(folder.as_bytes()), "{folder}");
        }
        for no in [
            "/usr/lib/libSystem.B.dylib",
            "/System/Library/CoreServices/SystemVersion.plist",
            "/Library/Preferences/.GlobalPreferences.plist",
            "/private/etc/hosts",
            "/private/etc/passwd",
            "/private/var/db/timezone/tz/2026a.1.0/zoneinfo/Europe/London",
            "/private/var/db/dyld/x",
            "/dev/null",
            "/private/tmp/x",
            "",
        ] {
            assert!(!mac::recorded_open(no.as_bytes()), "{no}");
        }
    }

    #[test]
    fn a_macs_change_is_recorded_in_a_home_or_a_listed_place_and_not_in_what_a_build_makes() {
        for yes in ["/Users/dev/.zsh_history", "/Users/dev/work/app/src/a.rs", "/Users/Shared/a", "/private/tmp/out.zip", "/private/tmp/build/out.zip", "/Volumes/USB/plan.pdf", "/Library/WebServer/Documents/cmd.php", "/private/var/mail/dev"] {
            assert!(mac::recorded_change(yes.as_bytes()), "{yes}");
        }
        for no in [
            "/Users/dev/work/app/target/debug/a.o",
            "/Users/dev/work/app/node_modules/x/index.js",
            "/Users/dev/work/app/.git/objects/ab/cd",
            "/Volumes/USB/build/x",
            "/private/tmp/",
            "/private/var/folders/ab/cd/T/x",
            "/usr/local/bin/x",
            "/Users/dev",
            "/Users/dev/",
            "/Users//x",
            "/Users/",
            "/tmp/x",
            "/Volumes/",
            "",
        ] {
            assert!(!mac::recorded_change(no.as_bytes()), "{no}");
        }
        let made = "/private/var/folders/ab/cd/T/out.zip";
        for (from, to, kept) in [
            (made, "/Volumes/USB/out.zip", true),
            (made, "/private/tmp/out.zip", true),
            ("/private/tmp/out.zip", made, true),
            (made, "/Library/WebServer/Documents/cmd.php", true),
            (made, "/Users/dev/work/app/target/debug/a.o", true),
            (made, "/private/var/folders/ab/cd/T/b", false),
            (made, "/Volumes/USB/build/x", false),
        ] {
            assert_eq!(mac::session_move(from, to), kept, "{from} to {to}");
        }
        let long = format!("/Users/dev/{}", "a".repeat(MAX_PATH));
        assert!(!mac::recorded_change(long.as_bytes()) && !mac::recorded_open(long.as_bytes()));
    }

    fn sorted_and_apart(list: &[&str]) {
        for pair in list.windows(2) {
            assert!(pair[0].as_bytes() < pair[1].as_bytes(), "not sorted or not unique: {} then {}", pair[0], pair[1]);
        }
        for (i, a) in list.iter().enumerate() {
            for (j, b) in list.iter().enumerate() {
                assert!(i == j || !b.starts_with(a), "{a} is the start of {b}");
            }
        }
    }

    fn well_formed(list: &[&str], folders: bool) {
        for entry in list {
            assert!(entry.starts_with('/') && !entry.contains("//") && !entry.split('/').any(|part| part == ".." || part == "."), "{entry}");
            assert_eq!(entry.ends_with('/'), folders, "{entry}");
            assert!(entry.len() <= MAX_PATH && entry.is_ascii(), "{entry}");
        }
    }

    /// The lookups are binary searches, which hold only while each list is
    /// sorted; a folder is found as the last prefix that sorts before the
    /// path, which holds only while none is below another.
    #[test]
    fn the_tables_are_sorted_absolute_and_apart() {
        sorted_and_apart(FILES);
        sorted_and_apart(FOLDERS);
        sorted_and_apart(STASH);
        well_formed(FILES, false);
        well_formed(FOLDERS, true);
        well_formed(STASH, true);
        for pair in BUILD_FOLDERS.windows(2) {
            assert!(pair[0].as_bytes() < pair[1].as_bytes(), "{} then {}", pair[0], pair[1]);
        }
        for name in BUILD_FOLDERS {
            assert!(!name.is_empty() && !name.contains('/'), "{name}");
        }
        assert!(FILES.len() >= 21 && FOLDERS.len() >= 15 && STASH.len() >= 6 && BUILD_FOLDERS.len() >= 14);
    }

    /// Each entry is the whole of a name: a longer name, a name below it,
    /// and its own start are no match.
    #[test]
    fn an_entry_matches_only_itself() {
        for file in FILES {
            assert!(recorded_open(file.as_bytes()), "{file}");
            for other in [format!("{file}.bak"), format!("{file}/x"), format!("{file}~"), file[..file.len() - 1].to_owned(), format!("{}x", &file[..file.len() - 1])] {
                // A name inside a folder of the table is a match of the folder.
                let inside = FOLDERS.iter().any(|f| other.starts_with(f) && other.len() > f.len());
                assert_eq!(recorded_open(other.as_bytes()), inside, "{other}");
            }
        }
        for no in ["/etc/login.defs.bak", "/etc/login.defs/x", "/etc/fstabs", "/etc/fstab/x", "/etc/issue.net", "/etc/", "/etc", "/", "", "etc/fstab", "/etc/./fstab", "//etc/fstab", "/etc//fstab", "/var/lib/dpkg/status-old", "/var/lib/dpkg/info/x.list"] {
            assert!(!recorded_open(no.as_bytes()), "{no}");
        }
    }

    /// A folder's files are below it; the folder itself, a name that only
    /// starts as it does, and a name above it are not.
    #[test]
    fn a_folder_matches_what_is_below_it_and_not_its_own_name() {
        for folder in FOLDERS {
            assert!(recorded_open(format!("{folder}x").as_bytes()), "{folder}");
            assert!(recorded_open(format!("{folder}a/b/c.conf").as_bytes()), "{folder}");
            assert!(!recorded_open(folder.as_bytes()), "{folder} itself");
            let bare = folder.trim_end_matches('/');
            assert!(!recorded_open(bare.as_bytes()), "{bare}");
            assert!(!recorded_open(format!("{bare}x/y").as_bytes()), "{bare}x");
            assert!(!recorded_open(format!("{}/x", &bare[..bare.len() - 1]).as_bytes()), "{bare} shortened");
            // A name that sorts just after the folder and holds it further
            // in: the folder is a prefix only at the start.
            let inside = format!("{bare}0{folder}a");
            assert!(!recorded_open(inside.as_bytes()) && !recorded_create(inside.as_bytes()), "{inside}");
        }
        for no in ["/var/logger/x", "/var/log", "/var/log/", "/etc/networkx/y", "/etc/network", "/etc/netplan", "/var/lib/rp/x", "/var/lib/rpmx/y", "/var/wwwx/a", "/var/www", "/srv/www", "/usr/lib/cgi-bin", "/usr/lib/cgi/x", "/etc/NetworkManager", "/etc/networkmanager/x"] {
            assert!(!recorded_open(no.as_bytes()), "{no}");
        }
        for yes in ["/var/log/auth.log", "/var/log/journal/x/system.journal", "/var/www/html/index.php", "/etc/netplan/01-net.yaml", "/etc/NetworkManager/system-connections/home.nmconnection", "/var/lib/rpm/Packages", "/usr/share/nginx/html/a.php"] {
            assert!(recorded_open(yes.as_bytes()), "{yes}");
        }
    }

    /// The files every library reads as it starts are out of the table on
    /// purpose: recording them would record every program.
    #[test]
    fn the_files_every_program_reads_are_left_out() {
        for no in [
            "/etc/passwd",
            "/etc/group",
            "/etc/hosts",
            "/etc/resolv.conf",
            "/etc/nsswitch.conf",
            "/etc/localtime",
            "/etc/os-release",
            "/etc/shadow",
            "/etc/ld.so.cache",
            "/etc/ssl/certs/ca-certificates.crt",
            "/run/utmp",
            "/proc/cpuinfo",
            "/sys/class/dmi/id/product_name",
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
            "/usr/bin/ps",
            "/tmp/x",
            "/home/dev/a",
        ] {
            assert!(!recorded_open(no.as_bytes()), "{no}");
        }
        for name in ["/etc/passwd", "/etc/group", "/etc/hosts", "/etc/resolv.conf", "/etc/nsswitch.conf", "/etc/localtime", "/etc/os-release"] {
            assert!(!FILES.contains(&name) && !FOLDERS.iter().any(|f| name.starts_with(f)), "{name}");
        }
    }

    /// A path longer than the kernel's longest name is no entry, whatever it
    /// starts with, and exactly the longest is judged as any other.
    #[test]
    fn a_path_over_the_longest_name_is_no_entry() {
        let fits = format!("/var/log/{}", "a".repeat(MAX_PATH - "/var/log/".len()));
        assert_eq!(fits.len(), MAX_PATH);
        assert!(recorded_open(fits.as_bytes()));
        let over = format!("{fits}a");
        assert!(!recorded_open(over.as_bytes()));
        let home = format!("/home/dev/{}", "a".repeat(MAX_PATH - "/home/dev/".len()));
        assert!(recorded_create(home.as_bytes()) && !recorded_create(format!("{home}a").as_bytes()));
        let build = format!("/home/dev/node_modules/{}", "a".repeat(MAX_PATH));
        assert!(!in_build_folder(build.as_bytes()));
        assert!(in_build_folder(&build.as_bytes()[..MAX_PATH]));
    }

    /// A folder on a path is a build folder by its whole name, and the last
    /// name is not a folder of the path.
    #[test]
    fn a_build_folder_is_a_whole_name_above_the_last() {
        for yes in [
            "/home/dev/work/app/node_modules/pkg/a.js",
            "/home/dev/work/app/target/debug/a",
            "/home/dev/app/.git/objects/ab",
            "/home/dev/app/__pycache__/x.pyc",
            "/home/dev/.cache/pip/x",
            "/home/dev/app/dist/a.js",
            "/home/dev/app/tmp/x",
            "/home/dev/app/temp/x",
            "node_modules/x",
            "//build//x",
        ] {
            assert!(in_build_folder(yes.as_bytes()), "{yes}");
        }
        for no in ["/home/dev/work/app/target", "/home/dev/work/app/targets/a", "/home/dev/app/node_modules", "/home/dev/app/node_modules/", "/home/dev/app/mytarget/a", "/home/dev/app/target.old/a", "/home/dev/Documents/old/a.txt", "", "/", "//", "target"] {
            assert!(!in_build_folder(no.as_bytes()), "{no}");
        }
        for name in ["node_modules", "target", "build", "dist", "out", ".git", "__pycache__", ".cache", ".venv", "venv", ".gradle", ".tox", "tmp", "temp"] {
            assert!(BUILD_FOLDERS.contains(&name), "{name}");
        }
    }

    /// A create is recorded below a home, a stash place or a listed folder,
    /// and not inside a build folder below it.
    #[test]
    fn a_create_is_recorded_in_a_home_a_stash_place_or_a_listed_folder() {
        for yes in [
            "/home/dev/a",
            "/home/dev/.config/app/state",
            "/home/dev/proj/src/main.rs",
            "/home/dev/proj/build",
            "/home/dev/proj/node_modules",
            "/root/a",
            "/root/.ssh/x",
            "/tmp/x.tar.gz",
            "/tmp/stage/a",
            "/var/tmp/x",
            "/mnt/share/x",
            "/media/dev/disk/x",
            "/run/media/dev/disk/x",
            "/dev/shm/x",
            "/var/www/html/shell.php",
            "/srv/www/a",
            "/srv/http/a",
            "/usr/share/nginx/html/a.php",
            "/usr/lib/cgi-bin/a.cgi",
            "/usr/local/apache2/htdocs/a",
            "/etc/netplan/x.yaml",
            "/var/log/x",
        ] {
            assert!(recorded_create(yes.as_bytes()), "{yes}");
        }
        for no in [
            "/home/dev/proj/node_modules/pkg/a.js",
            "/home/dev/proj/target/debug/a",
            "/home/dev/proj/.git/objects/ab",
            "/home/dev/.cache/x",
            "/home/dev/proj/tmp/x",
            "/tmp/node_modules/x",
            "/tmp/repo/.git/x",
            "/var/www/html/node_modules/a.js",
            "/usr/lib/x",
            "/usr/bin/x",
            "/etc/passwd",
            "/etc/cron.d/x",
            "/proc/self/x",
            "/home",
            "/home/",
            "/home/dev",
            "/home/dev/",
            "/home//a",
            "/root",
            "/root/",
            "/rootx/a",
            "/homes/dev/a",
            "/tmp",
            "/tmp/",
            "/var/tmpx/a",
            "/mnt",
            "/",
            "",
            "home/dev/a",
        ] {
            assert!(!recorded_create(no.as_bytes()), "{no}");
        }
    }

    /// Nothing here allocates or walks more than a path's longest name, so a
    /// hostile name costs the same as any: a megabyte, a million components, a
    /// million parent references.
    #[test]
    fn a_hostile_path_is_looked_up_in_bounded_time() {
        let long = format!("/var/log/{}", "a".repeat(1 << 20));
        let deep = format!("/home/dev/{}", "/a".repeat(1 << 19));
        let parents = format!("/var/log/{}", "../".repeat(1 << 19));
        let nodes = format!("/home/dev/{}", "node_modules/".repeat(1 << 17));
        let slashes = "/".repeat(1 << 20);
        // The longest names that fit, with the most components or the most
        // empty ones, which are the most a lookup can be made to do.
        let fits_deep = format!("/home/dev{}", "/a".repeat((MAX_PATH - "/home/dev".len()) / 2));
        let fits_nodes = format!("/home/dev/{}", "x/".repeat((MAX_PATH - "/home/dev/".len()) / 2));
        let fits_slashes = format!("/home/dev/{}a", "/".repeat(MAX_PATH - "/home/dev/".len() - 1));
        let start = Instant::now();
        for _ in 0..100 {
            for path in [&long, &deep, &parents, &nodes, &slashes] {
                assert!(!recorded_open(path.as_bytes()) && !recorded_create(path.as_bytes()) && !in_build_folder(path.as_bytes()));
            }
            for path in [&fits_deep, &fits_nodes, &fits_slashes] {
                assert!(path.len() <= MAX_PATH);
                assert!(recorded_create(path.as_bytes()) && !recorded_open(path.as_bytes()) && !in_build_folder(path.as_bytes()));
            }
        }
        let limit = if cfg!(debug_assertions) { 5_000 } else { 200 };
        eprintln!("five 1 MiB paths through every lookup, a hundred times over: {:?}", start.elapsed());
        assert!(start.elapsed().as_millis() < limit, "{:?}", start.elapsed());
    }

    /// Names that are not text are matched as the bytes they are.
    #[test]
    fn a_name_need_not_be_text() {
        assert!(recorded_open(b"/var/log/\xff\xfe"));
        assert!(recorded_create(b"/home/dev/\xff\xfe"));
        assert!(recorded_create(b"/tmp/\xff/a"));
        assert!(!recorded_open(b"/etc/fstab\xff"));
        assert!(!recorded_open(b"\xff/var/log/x"));
    }
}
