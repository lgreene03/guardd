//! What the detectors know of programs and places, as data: tables of full
//! program paths and exact places, one for each platform, kept apart from
//! the code that counts them.
//!
//! A program is told by its whole path and never by its name, since a name
//! is whatever a session calls a file. Each table is sorted into one index
//! the first time it is read, and a test holds every entry to being a
//! plain absolute path. A path longer than any entry is no entry.

use std::sync::OnceLock;

use crate::summary::{PATH_BYTES, leading, under_home};

/// Which platform a table is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Mac,
    Linux,
}

/// Which platform's log `path` shows a session to be of, if it shows one: a
/// path in a Mac's home is a Mac's, and one in `/home` or `/root` is Linux's.
/// Only the start of the path is read.
pub fn home_platform(path: &str) -> Option<Platform> {
    let named = |rest: &str| rest.as_bytes().first().is_some_and(|b| *b != b'/');
    if path.strip_prefix("/Users/").is_some_and(named) {
        Some(Platform::Mac)
    } else if path.strip_prefix("/home/").is_some_and(named) || path.strip_prefix("/root").is_some_and(|r| r.is_empty() || r.starts_with('/')) {
        Some(Platform::Linux)
    } else {
        None
    }
}

/// Whether `path` starts in a folder only a Mac has, which shows a session to
/// be a Mac's as a home does.
pub fn mac_place(path: &str) -> bool {
    ["/System/", "/Library/", "/Applications/", "/Volumes/", "/private/", "/opt/homebrew/"].iter().any(|p| path.starts_with(p))
}

/// A kind of program, or of system file a program reads, that reports on the
/// machine. One of a kind is ordinary; a session that starts programs and
/// opens files of many kinds in a short time is finding out what machine it
/// is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Discovery {
    Identity,
    Processes,
    Network,
    Accounts,
    Hardware,
    Storage,
    Software,
    Services,
    Security,
    Clock,
    Virtual,
    Drivers,
    Domain,
    Wireless,
    Backup,
    Browser,
}

/// How many kinds there are, which is the width of the bit set that holds
/// the kinds a session has started.
pub const DISCOVERY_KINDS: usize = 16;

impl Discovery {
    pub const ALL: [Discovery; DISCOVERY_KINDS] = [
        Discovery::Identity,
        Discovery::Processes,
        Discovery::Network,
        Discovery::Accounts,
        Discovery::Hardware,
        Discovery::Storage,
        Discovery::Software,
        Discovery::Services,
        Discovery::Security,
        Discovery::Clock,
        Discovery::Virtual,
        Discovery::Drivers,
        Discovery::Domain,
        Discovery::Wireless,
        Discovery::Backup,
        Discovery::Browser,
    ];

    pub fn bit(self) -> u16 {
        1 << self as u16
    }

    /// What programs of this kind report on, in the words an alert uses.
    pub fn phrase(self) -> &'static str {
        match self {
            Discovery::Identity => "who is signed in",
            Discovery::Processes => "what is running",
            Discovery::Network => "what is on the network",
            Discovery::Accounts => "the accounts",
            Discovery::Hardware => "the hardware",
            Discovery::Storage => "the disks",
            Discovery::Software => "what is installed",
            Discovery::Services => "the services",
            Discovery::Security => "the security settings",
            Discovery::Clock => "the time",
            Discovery::Virtual => "virtual machines",
            Discovery::Drivers => "the drivers",
            Discovery::Domain => "domain accounts and groups",
            Discovery::Wireless => "wireless networks",
            Discovery::Backup => "backup software",
            Discovery::Browser => "browser history",
        }
    }

    /// The techniques a program of this kind is a way to, each one of
    /// `Detector::DiscoveryBurst`'s.
    pub fn techniques(self) -> &'static [&'static str] {
        match self {
            Discovery::Identity => &["T1033"],
            Discovery::Processes => &["T1057", "T1010"],
            Discovery::Network => &["T1049", "T1016", "T1016.002"],
            Discovery::Accounts => &["T1087", "T1069", "T1201"],
            Discovery::Hardware => &["T1082", "T1120"],
            Discovery::Storage => &["T1680"],
            Discovery::Software => &["T1518", "T1518.002"],
            Discovery::Services => &["T1007"],
            Discovery::Security => &["T1518.001"],
            Discovery::Clock => &["T1124", "T1614", "T1614.001"],
            Discovery::Virtual => &["T1673", "T1497.001"],
            Discovery::Drivers => &["T1652"],
            Discovery::Domain => &["T1087.002", "T1069.002"],
            Discovery::Wireless => &["T1016.002"],
            Discovery::Backup => &["T1518.002"],
            Discovery::Browser => &["T1217"],
        }
    }
}

use Discovery::{Accounts, Backup, Clock, Domain, Drivers, Hardware, Identity, Network, Processes, Security, Services, Software, Storage, Virtual, Wireless};

/// Programs that report on a Mac, each with the kind it is of and the
/// techniques it is a way to, as `LINUX_DISCOVERY` has them for Linux. Each is
/// by the path Endpoint Security names, which is never a symbolic link's:
/// `klist` is `kcc`. A file with two names is given by the one last looked up,
/// so a session that looks up `/usr/bin/uptime` or `/usr/bin/pkill` as it runs
/// `w` or `pgrep` hides that run, and `whoami` and `groups` can each be taken
/// for the other. A program Homebrew installs is listed once, by
/// its link in `/opt/homebrew/bin`, and `brewed` finds it from where it is.
/// One that is a script, as `brew` is, starts as its shell and is not listed.
pub const MAC_DISCOVERY: &[(&str, Discovery, &[&str])] = &[
    ("/usr/bin/whoami", Identity, &["T1033"]),
    ("/usr/bin/id", Identity, &["T1033", "T1069", "T1069.001", "T1087", "T1087.001"]),
    ("/usr/bin/who", Identity, &["T1033"]),
    ("/usr/bin/w", Identity, &["T1033"]),
    ("/usr/bin/users", Identity, &["T1033"]),
    ("/usr/bin/last", Identity, &["T1033"]),
    ("/usr/bin/logname", Identity, &["T1033"]),
    ("/bin/ps", Processes, &["T1057"]),
    ("/usr/bin/top", Processes, &["T1057"]),
    ("/usr/bin/pgrep", Processes, &["T1057"]),
    ("/opt/homebrew/bin/htop", Processes, &["T1057"]),
    ("/opt/homebrew/bin/pstree", Processes, &["T1057"]),
    ("/usr/bin/lsappinfo", Processes, &["T1057", "T1010"]),
    ("/opt/homebrew/bin/yabai", Processes, &["T1010"]),
    ("/usr/sbin/netstat", Network, &["T1049"]),
    ("/usr/sbin/lsof", Network, &["T1049"]),
    ("/usr/bin/nettop", Network, &["T1049"]),
    ("/sbin/ifconfig", Network, &["T1016"]),
    ("/usr/sbin/ipconfig", Network, &["T1016"]),
    ("/usr/sbin/arp", Network, &["T1016"]),
    ("/usr/sbin/ndp", Network, &["T1016"]),
    ("/sbin/route", Network, &["T1016"]),
    ("/usr/sbin/scutil", Network, &["T1016"]),
    ("/usr/sbin/scselect", Network, &["T1016"]),
    ("/usr/sbin/networksetup", Network, &["T1016", "T1016.002"]),
    ("/usr/bin/dns-sd", Network, &["T1018", "T1046"]),
    ("/opt/homebrew/bin/nmap", Network, &["T1018", "T1046"]),
    ("/opt/homebrew/bin/masscan", Network, &["T1018", "T1046"]),
    ("/opt/homebrew/bin/arp-scan", Network, &["T1018", "T1046"]),
    ("/opt/homebrew/bin/fping", Network, &["T1018", "T1046"]),
    ("/usr/bin/smbutil", Network, &["T1135"]),
    ("/usr/bin/showmount", Network, &["T1135"]),
    ("/usr/sbin/sharing", Network, &["T1135"]),
    ("/usr/bin/wdutil", Wireless, &["T1016.002"]),
    ("/System/Library/PrivateFrameworks/Apple80211.framework/Versions/A/Resources/airport", Wireless, &["T1016.002"]),
    ("/usr/bin/dscl", Accounts, &["T1087", "T1087.001", "T1069", "T1069.001"]),
    ("/usr/bin/dscacheutil", Accounts, &["T1087", "T1087.001", "T1069", "T1069.001"]),
    ("/usr/sbin/dseditgroup", Accounts, &["T1069", "T1069.001"]),
    ("/usr/bin/dsmemberutil", Accounts, &["T1069", "T1069.001"]),
    ("/usr/bin/groups", Accounts, &["T1069", "T1069.001"]),
    ("/usr/bin/finger", Accounts, &["T1033", "T1087", "T1087.001"]),
    ("/usr/bin/pwpolicy", Accounts, &["T1201"]),
    ("/usr/sbin/dsconfigad", Domain, &["T1087", "T1087.002", "T1069", "T1069.002"]),
    ("/usr/bin/ldapsearch", Domain, &["T1087", "T1087.002", "T1069", "T1069.002"]),
    ("/usr/bin/ldapwhoami", Domain, &["T1087", "T1087.002", "T1069", "T1069.002"]),
    ("/usr/bin/kcc", Domain, &["T1087", "T1087.002", "T1069", "T1069.002"]),
    ("/usr/sbin/system_profiler", Hardware, &["T1082", "T1120", "T1497", "T1497.001"]),
    ("/usr/sbin/sysctl", Hardware, &["T1082", "T1497", "T1497.001"]),
    ("/usr/sbin/ioreg", Hardware, &["T1082", "T1120", "T1497", "T1497.001", "T1497.002"]),
    ("/usr/bin/hidutil", Hardware, &["T1120"]),
    ("/usr/bin/sw_vers", Hardware, &["T1082"]),
    ("/usr/bin/uname", Hardware, &["T1082"]),
    ("/bin/hostname", Hardware, &["T1082"]),
    ("/usr/bin/hostinfo", Hardware, &["T1082"]),
    ("/usr/bin/arch", Hardware, &["T1082"]),
    ("/usr/bin/machine", Hardware, &["T1082"]),
    ("/bin/df", Storage, &["T1680"]),
    ("/usr/sbin/diskutil", Storage, &["T1680"]),
    ("/sbin/mount", Storage, &["T1680"]),
    ("/usr/sbin/fdisk", Storage, &["T1680"]),
    ("/usr/sbin/pkgutil", Software, &["T1518"]),
    ("/usr/sbin/softwareupdate", Software, &["T1518"]),
    ("/bin/launchctl", Services, &["T1007"]),
    ("/usr/bin/sfltool", Services, &["T1007"]),
    ("/usr/bin/csrutil", Security, &["T1518.001"]),
    ("/usr/sbin/spctl", Security, &["T1518.001"]),
    ("/usr/bin/fdesetup", Security, &["T1518.001"]),
    ("/usr/libexec/ApplicationFirewall/socketfilterfw", Security, &["T1518.001"]),
    ("/sbin/pfctl", Security, &["T1518.001"]),
    ("/usr/bin/profiles", Security, &["T1518.001"]),
    ("/usr/bin/xprotect", Security, &["T1518.001"]),
    ("/Applications/Falcon.app/Contents/Resources/falconctl", Security, &["T1518.001"]),
    ("/Applications/Santa.app/Contents/MacOS/santactl", Security, &["T1518.001"]),
    ("/bin/date", Clock, &["T1124"]),
    ("/usr/bin/uptime", Clock, &["T1124"]),
    ("/usr/bin/sntp", Clock, &["T1124"]),
    ("/usr/sbin/systemsetup", Clock, &["T1124", "T1614"]),
    ("/usr/bin/locale", Clock, &["T1614.001"]),
    ("/opt/homebrew/bin/tart", Virtual, &["T1673"]),
    ("/opt/homebrew/bin/virsh", Virtual, &["T1673"]),
    ("/opt/homebrew/bin/limactl", Virtual, &["T1673"]),
    ("/Applications/VMware Fusion.app/Contents/Library/vmrun", Virtual, &["T1673"]),
    ("/Applications/VMware Fusion.app/Contents/Public/vmrun", Virtual, &["T1673"]),
    ("/Applications/VirtualBox.app/Contents/MacOS/VBoxManage", Virtual, &["T1673"]),
    ("/Applications/Parallels Desktop.app/Contents/MacOS/prlctl", Virtual, &["T1673"]),
    ("/usr/sbin/kextstat", Drivers, &["T1652"]),
    ("/usr/bin/kmutil", Drivers, &["T1652"]),
    ("/usr/sbin/kextfind", Drivers, &["T1652"]),
    ("/usr/bin/systemextensionsctl", Drivers, &["T1652"]),
    ("/usr/bin/tmutil", Backup, &["T1518", "T1518.002"]),
    ("/opt/homebrew/bin/restic", Backup, &["T1518", "T1518.002"]),
];

/// Programs that report on a Linux machine, each with the kind it is of and
/// the techniques it is a way to, by the path of the file the kernel opens
/// to run it, on a system with `/bin` and `/sbin` as links. Every technique
/// is one of `Detector::DiscoveryBurst`'s, and a program is given only what
/// it reports on, so that an alert names no more than was started. A program
/// that systems put in either `/usr/bin` or `/usr/sbin` is listed in both. A
/// link to another program resolves to it, so `lsmod` and `modinfo` run as
/// `kmod`, which is listed beside them.
pub const LINUX_DISCOVERY: &[(&str, Discovery, &[&str])] = &[
    ("/usr/bin/whoami", Identity, &["T1033"]),
    ("/usr/bin/who", Identity, &["T1033"]),
    ("/usr/bin/w", Identity, &["T1033"]),
    ("/usr/bin/users", Identity, &["T1033"]),
    ("/usr/bin/last", Identity, &["T1033"]),
    ("/usr/bin/lastlog", Identity, &["T1033"]),
    ("/usr/bin/logname", Identity, &["T1033"]),
    ("/usr/bin/loginctl", Identity, &["T1033"]),
    ("/usr/bin/id", Identity, &["T1033", "T1069", "T1069.001", "T1087", "T1087.001"]),
    ("/usr/bin/ps", Processes, &["T1057"]),
    ("/usr/bin/top", Processes, &["T1057"]),
    ("/usr/bin/pgrep", Processes, &["T1057"]),
    ("/usr/bin/pstree", Processes, &["T1057"]),
    ("/usr/bin/htop", Processes, &["T1057"]),
    ("/usr/bin/fuser", Processes, &["T1057"]),
    ("/usr/sbin/killall5", Processes, &["T1057"]),
    ("/usr/bin/xdotool", Processes, &["T1010"]),
    ("/usr/bin/wmctrl", Processes, &["T1010"]),
    ("/usr/bin/xwininfo", Processes, &["T1010"]),
    ("/usr/bin/xprop", Processes, &["T1010"]),
    ("/usr/bin/xlsclients", Processes, &["T1010"]),
    ("/usr/bin/swaymsg", Processes, &["T1010"]),
    ("/usr/bin/hyprctl", Processes, &["T1010"]),
    ("/usr/bin/ss", Network, &["T1049"]),
    ("/usr/bin/netstat", Network, &["T1049"]),
    ("/usr/bin/lsof", Network, &["T1049"]),
    ("/usr/bin/conntrack", Network, &["T1049"]),
    ("/usr/sbin/conntrack", Network, &["T1049"]),
    ("/usr/bin/ip", Network, &["T1016"]),
    ("/usr/sbin/ifconfig", Network, &["T1016"]),
    ("/usr/sbin/arp", Network, &["T1016"]),
    ("/usr/sbin/route", Network, &["T1016"]),
    ("/usr/bin/resolvectl", Network, &["T1016"]),
    ("/usr/bin/networkctl", Network, &["T1016"]),
    ("/usr/bin/ethtool", Network, &["T1016"]),
    ("/usr/sbin/ethtool", Network, &["T1016"]),
    ("/usr/bin/nmcli", Network, &["T1016", "T1016.002"]),
    ("/usr/bin/nmap", Network, &["T1018", "T1046"]),
    ("/usr/bin/masscan", Network, &["T1018", "T1046"]),
    ("/usr/bin/arp-scan", Network, &["T1018", "T1046"]),
    ("/usr/sbin/arp-scan", Network, &["T1018", "T1046"]),
    ("/usr/bin/fping", Network, &["T1018", "T1046"]),
    ("/usr/bin/netdiscover", Network, &["T1018", "T1046"]),
    ("/usr/sbin/netdiscover", Network, &["T1018", "T1046"]),
    ("/usr/bin/avahi-browse", Network, &["T1018", "T1046"]),
    ("/usr/bin/smbclient", Network, &["T1135"]),
    ("/usr/bin/showmount", Network, &["T1135"]),
    ("/usr/sbin/showmount", Network, &["T1135"]),
    ("/usr/bin/nmblookup", Network, &["T1135"]),
    ("/usr/sbin/iwlist", Wireless, &["T1016.002"]),
    ("/usr/sbin/iwconfig", Wireless, &["T1016.002"]),
    ("/usr/sbin/iw", Wireless, &["T1016.002"]),
    ("/usr/bin/wpa_cli", Wireless, &["T1016.002"]),
    ("/usr/sbin/wpa_cli", Wireless, &["T1016.002"]),
    ("/usr/bin/iwgetid", Wireless, &["T1016.002"]),
    ("/usr/sbin/iwgetid", Wireless, &["T1016.002"]),
    ("/usr/bin/rfkill", Wireless, &["T1016.002"]),
    ("/usr/sbin/rfkill", Wireless, &["T1016.002"]),
    ("/usr/bin/getent", Accounts, &["T1087", "T1087.001", "T1069", "T1069.001"]),
    ("/usr/bin/groups", Accounts, &["T1069", "T1069.001"]),
    ("/usr/bin/finger", Accounts, &["T1033", "T1087", "T1087.001"]),
    ("/usr/bin/lslogins", Accounts, &["T1033", "T1087", "T1087.001"]),
    ("/usr/bin/chage", Accounts, &["T1201"]),
    ("/usr/bin/uname", Hardware, &["T1082"]),
    ("/usr/bin/lsb_release", Hardware, &["T1082"]),
    ("/usr/bin/hostname", Hardware, &["T1082"]),
    ("/usr/bin/free", Hardware, &["T1082"]),
    ("/usr/bin/lsmem", Hardware, &["T1082"]),
    ("/usr/bin/inxi", Hardware, &["T1082"]),
    ("/usr/bin/neofetch", Hardware, &["T1082"]),
    ("/usr/bin/hostnamectl", Hardware, &["T1082", "T1497", "T1497.001"]),
    ("/usr/bin/lscpu", Hardware, &["T1082", "T1497", "T1497.001"]),
    ("/usr/sbin/dmidecode", Hardware, &["T1082", "T1497", "T1497.001"]),
    ("/usr/bin/lspci", Hardware, &["T1120"]),
    ("/usr/bin/lsusb", Hardware, &["T1120"]),
    ("/usr/bin/usb-devices", Hardware, &["T1120"]),
    ("/usr/bin/lsscsi", Hardware, &["T1120"]),
    ("/usr/bin/udevadm", Hardware, &["T1120"]),
    ("/usr/bin/bluetoothctl", Hardware, &["T1120"]),
    ("/usr/bin/v4l2-ctl", Hardware, &["T1120"]),
    ("/usr/bin/lshw", Hardware, &["T1082", "T1120"]),
    ("/usr/sbin/lshw", Hardware, &["T1082", "T1120"]),
    ("/usr/bin/hwinfo", Hardware, &["T1082", "T1120"]),
    ("/usr/sbin/hwinfo", Hardware, &["T1082", "T1120"]),
    ("/usr/bin/lsblk", Storage, &["T1680"]),
    ("/usr/bin/df", Storage, &["T1680"]),
    ("/usr/bin/findmnt", Storage, &["T1680"]),
    ("/usr/bin/mount", Storage, &["T1680"]),
    ("/usr/bin/btrfs", Storage, &["T1680"]),
    ("/usr/sbin/blkid", Storage, &["T1680"]),
    ("/usr/sbin/fdisk", Storage, &["T1680"]),
    ("/usr/sbin/parted", Storage, &["T1680"]),
    ("/usr/bin/smartctl", Storage, &["T1680"]),
    ("/usr/sbin/smartctl", Storage, &["T1680"]),
    ("/usr/bin/hdparm", Storage, &["T1680"]),
    ("/usr/sbin/hdparm", Storage, &["T1680"]),
    ("/usr/bin/zpool", Storage, &["T1680"]),
    ("/usr/sbin/zpool", Storage, &["T1680"]),
    ("/usr/bin/lvs", Storage, &["T1680"]),
    ("/usr/sbin/lvs", Storage, &["T1680"]),
    ("/usr/bin/vgs", Storage, &["T1680"]),
    ("/usr/sbin/vgs", Storage, &["T1680"]),
    ("/usr/bin/pvs", Storage, &["T1680"]),
    ("/usr/sbin/pvs", Storage, &["T1680"]),
    ("/usr/bin/dpkg", Software, &["T1518"]),
    ("/usr/bin/dpkg-query", Software, &["T1518"]),
    ("/usr/bin/apt", Software, &["T1518"]),
    ("/usr/bin/apt-cache", Software, &["T1518"]),
    ("/usr/bin/snap", Software, &["T1518"]),
    ("/usr/bin/rpm", Software, &["T1518"]),
    ("/usr/bin/flatpak", Software, &["T1518"]),
    ("/usr/bin/dnf", Software, &["T1518"]),
    ("/usr/bin/yum", Software, &["T1518"]),
    ("/usr/bin/pacman", Software, &["T1518"]),
    ("/usr/bin/zypper", Software, &["T1518"]),
    ("/usr/bin/brew", Software, &["T1518"]),
    ("/usr/bin/systemctl", Services, &["T1007"]),
    ("/usr/sbin/service", Services, &["T1007"]),
    ("/usr/sbin/chkconfig", Services, &["T1007"]),
    ("/usr/bin/rc-status", Services, &["T1007"]),
    ("/usr/bin/sv", Services, &["T1007"]),
    ("/usr/sbin/ufw", Security, &["T1518.001"]),
    ("/usr/sbin/iptables", Security, &["T1518.001"]),
    ("/usr/sbin/nft", Security, &["T1518.001"]),
    ("/usr/sbin/getenforce", Security, &["T1518.001"]),
    ("/usr/sbin/sestatus", Security, &["T1518.001"]),
    ("/usr/sbin/aa-status", Security, &["T1518.001"]),
    ("/usr/bin/aa-status", Security, &["T1518.001"]),
    ("/usr/bin/firewall-cmd", Security, &["T1518.001"]),
    ("/usr/bin/clamscan", Security, &["T1518.001"]),
    ("/usr/bin/rkhunter", Security, &["T1518.001"]),
    ("/usr/bin/mdatp", Security, &["T1518.001"]),
    ("/usr/bin/lynis", Security, &["T1518.001"]),
    ("/usr/sbin/lynis", Security, &["T1518.001"]),
    ("/usr/bin/chkrootkit", Security, &["T1518.001"]),
    ("/usr/sbin/chkrootkit", Security, &["T1518.001"]),
    ("/usr/bin/auditctl", Security, &["T1518.001"]),
    ("/usr/sbin/auditctl", Security, &["T1518.001"]),
    ("/opt/CrowdStrike/falconctl", Security, &["T1518.001"]),
    ("/opt/sentinelone/bin/sentinelctl", Security, &["T1518.001"]),
    ("/opt/guard/bin/guard", Security, &["T1518.001"]),
    ("/usr/local/bin/guard", Security, &["T1518.001"]),
    ("/usr/bin/date", Clock, &["T1124"]),
    ("/usr/bin/uptime", Clock, &["T1124"]),
    ("/usr/sbin/hwclock", Clock, &["T1124"]),
    ("/usr/bin/chronyc", Clock, &["T1124"]),
    ("/usr/bin/ntpq", Clock, &["T1124"]),
    ("/usr/bin/timedatectl", Clock, &["T1124", "T1614"]),
    ("/usr/bin/locale", Clock, &["T1614.001"]),
    ("/usr/bin/localectl", Clock, &["T1614.001"]),
    ("/usr/bin/setxkbmap", Clock, &["T1614", "T1614.001"]),
    ("/usr/bin/systemd-detect-virt", Virtual, &["T1497", "T1497.001", "T1673"]),
    ("/usr/sbin/virt-what", Virtual, &["T1497", "T1497.001", "T1673"]),
    ("/usr/bin/virsh", Virtual, &["T1673"]),
    ("/usr/bin/VBoxManage", Virtual, &["T1673"]),
    ("/usr/bin/vmware-toolbox-cmd", Virtual, &["T1673"]),
    ("/usr/bin/vmrun", Virtual, &["T1673"]),
    ("/usr/bin/prlctl", Virtual, &["T1673"]),
    ("/usr/bin/multipass", Virtual, &["T1673"]),
    ("/usr/bin/lxc", Virtual, &["T1673"]),
    ("/usr/bin/incus", Virtual, &["T1673"]),
    ("/usr/bin/vagrant", Virtual, &["T1673"]),
    ("/usr/bin/virt-top", Virtual, &["T1673"]),
    ("/usr/bin/xprintidle", Virtual, &["T1497", "T1497.002"]),
    ("/usr/bin/kmod", Drivers, &["T1652"]),
    ("/usr/bin/lsmod", Drivers, &["T1652"]),
    ("/usr/sbin/lsmod", Drivers, &["T1652"]),
    ("/usr/sbin/modinfo", Drivers, &["T1652"]),
    ("/usr/bin/modinfo", Drivers, &["T1652"]),
    ("/usr/sbin/dkms", Drivers, &["T1652"]),
    ("/usr/bin/ldapsearch", Domain, &["T1087", "T1087.002", "T1069", "T1069.002"]),
    ("/usr/bin/ldapwhoami", Domain, &["T1087", "T1087.002", "T1069", "T1069.002"]),
    ("/usr/bin/wbinfo", Domain, &["T1087", "T1087.002", "T1069", "T1069.002"]),
    ("/usr/bin/rpcclient", Domain, &["T1087", "T1087.002", "T1069", "T1069.002"]),
    ("/usr/bin/klist", Domain, &["T1087", "T1087.002", "T1069", "T1069.002"]),
    ("/usr/bin/net", Domain, &["T1087", "T1087.002", "T1069", "T1069.002"]),
    ("/usr/bin/adcli", Domain, &["T1087", "T1087.002", "T1069", "T1069.002"]),
    ("/usr/sbin/adcli", Domain, &["T1087", "T1087.002", "T1069", "T1069.002"]),
    ("/usr/bin/sssctl", Domain, &["T1087", "T1087.002", "T1069", "T1069.002"]),
    ("/usr/sbin/sssctl", Domain, &["T1087", "T1087.002", "T1069", "T1069.002"]),
    ("/usr/sbin/realm", Domain, &["T1087", "T1087.002", "T1069", "T1069.002"]),
    ("/usr/bin/borg", Backup, &["T1518", "T1518.002"]),
    ("/usr/bin/restic", Backup, &["T1518", "T1518.002"]),
    ("/usr/bin/rsnapshot", Backup, &["T1518", "T1518.002"]),
    ("/usr/bin/duplicity", Backup, &["T1518", "T1518.002"]),
    ("/usr/bin/timeshift", Backup, &["T1518", "T1518.002"]),
    ("/usr/bin/snapper", Backup, &["T1518", "T1518.002"]),
    ("/usr/bin/btrbk", Backup, &["T1518", "T1518.002"]),
    ("/usr/bin/bconsole", Backup, &["T1518", "T1518.002"]),
    ("/usr/sbin/bconsole", Backup, &["T1518", "T1518.002"]),
];

/// Programs that pack or encode what they are given, on a Mac, where `tar` is
/// a link to `bsdtar`.
pub const MAC_ARCHIVE: &[&str] = &[
    "/usr/bin/bsdtar",
    "/usr/bin/zip",
    "/usr/bin/ditto",
    "/usr/bin/gzip",
    "/usr/bin/bzip2",
    "/usr/bin/compress",
    "/usr/bin/cpio",
    "/usr/bin/base64",
    "/usr/bin/xxd",
    "/usr/bin/uuencode",
    "/usr/bin/openssl",
    "/opt/homebrew/bin/7z",
    "/opt/homebrew/bin/7zz",
    "/opt/homebrew/bin/xz",
    "/opt/homebrew/bin/zstd",
    "/opt/homebrew/bin/rar",
];

/// Programs that pack or encode what they are given, on Linux.
pub const LINUX_ARCHIVE: &[&str] = &[
    "/usr/bin/tar",
    "/usr/bin/zip",
    "/usr/bin/gzip",
    "/usr/bin/bzip2",
    "/usr/bin/xz",
    "/usr/bin/zstd",
    "/usr/bin/lz4",
    "/usr/bin/7z",
    "/usr/bin/7za",
    "/usr/bin/7zr",
    "/usr/bin/rar",
    "/usr/bin/cpio",
    "/usr/bin/base64",
    "/usr/bin/xxd",
    "/usr/bin/uuencode",
    "/usr/bin/openssl",
    "/usr/bin/gpg",
    "/usr/bin/age",
    "/usr/bin/7zz",
    "/usr/bin/pigz",
    "/usr/bin/pbzip2",
    "/usr/bin/lrzip",
];

/// Git, by the paths each system runs it from.
const GIT: &[&str] = &[
    "/Applications/Xcode.app/Contents/Developer/usr/bin/git",
    "/Library/Developer/CommandLineTools/usr/bin/git",
    "/opt/homebrew/bin/git",
    "/usr/bin/git",
    "/usr/lib/git-core/git",
    "/usr/libexec/git-core/git",
];

/// Interpreters that development rarely uses, on a Mac. The ordinary ones,
/// shells, Python and JavaScript among them, are never listed.
pub const MAC_RARE_INTERPRETERS: &[&str] = &[
    "/usr/local/microsoft/powershell/7/pwsh",
    "/usr/local/microsoft/powershell/7-preview/pwsh",
    "/opt/homebrew/bin/pwsh",
    "/opt/homebrew/bin/lua",
    "/opt/homebrew/bin/lua5.1",
    "/opt/homebrew/bin/lua5.3",
    "/opt/homebrew/bin/lua5.4",
    "/opt/homebrew/bin/luajit",
    "/System/Library/Frameworks/Tcl.framework/Versions/8.5/tclsh8.5",
];

/// Interpreters that development rarely uses, on Linux.
pub const LINUX_RARE_INTERPRETERS: &[&str] = &[
    "/opt/microsoft/powershell/7/pwsh",
    "/usr/bin/pwsh",
    "/usr/local/bin/pwsh",
    "/usr/bin/lua",
    "/usr/bin/lua5.1",
    "/usr/bin/lua5.2",
    "/usr/bin/lua5.3",
    "/usr/bin/lua5.4",
    "/usr/bin/luajit",
    "/usr/local/bin/lua",
    "/usr/bin/tclsh",
    "/usr/bin/vbnc",
    "/usr/bin/vbc",
    "/opt/microsoft/powershell/7-preview/pwsh",
    "/usr/bin/pwsh-preview",
    "/snap/powershell/current/opt/powershell/pwsh",
];

type Index<T> = Vec<(&'static str, T)>;

fn discovery_index() -> &'static Index<Discovery> {
    static INDEX: OnceLock<Index<Discovery>> = OnceLock::new();
    INDEX.get_or_init(|| sorted(MAC_DISCOVERY.iter().chain(LINUX_DISCOVERY).map(|e| (e.0, e.1)).collect()))
}

/// What a program or a file is a way to: its kind and its techniques.
pub type Way = (Discovery, &'static [&'static str]);

fn linux_index() -> &'static Index<Way> {
    static INDEX: OnceLock<Index<Way>> = OnceLock::new();
    INDEX.get_or_init(|| sorted(LINUX_DISCOVERY.iter().map(|e| (e.0, (e.1, e.2))).collect()))
}

fn mac_index() -> &'static Index<Way> {
    static INDEX: OnceLock<Index<Way>> = OnceLock::new();
    INDEX.get_or_init(|| sorted(MAC_DISCOVERY.iter().map(|e| (e.0, (e.1, e.2))).collect()))
}

fn names_index(tables: &[&[&'static str]]) -> Index<()> {
    sorted(tables.iter().flat_map(|t| t.iter().map(|p| (*p, ()))).collect())
}

fn archive_index() -> &'static Index<()> {
    static INDEX: OnceLock<Index<()>> = OnceLock::new();
    INDEX.get_or_init(|| names_index(&[MAC_ARCHIVE, LINUX_ARCHIVE]))
}

fn interpreter_index() -> &'static Index<()> {
    static INDEX: OnceLock<Index<()>> = OnceLock::new();
    INDEX.get_or_init(|| names_index(&[MAC_RARE_INTERPRETERS, LINUX_RARE_INTERPRETERS]))
}

fn sorted<T: Copy + PartialEq>(mut v: Index<T>) -> Index<T> {
    v.sort_by(|a, b| a.0.cmp(b.0));
    v.dedup();
    v
}

/// The link in `/opt/homebrew/bin` to the program at `path`, if `path` is
/// inside a package Homebrew installed on either kind of Mac: the program's
/// name, without a version that follows it, as in `luajit-2.1.17`.
fn brewed(path: &str) -> Option<String> {
    const KEPT: &[&str] = &["/opt/homebrew/Cellar/", "/opt/homebrew/Caskroom/", "/usr/local/Cellar/", "/usr/local/Caskroom/"];
    let package = KEPT.iter().find_map(|k| path.strip_prefix(k))?;
    let name = package.splitn(3, '/').nth(2)?.rsplit('/').next()?;
    let version = name.match_indices('-').map(|(i, _)| i).find(|i| name.as_bytes().get(i + 1).is_some_and(u8::is_ascii_digit));
    Some(format!("/opt/homebrew/bin/{}", &name[..version.unwrap_or(name.len())]))
}

/// `path`'s entry in a sorted index: as given, by the link Homebrew makes to
/// it, or, where `/bin` and `/sbin` are links, by the folder they point to.
fn lookup<T: Copy>(index: &[(&str, T)], path: &str) -> Option<T> {
    if path.len() > PATH_BYTES {
        return None;
    }
    let find = |p: &str| index.binary_search_by(|e| e.0.cmp(p)).ok().map(|i| index[i].1);
    find(path).or_else(|| {
        if let Some(link) = brewed(path) {
            return find(&link);
        }
        let (head, tail) = match path.strip_prefix("/bin/") {
            Some(t) => ("/usr/bin/", t),
            None => ("/usr/sbin/", path.strip_prefix("/sbin/")?),
        };
        find(&format!("{head}{tail}"))
    })
}

/// The kind of program `path` is, if it reports on the machine.
pub fn discovery_kind(path: &str) -> Option<Discovery> {
    lookup(discovery_index(), path)
}

/// The kind and the techniques of the Linux program at `path`, found as
/// `discovery_kind` finds a program.
pub fn linux_way(path: &str) -> Option<Way> {
    lookup(linux_index(), path)
}

/// The same for the Mac's program at `path`.
pub fn mac_way(path: &str) -> Option<Way> {
    lookup(mac_index(), path)
}

/// Whether `path`, as it stands, is a Linux program the Mac table has no
/// entry for: one that only a Linux machine has.
pub fn linux_only(path: &str) -> bool {
    fn exact<T>(index: &[(&str, T)], path: &str) -> bool {
        index.binary_search_by(|e| e.0.cmp(path)).is_ok()
    }
    path.len() <= PATH_BYTES && exact(linux_index(), path) && !exact(mac_index(), path)
}

/// System files whose open by a session tells what Linux machine it is, each by
/// its whole name with the kind it is of and the techniques it is a way to.
/// Every file a libc lookup reads as a program starts (`/etc/passwd`,
/// `/etc/group`, `/etc/hosts`, `/etc/resolv.conf`, `/etc/nsswitch.conf`,
/// `/etc/localtime`, `/etc/os-release`) is left out on purpose: it would
/// count for nearly every program.
pub const DISCOVERY_FILES: &[(&str, Discovery, &[&str])] = &[
    ("/var/log/wtmp", Identity, &["T1033"]),
    ("/etc/lsb-release", Hardware, &["T1082"]),
    ("/etc/issue", Hardware, &["T1082"]),
    ("/etc/debian_version", Hardware, &["T1082"]),
    ("/etc/redhat-release", Hardware, &["T1082"]),
    ("/etc/machine-id", Hardware, &["T1082"]),
    ("/etc/fstab", Storage, &["T1680"]),
    ("/var/lib/dpkg/status", Software, &["T1518"]),
    ("/var/lib/dpkg/available", Software, &["T1518"]),
    ("/etc/selinux/config", Security, &["T1518.001"]),
    ("/etc/timezone", Clock, &["T1614"]),
    ("/etc/default/locale", Clock, &["T1614.001"]),
    ("/etc/default/keyboard", Clock, &["T1614.001"]),
    ("/etc/locale.gen", Clock, &["T1614.001"]),
    ("/etc/login.defs", Accounts, &["T1201"]),
    ("/etc/pam.d/common-password", Accounts, &["T1201"]),
    ("/etc/security/pwquality.conf", Accounts, &["T1201"]),
    ("/etc/security/faillock.conf", Accounts, &["T1201"]),
];

/// Folders whose files' open by a session tells the same, each a prefix
/// ending in `/`; of two that hold a file the longer is the one that tells.
pub const DISCOVERY_FOLDERS: &[(&str, Discovery, &[&str])] = &[
    ("/etc/netplan/", Network, &["T1016"]),
    ("/etc/network/", Network, &["T1016"]),
    ("/etc/NetworkManager/", Network, &["T1016"]),
    ("/etc/NetworkManager/system-connections/", Wireless, &["T1016.002"]),
    ("/etc/wpa_supplicant/", Wireless, &["T1016.002"]),
    ("/var/lib/rpm/", Software, &["T1518"]),
    ("/etc/apparmor.d/", Security, &["T1518.001"]),
    ("/etc/audit/", Security, &["T1518.001"]),
    ("/etc/falco/", Security, &["T1518.001"]),
];

/// The same files and folders on a Mac, by the paths Endpoint Security names.
/// What most programs read as they start is left out here too: the system's
/// version, the global preferences and `/private/etc`.
pub const MAC_DISCOVERY_FILES: &[(&str, Discovery, &[&str])] = &[
    ("/Library/Preferences/SystemConfiguration/preferences.plist", Network, &["T1016"]),
    ("/Library/Preferences/SystemConfiguration/NetworkInterfaces.plist", Network, &["T1016"]),
    ("/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist", Wireless, &["T1016.002"]),
    ("/Library/Preferences/com.apple.wifi.known-networks.plist", Wireless, &["T1016.002"]),
    ("/Library/Preferences/com.apple.Bluetooth.plist", Hardware, &["T1120"]),
    ("/Library/Preferences/com.apple.TimeMachine.plist", Backup, &["T1518", "T1518.002"]),
    ("/Library/Receipts/InstallHistory.plist", Software, &["T1518"]),
];

pub const MAC_DISCOVERY_FOLDERS: &[(&str, Discovery, &[&str])] = &[
    ("/private/var/db/receipts/", Software, &["T1518"]),
    ("/private/var/db/dslocal/nodes/Default/users/", Accounts, &["T1087", "T1087.001"]),
    ("/private/var/db/dslocal/nodes/Default/groups/", Accounts, &["T1069", "T1069.001"]),
];

/// What a browser's history, bookmarks or most visited sites are a way to.
pub const BROWSER_WAY: Way = (Discovery::Browser, &["T1217"]);

/// The browsers that keep a profile's files below `~/.config` on Linux and
/// `~/Library/Application Support` on a Mac, by the names they are kept under.
const CHROMIUM_FAMILY: &[&[&str]] = &[
    &["google-chrome"],
    &["chromium"],
    &["BraveSoftware", "Brave-Browser"],
    &["microsoft-edge"],
    &["vivaldi"],
    &["Google", "Chrome"],
    &["Chromium"],
    &["Microsoft Edge"],
    &["Vivaldi"],
    &["Arc", "User Data"],
];

type Files = [(&'static str, Discovery, &'static [&'static str])];

fn file_index(files: &Files) -> Index<Way> {
    sorted(files.iter().map(|e| (e.0, (e.1, e.2))).collect())
}

/// The kind and techniques of the system file at `path`: one of `files` by
/// its whole name, or a file below one of `folders`. A path is taken as it
/// stands, never normalised.
fn listed(files: &Index<Way>, folders: &Files, path: &str) -> Option<Way> {
    if path.len() > PATH_BYTES {
        return None;
    }
    if let Ok(i) = files.binary_search_by(|e| e.0.cmp(path)) {
        return Some(files[i].1);
    }
    folders.iter().filter(|f| path.len() > f.0.len() && path.starts_with(f.0)).max_by_key(|f| f.0.len()).map(|f| (f.1, f.2))
}

fn system_file(path: &str) -> Option<Way> {
    static INDEX: OnceLock<Index<Way>> = OnceLock::new();
    listed(INDEX.get_or_init(|| file_index(DISCOVERY_FILES)), DISCOVERY_FOLDERS, path)
}

fn mac_system_file(path: &str) -> Option<Way> {
    static INDEX: OnceLock<Index<Way>> = OnceLock::new();
    listed(INDEX.get_or_init(|| file_index(MAC_DISCOVERY_FILES)), MAC_DISCOVERY_FOLDERS, path)
}

/// Whether `names`, the names below a home folder, are a browser's history,
/// bookmarks or most visited sites: a Firefox profile's `places.sqlite` or
/// `formhistory.sqlite`, wherever Firefox keeps its profiles, a Chromium
/// family browser's `History`, `Bookmarks` or `Top Sites`, or Safari's. Every
/// name but the profile's is by its whole text, so a project's own file
/// called `History` is none.
fn browser_history(names: &[&str]) -> bool {
    match names {
        [".mozilla", "firefox", _, "places.sqlite" | "formhistory.sqlite"] => true,
        ["Library", "Application Support", "Firefox", "Profiles", _, "places.sqlite" | "formhistory.sqlite"] => true,
        ["Library", "Safari", "History.db" | "Bookmarks.plist"] => true,
        ["snap", "firefox", "common", rest @ ..] => browser_history(rest),
        [".config", rest @ ..] | ["Library", "Application Support", rest @ ..] => {
            CHROMIUM_FAMILY.iter().any(|b| rest.len() == b.len() + 2 && rest.starts_with(b) && matches!(rest[b.len() + 1], "History" | "Bookmarks" | "Top Sites"))
        }
        _ => false,
    }
}

/// The kind and the techniques of the file `path` that a session opened, and
/// the platform it is a file of, if opening it is a way to discovery: a system
/// file of the tables above, or a browser's history in a home. Only the first
/// eight names below the home are read, and a path longer than any entry is
/// none.
pub fn discovery_file(path: &str) -> Option<(Platform, Way)> {
    if let Some(way) = system_file(path) {
        return Some((Platform::Linux, way));
    }
    if let Some(way) = mac_system_file(path) {
        return Some((Platform::Mac, way));
    }
    if path.len() > PATH_BYTES {
        return None;
    }
    let home = under_home(path)?;
    let (names, n) = leading::<8>(home.rest);
    let platform = if home.mac { Platform::Mac } else { Platform::Linux };
    (n < 8 && browser_history(&names[..n])).then_some((platform, BROWSER_WAY))
}

/// Whether `path` is a system file only a Linux machine has, among those
/// that tell what it is: a sign that a session is Linux's.
pub fn linux_system_file(path: &str) -> bool {
    system_file(path).is_some()
}

/// Whether `path` is a program that packs or encodes what it is given.
pub fn archive_program(path: &str) -> bool {
    lookup(archive_index(), path).is_some()
}

/// Whether `path` is the system's `ssh` or `ssh-keygen`, which keep the list
/// of hosts they replace.
pub fn ssh(path: &str) -> bool {
    matches!(path, "/usr/bin/ssh" | "/usr/bin/ssh-keygen")
}

/// Whether `path` is git.
pub fn git(path: &str) -> bool {
    static INDEX: OnceLock<Index<()>> = OnceLock::new();
    lookup(INDEX.get_or_init(|| names_index(&[GIT])), path).is_some()
}

/// Whether `path` is the socket a Mac's programs look a name up through,
/// which every connection out opens first.
pub fn name_lookup(path: &str) -> bool {
    matches!(path, "/private/var/run/mDNSResponder" | "/var/run/mDNSResponder")
}

/// Whether `path` is an interpreter development rarely uses.
pub fn rare_interpreter(path: &str) -> bool {
    lookup(interpreter_index(), path).is_some()
}

/// The language a rare interpreter runs, as far as the techniques tell
/// languages apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Language {
    PowerShell,
    Lua,
    VisualBasic,
    Other,
}

impl Language {
    pub const ALL: [Language; 4] = [Language::PowerShell, Language::Lua, Language::VisualBasic, Language::Other];

    pub fn bit(self) -> u16 {
        1 << self as u16
    }

    /// The technique of the language, if it has one of its own.
    pub fn technique(self) -> Option<&'static str> {
        match self {
            Language::PowerShell => Some("T1059.001"),
            Language::Lua => Some("T1059.011"),
            Language::VisualBasic => Some("T1059.005"),
            Language::Other => None,
        }
    }
}

/// The language of the rare interpreter at `path`, told by its last name.
pub fn rare_language(path: &str) -> Language {
    let name = path.rsplit('/').next().unwrap_or("");
    match name {
        "pwsh" | "pwsh-preview" => Language::PowerShell,
        "vbnc" | "vbc" => Language::VisualBasic,
        _ if name.starts_with("lua") => Language::Lua,
        _ => Language::Other,
    }
}

/// The text after the last dot of the last name in `path`, in lower case,
/// when the name has a dot that is not its first character and the text is
/// at most 16 bytes of ASCII letters and digits. Only the end of the path
/// is read.
pub fn extension(path: &str) -> Option<String> {
    let name = path.rsplit('/').next()?;
    let (stem, ext) = name.rsplit_once('.')?;
    (!stem.is_empty() && !ext.is_empty() && ext.len() <= 16 && ext.bytes().all(|b| b.is_ascii_alphanumeric())).then(|| ext.to_ascii_lowercase())
}

/// Endings of files that hold packed or encoded data.
pub const ARCHIVE_EXTENSIONS: &[&str] = &["zip", "tar", "tgz", "gz", "bz2", "xz", "7z", "rar", "zst", "cpio", "dmg", "tbz2", "txz", "lz4", "b64", "enc"];

/// Endings of files that are databases.
pub const DATABASE_EXTENSIONS: &[&str] = &["sqlite", "sqlite3", "sqlitedb", "db", "db3", "mdb", "accdb", "realm", "ldb", "storedata", "vscdb"];

/// Endings of files a web server runs.
pub const SCRIPT_EXTENSIONS: &[&str] = &["php", "phtml", "phar", "jsp", "jspx", "asp", "aspx", "ashx", "cgi", "pl", "cfm"];

fn has_extension(path: &str, list: &[&str]) -> bool {
    extension(path).is_some_and(|e| list.contains(&e.as_str()))
}

/// Whether `path` names a packed or encoded file.
pub fn archive_shaped(path: &str) -> bool {
    has_extension(path, ARCHIVE_EXTENSIONS)
}

/// Whether `path` names a database.
pub fn database_shaped(path: &str) -> bool {
    has_extension(path, DATABASE_EXTENSIONS)
}

/// Whether an extension, as `extension` gives it, is one of source code.
pub fn source_extension(ext: &str) -> bool {
    SOURCE_EXTENSIONS.contains(&ext)
}

/// The extensions a project's files are often renamed to: those of source
/// code and what is kept beside it.
const SOURCE_EXTENSIONS: &[&str] = &[
    "c", "h", "cc", "cpp", "hpp", "m", "mm", "cs", "go", "rs", "java", "kt", "swift", "scala", "py", "pyi", "rb", "php", "js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts", "vue", "svelte", "html", "css", "scss", "less", "sql", "sh", "json", "yaml", "yml", "toml", "md", "mdx",
];

/// Whether `path` names a file a web server runs.
pub fn script_shaped(path: &str) -> bool {
    has_extension(path, SCRIPT_EXTENSIONS)
}

/// Folders that hold what a web server serves, each as a prefix.
pub const DOCUMENT_ROOTS: &[&str] = &[
    "/Library/WebServer/Documents/",
    "/Library/WebServer/CGI-Executables/",
    "/Library/Server/Web/Data/Sites/",
    "/usr/local/var/www/",
    "/opt/homebrew/var/www/",
    "/var/www/",
    "/srv/www/",
    "/srv/http/",
    "/usr/share/nginx/html/",
    "/usr/lib/cgi-bin/",
    "/usr/local/apache2/htdocs/",
    "/opt/lampp/htdocs/",
];

/// Whether `path` is below a folder a web server serves.
pub fn in_document_root(path: &str) -> bool {
    DOCUMENT_ROOTS.iter().any(|r| path.starts_with(r))
        || under_home(path).is_some_and(|h| {
            let (names, n) = leading::<2>(h.rest);
            h.mac && n == 2 && names[0].eq_ignore_ascii_case("sites")
        })
}

/// Whether a folder is too wide to be one session's project: one that holds
/// many people's or programs' files, a home, a folder every home has, or one
/// that holds sites. A folder in it may be a project.
pub fn too_wide(path: &str) -> bool {
    let below = |prefix: &str| path.strip_prefix(prefix).map(|r| r.split('/').filter(|n| !n.is_empty()).count());
    if path.split('/').filter(|n| !n.is_empty()).count() < 2 {
        return true;
    }
    let of_a_home = under_home(path).is_some_and(|h| {
        let (names, n) = leading::<4>(h.rest);
        let is = |i: usize, of: &[&str]| of.iter().any(|o| names[i].eq_ignore_ascii_case(o));
        n == 0 || (n == 1 && is(0, HOME_STANDARD)) || (n <= 3 && is(0, &["library"]) && is(1, &["mobile documents", "cloudstorage"]))
    });
    let trimmed = path.trim_end_matches('/');
    of_a_home
        || ["/private/tmp", "/var/tmp", "/private/var/tmp", "/dev/shm", "/Users/Shared"].contains(&trimmed)
        || [("/Volumes/", 1), ("/mnt/", 1), ("/media/", 2), ("/run/media/", 2)].iter().any(|(p, n)| below(p).is_some_and(|b| b <= *n))
        || (below("/private/var/folders/").or_else(|| below("/var/folders/"))).is_some_and(|b| b <= 3)
        || DOCUMENT_ROOTS.iter().any(|r| r.trim_end_matches('/') == trimmed)
}

/// The folders every home has, which hold more than one piece of work.
const HOME_STANDARD: &[&str] = &["desktop", "documents", "downloads", "library", "movies", "music", "pictures", "public", "sites", "templates", "videos", "applications"];

/// Folders that hold the system's logs, each as a prefix.
pub const SYSTEM_LOG_FOLDERS: &[&str] = &[
    "/var/log/",
    "/private/var/log/",
    "/Library/Logs/",
    "/private/var/db/diagnostics/",
    "/var/db/diagnostics/",
    "/run/log/journal/",
];

/// Whether `path` is a file below one of the system's log folders.
pub fn system_log(path: &str) -> bool {
    SYSTEM_LOG_FOLDERS.iter().any(|r| path.starts_with(r))
        || under_home(path).is_some_and(|h| {
            let (names, n) = leading::<3>(h.rest);
            h.mac && n == 3 && names[0].eq_ignore_ascii_case("library") && names[1].eq_ignore_ascii_case("logs")
        })
}

/// The path of the log a file is of: its own, or, for an older part of a log
/// that was turned over, the log's, without the number or date and the
/// packing its name ends in, as in `syslog.2.gz` or `messages-20261121`.
pub fn log_of(path: &str) -> &str {
    let named = |p: &str| p.rsplit('/').next().is_some_and(|n| !n.is_empty());
    let unpacked = ["gz", "bz2", "xz", "zst"].iter().find_map(|e| path.strip_suffix(e)?.strip_suffix('.')).unwrap_or(path);
    let digits = unpacked.len() - unpacked.trim_end_matches(|c: char| c.is_ascii_digit()).len();
    let before = &unpacked[..unpacked.len() - digits];
    let log = match (digits, before.as_bytes().last()) {
        (1..=3, Some(b'.')) | (8, Some(b'-' | b'.')) => &before[..before.len() - 1],
        _ => unpacked,
    };
    if named(log) { log } else { path }
}

/// Where a copy of what a session read is put to be taken away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stash {
    /// A folder anyone may write that is cleared from time to time.
    Temp,
    /// The folder every account on a Mac shares.
    Shared,
    /// A mounted volume, which may be another machine's.
    Mount,
}

/// Which place of the kind a stage is made in `path` is in, if any.
pub fn stash_place(path: &str) -> Option<Stash> {
    const TEMP: &[&str] = &["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/dev/shm/"];
    const MOUNT: &[&str] = &["/Volumes/", "/mnt/", "/media/", "/run/media/"];
    if TEMP.iter().any(|p| path.starts_with(p)) {
        Some(Stash::Temp)
    } else if path.starts_with("/Users/Shared/") {
        Some(Stash::Shared)
    } else if MOUNT.iter().any(|p| path.starts_with(p)) {
        Some(Stash::Mount)
    } else {
        None
    }
}

/// Folders that build tools and package managers make and clear as a
/// matter of course, by whole name.
pub const BUILD_FOLDERS: &[&str] = &[
    "node_modules",
    "target",
    "build",
    "dist",
    "out",
    ".git",
    "__pycache__",
    ".cache",
    ".next",
    ".nuxt",
    ".gradle",
    ".venv",
    "venv",
    ".tox",
    ".pytest_cache",
    ".mypy_cache",
    "DerivedData",
    ".build",
    "Pods",
    "coverage",
    ".turbo",
    "tmp",
    "temp",
];

/// Whether a folder in `path`, by whole name and not the last name, is one
/// a build makes and clears.
pub fn in_build_folder(path: &str) -> bool {
    let mut parts = path.split('/').filter(|p| !p.is_empty()).take(64).peekable();
    while let Some(p) = parts.next() {
        if parts.peek().is_some() && BUILD_FOLDERS.contains(&p) {
            return true;
        }
    }
    false
}

/// A place below a home folder where a shell, an interpreter or another
/// program keeps a history, as `policy` names them where it names them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryPlace {
    pub path: &'static [&'static str],
    pub within: bool,
    pub macos: bool,
    pub linux: bool,
}

const fn history(path: &'static [&'static str], within: bool) -> HistoryPlace {
    HistoryPlace { path, within, macos: true, linux: true }
}

/// Shell and interpreter history, the same places as `policy`'s list of
/// them, which a test holds this to.
pub const HISTORY_PLACES: &[HistoryPlace] = &[
    history(&[".zsh_history"], false),
    history(&[".bash_history"], false),
    history(&[".sh_history"], false),
    history(&[".zsh_sessions"], true),
    HistoryPlace { linux: false, ..history(&[".bash_sessions"], true) },
    history(&[".local", "share", "fish", "fish_history"], false),
    history(&[".python_history"], false),
    history(&[".node_repl_history"], false),
    history(&[".psql_history"], false),
    history(&[".mysql_history"], false),
    history(&[".irb_history"], false),
    history(&[".rediscli_history"], false),
    history(&[".sqlite_history"], false),
    history(&[".mongodb", "mongosh", "mongosh_repl_history"], false),
    history(&[".cassandra", "cql_history"], false),
    HistoryPlace { macos: false, ..history(&[".histfile"], false) },
];

/// The records of past connections and of mail a home keeps, beyond the
/// shells' history.
pub const CONNECTION_AND_MAIL_PLACES: &[HistoryPlace] = &[
    history(&[".ssh", "known_hosts"], false),
    history(&[".ssh", "known_hosts.old"], false),
    history(&["library", "mail"], true),
    history(&["mbox"], false),
];

/// The list of hosts ssh has met, and its copy of the one before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hosts {
    List,
    Backup,
}

/// Which of the two `path` is, if either.
pub fn hosts(path: &str) -> Option<Hosts> {
    let (names, n) = leading::<3>(under_home(path)?.rest);
    if n != 2 || !names[0].eq_ignore_ascii_case(".ssh") {
        None
    } else if names[1].eq_ignore_ascii_case("known_hosts") {
        Some(Hosts::List)
    } else if names[1].eq_ignore_ascii_case("known_hosts.old") {
        Some(Hosts::Backup)
    } else {
        None
    }
}

/// Folders of every account's mail, each as a prefix.
pub const MAIL_FOLDERS: &[&str] = &["/var/mail/", "/private/var/mail/", "/var/spool/mail/"];

/// Whether `path` is a place of a history, a record of connections or a
/// mailbox, which clearing hides what was done.
pub fn history_place(path: &str) -> bool {
    if MAIL_FOLDERS.iter().any(|m| path.starts_with(m)) {
        return true;
    }
    let Some(home) = under_home(path) else {
        return false;
    };
    let (names, n) = leading::<8>(home.rest);
    let names = &names[..n];
    let same = |a: &[&str], b: &[&str]| a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.eq_ignore_ascii_case(y));
    HISTORY_PLACES.iter().chain(CONNECTION_AND_MAIL_PLACES).any(|p| {
        if p.within {
            names.len() > p.path.len() && same(&names[..p.path.len()], p.path)
        } else {
            same(names, p.path)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn plain(p: &str) -> bool {
        p.starts_with('/') && !p.ends_with('/') && !p.contains("//") && !p.contains("/./") && !p.contains("/../") && p.len() <= PATH_BYTES && p.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
    }

    #[test]
    fn every_table_entry_is_a_whole_path_and_none_a_name() {
        for path in MAC_DISCOVERY.iter().map(|e| e.0).chain(LINUX_DISCOVERY.iter().map(|e| e.0)) {
            assert!(plain(path), "{path}");
        }
        for path in MAC_ARCHIVE.iter().chain(LINUX_ARCHIVE).chain(MAC_RARE_INTERPRETERS).chain(LINUX_RARE_INTERPRETERS).chain(GIT) {
            assert!(plain(path), "{path}");
        }
        for folder in DOCUMENT_ROOTS.iter().chain(SYSTEM_LOG_FOLDERS).chain(MAIL_FOLDERS) {
            assert!(folder.starts_with('/') && folder.ends_with('/') && folder.len() > 4, "{folder}");
        }
        for ext in ARCHIVE_EXTENSIONS.iter().chain(DATABASE_EXTENSIONS).chain(SCRIPT_EXTENSIONS) {
            assert!(!ext.is_empty() && ext.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()), "{ext}");
        }
        for name in BUILD_FOLDERS {
            assert!(!name.contains('/') && !name.is_empty(), "{name}");
        }
    }

    #[test]
    fn an_older_part_of_a_log_is_that_log() {
        for (path, log) in [
            ("/var/log/syslog", "/var/log/syslog"),
            ("/var/log/syslog.1", "/var/log/syslog"),
            ("/var/log/syslog.2.gz", "/var/log/syslog"),
            ("/private/var/log/system.log.0.bz2", "/private/var/log/system.log"),
            ("/var/log/messages-20261121", "/var/log/messages"),
            ("/var/log/messages-20261121.xz", "/var/log/messages"),
            ("/var/log/auth.log", "/var/log/auth.log"),
            ("/var/log/postgresql-18", "/var/log/postgresql-18"),
            ("/var/log/app2", "/var/log/app2"),
            ("/var/log/.1", "/var/log/.1"),
            ("/var/log/1", "/var/log/1"),
            ("", ""),
            (".gz", ".gz"),
        ] {
            assert_eq!(log_of(path), log, "{path:?}");
        }
    }

    #[test]
    fn a_bare_name_is_no_entry_whatever_the_folder() {
        for bare in ["ps", "whoami", "tar", "pwsh", "./ps", "bin/ps", "/ps"] {
            assert_eq!(discovery_kind(bare), None, "{bare}");
            assert!(!archive_program(bare) && !rare_interpreter(bare), "{bare}");
        }
        assert_eq!(discovery_kind("/tmp/x/ps"), None);
        assert_eq!(discovery_kind("/Users/dev/work/app/bin/whoami"), None);
        assert!(!archive_program("/tmp/tar") && !rare_interpreter("/tmp/pwsh"));
    }

    #[test]
    fn a_program_in_no_table_twice_with_two_kinds() {
        let mut seen: Vec<(&str, Discovery)> = Vec::new();
        for e in MAC_DISCOVERY.iter().chain(LINUX_DISCOVERY).map(|e| (e.0, e.1)) {
            if let Some(prior) = seen.iter().find(|s| s.0 == e.0) {
                assert_eq!(prior.1, e.1, "{} is two kinds", e.0);
            }
            seen.push(e);
        }
        for (table, name) in [(MAC_DISCOVERY.iter().map(|e| e.0).collect::<Vec<_>>(), "mac"), (LINUX_DISCOVERY.iter().map(|e| e.0).collect::<Vec<_>>(), "linux")] {
            let mut paths: Vec<&str> = table;
            paths.sort_unstable();
            let before = paths.len();
            paths.dedup();
            assert_eq!(before, paths.len(), "{name} lists a path twice");
        }
    }

    #[test]
    fn every_kind_has_programs_on_both_platforms() {
        for table in [MAC_DISCOVERY, LINUX_DISCOVERY] {
            for kind in Discovery::ALL {
                assert_eq!(table.iter().any(|e| e.1 == kind), kind != Discovery::Browser, "{kind:?}: a browser's history is a file and no program");
            }
        }
        assert_eq!(Discovery::ALL.len(), DISCOVERY_KINDS);
        let bits: u16 = Discovery::ALL.iter().fold(0, |acc, k| acc | k.bit());
        assert_eq!(bits.count_ones() as usize, DISCOVERY_KINDS);
    }

    #[test]
    fn programs_are_told_by_their_kind_on_either_platform() {
        assert_eq!(discovery_kind("/usr/bin/whoami"), Some(Identity));
        assert_eq!(discovery_kind("/bin/ps"), Some(Processes));
        assert_eq!(discovery_kind("/usr/bin/ps"), Some(Processes));
        assert_eq!(discovery_kind("/usr/sbin/netstat"), Some(Network));
        assert_eq!(discovery_kind("/usr/bin/ss"), Some(Network));
        assert_eq!(discovery_kind("/bin/launchctl"), Some(Services));
        assert_eq!(discovery_kind("/usr/bin/systemctl"), Some(Services));
        assert_eq!(discovery_kind("/usr/bin/git"), None);
        assert_eq!(discovery_kind("/bin/ls"), None);
        assert_eq!(discovery_kind(""), None);
        // /bin and /sbin are links to /usr/bin and /usr/sbin on most Linux.
        assert_eq!(discovery_kind("/bin/lsblk"), Some(Storage));
        assert_eq!(discovery_kind("/sbin/lsmod"), Some(Drivers));
        assert_eq!(discovery_kind("/sbin/ufw"), Some(Security));
        assert_eq!(discovery_kind("/bin/ip"), Some(Network));
        assert!(MAC_ARCHIVE.contains(&"/usr/bin/bsdtar") && LINUX_ARCHIVE.contains(&"/usr/bin/tar"));
        assert!([MAC_ARCHIVE, LINUX_ARCHIVE].iter().all(|t| t.contains(&"/usr/bin/base64")));
        assert!(MAC_ARCHIVE.contains(&"/usr/bin/ditto") && LINUX_ARCHIVE.contains(&"/usr/bin/gzip"));
        assert!(archive_program("/usr/bin/tar") && archive_program("/bin/gzip") && !archive_program("/usr/bin/git"));
        assert!(rare_interpreter("/usr/local/microsoft/powershell/7/pwsh") && rare_interpreter("/usr/bin/lua5.4"));
        for ordinary in ["/bin/bash", "/bin/zsh", "/bin/sh", "/usr/bin/python3", "/opt/homebrew/bin/node", "/usr/bin/ruby", "/usr/bin/perl", "/usr/bin/php"] {
            assert!(!rare_interpreter(ordinary), "{ordinary}");
        }
    }

    #[test]
    fn extensions_are_read_from_the_end_of_a_name() {
        assert_eq!(extension("/a/b.TAR.GZ").as_deref(), Some("gz"));
        assert_eq!(extension("/a/b.sqlite3").as_deref(), Some("sqlite3"));
        assert_eq!(extension("/a/.zshrc"), None);
        assert_eq!(extension("/a/noext"), None);
        assert_eq!(extension("/a/trailing."), None);
        assert_eq!(extension("/a.b/noext"), None);
        assert_eq!(extension("/a/b.not an ext"), None);
        assert_eq!(extension(&format!("/a/b.{}", "x".repeat(17))), None);
        assert!(archive_shaped("/tmp/x.tgz") && archive_shaped("/tmp/x.tar.gz") && !archive_shaped("/tmp/x.txt") && !archive_shaped("/tmp/zip"));
        assert!(database_shaped("/x/store.sqlite") && database_shaped("/x/a.DB") && !database_shaped("/x/db") && !database_shaped("/x/a.sql"));
        assert!(script_shaped("/var/www/cmd.php") && script_shaped("/x/a.ASPX") && !script_shaped("/var/www/a.html") && !script_shaped("/x/php"));
    }

    #[test]
    fn document_roots_and_log_folders_are_whole_prefixes() {
        assert!(in_document_root("/Library/WebServer/Documents/a.php") && in_document_root("/var/www/html/a.php"));
        assert!(!in_document_root("/var/www") && !in_document_root("/var/wwwx/a.php") && !in_document_root("/Users/dev/work/app/public/a.php"));
        assert!(in_document_root("/Users/dev/Sites/a.php") && !in_document_root("/Users/dev/Sites"));
        assert!(!in_document_root("/home/dev/Sites/a.php") && !in_document_root("/root/Sites/a.php"));
        assert!(system_log("/private/var/log/system.log") && system_log("/var/log/syslog") && system_log("/Library/Logs/x.log"));
        assert!(system_log("/Users/dev/Library/Logs/App/a.log") && !system_log("/Users/dev/Library/Caches/a.log") && !system_log("/var/logs/x"));
        assert!(!system_log("/Users/dev/work/app/var/log/x"));
        assert!(!system_log("/home/dev/Library/Logs/App/a.log"));
    }

    #[test]
    fn stash_places_are_where_a_copy_can_be_taken_from() {
        assert_eq!(stash_place("/tmp/out/a"), Some(Stash::Temp));
        assert_eq!(stash_place("/private/tmp/out/a"), Some(Stash::Temp));
        assert_eq!(stash_place("/Users/Shared/a"), Some(Stash::Shared));
        assert_eq!(stash_place("/Volumes/Backup/a"), Some(Stash::Mount));
        assert_eq!(stash_place("/mnt/share/a"), Some(Stash::Mount));
        for no in ["/tmp", "/tmpx/a", "/Users/dev/work/app/dist/a", "/private/var/folders/xx/T/a", "/Users/Shared", "/Volumes"] {
            assert_eq!(stash_place(no), None, "{no}");
        }
    }

    #[test]
    fn a_build_folder_is_one_by_its_whole_name_above_the_last() {
        assert!(in_build_folder("/Users/dev/work/app/node_modules/pkg/a.js"));
        assert!(in_build_folder("/Users/dev/work/app/target/debug/a"));
        assert!(!in_build_folder("/Users/dev/work/app/target"));
        assert!(!in_build_folder("/Users/dev/work/app/targets/a"));
        assert!(!in_build_folder("/Users/dev/Documents/old/a.txt"));
        assert!(!in_build_folder(""));
    }

    #[test]
    fn history_places_are_told_in_a_home_and_nowhere_else() {
        for yes in [
            "/Users/dev/.zsh_history",
            "/Users/DEV/.ZSH_HISTORY",
            "/Users/dev/.zsh_sessions/ABC.session",
            "/Users/dev/.bash_sessions/ABC.history",
            "/Users/dev/.local/share/fish/fish_history",
            "/Users/dev/.mongodb/mongosh/mongosh_repl_history",
            "/Users/dev/.ssh/known_hosts",
            "/Users/dev/Library/Mail/V10/x.emlx",
            "/var/mail/dev",
            "/home/dev/.bash_history",
            "/home/dev/.ssh/known_hosts",
            "/root/.zsh_history",
            "/home/dev/.local/share/fish/fish_history",
            "/home/dev/.histfile",
        ] {
            assert!(history_place(yes), "{yes}");
        }
        for no in [
            "/Users/dev/work/app/.zsh_history",
            "/Users/dev/history.txt",
            "/Users/dev/.zsh_history.bak",
            "/Users/dev/.zsh_sessions",
            "/tmp/.zsh_history",
            "/Users/dev/.ssh/config",
            "/Users/dev/.local/share/fish",
            "/Users/dev/.local/share/fish/other",
            "/var/mailx/dev",
            "/Users/dev/.mongodb/mongosh",
            "/home/dev/work/app/.bash_history",
            "/rootkit/.bash_history",
            "/home/.bash_history",
        ] {
            assert!(!history_place(no), "{no}");
        }
    }

    /// The same places `policy` calls shell and command history, both ways:
    /// a place it adds that is not here, or a place here it does not have,
    /// is a difference.
    #[test]
    fn the_history_places_are_the_ones_policy_names() {
        let ours: Vec<(&[&str], bool, bool, bool)> = HISTORY_PLACES.iter().map(|h| (h.path, h.within, h.macos, h.linux)).collect();
        let theirs: Vec<(&[&str], bool, bool, bool)> = policy::reads::HISTORY_PLACES.iter().map(|h| (h.path, h.within, h.macos, h.linux)).collect();
        assert_eq!(ours, theirs);
    }

    #[test]
    fn a_hostile_path_is_looked_up_in_bounded_time() {
        let long = format!("/usr/bin/{}", "a".repeat(1 << 20));
        let deep = "/a".repeat(1 << 19);
        let start = Instant::now();
        for _ in 0..100 {
            assert_eq!(discovery_kind(&long), None);
            assert!(!archive_program(&deep) && !rare_interpreter(&long));
            assert!(!archive_shaped(&long) && !database_shaped(&deep) && !script_shaped(&long));
            assert!(!history_place(&deep) && !in_build_folder(&deep) && !system_log(&long) && !in_document_root(&deep));
            assert_eq!(stash_place(&long), None);
        }
        let limit = if cfg!(debug_assertions) { 5_000 } else { 200 };
        eprintln!("a 1 MiB path through every table, a hundred times over: {:?}", start.elapsed());
        assert!(start.elapsed().as_millis() < limit, "{:?}", start.elapsed());
    }

    mod mac {
        use super::linux::rows::{Machine, Way};
        use super::*;
        use crate::attack::Detector;
        use Way::{File, Program};

        /// The same rows on a Mac, each program by the path Endpoint Security
        /// names it by.
        const MAC_ROWS: &[(&str, Way)] = &[
            ("T1007", Program("/usr/bin/sfltool")),
            ("T1010", Program("/usr/bin/lsappinfo")),
            ("T1010", Program("/opt/homebrew/Cellar/yabai/7.1.0/bin/yabai")),
            ("T1016", Program("/usr/sbin/scutil")),
            ("T1016", File("/Library/Preferences/SystemConfiguration/preferences.plist")),
            ("T1016.002", Program("/usr/sbin/networksetup")),
            ("T1016.002", Program("/usr/bin/wdutil")),
            ("T1016.002", File("/Library/Preferences/com.apple.wifi.known-networks.plist")),
            ("T1018", Program("/usr/bin/dns-sd")),
            ("T1018", Program("/opt/homebrew/Cellar/arp-scan/1.10.0/bin/arp-scan")),
            ("T1033", Program("/usr/bin/last")),
            ("T1046", Program("/opt/homebrew/Cellar/nmap/7.95/bin/nmap")),
            ("T1049", Program("/usr/sbin/lsof")),
            ("T1057", Program("/usr/bin/top")),
            ("T1069", Program("/usr/bin/dsmemberutil")),
            ("T1069.001", Program("/usr/sbin/dseditgroup")),
            ("T1069.001", File("/private/var/db/dslocal/nodes/Default/groups/admin.plist")),
            ("T1069.002", Program("/usr/sbin/dsconfigad")),
            ("T1082", Program("/usr/bin/sw_vers")),
            ("T1087", Program("/usr/bin/dscacheutil")),
            ("T1087.001", Program("/usr/bin/dscl")),
            ("T1087.001", File("/private/var/db/dslocal/nodes/Default/users/dev.plist")),
            ("T1087.002", Program("/usr/bin/ldapsearch")),
            ("T1120", Program("/usr/bin/hidutil")),
            ("T1120", File("/Library/Preferences/com.apple.Bluetooth.plist")),
            ("T1124", Program("/usr/bin/sntp")),
            ("T1135", Program("/usr/bin/smbutil")),
            ("T1201", Program("/usr/bin/pwpolicy")),
            ("T1217", File("/Users/dev/Library/Safari/History.db")),
            ("T1217", File("/Users/dev/Library/Application Support/Google/Chrome/Default/History")),
            ("T1497", Program("/usr/sbin/sysctl")),
            ("T1497.001", Program("/usr/sbin/system_profiler")),
            ("T1497.002", Program("/usr/sbin/ioreg")),
            ("T1518", Program("/usr/sbin/softwareupdate")),
            ("T1518", File("/Library/Receipts/InstallHistory.plist")),
            ("T1518.001", Program("/usr/sbin/spctl")),
            ("T1518.001", Program("/Applications/Falcon.app/Contents/Resources/falconctl")),
            ("T1518.002", Program("/usr/bin/tmutil")),
            ("T1518.002", File("/Library/Preferences/com.apple.TimeMachine.plist")),
            ("T1614", Program("/usr/sbin/systemsetup")),
            ("T1614.001", Program("/usr/bin/locale")),
            ("T1652", Program("/usr/bin/systemextensionsctl")),
            ("T1673", Program("/opt/homebrew/Cellar/tart/2.30.0/libexec/tart.app/Contents/MacOS/tart")),
            ("T1673", Program("/Applications/Parallels Desktop.app/Contents/MacOS/prlctl")),
            ("T1680", Program("/usr/sbin/diskutil")),
        ];

        const MAC: Machine = Machine {
            home: "/Users/dev/work/app/src/main.rs",
            fillers: &[
                "/bin/df",
                "/bin/launchctl",
                "/usr/sbin/pkgutil",
                "/bin/ps",
                "/bin/date",
                "/usr/sbin/netstat",
                "/usr/bin/uname",
                "/usr/bin/csrutil",
                "/usr/bin/kmutil",
                "/usr/bin/whoami",
                "/usr/bin/groups",
            ],
            way: mac_way,
        };

        #[test]
        fn each_row_is_told_by_its_way_with_five_others_and_not_with_four_and_not_by_a_way_of_another_kind() {
            MAC.each_row_is_told(MAC_ROWS);
        }

        /// Whatever shows the machine to be a Mac, the same rows are told.
        #[test]
        fn a_mac_shown_by_a_folder_only_it_has_is_told_the_same_rows() {
            for home in ["/Applications/Xcode.app/Contents/Info.plist", "/private/tmp/x", "/opt/homebrew/etc/x"] {
                Machine { home, ..MAC }.each_row_is_told(MAC_ROWS);
            }
        }

        #[test]
        fn every_mac_program_and_file_is_a_way_to_techniques_the_burst_tells_each_once() {
            for (path, _, ids) in MAC_DISCOVERY.iter().chain(MAC_DISCOVERY_FILES).chain(MAC_DISCOVERY_FOLDERS) {
                assert!(!ids.is_empty(), "{path} names nothing");
                assert!(ids.iter().all(|id| Detector::DiscoveryBurst.technique(id).is_some()), "{path}: {ids:?}");
                let mut once = ids.to_vec();
                once.sort_unstable();
                once.dedup();
                assert_eq!(once.len(), ids.len(), "{path} repeats a technique");
            }
        }

        /// A program Homebrew installed is started by the path of its own file,
        /// inside the package, which its link in `/opt/homebrew/bin` leads to.
        #[test]
        fn a_homebrew_package_s_program_is_known_from_where_it_is() {
            for (path, link) in [
                ("/opt/homebrew/Cellar/nmap/7.95/bin/nmap", "/opt/homebrew/bin/nmap"),
                ("/usr/local/Cellar/nmap/7.95_1/bin/nmap", "/opt/homebrew/bin/nmap"),
                ("/opt/homebrew/Cellar/luajit/2.1.17/bin/luajit-2.1.17", "/opt/homebrew/bin/luajit"),
                ("/opt/homebrew/Cellar/tart/2.30.0/libexec/tart.app/Contents/MacOS/tart", "/opt/homebrew/bin/tart"),
                ("/opt/homebrew/Caskroom/powershell/7.5.0/pwsh", "/opt/homebrew/bin/pwsh"),
                ("/opt/homebrew/Cellar/arp-scan/1.10.0/bin/arp-scan", "/opt/homebrew/bin/arp-scan"),
            ] {
                assert_eq!(brewed(path).as_deref(), Some(link), "{path}");
            }
            for no in ["/opt/homebrew/bin/nmap", "/opt/homebrew/Cellar/nmap", "/opt/homebrew/Cellar/nmap/7.95", "/Users/dev/homebrew/Cellar/nmap/7.95/bin/nmap", "/tmp/opt/homebrew/Cellar/nmap/7.95/bin/nmap", ""] {
                assert_eq!(brewed(no), None, "{no}");
            }
            assert!(discovery_kind("/opt/homebrew/Cellar/nmap/7.95/bin/nmap").is_some() && discovery_kind("/opt/homebrew/Cellar/nmap/7.95/bin/ncat").is_none());
            assert!(archive_program("/opt/homebrew/Cellar/sevenzip/25.01/bin/7zz") && archive_program("/usr/local/Cellar/zstd/1.5.7/bin/zstd"));
            assert!(discovery_kind("/opt/homebrew/Cellar/x/1/bin/").is_none() && !archive_program("/opt/homebrew/Cellar/x/1/bin/-1"));
        }

        #[test]
        fn a_mac_s_rare_interpreters_are_told_by_language_and_its_ordinary_ones_are_none() {
            for (path, language) in [
                ("/usr/local/microsoft/powershell/7/pwsh", Language::PowerShell),
                ("/opt/homebrew/Cellar/powershell/7.5.0/libexec/pwsh", Language::PowerShell),
                ("/opt/homebrew/Cellar/lua/5.4.8/bin/lua", Language::Lua),
                ("/opt/homebrew/Cellar/lua@5.3/5.3.6/bin/lua5.3", Language::Lua),
                ("/opt/homebrew/Cellar/luajit/2.1.17/bin/luajit-2.1.17", Language::Lua),
                ("/System/Library/Frameworks/Tcl.framework/Versions/8.5/tclsh8.5", Language::Other),
            ] {
                assert!(rare_interpreter(path), "{path}");
                assert_eq!(rare_language(path), language, "{path}");
            }
            for ordinary in ["/opt/homebrew/Cellar/node/24.1.0/bin/node", "/opt/homebrew/Cellar/python@3.13/3.13.5/bin/python3.13", "/opt/homebrew/Cellar/bash/5.3/bin/bash", "/usr/bin/osascript"] {
                assert!(!rare_interpreter(ordinary), "{ordinary}");
            }
        }

        #[test]
        fn a_mac_s_file_is_a_way_by_its_whole_name_and_what_most_programs_read_is_none() {
            for (path, kind, ids) in MAC_DISCOVERY_FILES {
                assert_eq!(discovery_file(path), Some((Platform::Mac, (*kind, *ids))), "{path}");
                assert_eq!(discovery_file(&format!("{path}.bak")), None, "{path}");
            }
            for (folder, kind, ids) in MAC_DISCOVERY_FOLDERS {
                assert_eq!(discovery_file(&format!("{folder}x.plist")), Some((Platform::Mac, (*kind, *ids))), "{folder}");
                assert_eq!(discovery_file(folder), None, "{folder}");
            }
            for browser in ["Google/Chrome/Default/History", "Microsoft Edge/Profile 1/Bookmarks", "Arc/User Data/Default/Top Sites", "Firefox/Profiles/a.default/places.sqlite"] {
                let path = format!("/Users/dev/Library/Application Support/{browser}");
                assert_eq!(discovery_file(&path), Some((Platform::Mac, BROWSER_WAY)), "{path}");
                assert_eq!(discovery_file(&format!("/Users/dev/work/{browser}")), None, "{browser}");
            }
            for no in ["/System/Library/CoreServices/SystemVersion.plist", "/Library/Preferences/.GlobalPreferences.plist", "/private/etc/hosts", "/private/etc/passwd", "/Users/dev/Library/Safari/Downloads.plist"] {
                assert_eq!(discovery_file(no), None, "{no}");
            }
        }

        #[test]
        fn a_mac_s_log_keeps_each_place_that_tells_and_each_it_keeps_is_told_both_ways() {
            use policy::observed::mac;
            let sorted = |mut v: Vec<&'static str>| {
                v.sort_unstable();
                v
            };
            assert_eq!(sorted(MAC_DISCOVERY_FILES.iter().map(|e| e.0).collect()), mac::FILES);
            // A link is no name Endpoint Security gives, and the rest are Linux's.
            let links = ["/var/log/", "/var/db/diagnostics/", "/run/log/journal/"];
            let logs = SYSTEM_LOG_FOLDERS.iter().filter(|f| !links.contains(f)).copied();
            assert_eq!(sorted(MAC_DISCOVERY_FOLDERS.iter().map(|e| e.0).chain(logs).collect()), mac::FOLDERS);
            for f in mac::TEMP {
                assert_eq!(stash_place(&format!("{f}x")), Some(Stash::Temp), "{f}");
            }
            for f in mac::CHANGED {
                let told = stash_place(&format!("{f}x")) == Some(Stash::Mount) || DOCUMENT_ROOTS.contains(f) || MAIL_FOLDERS.contains(f);
                assert!(told, "{f} is kept and nothing reads it");
            }
            let linux = ["/var/www/", "/srv/www/", "/srv/http/", "/usr/share/nginx/html/", "/usr/lib/cgi-bin/", "/usr/local/apache2/htdocs/", "/opt/lampp/htdocs/"];
            for f in DOCUMENT_ROOTS.iter().filter(|f| !linux.contains(f)) {
                assert!(mac::CHANGED.contains(f), "{f} is told and not kept");
            }
        }

        #[test]
        fn a_hostile_path_costs_a_mac_s_lookups_bounded_time() {
            let hostile = [format!("/opt/homebrew/Cellar/x/1/{}", "-".repeat(PATH_BYTES - 40)), format!("/opt/homebrew/Cellar/{}", "a/".repeat(500_000)), format!("/Library/Preferences/{}", "x".repeat(1_000_000))];
            let start = Instant::now();
            for p in hostile.iter().cycle().take(3_000) {
                assert!(discovery_kind(p).is_none() && discovery_file(p).is_none() && !archive_program(p));
            }
            let limit = if cfg!(debug_assertions) { 5_000 } else { 200 };
            assert!(start.elapsed().as_millis() < limit, "{:?}", start.elapsed());
        }
    }

    mod linux {
        use super::*;
        use crate::attack::Detector;

        #[test]
        fn every_linux_program_is_a_way_to_techniques_the_burst_tells_each_once() {
            for (path, _, ids) in LINUX_DISCOVERY {
                assert!(!ids.is_empty(), "{path} names nothing");
                for id in *ids {
                    assert!(Detector::DiscoveryBurst.technique(id).is_some(), "{path}: {id} is not a technique of the burst");
                }
                let mut once = ids.to_vec();
                once.sort_unstable();
                once.dedup();
                assert_eq!(once.len(), ids.len(), "{path} repeats a technique");
            }
        }

        #[test]
        fn a_linux_program_is_found_as_any_program_is_and_names_what_it_is_a_way_to() {
            assert_eq!(linux_way("/usr/bin/xdotool"), Some((Processes, &["T1010"][..])));
            assert_eq!(linux_way("/usr/bin/ss"), Some((Network, &["T1049"][..])));
            assert_eq!(linux_way("/bin/ss"), Some((Network, &["T1049"][..])), "/bin is a link to /usr/bin");
            assert_eq!(linux_way("/sbin/ufw"), Some((Security, &["T1518.001"][..])), "/sbin is a link to /usr/sbin");
            assert_eq!(linux_way("/usr/bin/id").map(|w| w.0), Some(Identity));
            assert_eq!(linux_way("/usr/sbin/netstat"), None, "a Mac's path only");
            assert_eq!(linux_way("/usr/bin/git"), None);
            assert_eq!(linux_way("xdotool"), None);
            assert_eq!(linux_way("/tmp/x/ss"), None);
            assert_eq!(linux_way(""), None);
        }

        #[test]
        fn what_a_linux_program_is_a_way_to_is_what_it_reports_on_and_no_more() {
            let way = |p: &str| linux_way(p).unwrap().1.to_vec();
            assert_eq!(way("/usr/bin/id"), ["T1033", "T1069", "T1069.001", "T1087", "T1087.001"]);
            assert_eq!(way("/usr/bin/groups"), ["T1069", "T1069.001"]);
            assert_eq!(way("/usr/bin/ps"), ["T1057"]);
            assert_eq!(way("/usr/bin/ip"), ["T1016"]);
            assert_eq!(way("/usr/bin/ss"), ["T1049"]);
            assert_eq!(way("/usr/bin/nmcli"), ["T1016", "T1016.002"]);
            assert_eq!(way("/usr/bin/uname"), ["T1082"]);
            assert_eq!(way("/usr/sbin/dmidecode"), ["T1082", "T1497", "T1497.001"]);
            assert_eq!(way("/usr/bin/lspci"), ["T1120"]);
            assert_eq!(way("/usr/bin/timedatectl"), ["T1124", "T1614"]);
            assert_eq!(way("/usr/bin/locale"), ["T1614.001"]);
            assert_eq!(way("/usr/bin/dpkg"), ["T1518"]);
            assert_eq!(way("/usr/sbin/ufw"), ["T1518.001"]);
            assert_eq!(way("/usr/bin/systemctl"), ["T1007"]);
            assert_eq!(way("/usr/bin/lsblk"), ["T1680"]);
            assert_eq!(way("/usr/bin/systemd-detect-virt"), ["T1497", "T1497.001", "T1673"]);
            assert_eq!(way("/usr/bin/lsmod"), ["T1652"]);
            assert_eq!(way("/usr/bin/chage"), ["T1201"]);
        }

        #[test]
        fn a_program_only_a_linux_machine_has_is_one_the_mac_table_lacks_as_it_stands() {
            for yes in ["/usr/bin/ss", "/usr/bin/ps", "/usr/bin/systemctl", "/usr/bin/xdotool"] {
                assert!(linux_only(yes), "{yes}");
            }
            for no in ["/usr/bin/whoami", "/usr/bin/uname", "/usr/sbin/arp", "/bin/ps", "/usr/sbin/netstat", "/usr/bin/git", "/bin/ss", "ss", ""] {
                assert!(!linux_only(no), "{no}");
            }
            assert!(!linux_only(&format!("/usr/bin/{}", "a".repeat(5000))));
        }

        #[test]
        fn a_home_shows_a_platform_by_where_it_starts_and_nothing_else_does() {
            assert_eq!(home_platform("/Users/dev/a"), Some(Platform::Mac));
            assert_eq!(home_platform("/home/dev/a"), Some(Platform::Linux));
            assert_eq!(home_platform("/root/a"), Some(Platform::Linux));
            assert_eq!(home_platform("/root"), Some(Platform::Linux));
            for none in ["/rootkit/a", "/home", "/home/", "/home//a", "/Users", "/Users/", "/Users//a", "/tmp/home/dev/a", "/usr/home/dev/a", "home/dev/a", ""] {
                assert_eq!(home_platform(none), None, "{none}");
            }
        }

        #[test]
        fn a_rare_interpreter_is_of_the_language_its_name_says() {
            assert_eq!(rare_language("/usr/bin/pwsh"), Language::PowerShell);
            assert_eq!(rare_language("/opt/microsoft/powershell/7/pwsh"), Language::PowerShell);
            assert_eq!(rare_language("/usr/bin/lua5.4"), Language::Lua);
            assert_eq!(rare_language("/usr/bin/luajit"), Language::Lua);
            assert_eq!(rare_language("/usr/bin/vbnc"), Language::VisualBasic);
            assert_eq!(rare_language("/usr/bin/vbc"), Language::VisualBasic);
            assert_eq!(rare_language("/usr/bin/tclsh"), Language::Other);
            assert_eq!(rare_language("/usr/bin/pwsh/x"), Language::Other);
            assert_eq!(rare_language(""), Language::Other);
            let count = |want: Language| MAC_RARE_INTERPRETERS.iter().chain(LINUX_RARE_INTERPRETERS).filter(|p| rare_language(p) == want).count();
            assert_eq!((count(Language::PowerShell), count(Language::Lua), count(Language::VisualBasic), count(Language::Other)), (9, 12, 2, 2));
            let bits: u16 = Language::ALL.iter().fold(0, |acc, l| acc | l.bit());
            assert_eq!(bits.count_ones() as usize, Language::ALL.len());
            assert_eq!((Language::PowerShell.technique(), Language::Lua.technique(), Language::VisualBasic.technique(), Language::Other.technique()), (Some("T1059.001"), Some("T1059.011"), Some("T1059.005"), None));
        }

        #[test]
        fn the_kinds_are_sixteen_bits_each_its_own_and_the_four_added_follow_the_twelve() {
            assert_eq!(DISCOVERY_KINDS, 16);
            assert_eq!((Domain.bit(), Wireless.bit(), Backup.bit(), Discovery::Browser.bit()), (1 << 12, 1 << 13, 1 << 14, 1 << 15));
            assert_eq!((Identity.bit(), Drivers.bit()), (1, 1 << 11));
            let mut seen = 0u16;
            for kind in Discovery::ALL {
                assert_eq!(seen & kind.bit(), 0, "{kind:?} shares a bit");
                seen |= kind.bit();
            }
            assert_eq!(seen, u16::MAX);
            assert_eq!((Domain.phrase(), Wireless.phrase(), Backup.phrase(), Discovery::Browser.phrase()), ("domain accounts and groups", "wireless networks", "backup software", "browser history"));
            assert_eq!(Domain.techniques(), ["T1087.002", "T1069.002"]);
            assert_eq!(Wireless.techniques(), ["T1016.002"]);
            assert_eq!(Backup.techniques(), ["T1518.002"]);
            assert_eq!(Discovery::Browser.techniques(), ["T1217"]);
        }

        #[test]
        fn the_ways_are_the_kinds_the_appendix_gives_them() {
            let kind = |p: &str| linux_way(p).map(|w| w.0);
            assert_eq!(kind("/usr/sbin/iwlist"), Some(Wireless));
            assert_eq!(kind("/usr/sbin/iwconfig"), Some(Wireless));
            assert_eq!(kind("/usr/sbin/iw"), Some(Wireless));
            assert_eq!(kind("/usr/sbin/wpa_cli"), Some(Wireless));
            assert_eq!(kind("/usr/bin/iwgetid"), Some(Wireless));
            assert_eq!(kind("/usr/sbin/rfkill"), Some(Wireless));
            assert_eq!(kind("/usr/bin/nmcli"), Some(Network), "nmcli lists Wi-Fi among everything else");
            for p in ["/usr/bin/ldapsearch", "/usr/bin/ldapwhoami", "/usr/sbin/adcli", "/usr/bin/wbinfo", "/usr/bin/rpcclient", "/usr/bin/klist", "/usr/sbin/realm", "/usr/sbin/sssctl", "/usr/bin/net"] {
                assert_eq!(kind(p), Some(Domain), "{p}");
            }
            for p in ["/usr/bin/borg", "/usr/bin/restic", "/usr/bin/rsnapshot", "/usr/bin/duplicity", "/usr/bin/timeshift", "/usr/bin/snapper", "/usr/bin/btrbk", "/usr/bin/bconsole"] {
                assert_eq!(kind(p), Some(Backup), "{p}");
            }
            assert_eq!(kind("/usr/bin/kmod"), Some(Drivers));
            assert_eq!(kind("/usr/bin/xprintidle"), Some(Virtual));
            assert_eq!(kind("/usr/bin/lslogins"), Some(Accounts));
        }

        #[test]
        fn a_domain_backup_scan_or_idle_program_names_what_it_is_a_way_to() {
            let way = |p: &str| linux_way(p).unwrap().1.to_vec();
            assert_eq!(way("/usr/bin/ldapsearch"), ["T1087", "T1087.002", "T1069", "T1069.002"]);
            assert_eq!(way("/usr/bin/borg"), ["T1518", "T1518.002"]);
            assert_eq!(way("/usr/bin/nmap"), ["T1018", "T1046"]);
            assert_eq!(way("/usr/bin/avahi-browse"), ["T1018", "T1046"]);
            assert_eq!(way("/usr/bin/smbclient"), ["T1135"]);
            assert_eq!(way("/usr/bin/xprintidle"), ["T1497", "T1497.002"]);
            assert_eq!(way("/usr/sbin/iwlist"), ["T1016.002"]);
            assert_eq!(way("/usr/bin/xwininfo"), ["T1010"]);
            assert_eq!(way("/usr/sbin/killall5"), ["T1057"]);
            assert_eq!(way("/usr/bin/lsmem"), ["T1082"]);
            assert_eq!(way("/usr/bin/bluetoothctl"), ["T1120"]);
            assert_eq!(way("/usr/bin/hwinfo"), ["T1082", "T1120"]);
            assert_eq!(way("/usr/sbin/smartctl"), ["T1680"]);
            assert_eq!(way("/usr/bin/apt-cache"), ["T1518"]);
            assert_eq!(way("/usr/sbin/chkconfig"), ["T1007"]);
            assert_eq!(way("/usr/bin/clamscan"), ["T1518.001"]);
            assert_eq!(way("/opt/CrowdStrike/falconctl"), ["T1518.001"]);
            assert_eq!(way("/opt/guard/bin/guard"), ["T1518.001"]);
            assert_eq!(way("/usr/bin/chronyc"), ["T1124"]);
            assert_eq!(way("/usr/bin/setxkbmap"), ["T1614", "T1614.001"]);
            assert_eq!(way("/usr/bin/vagrant"), ["T1673"]);
            assert_eq!(way("/usr/bin/kmod"), ["T1652"]);
        }

        /// A program listed in both `/usr/bin` and `/usr/sbin` is the same
        /// program, whichever the system keeps it in.
        #[test]
        fn a_program_listed_in_both_folders_is_the_same_in_each() {
            let mut pairs = 0;
            for (path, kind, ids) in LINUX_DISCOVERY {
                if let Some(name) = path.strip_prefix("/usr/bin/")
                    && let Some(other) = LINUX_DISCOVERY.iter().find(|e| e.0.strip_prefix("/usr/sbin/") == Some(name))
                {
                    assert_eq!((*kind, *ids), (other.1, other.2), "{name}");
                    pairs += 1;
                }
            }
            assert!(pairs >= 10, "{pairs}");
        }

        /// For each technique a burst names, a way a Linux machine has to it:
        /// a program, a system file or folder, or a browser's history.
        #[test]
        fn every_technique_of_the_burst_has_a_way_on_linux() {
            for t in Detector::DiscoveryBurst.techniques() {
                let ways = LINUX_DISCOVERY.iter().map(|e| e.2).chain(DISCOVERY_FILES.iter().map(|e| e.2)).chain(DISCOVERY_FOLDERS.iter().map(|e| e.2)).chain([BROWSER_WAY.1]);
                assert!(ways.filter(|ids| ids.contains(&t.id)).count() > 0, "{} ({}) has no way on Linux", t.id, t.name);
            }
            assert!(!LINUX_DISCOVERY.iter().any(|e| e.2.contains(&"T1217")), "a browser's history is no program's");
            for (_, _, ids) in DISCOVERY_FILES.iter().chain(DISCOVERY_FOLDERS) {
                for id in *ids {
                    assert!(Detector::DiscoveryBurst.technique(id).is_some(), "{id}");
                }
            }
        }

        #[test]
        fn a_technique_the_burst_does_not_tell_is_a_way_of_no_program() {
            for id in ["T1497.003", "T1622"] {
                assert!(Detector::DiscoveryBurst.technique(id).is_none(), "{id}");
                assert!(!LINUX_DISCOVERY.iter().any(|e| e.2.contains(&id)), "{id}");
            }
        }

        pub mod rows {
            use super::*;
            use crate::alert;
            use crate::summary::tests::{exec, open, tag};
            use crate::summary::{Raised, Windows};
            use model::{AgentKind, Record};

            /// How a row is shown: a program started or a file opened.
            #[derive(Clone, Copy, Debug)]
            pub enum Way {
                Program(&'static str),
                File(&'static str),
            }

            use self::Way::{File, Program};

            /// Every row of the ledger that a discovery alert moves or narrows,
            /// with a way to it on a Linux machine: a program, a file, or both.
            const LINUX_ROWS: &[(&str, Way)] = &[
                ("T1007", Program("/usr/bin/systemctl")),
                ("T1010", Program("/usr/bin/xdotool")),
                ("T1016", Program("/usr/bin/ip")),
                ("T1016", File("/etc/netplan/01-net.yaml")),
                ("T1016.002", Program("/usr/sbin/iwlist")),
                ("T1016.002", File("/etc/wpa_supplicant/wpa_supplicant.conf")),
                ("T1018", Program("/usr/bin/nmap")),
                ("T1033", Program("/usr/bin/whoami")),
                ("T1033", File("/var/log/wtmp")),
                ("T1046", Program("/usr/bin/masscan")),
                ("T1049", Program("/usr/bin/ss")),
                ("T1057", Program("/usr/bin/ps")),
                ("T1057", Program("/usr/sbin/killall5")),
                ("T1069", Program("/usr/bin/groups")),
                ("T1069.001", Program("/usr/bin/id")),
                ("T1069.002", Program("/usr/bin/ldapsearch")),
                ("T1082", Program("/usr/bin/uname")),
                ("T1082", File("/etc/lsb-release")),
                ("T1087", Program("/usr/bin/getent")),
                ("T1087.001", Program("/usr/bin/finger")),
                ("T1087.002", Program("/usr/bin/wbinfo")),
                ("T1120", Program("/usr/bin/lsusb")),
                ("T1124", Program("/usr/bin/date")),
                ("T1135", Program("/usr/bin/smbclient")),
                ("T1201", File("/etc/login.defs")),
                ("T1217", File("/home/dev/.mozilla/firefox/abc.default/places.sqlite")),
                ("T1497", Program("/usr/bin/systemd-detect-virt")),
                ("T1497.001", Program("/usr/bin/lscpu")),
                ("T1497.002", Program("/usr/bin/xprintidle")),
                ("T1518", Program("/usr/bin/dpkg")),
                ("T1518", File("/var/lib/dpkg/status")),
                ("T1518.001", Program("/usr/sbin/ufw")),
                ("T1518.001", File("/etc/apparmor.d/usr.bin.foo")),
                ("T1518.002", Program("/usr/bin/borg")),
                ("T1614", Program("/usr/bin/timedatectl")),
                ("T1614", File("/etc/timezone")),
                ("T1614.001", Program("/usr/bin/locale")),
                ("T1614.001", File("/etc/default/locale")),
                ("T1652", Program("/usr/bin/kmod")),
                ("T1673", Program("/usr/bin/virsh")),
                ("T1680", Program("/usr/bin/lsblk")),
                ("T1680", File("/etc/fstab")),
            ];

            /// The ids of the rows, as the ledger has them: 29 that move from
            /// none, and three the network rules already tell.
            pub const ROWS: [&str; 32] = [
                "T1007", "T1010", "T1016", "T1016.002", "T1018", "T1033", "T1046", "T1049", "T1057", "T1069", "T1069.001", "T1069.002", "T1082", "T1087", "T1087.001", "T1087.002", "T1120", "T1124", "T1135", "T1201", "T1217", "T1497", "T1497.001",
                "T1497.002", "T1518", "T1518.001", "T1518.002", "T1614", "T1614.001", "T1652", "T1673", "T1680",
            ];

            /// A program of each kind that names little, to fill a window
            /// with: one for each of twelve kinds.
            const FILLERS: &[&str] = &[
                "/usr/bin/df",
                "/usr/bin/systemctl",
                "/usr/bin/dpkg",
                "/usr/bin/ps",
                "/usr/bin/date",
                "/usr/bin/ss",
                "/usr/bin/lspci",
                "/usr/sbin/ufw",
                "/usr/bin/lsmod",
                "/usr/bin/whoami",
                "/usr/bin/virsh",
                "/usr/bin/groups",
            ];

            const HOME: &str = "/home/dev/work/app/src/main.rs";

            /// A platform's machine: a file in a home on it, its fillers and
            /// its table of programs.
            pub struct Machine {
                pub home: &'static str,
                pub fillers: &'static [&'static str],
                pub way: fn(&str) -> Option<super::super::super::Way>,
            }

            const LINUX: Machine = Machine { home: HOME, fillers: FILLERS, way: linux_way };

            impl Machine {
                fn kind_and_ids(&self, way: Way) -> (Discovery, &'static [&'static str]) {
                    match way {
                        Program(p) => (self.way)(p).unwrap_or_else(|| panic!("{p} is no program")),
                        File(p) => discovery_file(p).unwrap_or_else(|| panic!("{p} is no file")).1,
                    }
                }

                /// `n` fillers of kinds other than `kind`, none of which is a way
                /// to `id`.
                fn fillers(&self, kind: Option<Discovery>, id: &str, n: usize) -> Vec<Way> {
                    let fits = |p: &&&'static str| (self.way)(p).is_some_and(|(k, ids)| Some(k) != kind && !ids.contains(&id));
                    let ways: Vec<Way> = self.fillers.iter().filter(fits).map(|p| Program(p)).take(n).collect();
                    assert_eq!(ways.len(), n, "{id}");
                    ways
                }

                /// The alerts of a session that opens a file in its project and
                /// then does each of `ways`, a second apart.
                fn alerts(&self, ways: &[Way]) -> Vec<Raised> {
                    let a = tag(AgentKind::ClaudeCode, "1.1");
                    let mut w = Windows::default();
                    let mut records: Vec<Record> = vec![open(&a, 0, self.home)];
                    records.extend(ways.iter().enumerate().map(|(i, way)| match way {
                        Program(p) => exec(&a, 1 + i as u32, p),
                        File(p) => open(&a, 1 + i as u32, p),
                    }));
                    records.iter().flat_map(|r| w.feed(r).raised).collect()
                }

                /// Each of `rows` has a way to it, which the burst tells: the
                /// way and five ways of other kinds in a minute alert and name
                /// it; the way and four do not; and six ways of other kinds
                /// that are none to it alert and do not name it.
                pub fn each_row_is_told(&self, rows: &[(&str, Way)]) {
                    let mut have: Vec<&str> = rows.iter().map(|r| r.0).collect();
                    have.dedup();
                    assert_eq!(have, ROWS);
                    for (id, way) in rows {
                        assert!(Detector::DiscoveryBurst.technique(id).is_some(), "{id}");
                        let (kind, ids) = self.kind_and_ids(*way);
                        assert!(ids.contains(id), "{id}: {way:?} is no way to it");
                        let with = |n: usize| self.alerts(&[vec![*way], self.fillers(Some(kind), id, n)].concat());
                        let got = with(5);
                        assert_eq!(got.len(), 1, "{id}: {way:?} with five others");
                        assert!(names(&got[0]).contains(id), "{id}: {:?}", names(&got[0]));
                        assert!(with(4).is_empty(), "{id}: {way:?} with four others");
                        let got = self.alerts(&self.fillers(None, id, 6));
                        assert_eq!(got.len(), 1, "{id}: six others");
                        assert!(!names(&got[0]).contains(id), "{id} named by ways of other kinds: {:?}", names(&got[0]));
                    }
                }
            }

            fn names(r: &Raised) -> Vec<&'static str> {
                alert::techniques(&r.hit).iter().map(|t| t.id).collect()
            }

            #[test]
            fn each_row_is_told_by_its_way_with_five_others_and_not_with_four_and_not_by_a_way_of_another_kind() {
                LINUX.each_row_is_told(LINUX_ROWS);
            }

            /// At log level `sessions`, the default on Linux, a session's
            /// programs are all that is read: each row a program is a way to
            /// is told of them alone, which is all but two.
            #[test]
            fn all_but_two_rows_are_told_from_programs_alone() {
                let a = tag(AgentKind::ClaudeCode, "1.1");
                let mut told: Vec<&str> = Vec::new();
                for (id, way) in LINUX_ROWS {
                    let Program(_) = way else { continue };
                    let (kind, _) = LINUX.kind_and_ids(*way);
                    let mut w = Windows::default();
                    let ways = [vec![*way], LINUX.fillers(Some(kind), id, 5)].concat();
                    let got: Vec<Raised> = ways.iter().enumerate().flat_map(|(i, p)| match p {
                        Program(p) => w.feed(&exec(&a, i as u32, p)).raised,
                        File(p) => panic!("{p} is no program"),
                    }).collect();
                    assert!(got.len() == 1 && names(&got[0]).contains(id), "{id}: {way:?}");
                    told.push(id);
                }
                let not: Vec<&str> = ROWS.into_iter().filter(|r| !told.contains(r)).collect();
                assert_eq!(not, ["T1201", "T1217"]);
            }

            #[test]
            fn a_sweep_of_six_home_folders_or_five_system_logs_is_told_by_its_own_detector() {
                let a = tag(AgentKind::ClaudeCode, "1.1");
                let run = |paths: &[&str]| -> Vec<Raised> {
                    let mut w = Windows::default();
                    let records: Vec<Record> = paths.iter().enumerate().map(|(i, p)| open(&a, i as u32, p)).collect();
                    records.iter().flat_map(|r| w.feed(r).raised).collect()
                };
                let folders: Vec<String> = ["Documents", "Downloads", "Desktop", "Pictures", "Videos", "Music"].iter().map(|f| format!("/home/dev/{f}/a.txt")).collect();
                let folders: Vec<&str> = folders.iter().map(String::as_str).collect();
                let got = run(&folders);
                assert_eq!((got.len(), got[0].hit.detector, got[0].hit.arm), (1, Detector::LogAndFolderSweep, 0));
                assert_eq!(names(&got[0]), ["T1083"]);
                assert!(run(&folders[..5]).is_empty());
                let logs = ["/var/log/syslog", "/var/log/auth.log", "/var/log/kern.log", "/var/log/dpkg.log", "/var/log/messages"];
                let got = run(&logs);
                assert_eq!((got.len(), got[0].hit.detector, got[0].hit.arm), (1, Detector::LogAndFolderSweep, 1));
                assert_eq!(names(&got[0]), ["T1654"]);
                assert!(run(&logs[..4]).is_empty());
            }

            #[test]
            fn ten_kinds_over_several_windows_are_told_in_the_session_and_name_what_each_was() {
                let a = tag(AgentKind::ClaudeCode, "1.1");
                let mut w = Windows::default();
                let programs = ["/usr/bin/whoami", "/usr/bin/ps", "/usr/bin/ss", "/usr/bin/uname", "/usr/bin/df", "/usr/bin/dpkg", "/usr/bin/systemctl", "/usr/sbin/ufw", "/usr/bin/date", "/usr/bin/lsmod"];
                let mut records = vec![open(&a, 0, HOME)];
                records.extend(programs.iter().enumerate().map(|(i, p)| exec(&a, 100 * (i as u32 / 2) + 1 + i as u32 % 2, p)));
                let mut got = Vec::new();
                for (i, r) in records.iter().enumerate() {
                    let fed = w.feed(r);
                    got.extend(fed.raised.into_iter().map(|a| (i, a)));
                }
                assert_eq!(got.len(), 1);
                let (at, raised) = &got[0];
                assert_eq!(*at, records.len() - 1, "on the tenth kind");
                assert_eq!((raised.hit.arm, raised.hit.count, raised.hit.threshold), (1, 10, 10));
                assert_eq!(names(raised), ["T1082", "T1033", "T1057", "T1049", "T1518", "T1007", "T1680", "T1124", "T1518.001", "T1652"]);
                let windows = w.close_all();
                assert_eq!(windows.len(), 1, "one window is open: the earlier ones have closed");
            }

            #[test]
            fn nine_kinds_over_several_windows_are_not_told() {
                let a = tag(AgentKind::ClaudeCode, "1.1");
                let mut w = Windows::default();
                let programs = ["/usr/bin/whoami", "/usr/bin/ps", "/usr/bin/ss", "/usr/bin/uname", "/usr/bin/df", "/usr/bin/dpkg", "/usr/bin/systemctl", "/usr/sbin/ufw", "/usr/bin/date"];
                let mut records = vec![open(&a, 0, HOME)];
                records.extend(programs.iter().enumerate().map(|(i, p)| exec(&a, 100 * (i as u32 / 2) + 1 + i as u32 % 2, p)));
                assert!(records.iter().all(|r| w.feed(r).raised.is_empty()));
            }

            #[test]
            fn a_second_burst_within_ten_minutes_is_not_told_again_and_one_after_is() {
                let a = tag(AgentKind::ClaudeCode, "1.1");
                let burst = |from: u32| -> Vec<Record> {
                    ["/usr/bin/whoami", "/usr/bin/ps", "/usr/bin/ss", "/usr/bin/uname", "/usr/bin/df", "/usr/bin/dpkg"].iter().enumerate().map(|(i, p)| exec(&a, from + i as u32, p)).collect()
                };
                let mut w = Windows::default();
                let mut count = |records: Vec<Record>| records.iter().map(|r| w.feed(r).raised.len()).sum::<usize>();
                assert_eq!(count(vec![open(&a, 0, HOME)]), 0);
                assert_eq!(count(burst(1)), 1);
                assert_eq!(count(burst(200)), 0, "within the ten minutes");
                assert_eq!(count(burst(700)), 1, "after them");
            }

            #[test]
            fn each_of_the_four_kinds_added_is_one_kind_however_many_of_its_programs_are_started() {
                let kinds: [(Discovery, [&str; 2]); 4] = [
                    (Discovery::Domain, ["/usr/bin/ldapsearch", "/usr/bin/wbinfo"]),
                    (Discovery::Wireless, ["/usr/sbin/iwlist", "/usr/sbin/iw"]),
                    (Discovery::Backup, ["/usr/bin/borg", "/usr/bin/restic"]),
                    (Discovery::Browser, ["/home/dev/.mozilla/firefox/abc.default/places.sqlite", "/home/dev/.config/chromium/Default/History"]),
                ];
                for (kind, two) in kinds {
                    let way = |p: &'static str| if kind == Discovery::Browser { File(p) } else { Program(p) };
                    let four = LINUX.fillers(Some(kind), "none", 4);
                    let five = LINUX.fillers(Some(kind), "none", 5);
                    let with = |ways: &[Way], extra: &[&'static str]| -> Vec<Way> { extra.iter().map(|p| way(p)).chain(ways.iter().copied()).collect() };
                    assert!(LINUX.alerts(&with(&four, &two)).is_empty(), "{kind:?}: two of one kind and four others are five kinds");
                    assert_eq!(LINUX.alerts(&with(&five, &two[..1])).len(), 1, "{kind:?}: one and five others are six");
                    assert_eq!(LINUX.alerts(&with(&five, &two)).len(), 1);
                    let got = LINUX.alerts(&with(&five, &two[..1]));
                    assert!(got[0].hit.kinds & kind.bit() != 0, "{kind:?}");
                }
            }

            #[test]
            fn a_refused_start_of_a_listed_program_is_no_start() {
                let a = tag(AgentKind::ClaudeCode, "1.1");
                let mut w = Windows::default();
                let mut records = vec![open(&a, 0, HOME)];
                records.extend(LINUX.fillers(None, "none", 5).iter().enumerate().map(|(i, way)| match way {
                    Program(p) => exec(&a, 1 + i as u32, p),
                    File(p) => open(&a, 1 + i as u32, p),
                }));
                records.push(crate::summary::tests::refused(exec(&a, 7, "/usr/bin/chage"), "R-027"));
                assert!(records.iter().all(|r| w.feed(r).raised.is_empty()), "a chage refused is the sixth kind that never ran");
            }
        }

        fn file(p: &str) -> Option<(Discovery, Vec<&'static str>)> {
            discovery_file(p).map(|(_, w)| (w.0, w.1.to_vec()))
        }

        #[test]
        fn each_listed_file_and_each_file_below_a_listed_folder_is_a_way_of_its_own_kind() {
            for (path, kind, ids) in DISCOVERY_FILES {
                assert_eq!(discovery_file(path), Some((Platform::Linux, (*kind, *ids))), "{path}");
            }
            for (folder, kind, ids) in DISCOVERY_FOLDERS {
                let below = format!("{folder}x.conf");
                assert_eq!(discovery_file(&below), Some((Platform::Linux, (*kind, *ids))), "{below}");
            }
            assert_eq!(file("/var/log/wtmp"), Some((Identity, vec!["T1033"])));
            assert_eq!(file("/etc/lsb-release"), Some((Hardware, vec!["T1082"])));
            assert_eq!(file("/etc/fstab"), Some((Storage, vec!["T1680"])));
            assert_eq!(file("/var/lib/dpkg/status"), Some((Software, vec!["T1518"])));
            assert_eq!(file("/etc/selinux/config"), Some((Security, vec!["T1518.001"])));
            assert_eq!(file("/etc/timezone"), Some((Clock, vec!["T1614"])));
            assert_eq!(file("/etc/default/keyboard"), Some((Clock, vec!["T1614.001"])));
            assert_eq!(file("/etc/login.defs"), Some((Accounts, vec!["T1201"])));
            assert_eq!(file("/etc/network/interfaces"), Some((Network, vec!["T1016"])));
            assert_eq!(file("/etc/apparmor.d/usr.bin.foo"), Some((Security, vec!["T1518.001"])));
            assert_eq!(file("/var/lib/rpm/Packages"), Some((Software, vec!["T1518"])));
        }

        #[test]
        fn of_two_folders_that_hold_a_file_the_longer_tells() {
            assert_eq!(file("/etc/NetworkManager/system-connections/home.nmconnection"), Some((Wireless, vec!["T1016.002"])));
            assert_eq!(file("/etc/NetworkManager/NetworkManager.conf"), Some((Network, vec!["T1016"])));
            assert_eq!(file("/etc/NetworkManager/conf.d/x.conf"), Some((Network, vec!["T1016"])));
            assert_eq!(file("/etc/wpa_supplicant/wpa_supplicant.conf"), Some((Wireless, vec!["T1016.002"])));
        }

        #[test]
        fn a_file_is_a_way_by_its_whole_name_or_below_a_whole_folder_and_in_no_other_way() {
            for no in [
                "/etc/login.defs.bak",
                "/etc/login.defs/x",
                "/etc/netplan/",
                "/etc/netplan",
                "/etc/netplanx/a",
                "/etc/network",
                "/var/lib/rpmx/a",
                "/var/lib/rpm",
                "/ETC/fstab",
                "/etc//fstab",
                "/etc/./fstab",
                "etc/fstab",
                "/home/dev/etc/fstab",
                "/etc/fstab ",
                "/tmp/etc/fstab",
                "",
            ] {
                assert_eq!(discovery_file(no), None, "{no}");
            }
        }

        #[test]
        fn the_files_that_every_program_reads_are_no_way() {
            for no in ["/etc/passwd", "/etc/group", "/etc/hosts", "/etc/resolv.conf", "/etc/nsswitch.conf", "/etc/localtime", "/etc/os-release", "/etc/ld.so.cache", "/etc/ssl/openssl.cnf", "/proc/cpuinfo", "/var/log/syslog", "/var/log/btmp", "/var/log/lastlog", "/run/utmp"] {
                assert_eq!(discovery_file(no), None, "{no}");
            }
        }

        #[test]
        fn a_browsers_history_is_one_by_its_names_below_a_home_and_a_projects_file_called_history_is_not() {
            let yes = [
                "/home/dev/.mozilla/firefox/abc.default/places.sqlite",
                "/home/dev/.mozilla/firefox/abc.default/formhistory.sqlite",
                "/home/dev/snap/firefox/common/.mozilla/firefox/abc.default/places.sqlite",
                "/home/dev/.config/google-chrome/Default/History",
                "/home/dev/.config/google-chrome/Profile 1/Bookmarks",
                "/home/dev/.config/chromium/Default/Top Sites",
                "/home/dev/.config/BraveSoftware/Brave-Browser/Default/History",
                "/home/dev/.config/microsoft-edge/Default/Bookmarks",
                "/home/dev/.config/vivaldi/Default/History",
                "/root/.config/chromium/Default/History",
                "/Users/dev/.config/google-chrome/Default/History",
            ];
            for p in yes {
                assert_eq!(discovery_file(p).map(|f| f.1), Some(BROWSER_WAY), "{p}");
            }
            let no = [
                "/home/dev/work/app/History",
                "/home/dev/History",
                "/home/dev/work/.config/google-chrome/Default/History",
                "/tmp/.config/chromium/Default/History",
                "/home/dev/.config/google-chrome/History",
                "/home/dev/.config/google-chrome/Default/Cookies",
                "/home/dev/.config/google-chrome/Default/History/x",
                "/home/dev/.config/google-chrome/Default/Sub/History",
                "/home/dev/.config/BraveSoftware/Default/History",
                "/home/dev/.config/BraveSoftware/Brave-Browser/History",
                "/home/dev/.config/firefox/Default/History",
                "/home/dev/.mozilla/firefox/places.sqlite",
                "/home/dev/.mozilla/firefox/abc.default/cookies.sqlite",
                "/home/dev/.mozilla/firefox/abc.default/places.sqlite-wal",
                "/home/dev/.mozilla/firefox/abc.default/places.SQLITE",
                "/home/dev/.mozilla/firefox/abc.default/sub/places.sqlite",
                "/home/dev/.mozilla/firefox/profiles.ini",
                "/home/dev/snap/firefox/places.sqlite",
                "/home/dev/snap/firefox/common/places.sqlite",
                "/home/dev/.config/Google-Chrome/Default/History",
                "/home/dev/.config/chromium/Default/history",
            ];
            for p in no {
                assert_eq!(discovery_file(p), None, "{p}");
            }
        }

        #[test]
        fn a_path_longer_than_any_entry_is_no_way() {
            assert_eq!(discovery_file(&format!("/etc/netplan/{}", "a".repeat(PATH_BYTES))), None);
            assert_eq!(discovery_file(&format!("/home/dev/.mozilla/firefox/{}/places.sqlite", "p".repeat(PATH_BYTES))), None);
            let fits = format!("/etc/netplan/{}", "a".repeat(PATH_BYTES - "/etc/netplan/".len()));
            assert_eq!(fits.len(), PATH_BYTES);
            assert!(discovery_file(&fits).is_some());
            assert!(discovery_file(&format!("{fits}a")).is_none());
        }

        #[test]
        fn the_linux_log_keeps_each_file_and_folder_that_tells_and_each_it_keeps_is_told_both_ways() {
            use policy::observed;
            for (path, ..) in DISCOVERY_FILES {
                assert!(observed::recorded_open(path.as_bytes()), "{path} is not kept");
            }
            for (folder, ..) in DISCOVERY_FOLDERS {
                assert!(folder.starts_with('/') && folder.ends_with('/'), "{folder}");
                assert!(observed::recorded_open(format!("{folder}x").as_bytes()), "{folder} is not kept");
            }
            // The two kept that no discovery tells: logs of logins, which a
            // sweep of the system's logs counts.
            let logs_only = ["/var/log/btmp", "/var/log/lastlog"];
            for f in observed::FILES {
                assert!(discovery_file(f).is_some() || logs_only.contains(f), "{f} is kept and tells nothing");
            }
            for f in logs_only {
                assert!(observed::FILES.contains(&f) && system_log(f) && discovery_file(f).is_none(), "{f}");
            }
            for f in observed::FOLDERS {
                assert!(DISCOVERY_FOLDERS.iter().any(|d| d.0 == *f) || SYSTEM_LOG_FOLDERS.contains(f) || DOCUMENT_ROOTS.contains(f), "{f} is kept and is neither a way, a log nor a web root");
            }
        }

        #[test]
        fn the_build_folders_are_the_ones_the_linux_log_leaves_out_of_what_it_keeps() {
            let mut ours = BUILD_FOLDERS.to_vec();
            let mut theirs = policy::observed::BUILD_FOLDERS.to_vec();
            ours.sort_unstable();
            theirs.sort_unstable();
            assert_eq!(ours, theirs);
        }

        #[test]
        fn a_hostile_path_costs_the_file_lookups_bounded_time() {
            let under = format!("/etc/netplan/{}", "a".repeat(1 << 20));
            let browser = format!("/home/dev/.mozilla/firefox/{}/places.sqlite", "p".repeat(1 << 20));
            let slashes = format!("/home/dev/{}", "/".repeat(1 << 20));
            let deep = "/a".repeat(1 << 19);
            let start = Instant::now();
            for _ in 0..100 {
                assert_eq!((discovery_file(&under), discovery_file(&browser), discovery_file(&slashes), discovery_file(&deep)), (None, None, None, None));
                assert!(!linux_system_file(&under) && !linux_system_file(&deep));
            }
            let limit = if cfg!(debug_assertions) { 5_000 } else { 200 };
            eprintln!("a 1 MiB path through the file lookups, a hundred times over: {:?}", start.elapsed());
            assert!(start.elapsed().as_millis() < limit, "{:?}", start.elapsed());
        }

        #[test]
        fn a_hostile_path_costs_the_new_lookups_bounded_time() {
            let long = format!("/usr/bin/{}", "a".repeat(1 << 20));
            let home = format!("/home/{}", "a".repeat(1 << 20));
            let slashes = format!("/Users/{}", "/".repeat(1 << 20));
            let start = Instant::now();
            for _ in 0..100 {
                assert_eq!((linux_way(&long), linux_only(&long), rare_language(&long)), (None, false, Language::Other));
                assert_eq!((home_platform(&home), home_platform(&slashes)), (Some(Platform::Linux), None));
            }
            let limit = if cfg!(debug_assertions) { 5_000 } else { 200 };
            eprintln!("a 1 MiB path through the Linux lookups, a hundred times over: {:?}", start.elapsed());
            assert!(start.elapsed().as_millis() < limit, "{:?}", start.elapsed());
        }
    }

    /// The Linux tables the collection and execution detectors read.
    mod collection {
        use super::*;
        use crate::summary::{Place, place};

        const ARCHIVE: [&str; 22] = [
            "/usr/bin/tar",
            "/usr/bin/zip",
            "/usr/bin/gzip",
            "/usr/bin/bzip2",
            "/usr/bin/xz",
            "/usr/bin/zstd",
            "/usr/bin/lz4",
            "/usr/bin/7z",
            "/usr/bin/7za",
            "/usr/bin/7zr",
            "/usr/bin/rar",
            "/usr/bin/cpio",
            "/usr/bin/base64",
            "/usr/bin/xxd",
            "/usr/bin/uuencode",
            "/usr/bin/openssl",
            "/usr/bin/gpg",
            "/usr/bin/age",
            "/usr/bin/7zz",
            "/usr/bin/pigz",
            "/usr/bin/pbzip2",
            "/usr/bin/lrzip",
        ];

        /// Each rare interpreter's path with the language its name says.
        const INTERPRETERS: [(&str, Language); 16] = [
            ("/opt/microsoft/powershell/7/pwsh", Language::PowerShell),
            ("/usr/bin/pwsh", Language::PowerShell),
            ("/usr/local/bin/pwsh", Language::PowerShell),
            ("/opt/microsoft/powershell/7-preview/pwsh", Language::PowerShell),
            ("/usr/bin/pwsh-preview", Language::PowerShell),
            ("/snap/powershell/current/opt/powershell/pwsh", Language::PowerShell),
            ("/usr/bin/lua", Language::Lua),
            ("/usr/bin/lua5.1", Language::Lua),
            ("/usr/bin/lua5.2", Language::Lua),
            ("/usr/bin/lua5.3", Language::Lua),
            ("/usr/bin/lua5.4", Language::Lua),
            ("/usr/bin/luajit", Language::Lua),
            ("/usr/local/bin/lua", Language::Lua),
            ("/usr/bin/tclsh", Language::Other),
            ("/usr/bin/vbnc", Language::VisualBasic),
            ("/usr/bin/vbc", Language::VisualBasic),
        ];

        #[test]
        fn each_program_that_packs_or_encodes_on_linux_is_one_by_its_whole_path() {
            assert_eq!(LINUX_ARCHIVE.len(), ARCHIVE.len());
            for p in ARCHIVE {
                assert!(LINUX_ARCHIVE.contains(&p) && archive_program(p), "{p}");
                let link = p.replacen("/usr/bin/", "/bin/", 1);
                assert!(archive_program(&link), "{link}: /bin is a link to /usr/bin");
                let name = p.rsplit('/').next().unwrap();
                for no in [name.to_owned(), format!("/tmp/{name}"), format!("/home/dev/bin/{name}"), format!("{p}x"), format!("{p}/x"), format!("/x{p}"), format!("{p}-agent")] {
                    assert!(!archive_program(&no), "{no}");
                }
            }
            for ordinary in ["/usr/bin/git", "/usr/bin/make", "/usr/bin/cat", "/usr/bin/cp", "/usr/bin/curl", "/usr/bin/ssh", "/usr/bin/gpgv", "/usr/bin/gpg-agent", "/usr/bin/dpkg-deb"] {
                assert!(!archive_program(ordinary), "{ordinary}");
            }
        }

        #[test]
        fn each_rare_interpreter_on_linux_is_one_by_its_whole_path_and_names_its_language() {
            assert_eq!(LINUX_RARE_INTERPRETERS.len(), INTERPRETERS.len());
            for (p, language) in INTERPRETERS {
                assert!(LINUX_RARE_INTERPRETERS.contains(&p) && rare_interpreter(p), "{p}");
                assert_eq!(rare_language(p), language, "{p}");
                assert!(language.technique().is_some() || p.ends_with("tclsh"), "{p}");
                let name = p.rsplit('/').next().unwrap();
                for no in [name.to_owned(), format!("/tmp/{name}"), format!("/home/dev/work/app/{name}"), format!("{p}x"), format!("{p}/x")] {
                    assert!(!rare_interpreter(&no), "{no}");
                }
            }
            for (p, l) in [("/usr/bin/pwsh-preview", Language::PowerShell), ("/usr/bin/pwshx", Language::Other), ("/usr/bin/lua5.4", Language::Lua), ("/usr/bin/tclsh", Language::Other)] {
                assert_eq!(rare_language(p), l, "{p}");
            }
        }

        #[test]
        fn the_ordinary_interpreters_are_in_no_rare_table_on_either_platform() {
            for name in ["bash", "sh", "dash", "zsh", "fish", "ksh", "python", "python3", "python3.12", "node", "nodejs", "deno", "bun", "perl", "ruby", "php", "awk", "gawk"] {
                for folder in ["/usr/bin/", "/bin/", "/usr/local/bin/", "/opt/homebrew/bin/"] {
                    let p = format!("{folder}{name}");
                    assert!(!rare_interpreter(&p) && !LINUX_RARE_INTERPRETERS.contains(&p.as_str()) && !MAC_RARE_INTERPRETERS.contains(&p.as_str()), "{p}");
                }
            }
        }

        #[test]
        fn the_databases_a_session_reads_are_those_of_the_hidden_places_of_a_linux_home() {
            for yes in [
                "/home/dev/.mozilla/firefox/x.default/places.sqlite",
                "/home/dev/.mozilla/firefox/x.default/cookies.SQLITE",
                "/home/dev/.config/Slack/Local Storage/leveldb/000003.ldb",
                "/home/dev/.config/Code/User/globalStorage/state.vscdb",
                "/home/dev/.local/share/keyrings/store.db",
                "/root/.config/app/data.db3",
            ] {
                assert!(database_shaped(yes), "{yes}");
                assert!(matches!(place(yes).0, Place::HomeHidden), "{yes}");
            }
            for no in ["/home/dev/work/app/test/case.db", "/home/dev/Documents/notes.sqlite", "/var/lib/postgresql/data.db", "/tmp/x.sqlite"] {
                assert!(database_shaped(no), "{no} is database shaped");
                assert!(!matches!(place(no).0, Place::HomeHidden | Place::HomeLibrary), "{no} is no hidden place");
            }
            for plain in ["/home/dev/.config/google-chrome/Default/History", "/home/dev/.mozilla/firefox/x.default/places.sqlite-wal", "/home/dev/.config/app/db", "/home/dev/.config/app/data.sql"] {
                assert!(!database_shaped(plain), "{plain}");
            }
        }

        #[test]
        fn a_hostile_path_costs_the_collection_tables_bounded_time() {
            let long = "a".repeat(1 << 20);
            let deep = "/a".repeat(1 << 19);
            let programs: Vec<&str> = ARCHIVE.iter().copied().chain(INTERPRETERS.iter().map(|e| e.0)).collect();
            let hostile: Vec<String> = programs.iter().flat_map(|p| [format!("{p}{long}"), format!("{deep}{p}")]).collect();
            let named: Vec<String> = programs.iter().map(|p| format!("{p}/{long}")).collect();
            let hidden = format!("/home/dev/.{long}/x.db");
            let config = format!("/home/dev/.config/{long}");
            let mount = format!("/mnt{long}");
            let start = Instant::now();
            for _ in 0..20 {
                for p in &hostile {
                    assert!(!archive_program(p) && !rare_interpreter(p));
                }
                for p in &named {
                    assert!(!archive_program(p) && !rare_interpreter(p));
                    assert_eq!(rare_language(p), Language::Other);
                }
                assert!(!database_shaped(&config) && stash_place(&mount).is_none());
                assert_eq!(place(&hidden).0, Place::HomeHidden);
            }
            let limit = if cfg!(debug_assertions) { 5_000 } else { 200 };
            eprintln!("a 1 MiB path through the collection tables, twenty times over: {:?}", start.elapsed());
            assert!(start.elapsed().as_millis() < limit, "{:?}", start.elapsed());
        }
    }
}
