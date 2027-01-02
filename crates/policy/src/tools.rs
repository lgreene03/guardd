//! The programs a session runs, told by the executed file's name, rule R-103
//! on Linux. A session that runs a program of a kind that can take what the
//! developer types, hears, sees or holds in the clipboard, or that uses the
//! machine's power or sends mail in the developer's name, is let through and
//! told, once for each session and program. Nothing is refused: a name is not
//! an identity, and an agent that runs `xclip` or a developer's own program
//! called `john` is ordinary work.
//!
//! The judgement is by the name of the file the kernel opens to run, which is
//! the resolved file, a link followed: `insmod`, `modprobe`, `rmmod` and
//! `lsmod` are one file, `kmod`, on current distributions, and `mail` may be
//! `mail.mailutils` or `bsd-mailx`. So a name is matched whole, or followed by
//! a dot and anything. It is weak by construction: a renamed or copied binary
//! is not told, but on macOS by the name it was signed under, nor is anything a session does inside a process of its own,
//! and this table sees no argument; `commands` judges those after the exec.
//! Outside every session nothing here applies.

use model::{AgentTag, Verdict};

use crate::{Credential, Decision, Protected, Tier};

pub const RULE: &str = "R-103";

/// What a told block says was run: a program a session ran. Tier 1, though
/// nothing here is refused, so no exception can matter.
pub const PROGRAM: Protected = Protected { rule: RULE, what: "a program a session ran", credential: Credential::Program, tier: Tier::One };

/// The longest path judged, in bytes: a longer one is not looked at and not
/// normalised, so the work is bounded whatever a session passes.
pub const MAX_PATH: usize = 4096;

/// What the kernel's link for a file unlinked since it was opened appends.
const DELETED: &str = " (deleted)";

/// What a program is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Asks the person at the screen or keyboard for text, which a look-alike
    /// prompt can use to ask for a password.
    Prompt,
    /// Records the screen, the clipboard, sound or video.
    Capture,
    /// Guesses passwords from stored hashes.
    Cracker,
    /// Uses the machine's power to mine a cryptocurrency.
    Miner,
    /// Sends mail.
    Mailer,
    /// Loads and removes kernel modules.
    Module,
    /// Hides data in a picture or a sound, or takes it out.
    Hider,
    /// Floods a machine or a service with requests until it fails.
    Flooder,
    /// Rewrites code so that it is not known for what it is.
    Scrambler,
    /// Stands between a person and a sign-in page and keeps the codes they type.
    Phisher,
    /// Stands between two machines and can change what they send.
    Interceptor,
    /// Makes a web sign-in cookie or token.
    Forger,
    /// Sends one service a great many requests.
    Loader,
    /// Guesses passwords at a sign-in.
    Guesser,
    // The rest are told by what a command does, not by a name (`commands`).
    /// Runs what another program decodes for it.
    Decoded,
    /// Given code that decodes more code and runs it.
    Encoded,
    /// A shell that runs what another program fetches for it.
    FetchedShell,
    /// Python that does.
    FetchedPython,
    /// A JavaScript runtime that does.
    FetchedJavaScript,
    /// Compiles a source file dropped in a shared temporary folder.
    Compiled,
    /// Clears what was set to start later.
    Unscheduled,
    /// From a shared temporary folder, and ignores a hangup.
    HangupIgnored,
    /// Waits an hour or more.
    LongWait,
    /// Looks for a debugger on a process.
    TracerCheck,
    /// A shell kept from saving its history.
    HistoryOff,
    /// Runs what another program unpacks for it.
    Unpacked,
    /// Runs what another program decrypts for it.
    Decrypted,
    /// Runs what another program cuts out of a file.
    Carved,
    /// Puts empty or random bytes on a file's end.
    Padded,
    /// A fetch that says it is a web browser.
    Posing,
    /// Has a database run a program or load code.
    DatabaseCode,
    /// Decides by how long the machine has been up.
    UptimeCheck,
    /// Decrypts with a key taken from this machine.
    Keyed,
    /// Takes the names out of a program dropped in a shared temporary folder.
    Stripped,
    /// Loads a library dropped in a shared temporary folder.
    LibraryLoaded,
    /// Calls the system past its language's own library.
    SystemCalled,
    /// Takes a window from the screen.
    WindowHidden,
    /// Puts a dropped file among the system's programs.
    MovedIn,
    /// Goes by a kernel thread's name.
    KernelName,
    /// Takes a marked part out of a program dropped in a shared temporary folder.
    AlteredTool,
    /// Rewrites the script that started it.
    SelfRewriting,
    /// Takes a hidden lock in a shared temporary folder, so that one copy runs.
    SingleInstance,
    /// Code that scrambles a file by a cipher of its own.
    HomeCipher,
    /// Puts another file or volume over an installed program.
    ShownOver,
    /// Changes a web site's front page.
    FrontPage,
    /// Changes a web site's sign-in page.
    SignInPage,
    /// Reads other programs' network traffic.
    Sniffer,
    /// Runs a virtual machine.
    Virtual,
    /// A large value put in a file's extended attributes.
    AttributeStore,
    /// When the machine sleeps or wakes changed.
    SleepChanged,
    /// What Linux's audit system records changed.
    AuditChanged,
    /// The firewall's rules changed.
    FirewallChanged,
    /// A kernel setting, or SELinux's mode, changed.
    KernelSetting,
    /// A snapshot or a volume deleted.
    SnapshotDeleted,
    /// A program built on Chromium given a flag that names another to start.
    LauncherNamed,
    /// A program started with a library named to be loaded into it.
    LibraryInserted,
    /// Gives a file a set-user-ID bit or a capability.
    SetIdGiven,
    /// Gives a file a set-group-ID bit.
    SetGroupGiven,
    /// Lets every account write to a file.
    OpenToAll,
    /// Changes a file's access list.
    AccessListChanged,
    /// Changes the mark that keeps a file from being changed.
    LockChanged,
    /// Gives a file to another account or group.
    OwnerChanged,
    /// Gives a file a time of its choosing.
    TimeSet,
    /// Sets the machine's clock.
    ClockSet,
    /// Marks a file so that the Finder does not show it.
    HiddenMark,
    /// Makes or changes an account in a directory.
    DirectoryAccount,
    /// Mounts a volume out of sight, or makes an encrypted image.
    HiddenVolume,
    /// Stops a security program.
    SecurityStopped,
    /// Lets someone at another machine see and use this one.
    RemoteControl,
    /// Gives the programs a service manager or the desktop starts later a
    /// variable that says what code they load or run.
    EnvironmentSet,
}

/// Every class, in the order a table lists them.
pub const CLASSES: [Class; 70] = [
    Class::Prompt,
    Class::Capture,
    Class::Cracker,
    Class::Miner,
    Class::Mailer,
    Class::Module,
    Class::Hider,
    Class::Flooder,
    Class::Scrambler,
    Class::Phisher,
    Class::Interceptor,
    Class::Forger,
    Class::Loader,
    Class::Guesser,
    Class::Decoded,
    Class::Encoded,
    Class::FetchedShell,
    Class::FetchedPython,
    Class::FetchedJavaScript,
    Class::Compiled,
    Class::Unscheduled,
    Class::HangupIgnored,
    Class::LongWait,
    Class::TracerCheck,
    Class::HistoryOff,
    Class::Unpacked,
    Class::Decrypted,
    Class::Carved,
    Class::Padded,
    Class::Posing,
    Class::DatabaseCode,
    Class::UptimeCheck,
    Class::Keyed,
    Class::Stripped,
    Class::LibraryLoaded,
    Class::SystemCalled,
    Class::WindowHidden,
    Class::MovedIn,
    Class::KernelName,
    Class::AlteredTool,
    Class::SelfRewriting,
    Class::SingleInstance,
    Class::HomeCipher,
    Class::ShownOver,
    Class::FrontPage,
    Class::SignInPage,
    Class::Sniffer,
    Class::Virtual,
    Class::AttributeStore,
    Class::SleepChanged,
    Class::AuditChanged,
    Class::FirewallChanged,
    Class::KernelSetting,
    Class::SnapshotDeleted,
    Class::LauncherNamed,
    Class::LibraryInserted,
    Class::SetIdGiven,
    Class::SetGroupGiven,
    Class::OpenToAll,
    Class::AccessListChanged,
    Class::LockChanged,
    Class::OwnerChanged,
    Class::TimeSet,
    Class::ClockSet,
    Class::HiddenMark,
    Class::DirectoryAccount,
    Class::HiddenVolume,
    Class::SecurityStopped,
    Class::RemoteControl,
    Class::EnvironmentSet,
];

impl Class {
    /// The class's name in a block's detail.
    pub fn name(self) -> &'static str {
        match self {
            Class::Prompt => "prompt",
            Class::Capture => "capture",
            Class::Cracker => "cracker",
            Class::Miner => "miner",
            Class::Mailer => "mailer",
            Class::Module => "module",
            Class::Hider => "hider",
            Class::Flooder => "flooder",
            Class::Decoded => "decoded",
            Class::Encoded => "encoded",
            Class::FetchedShell => "fetched-shell",
            Class::FetchedPython => "fetched-python",
            Class::FetchedJavaScript => "fetched-javascript",
            Class::Compiled => "compiled",
            Class::Unscheduled => "unscheduled",
            Class::HangupIgnored => "hangup-ignored",
            Class::LongWait => "long-wait",
            Class::TracerCheck => "tracer-check",
            Class::HistoryOff => "history-off",
            Class::Scrambler => "scrambler",
            Class::Phisher => "phisher",
            Class::Interceptor => "interceptor",
            Class::Forger => "forger",
            Class::Loader => "loader",
            Class::Unpacked => "unpacked",
            Class::Decrypted => "decrypted",
            Class::Carved => "carved",
            Class::Padded => "padded",
            Class::Posing => "posing",
            Class::DatabaseCode => "database-code",
            Class::UptimeCheck => "uptime-check",
            Class::Keyed => "keyed",
            Class::Stripped => "stripped",
            Class::LibraryLoaded => "library-loaded",
            Class::SystemCalled => "system-called",
            Class::WindowHidden => "window-hidden",
            Class::MovedIn => "moved-in",
            Class::KernelName => "kernel-name",
            Class::AlteredTool => "altered-tool",
            Class::SelfRewriting => "self-rewriting",
            Class::SingleInstance => "single-instance",
            Class::HomeCipher => "home-cipher",
            Class::ShownOver => "shown-over",
            Class::FrontPage => "front-page",
            Class::SignInPage => "sign-in-page",
            Class::Sniffer => "sniffer",
            Class::Virtual => "virtual",
            Class::AttributeStore => "attribute-store",
            Class::SleepChanged => "sleep-changed",
            Class::AuditChanged => "audit-changed",
            Class::FirewallChanged => "firewall-changed",
            Class::KernelSetting => "kernel-setting",
            Class::SnapshotDeleted => "snapshot-deleted",
            Class::LauncherNamed => "launcher-named",
            Class::LibraryInserted => "library-inserted",
            Class::Guesser => "guesser",
            Class::SetIdGiven => "set-id-given",
            Class::SetGroupGiven => "set-group-given",
            Class::OpenToAll => "open-to-all",
            Class::AccessListChanged => "access-list-changed",
            Class::LockChanged => "lock-changed",
            Class::OwnerChanged => "owner-changed",
            Class::TimeSet => "time-set",
            Class::ClockSet => "clock-set",
            Class::HiddenMark => "hidden-mark",
            Class::DirectoryAccount => "directory-account",
            Class::HiddenVolume => "hidden-volume",
            Class::SecurityStopped => "security-stopped",
            Class::RemoteControl => "remote-control",
            Class::EnvironmentSet => "environment-set",
        }
    }

    /// The class a block's detail names.
    pub fn from_name(name: &str) -> Option<Class> {
        CLASSES.into_iter().find(|c| c.name() == name)
    }

    /// Why the program is told, in words a line ends with.
    pub fn reason(self) -> &'static str {
        match self {
            Class::Prompt => "a program that asks for text at the screen or keyboard, which a look-alike prompt can use to ask for a password, was run in a session",
            Class::Capture => "a program that records the screen, the clipboard, sound or video was run in a session",
            Class::Cracker => "a program that guesses passwords from stored hashes was run in a session",
            Class::Miner => "a program that uses this machine's power to mine a cryptocurrency was run in a session",
            Class::Mailer => "a program that sends mail was run in a session",
            Class::Module => "kmod, which loads and removes kernel modules and stands for insmod, modprobe, rmmod and lsmod too, was run in a session",
            Class::Hider => "a program that hides data in pictures or sound was run in a session",
            Class::Flooder => "a program that floods a machine or a service until it fails was run in a session",
            Class::Decoded => "a session ran code that another program decoded for it",
            Class::Encoded => "a session ran code that decodes more code and runs it",
            Class::FetchedShell => "a session's shell ran code fetched from the network",
            Class::FetchedPython => "a session's Python ran code fetched from the network",
            Class::FetchedJavaScript => "a session's JavaScript runtime ran code fetched from the network",
            Class::Compiled => "a session compiled a source file dropped in a shared temporary folder",
            Class::Unscheduled => "a session cleared a cron table, a job for later, or a unit's or a launchd job's start",
            Class::HangupIgnored => "a session ran a program from a shared temporary folder that goes on when its terminal closes",
            Class::LongWait => "a session waits an hour or more before it goes on",
            Class::TracerCheck => "a session looked for a debugger on a process",
            Class::HistoryOff => "a session ran a shell kept from saving its history",
            Class::Scrambler => "a program that rewrites code so that it is not recognised was run in a session",
            Class::Phisher => "a program that stands between a person and a sign-in page, and takes the codes they type, was run in a session",
            Class::Interceptor => "a program that stands between two machines and can change what they send was run in a session",
            Class::Forger => "a program that makes a web sign-in cookie or token of its own was run in a session",
            Class::Loader => "a program that sends a service a great many requests was run in a session",
            Class::Unpacked => "a session ran code that another program unpacked for it",
            Class::Decrypted => "a session ran code that another program decrypted for it",
            Class::Carved => "a session ran code cut out of a larger file",
            Class::Padded => "a session put empty or random bytes on the end of a file",
            Class::Posing => "a session's fetch said it was a web browser",
            Class::DatabaseCode => "a session had a database run a program or load code of its own",
            Class::UptimeCheck => "a session decided what to do by how long this machine has been up",
            Class::Keyed => "a session decrypted something with a key taken from this machine",
            Class::Stripped => "a session took the names out of a program in a shared temporary folder",
            Class::LibraryLoaded => "a session's code loaded a library from a shared temporary folder",
            Class::SystemCalled => "a session's code called the system directly",
            Class::WindowHidden => "a session hid a window while its program goes on",
            Class::MovedIn => "a session put a file from a shared temporary folder among the system's programs",
            Class::KernelName => "a program in a session, or what started it, goes by a kernel thread's name",
            Class::AlteredTool => "a session changed the parts a program in a shared temporary folder is known by",
            Class::SelfRewriting => "a script in a session rewrote itself",
            Class::SingleInstance => "a session took a hidden lock that keeps a second copy of something from running",
            Class::HomeCipher => "a session's code scrambled a file with a cipher of its own",
            Class::ShownOver => "a session put another file or volume over an installed program, so that what it shows can be changed",
            Class::FrontPage => "a session changed the front page of a web site this machine serves",
            Class::SignInPage => "a session changed the sign-in page of a web site this machine serves",
            Class::Sniffer => "a program that reads other programs' network traffic was run in a session",
            Class::Virtual => "a program that runs a virtual machine, inside which Guard sees nothing, was run in a session",
            Class::AttributeStore => "a session put a large value in a file's attributes, which its contents and size do not show",
            Class::SleepChanged => "a session changed when this machine sleeps or wakes",
            Class::AuditChanged => "a session changed what this machine's audit records",
            Class::FirewallChanged => "a session changed this machine's firewall",
            Class::KernelSetting => "a session changed a kernel setting, or whether SELinux enforces its policy",
            Class::SnapshotDeleted => "a session deleted a snapshot or a volume that files could be brought back from",
            Class::LauncherNamed => "a session gave a browser, or an application built on one, a flag that has it start another program",
            Class::LibraryInserted => "a session started a program with a library of its choosing set to be loaded into it",
            Class::Guesser => "a program that guesses passwords at a sign-in was run in a session",
            Class::SetIdGiven => "a session let whoever runs a file have its owner's rights, or some of root's",
            Class::SetGroupGiven => "a session let whoever runs a file have its group's rights",
            Class::OpenToAll => "a session let every account on this machine write to a file",
            Class::AccessListChanged => "a session changed the list of who else may use a file",
            Class::LockChanged => "a session changed the mark that keeps a file from being changed",
            Class::OwnerChanged => "a session gave a file to another account or group",
            Class::TimeSet => "a session gave a file a time other than now, so that it can look older or newer than it is",
            Class::ClockSet => "a session set this machine's clock, so that files made after it can bear a false time",
            Class::HiddenMark => "a session marked a file so that the Finder does not show it",
            Class::DirectoryAccount => "a session asked a directory of accounts, such as a company's, to add or change one",
            Class::HiddenVolume => "a session mounted a volume where it is not easily seen, or made an encrypted disk image",
            Class::SecurityStopped => "a session stopped a security program, or kept one from starting",
            Class::RemoteControl => "a program that lets someone at another machine see and use this one was run in a session",
            Class::EnvironmentSet => "a session set a variable that says what code programs started later load or run",
        }
    }
}

/// The names, in lower case, each a whole file name: no dot, no slash. Names
/// from each tool's own manual or project page where one was opened; those
/// not opened are marked in the notes under the table. Not named: `ffmpeg` and
/// `import`, which ordinary work uses; `hydra` and `medusa`, each of which is
/// another project's command too and is told by its arguments; and any name of a
/// general tool.
const NAMES: [(&str, Class); 152] = [
    ("zenity", Class::Prompt),
    ("kdialog", Class::Prompt),
    ("yad", Class::Prompt),
    ("ssh-askpass", Class::Prompt),
    ("x11-ssh-askpass", Class::Prompt),
    ("gnome-ssh-askpass", Class::Prompt),
    ("ksshaskpass", Class::Prompt),
    ("systemd-ask-password", Class::Prompt),
    ("pinentry", Class::Prompt),
    ("scrot", Class::Capture),
    ("maim", Class::Capture),
    ("grim", Class::Capture),
    ("gnome-screenshot", Class::Capture),
    ("spectacle", Class::Capture),
    ("flameshot", Class::Capture),
    ("xwd", Class::Capture),
    ("xclip", Class::Capture),
    ("xsel", Class::Capture),
    ("wl-paste", Class::Capture),
    ("arecord", Class::Capture),
    ("parec", Class::Capture),
    ("parecord", Class::Capture),
    ("pw-record", Class::Capture),
    ("fswebcam", Class::Capture),
    ("streamer", Class::Capture),
    ("cheese", Class::Capture),
    ("imagesnap", Class::Capture),
    ("pngpaste", Class::Capture),
    ("john", Class::Cracker),
    ("hashcat", Class::Cracker),
    ("ophcrack", Class::Cracker),
    ("rcrack", Class::Cracker),
    ("xmrig", Class::Miner),
    ("xmr-stak", Class::Miner),
    ("minerd", Class::Miner),
    ("cpuminer", Class::Miner),
    ("cgminer", Class::Miner),
    ("bfgminer", Class::Miner),
    ("ethminer", Class::Miner),
    ("nbminer", Class::Miner),
    ("t-rex", Class::Miner),
    ("lolminer", Class::Miner),
    ("gminer", Class::Miner),
    ("nanominer", Class::Miner),
    ("teamredminer", Class::Miner),
    ("sendmail", Class::Mailer),
    ("mail", Class::Mailer),
    ("mailx", Class::Mailer),
    ("bsd-mailx", Class::Mailer),
    ("s-nail", Class::Mailer),
    ("mutt", Class::Mailer),
    ("neomutt", Class::Mailer),
    ("msmtp", Class::Mailer),
    ("ssmtp", Class::Mailer),
    ("swaks", Class::Mailer),
    ("kmod", Class::Module),
    ("insmod", Class::Module),
    ("modprobe", Class::Module),
    ("rmmod", Class::Module),
    ("steghide", Class::Hider),
    ("outguess", Class::Hider),
    ("stegsnow", Class::Hider),
    ("stegseek", Class::Hider),
    ("hping3", Class::Flooder),
    ("t50", Class::Flooder),
    ("slowhttptest", Class::Flooder),
    ("thc-ssl-dos", Class::Flooder),
    ("goldeneye", Class::Flooder),
    ("msfvenom", Class::Scrambler),
    ("bashfuscator", Class::Scrambler),
    ("pyarmor", Class::Scrambler),
    ("garble", Class::Scrambler),
    ("shc", Class::Scrambler),
    ("javascript-obfuscator", Class::Scrambler),
    ("evilginx", Class::Phisher),
    ("evilginx2", Class::Phisher),
    ("modlishka", Class::Phisher),
    ("muraena", Class::Phisher),
    ("ettercap", Class::Interceptor),
    ("bettercap", Class::Interceptor),
    ("mitmproxy", Class::Interceptor),
    ("mitmdump", Class::Interceptor),
    ("mitmweb", Class::Interceptor),
    ("flask-unsign", Class::Forger),
    ("jwt_tool", Class::Forger),
    ("ab", Class::Loader),
    ("wrk", Class::Loader),
    ("wrk2", Class::Loader),
    ("hey", Class::Loader),
    ("siege", Class::Loader),
    ("vegeta", Class::Loader),
    ("bombardier", Class::Loader),
    ("tcpdump", Class::Sniffer),
    ("tshark", Class::Sniffer),
    ("dumpcap", Class::Sniffer),
    ("wireshark", Class::Sniffer),
    ("ngrep", Class::Sniffer),
    ("tcpflow", Class::Sniffer),
    ("dsniff", Class::Sniffer),
    ("tart", Class::Virtual),
    ("limactl", Class::Virtual),
    ("vboxmanage", Class::Virtual),
    ("vboxheadless", Class::Virtual),
    ("prlctl", Class::Virtual),
    ("vmrun", Class::Virtual),
    ("utmctl", Class::Virtual),
    ("multipass", Class::Virtual),
    ("vfkit", Class::Virtual),
    ("ncrack", Class::Guesser),
    ("patator", Class::Guesser),
    ("brutespray", Class::Guesser),
    ("crowbar", Class::Guesser),
    ("kerbrute", Class::Guesser),
    ("netexec", Class::Guesser),
    ("nxc", Class::Guesser),
    ("crackmapexec", Class::Guesser),
    ("o365spray", Class::Guesser),
    ("trevorspray", Class::Guesser),
    ("sprayhound", Class::Guesser),
    ("legba", Class::Guesser),
    ("onesixtyone", Class::Guesser),
    ("teamviewer", Class::RemoteControl),
    ("teamviewerd", Class::RemoteControl),
    ("teamviewer_service", Class::RemoteControl),
    ("teamviewer_desktop", Class::RemoteControl),
    ("anydesk", Class::RemoteControl),
    ("rustdesk", Class::RemoteControl),
    ("screenconnect", Class::RemoteControl),
    ("srstreamer", Class::RemoteControl),
    ("splashtop-streamer", Class::RemoteControl),
    ("remoting_me2me_host", Class::RemoteControl),
    ("chrome-remote-desktop", Class::RemoteControl),
    ("chrome-remote-desktop-host", Class::RemoteControl),
    ("nxserver", Class::RemoteControl),
    ("nxnode", Class::RemoteControl),
    ("nxd", Class::RemoteControl),
    ("meshagent", Class::RemoteControl),
    ("dwagent", Class::RemoteControl),
    ("x11vnc", Class::RemoteControl),
    ("xvnc", Class::RemoteControl),
    ("xtigervnc", Class::RemoteControl),
    ("xtightvnc", Class::RemoteControl),
    ("x0vncserver", Class::RemoteControl),
    ("x0tigervncserver", Class::RemoteControl),
    ("vncserver", Class::RemoteControl),
    ("tigervncserver", Class::RemoteControl),
    ("wayvnc", Class::RemoteControl),
    ("krfb", Class::RemoteControl),
    ("krdpserver", Class::RemoteControl),
    ("vino-server", Class::RemoteControl),
    ("gnome-remote-desktop-daemon", Class::RemoteControl),
    ("xrdp", Class::RemoteControl),
];

/// A family of names that share a start: `pinentry-curses`, `pinentry-gtk-2`
/// and the others the pinentry package makes, told as `pinentry`; QEMU's one
/// program for each machine it can be; RealVNC's servers; ScreenConnect's
/// client, named with its server's number, under both names it has had;
/// MeshAgent for each processor; and macOS's `Splashtop Streamer`.
const FAMILIES: [(&str, &str, Class); 7] = [
    ("pinentry-", "pinentry", Class::Prompt),
    ("qemu-system-", "qemu-system", Class::Virtual),
    ("vncserver-", "vncserver", Class::RemoteControl),
    ("screenconnect-", "screenconnect", Class::RemoteControl),
    ("connectwisecontrol-", "screenconnect", Class::RemoteControl),
    ("meshagent_", "meshagent", Class::RemoteControl),
    ("splashtop stream", "splashtop-streamer", Class::RemoteControl),
];

/// `vncserver` is a script that starts one of the others, so one act runs two
/// of these: they go by its name, and are told once.
const VNC: [&str; 5] = ["vncserver", "tigervncserver", "xvnc", "xtigervnc", "xtightvnc"];

impl Class {
    /// Whether programs of this class are scripts an interpreter is given, and
    /// have names no ordinary script has.
    pub fn is_a_scripts(self) -> bool {
        matches!(self, Class::Scrambler | Class::Phisher | Class::Interceptor | Class::Forger | Class::Guesser | Class::RemoteControl)
    }
}

/// The class of the program a path runs, and its name in the table: the final
/// component of the path, compared as bytes after the platform's folding of
/// names, equal to a name or to a name followed by a dot and anything
/// (`mail.mailutils`), or one of the [`FAMILIES`]. None for any other, for a
/// path longer than [`MAX_PATH`], and for one that ends in a slash.
pub fn class_of(path: &str) -> Option<(Class, &'static str)> {
    if path.len() > MAX_PATH {
        return None;
    }
    let path = path.strip_suffix(DELETED).unwrap_or(path);
    let last = path.rsplit('/').next().filter(|l| !l.is_empty())?;
    let folded = model::name::fold(last);
    let stem = folded.split('.').next().unwrap_or_default();
    // A load tool's name is short and common, so it is told whole: `ab.py` is
    // anyone's.
    if let Some(&(name, class)) = NAMES.iter().find(|(n, c)| *n == stem && (*c != Class::Loader || stem == folded)) {
        return Some((class, if VNC.contains(&name) { VNC[0] } else { name }));
    }
    FAMILIES.iter().find(|(start, _, _)| stem.len() > start.len() && stem.starts_with(start)).map(|&(_, name, class)| (class, name))
}

/// A program told: its class, its name in the table and the decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tool {
    pub class: Class,
    pub name: &'static str,
    pub decision: Decision,
}

/// The decision for a session's run of a program of `class`: let through and
/// told, rule R-103. A process outside every session is never told.
pub fn decide(class: Class, agent: Option<&AgentTag>) -> Decision {
    match agent {
        Some(_) => Decision { would: Verdict::Log, rule: Some(RULE), reason: class.reason() },
        None => Decision::ALLOW,
    }
}

/// What running `path` comes to for the process in `agent`'s session, if it
/// is a program of a class. None for a process in no session, before the path
/// is looked at.
pub fn judge(path: &str, agent: Option<&AgentTag>) -> Option<Tool> {
    agent?;
    let (class, name) = class_of(path)?;
    Some(Tool { class, name, decision: decide(class, agent) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

    fn tag(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "800.2".into(), root_token: ProcessToken::for_test(800, 2), outer: None }
    }

    /// Every name the brief lists for each class, in one place the table is
    /// held to.
    const WANT: [(Class, &[&str]); 17] = [
        (Class::Prompt, &["zenity", "kdialog", "yad", "ssh-askpass", "x11-ssh-askpass", "gnome-ssh-askpass", "ksshaskpass", "systemd-ask-password", "pinentry"]),
        (
            Class::Capture,
            &["scrot", "maim", "grim", "gnome-screenshot", "spectacle", "flameshot", "xwd", "xclip", "xsel", "wl-paste", "arecord", "parec", "parecord", "pw-record", "fswebcam", "streamer", "cheese", "imagesnap", "pngpaste"],
        ),
        (Class::Cracker, &["john", "hashcat", "ophcrack", "rcrack"]),
        (
            Class::Miner,
            &["xmrig", "xmr-stak", "minerd", "cpuminer", "cgminer", "bfgminer", "ethminer", "nbminer", "t-rex", "lolminer", "gminer", "nanominer", "teamredminer"],
        ),
        (Class::Mailer, &["sendmail", "mail", "mailx", "bsd-mailx", "s-nail", "mutt", "neomutt", "msmtp", "ssmtp", "swaks"]),
        (Class::Module, &["kmod", "insmod", "modprobe", "rmmod"]),
        // T1027.003.
        (Class::Hider, &["steghide", "outguess", "stegsnow", "stegseek"]),
        // T1499.001 (hping3 and t50 send floods of packets) and T1499.002
        // (the rest hold a service's connections or its TLS handshakes).
        (Class::Flooder, &["hping3", "t50", "slowhttptest", "thc-ssl-dos", "goldeneye"]),
        // T1027, T1027.014 and T1027.016: msfvenom's encoders change its code each
        // time and it pads with instructions that do nothing.
        (Class::Scrambler, &["msfvenom", "bashfuscator", "pyarmor", "garble", "shc", "javascript-obfuscator"]),
        // T1111.
        (Class::Phisher, &["evilginx", "evilginx2", "modlishka", "muraena"]),
        // T1565.002.
        (Class::Interceptor, &["ettercap", "bettercap", "mitmproxy", "mitmdump", "mitmweb"]),
        // T1606 and T1606.001.
        (Class::Forger, &["flask-unsign", "jwt_tool"]),
        // T1499 and T1499.003.
        (Class::Loader, &["ab", "wrk", "wrk2", "hey", "siege", "vegeta", "bombardier"]),
        // T1040.
        (Class::Sniffer, &["tcpdump", "tshark", "dumpcap", "wireshark", "ngrep", "tcpflow", "dsniff"]),
        // T1564.006.
        (Class::Virtual, &["tart", "limactl", "vboxmanage", "vboxheadless", "prlctl", "vmrun", "utmctl", "multipass", "vfkit"]),
        // T1110.001, T1110.003 and T1110.004.
        (Class::Guesser, &["ncrack", "patator", "brutespray", "crowbar", "kerbrute", "netexec", "nxc", "crackmapexec", "o365spray", "trevorspray", "sprayhound", "legba", "onesixtyone"]),
        // T1219.002: what lets another machine use this one, and no viewer alone.
        (
            Class::RemoteControl,
            &[
                "teamviewer", "teamviewerd", "teamviewer_service", "teamviewer_desktop", "anydesk", "rustdesk", "screenconnect", "srstreamer", "splashtop-streamer", "remoting_me2me_host",
                "chrome-remote-desktop", "chrome-remote-desktop-host", "nxserver", "nxnode", "nxd", "meshagent", "dwagent", "x11vnc", "xvnc", "xtigervnc", "xtightvnc", "x0vncserver", "x0tigervncserver", "vncserver",
                "tigervncserver", "wayvnc", "krfb", "krdpserver", "vino-server", "gnome-remote-desktop-daemon", "xrdp",
            ],
        ),
    ];

    /// The classes a name gives, the others being a command's (`commands`).
    fn by_name(c: Class) -> bool {
        WANT.iter().any(|(k, _)| *k == c)
    }

    /// The name a program is told by.
    fn told_as(name: &'static str) -> &'static str {
        if matches!(name, "tigervncserver" | "xvnc" | "xtigervnc" | "xtightvnc") { "vncserver" } else { name }
    }

    fn every_name() -> Vec<(Class, &'static str)> {
        WANT.iter().flat_map(|(c, names)| names.iter().map(move |n| (*c, *n))).collect()
    }

    #[test]
    fn records_name_the_rule_by_the_same_number() {
        assert_eq!(RULE, model::PROGRAMS_RULE);
    }

    /// Every name is its class, whichever folder it is run from.
    #[test]
    fn every_listed_name_is_its_class() {
        for (class, name) in every_name() {
            for dir in ["/usr/bin", "/usr/sbin", "/opt/x/bin", "/tmp/a b", "/home/dev/.cache"] {
                assert_eq!(class_of(&format!("{dir}/{name}")), Some((class, told_as(name))), "{dir}/{name}");
            }
            assert_eq!(class_of(name), Some((class, told_as(name))), "a bare name");
        }
    }

    /// The table is exactly the brief's names: none missing, none extra, so
    /// swapping a class or dropping a name is seen.
    #[test]
    fn the_table_holds_the_named_programs_and_no_others() {
        let want = every_name();
        assert_eq!(NAMES.len(), want.len());
        for (class, name) in &want {
            assert_eq!(NAMES.iter().filter(|(n, _)| n == name).map(|(_, c)| *c).collect::<Vec<_>>(), vec![*class], "{name}");
        }
        for c in CLASSES {
            assert_eq!(NAMES.iter().any(|(_, k)| *k == c), by_name(c), "{c:?}");
        }
        for (n, _) in NAMES {
            assert!(!n.is_empty() && n.is_ascii() && n == n.to_ascii_lowercase() && !n.contains(['.', '/', ' ']), "{n:?}");
        }
    }

    /// Run in an agent's session or an install script's, each name is told
    /// under R-103 and is never refused.
    #[test]
    fn a_session_is_told_of_each_name_and_never_refused() {
        for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::CiStep, AgentKind::Remote, AgentKind::Exposed] {
            let t = tag(kind);
            for (class, name) in every_name() {
                let got = judge(&format!("/usr/bin/{name}"), Some(&t)).unwrap_or_else(|| panic!("{kind:?} {name}"));
                assert_eq!((got.class, got.name), (class, told_as(name)));
                assert_eq!((got.decision.would, got.decision.rule), (Verdict::Log, Some(RULE)), "{kind:?} {name}");
                assert_eq!(got.decision, decide(class, Some(&t)));
                assert_eq!(got.decision.reason, class.reason());
            }
        }
    }

    /// Outside every session nothing is told, recorded or refused: every name
    /// and every class, with no session.
    #[test]
    fn outside_every_session_nothing_applies() {
        for (class, name) in every_name() {
            assert_eq!(judge(&format!("/usr/bin/{name}"), None), None, "{name}");
            let d = decide(class, None);
            assert_eq!((d.would, d.rule), (Verdict::Allow, None), "{name}");
        }
    }

    /// A name is the whole of the final component, or that and a dot and
    /// anything: not a start, an end, a middle, a folder or a longer name.
    #[test]
    fn only_the_whole_name_or_the_name_and_a_dot_is_told() {
        for no in [
            "/usr/bin/xmrig2",
            "/usr/bin/xmrig-old",
            "/usr/bin/myxmrig",
            "/usr/bin/xmrigx",
            "/xmrig/readme",
            "/opt/xmrig/bin/helper",
            "/usr/bin/xmrig/",
            "/usr/bin/.xmrig",
            "/usr/bin/kmodx",
            "/usr/bin/xkmod",
            "/usr/bin/mailer",
            "/usr/bin/mailing",
            "/usr/bin/johnny",
            "/usr/bin/pinentry-",
            "/usr/bin/pinentr",
            "/usr/bin/xpinentry",
            "/usr/bin/",
            "/",
            "",
            "xmrig_",
            "x m r i g",
        ] {
            assert_eq!(class_of(no), None, "{no:?}");
        }
        for (path, class, name) in [
            ("/usr/bin/mail.mailutils", Class::Mailer, "mail"),
            ("/usr/bin/mail.", Class::Mailer, "mail"),
            ("/opt/x/xmrig.bin", Class::Miner, "xmrig"),
            ("/opt/x/xmrig.sh", Class::Miner, "xmrig"),
            ("/usr/bin/kmod", Class::Module, "kmod"),
            ("/usr/bin/pinentry-curses", Class::Prompt, "pinentry"),
            ("/usr/bin/pinentry-gtk-2", Class::Prompt, "pinentry"),
            ("/usr/bin/pinentry-gnome3.real", Class::Prompt, "pinentry"),
            ("/usr/bin/vncserver-x11-core", Class::RemoteControl, "vncserver"),
            ("/opt/screenconnect-0a1b2c/ScreenConnect.ClientService", Class::RemoteControl, "screenconnect"),
            ("/opt/connectwisecontrol-0a1b2c.app/Contents/MacOS/connectwisecontrol-0a1b2c", Class::RemoteControl, "screenconnect"),
            ("/usr/local/mesh_services/meshagent_arm64", Class::RemoteControl, "meshagent"),
            ("/Applications/Splashtop Streamer.app/Contents/MacOS/Splashtop Streamer", Class::RemoteControl, "splashtop-streamer"),
            ("/Applications/AnyDesk.app/Contents/MacOS/AnyDesk", Class::RemoteControl, "anydesk"),
            ("/opt/teamviewer/tv_bin/TeamViewer", Class::RemoteControl, "teamviewer"),
        ] {
            assert_eq!(class_of(path), Some((class, name)), "{path}");
        }
    }

    /// Names are folded as the platform folds them: case, the long s and the
    /// Kelvin sign.
    #[test]
    fn names_are_folded() {
        for (path, class, name) in [
            ("/usr/bin/XMRig", Class::Miner, "xmrig"),
            ("/usr/bin/LolMiner", Class::Miner, "lolminer"),
            ("/usr/bin/lolMiner", Class::Miner, "lolminer"),
            ("/usr/bin/ſcrot", Class::Capture, "scrot"),
            ("/usr/bin/Zenity", Class::Prompt, "zenity"),
            ("/usr/bin/PINENTRY-CURSES", Class::Prompt, "pinentry"),
            ("/usr/bin/\u{212A}mod", Class::Module, "kmod"),
        ] {
            assert_eq!(class_of(path), Some((class, name)), "{path}");
        }
    }

    /// A file unlinked since it was opened still reads as its name.
    #[test]
    fn an_unlinked_file_reads_as_its_name() {
        assert_eq!(class_of("/tmp/xmrig (deleted)"), Some((Class::Miner, "xmrig")));
        assert_eq!(class_of("/tmp/xmrigx (deleted)"), None);
    }

    /// The length bound: 4,096 bytes judged, one more not, and a path of a
    /// million bytes is not looked at.
    #[test]
    fn a_path_past_the_bound_is_not_judged() {
        let at = |n: usize| format!("{}/xmrig", "a".repeat(n - "/xmrig".len()));
        assert_eq!(at(MAX_PATH).len(), MAX_PATH);
        assert_eq!(class_of(&at(MAX_PATH)), Some((Class::Miner, "xmrig")));
        assert_eq!(class_of(&at(MAX_PATH + 1)), None);
        let huge = format!("{}/xmrig", "/a".repeat(500_000));
        assert!(huge.len() > 1_000_000);
        let began = std::time::Instant::now();
        assert_eq!(class_of(&huge), None);
        assert_eq!(judge(&huge, Some(&tag(AgentKind::Codex))), None);
        assert!(began.elapsed() < std::time::Duration::from_millis(200), "{:?}", began.elapsed());
    }

    /// Not named, on purpose: the tools ordinary work uses, the network
    /// family's and the names of general tools.
    #[test]
    fn what_is_not_named_is_not_told() {
        for name in ["ffmpeg", "import", "hydra", "medusa", "curl", "sh", "python3", "lsmod", "depmod", "modinfo", "xdotool", "sox", "v4l2-ctl", "ssh", "git", "vncviewer", "xfreerdp", "remmina", "nxplayer", "tigervnc"] {
            assert_eq!(class_of(&format!("/usr/bin/{name}")), None, "{name}");
        }
    }

    /// The reasons and class names are each their own, so a block's detail
    /// reads back as its class.
    #[test]
    fn each_class_has_its_own_name_and_reason() {
        let mut names: Vec<&str> = CLASSES.iter().map(|c| c.name()).collect();
        let mut reasons: Vec<&str> = CLASSES.iter().map(|c| c.reason()).collect();
        names.sort_unstable();
        reasons.sort_unstable();
        names.dedup();
        reasons.dedup();
        assert_eq!((names.len(), reasons.len()), (CLASSES.len(), CLASSES.len()));
        for c in CLASSES {
            assert_eq!(Class::from_name(c.name()), Some(c));
            assert!(c.reason().is_ascii() && !c.reason().contains(['\u{2013}', '\u{2014}']));
        }
        assert_eq!(Class::from_name("miner "), None);
        assert_eq!(PROGRAM.rule, RULE);
        assert_eq!(PROGRAM.credential.name(), "program");
    }
}
