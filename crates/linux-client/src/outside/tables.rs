//! What the daemon keeps in the programs' maps, worked out from the
//! machine's own files: the listeners refused or told by their bound names,
//! the programs that serve terminal multiplexers and `ssh` masters, the
//! ports this machine's SSH server listens on and this machine's addresses,
//! the bus proxy's paths. Each is a pure function of what it is given, so
//! the daemon reads the files and these decide.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use super::progs::{R_INPUT, R_ROOT, R_ROOTLESS, R_SSH_AGENT, R_USER_MANAGER};
use super::record::{self, Program, Verdict};

/// The longest path a Unix socket can be bound to, `sun_path`'s 108 bytes
/// less its NUL (`include/uapi/linux/un.h`); the names map's key holds it
/// with its NUL, padded with zeroes.
pub const NAME_MAX: usize = 107;
pub const KEY_LEN: usize = 112;

/// The groups whose sockets make an account as good as root, the
/// installer's own list (`ROOT_GROUPS` in `packaging/linux/guard-setup.sh`): a
/// socket file a listener bound, in one of these groups, is told under R-027
/// when a session connects to it. Incus's documentation gives the group
/// `incus-admin` full access to its daemon through the local socket
/// (https://linuxcontainers.org/incus/docs/main/explanation/security/);
/// `incus`, which that page does not name, is kept too.
pub const ROOT_GROUPS: [&str; 6] = ["docker", "lxd", "incus", "incus-admin", "libvirt", "disk"];

/// The programs whose servers R-016 refuses a session that did not start
/// them, and sshd, whose logins' are R-007's, by their files as Ubuntu
/// installs them, each followed through its
/// links: tmux, screen and ssh (each found there on a test machine); Neovim,
/// which makes a server at its start and runs what `--remote-expr` sends (its
/// 0.9.5 `eval.txt` and `remote.txt`); Emacs, whose server `emacsclient
/// --eval` reaches once started (the Emacs manual's "Emacs Server"), at
/// `/usr/bin/emacs-gtk` in Ubuntu 24.04's package and `/usr/bin/emacs` the
/// name it is chosen by (unverified); Flatpak's bus proxy, whose listener
/// follows the session bus's verdict (`xdg-dbus-proxy(1)`: it listens at its
/// own path); and this machine's SSH server, whose login listens on the socket
/// its far side's agent is forwarded to, in `/tmp/ssh-` and ten characters, as
/// `agent.` and its process's number (OpenSSH 9.6p1's `session.c`, which
/// Ubuntu 24.04 ships), and on any socket the far side forwards here, each
/// refused to a session outside the login's own: its login's process runs
/// `/usr/sbin/sshd`, which forks with no exec after sshd's own exec with `-R`,
/// and from OpenSSH 9.8 `sshd-session`, at `/usr/lib/openssh/sshd-session` in
/// Debian's packaging, at `/usr/libexec/openssh/sshd-session` in Fedora's and
/// at `/usr/lib/ssh/sshd-session` in Arch's (each unverified, none on Ubuntu
/// 24.04).
pub const PROGRAMS: [(&str, Program); 11] = [
    ("/usr/bin/tmux", Program::Tmux),
    ("/usr/bin/screen", Program::Screen),
    ("/usr/bin/ssh", Program::Ssh),
    ("/usr/bin/nvim", Program::Nvim),
    ("/usr/bin/emacs", Program::Emacs),
    ("/usr/bin/emacs-gtk", Program::Emacs),
    ("/usr/bin/xdg-dbus-proxy", Program::BusProxy),
    ("/usr/sbin/sshd", Program::Sshd),
    ("/usr/lib/openssh/sshd-session", Program::Sshd),
    ("/usr/libexec/openssh/sshd-session", Program::Sshd),
    ("/usr/lib/ssh/sshd-session", Program::Sshd),
];

/// The daemon's settings for these tables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// The session bus's verdict: told where Guard's bus proxy is not
    /// installed, and refused where it is, sessions sent to it.
    pub bus: Verdict,
    /// Observe mode: every refusal becomes one recorded and let through.
    pub observe: bool,
    /// Test only: names refused under R-017 for a check's stand-ins.
    pub test_refused: Vec<String>,
    /// The homes `--home` names, which the homes map holds beside root's,
    /// those in `/home` and the accounts' (`reads::homes_of`).
    pub homes: Vec<String>,
    /// The exposed or the content switch is on: rootless Docker's and
    /// Podman's API sockets, and the other container engines', are named,
    /// for the stream program to refuse to an exposed or a content session,
    /// where the sockets as good as root are.
    pub root_sockets: bool,
    /// How the display, audio and accessibility servers are judged
    /// (`--input`): none for off, else told or refused.
    pub input: Option<Verdict>,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings { bus: Verdict::Told, observe: false, test_refused: Vec::new(), homes: Vec::new(), root_sockets: false, input: Some(Verdict::Told) }
    }
}

/// What `--input` says as the names' verdict: none where it is off.
pub fn input_verdict(s: policy::footholds::Setting) -> Option<Verdict> {
    use policy::footholds::Setting;
    match s {
        Setting::Off => None,
        Setting::Told => Some(Verdict::Told),
        Setting::Refused => Some(Verdict::Refused),
    }
}

/// The settings the daemon's configuration gives these tables.
pub fn settings_of(config: &crate::config::Config, root_sockets: bool) -> Settings {
    Settings {
        bus: config.session_bus,
        observe: config.mode == model::Mode::Observe,
        test_refused: config.test_refuse_sockets.clone(),
        homes: config.homes.clone(),
        root_sockets,
        input: input_verdict(config.input),
    }
}

/// One name the programs judge a listener by, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Named {
    pub path: String,
    pub rule: u32,
    pub verdict: Verdict,
    pub reason: &'static str,
}

pub const PRIVATE_REASON: &str = "the account's own service manager, which starts any program it is asked to, outside the session";
pub const BUS_REASON: &str = "the session bus, through which the account's service manager and the bus's other services start programs outside the session";
pub const GPG_REASON: &str = "gpg-agent's SSH socket, an SSH agent other than Guard's, which hands a session the use of every key loaded in it";
pub const GPG_MAIN_REASON: &str =
    "gpg-agent's own socket, through which a session can have it sign or decrypt with the developer's keys; told, not refused";

/// How many names the names map holds (`load.rs`).
pub const NAMES_MAX: usize = 4096;
pub const ROOT_REASON: &str = "a socket whose daemon trusts every caller with root";
pub const ROOTLESS_REASON: &str = "rootless Docker's or Podman's API, whose daemon starts the containers it is asked for outside the session, with what of the home they are given";
pub const TEST_REASON: &str = "a socket a check names, refused as the user manager's is";
pub const DISPLAY_REASON: &str = "a display server's socket, through which a session can watch the screen and the keyboard, or send input, as the server allows";
pub const AUDIO_VIDEO_REASON: &str = "an audio and video server's socket, through which a session can record the microphone, the camera or the screen, as the server allows";
pub const ACCESSIBILITY_REASON: &str = "the accessibility bus, through which a session can read what other applications show and send them input";

/// The names map's key for a path: its bytes, its NUL and zeroes after;
/// none for an empty path or one too long to be bound.
pub fn key(path: &[u8]) -> Option<[u8; KEY_LEN]> {
    if path.is_empty() || path.len() > NAME_MAX {
        return None;
    }
    let mut k = [0u8; KEY_LEN];
    k[..path.len()].copy_from_slice(path);
    Some(k)
}

/// What the programs are given for a verdict in this mode.
fn verdict(v: Verdict, observe: bool) -> Verdict {
    match (v, observe) {
        (Verdict::Refused, true) => Verdict::WouldRefuse,
        (v, _) => v,
    }
}

/// The names for the account `uid`, in its runtime folder, as the user manager
/// of a test machine bound them.
pub fn account_names(uid: u32, s: &Settings) -> Vec<Named> {
    let run = format!("/run/user/{uid}");
    let mut out = vec![
        Named { path: format!("{run}/systemd/private"), rule: R_USER_MANAGER, verdict: verdict(Verdict::Refused, s.observe), reason: PRIVATE_REASON },
        Named { path: bus_path(uid), rule: R_USER_MANAGER, verdict: verdict(s.bus, s.observe), reason: BUS_REASON },
        Named { path: format!("{run}/gnupg/S.gpg-agent.ssh"), rule: R_SSH_AGENT, verdict: verdict(Verdict::Refused, s.observe), reason: GPG_REASON },
        Named { path: format!("{run}/gnupg/S.gpg-agent"), rule: R_SSH_AGENT, verdict: Verdict::Told, reason: GPG_MAIN_REASON },
        Named { path: format!("{run}/gnupg/S.gpg-agent.extra"), rule: R_SSH_AGENT, verdict: Verdict::Told, reason: GPG_MAIN_REASON },
    ];
    // Rootless Docker's API, where its user service binds it, Podman's, where
    // its socket unit does, rootless Docker's own containerd, below its
    // execution root, and BuildKit's daemon, with the exposed or the content
    // switch on alone; by their documented places, none installed on Ubuntu
    // 24.04 by default, so unverified.
    if s.root_sockets {
        for path in [
            format!("{run}/docker.sock"),
            format!("{run}/podman/podman.sock"),
            format!("{run}/docker/containerd/containerd.sock"),
            format!("{run}/buildkit/buildkitd.sock"),
        ] {
            out.push(Named { path, rule: R_ROOTLESS, verdict: Verdict::Told, reason: ROOTLESS_REASON });
        }
    }
    out
}

/// With the exposed or the content switch on, the container engines' sockets that are not
/// in a runtime folder: nerdctl's rootless containerd and BuildKit's, as
/// RootlessKit's namespaces bind them, by the name bound, which the stream
/// program reads whatever mount namespace its caller is in, so a session that
/// enters those namespaces meets the same name; the same names are rootful
/// containerd's and BuildKit's, root's alone, so only a session as root could
/// reach them anyway; and Docker Desktop's, in each home of `homes`. Each
/// refused where the sockets as good as root are, as [`account_names`]'
/// rootless ones.
pub fn engine_names(homes: &[String], s: &Settings) -> Vec<Named> {
    if !s.root_sockets {
        return Vec::new();
    }
    let fixed = ["/run/containerd/containerd.sock".to_owned(), "/run/buildkit/buildkitd.sock".to_owned()];
    let desktop = homes.iter().map(|h| format!("{}/.docker/desktop/docker.sock", h.trim_end_matches('/')));
    fixed.into_iter().chain(desktop).map(|path| Named { path, rule: R_ROOTLESS, verdict: Verdict::Told, reason: ROOTLESS_REASON }).collect()
}

/// The homes of the accounts `uids`, as `/etc/passwd`'s text `passwd` gives
/// them, with `extra`, each once, in order: where Docker Desktop's socket
/// would be.
pub fn homes_of(extra: &[String], passwd: &str, uids: &[u32]) -> Vec<String> {
    let mut out: Vec<String> = passwd
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            let uid: u32 = f.get(2)?.parse().ok()?;
            let home = f.get(5)?;
            (uids.contains(&uid) && home.starts_with('/') && *home != "/").then(|| (*home).to_owned())
        })
        .chain(extra.iter().cloned())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The abstract name an X server binds beside its path, `@/tmp/.X11-unix/X`
/// and a number, which the kernel writes with a NUL byte for its `@`, with
/// any NUL bytes that follow it left off. Xorg and Xwayland bind it by
/// default, and libxcb connects to it before the path, so a session's
/// ordinary X connection is to this name. None for any other abstract name.
fn abstract_x(name: &[u8]) -> Option<&[u8]> {
    let end = name.iter().rposition(|c| *c != 0).map_or(0, |e| e + 1);
    let name = &name[..end];
    let number = name.strip_prefix(b"\0/tmp/.X11-unix/X")?;
    (!number.is_empty() && number.iter().all(u8::is_ascii_digit)).then_some(name)
}

/// Each listening path among the kernel's bound sockets (`diag.rs`), as
/// each listener bound it, by its bytes, and each abstract name of an X
/// server ([`abstract_x`]), with its NUL byte first; any other abstract name
/// left out, and any socket `outside` does not say a process outside every
/// session holds.
pub fn listening(bounds: &[crate::outside::diag::Bound], outside: impl Fn(u32) -> bool) -> Vec<Vec<u8>> {
    bounds
        .iter()
        .filter(|b| b.state == crate::outside::diag::LISTEN && outside(b.sock))
        .filter_map(|b| if b.name.first() == Some(&b'/') { Some(b.name.clone()) } else { abstract_x(&b.name).map(<[u8]>::to_vec) })
        .collect()
}

/// Whether `s` is a whole number: one digit or more, and nothing else.
fn number(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Why a listening path is a display, audio or accessibility server's
/// socket, by its last name and the folder it is in, each whole: the X
/// server's `X` and a number in `.X11-unix`; a Wayland compositor's `wayland-`
/// and a number, PipeWire's `pipewire-` and a number with `-manager` after it
/// or not, each in an account's runtime folder, `/run/user/` and a number;
/// PulseAudio's `native` in a folder `pulse`; and the accessibility bus, `bus`
/// alone, as a session with no X display names it, or a name that begins
/// `bus_` and goes on, in a folder `at-spi`. An abstract X name has its NUL
/// byte first and is read as the path it spells. None for any
/// other path, a lookalike among them. What a real desktop binds is
/// unverified: no desktop has been run with it, so each pattern is held to its
/// makers' documents and a stand-in listener.
pub fn input_reason(path: &str) -> Option<&'static str> {
    let (dir, base) = path.rsplit_once('/')?;
    let folder = dir.rsplit('/').next().unwrap_or("");
    let runtime = dir.strip_prefix("/run/user/").is_some_and(number);
    if folder == ".X11-unix" && base.strip_prefix('X').is_some_and(number) {
        return Some(DISPLAY_REASON);
    }
    if runtime && base.strip_prefix("wayland-").is_some_and(number) {
        return Some(DISPLAY_REASON);
    }
    if runtime && base.strip_prefix("pipewire-").is_some_and(|r| number(r.strip_suffix("-manager").unwrap_or(r))) {
        return Some(AUDIO_VIDEO_REASON);
    }
    if folder == "pulse" && base == "native" {
        return Some(AUDIO_VIDEO_REASON);
    }
    if folder == "at-spi" && (base == "bus" || base.strip_prefix("bus_").is_some_and(|r| !r.is_empty())) {
        return Some(ACCESSIBILITY_REASON);
    }
    None
}

/// The names to judge among the listeners found: gpg-agent's SSH socket
/// wherever it is, by its file's name, under R-007; a socket whose
/// file is in one of the root groups `root_gids`, told under R-027; and, set
/// by `--input`, a display, audio or accessibility server's, under R-035,
/// after those so that a name both is named by keeps R-027's where the
/// verdicts are alike. `gid` gives a path's group.
pub fn listener_names(paths: &[Vec<u8>], gid: impl Fn(&[u8]) -> Option<u32>, root_gids: &[u32], s: &Settings) -> Vec<Named> {
    let mut out = Vec::new();
    for raw in paths {
        // A name that is not UTF-8 is passed over alone.
        let Ok(p) = std::str::from_utf8(raw) else { continue };
        match p.rsplit('/').next() {
            Some("S.gpg-agent.ssh") => out.push(Named { path: p.to_owned(), rule: R_SSH_AGENT, verdict: verdict(Verdict::Refused, s.observe), reason: GPG_REASON }),
            Some("S.gpg-agent" | "S.gpg-agent.extra") => out.push(Named { path: p.to_owned(), rule: R_SSH_AGENT, verdict: Verdict::Told, reason: GPG_MAIN_REASON }),
            _ if gid(raw).is_some_and(|g| root_gids.contains(&g)) => out.push(Named { path: p.to_owned(), rule: R_ROOT, verdict: Verdict::Told, reason: ROOT_REASON }),
            _ => {}
        }
        if let (Some(v), Some(reason)) = (s.input, input_reason(p)) {
            out.push(Named { path: p.to_owned(), rule: R_INPUT, verdict: verdict(v, s.observe), reason });
        }
    }
    out
}

/// The names map: every account's names first, then a check's, then the
/// listeners', at most [`NAMES_MAX`], and how many listeners' names had no
/// room. A path named twice keeps the stricter verdict.
pub fn names(uids: &[u32], found: &[Named], s: &Settings) -> (BTreeMap<[u8; KEY_LEN], (u32, &'static str)>, usize) {
    let tests = s.test_refused.iter().map(|p| Named { path: p.clone(), rule: R_USER_MANAGER, verdict: verdict(Verdict::Refused, s.observe), reason: TEST_REASON });
    let all = uids.iter().flat_map(|u| account_names(*u, s)).chain(tests).chain(found.iter().cloned());
    let strict = |v: u32| u32::from(v & 0xff != Verdict::Told as u32);
    let mut out: BTreeMap<[u8; KEY_LEN], (u32, &'static str)> = BTreeMap::new();
    let mut dropped = 0;
    for n in all {
        let Some(k) = key(n.path.as_bytes()) else { continue };
        let code = record::code(n.rule, n.verdict);
        match out.get(&k) {
            Some((c, _)) if strict(*c) >= strict(code) => {}
            None if out.len() >= NAMES_MAX => dropped += 1,
            _ => {
                out.insert(k, (code, n.reason));
            }
        }
    }
    (out, dropped)
}

/// The ports this machine's SSH server listens on: 22 always; each `Port`
/// and each `ListenAddress` port in sshd's configuration, `configs`; each
/// `ListenStream=` port in `ssh.socket`'s unit and drop-ins, `units`, as
/// Ubuntu 24.04 starts sshd by its socket; and those sshd's processes are
/// found listening on, `live`.
pub fn ssh_ports(configs: &[String], units: &[String], live: &[u16]) -> BTreeSet<u16> {
    // A port after the last colon of an address, or alone.
    let port_of = |v: &str, alone: bool| -> Option<u16> {
        match v.rsplit_once(':') {
            Some((_, p)) => p.parse().ok(),
            None if alone => v.parse().ok(),
            None => None,
        }
    };
    let mut out: BTreeSet<u16> = [22].into_iter().chain(live.iter().copied()).collect();
    for text in configs {
        for line in text.lines() {
            let line = line.trim();
            let Some((word, value)) = line.split_once(|c: char| c.is_whitespace() || c == '=') else { continue };
            let value = value.trim().trim_start_matches('=').trim();
            match word.to_ascii_lowercase().as_str() {
                "port" => out.extend(value.parse::<u16>().ok()),
                "listenaddress" => out.extend(port_of(value, false)),
                _ => {}
            }
        }
    }
    for text in units {
        for line in text.lines() {
            if let Some(v) = line.trim().strip_prefix("ListenStream=") {
                out.extend(port_of(v.trim(), true));
            }
        }
    }
    out
}

/// The ports of the listening TCP sockets in `/proc/net/tcp` or `tcp6`'s
/// text whose inodes are in `inodes`.
pub fn tcp_listeners(text: &str, inodes: &BTreeSet<u64>) -> Vec<u16> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (Some(local), Some(state), Some(inode)) = (f.get(1), f.get(3), f.get(9)) else { continue };
        // TCP_LISTEN, 10, in hexadecimal.
        if *state != "0A" || !inode.parse::<u64>().is_ok_and(|i| inodes.contains(&i)) {
            continue;
        }
        if let Some(p) = local.rsplit_once(':').and_then(|(_, p)| u16::from_str_radix(p, 16).ok()) {
            out.push(p);
        }
    }
    out
}

/// The addresses map's key: IPv6's sixteen bytes, an IPv4 address as IPv6
/// maps it.
pub fn addr_key(a: IpAddr) -> [u8; 16] {
    match a {
        IpAddr::V4(v) => v.to_ipv6_mapped().octets(),
        IpAddr::V6(v) => v.octets(),
    }
}

/// The programs map's key: the device as the kernel holds it, four bytes of
/// padding, the inode.
pub fn program_key(dev: u32, ino: u64) -> [u8; 16] {
    let mut k = [0u8; 16];
    k[..4].copy_from_slice(&dev.to_le_bytes());
    k[8..].copy_from_slice(&ino.to_le_bytes());
    k
}

/// The proxies map's entry for an account: the usual path's length, a mask
/// for each eight bytes of it, the path, and the proxy's path, as the
/// rewrite reads them (`progs.rs`, `PROXY_*`). None for a path that cannot
/// be bound.
pub fn proxy_entry(usual: &[u8], proxy: &[u8]) -> Option<Vec<u8>> {
    use super::progs::{PROXY_LEN, PROXY_MASK, PROXY_PATH, PROXY_SIZE, PROXY_USUAL};
    if usual.is_empty() || usual.len() > NAME_MAX || proxy.is_empty() || proxy.len() > NAME_MAX {
        return None;
    }
    let mut e = vec![0u8; PROXY_SIZE];
    e[PROXY_LEN..PROXY_LEN + 4].copy_from_slice(&(usual.len() as u32).to_le_bytes());
    for i in 0..KEY_LEN / 8 {
        let valid = usual.len().saturating_sub(8 * i).min(8);
        let m: u64 = if valid == 8 { u64::MAX } else { (1u64 << (8 * valid)) - 1 };
        e[PROXY_MASK + 8 * i..PROXY_MASK + 8 * i + 8].copy_from_slice(&m.to_le_bytes());
    }
    e[PROXY_USUAL..PROXY_USUAL + usual.len()].copy_from_slice(usual);
    e[PROXY_PATH..PROXY_PATH + proxy.len()].copy_from_slice(proxy);
    Some(e)
}

/// The proxy's path for `uid`, `%U` in the configured path standing for it.
pub fn proxy_path(template: &str, uid: u32) -> String {
    template.replace("%U", &uid.to_string())
}

/// The account's bus at its usual path.
pub fn bus_path(uid: u32) -> String {
    format!("/run/user/{uid}/bus")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outside::progs::{PROXY_LEN, PROXY_MASK, PROXY_PATH, PROXY_SIZE, PROXY_USUAL};
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn a_key_is_the_path_its_nul_and_zeroes() {
        let k = key(b"/run/user/1000/bus").expect("a key");
        assert_eq!(&k[..18], b"/run/user/1000/bus");
        assert!(k[18..].iter().all(|b| *b == 0));
        assert!(key(b"").is_none());
        assert!(key(&[b'a'; 108]).is_none(), "too long to be bound");
        assert!(key(&[b'a'; 107]).is_some());
    }

    /// Each account's user manager's private socket refused, its bus told
    /// by default or refused as set, gpg-agent's SSH socket refused; in
    /// observe mode each refusal let through and recorded.
    #[test]
    fn each_accounts_names_have_their_rule_and_verdict() {
        let got: Vec<(String, u32, Verdict)> = account_names(1000, &Settings::default()).into_iter().map(|n| (n.path, n.rule, n.verdict)).collect();
        assert_eq!(
            got,
            [
                ("/run/user/1000/systemd/private".to_owned(), R_USER_MANAGER, Verdict::Refused),
                ("/run/user/1000/bus".to_owned(), R_USER_MANAGER, Verdict::Told),
                ("/run/user/1000/gnupg/S.gpg-agent.ssh".to_owned(), R_SSH_AGENT, Verdict::Refused),
                ("/run/user/1000/gnupg/S.gpg-agent".to_owned(), R_SSH_AGENT, Verdict::Told),
                ("/run/user/1000/gnupg/S.gpg-agent.extra".to_owned(), R_SSH_AGENT, Verdict::Told),
            ]
        );
        let refused = Settings { bus: Verdict::Refused, ..Settings::default() };
        assert_eq!(account_names(1000, &refused)[1].verdict, Verdict::Refused);
        let observe = Settings { observe: true, ..refused };
        assert!(account_names(1000, &observe).iter().all(|n| n.verdict != Verdict::Refused));
        assert_eq!(account_names(1000, &observe)[0].verdict, Verdict::WouldRefuse);
        // With the exposed switch on, rootless Docker's and Podman's API
        // sockets in the account's runtime folder, marked for the stream
        // program to refuse where the root sockets are refused; off, not named
        // at all.
        let exposed = Settings { root_sockets: true, ..Settings::default() };
        let rootless: Vec<String> = account_names(1000, &exposed).into_iter().filter(|n| n.rule == R_ROOTLESS).map(|n| n.path).collect();
        // Rootless Docker's own containerd, below its execution root, and
        // BuildKit's daemon, in the runtime folder too.
        assert_eq!(
            rootless,
            [
                "/run/user/1000/docker.sock",
                "/run/user/1000/podman/podman.sock",
                "/run/user/1000/docker/containerd/containerd.sock",
                "/run/user/1000/buildkit/buildkitd.sock",
            ]
        );
        assert!(account_names(1000, &Settings::default()).iter().all(|n| n.rule != R_ROOTLESS), "the switch off: as before");
        // The engines' sockets as RootlessKit's namespaces bind them, by
        // the name bound, whatever mount namespace: nerdctl's containerd and
        // BuildKit's; and Docker Desktop's in each home.
        let inside: Vec<String> = engine_names(&["/home/dev".to_owned(), "/root".to_owned()], &exposed).into_iter().map(|n| n.path).collect();
        assert_eq!(inside, ["/run/containerd/containerd.sock", "/run/buildkit/buildkitd.sock", "/home/dev/.docker/desktop/docker.sock", "/root/.docker/desktop/docker.sock"]);
        assert!(engine_names(&["/home/dev".to_owned()], &exposed).iter().all(|n| n.rule == R_ROOTLESS && n.verdict == Verdict::Told));
        assert!(engine_names(&["/home/dev".to_owned()], &Settings::default()).is_empty(), "the switch off: none");
        assert_eq!(homes_of(&["/home/dev".to_owned()], "root:x:0:0::/root:/bin/bash\ndev:x:1000:1000::/home/dev:/bin/bash\nsvc:x:998:998::/nonexistent:/usr/sbin/nologin\n", &[0, 1000]), ["/home/dev", "/root"]);
    }

    /// The installer's list of the groups that make an account as good as
    /// root and the daemon's are one list, in one order: the installer names
    /// the groups an account is in, and the daemon names the sockets in them.
    #[test]
    fn the_installers_root_groups_and_the_daemons_agree() {
        let script = include_str!("../../../../packaging/linux/guard-setup.sh");
        let lines: Vec<&str> = script.lines().filter(|l| l.starts_with("ROOT_GROUPS=")).collect();
        assert_eq!(lines.len(), 1, "one list in the installer: {lines:?}");
        let listed: Vec<&str> = lines[0].trim_start_matches("ROOT_GROUPS=").trim_matches('"').split(' ').collect();
        assert_eq!(listed, ROOT_GROUPS, "the installer's list and the daemon's");
        assert!(ROOT_GROUPS.contains(&"incus-admin") && ROOT_GROUPS.contains(&"incus"));
        let mut once = ROOT_GROUPS.to_vec();
        once.sort_unstable();
        once.dedup();
        assert_eq!(once.len(), ROOT_GROUPS.len(), "each group once");
        assert!(ROOT_GROUPS.iter().all(|g| !g.is_empty() && g.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')), "each a plain group name");
    }

    /// A socket in the group `incus-admin` is named as good as root, and one
    /// in `incus` stays named; one in another group, or in none, is not; and
    /// each name the groups file gives a group's id is found.
    #[test]
    fn a_socket_in_incus_admins_group_is_named_as_good_as_root_and_incus_stays() {
        let etc_group = "root:x:0:\nincus:x:995:dev\nincus-admin:x:996:dev\nincus-adminx:x:997:\nstaff:x:50:\n";
        let root_gids = crate::outside::keep::group_ids(etc_group, &ROOT_GROUPS);
        assert_eq!(root_gids, [995, 996], "incus and incus-admin, not a name that only begins with it");
        let gid = |p: &[u8]| match p {
            b"/run/incus/unix.socket" => Some(995),
            b"/var/lib/incus/unix.socket" => Some(996),
            b"/run/other.sock" => Some(997),
            b"/run/staff.sock" => Some(50),
            _ => None,
        };
        let paths: Vec<Vec<u8>> = ["/run/incus/unix.socket", "/var/lib/incus/unix.socket", "/run/other.sock", "/run/staff.sock", "/run/unknown.sock"].iter().map(|p| p.as_bytes().to_vec()).collect();
        let named = listener_names(&paths, gid, &root_gids, &Settings::default());
        let got: Vec<(&str, u32, Verdict)> = named.iter().map(|n| (n.path.as_str(), n.rule, n.verdict)).collect();
        assert_eq!(got, [("/run/incus/unix.socket", R_ROOT, Verdict::Told), ("/var/lib/incus/unix.socket", R_ROOT, Verdict::Told)]);
        // Without the new group in the list, the full-access socket is not named.
        let old = crate::outside::keep::group_ids(etc_group, &["docker", "lxd", "incus", "libvirt", "disk"]);
        assert_eq!(old, [995]);
    }

    /// Listeners come from `sock_diag`, each name as its bytes, so a name
    /// that is not UTF-8 is one name, never the whole table's loss, and a
    /// newline in a name forges nothing; only listeners a process outside
    /// every session holds count.
    #[test]
    fn listening_paths_come_from_sock_diag_as_bytes_held_outside_only() {
        use crate::outside::diag::{Bound, LISTEN};
        let b = |sock: u32, name: &[u8], state: u8| Bound { sock, vfs: None, name: name.to_vec(), state, cookie: 0 };
        let bounds = [
            b(1, b"/run/user/1000/bus", LISTEN),
            b(2, b"/run/user/1000/bus", 1),
            b(3, b"\0/tmp/.X11-unix/X0", LISTEN),
            b(4, b"/tmp/\xffodd", LISTEN),
            b(5, b"/home/s/S.gpg-agent.ssh", LISTEN),
            b(6, b"/tmp/a\n0000: forged /run/x", LISTEN),
            b(7, b"/var/run/docker.sock", LISTEN),
            b(8, b"\0/tmp/.X11-unix/X1\0\0\0", LISTEN),
            b(9, b"\0/tmp/.X11-unix/Xfoo", LISTEN),
            b(10, b"\0dbus-abstract", LISTEN),
            b(11, b"\0/tmp/.X11-unix/X2", LISTEN),
        ];
        let outside = |s: u32| s != 5 && s != 11;
        let got = listening(&bounds, outside);
        assert_eq!(
            got,
            [
                b"/run/user/1000/bus".to_vec(),
                b"\0/tmp/.X11-unix/X0".to_vec(),
                b"/tmp/\xffodd".to_vec(),
                b"/tmp/a\n0000: forged /run/x".to_vec(),
                b"/var/run/docker.sock".to_vec(),
                b"\0/tmp/.X11-unix/X1".to_vec()
            ],
            "an X server's abstract name is a listening name, its padding left off; any other abstract name is not, nor one a session holds"
        );
    }

    /// The abstract name an X server binds beside its path is read whole: the
    /// NUL byte, `/tmp/.X11-unix/X` and a number, the kernel's padding left
    /// off, and no other abstract name, a lookalike of it among them.
    #[test]
    fn an_x_servers_abstract_name_is_read_whole_and_no_other_abstract_name_is() {
        for (name, want) in [
            (&b"\0/tmp/.X11-unix/X0"[..], Some(&b"\0/tmp/.X11-unix/X0"[..])),
            (b"\0/tmp/.X11-unix/X1024", Some(b"\0/tmp/.X11-unix/X1024")),
            (b"\0/tmp/.X11-unix/X7\0\0\0\0", Some(b"\0/tmp/.X11-unix/X7")),
            (b"\0/tmp/.X11-unix/X", None),
            (b"\0/tmp/.X11-unix/Xa", None),
            (b"\0/tmp/.X11-unix/X0x", None),
            (b"\0/tmp/.X11-unix/X0\0junk", None),
            (b"\0/tmp/.X11-unix/X0/", None),
            (b"\0/tmp/.X11-unix/x0", None),
            (b"\0/tmp/.X11-unix2/X0", None),
            (b"\0/var/.X11-unix/X0", None),
            (b"\0/tmp/X0", None),
            (b"\0X0", None),
            (b"/tmp/.X11-unix/X0", None),
            (b"/tmp/.X11-unix/X0\0", None),
            (b"\0", None),
            (b"", None),
        ] {
            assert_eq!(abstract_x(name), want, "{:?}", String::from_utf8_lossy(name));
        }
        // Judged as the path it spells, and a name that is a path with a NUL
        // in it is no abstract name of an X server's.
        assert_eq!(input_reason("\0/tmp/.X11-unix/X0"), Some(DISPLAY_REASON));
        let named = listeners(&["\0/tmp/.X11-unix/X0"], &Settings::default());
        assert_eq!(named, [("\0/tmp/.X11-unix/X0".to_owned(), R_INPUT, Verdict::Told)], "named, told by default");
        let (map, dropped) = names(&[], &listener_names(&["\0/tmp/.X11-unix/X0".as_bytes().to_vec()], |_| None, &[], &Settings::default()), &Settings::default());
        assert_eq!(dropped, 0);
        let key = key(b"\0/tmp/.X11-unix/X0").expect("a key");
        assert_eq!(map.get(&key).map(|v| v.0 & 0xff), Some(Verdict::Told as u32), "the names map keys the abstract name by its bytes, the NUL first");
    }

    #[test]
    fn listeners_are_judged_by_their_files_name_or_group() {
        let paths: Vec<Vec<u8>> = [
            &b"/home/dev/.gnupg/S.gpg-agent.ssh"[..],
            b"/run/user/1000/gnupg/d.abcd/S.gpg-agent.ssh",
            b"/var/run/docker.sock",
            b"/run/libvirt/libvirt-sock",
            b"/tmp/plain.sock",
            b"/home/dev/.gnupg/S.gpg-agent",
            b"/tmp/\xff/S.gpg-agent.ssh",
        ]
        .map(<[u8]>::to_vec)
        .to_vec();
        let gid = |p: &[u8]| match p {
            b"/var/run/docker.sock" => Some(999),
            b"/run/libvirt/libvirt-sock" => Some(998),
            _ => Some(1000),
        };
        let got: Vec<(String, u32, Verdict)> = listener_names(&paths, gid, &[999, 998], &Settings::default()).into_iter().map(|n| (n.path, n.rule, n.verdict)).collect();
        assert_eq!(
            got,
            [
                ("/home/dev/.gnupg/S.gpg-agent.ssh".to_owned(), R_SSH_AGENT, Verdict::Refused),
                ("/run/user/1000/gnupg/d.abcd/S.gpg-agent.ssh".to_owned(), R_SSH_AGENT, Verdict::Refused),
                ("/var/run/docker.sock".to_owned(), R_ROOT, Verdict::Told),
                ("/run/libvirt/libvirt-sock".to_owned(), R_ROOT, Verdict::Told),
                ("/home/dev/.gnupg/S.gpg-agent".to_owned(), R_SSH_AGENT, Verdict::Told),
            ]
        );
        assert!(listener_names(&[b"/tmp/S.gpg-agent.ssh.bak".to_vec()], gid, &[], &Settings::default()).is_empty());
    }

    /// Each display, audio and accessibility server's name is found by its
    /// last name and its folder, each whole: a lookalike in either is no
    /// server's, whatever it starts or ends with.
    #[test]
    fn display_audio_and_accessibility_names_are_found_whole_and_no_lookalike_is() {
        let found = [
            ("/tmp/.X11-unix/X0", DISPLAY_REASON),
            ("/tmp/.X11-unix/X1024", DISPLAY_REASON),
            ("/run/user/1000/wayland-0", DISPLAY_REASON),
            ("/run/user/0/wayland-12", DISPLAY_REASON),
            ("/run/user/1000/pipewire-0", AUDIO_VIDEO_REASON),
            ("/run/user/1000/pipewire-0-manager", AUDIO_VIDEO_REASON),
            ("/run/user/1000/pulse/native", AUDIO_VIDEO_REASON),
            ("/home/dev/.config/pulse/native", AUDIO_VIDEO_REASON),
            ("/run/user/1000/at-spi/bus_0", ACCESSIBILITY_REASON),
            ("/run/user/1000/at-spi/bus_wayland-0", ACCESSIBILITY_REASON),
            ("/run/user/1000/at-spi/bus", ACCESSIBILITY_REASON),
        ];
        for (path, reason) in found {
            assert_eq!(input_reason(path), Some(reason), "{path}");
        }
        for path in [
            "/tmp/.X11-unix/X",
            "/tmp/.X11-unix/X0x",
            "/tmp/.X11-unix/x0",
            "/tmp/.X11-unix/XO",
            "/tmp/.X11-unix/X0-lock",
            "/tmp/X11-unix/X0",
            "/tmp/.X11-unix-old/X0",
            "/tmp/a.X11-unix/X0",
            "/X0",
            "X0",
            "/run/user/1000/wayland-",
            "/run/user/1000/wayland-a",
            "/run/user/1000/wayland-0.lock",
            "/run/user/1000/xwayland-0",
            "/run/user/1000/wayland-0/x",
            "/tmp/wayland-0",
            "/run/user/wayland-0",
            "/run/user/abc/wayland-0",
            "/run/user/1000/sub/wayland-0",
            "/run/user//wayland-0",
            "/run/user/1000/pipewire-",
            "/run/user/1000/pipewire-0-",
            "/run/user/1000/pipewire-0-managers",
            "/run/user/1000/pipewire-0-manager-0",
            "/run/user/1000/pipewire-manager",
            "/run/user/1000/pipewire-0.lock",
            "/tmp/pipewire-0",
            "/run/user/1000/pulse/native2",
            "/run/user/1000/pulse/natives",
            "/run/user/1000/pulse/pid",
            "/run/user/1000/pulse2/native",
            "/run/user/1000/xpulse/native",
            "/run/user/1000/native",
            "/run/user/1000/at-spi/bus2",
            "/run/user/1000/at-spi/buses",
            "/run/user/1000/at-spi/bus.lock",
            "/run/user/1000/at-spi/bus_",
            "/run/user/1000/at-spi/xbus_0",
            "/run/user/1000/at-spi2/bus_0",
            "/run/user/1000/at-spi/sub/bus_0x/y",
            "/run/user/1000/bus_0",
            "/run/user/1000/bus",
            "/run/user/1000/gnupg/S.gpg-agent.ssh",
            "",
            "/",
        ] {
            assert_eq!(input_reason(path), None, "{path}");
        }
    }

    fn listeners(paths: &[&str], s: &Settings) -> Vec<(String, u32, Verdict)> {
        let paths: Vec<Vec<u8>> = paths.iter().map(|p| p.as_bytes().to_vec()).collect();
        listener_names(&paths, |_| Some(1000), &[], s).into_iter().map(|n| (n.path, n.rule, n.verdict)).collect()
    }

    const STAND_INS: [&str; 5] = ["/tmp/.X11-unix/X0", "/run/user/1000/wayland-0", "/run/user/1000/pipewire-0", "/run/user/1000/pulse/native", "/run/user/1000/at-spi/bus_0"];

    /// The four kinds of name are told under R-035 by default, refused with
    /// the setting, none named when it is off, and in observe mode a refusal
    /// is one let through and recorded, as every other name's is.
    #[test]
    fn display_names_are_told_by_default_refused_by_setting_and_none_when_off() {
        let told: Vec<(String, u32, Verdict)> = STAND_INS.iter().map(|p| ((*p).to_owned(), R_INPUT, Verdict::Told)).collect();
        assert_eq!(listeners(&STAND_INS, &Settings::default()), told, "told by default");
        let refused = Settings { input: Some(Verdict::Refused), ..Settings::default() };
        assert!(listeners(&STAND_INS, &refused).iter().all(|(_, r, v)| (*r, *v) == (R_INPUT, Verdict::Refused)));
        assert_eq!(listeners(&STAND_INS, &refused).len(), STAND_INS.len());
        let observe = Settings { observe: true, ..refused.clone() };
        assert!(listeners(&STAND_INS, &observe).iter().all(|(_, _, v)| *v == Verdict::WouldRefuse));
        let off = Settings { input: None, ..Settings::default() };
        assert!(listeners(&STAND_INS, &off).is_empty(), "off names none");
        assert!(listeners(&["/tmp/.X11-unix/X"], &Settings::default()).is_empty(), "a lookalike is no listener's name");
    }

    /// The names the Linux check (`scripts/linux/input-check.sh`) binds
    /// its stand-in servers at are what the tables take, each lookalike of
    /// them is not, and the lists the check loops over hold exactly those,
    /// read from the script itself so that a name changed or dropped there and
    /// not here is caught here.
    #[test]
    fn the_linux_checks_stand_in_names_are_the_tables_and_its_lookalikes_are_not() {
        let script = include_str!("../../../../scripts/linux/input-check.sh");
        let line = |var: &str| -> String {
            let line = script.lines().find(|l| l.starts_with(&format!("{var}="))).unwrap_or_else(|| panic!("the check names no {var}"));
            line[var.len() + 1..].trim_matches('"').replace("$RUN", "/run/user/1001")
        };
        // An `@` is the kernel's NUL byte, as an abstract name begins.
        let value = |var: &str| line(var).replacen('@', "\0", 1);
        let list = |var: &str| -> Vec<String> { line(var).split(' ').map(|t| t.trim_start_matches('$').to_owned()).collect() };
        let (names, lookalikes) = (list("NAMES"), list("LOOKALIKES"));
        assert_eq!(names, ["X", "XA", "WL", "PW", "PWM", "PA", "AT"], "the names the check binds, judges and counts");
        assert_eq!(lookalikes, ["L1", "L2", "L3", "L4", "L5", "L6"], "the lookalikes the check binds and judges");
        for var in &names {
            assert!(input_reason(&value(var)).is_some(), "{var} = {}", value(var));
        }
        for var in &lookalikes {
            assert!(input_reason(&value(var)).is_none(), "{var} = {}", value(var));
        }
        // The abstract stand-in is an X server's abstract name, and its
        // lookalike is not, whatever else its bytes spell.
        assert!(abstract_x(value("XA").as_bytes()).is_some(), "the abstract stand-in is an X server's abstract name");
        assert!(abstract_x(value("L6").as_bytes()).is_none(), "the abstract lookalike is not");
        assert!(script.contains("/tmp/.X11-unix/X96") && input_reason("/tmp/.X11-unix/X96").is_some(), "the session's own listener is at a name the tables would take");
        let all: Vec<String> = names.iter().map(|v| value(v)).collect();
        let distinct: std::collections::HashSet<&String> = all.iter().collect();
        assert_eq!(distinct.len(), all.len(), "each name its own");
    }

    /// The configuration's setting reaches the tables as the names' verdict:
    /// told unless given, each setting's own, and through the one function
    /// the daemon builds its settings with.
    #[test]
    fn the_configurations_input_setting_is_the_tables_verdict() {
        use policy::footholds::Setting;
        let settings = |extra: &[&str]| {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(extra);
            let crate::config::Command::Run(c) = crate::config::parse_args(args.into_iter().map(std::ffi::OsString::from)).expect("parsed") else { panic!("not a run") };
            settings_of(&c, false)
        };
        assert_eq!(settings(&[]).input, Some(Verdict::Told));
        assert_eq!(settings(&["--input", "refused"]).input, Some(Verdict::Refused));
        assert_eq!(settings(&["--input", "off"]).input, None);
        assert!(!settings(&[]).observe, "enforce is not observe");
        assert_eq!(settings(&["--session-bus", "refused"]).bus, Verdict::Refused, "the bus reaches it as before");
        assert_eq!(settings(&[]).bus, Verdict::Told);
        assert_eq!((input_verdict(Setting::Off), input_verdict(Setting::Told), input_verdict(Setting::Refused)), (None, Some(Verdict::Told), Some(Verdict::Refused)));
    }

    /// The Linux-only start builds its table settings through the one
    /// function the host test above holds, and says the setting in the status
    /// on both of its arms; no host build compiles either, so their source
    /// is held.
    #[test]
    fn the_start_builds_the_settings_and_says_the_input_setting_through_the_functions_held_here() {
        let run = include_str!("run.rs");
        assert_eq!(run.matches("super::tables::settings_of(config, root_sockets)").count(), 1);
        assert!(!run.contains("Settings {"), "the start chooses no setting of its own");
        let daemon = include_str!("../daemon.rs");
        assert_eq!(daemon.matches("report::input_status(&mut status, config.input)").count(), 2, "said whether the programs loaded or not");
        assert!(!daemon.contains("status.input ="), "the status's field is set by the one function");
    }

    /// A name both a display's and another rule's keeps the stricter
    /// verdict, whichever came first, and R-027's entry where the verdicts
    /// are alike, so that the root-group promotion for exposed and content
    /// sessions is not lost to a display name.
    #[test]
    fn a_display_name_named_twice_keeps_the_stricter_verdict() {
        let at = "/tmp/.X11-unix/X0";
        let named = |rule, verdict| Named { path: at.to_owned(), rule, verdict, reason: "why" };
        let code_of = |found: &[Named], s: &Settings| names(&[1000], found, s).0[&key(at.as_bytes()).unwrap()].0;
        let s = Settings::default();
        let (input_told, other_refused) = (named(R_INPUT, Verdict::Told), named(R_USER_MANAGER, Verdict::Refused));
        let refused = record::code(R_USER_MANAGER, Verdict::Refused);
        assert_eq!(code_of(&[input_told.clone(), other_refused.clone()], &s), refused, "told first, refused kept");
        assert_eq!(code_of(&[other_refused.clone(), input_told.clone()], &s), refused, "refused first, kept");
        let (input_refused, other_told) = (named(R_INPUT, Verdict::Refused), named(R_ROOT, Verdict::Told));
        let want = record::code(R_INPUT, Verdict::Refused);
        assert_eq!(code_of(&[other_told.clone(), input_refused.clone()], &s), want, "a refused display name over a told one");
        assert_eq!(code_of(&[input_refused, other_told.clone()], &s), want);
        // A check's own name refused, the display's told: refused.
        let with_test = Settings { test_refused: vec![at.to_owned()], ..Settings::default() };
        assert_eq!(code_of(std::slice::from_ref(&input_told), &with_test), record::code(R_USER_MANAGER, Verdict::Refused));
        // The same verdict: the first found stays, and listener_names puts
        // R-027's first for a socket in a root group.
        let paths = vec![at.as_bytes().to_vec()];
        let found = listener_names(&paths, |_| Some(999), &[999], &s);
        assert_eq!(found.iter().map(|n| n.rule).collect::<Vec<_>>(), [R_ROOT, R_INPUT]);
        assert_eq!(code_of(&found, &s), record::code(R_ROOT, Verdict::Told), "R-027's entry kept where the verdicts are alike");
    }

    /// Display names fill the names map as any listener's do: the accounts'
    /// own first, the rest counted, so a full map is said, never silent.
    #[test]
    fn display_names_past_the_names_maps_room_are_counted_not_taken() {
        let many: Vec<Named> =
            (0..NAMES_MAX + 10).map(|i| Named { path: format!("/run/user/1000/at-spi/bus_{i}"), rule: R_INPUT, verdict: Verdict::Told, reason: ACCESSIBILITY_REASON }).collect();
        let (m, dropped) = names(&[1000], &many, &Settings::default());
        assert_eq!(m.len(), NAMES_MAX);
        assert_eq!(dropped, 15, "the account's five fit first");
        assert!(m.contains_key(&key(b"/run/user/1000/systemd/private").unwrap()));
        assert!(m.contains_key(&key(b"/run/user/1000/bus").unwrap()));
    }

    /// The map: one key per name, codes as the programs read them, a check's
    /// names refused, and a name both told and refused kept refused.
    #[test]
    fn the_names_map_holds_each_name_once_the_stricter_kept() {
        let s = Settings { test_refused: vec!["/tmp/guard-check/d.sock".into()], ..Settings::default() };
        let found = vec![Named { path: "/run/user/1000/bus".into(), rule: R_ROOT, verdict: Verdict::Told, reason: ROOT_REASON }];
        let (m, dropped) = names(&[1000, 1001], &found, &s);
        assert_eq!((m.len(), dropped), (11, 0));
        assert_eq!(m[&key(b"/run/user/1001/systemd/private").unwrap()], (record::code(R_USER_MANAGER, Verdict::Refused), PRIVATE_REASON));
        assert_eq!(m[&key(b"/tmp/guard-check/d.sock").unwrap()], (record::code(R_USER_MANAGER, Verdict::Refused), TEST_REASON));
        assert_eq!(m[&key(b"/run/user/1000/bus").unwrap()].0 & 0xff, Verdict::Told as u32);
        let strict = Settings { bus: Verdict::Refused, ..s };
        let found = vec![Named { path: "/run/user/1000/bus".into(), rule: R_ROOT, verdict: Verdict::Told, reason: ROOT_REASON }];
        assert_eq!(names(&[1000], &found, &strict).0[&key(b"/run/user/1000/bus").unwrap()].0, record::code(R_USER_MANAGER, Verdict::Refused));
        // Bounded: the accounts' own names first, however many listeners
        // are found, and the rest counted.
        let many: Vec<Named> = (0..NAMES_MAX + 10).map(|i| Named { path: format!("/dev/shm/a{i}/S.gpg-agent.ssh"), rule: R_SSH_AGENT, verdict: Verdict::Refused, reason: GPG_REASON }).collect();
        let (m, dropped) = names(&[1000], &many, &Settings::default());
        assert_eq!(m.len(), NAMES_MAX);
        assert_eq!(dropped, 15, "the account's five fit first");
        assert!(m.contains_key(&key(b"/run/user/1000/systemd/private").unwrap()) && m.contains_key(&key(b"/run/user/1000/bus").unwrap()));
    }

    #[test]
    fn sshds_ports_come_from_its_configuration_its_socket_and_its_listeners() {
        let config = "# comment Port 2200\nPort 2222\n  port\t2223\nListenAddress 127.0.0.1:2224\nListenAddress [::1]:2225\nListenAddress 10.0.0.1\nPort nonsense\nPort 70000\n".to_owned();
        let unit = "[Socket]\nListenStream=0.0.0.0:2226\nListenStream=[::]:2227\nListenStream=2228\nListenStream=\nListenStream=/run/sshd.sock\nAccept=no\n".to_owned();
        let got: Vec<u16> = ssh_ports(&[config], &[unit], &[2229]).into_iter().collect();
        assert_eq!(got, [22, 2222, 2223, 2224, 2225, 2226, 2227, 2228, 2229]);
        assert_eq!(ssh_ports(&[], &[], &[]).into_iter().collect::<Vec<_>>(), [22], "22 always");
    }

    #[test]
    fn listening_tcp_ports_are_read_by_inode() {
        let text = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
            0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3001 1 0000000000000000 100 0 0 10 0\n\
            1: 0100007F:08AE 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3002 1 0000000000000000 100 0 0 10 0\n\
            2: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 3003 1 0000000000000000 100 0 0 10 0\n\
            3: 0F02000A:0016 0202000A:D431 01 00000000:00000000 00:00000000 00000000     0        0 3004 1 0000000000000000 100 0 0 10 0\n";
        let inodes: BTreeSet<u64> = [3001, 3002, 3004].into_iter().collect();
        assert_eq!(tcp_listeners(text, &inodes), [22, 2222], "listening sockets only, of those inodes");
    }

    #[test]
    fn an_address_key_is_ipv6s_with_ipv4_mapped() {
        assert_eq!(addr_key(Ipv4Addr::new(10, 0, 2, 15).into()), Ipv4Addr::new(10, 0, 2, 15).to_ipv6_mapped().octets());
        assert_eq!(addr_key(Ipv6Addr::LOCALHOST.into()), Ipv6Addr::LOCALHOST.octets());
    }

    /// sshd's file is a named program, so the socket an incoming login
    /// forwards its agent to is judged by its listener's process (R-007):
    /// Ubuntu 24.04's `/usr/sbin/sshd`, which a login's process runs, as it
    /// forks without an exec after its own exec of sshd with `-R`.
    #[test]
    fn sshd_is_a_named_program() {
        assert!(PROGRAMS.contains(&("/usr/sbin/sshd", Program::Sshd)));
        assert!(PROGRAMS.iter().all(|(p, _)| p.starts_with('/')));
    }

    /// `stat`'s device number as the kernel's superblock holds it: the
    /// major in the high twelve bits, the minor in the low twenty.
    #[test]
    fn a_programs_key_is_its_device_then_its_inode() {
        let k = program_key((8 << 20) | 2, 1_234_567);
        assert_eq!(&k[..4], &((8u32 << 20) | 2).to_le_bytes());
        assert_eq!(&k[4..8], &[0; 4]);
        assert_eq!(&k[8..], &1_234_567u64.to_le_bytes());
    }

    #[test]
    fn a_proxy_entry_holds_the_usual_path_its_masks_and_the_proxy() {
        let e = proxy_entry(b"/run/user/1000/bus", b"/run/guard-bus/1000/bus").expect("an entry");
        assert_eq!(e.len(), PROXY_SIZE);
        assert_eq!(&e[PROXY_LEN..PROXY_LEN + 4], &18u32.to_le_bytes());
        let mask = |i: usize| u64::from_le_bytes(e[PROXY_MASK + 8 * i..PROXY_MASK + 8 * i + 8].try_into().unwrap());
        assert_eq!((mask(0), mask(1), mask(2), mask(3)), (u64::MAX, u64::MAX, 0xffff, 0));
        assert_eq!(&e[PROXY_USUAL..PROXY_USUAL + 18], b"/run/user/1000/bus");
        assert_eq!(e[PROXY_USUAL + 18], 0);
        assert_eq!(&e[PROXY_PATH..PROXY_PATH + 23], b"/run/guard-bus/1000/bus");
        assert!(proxy_entry(b"/run/user/1000/bus", &[b'a'; 108]).is_none());
        assert_eq!(proxy_path("/run/guard-bus/%U/bus", 1000), "/run/guard-bus/1000/bus");
        assert_eq!(bus_path(1000), "/run/user/1000/bus");
    }
}
