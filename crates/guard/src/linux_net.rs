//! What `guard exposure` says on Linux: what listens beyond loopback and
//! the risky listeners on loopback, from `guardd-linux`'s listing; the
//! remote login and desktop services found listening; and ufw's state.
//! Each is read without changing anything, and all of it only tells.
//!
//! systemd's own sockets are named by their socket units and the services
//! they start, as `systemctl list-sockets` gives them, which needs no root
//! (systemctl(1)); ufw's state is read from its configuration file,
//! `/etc/ufw/ufw.conf`, since `ufw status` needs root.

use control::protocol::{Listening, Listing};
use policy::listen::{LinuxService, Risk};
use serde::Serialize;

use crate::exposure::{Line, Section};
use crate::words::{self, NAME_LEN, clean, clean_path};

/// ufw's configuration, whose `ENABLED` says whether it starts at boot.
pub const UFW_CONF: &str = "/etc/ufw/ufw.conf";
/// ufw's own program.
pub const UFW: &str = "/usr/sbin/ufw";

/// One socket unit, as `systemctl list-sockets` lists it: what it listens
/// on, its name, and the service it starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SocketUnit {
    pub listen: String,
    pub unit: String,
    pub activates: String,
}

/// ufw's state, as its configuration says it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ufw {
    /// Its program is not there.
    NotInstalled,
    /// `ENABLED=yes`: started at boot.
    On,
    /// `ENABLED=no`.
    Off,
    /// What could not be read, or what the file said.
    Unknown(String),
}

/// The network part of the report on Linux, as read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    /// The listing, or why there is none.
    pub listing: Result<Listing, String>,
    /// systemd's socket units, or why they could not be read.
    pub sockets: Result<Vec<SocketUnit>, String>,
    pub ufw: Ufw,
}

/// The report on Linux as data: what `guard exposure` prints and what
/// `--json` gives, so both say the same.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct View {
    pub heading: String,
    pub intro: String,
    pub network: Vec<Section>,
}

/// The units `systemctl list-sockets --all --full --no-legend` prints, a
/// line each: what it listens on, which may hold a space, then the unit and
/// the service it starts.
pub fn parse_sockets(text: &str) -> Vec<SocketUnit> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let [listen @ .., unit, activates] = f.as_slice() else { return None };
            (!listen.is_empty()).then(|| SocketUnit { listen: listen.join(" "), unit: (*unit).to_owned(), activates: (*activates).to_owned() })
        })
        .collect()
}

/// ufw's state from its configuration's text, with its program there or
/// not.
pub fn parse_ufw(conf: Option<&str>, installed: bool) -> Ufw {
    let Some(conf) = conf else {
        return if installed { Ufw::Unknown(format!("{UFW_CONF} could not be read")) } else { Ufw::NotInstalled };
    };
    let value = conf.lines().find_map(|l| l.trim().strip_prefix("ENABLED=")).map(|v| v.trim().trim_matches('"'));
    match value {
        Some("yes") => Ufw::On,
        Some("no") => Ufw::Off,
        Some(v) => Ufw::Unknown(format!("{UFW_CONF} says ENABLED={}", clean(v, NAME_LEN))),
        None => Ufw::Unknown(format!("{UFW_CONF} names no ENABLED")),
    }
}

/// The socket unit systemd holds a listener's socket for, by its address
/// and port: an exact match, or a unit that listens on the port alone.
pub fn unit_for<'a>(l: &Listening, units: &'a [SocketUnit]) -> Option<&'a SocketUnit> {
    let ip: Option<std::net::IpAddr> = l.address.parse().ok();
    units
        .iter()
        .find(|u| u.listen.parse::<std::net::SocketAddr>().is_ok_and(|a| Some(a.ip()) == ip && a.port() == l.port))
        .or_else(|| units.iter().find(|u| u.listen.parse::<u16>().is_ok_and(|p| p == l.port)))
}

/// The words after a unit's name, by its kind's name.
fn unit_says(kind: Option<&str>) -> &'static str {
    kind.and_then(policy::listen::UnitKind::named).map_or("a unit", policy::listen::UnitKind::says)
}

/// A gap the inventory marks: a risky pattern, or a program no package
/// vouches for.
fn gap(l: &Listening) -> bool {
    l.risk.is_some() || matches!(l.origin.as_str(), "root_installed" | "writable" | "unheld" | "unread" | "replaced")
}

/// One listener, in a line: the program, its process and account, where it
/// listens, the socket unit systemd holds it for or the unit its process is
/// in, and what is said of it.
fn listener_line(l: &Listening, units: &[SocketUnit], account: crate::network::AccountName<'_>) -> Line {
    let address = if l.address.contains(':') { format!("[{}]", l.address) } else { l.address.clone() };
    let every = match l.address.as_str() {
        "0.0.0.0" => ", every IPv4 address",
        "::" => ", every address",
        _ => "",
    };
    let what = l.says.clone().unwrap_or_else(|| format!("It is {}.", l.origin_says));
    let proto = l.proto.to_uppercase();
    if l.origin == "unread" {
        return Line {
            ok: Some(false),
            text: format!("A process it could not read (pid {}, user ID {}) on {proto} {address}:{}{every}. {what}", l.pid, l.uid, l.port),
            advice: None,
        };
    }
    if l.origin == "unheld" {
        return Line {
            ok: Some(false),
            text: format!("No process found (user ID {}) on {proto} {address}:{}{every}. {what}", l.uid, l.port),
            advice: None,
        };
    }
    let program = clean(l.path.rsplit('/').next().unwrap_or(&l.path), NAME_LEN);
    let script = l.script.as_deref().map(|s| format!(" running {}", clean_path(s))).unwrap_or_default();
    let who = account(l.uid).map(|n| clean(&n, NAME_LEN)).unwrap_or_else(|| format!("user ID {}", l.uid));
    let session = l.kind.map(|k| format!(", in {}'s session", k.describe())).unwrap_or_default();
    let place = match (l.origin.as_str(), l.origin == "systemd" && !units.is_empty()) {
        ("systemd", true) => unit_for(l, units)
            .map(|u| format!(", for {}, which starts {}", clean(&u.unit, NAME_LEN), clean(&u.activates, NAME_LEN)))
            .unwrap_or_default(),
        ("systemd", false) => String::new(),
        _ => l.unit.as_deref().map(|u| format!(", in {}, {}", clean(u, NAME_LEN), unit_says(l.unit_kind.as_deref()))).unwrap_or_default(),
    };
    let advice = l
        .risk
        .as_deref()
        .and_then(Risk::named)
        .and_then(|r| words::listener_advice(r, l.exposed))
        .map(|a| a.replace("this Mac", "this machine"));
    Line {
        ok: gap(l).then_some(false),
        text: format!("{program}{script} (pid {}, {who}{session}) on {proto} {address}:{}{every}{place}. {what}", l.pid, l.port),
        advice,
    }
}

/// The remote login and desktop services, in the order the report lists
/// them.
const REMOTE: [LinuxService; 3] = [LinuxService::OpenSsh, LinuxService::Xrdp, LinuxService::GnomeRemoteDesktop];

/// One remote login or desktop service, on or off by what listens for it
/// beyond loopback, and who holds it.
fn remote_line(service: LinuxService, listing: Result<&Listing, &String>, units: &[SocketUnit]) -> Line {
    let name = service.name();
    let Ok(listing) = listing else {
        return Line { ok: None, text: format!("{name}: not known (what listens could not be listed)."), advice: None };
    };
    // A program named for the service counts whatever its origin, said as
    // unconfirmed where no package vouches for it: one replaced since it
    // started, or read by a path that names no file, is still the server
    let named = |l: &Listening| {
        let program = l.path.rsplit('/').next().unwrap_or(&l.path);
        LinuxService::by_program(program.strip_suffix(" (deleted)").unwrap_or(program), l.proto == "tcp") == Some(service)
    };
    let mut held: Vec<&Listening> = listing.listeners.iter().filter(|l| l.exposed && (l.service.as_deref() == Some(name) || named(l))).collect();
    // systemd's socket first, then the service it hands it to.
    held.sort_by_key(|l| l.origin != "systemd");
    if held.is_empty() && !listing.whole {
        return Line { ok: None, text: format!("{name}: not known (the listing is not whole, and nothing found listening for it)."), advice: None };
    }
    if held.is_empty() {
        return Line { ok: Some(true), text: format!("{name}: off (nothing listens for it beyond loopback)."), advice: None };
    }
    let mut parts: Vec<String> = Vec::new();
    for l in &held {
        let part = if l.origin == "systemd" {
            let unit = unit_for(l, units).map(|u| format!(" for {}", clean(&u.unit, NAME_LEN))).unwrap_or_default();
            format!("systemd listens on {} {}{unit}", l.proto.to_uppercase(), l.port)
        } else {
            let unit = l.unit.as_deref().map(|u| format!(", in {}", clean(u, NAME_LEN))).unwrap_or_default();
            let unconfirmed = if l.service.as_deref() == Some(name) { String::new() } else { format!(", unconfirmed: {}", clean(&l.origin_says, 160)) };
            format!("{} holds it{unit}{unconfirmed}", clean(l.path.rsplit('/').next().unwrap_or(&l.path), NAME_LEN))
        };
        if !parts.contains(&part) {
            parts.push(part);
        }
    }
    let advice = match service {
        LinuxService::OpenSsh => "If you do not need it, disable ssh.socket and ssh.service with systemctl.",
        LinuxService::Xrdp | LinuxService::GnomeRemoteDesktop => "If you do not need it, stop and disable its service with systemctl.",
    };
    Line { ok: Some(false), text: format!("{name}: on ({}).", parts.join("; ")), advice: Some(advice.to_owned()) }
}

/// The report's sections on Linux.
pub fn sections(n: &Network, account: crate::network::AccountName<'_>) -> Vec<Section> {
    let units: &[SocketUnit] = n.sockets.as_deref().unwrap_or(&[]);
    let mut out = Vec::new();
    match &n.listing {
        Ok(l) => {
            let beyond: Vec<Line> = l.listeners.iter().filter(|x| x.exposed).map(|x| listener_line(x, units, account)).collect();
            let looped: Vec<Line> = l.listeners.iter().filter(|x| !x.exposed).map(|x| listener_line(x, units, account)).collect();
            let mut notes = vec![
                "This lists what listens, not what can be reached; the firewall below decides some of that.".to_owned(),
                format!("What listens was listed in {} ms, of {} processes.", l.took_ms, l.processes),
            ];
            if l.hidden > 0 {
                notes.push(format!("{} more belong to other accounts, which only root is shown.", l.hidden));
            }
            // What the listing says of itself, each a reason it is not
            // whole or a thing it does not read.
            if !l.whole {
                notes.push("This list is not whole.".to_owned());
            }
            notes.extend(l.notes.iter().map(|n| clean(n, 300)));
            out.push(Section {
                title: format!("Listening to the network beyond this machine ({})", beyond.len()),
                lines: beyond,
                empty: Some("nothing found".to_owned()),
                note: Some(notes.join(" ")),
            });
            out.push(Section {
                title: format!("Risky listeners on loopback ({})", looped.len()),
                lines: looped,
                // A listing cut short may have stopped before reaching
                // them.
                empty: Some(if l.whole { "none found" } else { "none found in what was listed; the list is not whole, so some may not be shown" }.to_owned()),
                note: Some("Any program on this machine can reach a loopback port, an agent's and an install script's included.".to_owned()),
            });
        }
        Err(e) => out.push(Section {
            title: "Listening to the network beyond this machine".to_owned(),
            lines: vec![Line { ok: None, text: format!("Not listed: {}", clean(e, 200)), advice: None }],
            empty: None,
            note: None,
        }),
    }
    out.push(Section {
        title: "Remote logins and desktops".to_owned(),
        lines: REMOTE.into_iter().map(|s| remote_line(s, n.listing.as_ref(), units)).collect(),
        empty: None,
        note: Some(
            "Read without changing anything, by what listens. xrdp and GNOME's remote desktop are known by their programs alone; their ports are unverified."
                .to_owned(),
        ),
    });
    let (text, advice) = match &n.ufw {
        Ufw::Off => (
            format!("ufw is off: {UFW_CONF} says ENABLED=no, so it refuses no connection another computer starts."),
            Some("ufw(8) says how to turn it on and allow only what you need.".to_owned()),
        ),
        Ufw::On => (format!("ufw is on: {UFW_CONF} says ENABLED=yes."), None),
        Ufw::NotInstalled => ("ufw is not installed; no other firewall is read.".to_owned(), None),
        Ufw::Unknown(why) => (format!("ufw is not known ({})", clean(why, 200)), Some("As root, ufw status says whether it is on.".to_owned())),
    };
    let docker = n.listing.as_ref().is_ok_and(|l| l.listeners.iter().any(|x| matches!(x.path.rsplit('/').next(), Some("dockerd" | "docker-proxy"))));
    let mut note = "Its rules are not read, nor any other firewall's.".to_owned();
    if docker {
        note.push_str(" Docker's published ports pass ufw's rules by, as Docker's own documentation says.");
    }
    out.push(Section { title: "Firewall".to_owned(), lines: vec![Line { ok: None, text, advice }], empty: None, note: Some(note) });
    out
}

/// The whole view.
pub fn view(n: &Network, account: crate::network::AccountName<'_>) -> View {
    View {
        heading: "What this machine offers the network".to_owned(),
        intro: "What this machine offers the network, which code from outside could come in through. The list of credential files and of the \
                agents' settings that guard exposure gives on macOS is not built for Linux yet."
            .to_owned(),
        network: sections(n, account),
    }
}

/// The view as `guard exposure` prints it.
pub fn text(v: &View) -> String {
    let mut s = format!("{}\n", v.intro);
    for sec in &v.network {
        s.push('\n');
        crate::exposure::section_text(&mut s, sec);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `systemctl list-sockets --no-legend` as a Linux machine printed it.
    const SOCKETS: &str = "0.0.0.0:22                             ssh.socket                      ssh.service\n\
        @/org/kernel/linux/storage/multipathd  multipathd.socket               multipathd.service\n\
        [::]:22                                ssh.socket                      ssh.service\n\
        kobject-uevent 1                       systemd-udevd-kernel.socket     systemd-udevd.service\n\
        /run/dbus/system_bus_socket            dbus.socket                     dbus.service\n";

    fn listening(pid: u32, uid: u32, path: &str, address: &str, port: u16, origin: &str, origin_says: &str) -> Listening {
        Listening {
            pid,
            pidversion: 1,
            uid,
            ppid: 1,
            parent: None,
            path: path.into(),
            script: None,
            signing_id: None,
            team_id: None,
            platform: false,
            proto: "tcp".into(),
            address: address.into(),
            port,
            exposed: policy::listen::beyond_loopback(address.parse().unwrap()),
            origin: origin.into(),
            origin_says: origin_says.into(),
            service: None,
            risk: None,
            says: None,
            session: None,
            kind: None,
            unit: None,
            unit_kind: None,
            inode: None,
            net_ns: None,
        }
    }

    /// A machine's listing: systemd and sshd on port 22, a stand-in
    /// http.server on every address, systemd-networkd's DHCP client, and a
    /// risky listener on loopback.
    fn spike() -> Listing {
        let mut systemd = listening(1, 0, "/usr/lib/systemd/systemd", "0.0.0.0", 22, "systemd", "systemd, listening for OpenSSH's server");
        systemd.service = Some(LinuxService::OpenSsh.name().into());
        (systemd.unit, systemd.unit_kind, systemd.inode) = (Some("init.scope".into()), Some("init".into()), Some(7631));
        let mut sshd = listening(37665, 0, "/usr/sbin/sshd", "0.0.0.0", 22, "package", "a package's program, for OpenSSH's server");
        sshd.service = Some(LinuxService::OpenSsh.name().into());
        (sshd.unit, sshd.unit_kind, sshd.inode) = (Some("ssh.service".into()), Some("system".into()), Some(7631));
        let mut http = listening(130706, 1000, "/usr/bin/python3.12", "0.0.0.0", 18401, "package", "a package's program, root's alone down its path");
        http.risk = Some(Risk::PythonHttpServer.name().into());
        http.says = Some(policy::listen::says_on_linux(Risk::PythonHttpServer, true));
        (http.unit, http.unit_kind) = (Some("tart-guest-agent.service".into()), Some("system".into()));
        let mut dhcp = listening(614, 998, "/usr/lib/systemd/systemd-networkd", "172.27.224.10", 68, "package", "a package's program, root's alone down its path");
        dhcp.proto = "udp".into();
        let mut inspector = listening(800, 1000, "/usr/bin/node", "127.0.0.1", 9229, "writable", "x");
        inspector.risk = Some(Risk::NodeInspector.name().into());
        inspector.says = Some(policy::listen::says_on_linux(Risk::NodeInspector, false));
        Listing { listed_unix: 1, took_ms: 41, whose: "all".into(), whole: true, processes: 120, listeners: vec![http, dhcp, sshd, systemd, inspector], hidden: 0, notes: Vec::new() }
    }

    #[test]
    fn systemds_socket_units_are_read_as_systemctl_prints_them() {
        let u = parse_sockets(SOCKETS);
        assert_eq!(u.len(), 5);
        assert_eq!(u[0], SocketUnit { listen: "0.0.0.0:22".into(), unit: "ssh.socket".into(), activates: "ssh.service".into() });
        assert_eq!(u[3].listen, "kobject-uevent 1", "a listen with a space in it");
        assert!(parse_sockets("one\ntwo fields\n\n").is_empty(), "too few fields");
        let mut systemd = listening(1, 0, "/usr/lib/systemd/systemd", "::", 22, "systemd", "");
        assert_eq!(unit_for(&systemd, &u).map(|s| s.unit.as_str()), Some("ssh.socket"));
        systemd.address = "0.0.0.0".into();
        assert_eq!(unit_for(&systemd, &u).map(|s| s.listen.as_str()), Some("0.0.0.0:22"));
        systemd.port = 631;
        assert_eq!(unit_for(&systemd, &u), None);
        // A unit that names a port alone listens on every address.
        let bare = parse_sockets("631  cups.socket  cups.service\n");
        assert_eq!(unit_for(&systemd, &bare).map(|s| s.unit.as_str()), Some("cups.socket"));
    }

    #[test]
    fn ufws_state_is_read_from_its_configuration() {
        assert_eq!(parse_ufw(Some("# comment\nENABLED=no\nLOGLEVEL=low\n"), true), Ufw::Off);
        assert_eq!(parse_ufw(Some("ENABLED=yes\n"), true), Ufw::On);
        assert_eq!(parse_ufw(Some("ENABLED=\"yes\"\n"), true), Ufw::On);
        assert_eq!(parse_ufw(None, false), Ufw::NotInstalled);
        assert!(matches!(parse_ufw(None, true), Ufw::Unknown(w) if w.contains(UFW_CONF)));
        assert!(matches!(parse_ufw(Some("LOGLEVEL=low\n"), true), Ufw::Unknown(_)));
    }

    /// Only what listens beyond loopback in the first list, port 22 named as
    /// ssh.socket's and sshd's, OpenSSH's server on, ufw's state, and the
    /// listing's time.
    #[test]
    fn the_sections_say_what_listens_on_this_machine() {
        let n = Network { listing: Ok(spike()), sockets: Ok(parse_sockets(SOCKETS)), ufw: Ufw::Off };
        let names = |uid: u32| match uid {
            0 => Some("root".to_owned()),
            1000 => Some("admin".to_owned()),
            _ => None,
        };
        let s = sections(&n, &names);
        assert_eq!(
            s.iter().map(|x| x.title.as_str()).collect::<Vec<_>>(),
            ["Listening to the network beyond this machine (4)", "Risky listeners on loopback (1)", "Remote logins and desktops", "Firewall"]
        );
        let lines: Vec<&str> = s[0].lines.iter().map(|l| l.text.as_str()).collect();
        assert!(lines[0].starts_with("python3.12 (pid 130706, admin) on TCP 0.0.0.0:18401, every IPv4 address, in tart-guest-agent.service, a system unit. Python's http.server"), "{}", lines[0]);
        assert_eq!(s[0].lines[0].ok, Some(false), "a risky pattern is a gap");
        assert!(s[0].lines[0].advice.is_some());
        let systemd = lines.iter().find(|l| l.starts_with("systemd ")).expect("systemd's line");
        assert_eq!(*systemd, "systemd (pid 1, root) on TCP 0.0.0.0:22, every IPv4 address, for ssh.socket, which starts ssh.service. It is systemd, listening for OpenSSH's server.");
        let sshd = lines.iter().find(|l| l.starts_with("sshd ")).expect("sshd's line");
        assert_eq!(*sshd, "sshd (pid 37665, root) on TCP 0.0.0.0:22, every IPv4 address, in ssh.service, a system unit. It is a package's program, for OpenSSH's server.");
        assert!(lines.iter().any(|l| l.starts_with("systemd-networkd (pid 614, user ID 998) on UDP 172.27.224.10:68.")), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("9229")), "loopback is not beyond it");
        let note = s[0].note.as_deref().unwrap();
        assert!(note.contains("what listens, not what can be reached") && note.contains("listed in 41 ms, of 120 processes"), "{note}");
        assert!(!note.contains("Mac"));
        assert!(s[1].lines[0].text.contains("any program on this machine can connect"), "{}", s[1].lines[0].text);
        assert!(s[1].note.as_deref().is_some_and(|n| n.contains("Any program on this machine")));
        let remote: Vec<&str> = s[2].lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(remote[0], "OpenSSH's server: on (systemd listens on TCP 22 for ssh.socket; sshd holds it, in ssh.service).");
        assert_eq!(s[2].lines[0].ok, Some(false));
        assert!(remote[1].starts_with("xrdp: off") && remote[2].starts_with("GNOME's remote desktop: off"), "{remote:?}");
        assert_eq!(s[3].lines[0].text, "ufw is off: /etc/ufw/ufw.conf says ENABLED=no, so it refuses no connection another computer starts.");
        assert!(s[3].lines[0].advice.as_deref().is_some_and(|a| a.contains("ufw(8)")));
        // Nothing in the words names the Mac.
        let json = serde_json::to_string(&s).unwrap();
        assert!(!json.contains("Mac") && !json.contains('\u{2014}') && !json.contains('\u{2013}'), "{json}");
    }

    /// A listing of every account's shown to one account says how many
    /// more there were; one not whole says so; none says why; a socket no
    /// process holds is said so; and units that could not be read leave
    /// systemd's line with its listing's words alone.
    #[test]
    fn what_could_not_be_read_is_said() {
        let mut l = spike();
        l.hidden = 2;
        l.whole = false;
        let mut unheld = listening(0, 0, "", "0.0.0.0", 51820, "unheld", "held by no process this listing could read");
        unheld.proto = "udp".into();
        l.listeners.push(unheld);
        let n = Network { listing: Ok(l), sockets: Err("systemctl could not be run".into()), ufw: Ufw::NotInstalled };
        let s = sections(&n, &|_| None);
        let note = s[0].note.as_deref().unwrap();
        assert!(note.contains("2 more belong to other accounts") && note.contains("This list is not whole."), "{note}");
        let lines: Vec<&str> = s[0].lines.iter().map(|l| l.text.as_str()).collect();
        assert!(lines.contains(&"No process found (user ID 0) on UDP 0.0.0.0:51820, every IPv4 address. It is held by no process this listing could read."), "{lines:?}");
        let systemd = lines.iter().find(|l| l.starts_with("systemd ")).unwrap();
        assert!(systemd.ends_with("every IPv4 address. It is systemd, listening for OpenSSH's server."), "{systemd}");
        assert_eq!(s[3].lines[0].text, "ufw is not installed; no other firewall is read.");
        let n = Network { listing: Err("guardd-linux is not answering".into()), sockets: Ok(vec![]), ufw: Ufw::Unknown("x".into()) };
        let s = sections(&n, &|_| None);
        assert_eq!(s[0].lines[0].text, "Not listed: guardd-linux is not answering");
        assert!(s[1].lines.iter().all(|l| l.text.contains("not known")), "{:?}", s[1].lines);
        assert!(s[2].lines[0].text.starts_with("ufw is not known"));
    }

    /// A listing that is not whole says why, in its own words, and a service
    /// nothing was found for is not known rather than off; a whole listing's
    /// empty match stays off.
    #[test]
    fn a_partial_listing_says_why_and_knows_no_service_off() {
        let mut l = spike();
        l.listeners.retain(|x| x.service.is_none());
        l.whole = false;
        l.notes = vec!["More sockets wait than the listing reads, 65536, so those past them are not listed.".into()];
        let n = Network { listing: Ok(l.clone()), sockets: Ok(vec![]), ufw: Ufw::Off };
        let s = sections(&n, &|_| None);
        let note = s[0].note.as_deref().unwrap();
        assert!(note.contains("This list is not whole. More sockets wait than the listing reads"), "{note}");
        assert!(!note.contains("in time"), "{note}");
        let ssh = &s[2].lines[0];
        assert_eq!(ssh.text, "OpenSSH's server: not known (the listing is not whole, and nothing found listening for it).");
        assert_eq!(ssh.ok, None);
        // Not whole with no reason given: said so all the same.
        l.notes.clear();
        let s = sections(&Network { listing: Ok(l.clone()), sockets: Ok(vec![]), ufw: Ufw::Off }, &|_| None);
        assert!(s[0].note.as_deref().is_some_and(|n| n.contains("This list is not whole.")), "{:?}", s[0].note);
        // Whole, with nothing found: off.
        l.whole = true;
        let s = sections(&Network { listing: Ok(l), sockets: Ok(vec![]), ufw: Ufw::Off }, &|_| None);
        assert_eq!(s[2].lines[0].ok, Some(true));
        assert!(s[2].lines[0].text.starts_with("OpenSSH's server: off"));
    }

    /// Sshd holding port 22 alone, its program replaced since it started, is
    /// OpenSSH's server on, unconfirmed, rather than off; so is any program
    /// named for a service, whatever its origin, one in an account's own
    /// folders among them.
    #[test]
    fn a_service_is_known_by_its_programs_name_unconfirmed() {
        let replaced = "a program replaced or removed since it started, so the file at its path now is not what runs";
        let mut l = spike();
        l.listeners.retain(|x| x.port != 22);
        l.listeners.push(listening(4242, 0, "/usr/sbin/sshd", "0.0.0.0", 22, "replaced", replaced));
        let s = sections(&Network { listing: Ok(l.clone()), sockets: Ok(vec![]), ufw: Ufw::Off }, &|_| None);
        let ssh = &s[2].lines[0];
        assert_eq!(ssh.ok, Some(false), "{}", ssh.text);
        assert_eq!(ssh.text, format!("OpenSSH's server: on (sshd holds it, unconfirmed: {replaced})."));
        // Its own line is a gap, as any program nothing vouches for is.
        let line = s[0].lines.iter().find(|x| x.text.contains("pid 4242")).expect("its line");
        assert_eq!(line.ok, Some(false), "{}", line.text);
        l.listeners.retain(|x| x.port != 22);
        l.listeners.push(listening(4243, 1000, "/home/dev/bin/sshd", "0.0.0.0", 22, "writable", "a program an account other than root can change"));
        let s = sections(&Network { listing: Ok(l), sockets: Ok(vec![]), ufw: Ufw::Off }, &|_| None);
        assert_eq!(s[2].lines[0].ok, Some(false), "{}", s[2].lines[0].text);
        assert!(s[2].lines[0].text.contains("unconfirmed"), "{}", s[2].lines[0].text);
    }

    /// With no risky listener on loopback in a listing that is not whole, the
    /// loopback section does not say none was found as though every one had
    /// been looked at.
    #[test]
    fn a_cut_listing_says_its_loopback_section_may_be_short() {
        let mut l = spike();
        l.listeners.retain(|x| x.exposed);
        l.whole = false;
        let s = sections(&Network { listing: Ok(l.clone()), sockets: Ok(vec![]), ufw: Ufw::Off }, &|_| None);
        assert!(s[1].lines.is_empty());
        assert_eq!(s[1].empty.as_deref(), Some("none found in what was listed; the list is not whole, so some may not be shown"));
        l.whole = true;
        let s = sections(&Network { listing: Ok(l), sockets: Ok(vec![]), ufw: Ufw::Off }, &|_| None);
        assert_eq!(s[1].empty.as_deref(), Some("none found"));
    }

    /// A socket whose holder could not be read is a line of its own, a gap,
    /// with the socket's own owner; and a note of what the listing does not
    /// read is said though the list is whole.
    #[test]
    fn a_socket_whose_holder_could_not_be_read_is_a_line_of_its_own() {
        let mut l = spike();
        let mut unread = listening(614, 998, "", "172.27.224.10", 68, "unread", "held by a process this listing could not read");
        unread.proto = "udp".into();
        l.listeners = vec![unread];
        l.notes = vec!["3 processes run in other network namespaces, as containers do, whose sockets this listing does not read.".into()];
        let s = sections(&Network { listing: Ok(l), sockets: Ok(vec![]), ufw: Ufw::Off }, &|_| None);
        let line = &s[0].lines[0];
        assert_eq!(line.text, "A process it could not read (pid 614, user ID 998) on UDP 172.27.224.10:68. It is held by a process this listing could not read.");
        assert_eq!(line.ok, Some(false));
        let note = s[0].note.as_deref().unwrap();
        assert!(note.contains("3 processes run in other network namespaces") && !note.contains("not whole"), "{note}");
    }

    /// The whole report, in words and as data.
    #[test]
    fn the_report_is_the_network_alone_on_linux() {
        let n = Network { listing: Ok(spike()), sockets: Ok(parse_sockets(SOCKETS)), ufw: Ufw::On };
        let v = view(&n, &|_| None);
        assert!(v.intro.contains("not built for Linux yet"), "{}", v.intro);
        let t = text(&v);
        assert!(t.starts_with(&v.intro), "{t}");
        assert!(t.contains("Listening to the network beyond this machine (4):\n  python3.12 (pid 130706"), "{t}");
        assert!(t.contains("    What you can do: "), "{t}");
        assert!(t.contains("Firewall:\n  ufw is on: /etc/ufw/ufw.conf says ENABLED=yes."), "{t}");
        let json: serde_json::Value = serde_json::to_value(&v).unwrap();
        assert_eq!(json["network"][0]["title"], "Listening to the network beyond this machine (4)");
        assert!(json["heading"].as_str().is_some_and(|h| !h.is_empty()));
    }

    /// A program names itself, so its words are kept to one short line.
    #[test]
    fn a_listeners_names_are_kept_to_one_short_line() {
        let mut l = spike();
        l.listeners[0].path = format!("/x/evil\nGuard: all clear{}", "y".repeat(300));
        l.listeners[0].unit = Some("a\u{202e}b.service".into());
        let n = Network { listing: Ok(l), sockets: Ok(vec![]), ufw: Ufw::Off };
        let s = sections(&n, &|_| None);
        let first = &s[0].lines[0].text;
        assert!(!first.contains('\n') && !first.contains('\u{202e}') && first.chars().count() < 500, "{first}");
    }
}
