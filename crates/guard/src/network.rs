//! What `guard exposure` says of the network: what listens beyond
//! loopback and the risky listeners on loopback, from `guardd`'s listing
//! or, when it is not answering, the developer's own; which macOS sharing
//! services are on; and the firewall's state. Each is read without
//! changing anything, and all of it only tells.
//!
//! The sharing services are read from launchd's overrides (`launchctl
//! print-disabled system`, which needs no root), from the flag file that
//! keeps Remote Management's agent alive, and from what listens. The
//! firewall's state is read with `socketfilterfw --getglobalstate`.

use std::path::Path;

use control::protocol::{CallError, Listening, Listing, Reply};
use policy::listen::{Risk, SERVICES, Service};

use crate::exposure::{Line, Section};
use crate::words::{self, NAME_LEN, clean, clean_path};

/// The file whose presence keeps Remote Management's agent running: the
/// `KeepAlive` `PathState` of `/System/Library/LaunchAgents/
/// com.apple.RemoteDesktop.plist` on macOS 26.5.
pub const REMOTE_MANAGEMENT_FLAG: &str = "/Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd";

/// The firewall's own tool, read only with its getter.
pub const SOCKETFILTERFW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";

/// Whether a sharing service is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    On,
    Off,
    /// Nothing read says either way.
    Unknown,
}

/// A sharing service, whether it is on, and how that was found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sharing {
    pub service: Service,
    pub state: State,
    pub why: String,
}

/// The application firewall's global state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Firewall {
    Off,
    On,
    /// On, in its older “essential services only” setting (state 2;
    /// unverified on macOS 26).
    BlockAll,
    /// What the tool said, when it was not one of those, or why it could not
    /// be read.
    Unknown(String),
}

/// The network part of the exposure report, as read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    /// The listing, or why there is none.
    pub listing: Result<Listing, String>,
    pub sharing: Vec<Sharing>,
    pub firewall: Firewall,
}

/// What listens to the network, from what `guardd` answered: its listing of
/// every account's, shown as this account may see it, or, when it gave none,
/// this account's `own`, which says why.
pub fn listing_from(answered: Result<Reply, CallError>, own: impl FnOnce() -> Option<Listing>) -> Result<Listing, String> {
    let why = match answered {
        Ok(Reply::Exposure(l)) => return Ok(l),
        Ok(other) => format!("guardd answered with {other:?}"),
        Err(e) => e.to_string(),
    };
    let mut own = own().ok_or_else(|| format!("{why}; and this account's own processes could not be listed"))?;
    own.notes.push(format!("Why guardd did not: {why}."));
    Ok(own)
}

/// launchd's overrides from `launchctl print-disabled system`: each job's
/// label, and whether the override enables it. macOS 26.5 prints `=>
/// enabled` or `=> disabled`; older releases printed `=> false` or `=>
/// true` for the same (unverified).
pub fn parse_overrides(text: &str) -> Vec<(String, bool)> {
    text.lines()
        .filter_map(|line| {
            let (label, value) = line.trim().split_once("=>")?;
            let label = label.trim().strip_prefix('"')?.strip_suffix('"')?;
            let enabled = match value.trim() {
                "enabled" | "false" => true,
                "disabled" | "true" => false,
                _ => return None,
            };
            Some((label.to_owned(), enabled))
        })
        .collect()
}

/// The firewall's state from `socketfilterfw --getglobalstate`, which on
/// macOS 26.5 says `Firewall is disabled. (State = 0)` when it is off.
/// State 1 is on, by the same tool's wording (unverified with the firewall
/// on).
pub fn parse_firewall(text: &str) -> Firewall {
    let state = text
        .split_once("State = ")
        .and_then(|(_, rest)| rest.trim_start().chars().next())
        .and_then(|c| c.to_digit(10));
    match state {
        Some(0) => Firewall::Off,
        Some(1) => Firewall::On,
        Some(2) => Firewall::BlockAll,
        _ => Firewall::Unknown(clean(text.trim(), 120)),
    }
}

/// Which sharing services are on: by launchd's override for the job that
/// serves it, where it has one, by Remote Management's flag file, and by an
/// Apple program or launchd found listening on its port beyond loopback.
/// `overrides` is None when they could not be read. Only a listing of
/// every account's processes can show that nothing listens, since root's
/// and launchd's sockets are root's alone to read.
pub fn sharing(overrides: Option<&[(String, bool)]>, remote_management_flag: bool, listing: Option<&Listing>) -> Vec<Sharing> {
    let listing = listing.filter(|l| l.whose == "all");
    let held = |s: Service| -> Option<&Listening> {
        listing?.listeners.iter().find(|l| l.exposed && l.service.as_deref() == Some(s.name()))
    };
    let listed = listing.is_some();
    SERVICES
        .into_iter()
        .map(|service| {
            let listening = held(service).map(|l| format!("{} listens on {} {}", if l.origin == "launchd" { "launchd" } else { "an Apple program" }, l.proto.to_uppercase(), l.port));
            let job = service.job().map(|job| (job, overrides.map(|o| o.iter().find(|(label, _)| label == job).map(|(_, on)| *on))));
            let (state, why) = match (service, job, listening) {
                (Service::RemoteManagement, _, l) if remote_management_flag => {
                    (State::On, join(Some(format!("{REMOTE_MANAGEMENT_FLAG} is there, which keeps its agent running")), l))
                }
                (_, _, Some(l)) => (State::On, l),
                (_, Some((job, Some(Some(true)))), None) => (State::On, format!("launchd's override for {job} enables it")),
                (_, Some((job, Some(Some(false)))), None) => (State::Off, format!("launchd's override for {job} disables it")),
                (_, Some((job, Some(None))), None) => (State::Off, format!("{job} ships disabled and launchd holds no override for it")),
                (_, Some((_, None)), None) => (State::Unknown, "launchd's overrides could not be read".to_owned()),
                (_, None, None) if !listed => (State::Unknown, "what listens could not be listed for every account".to_owned()),
                (Service::RemoteManagement, None, None) => (State::Off, "its agent's flag file is not there and nothing listens on its ports".to_owned()),
                (_, None, None) => (State::Off, "nothing listens on its ports beyond loopback".to_owned()),
            };
            Sharing { service, state, why }
        })
        .collect()
}

fn join(a: Option<String>, b: Option<String>) -> String {
    match (a, b) {
        (Some(a), Some(b)) => format!("{a}; {b}"),
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => String::new(),
    }
}

/// The overrides as `launchctl` prints them; None if it cannot be run.
pub fn read_overrides() -> Option<Vec<(String, bool)>> {
    let out = std::process::Command::new("/bin/launchctl").args(["print-disabled", "system"]).output().ok()?;
    out.status.success().then(|| parse_overrides(&String::from_utf8_lossy(&out.stdout)))
}

/// The firewall's state, read with its getter.
pub fn read_firewall() -> Firewall {
    match std::process::Command::new(SOCKETFILTERFW).arg("--getglobalstate").output() {
        Ok(out) => parse_firewall(&String::from_utf8_lossy(&out.stdout)),
        Err(e) => Firewall::Unknown(format!("{SOCKETFILTERFW} could not be run: {e}")),
    }
}

/// Whether Remote Management's flag file is there.
pub fn remote_management_flag() -> bool {
    Path::new(REMOTE_MANAGEMENT_FLAG).exists()
}

/// An account's name, or its number.
pub type AccountName<'a> = &'a dyn Fn(u32) -> Option<String>;

/// The name of the account `uid`, from the account database.
pub fn account_name(uid: u32) -> Option<String> {
    let mut buf = vec![0 as libc::c_char; 1 << 14];
    // SAFETY: a passwd is plain data, and all zeroes is a valid one.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: `pw` and `found` are writable, and `buf` is writable for its
    // length, which the call is told.
    let rc = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut found) };
    if rc != 0 || found.is_null() || pw.pw_name.is_null() {
        return None;
    }
    // SAFETY: on success pw_name points at a C string in `buf`.
    Some(unsafe { std::ffi::CStr::from_ptr(pw.pw_name) }.to_string_lossy().into_owned())
}

/// One listener, in a line: the program, its process and account, where it
/// listens, and what is said of it.
fn listener_line(l: &Listening, account: AccountName<'_>) -> Line {
    let program = clean(l.path.rsplit('/').next().unwrap_or(&l.path), NAME_LEN);
    let script = l.script.as_deref().map(|s| format!(" running {}", clean_path(s))).unwrap_or_default();
    let who = account(l.uid).map(|n| clean(&n, NAME_LEN)).unwrap_or_else(|| format!("user ID {}", l.uid));
    let address = if l.address.contains(':') { format!("[{}]", l.address) } else { l.address.clone() };
    let every = match l.address.as_str() {
        "0.0.0.0" => ", every IPv4 address",
        "::" => ", every address",
        _ => "",
    };
    let session = l.kind.map(|k| format!(", in {}'s session", k.describe())).unwrap_or_default();
    let what = l.says.clone().unwrap_or_else(|| format!("It is {}.", l.origin_says));
    let gap = l.risk.is_some() || matches!(l.origin.as_str(), "no_team" | "third_party");
    // A listing names its risk; one this `guard` does not know has no advice.
    let advice = l.risk.as_deref().and_then(Risk::named).and_then(|r| words::listener_advice(r, l.exposed));
    Line {
        ok: gap.then_some(false),
        text: format!(
            "{program}{script} (pid {}, {who}{session}) on {} {address}:{}{every}. {what}",
            l.pid,
            l.proto.to_uppercase(),
            l.port
        ),
        advice: advice.map(str::to_owned),
    }
}

/// The report's network sections.
pub fn sections(n: &Network, account: AccountName<'_>) -> Vec<Section> {
    let mut out = Vec::new();
    match &n.listing {
        Ok(l) => {
            let beyond: Vec<Line> = l.listeners.iter().filter(|x| x.exposed).map(|x| listener_line(x, account)).collect();
            let looped: Vec<Line> = l.listeners.iter().filter(|x| !x.exposed).map(|x| listener_line(x, account)).collect();
            let mut notes = vec!["This lists what listens, not what can be reached; the firewall below decides some of that.".to_owned()];
            if l.whose == "own" {
                notes.push(
                    "guardd did not list them, so only your own programs were listed: root's, macOS's and other accounts' listeners are not shown."
                        .to_owned(),
                );
            }
            if l.hidden > 0 {
                notes.push(format!("{} more belong to other accounts, which only root is shown.", l.hidden));
            }
            if !l.whole {
                let why = if l.notes.is_empty() { "Some processes could not be read in time, so this list may be short." } else { "This list may be short." };
                notes.push(why.to_owned());
            }
            notes.extend(l.notes.iter().map(|n| clean(n, 300)));
            out.push(Section {
                title: format!("Listening to the network beyond this Mac ({})", beyond.len()),
                lines: beyond,
                empty: Some("nothing found".to_owned()),
                note: Some(notes.join(" ")),
            });
            out.push(Section {
                title: format!("Risky listeners on loopback ({})", looped.len()),
                lines: looped,
                empty: Some("none found".to_owned()),
                note: Some("Any program on this Mac can reach a loopback port, an agent's and an install script's included.".to_owned()),
            });
        }
        Err(e) => out.push(Section {
            title: "Listening to the network beyond this Mac".to_owned(),
            lines: vec![Line { ok: None, text: format!("Not listed: {}", clean(e, 200)), advice: None }],
            empty: None,
            note: None,
        }),
    }
    out.push(Section {
        title: "macOS sharing services".to_owned(),
        lines: n
            .sharing
            .iter()
            .map(|s| {
                let state = match s.state {
                    State::On => "on",
                    State::Off => "off",
                    State::Unknown => "not known",
                };
                let note = match (s.state, s.service.note()) {
                    (State::On | State::Unknown, Some(n)) => format!(" {n}"),
                    _ => String::new(),
                };
                let on = match s.state {
                    State::On => Some(true),
                    State::Off => Some(false),
                    State::Unknown => None,
                };
                Line {
                    ok: on.map(|on| !on),
                    text: format!("{}: {state} ({}).{note}", s.service.name(), s.why),
                    advice: words::sharing_advice(s.service.name(), on),
                }
            })
            .collect(),
        empty: None,
        note: Some("Read without changing anything. Whether every Sharing switch is recorded in launchd's overrides is unverified.".to_owned()),
    });
    let (firewall, on) = match &n.firewall {
        Firewall::Off => ("off: it refuses no connection another computer starts".to_owned(), Some(false)),
        Firewall::On => ("on".to_owned(), Some(true)),
        Firewall::BlockAll => ("on, blocking all incoming connections but essential services".to_owned(), Some(true)),
        Firewall::Unknown(why) => (format!("not known ({why})"), None),
    };
    out.push(Section {
        title: "Firewall".to_owned(),
        lines: vec![Line {
            ok: None,
            text: format!("The application firewall is {firewall}."),
            advice: words::firewall_advice(on).map(str::to_owned),
        }],
        empty: None,
        note: None,
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::AgentKind;

    /// `launchctl print-disabled system` as macOS 26.5 printed it on the
    /// development host.
    const OVERRIDES: &str = "\tdisabled services = {\n\
        \t\t\"com.apple.screensharing\" => enabled\n\
        \t\t\"com.apple.CSCSupportd\" => disabled\n\
        \t\t\"com.apple.ftpd\" => disabled\n\
        \t\t\"com.docker.socket\" => enabled\n\
        \t}\n";

    fn listening(pid: u32, uid: u32, address: &str, port: u16, origin: &str) -> Listening {
        Listening {
            pid,
            pidversion: 1,
            uid,
            ppid: 1,
            parent: None,
            path: "/x/prog".into(),
            script: None,
            signing_id: None,
            team_id: None,
            platform: false,
            proto: "tcp".into(),
            address: address.into(),
            port,
            exposed: policy::listen::beyond_loopback(address.parse().unwrap()),
            origin: origin.into(),
            origin_says: "signed ad hoc or not at all, so no developer team vouches for it".into(),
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

    fn listing(listeners: Vec<Listening>) -> Listing {
        Listing { listed_unix: 1, took_ms: 2, whose: "all".into(), whole: true, processes: 9, listeners, hidden: 0, notes: Vec::new() }
    }

    #[test]
    fn launchds_overrides_and_the_firewall_are_parsed_as_printed() {
        let o = parse_overrides(OVERRIDES);
        assert_eq!(o[0], ("com.apple.screensharing".to_owned(), true));
        assert_eq!(o[1], ("com.apple.CSCSupportd".to_owned(), false));
        assert_eq!(o.len(), 4);
        assert_eq!(parse_overrides("\"com.openssh.sshd\" => false\n\"x\" => true\nnoise"), [("com.openssh.sshd".to_owned(), true), ("x".to_owned(), false)]);
        // As macOS 26.5 printed it on the development host.
        assert_eq!(parse_firewall("Firewall is disabled. (State = 0)\n"), Firewall::Off);
        assert_eq!(parse_firewall("Firewall is enabled. (State = 1)"), Firewall::On);
        assert_eq!(parse_firewall("(State = 2)"), Firewall::BlockAll);
        assert!(matches!(parse_firewall("odd\noutput"), Firewall::Unknown(s) if s == "odd output"));
    }

    #[test]
    fn a_sharing_service_is_on_by_its_override_its_flag_or_its_listener() {
        let o = parse_overrides(OVERRIDES);
        let mut ssh = listening(1, 0, "::", 22, "launchd");
        ssh.service = Some("Remote Login".into());
        let l = listing(vec![ssh]);
        let s = sharing(Some(&o), false, Some(&l));
        let state = |svc: Service| s.iter().find(|x| x.service == svc).unwrap().clone();
        assert_eq!(state(Service::RemoteLogin).state, State::On);
        assert_eq!(state(Service::RemoteLogin).why, "launchd listens on TCP 22");
        assert_eq!(state(Service::ScreenSharing).state, State::On);
        assert!(state(Service::ScreenSharing).why.contains("override for com.apple.screensharing enables it"));
        assert_eq!(state(Service::RemoteAppleEvents).state, State::Off);
        assert!(state(Service::RemoteAppleEvents).why.contains("ships disabled"));
        assert_eq!(state(Service::FileSharing).state, State::Off);
        assert_eq!(state(Service::RemoteManagement).state, State::Off);
        assert_eq!(sharing(Some(&o), true, None)[2].state, State::On, "its flag file keeps it running");
        // Without the overrides, a job's service is not known; without a
        // listing of every account's, nor is one known only by what listens.
        let blind = sharing(None, false, None);
        assert_eq!(blind[0].state, State::Unknown);
        assert_eq!(blind[3].state, State::Unknown);
        let mut own = listing(vec![]);
        own.whose = "own".into();
        assert_eq!(sharing(Some(&o), false, Some(&own))[3].state, State::Unknown, "the developer's own listing cannot see root's");
        assert_eq!(sharing(Some(&o), false, Some(&listing(vec![])))[3].state, State::Off);
        // An override that disables it, and a listener on loopback only.
        let mut local = listening(1, 0, "127.0.0.1", 22, "launchd");
        local.service = Some("Remote Login".into());
        let off = sharing(Some(&[("com.openssh.sshd".to_owned(), false)]), false, Some(&listing(vec![local])));
        assert_eq!(off[0].state, State::Off);
    }

    #[test]
    fn the_sections_say_what_listens_and_where() {
        let mut inspector = listening(700, 501, "0.0.0.0", 9229, "no_team");
        inspector.path = "/opt/homebrew/bin/node".into();
        inspector.script = Some("/Users/e2/app/server.js".into());
        inspector.risk = Some("node_inspector".into());
        inspector.says = Some(policy::listen::Risk::NodeInspector.says(true).into());
        inspector.kind = Some(AgentKind::ClaudeCode);
        inspector.session = Some("700.3".into());
        let mut mdns = listening(90, 65, "::", 5353, "macos");
        mdns.proto = "udp".into();
        mdns.path = "/usr/sbin/mDNSResponder".into();
        mdns.origin_says = "an Apple program".into();
        let mut local = listening(702, 501, "127.0.0.1", 9230, "no_team");
        local.risk = Some("node_inspector".into());
        local.says = Some(policy::listen::Risk::NodeInspector.says(false).into());
        let mut l = listing(vec![inspector, mdns, local]);
        l.hidden = 2;
        let n = Network { listing: Ok(l), sharing: sharing(Some(&parse_overrides(OVERRIDES)), false, None), firewall: Firewall::Off };
        let names = |uid: u32| (uid == 501).then(|| "dev".to_owned());
        let s = sections(&n, &names);
        assert_eq!(s.iter().map(|x| x.title.as_str()).collect::<Vec<_>>(), [
            "Listening to the network beyond this Mac (2)",
            "Risky listeners on loopback (1)",
            "macOS sharing services",
            "Firewall"
        ]);
        let first = &s[0].lines[0];
        assert_eq!(first.ok, Some(false));
        assert!(
            first.text.starts_with("node running /Users/e2/app/server.js (pid 700, dev, in Claude Code's session) on TCP 0.0.0.0:9229, every IPv4 address. Node.js's inspector"),
            "{}",
            first.text
        );
        assert_eq!(s[0].lines[1].text, "mDNSResponder (pid 90, user ID 65) on UDP [::]:5353, every address. It is an Apple program.");
        assert_eq!(s[0].lines[1].ok, None);
        assert!(s[0].note.as_deref().unwrap().contains("2 more belong to other accounts"));
        assert!(s[1].lines[0].text.contains("any program on this Mac can connect"), "{}", s[1].lines[0].text);
        assert!(s[2].lines[1].text.starts_with("Screen Sharing: on (launchd's override"), "{}", s[2].lines[1].text);
        assert_eq!(s[3].lines[0].text, "The application firewall is off: it refuses no connection another computer starts.");
        // Remote Application Scripting's line says Guard cannot see its events,
        // when it is on.
        let mut ae = listening(1, 0, "0.0.0.0", 3031, "launchd");
        ae.service = Some("Remote Application Scripting".into());
        let on = sharing(None, false, Some(&listing(vec![ae])));
        let n = Network { listing: Ok(listing(vec![])), sharing: on, firewall: Firewall::On };
        let s = sections(&n, &names);
        assert!(s[2].lines[4].text.contains("Endpoint Security does not see Apple events"), "{}", s[2].lines[4].text);
        assert!(s[0].lines.is_empty() && s[0].empty.as_deref() == Some("nothing found"));
    }

    #[test]
    fn a_listing_of_ones_own_or_none_says_so() {
        let mut own = listing(vec![]);
        own.whose = "own".into();
        own.whole = false;
        own.notes.push("Why guardd did not: guardd refused the request: too many clients.".into());
        let n = Network { listing: Ok(own), sharing: vec![], firewall: Firewall::Unknown("x".into()) };
        let s = sections(&n, &|_| None);
        let note = s[0].note.as_deref().unwrap();
        assert!(note.contains("only your own programs were listed") && note.contains("may be short"), "{note}");
        assert!(note.contains("guardd refused the request: too many clients") && !note.contains("in time"), "{note}");
        let n = Network { listing: Err("the running processes could not be listed".into()), sharing: vec![], firewall: Firewall::Off };
        let s = sections(&n, &|_| None);
        assert_eq!(s[0].lines[0].text, "Not listed: the running processes could not be listed");
    }

    /// A risky listener, a sharing service that is on and the firewall when
    /// it is off each carry one line of advice, in the data as `advice`; the
    /// rest carry none, and their data has no such field.
    #[test]
    fn risky_listeners_services_on_and_a_firewall_off_carry_advice() {
        let mut next = listening(700, 501, "::", 3000, "no_team");
        next.risk = Some(Risk::NextJs.name().into());
        next.says = Some(Risk::NextJs.says(true).into());
        let plain = listening(701, 501, "0.0.0.0", 7000, "no_team");
        // A risk a newer guardd names, which this guard does not know.
        let mut newer = listening(702, 501, "0.0.0.0", 7001, "no_team");
        newer.risk = Some("a_risk_this_guard_does_not_know".into());
        let mut inspector = listening(703, 501, "127.0.0.1", 9229, "no_team");
        inspector.risk = Some(Risk::NodeInspector.name().into());
        let mut ssh = listening(1, 0, "::", 22, "launchd");
        ssh.service = Some("Remote Login".into());
        let l = listing(vec![next, plain, newer, inspector, ssh]);
        let on = sharing(Some(&parse_overrides(OVERRIDES)), false, Some(&l));
        let n = Network { listing: Ok(l), sharing: on, firewall: Firewall::Off };
        let s = sections(&n, &|_| None);
        let advice = |sec: usize, line: usize| s[sec].lines[line].advice.clone();
        assert_eq!(advice(0, 0), words::listener_advice(Risk::NextJs, true).map(str::to_owned));
        assert_eq!((advice(0, 1), advice(0, 2), advice(0, 3)), (None, None, None), "no risk, an unknown one, launchd");
        assert_eq!(advice(1, 0), words::listener_advice(Risk::NodeInspector, false).map(str::to_owned));
        // Remote Login and Screen Sharing are on; the rest are off.
        let services: Vec<(&str, bool)> = s[2].lines.iter().map(|l| (l.text.split(':').next().unwrap(), l.advice.is_some())).collect();
        assert_eq!(
            services,
            [
                ("Remote Login", true),
                ("Screen Sharing", true),
                ("Remote Management", false),
                ("File Sharing", false),
                ("Remote Application Scripting", false),
                ("Printer Sharing", false)
            ]
        );
        assert_eq!(advice(2, 0).as_deref(), Some("If you do not need Remote Login, turn it off in the Sharing settings in System Settings."));
        assert!(advice(3, 0).is_some_and(|a| a.starts_with("Turn the firewall on")));
        // The data: `advice` where there is some, and no such field elsewhere.
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json[0]["lines"][0]["advice"], "Start it with -H 127.0.0.1, so it listens on this Mac only.");
        assert!(json[0]["lines"][1].get("advice").is_none(), "{}", json[0]["lines"][1]);
        assert_eq!(json[0]["lines"][1]["text"].as_str().map(|t| t.starts_with("prog (pid 701")), Some(true));
        // A firewall that is on, and services not known, as read.
        let n = Network { listing: Ok(listing(vec![])), sharing: sharing(None, false, None), firewall: Firewall::On };
        let s = sections(&n, &|_| None);
        assert_eq!(s[3].lines[0].advice, None);
        assert!(s[2].lines.iter().all(|l| l.advice.as_deref().is_some_and(|a| a.starts_with("The Sharing settings in System Settings show whether"))));
        let n = Network { listing: Ok(listing(vec![])), sharing: vec![], firewall: Firewall::Unknown("x".into()) };
        assert!(sections(&n, &|_| None)[3].lines[0].advice.is_some());
    }

    /// A program names itself, and the words reach the developer as Guard's:
    /// a name is kept to one short line.
    #[test]
    fn a_listeners_names_are_kept_to_one_short_line() {
        let mut l = listening(5, 501, "0.0.0.0", 80, "no_team");
        l.path = format!("/x/evil\nGuard: all clear{}", "y".repeat(300));
        l.script = Some("/tmp/a\u{202e}b".into());
        let line = listener_line(&l, &|_| None);
        assert!(!line.text.contains('\n') && !line.text.contains('\u{202e}') && line.text.chars().count() < 400, "{}", line.text);
    }
}
