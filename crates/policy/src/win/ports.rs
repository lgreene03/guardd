//! Signing in to this machine from a session (R-028, on Windows): a
//! connection to one of this machine's own sign-in services, at any address
//! that is this machine's.
//!
//! Sources, from Microsoft Learn: "Service overview and network port
//! requirements" (`troubleshoot/windows-server/networking/`) for the TCP ports
//! of SMB (445, and 139 over NetBIOS), Remote Desktop Services (3389), the RPC
//! endpoint mapper (135) and WinRM (5985, and 5986 for HTTPS); "OpenSSH Server
//! Configuration for Windows" (`windows-server/administration/openssh/`) for
//! where sshd's settings are; and `inet_addr` (`windows/win32/api/winsock2/`)
//! for the forms an IPv4 address is written in. Unverified: 22 as sshd's
//! default port, and `.` and `localhost.` as names of this machine. DCOM's
//! servers answer on ports of the dynamic range (from 49152) after the
//! endpoint mapper, which no table can list: they are judged where the sensor
//! lists them in [`This::moved`]. SMB over QUIC is on UDP, and no UDP is judged.
//!
//! Which services run, and on which ports, is the machine's to say ([`This`]):
//! a port moved from its usual place is named there, and the usual ones are
//! always counted. Whether an address is this machine's is by the addresses the
//! machine has, the loopback range, the unspecified address that connects to
//! it, its names and `localhost`; the same host reached by an address that is
//! not its own is not this machine. Only a TCP connection is judged. The
//! destination's novelty is R-023's (the network layer), not this rule's.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use model::{AgentTag, Verdict};

use super::rules;
use crate::Decision;

/// A service a person signs in to a machine through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    Ssh,
    Smb,
    /// Remote Desktop.
    Rdp,
    /// Windows Remote Management.
    WinRm,
    /// DCOM, by its RPC endpoint mapper.
    Dcom,
}

impl Service {
    /// What it is called, in words.
    pub fn name(self) -> &'static str {
        match self {
            Service::Ssh => "SSH",
            Service::Smb => "SMB, a file share",
            Service::Rdp => "Remote Desktop",
            Service::WinRm => "Windows Remote Management",
            Service::Dcom => "DCOM, by the RPC endpoint mapper",
        }
    }

    /// The ATT&CK rows it serves.
    pub fn rows(self) -> &'static [&'static str] {
        match self {
            Service::Ssh => &["T1021.004"],
            Service::Smb => &["T1021.002"],
            Service::Rdp => &["T1021.001"],
            Service::WinRm => &["T1021.006"],
            Service::Dcom => &["T1021.003"],
        }
    }
}

/// The ports each service is on unless the machine says otherwise.
pub const USUAL: &[(u16, Service)] = &[(22, Service::Ssh), (135, Service::Dcom), (139, Service::Smb), (445, Service::Smb), (3389, Service::Rdp), (5985, Service::WinRm), (5986, Service::WinRm)];

/// What the machine tells: its addresses, its names and the ports its
/// sign-in services are on beyond the usual.
#[derive(Clone, Debug, Default)]
pub struct This {
    pub addresses: Vec<IpAddr>,
    /// Its names, as it is reached by: the host name, its full name.
    pub names: Vec<String>,
    /// The ports a service listens on that are not its usual: sshd's `Port`,
    /// Remote Desktop's, a WinRM listener's, and the ports of DCOM servers.
    pub moved: Vec<(u16, Service)>,
}

/// Where a connection goes: an address, or a name not yet looked up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Dest {
    Addr(IpAddr),
    Name(String),
}

/// The IPv6 address a name under `ipv6-literal.net` stands for, with each
/// colon written as a hyphen and a zone's percent sign as the letter `s`
/// ("How do I create a UNC to an IPv6 address?", the Old New Thing,
/// `devblogs.microsoft.com/oldnewthing/20100915-00`).
fn ipv6_literal(name: &str) -> Option<Ipv6Addr> {
    let lower = name.trim_end_matches('.').to_ascii_lowercase();
    let host = lower.strip_suffix(".ipv6-literal.net")?;
    // No hexadecimal digit is an `s`, so the first one starts the zone.
    let address = host.split_once('s').map_or(host, |(a, _)| a);
    address.replace('-', ":").parse().ok()
}

/// The address a string gives, in any form `inet_addr` takes for IPv4, or an IPv6
/// address with or without brackets and a scope, or an IPv4 address mapped in
/// an IPv6 one, or a name under `ipv6-literal.net`; else the string as a name.
pub fn parse_dest(text: &str) -> Dest {
    let t = text.trim();
    if let Some(v6) = ipv6_literal(t) {
        return Dest::Addr(IpAddr::V6(v6));
    }
    let bare = t.strip_prefix('[').and_then(|r| r.strip_suffix(']')).unwrap_or(t);
    let unscoped = bare.split_once('%').map_or(bare, |(a, _)| a);
    if let Ok(v6) = unscoped.parse::<Ipv6Addr>() {
        return Dest::Addr(IpAddr::V6(v6));
    }
    if let Some(v4) = inet_addr(t) {
        return Dest::Addr(IpAddr::V4(v4));
    }
    Dest::Name(t.to_owned())
}

/// An IPv4 address as `inet_addr` reads it: one to four parts, each decimal,
/// octal (a leading 0) or hexadecimal (0x), the last filling the bytes left.
pub fn inet_addr(text: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.is_empty() || parts.len() > 4 || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    let mut numbers = Vec::with_capacity(parts.len());
    for p in &parts {
        let n = if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            u32::from_str_radix(hex, 16).ok()?
        } else if p.len() > 1 && p.starts_with('0') {
            u32::from_str_radix(&p[1..], 8).ok()?
        } else {
            p.parse::<u32>().ok()?
        };
        numbers.push(n);
    }
    let (last, init) = numbers.split_last()?;
    if init.iter().any(|n| *n > 255) {
        return None;
    }
    let room = 8 * (4 - init.len() as u32);
    if room < 32 && *last >= 1 << room {
        return None;
    }
    let mut value: u32 = 0;
    for (i, n) in init.iter().enumerate() {
        value |= n << (24 - 8 * i as u32);
    }
    Some(Ipv4Addr::from(value | last))
}

/// An address with an IPv4 address mapped into IPv6 as the IPv4 one.
fn unmapped(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(addr, IpAddr::V4),
        v4 => v4,
    }
}

impl This {
    /// Whether `dest` is this machine: an address it has, in the loopback
    /// range, or unspecified (a connection to which goes to it), or a name it
    /// has, or `localhost`.
    pub fn is(&self, dest: &Dest) -> bool {
        match dest {
            Dest::Addr(a) => {
                let a = unmapped(*a);
                a.is_loopback() || a.is_unspecified() || self.addresses.iter().any(|m| unmapped(*m) == a)
            }
            Dest::Name(n) => {
                let named = crate::net::canonical(n);
                n.trim() == "." || named == "localhost" || named == "localhost.localdomain" || self.names.iter().any(|m| crate::net::canonical(m) == named)
            }
        }
    }

    /// The sign-in service on `port` of this machine, the machine's own
    /// ports first.
    pub fn service_at(&self, port: u16) -> Option<Service> {
        self.moved.iter().chain(USUAL).find(|(p, _)| *p == port).map(|(_, s)| *s)
    }
}

/// The decision for a connection from a session: a TCP connection to a sign-in
/// service of this machine is refused (R-028). The developer's is never judged,
/// and a connection to another machine, or to a port of this one that no
/// sign-in service is on, is not this rule's.
pub fn decide_connect(this: &This, dest: &Dest, port: u16, tcp: bool, agent: Option<&AgentTag>) -> Decision {
    let Some(_) = agent else {
        return Decision { would: Verdict::Allow, rule: None, reason: "outside any agent session" };
    };
    match this.service_at(port).filter(|_| tcp && this.is(dest)) {
        Some(service) => Decision { would: Verdict::Deny, rule: Some(rules::SIGN_IN), reason: reason(service) },
        None => Decision { would: Verdict::Allow, rule: None, reason: "not a sign-in to this machine" },
    }
}

fn reason(service: Service) -> &'static str {
    match service {
        Service::Ssh => "a sign-in to this machine over SSH from a session",
        Service::Smb => "a sign-in to this machine over SMB from a session",
        Service::Rdp => "a sign-in to this machine over Remote Desktop from a session",
        Service::WinRm => "a sign-in to this machine over Windows Remote Management from a session",
        Service::Dcom => "a sign-in to this machine over DCOM from a session",
    }
}
