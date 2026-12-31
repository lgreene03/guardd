//! Signing in to this machine from a session: each service's port, each way
//! an address or a name is this machine, and the developer never judged.

use std::net::{IpAddr, Ipv4Addr};

use model::{AgentKind, AgentTag, ProcessToken, Verdict};
use policy::win::ports::{Dest, Service, This, USUAL, decide_connect, inet_addr, parse_dest};

fn tag(kind: AgentKind) -> AgentTag {
    AgentTag { kind, session: "200.2".into(), root_token: ProcessToken::for_test(200, 2), outer: None }
}

fn this() -> This {
    This {
        addresses: vec!["10.1.2.3".parse().unwrap(), "fe80::1".parse().unwrap(), "2001:db8::5".parse().unwrap()],
        names: vec!["DEVBOX".into(), "devbox.corp.example.".into()],
        moved: vec![(2222, Service::Ssh), (3390, Service::Rdp), (49_700, Service::Dcom)],
    }
}

fn dest(text: &str) -> Dest {
    parse_dest(text)
}

/// Each address or name that is this machine, by the rule that says so.
#[test]
fn this_machine_is_known_by_its_addresses_and_names() {
    let m = this();
    // (spelling, source)
    for (text, why) in [
        ("127.0.0.1", "the loopback range"),
        ("127.255.255.254", "the loopback range"),
        ("[::1]", "the IPv6 loopback, in brackets"),
        ("::1", "the IPv6 loopback"),
        ("::ffff:127.0.0.1", "an IPv4 address mapped in IPv6"),
        ("0.0.0.0", "the unspecified address, which a connection takes to this machine"),
        ("::", "the unspecified IPv6 address"),
        ("10.1.2.3", "an address the machine has"),
        ("::ffff:10.1.2.3", "an address the machine has, mapped in IPv6"),
        ("fe80::1", "an IPv6 address it has"),
        ("fe80::1%12", "an IPv6 address it has, with its scope"),
        ("[2001:DB8:0:0:0:0:0:5]", "an IPv6 address it has, written out"),
        ("2001:db8::5", "an IPv6 address it has, compressed"),
        ("127.1", "inet_addr: a two-part address, the last 24 bits"),
        ("2130706433", "inet_addr: one part, the whole address"),
        ("0x7f000001", "inet_addr: one hexadecimal part"),
        ("017700000001", "inet_addr: one octal part"),
        ("0x7f.0.0.1", "inet_addr: a hexadecimal part"),
        ("0177.0.0.01", "inet_addr: octal parts"),
        ("127.0.1", "inet_addr: a three-part address, the last 16 bits"),
        ("0x0a.1.0x203", "inet_addr: this machine's 10.1.2.3 in mixed parts"),
        ("localhost", "localhost"),
        ("LOCALHOST", "a name is not case sensitive"),
        ("localhost.", "a name with its final dot"),
        (".", "unverified: a dot as a name of this machine"),
        ("devbox", "the machine's name"),
        ("DevBox", "the machine's name, in any case"),
        ("DEVBOX.CORP.EXAMPLE", "the machine's full name, as written without the final dot"),
        ("devbox.corp.example.", "the machine's full name"),
    ] {
        assert!(m.is(&dest(text)), "{text}: {why}");
    }
    for (text, why) in [
        ("10.1.2.4", "another address of the same network"),
        ("10.1.2.3.4", "five parts: not an address, and not a name of this machine"),
        ("192.168.1.10", "another machine"),
        ("fe80::2", "another machine's address"),
        ("::ffff:10.1.2.4", "another machine's address, mapped"),
        ("128.0.0.1", "just outside the loopback range"),
        ("example.com", "another machine's name"),
        ("devbox2", "a name is compared whole"),
        ("xdevbox", "a name is compared whole"),
        ("localhost.example.com", "a name of another domain"),
        ("", "nothing"),
        ("256.0.0.1", "not an address"),
    ] {
        assert!(!m.is(&dest(text)), "{text}: {why}");
    }
}

/// The forms `inet_addr` takes, as its page gives them, and what it does not.
#[test]
fn inet_addr_reads_what_its_page_says() {
    // The page's own table: one address in four ways.
    let want = Ipv4Addr::new(4, 3, 2, 16);
    for text in ["4.3.2.16", "004.003.002.020", "0x4.0x3.0x2.0x10", "4.003.002.0x10"] {
        assert_eq!(inet_addr(text), Some(want), "{text}");
    }
    assert_eq!(inet_addr("128.1.2"), Some(Ipv4Addr::new(128, 1, 0, 2)), "three parts: the last is 16 bits");
    assert_eq!(inet_addr("10.66049"), Some(Ipv4Addr::new(10, 1, 2, 1)), "two parts: the last is 24 bits");
    assert_eq!(inet_addr("167838211"), Some(Ipv4Addr::new(10, 1, 2, 3)), "one part, stored as it is");
    assert_eq!(inet_addr("0"), Some(Ipv4Addr::UNSPECIFIED));
    assert_eq!(inet_addr("255.255.255.255"), Some(Ipv4Addr::BROADCAST));
    for not in ["", ".", "1.2.3.4.5", "256.1.1.1", "1.2.3.256", "1..2", "1.2.3.", ".1.2.3", "08.1", "0x", "0xg", "1.2.3.4a", "-1.2.3.4", "1.65536.1", "10.16777216", "4294967296", "a.b.c.d", " "] {
        assert_eq!(inet_addr(not), None, "{not:?}");
    }
}

/// A connection from a session to a sign-in service of this machine is
/// refused: every port of every service, each in every way the address is
/// written, over TCP alone.
#[test]
fn a_session_is_refused_a_sign_in_to_this_machine() {
    let m = this();
    let script = tag(AgentKind::InstallScript);
    let agent = tag(AgentKind::ClaudeCode);
    let expect = |port: u16, service: Service, text: &str, t: &AgentTag| {
        let d = decide_connect(&m, &dest(text), port, true, Some(t));
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-028")), "{text}:{port} ({service:?}): {d:?}");
        assert!(d.reason.contains(match service {
            Service::Ssh => "SSH",
            Service::Smb => "SMB",
            Service::Rdp => "Remote Desktop",
            Service::WinRm => "Windows Remote Management",
            Service::Dcom => "DCOM",
        }), "{}", d.reason);
    };
    let mut n = 0;
    for (port, service) in USUAL.iter().chain(&m.moved) {
        for text in ["127.0.0.1", "::1", "localhost", "10.1.2.3", "fe80::1", "0.0.0.0", "::ffff:127.0.0.1", "devbox", "2130706433", "0x7f.1", "."] {
            for t in [&script, &agent] {
                expect(*port, *service, text, t);
                n += 1;
            }
        }
    }
    assert_eq!(n, (USUAL.len() + m.moved.len()) * 11 * 2, "connections tried");
    // Every service the usual ports name is there.
    for service in [Service::Ssh, Service::Smb, Service::Rdp, Service::WinRm, Service::Dcom] {
        assert!(USUAL.iter().any(|(_, s)| *s == service), "{service:?}");
        assert!(!service.rows().is_empty() && !service.name().is_empty());
    }
    for (port, service) in [(445, Service::Smb), (3389, Service::Rdp), (5985, Service::WinRm), (135, Service::Dcom), (22, Service::Ssh)] {
        assert_eq!(m.service_at(port), Some(service));
    }
}

/// What is not a sign-in to this machine is not this rule's.
#[test]
fn what_is_not_a_sign_in_to_this_machine_is_let_through() {
    let m = this();
    let agent = Some(tag(AgentKind::ClaudeCode));
    let allowed = |d: &str, port: u16, tcp: bool| {
        let r = decide_connect(&m, &dest(d), port, tcp, agent.as_ref());
        assert_eq!((r.would, r.rule), (Verdict::Allow, None), "{d}:{port} tcp {tcp}");
    };
    // Another machine's sign-in service, by its address and by its name: the same host by an address that is not this machine's.
    for d in ["10.1.2.4", "192.168.0.9", "example.com", "fe80::2", "devbox2"] {
        for port in [22, 135, 445, 3389, 5985, 5986] {
            allowed(d, port, true);
        }
    }
    // A port of this machine no sign-in service is on, and UDP, which is not judged.
    for port in [80, 443, 3000, 5432, 8080, 49_152, 65_535, 0, 1, 2223, 3391] {
        allowed("127.0.0.1", port, true);
    }
    for port in [22, 445, 3389, 5985] {
        allowed("127.0.0.1", port, false);
    }
}

/// With no session nothing is refused or told, on any port, to any
/// destination, by either transport.
#[test]
fn the_developer_is_never_judged() {
    let m = this();
    let dests: Vec<Dest> = ["127.0.0.1", "::1", "localhost", "10.1.2.3", "devbox", ".", "0.0.0.0", "10.9.9.9", "example.com", "fe80::1%3", "2130706433"].iter().map(|d| dest(d)).collect();
    let mut n = 0;
    for d in &dests {
        for port in 0..=u16::MAX {
            for tcp in [true, false] {
                let r = decide_connect(&m, d, port, tcp, None);
                assert_eq!((r.would, r.rule), (Verdict::Allow, None), "{d:?}:{port}");
                n += 1;
            }
        }
    }
    assert!(n > 1_400_000, "{n}");
}

/// Exhaustive over ports: a session's connection is refused if and only if the
/// destination is this machine, the transport TCP and the port a sign-in's.
#[test]
fn a_session_is_refused_exactly_at_a_sign_in_port_of_this_machine() {
    let m = this();
    let t = tag(AgentKind::InstallScript);
    let ports: Vec<u16> = USUAL.iter().chain(&m.moved).map(|(p, _)| *p).collect();
    let mut refused = 0;
    for port in 0..=u16::MAX {
        for (d, is_this) in [("127.0.0.1", true), ("devbox", true), ("10.1.2.99", false), ("example.org", false)] {
            let r = decide_connect(&m, &dest(d), port, true, Some(&t));
            let want = is_this && ports.contains(&port);
            assert_eq!(r.would == Verdict::Deny, want, "{d}:{port}");
            refused += usize::from(want);
        }
    }
    assert_eq!(refused, 2 * ports.len());
    // A moved port is a sign-in, the usual one of the same service still is.
    assert_eq!(m.service_at(2222), Some(Service::Ssh));
    assert_eq!(m.service_at(22), Some(Service::Ssh));
    let bare = This::default();
    assert_eq!(bare.service_at(2222), None);
    assert!(bare.is(&dest("127.0.0.1")) && !bare.is(&Dest::Addr(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)))));
}

/// The ports a session is refused on this machine and those it is not, written out from the page's own table and
/// not read from the one the code holds: SSH, the endpoint mapper, SMB by either port, Remote Desktop and WinRM
/// by either of its.
#[test]
fn a_session_is_refused_the_ports_the_page_names_and_no_others() {
    let m = This::default();
    let agent = tag(AgentKind::ClaudeCode);
    for port in [22, 135, 139, 445, 3389, 5985, 5986] {
        for d in ["127.0.0.1", "::1", "localhost"] {
            let r = decide_connect(&m, &dest(d), port, true, Some(&agent));
            assert_eq!((r.would, r.rule), (Verdict::Deny, Some("R-028")), "{d}:{port}");
            assert_eq!(decide_connect(&m, &dest(d), port, true, None).would, Verdict::Allow, "{d}:{port} by the developer");
            assert_eq!(decide_connect(&m, &dest(d), port, false, Some(&agent)).would, Verdict::Allow, "{d}:{port} over UDP");
        }
        assert_eq!(decide_connect(&m, &dest("203.0.113.9"), port, true, Some(&agent)).would, Verdict::Allow, "another machine's {port}");
    }
    for port in [21, 23, 25, 53, 80, 88, 110, 137, 138, 143, 389, 443, 636, 1433, 3306, 3388, 5432, 5984, 5987, 8080, 8443, 49_152, 65_535] {
        assert_eq!(decide_connect(&m, &dest("127.0.0.1"), port, true, Some(&agent)).would, Verdict::Allow, "{port}");
    }
    for (port, service) in [(22, Service::Ssh), (135, Service::Dcom), (139, Service::Smb), (445, Service::Smb), (3389, Service::Rdp), (5985, Service::WinRm), (5986, Service::WinRm)] {
        assert_eq!(m.service_at(port), Some(service), "{port}");
    }
}
