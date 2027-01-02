//! Which of R-023's destinations let through are told less often than once
//! for each session, and what each account has been told of them. This
//! changes telling alone: every one is recorded, none is admitted to a list
//! of [`crate::net::List`]'s, and a refusal that is made is always told.
//!
//! A host is known by its address: the one the daemon's own look-up gave it
//! on macOS, or the one a session's look-up through Guard's forwarder was
//! answered on Linux, and never by a name the connection itself carries,
//! which its program chooses. Another site served at the same address is not
//! told apart from it, so no host is left untold: each is either one anyone
//! may put data on, or served by Cloudflare, Fastly, Azure Front Door or
//! GitHub Pages, which share their addresses or their service between customers
//! and say of none of these hosts that an address is its own
//! (developers.cloudflare.com, Cloudflare IP addresses; docs.fastly.com, TLS
//! service options; learn.microsoft.com, Azure Front Door's questions;
//! docs.github.com, managing a custom domain).

use std::collections::HashMap;

use model::AgentTag;

use crate::addressed::Kind;
use crate::net::{Class, Held, HeldBy, NetKind};

/// Hosts packages come from. Told once for each account.
pub const HOSTS: [&str; 26] = [
    // Maven Central's two names (maven.apache.org's introduction to the POM).
    "repo.maven.apache.org",
    "repo1.maven.org",
    // Homebrew's list of formulae: `HOMEBREW_API_DOMAIN` (docs.brew.sh/Manpage).
    "formulae.brew.sh",
    // Playwright's browsers: `PLAYWRIGHT_CDN_MIRRORS` in its
    // `server/registry/index.ts`.
    "cdn.playwright.dev",
    "playwright.download.prss.microsoft.com",
    // Which Chrome a Puppeteer wants: `baseVersionUrl` in
    // `@puppeteer/browsers`' `chrome.ts`.
    "googlechromelabs.github.io",
    // Cypress's program (docs.cypress.io, advanced installation).
    "download.cypress.io",
    "cdn.cypress.io",
    // Prisma's engines: `PRISMA_ENGINES_MIRROR`'s default (prisma.io's
    // environment variables reference).
    "binaries.prisma.sh",
    // node-gyp's headers (`lib/process-release.js`).
    "nodejs.org",
    // GitHub's, git over HTTPS and Electron's releases among them
    // (docs.github.com, self-hosted runners; electronjs.org, installation).
    "github.com",
    "api.github.com",
    "codeload.github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    // Its container registry, Homebrew's built packages among what it holds:
    // `HOMEBREW_BOTTLE_DOMAIN` (docs.brew.sh/Manpage).
    "ghcr.io",
    "pkg-containers.githubusercontent.com",
    // Go's module mirror and checksum database fetch a module they do not
    // have from the server its path names (proxy.golang.org; go.dev/ref/mod).
    "proxy.golang.org",
    "sum.golang.org",
    // `gem push` sends a gem to the host gems come from (guides.rubygems.org,
    // the API). The second serves the index.
    "rubygems.org",
    "index.rubygems.org",
    // Docker Hub's, for pulls and pushes alike (docs.docker.com, Docker
    // Desktop's allow list).
    "registry-1.docker.io",
    "auth.docker.io",
    "production.cloudfront.docker.com",
    // Puppeteer's Chrome, in one of the buckets anyone may have: `baseUrl`
    // in `@puppeteer/browsers`' `chrome.ts`.
    "storage.googleapis.com",
];

/// The port these hosts are fetched from.
pub const PORT: u16 = 443;

/// `name`, if it is one of [`HOSTS`].
pub fn known(name: &str) -> Option<&'static str> {
    let name = crate::net::canonical(name);
    HOSTS.into_iter().find(|h| *h == name)
}

/// A place told once for each account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Place {
    Host(&'static str),
    /// A port of this machine: a listener's an agent reaches, or, `opened`,
    /// one the agent listens at beyond loopback.
    Port { port: u16, stream: bool, opened: bool },
    /// A container engine on macOS (R-018).
    Engine(&'static str),
}

/// How often a destination let through is told.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Often {
    /// As any other of R-023's: once for its session.
    Session,
    /// Once for the account, until [`AGAIN_MS`] has gone by, for each place.
    Account(Vec<Place>),
}

/// How often `tag`'s connection of class `class` is told, to `port` of what
/// `names` name, every name its address is known by. `through` is whether it
/// is let through by the rule, or by `--network told` in a daemon that
/// enforces: what is refused, or would be but for observe mode, is told as
/// ever. Only an agent's own session, or a package's script's, not held by
/// a login's, a document's or a listener's child's, is told less often.
pub fn often(tag: &AgentTag, through: bool, class: Class, names: &[&str], port: u16, stream: bool) -> Often {
    let held = Held::of(tag, false);
    if !through || held.by != HeldBy::Nothing || held.outside_remote {
        return Often::Session;
    }
    let script = match held.kind {
        NetKind::InstallScript | NetKind::PythonBuild | NetKind::CargoBuild | NetKind::CiStep => true,
        NetKind::Content | NetKind::Exposed | NetKind::Remote => return Often::Session,
        NetKind::ClaudeCode | NetKind::OtherAgent | NetKind::Probe | NetKind::Codex | NetKind::GeminiCli | NetKind::CopilotCli | NetKind::OpenCode => false,
    };
    match class {
        Class::Other if port == PORT => match names.iter().map(|n| known(n)).collect::<Option<Vec<_>>>() {
            Some(hosts) if !hosts.is_empty() => Often::Account(hosts.into_iter().map(Place::Host).collect()),
            _ => Often::Session,
        },
        Class::Listener | Class::OwnPending if !script => Often::Account(vec![Place::Port { port, stream, opened: false }]),
        Class::OwnListen if !script => Often::Account(vec![Place::Port { port, stream, opened: true }]),
        _ => Often::Session,
    }
}

/// How often `tag`'s use of the container engine `name` is told: as its use of
/// a listener on this machine is.
pub fn engine(tag: &AgentTag, name: &'static str) -> Often {
    match often(tag, true, Class::Listener, &[], 0, true) {
        Often::Account(_) => Often::Account(vec![Place::Engine(name)]),
        Often::Session => Often::Session,
    }
}

/// What sets a told destination apart from a session's others where they
/// share one notification, by its record's target and reason: a place told
/// once for its account has one of its own, since it is not told again, and so
/// has each kind of service ([`crate::addressed`]), and a raw socket, which is
/// no destination.
pub fn apart<'a>(target: &'a str, reason: Option<&str>) -> Option<&'a str> {
    if let Some(kind) = reason.and_then(Kind::of_reason) {
        return Some(kind.at());
    }
    if reason.is_some_and(|r| [Class::Listener, Class::OwnListen, Class::RawSocket].map(crate::net::reason).contains(&r)) {
        return Some(target);
    }
    let names = target.rsplit_once(" (")?.1.strip_suffix(')')?;
    names.split(", ").all(|n| known(n).is_some()).then_some(names)
}

/// Whose telling a process's is: who logged in to start it, or where that is
/// not known who it runs as. None where neither is.
pub fn account(login: u32, runs_as: u32) -> Option<u32> {
    [login, runs_as].into_iter().find(|u| *u != u32::MAX)
}

/// How long a place told to an account is not told again: a week.
pub const AGAIN_MS: u64 = 7 * 24 * 3600 * 1000;
/// The most accounts' places kept. Past them a place is told each time.
pub const KEPT: usize = 4096;

/// The places told to each account, and when. Each has its own entry, so
/// none is forgotten for another's sake.
#[derive(Default)]
pub struct Told(HashMap<(u32, Place), u64>);

impl Told {
    /// Whether `account` is to be told of `places` at `now_ms`, the time of
    /// day, which is then noted. A clock set back tells again.
    pub fn first(&mut self, account: u32, places: &[Place], now_ms: u64) -> bool {
        let lately = |at: &u64| now_ms.checked_sub(*at).is_some_and(|gone| gone < AGAIN_MS);
        if places.iter().all(|p| self.0.get(&(account, *p)).is_some_and(lately)) {
            return false;
        }
        for p in places {
            if self.0.len() >= KEPT {
                self.0.retain(|_, at| lately(at));
            }
            if self.0.len() < KEPT || self.0.contains_key(&(account, *p)) {
                self.0.insert((account, *p), now_ms);
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{LISTS, reason};
    use model::{AgentKind, Outer, ProcessToken};

    fn tag(kind: AgentKind, outer: Option<AgentKind>, outside: Option<AgentKind>) -> AgentTag {
        let outer = outer.map(|kind| Outer { kind, session: "1.1".into(), outside });
        AgentTag { kind, session: "2.1".into(), root_token: ProcessToken::for_test(2, 1), outer }
    }

    const AGENT: AgentKind = AgentKind::ClaudeCode;
    const SCRIPT: AgentKind = AgentKind::InstallScript;

    fn host(tag: &AgentTag, through: bool, names: &[&str], port: u16) -> Often {
        often(tag, through, Class::Other, names, port, true)
    }

    /// What is refused, a host on neither list, one address with a name on
    /// neither, another port, and a session of code from outside or held in
    /// one: each told as it was.
    #[test]
    fn what_is_refused_or_not_known_is_told_as_ever() {
        for kind in [AGENT, SCRIPT, AgentKind::BuildScript] {
            let t = tag(kind, None, None);
            for h in ["nodejs.org", "github.com"] {
                assert_eq!(host(&t, false, &[h], 443), Often::Session, "{h} refused");
                assert_eq!(host(&t, true, &[h], 80), Often::Session, "{h}");
                assert_eq!(host(&t, true, &[h, "elsewhere.test"], 443), Often::Session, "{h}");
                assert_eq!(host(&t, true, &["elsewhere.test", h], 443), Often::Session, "{h}");
            }
            for names in [&[][..], &["elsewhere.test"], &["nodejs.org.elsewhere.test"], &["xnodejs.org"], &["gist.github.com"], &["central.sonatype.com"]] {
                assert_eq!(host(&t, true, names, 443), Often::Session, "{names:?}");
            }
        }
        for t in [
            tag(AgentKind::Content, None, None),
            tag(AgentKind::Exposed, None, None),
            tag(AgentKind::Remote, None, None),
            tag(AGENT, Some(AgentKind::Exposed), None),
            tag(SCRIPT, Some(AGENT), Some(AgentKind::Remote)),
        ] {
            assert_eq!(host(&t, true, &["nodejs.org"], 443), Often::Session, "{t:?}");
            assert_eq!(often(&t, true, Class::Listener, &[], 5432, true), Often::Session, "{t:?}");
        }
        let agent = tag(AGENT, None, None);
        for class in [Class::Dns, Class::SourceRoute, Class::NamesBus, Class::Forwarder, Class::RawSocket] {
            assert_eq!(often(&agent, true, class, &["nodejs.org"], 443, true), Often::Session, "{}", reason(class));
        }
    }

    #[test]
    fn a_host_packages_come_from_is_told_once_an_account_and_never_left_out() {
        for t in [tag(AGENT, None, None), tag(SCRIPT, None, None), tag(SCRIPT, Some(AGENT), None)] {
            for h in HOSTS {
                assert_eq!(host(&t, true, &[h], 443), Often::Account(vec![Place::Host(h)]), "{h}");
                assert_eq!(host(&t, true, &[h, "nodejs.org"], 443), Often::Account(vec![Place::Host(h), Place::Host("nodejs.org")]), "{h}");
            }
            assert_eq!(host(&t, true, &["GitHub.com."], 443), Often::Account(vec![Place::Host("github.com")]));
        }
        let listed: Vec<&str> = LISTS.iter().flat_map(|l| l.hosts()).copied().collect();
        for (n, h) in HOSTS.iter().enumerate() {
            assert!(!listed.contains(h) && !HOSTS[n + 1..].contains(h), "{h} is listed twice");
        }
    }

    /// An agent's use of a port of this machine, not a script's.
    #[test]
    fn a_port_of_this_machine_is_told_once_an_account_for_an_agent() {
        let port = |opened, port, stream| Often::Account(vec![Place::Port { port, stream, opened }]);
        let (agent, script) = (tag(AGENT, None, None), tag(SCRIPT, Some(AGENT), None));
        for class in [Class::Listener, Class::OwnPending] {
            assert_eq!(often(&agent, true, class, &[], 5432, true), port(false, 5432, true));
            assert_eq!(often(&script, true, class, &[], 5432, true), Often::Session);
        }
        assert_eq!(often(&agent, true, Class::OwnListen, &[], 3000, false), port(true, 3000, false));
        assert_eq!(often(&script, true, Class::OwnListen, &[], 3000, true), Often::Session);
        assert_eq!(often(&agent, false, Class::Listener, &[], 5432, true), Often::Session);
    }

    #[test]
    fn an_account_is_told_of_each_place_again_after_a_week() {
        let (mut told, now) = (Told::default(), 1_800_000_000_000u64);
        let (gh, api) = (Place::Host("github.com"), Place::Host("api.github.com"));
        let port = |port, stream, opened| Place::Port { port, stream, opened };
        assert!(told.first(501, &[gh], now));
        assert!(!told.first(501, &[gh], now + AGAIN_MS - 1));
        assert!(told.first(502, &[gh], now), "another account's");
        assert!(told.first(501, &[gh, api], now), "a place beside one told");
        assert!(!told.first(501, &[api, gh], now));
        for p in [port(5432, true, false), port(5432, false, false), port(5432, true, true), port(5433, true, false)] {
            assert!(told.first(501, &[p], now) && !told.first(501, &[p], now), "{p:?}");
        }
        assert!(told.first(501, &[gh], now + AGAIN_MS));
        assert!(told.first(501, &[gh], now + 5), "the clock set back");
        assert_eq!([account(501, 0), account(u32::MAX, 0), account(u32::MAX, u32::MAX)], [Some(501), Some(0), None]);
    }

    #[test]
    fn a_place_told_once_an_account_has_a_notification_of_its_own() {
        let other = Some(reason(Class::Other));
        assert_eq!(apart("tcp:203.0.113.9:443 (github.com)", other), Some("github.com"));
        assert_eq!(apart("203.0.113.9:443 (github.com, nodejs.org)", other), Some("github.com, nodejs.org"));
        for t in ["203.0.113.9:443", "203.0.113.9:443 ()", "203.0.113.9:443 (elsewhere.test)", "203.0.113.9:443 (github.com, elsewhere.test)", "github.com"] {
            assert_eq!(apart(t, other), None, "{t}");
        }
        for class in [Class::Listener, Class::OwnListen] {
            assert_eq!(apart("tcp:127.0.0.1:5432", Some(reason(class))), Some("tcp:127.0.0.1:5432"));
        }
        assert_eq!(apart("tcp:127.0.0.1:5432", None), None);
        for k in crate::addressed::KINDS {
            for t in ["203.0.113.9:25", "tcp:203.0.113.9:443 (bucket.storage.googleapis.com)"] {
                assert_eq!(apart(t, Some(k.reason())), Some(k.at()), "{t}");
            }
        }
    }

    /// Full, it forgets nothing told lately and tells what it has no room
    /// for each time.
    #[test]
    fn a_session_of_many_ports_hides_no_other_place() {
        let (mut told, now) = (Told::default(), 1_800_000_000_000u64);
        let gh = [Place::Host("github.com")];
        assert!(told.first(501, &gh, now));
        for port in 0..=u16::MAX {
            assert!(told.first(501, &[Place::Port { port, stream: true, opened: false }], now));
        }
        assert_eq!(told.0.len(), KEPT);
        assert!(!told.first(501, &gh, now));
        let api = [Place::Host("api.github.com")];
        assert!(told.first(501, &api, now) && told.first(501, &api, now));
        assert!(told.first(501, &api, now + AGAIN_MS) && !told.first(501, &api, now + AGAIN_MS));
        assert_eq!(told.0.len(), 1);
    }
}
