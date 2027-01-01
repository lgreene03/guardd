//! What listens to the network, classified for the exposure inventory.
//! It tells and never decides: nothing here refuses or allows anything,
//! and no record cites it.
//!
//! A listener is judged by where it listens, beyond loopback or not, and by
//! what its process is: its code identity, the program or script it runs,
//! and its arguments, read as the start-up seed reads them, never by its
//! traffic. From those come its origin (launchd, an Apple program, a
//! developer team's program, or one no team vouches for), the macOS sharing
//! service it is, if it is one, and the risky pattern it matches, if any.
//!
//! Each tool's default port and binding below is from its own
//! documentation, cited where it is used.

use std::net::SocketAddr;

/// A socket that waits for others, and the process that holds it.
#[derive(Clone, Copy, Debug)]
pub struct Listener<'a> {
    pub pid: u32,
    /// The executable, as the kernel names its file.
    pub path: &'a str,
    pub signing_id: Option<&'a str>,
    pub team_id: Option<&'a str>,
    /// An Apple platform binary.
    pub platform: bool,
    /// Its arguments, argv[0] first.
    pub args: &'a [String],
    /// The script an interpreter runs, as `lineage::script_argument` finds
    /// it in the arguments.
    pub script: Option<&'a str>,
    /// TCP, or else UDP.
    pub tcp: bool,
    pub local: SocketAddr,
}

/// Who a listener's code comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// launchd itself, pid 1, which makes and listens on the sockets its
    /// jobs declare and starts the job when one is reached (`SockPassive`
    /// in launchd.plist(5) on macOS 26.5).
    Launchd,
    /// One of Apple's own programs: a platform binary.
    MacOs,
    /// A program signed by a developer team.
    ThirdParty,
    /// A program signed ad hoc, or not at all: no team vouches for it, as
    /// for anything the developer built, or an interpreter Homebrew built.
    NoTeam,
    /// On Linux, systemd itself, pid 1, which makes the sockets its socket
    /// units name and hands each to the service it starts (systemd.socket(5)).
    Systemd,
    /// On Linux, a program a package owns, it and every folder above it
    /// root's alone.
    Package,
    /// On Linux, a program root's alone down its path that no package owns.
    RootInstalled,
    /// On Linux, a program that an account other than root could change,
    /// itself or a folder above it: nothing vouches for it.
    Writable,
    /// On Linux, a socket that waits with no process the listing could
    /// read holding it.
    Unheld,
    /// On Linux, a socket that waits whose holder the listing found but
    /// could not read.
    Unread,
    /// On Linux, a program replaced or removed since it started, as a
    /// package's upgrade leaves a service running: the file at its path now
    /// is not what runs, so it is not known.
    Replaced,
}

impl Origin {
    pub fn name(self) -> &'static str {
        match self {
            Origin::Launchd => "launchd",
            Origin::MacOs => "macos",
            Origin::ThirdParty => "third_party",
            Origin::NoTeam => "no_team",
            Origin::Systemd => "systemd",
            Origin::Package => "package",
            Origin::RootInstalled => "root_installed",
            Origin::Writable => "writable",
            Origin::Unheld => "unheld",
            Origin::Unread => "unread",
            Origin::Replaced => "replaced",
        }
    }

    /// The origin a listing names, by [`Origin::name`].
    pub fn named(name: &str) -> Option<Origin> {
        [
            Origin::Launchd,
            Origin::MacOs,
            Origin::ThirdParty,
            Origin::NoTeam,
            Origin::Systemd,
            Origin::Package,
            Origin::RootInstalled,
            Origin::Writable,
            Origin::Unheld,
            Origin::Unread,
            Origin::Replaced,
        ]
        .into_iter()
        .find(|o| o.name() == name)
    }
}

/// Whether a listener marks its process as one whose children are roots
/// of an exposed session, once the exposed switch is on: it listens
/// beyond loopback and is neither launchd, whose
/// sockets are its jobs', nor one of macOS's sharing services, which are
/// left to the remote kind, nor any other of Apple's own programs, unless
/// it is an interpreter, which runs the developer's code, as the Command
/// Line Tools' Python does for a development server. Whether it is in a
/// session already is lineage's to say: one in a session is never marked.
pub fn marks(origin: Origin, service: bool, exposed: bool, path: &str, signing_id: Option<&str>) -> bool {
    let interpreter = || crate::grant::interpreter(&crate::grant::known_as(path.rsplit('/').next(), signing_id));
    exposed
        && !service
        && match origin {
            Origin::Launchd | Origin::Systemd | Origin::Unheld | Origin::Unread | Origin::Replaced => false,
            Origin::MacOs | Origin::Package => interpreter(),
            Origin::ThirdParty | Origin::NoTeam | Origin::RootInstalled | Origin::Writable => true,
        }
}

/// The macOS sharing services that listen to the network, under their
/// names in Sharing settings, with the ports Apple's list of ports gives
/// each (Apple Support, “TCP and UDP ports used by Apple software
/// products”, support.apple.com/en-us/103229; the names from “Change Sharing
/// settings on Mac”).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    /// SSH, port 22.
    RemoteLogin,
    /// VNC, port 5900.
    ScreenSharing,
    /// Apple Remote Desktop, ports 3283 and 5900.
    RemoteManagement,
    /// SMB on 139, with 445 listed but no Apple use named for it, and AFP on
    /// 548.
    FileSharing,
    /// Remote Apple Events, port 3031.
    RemoteAppleEvents,
    /// Printing, ports 631 and 515.
    PrinterSharing,
}

/// Every sharing service, in the order the inventory lists them.
pub const SERVICES: [Service; 6] = [
    Service::RemoteLogin,
    Service::ScreenSharing,
    Service::RemoteManagement,
    Service::FileSharing,
    Service::RemoteAppleEvents,
    Service::PrinterSharing,
];

impl Service {
    /// Its name in Sharing settings.
    pub fn name(self) -> &'static str {
        match self {
            Service::RemoteLogin => "Remote Login",
            Service::ScreenSharing => "Screen Sharing",
            Service::RemoteManagement => "Remote Management",
            Service::FileSharing => "File Sharing",
            Service::RemoteAppleEvents => "Remote Application Scripting",
            Service::PrinterSharing => "Printer Sharing",
        }
    }

    /// The TCP ports Apple's list gives it.
    pub fn ports(self) -> &'static [u16] {
        match self {
            Service::RemoteLogin => &[22],
            Service::ScreenSharing => &[5900],
            Service::RemoteManagement => &[3283, 5900],
            Service::FileSharing => &[139, 445, 548],
            Service::RemoteAppleEvents => &[3031],
            Service::PrinterSharing => &[631, 515],
        }
    }

    /// The launchd job whose override says whether it is on, as
    /// `launchctl print-disabled system` lists it, where it has one: the
    /// labels of `/System/Library/LaunchDaemons/ssh.plist`,
    /// `com.apple.screensharing.plist` and `com.apple.eppc.plist` on macOS
    /// 26.5, each shipped disabled. File Sharing's `com.apple.smbd` plist
    /// loads only in the recovery system there (`_LimitLoadFromVariant`),
    /// and Remote Management and Printer Sharing are switched otherwise, so
    /// those three are found from what listens alone.
    pub fn job(self) -> Option<&'static str> {
        match self {
            Service::RemoteLogin => Some("com.openssh.sshd"),
            Service::ScreenSharing => Some("com.apple.screensharing"),
            Service::RemoteAppleEvents => Some("com.apple.AEServer"),
            Service::RemoteManagement | Service::FileSharing | Service::PrinterSharing => None,
        }
    }

    /// The service an Apple program, or launchd, listening on TCP `port` is.
    /// Port 5900 is Screen Sharing's, which Remote Management also uses.
    pub fn on_port(port: u16) -> Option<Service> {
        SERVICES.into_iter().find(|s| s.ports().contains(&port))
    }

    /// A line of its own in the inventory: what is asked of an application
    /// over Remote Apple Events is invisible to Guard, since Endpoint
    /// Security does not see Apple Events.
    pub fn note(self) -> Option<&'static str> {
        match self {
            Service::RemoteAppleEvents => Some(
                "Apple events sent from other computers can control applications here, and Endpoint Security does not \
                 see Apple events, so Guard cannot see what they ask.",
            ),
            _ => None,
        }
    }
}

/// A risky pattern a listener matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Risk {
    /// Node.js's inspector, `--inspect`.
    NodeInspector,
    /// Chrome's or Chromium's remote debugging, `--remote-debugging-port`.
    ChromeDebugging,
    /// A Jupyter server; `token_off` when its arguments switch its token
    /// off.
    Jupyter { token_off: bool },
    /// Docker's API over TCP, with TLS or without.
    DockerApi { tls: bool },
    /// A port Docker Desktop publishes for a container.
    DockerPublished,
    /// A Next.js server, `next dev` or `next start`.
    NextJs,
    /// A Vite development server.
    Vite,
    /// Python's `http.server`.
    PythonHttpServer,
    /// Flask's development server; `debugger` when its arguments turn its
    /// debugger on.
    Flask { debugger: bool },
}

/// Every risky pattern, so a listing's risk can be known again by its name
/// ([`Risk::named`]).
pub const RISKS: [Risk; 12] = [
    Risk::NodeInspector,
    Risk::ChromeDebugging,
    Risk::Jupyter { token_off: false },
    Risk::Jupyter { token_off: true },
    Risk::DockerApi { tls: false },
    Risk::DockerApi { tls: true },
    Risk::DockerPublished,
    Risk::NextJs,
    Risk::Vite,
    Risk::PythonHttpServer,
    Risk::Flask { debugger: false },
    Risk::Flask { debugger: true },
];

impl Risk {
    /// The risk whose [`Risk::name`] is `name`, as a listing carries it.
    pub fn named(name: &str) -> Option<Risk> {
        RISKS.into_iter().find(|r| r.name() == name)
    }

    pub fn name(self) -> &'static str {
        match self {
            Risk::NodeInspector => "node_inspector",
            Risk::ChromeDebugging => "chrome_remote_debugging",
            Risk::Jupyter { token_off: false } => "jupyter",
            Risk::Jupyter { token_off: true } => "jupyter_without_token",
            Risk::DockerApi { tls: false } => "docker_api",
            Risk::DockerApi { tls: true } => "docker_api_tls",
            Risk::DockerPublished => "docker_published_port",
            Risk::NextJs => "nextjs",
            Risk::Vite => "vite",
            Risk::PythonHttpServer => "python_http_server",
            Risk::Flask { debugger: false } => "flask",
            Risk::Flask { debugger: true } => "flask_debugger",
        }
    }

    /// Whether it is risky on loopback too: any program on the Mac can
    /// reach a loopback port, so a listener that runs code for whoever
    /// reaches it is listed even there, in the inventory's second list.
    pub fn on_loopback_too(self) -> bool {
        matches!(
            self,
            Risk::NodeInspector
                | Risk::ChromeDebugging
                | Risk::Jupyter { token_off: true }
                | Risk::DockerApi { tls: false }
                | Risk::Flask { debugger: true }
        )
    }

    /// What the inventory says of it, beyond loopback (`exposed`) or on it,
    /// with the tool's own way to keep it local where it has one.
    pub fn says(self, exposed: bool) -> &'static str {
        match (self, exposed) {
            // Node.js, “Debugging Node.js”: bound to a public address or
            // 0.0.0.0, any client that can reach it may connect without
            // restriction and run code; on 127.0.0.1, the default, local
            // programs have unrestricted access.
            (Risk::NodeInspector, true) => {
                "Node.js's inspector: anyone who reaches this port can run code as you. --inspect alone listens on \
                 127.0.0.1:9229, its default."
            }
            (Risk::NodeInspector, false) => "Node.js's inspector on loopback: any program on this Mac can connect and run code in it.",
            // Chrome for Developers, “Changes to remote debugging switches to
            // improve security”: attackers have used remote debugging to
            // take cookies, and from Chrome 136 the switches need a
            // --user-data-dir other than the default.
            (Risk::ChromeDebugging, _) => {
                "Chrome's remote debugging port: whoever reaches it controls the browser, and attackers have used it to \
                 take cookies."
            }
            // Jupyter Server, “Security in the Jupyter Server”: token
            // authentication is on by default; switching it off is not
            // recommended. “Config file and command line options”:
            // ServerApp.ip defaults to localhost.
            (Risk::Jupyter { token_off: true }, _) => {
                "A Jupyter server whose token is switched off: anyone who reaches it can run code as you."
            }
            (Risk::Jupyter { token_off: false }, _) => {
                "A Jupyter server listening beyond loopback: anyone who reaches it with its token can run code as you. \
                 It listens on localhost unless told otherwise."
            }
            // Docker, “Configure remote access for Docker daemon”: 2375
            // without TLS and 2376 with it; access without TLS can leave the
            // host open to unauthorised access.
            (Risk::DockerApi { tls: false }, _) => {
                "Docker's API over TCP without TLS: whoever reaches it controls Docker, and through it this Mac."
            }
            (Risk::DockerApi { tls: true }, _) => "Docker's API over TCP, with TLS.",
            // Docker, “Port publishing and mapping”: a published port is on
            // every host address unless one is named, and 127.0.0.1 keeps it
            // local; “Networking on Docker Desktop”: on a Mac,
            // com.docker.backend handles the published ports.
            (Risk::DockerPublished, _) => {
                "A container's published port, which Docker puts on every address unless told otherwise; publishing it to \
                 127.0.0.1 keeps it local. The container behind it is out of Guard's sight."
            }
            // Next.js, “next CLI”: next dev and next start listen on 0.0.0.0,
            // port 3000, by default.
            (Risk::NextJs, _) => "A Next.js server on every address, its default; -H 127.0.0.1 keeps it local.",
            // Vite, “Server Options”: server.host is localhost by default;
            // --host, or 0.0.0.0, listens on every address, local network and
            // public ones included. Port 5173.
            (Risk::Vite, _) => "A Vite server listening beyond loopback, as --host makes it; without it, it listens on localhost.",
            // Python, “http.server”: port 8000, bound to every interface
            // unless --bind names an address.
            (Risk::PythonHttpServer, _) => {
                "Python's http.server, which listens on every interface by default; --bind 127.0.0.1 keeps it local."
            }
            // Flask, “Quickstart”: 127.0.0.1:5000 by default, visible to
            // other computers only with --host=0.0.0.0; its debugger can run
            // any Python code from the browser.
            (Risk::Flask { debugger: true }, _) => {
                "Flask's development server with its debugger on: whoever reaches it can run Python code as you."
            }
            (Risk::Flask { debugger: false }, _) => {
                "Flask's development server listening beyond loopback, as --host makes it; without it, it listens on \
                 127.0.0.1."
            }
        }
    }
}

/// What a listener is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Class {
    pub origin: Origin,
    /// The macOS sharing service it is, for launchd or an Apple program.
    pub service: Option<Service>,
    pub risk: Option<Risk>,
    /// It listens beyond loopback.
    pub exposed: bool,
}

impl Class {
    /// It belongs in the inventory's list of what listens beyond loopback.
    pub fn listed(&self) -> bool {
        self.exposed
    }

    /// It belongs in the shorter list of risky listeners on loopback.
    pub fn listed_on_loopback(&self) -> bool {
        !self.exposed && self.risk.is_some_and(Risk::on_loopback_too)
    }
}

/// Whether an address reaches beyond the Mac: anything but 127.0.0.0/8 and
/// `::1`, an IPv4 loopback address mapped into IPv6 included.
pub fn beyond_loopback(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => !v4.is_loopback(),
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => !v4.is_loopback(),
            None => !v6.is_loopback(),
        },
    }
}

/// A path's last part.
fn name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Whether the program is `want`: by its executable's name, or by the name
/// it was started as, argv[0], since Homebrew's Python runs as a `Python`
/// inside an application bundle.
fn is(l: &Listener<'_>, want: impl Fn(&str) -> bool) -> bool {
    want(name(l.path)) || l.args.first().is_some_and(|a| want(name(a)))
}

fn is_node(l: &Listener<'_>) -> bool {
    is(l, |n| n == "node")
}

fn is_python(l: &Listener<'_>) -> bool {
    is(l, |n| n.to_ascii_lowercase().starts_with("python"))
}

/// The module Python runs with `-m`, given as the next argument or joined
/// to the option.
fn python_module<'a>(l: &Listener<'a>) -> Option<&'a str> {
    if !is_python(l) {
        return None;
    }
    let mut rest = l.args.iter().skip(1);
    while let Some(a) = rest.next() {
        match a.as_str() {
            "-m" => return rest.next().map(String::as_str),
            a if a.starts_with("-m") && a.len() > 2 => return Some(&a[2..]),
            // The first argument that is not an option is the script.
            a if !a.starts_with('-') => return None,
            _ => {}
        }
    }
    None
}

/// The value of `--option=value` among the arguments, or of `--option
/// value` when `spaced`.
fn option<'a>(args: &'a [String], option: &str, spaced: bool) -> Option<&'a str> {
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if let Some(v) = a.strip_prefix(option) {
            if let Some(v) = v.strip_prefix('=') {
                return Some(v);
            }
            if v.is_empty() && spaced {
                return it.next().map(String::as_str);
            }
        }
    }
    None
}

fn has(args: &[String], flag: &str) -> bool {
    args.iter().skip(1).any(|a| a == flag)
}

/// The port Node.js's inspector listens on, if its arguments start one:
/// `--inspect`, `--inspect-brk` or `--inspect-wait`, each with an optional
/// `=[host:]port`, and `--inspect-port`. 9229 by default (Node.js,
/// “Debugging Node.js”: 127.0.0.1:9229). 0 is any port.
fn inspector_port(args: &[String]) -> Option<u16> {
    let mut on = false;
    let mut port = 9229;
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        // The first argument that is not an option is the script; what
        // follows is the script's.
        if !a.starts_with('-') {
            break;
        }
        let (flag, value) = a.split_once('=').map_or((a.as_str(), None), |(f, v)| (f, Some(v)));
        match flag {
            "--inspect" | "--inspect-brk" | "--inspect-wait" => {
                on = true;
                if let Some(p) = value.and_then(|v| v.rsplit(':').next()).and_then(|p| p.parse().ok()) {
                    port = p;
                }
            }
            "--inspect-port" | "--debug-port" => {
                let v = value.or_else(|| it.next().map(String::as_str));
                if let Some(p) = v.and_then(|v| v.rsplit(':').next()).and_then(|p| p.parse().ok()) {
                    port = p;
                }
            }
            _ => {}
        }
    }
    on.then_some(port)
}

/// Whether the script or any argument is in a package's folder, `/pkg/` and
/// the rest, or names its program in `node_modules/.bin`.
fn runs_package(l: &Listener<'_>, folder: &str, bin: &str) -> bool {
    let in_package = |s: &str| s.contains(folder) || s.ends_with(&format!("node_modules/.bin/{bin}"));
    l.script.is_some_and(in_package) || l.args.iter().skip(1).any(|a| in_package(a))
}

/// Whether a Jupyter server: its script, `jupyter-notebook`, `jupyter-lab`
/// or `jupyter-server`, or `jupyter` given `notebook`, `lab` or `server`;
/// or Python running one of their modules.
fn is_jupyter(l: &Listener<'_>) -> bool {
    let named = |s: &str| matches!(name(s), "jupyter-notebook" | "jupyter-lab" | "jupyter-server");
    let jupyter = |s: &str| name(s) == "jupyter";
    let sub = l.args.iter().any(|a| matches!(a.as_str(), "notebook" | "lab" | "server"));
    is(l, named)
        || l.script.is_some_and(named)
        || ((is(l, jupyter) || l.script.is_some_and(jupyter)) && sub)
        || python_module(l).is_some_and(|m| matches!(m, "notebook" | "jupyterlab" | "jupyter_server" | "jupyter"))
}

/// Whether its arguments switch Jupyter's token off: `--<Class>.token=`
/// with nothing after it, for the notebook's, the server's or the identity
/// provider's class (Jupyter Server, “Config file and command line
/// options”: every option is also a command-line option).
fn jupyter_token_off(args: &[String]) -> bool {
    args.iter().any(|a| {
        a.split_once('=').is_some_and(|(key, value)| {
            matches!(key, "--NotebookApp.token" | "--ServerApp.token" | "--IdentityProvider.token")
                && value.trim_matches(|c| c == '\'' || c == '"').is_empty()
        })
    })
}

/// Whether Flask's development server: `flask run`, or Python running the
/// `flask` module with `run`.
fn is_flask(l: &Listener<'_>) -> bool {
    let flask = is(l, |n| n == "flask") || l.script.is_some_and(|s| name(s) == "flask") || python_module(l) == Some("flask");
    flask && has(l.args, "run")
}

/// The risky pattern a listener matches, if any.
/// What a program's name and arguments say of the TCP ports it listens on,
/// read once for all of them: the program chooses how many it has of each.
#[derive(Clone, Copy, Debug)]
pub struct Patterns {
    /// The port Node.js's inspector was asked for, 0 for any.
    inspector: Option<u16>,
    /// The port of Chromium's switch, in any program built on it: Chrome,
    /// Chromium, Edge, Brave and the like, and Electron apps. 0 asks for any.
    debugging: Option<u16>,
    /// Docker Desktop's backend, which holds the ports it publishes and
    /// forwards; its signing identifier is unverified, so it is known by its
    /// program's name.
    docker: bool,
    /// A pattern that holds whatever the port.
    any_port: Option<Risk>,
}

impl Patterns {
    /// Those of the program at `path`, started with `args` and running
    /// `script` if it is an interpreter.
    pub fn read(path: &str, args: &[String], script: Option<&str>) -> Self {
        let local = SocketAddr::from(([0, 0, 0, 0], 0));
        Self::of(&Listener { pid: 0, path, signing_id: None, team_id: None, platform: false, args, script, tcp: true, local })
    }

    fn of(l: &Listener<'_>) -> Self {
        Self {
            inspector: if is_node(l) { inspector_port(l.args) } else { None },
            debugging: option(l.args, "--remote-debugging-port", false).and_then(|p| p.parse().ok()),
            docker: is(l, |n| n == "com.docker.backend" || n == "dockerd"),
            any_port: risk_on_any_port(l),
        }
    }

    fn at(&self, port: u16) -> Option<Risk> {
        let asked = |p: Option<u16>| p.is_some_and(|p| p == 0 || p == port);
        if asked(self.inspector) {
            return Some(Risk::NodeInspector);
        }
        if asked(self.debugging) {
            return Some(Risk::ChromeDebugging);
        }
        if self.docker {
            return Some(match port {
                2375 => Risk::DockerApi { tls: false },
                2376 => Risk::DockerApi { tls: true },
                _ => Risk::DockerPublished,
            });
        }
        self.any_port
    }
}

fn risk_on_any_port(l: &Listener<'_>) -> Option<Risk> {
    if is_jupyter(l) {
        return Some(Risk::Jupyter { token_off: jupyter_token_off(l.args) });
    }
    if is_flask(l) {
        // `--debug` turns debug mode on, with the debugger (Flask,
        // “Quickstart”); `--debugger` is `flask run`'s own switch for it
        // (unverified: from Flask's command-line help, not opened).
        return Some(Risk::Flask { debugger: has(l.args, "--debug") || has(l.args, "--debugger") });
    }
    if python_module(l) == Some("http.server") {
        return Some(Risk::PythonHttpServer);
    }
    // Next.js and Vite are scripts Node.js runs, recognised by the script
    // as script agents are. Next.js's server may run in a child process of
    // `next dev` whose script is elsewhere in its package (unverified), so
    // any of its package's scripts counts.
    if is_node(l) || l.script.is_some() {
        if runs_package(l, "/next/dist/", "next") {
            return Some(Risk::NextJs);
        }
        if runs_package(l, "/vite/bin/", "vite") {
            return Some(Risk::Vite);
        }
    }
    None
}

/// Classify one listener, whose program's name and arguments say `patterns`.
pub fn classify(l: &Listener<'_>, patterns: &Patterns) -> Class {
    let origin = if l.pid == 1 {
        Origin::Launchd
    } else if l.platform {
        Origin::MacOs
    } else if l.team_id.is_some() {
        Origin::ThirdParty
    } else {
        Origin::NoTeam
    };
    let service = match origin {
        Origin::Launchd | Origin::MacOs if l.tcp => Service::on_port(l.local.port()),
        _ => None,
    };
    Class {
        origin,
        service,
        risk: l.tcp.then(|| patterns.at(l.local.port())).flatten(),
        exposed: beyond_loopback(l.local.ip()),
    }
}

/// What the inventory says of a listener's origin, with its job or team.
pub fn origin_says(class: &Class, team_id: Option<&str>) -> String {
    match (class.origin, class.service) {
        (Origin::Launchd, Some(s)) => format!("launchd, listening for {}", s.name()),
        (Origin::Launchd, None) => "launchd, listening for a job it starts when reached".to_owned(),
        (Origin::MacOs, Some(s)) => format!("an Apple program, for {}", s.name()),
        (Origin::MacOs, None) => "an Apple program".to_owned(),
        (Origin::ThirdParty, _) => format!("signed by developer team {}", team_id.unwrap_or("unknown")),
        (Origin::NoTeam, _) => "signed ad hoc or not at all, so no developer team vouches for it".to_owned(),
        (o @ (Origin::Systemd | Origin::Package | Origin::RootInstalled | Origin::Writable | Origin::Unheld | Origin::Unread | Origin::Replaced), _) => {
            linux_origin_says(&LinuxClass { origin: o, service: None, risk: class.risk, exposed: class.exposed })
        }
    }
}

// ---- On Linux ----
//
// Linux has no code signature, so a listener's program is judged by its
// file: whether it and every folder above it are root's alone, and whether
// a package owns it. systemd, pid 1, holds the sockets its socket units
// name and hands each to its service, which then holds it too
// (sd_listen_fds(3)), so such a socket has two holders, each listed.

/// A socket that waits for others on Linux, and the process that holds it.
#[derive(Clone, Copy, Debug)]
pub struct LinuxListener<'a> {
    pub pid: u32,
    /// The program, as `/proc/PID/exe` names its file.
    pub path: &'a str,
    /// What its name and arguments say.
    pub patterns: Patterns,
    /// TCP, or else UDP.
    pub tcp: bool,
    pub local: SocketAddr,
    /// Its program file and every folder above it are root's alone.
    pub root_alone: bool,
    /// A package owns its program file.
    pub packaged: bool,
    /// Its port is one this machine's SSH server listens on, by sshd's
    /// configuration, `ssh.socket` and what sshd's processes hold.
    pub ssh_port: bool,
}

/// A remote login or desktop service on Linux, by its program. RDP
/// servers' ports are not assumed: each is known by its program alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxService {
    /// OpenSSH's server: `sshd`, or `sshd-session` where OpenSSH 9.8 or
    /// later splits it, or systemd on one of its ports, as Ubuntu 24.04's
    /// `ssh.socket` listens.
    OpenSsh,
    /// xrdp's server and session manager.
    Xrdp,
    /// GNOME's remote desktop daemon.
    GnomeRemoteDesktop,
}

impl LinuxService {
    /// The service a program is by its name, a TCP listener for OpenSSH's
    /// server. A name alone vouches for nothing: the inventory names a
    /// service so only for a package's program, and the remote line says
    /// any other as unconfirmed.
    pub fn by_program(name: &str, tcp: bool) -> Option<LinuxService> {
        match name {
            "sshd" | "sshd-session" if tcp => Some(LinuxService::OpenSsh),
            "xrdp" | "xrdp-sesman" => Some(LinuxService::Xrdp),
            "gnome-remote-desktop-daemon" => Some(LinuxService::GnomeRemoteDesktop),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            LinuxService::OpenSsh => "OpenSSH's server",
            LinuxService::Xrdp => "xrdp",
            LinuxService::GnomeRemoteDesktop => "GNOME's remote desktop",
        }
    }
}

/// What a listener on Linux is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxClass {
    pub origin: Origin,
    pub service: Option<LinuxService>,
    pub risk: Option<Risk>,
    /// It listens beyond loopback.
    pub exposed: bool,
}

impl LinuxClass {
    /// It belongs in the inventory's list of what listens beyond loopback.
    pub fn listed(&self) -> bool {
        self.exposed
    }

    /// It belongs in the shorter list of risky listeners on loopback.
    pub fn listed_on_loopback(&self) -> bool {
        !self.exposed && self.risk.is_some_and(Risk::on_loopback_too)
    }

    /// A gap the inventory marks: a risky pattern, or a program no package
    /// vouches for.
    pub fn gap(&self) -> bool {
        self.risk.is_some() || matches!(self.origin, Origin::RootInstalled | Origin::Writable | Origin::Unheld | Origin::Unread | Origin::Replaced)
    }
}

/// Classify one listener on Linux. A service is known by a package's
/// program alone, so that a program of the account's own named `sshd`
/// is not taken for OpenSSH's server; systemd by the SSH server's ports.
pub fn classify_linux(l: &LinuxListener<'_>) -> LinuxClass {
    let origin = if l.pid == 1 {
        Origin::Systemd
    } else if !l.root_alone {
        Origin::Writable
    } else if l.packaged {
        Origin::Package
    } else {
        Origin::RootInstalled
    };
    let service = match origin {
        Origin::Systemd if l.tcp && l.ssh_port => Some(LinuxService::OpenSsh),
        Origin::Package => LinuxService::by_program(name(l.path), l.tcp),
        _ => None,
    };
    // The Mac's patterns by the same arguments; and Docker Engine's proxy,
    // which holds a port it publishes (whether one runs for each port is
    // unverified).
    let risk = if l.tcp {
        l.patterns.at(l.local.port()).or_else(|| (name(l.path) == "docker-proxy").then_some(Risk::DockerPublished))
    } else {
        None
    };
    LinuxClass { origin, service, risk, exposed: beyond_loopback(l.local.ip()) }
}

/// What the inventory says of a Linux listener's origin, with its service.
pub fn linux_origin_says(class: &LinuxClass) -> String {
    match (class.origin, class.service) {
        (Origin::Systemd, Some(s)) => format!("systemd, listening for {}", s.name()),
        (Origin::Systemd, None) => "systemd, listening for a socket unit whose service it starts when reached".to_owned(),
        (Origin::Package, Some(s)) => format!("a package's program, for {}", s.name()),
        (Origin::Package, None) => "a package's program, root's alone down its path".to_owned(),
        (Origin::RootInstalled, _) => "root's alone down its path, though no package owns it".to_owned(),
        (Origin::Writable, _) => {
            "a program an account other than root can change, itself or a folder above it, so nothing vouches for it".to_owned()
        }
        (Origin::Unheld, _) => "held by no process this listing could read".to_owned(),
        (Origin::Unread, _) => "held by a process this listing could not read".to_owned(),
        (Origin::Replaced, _) => "a program replaced or removed since it started, so the file at its path now is not what runs".to_owned(),
        (o @ (Origin::Launchd | Origin::MacOs | Origin::ThirdParty | Origin::NoTeam), _) => {
            origin_says(&Class { origin: o, service: None, risk: class.risk, exposed: class.exposed }, None)
        }
    }
}

/// What the inventory says of a risky pattern on Linux: the Mac's words,
/// with this machine where they name the Mac.
pub fn says_on_linux(risk: Risk, exposed: bool) -> String {
    risk.says(exposed).replace("this Mac", "this machine")
}

/// The kind of unit a process's cgroup in the unified hierarchy names. A
/// label only, never a judgement: an account can move its own processes
/// between its units.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnitKind {
    /// systemd's own, `init.scope`.
    Init,
    /// A unit of the system's manager, in `system.slice`.
    System,
    /// A unit of an account's own manager, the manager itself among them.
    User,
    /// An application's scope, as a desktop starts it, `app-*.scope` under
    /// an account's manager (systemd.io, “Desktop Environments”).
    App,
    /// A login's scope, `session-*.scope`, which logind makes.
    Login,
    /// Any other cgroup.
    Other,
}

impl UnitKind {
    /// The kind a listing names, by [`UnitKind::name`].
    pub fn named(name: &str) -> Option<UnitKind> {
        [UnitKind::Init, UnitKind::System, UnitKind::User, UnitKind::App, UnitKind::Login, UnitKind::Other].into_iter().find(|k| k.name() == name)
    }

    pub fn name(self) -> &'static str {
        match self {
            UnitKind::Init => "init",
            UnitKind::System => "system",
            UnitKind::User => "user",
            UnitKind::App => "app",
            UnitKind::Login => "login",
            UnitKind::Other => "other",
        }
    }

    /// The words after the unit's name.
    pub fn says(self) -> &'static str {
        match self {
            UnitKind::Init => "systemd's own",
            UnitKind::System => "a system unit",
            UnitKind::User => "a unit of its account's own",
            UnitKind::App => "an application's scope",
            UnitKind::Login => "a login's scope",
            UnitKind::Other => "a cgroup that names no unit",
        }
    }
}

/// The unit a cgroup path in the unified hierarchy names, as
/// `/proc/PID/cgroup`'s `0::` line gives it, and its kind; None for an
/// empty or relative path.
pub fn unit_of(cgroup: &str) -> Option<(UnitKind, String)> {
    let path = cgroup.trim_end();
    if !path.starts_with('/') {
        return None;
    }
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return Some((UnitKind::Other, "/".to_owned()));
    }
    // The outermost unit below the manager's slices: a unit's own
    // sub-cgroups name that unit.
    let is_unit = |p: &str| p.ends_with(".service") || p.ends_with(".scope");
    match parts.as_slice() {
        ["init.scope", ..] => Some((UnitKind::Init, "init.scope".to_owned())),
        ["system.slice", rest @ ..] => match rest.iter().find(|p| is_unit(p)) {
            Some(u) => Some((UnitKind::System, (*u).to_owned())),
            None => Some((UnitKind::Other, (*parts.last()?).to_owned())),
        },
        ["user.slice", user, rest @ ..] if user.starts_with("user-") && user.ends_with(".slice") => {
            match rest {
                [manager, inner @ ..] if manager.starts_with("user@") && manager.ends_with(".service") => {
                    match inner.iter().find(|p| is_unit(p)) {
                        // The manager's own process.
                        None | Some(&"init.scope") => Some((UnitKind::User, (*manager).to_owned())),
                        Some(u) if u.starts_with("app-") && u.ends_with(".scope") => Some((UnitKind::App, (*u).to_owned())),
                        Some(u) => Some((UnitKind::User, (*u).to_owned())),
                    }
                }
                [session, ..] if session.starts_with("session-") && session.ends_with(".scope") => {
                    Some((UnitKind::Login, (*session).to_owned()))
                }
                _ => Some((UnitKind::Other, (*parts.last()?).to_owned())),
            }
        }
        _ => Some((UnitKind::Other, (*parts.last()?).to_owned())),
    }
}

/// What the exposed kind makes of a listener beyond loopback in this
/// machine's own network namespace on Linux.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxMark {
    /// Marked: what it executes that is not its own code is an exposed
    /// session's root. `root`: it runs as root, so those sessions are root's,
    /// which on Linux are not contained.
    Mark { root: bool },
    /// Marked until a listing says whether a package owns its program: a
    /// system unit's program that is not an interpreter, whose package is
    /// not known yet. Marked meanwhile, so that it fails closed.
    Provisional { root: bool },
    /// Never marked, and why.
    Never(&'static str),
}

/// Why a listener is never marked, in words.
pub const NEVER_PID_1: &str = "PID 1, whose sockets are its socket units'";
pub const NEVER_MANAGER: &str = "a user manager, whose sockets are its account's socket units'";
pub const NEVER_SSHD: &str = "one of sshd's processes, which are the remote kind's";
pub const NEVER_SYSTEM_UNIT: &str = "a system unit's own program, root's alone and a package's, and no interpreter";

/// What [`linux_marks`] reads of a listener on Linux.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxMarkFacts<'a> {
    pub pid: u32,
    /// Its program, as `/proc/PID/exe` names it.
    pub path: &'a str,
    /// Its effective user.
    pub euid: u32,
    /// It runs PID 1's own program, by its file: a user manager.
    pub manager: bool,
    /// It runs one of sshd's programs (`lineage::SSHD_OWN_ON_LINUX`).
    pub sshd: bool,
    /// The unit its cgroup in the unified hierarchy names ([`unit_of`]),
    /// where read.
    pub unit: Option<UnitKind>,
    /// Whether its program is root's alone down its path and a package's
    /// file: known so, known not, or not known yet.
    pub packaged: Option<bool>,
}

/// Whether a listener beyond loopback in this machine's own network
/// namespace marks, on Linux. Never PID 1, every user manager, sshd's
/// processes, or a system unit's own program that is root's alone and a
/// package's and is not an interpreter: an account cannot put a process of
/// its own in a system unit (reasoned from `AttachProcessesToUnit`, which
/// moves a process into a delegated unit of the caller's own), nor can it
/// change such a program. An interpreter is marked wherever it runs, since
/// it runs whatever it is given, as on the Mac. A listener as root is
/// marked, and its sessions are root's.
pub fn linux_marks(f: &LinuxMarkFacts<'_>) -> LinuxMark {
    if f.pid == 1 {
        return LinuxMark::Never(NEVER_PID_1);
    }
    if f.manager {
        return LinuxMark::Never(NEVER_MANAGER);
    }
    if f.sshd {
        return LinuxMark::Never(NEVER_SSHD);
    }
    let root = f.euid == 0;
    let interpreter = crate::grant::interpreter(&crate::grant::known_as(Some(name(f.path)), None));
    match (f.unit, f.packaged) {
        (Some(UnitKind::System), Some(true)) if !interpreter => LinuxMark::Never(NEVER_SYSTEM_UNIT),
        (Some(UnitKind::System), None) if !interpreter => LinuxMark::Provisional { root },
        _ => LinuxMark::Mark { root },
    }
}

/// A Linux listing's word on whether a package owns a holder's program, as
/// [`LinuxMarkFacts::packaged`] reads it: systemd's and a package's
/// program, root's alone and listed; one root's alone that no package
/// lists, one another account can change, or one replaced since it
/// started, not; and None where no process was read, which marks nothing.
pub fn packaged_by(origin: Origin) -> Option<Option<bool>> {
    match origin {
        Origin::Systemd | Origin::Package => Some(Some(true)),
        Origin::RootInstalled | Origin::Writable | Origin::Replaced => Some(Some(false)),
        Origin::Unheld | Origin::Unread => None,
        // The Mac's origins, which no Linux listing gives: not known.
        Origin::Launchd | Origin::MacOs | Origin::ThirdParty | Origin::NoTeam => Some(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A row of a hand-built process table: a process, its arguments, and
    /// one socket it listens on.
    struct Row {
        pid: u32,
        path: &'static str,
        signing_id: Option<&'static str>,
        team_id: Option<&'static str>,
        platform: bool,
        args: Vec<String>,
        script: Option<&'static str>,
        tcp: bool,
        local: &'static str,
    }

    fn row(path: &'static str, args: &[&str], local: &'static str) -> Row {
        Row {
            pid: 4242,
            path,
            signing_id: None,
            team_id: None,
            platform: false,
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            script: None,
            tcp: true,
            local,
        }
    }

    fn class(r: &Row) -> Class {
        let l = Listener {
            pid: r.pid,
            path: r.path,
            signing_id: r.signing_id,
            team_id: r.team_id,
            platform: r.platform,
            args: &r.args,
            script: r.script,
            tcp: r.tcp,
            local: r.local.parse().unwrap(),
        };
        classify(&l, &Patterns::read(r.path, &r.args, r.script))
    }

    const NODE: &str = "/opt/homebrew/Cellar/node/26.1.0/bin/node";
    const PY: &str = "/opt/homebrew/Cellar/python@3.13/3.13.5/Frameworks/Python.framework/Versions/3.13/Resources/Python.app/Contents/MacOS/Python";

    /// What marks a listener's process for the exposed kind: beyond
    /// loopback, and never launchd, a sharing service or another of Apple's
    /// own programs, unless that is an interpreter, such as the Command
    /// Line Tools' Python as the footholds check found it (origin macos).
    #[test]
    fn a_listener_beyond_loopback_marks_but_not_launchd_nor_apples_own_services() {
        let clt = "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python";
        assert!(marks(Origin::MacOs, false, true, clt, Some("com.apple.python3")));
        assert!(marks(Origin::NoTeam, false, true, "/Users/e2/bin/api", None));
        assert!(marks(Origin::ThirdParty, false, true, "/Applications/Docker.app/Contents/MacOS/com.docker.backend", Some("com.docker.backend")));
        assert!(!marks(Origin::NoTeam, false, false, "/Users/e2/bin/api", None), "on loopback");
        assert!(!marks(Origin::Launchd, true, true, "/sbin/launchd", Some("com.apple.xpc.launchd")), "launchd");
        assert!(!marks(Origin::Launchd, false, true, "/sbin/launchd", Some("com.apple.xpc.launchd")), "launchd for any job");
        assert!(!marks(Origin::MacOs, false, true, "/usr/sbin/mDNSResponder", Some("com.apple.mDNSResponder")), "an Apple daemon");
        assert!(!marks(Origin::MacOs, true, true, "/usr/libexec/sshd-session", Some("com.apple.sshd-session")), "a sharing service");
        for o in [Origin::Launchd, Origin::MacOs, Origin::ThirdParty, Origin::NoTeam] {
            assert_eq!(Origin::named(o.name()), Some(o));
        }
        assert_eq!(Origin::named("apple"), None);
    }

    #[test]
    fn node_inspector_is_found_by_its_switch_and_port() {
        let beyond = row(NODE, &["node", "--inspect=0.0.0.0:9229", "server.js"], "0.0.0.0:9229");
        let c = class(&beyond);
        assert_eq!((c.risk, c.exposed, c.origin), (Some(Risk::NodeInspector), true, Origin::NoTeam));
        assert!(c.listed() && !c.listed_on_loopback());
        // Its default, on loopback: in the second list.
        let local = row(NODE, &["node", "--inspect", "server.js"], "127.0.0.1:9229");
        let c = class(&local);
        assert_eq!(c.risk, Some(Risk::NodeInspector));
        assert!(!c.listed() && c.listed_on_loopback());
        // The same process's own server on another port is not the inspector.
        let server = row(NODE, &["node", "--inspect", "server.js"], "0.0.0.0:8080");
        assert_eq!(class(&server).risk, None);
        assert!(class(&server).listed());
        // A port given alone, and through --inspect-port.
        assert_eq!(class(&row(NODE, &["node", "--inspect-brk=9333", "x.js"], "[::]:9333")).risk, Some(Risk::NodeInspector));
        assert_eq!(class(&row(NODE, &["node", "--inspect", "--inspect-port", "9400", "x.js"], "0.0.0.0:9400")).risk, Some(Risk::NodeInspector));
        // A switch after the script is the script's, not Node.js's.
        assert_eq!(class(&row(NODE, &["node", "x.js", "--inspect"], "127.0.0.1:9229")).risk, None);
        // No inspector at all.
        assert_eq!(class(&row(NODE, &["node", "x.js"], "127.0.0.1:9229")).risk, None);
    }

    #[test]
    fn chromes_remote_debugging_is_risky_at_any_address() {
        let chrome = Row {
            team_id: Some("EQHXZ8M8AV"),
            ..row(
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                &["Google Chrome", "--remote-debugging-port=9222", "--user-data-dir=/tmp/x"],
                "127.0.0.1:9222",
            )
        };
        let c = class(&chrome);
        assert_eq!((c.risk, c.origin), (Some(Risk::ChromeDebugging), Origin::ThirdParty));
        assert!(c.listed_on_loopback());
        let mut wide = chrome;
        wide.local = "0.0.0.0:9222";
        assert!(class(&wide).listed());
        // Port 0 asks Chrome for any port.
        assert_eq!(class(&row("/x/Electron", &["Electron", "--remote-debugging-port=0"], "127.0.0.1:53111")).risk, Some(Risk::ChromeDebugging));
        assert_eq!(class(&row("/x/Electron", &["Electron", "--remote-debugging-port=9222"], "127.0.0.1:53111")).risk, None);
    }

    #[test]
    fn jupyter_is_found_by_its_script_or_module_and_its_token_switch() {
        let lab = Row { script: Some("/Users/e2/.venv/bin/jupyter-lab"), ..row(PY, &["python3", "/Users/e2/.venv/bin/jupyter-lab", "--ip=0.0.0.0"], "0.0.0.0:8888") };
        let c = class(&lab);
        assert_eq!((c.risk, c.listed()), (Some(Risk::Jupyter { token_off: false }), true));
        // Its default, localhost with a token: not listed at all.
        let local = Row { script: Some("/Users/e2/.venv/bin/jupyter-lab"), ..row(PY, &["python3", "/Users/e2/.venv/bin/jupyter-lab"], "127.0.0.1:8888") };
        let c = class(&local);
        assert!(!c.listed() && !c.listed_on_loopback(), "{c:?}");
        // Its token switched off: listed even on loopback.
        let open = row(PY, &["python3", "-m", "notebook", "--NotebookApp.token="], "127.0.0.1:8888");
        let c = class(&open);
        assert_eq!(c.risk, Some(Risk::Jupyter { token_off: true }));
        assert!(c.listed_on_loopback());
        let server = row("/opt/homebrew/bin/jupyter", &["jupyter", "server", "--ServerApp.token="], "[::]:8888");
        assert_eq!(class(&server).risk, Some(Risk::Jupyter { token_off: true }));
        assert_eq!(class(&row("/opt/homebrew/bin/jupyter", &["jupyter", "--version"], "[::]:8888")).risk, None);
    }

    #[test]
    fn dockers_api_and_published_ports_are_found_by_its_backend() {
        let backend = "/Applications/Docker.app/Contents/MacOS/com.docker.backend";
        let docker = |local| Row { team_id: Some("9BNSXJN65R"), ..row(backend, &["com.docker.backend"], local) };
        assert_eq!(class(&docker("0.0.0.0:2375")).risk, Some(Risk::DockerApi { tls: false }));
        assert!(class(&docker("127.0.0.1:2375")).listed_on_loopback(), "any program here can drive it");
        assert_eq!(class(&docker("0.0.0.0:2376")).risk, Some(Risk::DockerApi { tls: true }));
        assert!(!class(&docker("127.0.0.1:2376")).listed_on_loopback());
        let published = class(&docker("[::]:5432"));
        assert_eq!((published.risk, published.listed()), (Some(Risk::DockerPublished), true));
        assert!(!class(&docker("127.0.0.1:5432")).listed_on_loopback(), "published to loopback, as asked");
        // Another program on Docker's port is not Docker.
        assert_eq!(class(&row("/usr/local/bin/other", &["other"], "0.0.0.0:2375")).risk, None);
    }

    #[test]
    fn development_servers_on_every_address_are_found_by_their_script() {
        let next = Row {
            script: Some("/Users/e2/app/node_modules/.bin/next"),
            ..row(NODE, &["node", "/Users/e2/app/node_modules/.bin/next", "dev"], "[::]:3000")
        };
        let c = class(&next);
        assert_eq!((c.risk, c.listed()), (Some(Risk::NextJs), true));
        // Its child server, by a script elsewhere in its package.
        let child = Row {
            script: Some("/Users/e2/app/node_modules/next/dist/server/lib/start-server.js"),
            ..row(NODE, &["node", "/Users/e2/app/node_modules/next/dist/server/lib/start-server.js"], "0.0.0.0:3000")
        };
        assert_eq!(class(&child).risk, Some(Risk::NextJs));
        // Kept local with -H: not listed.
        let mut local = next;
        local.local = "127.0.0.1:3000";
        assert!(!class(&local).listed() && !class(&local).listed_on_loopback());

        let vite = Row {
            script: Some("/Users/e2/web/node_modules/vite/bin/vite.js"),
            ..row(NODE, &["node", "/Users/e2/web/node_modules/vite/bin/vite.js", "--host"], "0.0.0.0:5173")
        };
        assert_eq!(class(&vite).risk, Some(Risk::Vite));
        let mut vite_local = vite;
        vite_local.local = "[::1]:5173";
        assert!(!class(&vite_local).listed() && !class(&vite_local).listed_on_loopback());

        let http = row(PY, &["python3", "-m", "http.server"], "[::]:8000");
        let c = class(&http);
        assert_eq!((c.risk, c.listed()), (Some(Risk::PythonHttpServer), true));
        assert_eq!(class(&row("/usr/bin/python3", &["python3", "-mhttp.server", "--bind", "127.0.0.1"], "127.0.0.1:8000")).risk, Some(Risk::PythonHttpServer));
        assert!(!class(&row("/usr/bin/python3", &["python3", "-m", "http.server", "--bind", "127.0.0.1"], "127.0.0.1:8000")).listed());
        // A script named http.server is not the module.
        assert_eq!(class(&row("/usr/bin/python3", &["python3", "serve.py", "-m", "http.server"], "0.0.0.0:8000")).risk, None);
    }

    #[test]
    fn flasks_debugger_is_risky_on_loopback_too() {
        let flask = |args: &[&str], local| Row { script: Some("/Users/e2/.venv/bin/flask"), ..row(PY, args, local) };
        let wide = class(&flask(&["python3", "/Users/e2/.venv/bin/flask", "run", "--host=0.0.0.0"], "0.0.0.0:5000"));
        assert_eq!((wide.risk, wide.listed()), (Some(Risk::Flask { debugger: false }), true));
        let debug = class(&flask(&["python3", "/Users/e2/.venv/bin/flask", "--app", "hello", "run", "--debug"], "127.0.0.1:5000"));
        assert_eq!(debug.risk, Some(Risk::Flask { debugger: true }));
        assert!(debug.listed_on_loopback());
        let plain = class(&flask(&["python3", "/Users/e2/.venv/bin/flask", "run"], "127.0.0.1:5000"));
        assert!(!plain.listed() && !plain.listed_on_loopback());
        assert_eq!(class(&row(PY, &["python3", "-m", "flask", "run", "--debug"], "127.0.0.1:5000")).risk, Some(Risk::Flask { debugger: true }));
        // `flask routes` serves nothing.
        assert_eq!(class(&flask(&["python3", "/Users/e2/.venv/bin/flask", "routes"], "127.0.0.1:5000")).risk, None);
    }

    /// launchd and Apple's programs on a sharing service's port are that
    /// service; any other program on the port is not.
    #[test]
    fn macos_services_are_named_by_launchd_or_an_apple_program_on_their_port() {
        let launchd = Row { pid: 1, platform: true, signing_id: Some("com.apple.xpc.launchd"), ..row("/sbin/launchd", &["/sbin/launchd"], "[::]:22") };
        let c = class(&launchd);
        assert_eq!((c.origin, c.service, c.listed()), (Origin::Launchd, Some(Service::RemoteLogin), true));
        assert_eq!(origin_says(&c, None), "launchd, listening for Remote Login");
        let cups = Row { platform: true, ..row("/usr/sbin/cupsd", &["/usr/sbin/cupsd", "-l"], "0.0.0.0:631") };
        assert_eq!((class(&cups).origin, class(&cups).service), (Origin::MacOs, Some(Service::PrinterSharing)));
        let ae = Row { pid: 1, platform: true, ..row("/sbin/launchd", &["/sbin/launchd"], "0.0.0.0:3031") };
        assert_eq!(class(&ae).service, Some(Service::RemoteAppleEvents));
        assert!(Service::RemoteAppleEvents.note().is_some_and(|n| n.contains("Apple events")));
        let ard = Row { platform: true, ..row("/System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent", &["ARDAgent"], "0.0.0.0:3283") };
        assert_eq!(class(&ard).service, Some(Service::RemoteManagement));
        // A third party on port 22 is not Remote Login.
        let other = Row { team_id: Some("ABCDE12345"), ..row("/usr/local/bin/sshd", &["sshd"], "0.0.0.0:22") };
        let c = class(&other);
        assert_eq!((c.origin, c.service), (Origin::ThirdParty, None));
        assert_eq!(origin_says(&c, Some("ABCDE12345")), "signed by developer team ABCDE12345");
        // UDP on an Apple program: no TCP service.
        let mdns = Row { platform: true, tcp: false, ..row("/usr/sbin/mDNSResponder", &["mDNSResponder"], "0.0.0.0:5353") };
        assert_eq!((class(&mdns).service, class(&mdns).risk), (None, None));
        assert!(class(&mdns).listed());
    }

    #[test]
    fn every_service_has_a_name_its_ports_and_where_it_is_switched() {
        for s in SERVICES {
            assert!(!s.ports().is_empty() && !s.name().is_empty());
            assert_eq!(Service::on_port(s.ports()[0]).map(|f| f.ports().contains(&s.ports()[0])), Some(true));
        }
        assert_eq!(Service::RemoteLogin.job(), Some("com.openssh.sshd"));
        assert_eq!(Service::on_port(5900), Some(Service::ScreenSharing));
        assert_eq!(Service::on_port(8080), None);
    }

    #[test]
    fn an_ordinary_listener_has_an_origin_and_no_risk() {
        let mine = row("/Users/e2/bin/server", &["server"], "192.168.1.20:7000");
        let c = class(&mine);
        assert_eq!((c.origin, c.risk, c.listed()), (Origin::NoTeam, None, true));
        assert!(origin_says(&c, None).contains("no developer team"));
        let loop_only = row("/Users/e2/bin/server", &["server"], "127.0.0.1:7000");
        assert!(!class(&loop_only).listed() && !class(&loop_only).listed_on_loopback());
        // Each risk's words name what to do, or what it is, and fit a line.
        for r in [
            Risk::NodeInspector,
            Risk::ChromeDebugging,
            Risk::Jupyter { token_off: false },
            Risk::Jupyter { token_off: true },
            Risk::DockerApi { tls: false },
            Risk::DockerApi { tls: true },
            Risk::DockerPublished,
            Risk::NextJs,
            Risk::Vite,
            Risk::PythonHttpServer,
            Risk::Flask { debugger: false },
            Risk::Flask { debugger: true },
        ] {
            for exposed in [true, false] {
                let s = r.says(exposed);
                assert!(s.ends_with('.') && s.len() < 260 && !s.contains('\u{2014}') && !s.contains('\u{2013}'), "{s}");
            }
            assert!(!r.name().is_empty());
        }
    }

    /// Every risk is in [`RISKS`] once, and is known again by its name.
    #[test]
    fn every_risk_is_listed_and_known_by_its_name() {
        // A new risk fails to compile here until it has a place in RISKS.
        let place = |r: Risk| match r {
            Risk::NodeInspector => 0,
            Risk::ChromeDebugging => 1,
            Risk::Jupyter { token_off: false } => 2,
            Risk::Jupyter { token_off: true } => 3,
            Risk::DockerApi { tls: false } => 4,
            Risk::DockerApi { tls: true } => 5,
            Risk::DockerPublished => 6,
            Risk::NextJs => 7,
            Risk::Vite => 8,
            Risk::PythonHttpServer => 9,
            Risk::Flask { debugger: false } => 10,
            Risk::Flask { debugger: true } => 11,
        };
        let places: Vec<usize> = RISKS.into_iter().map(place).collect();
        assert_eq!(places, (0..12).collect::<Vec<_>>());
        for r in RISKS {
            assert_eq!(Risk::named(r.name()), Some(r), "{r:?}");
        }
        assert_eq!(Risk::named("no_such_risk"), None);
    }

    #[test]
    fn loopback_is_only_127_and_colon_colon_one() {
        for ip in ["127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1"] {
            assert!(!beyond_loopback(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["0.0.0.0", "::", "192.168.1.20", "10.1.2.3", "fe80::1", "169.254.0.1", "::ffff:10.0.0.1", "2001:db8::1"] {
            assert!(beyond_loopback(ip.parse().unwrap()), "{ip}");
        }
    }
}

/// Linux's classes, from a table recorded in the Ubuntu VM: systemd and
/// sshd on port 22, systemd-resolved on loopback, and Python's own
/// `http.server` on every address and on loopback, as the admin account.
#[cfg(test)]
mod linux_tests {
    use super::*;

    struct Row {
        pid: u32,
        path: &'static str,
        args: Vec<String>,
        script: Option<&'static str>,
        tcp: bool,
        local: &'static str,
        root_alone: bool,
        packaged: bool,
        ssh_port: bool,
    }

    fn row(pid: u32, path: &'static str, args: &[&str], local: &'static str) -> Row {
        Row {
            pid,
            path,
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            script: None,
            tcp: true,
            local,
            root_alone: true,
            packaged: true,
            ssh_port: false,
        }
    }

    fn class(r: &Row) -> LinuxClass {
        classify_linux(&LinuxListener {
            pid: r.pid,
            path: r.path,
            patterns: Patterns::read(r.path, &r.args, r.script),
            tcp: r.tcp,
            local: r.local.parse().unwrap(),
            root_alone: r.root_alone,
            packaged: r.packaged,
            ssh_port: r.ssh_port,
        })
    }

    const PY: &str = "/usr/bin/python3.12";

    /// Port 22 as a Linux machine held it: systemd for ssh.socket and sshd,
    /// each OpenSSH's server, each a package's program, both listed.
    #[test]
    fn port_22_is_systemds_and_sshds_each_openssh() {
        let systemd = Row { ssh_port: true, ..row(1, "/usr/lib/systemd/systemd", &["/sbin/init"], "0.0.0.0:22") };
        let c = class(&systemd);
        assert_eq!((c.origin, c.service, c.risk, c.listed()), (Origin::Systemd, Some(LinuxService::OpenSsh), None, true));
        assert_eq!(linux_origin_says(&c), "systemd, listening for OpenSSH's server");
        assert!(!c.gap());
        let sshd = Row { ssh_port: true, ..row(37665, "/usr/sbin/sshd", &["sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"], "[::]:22") };
        let c = class(&sshd);
        assert_eq!((c.origin, c.service, c.listed()), (Origin::Package, Some(LinuxService::OpenSsh), true));
        assert_eq!(linux_origin_says(&c), "a package's program, for OpenSSH's server");
        // sshd on a port none of its settings name is OpenSSH's all the same,
        // by its program.
        assert_eq!(class(&row(9, "/usr/sbin/sshd", &["sshd"], "0.0.0.0:2222")).service, Some(LinuxService::OpenSsh));
        assert_eq!(class(&row(9, "/usr/sbin/sshd-session", &["sshd-session"], "0.0.0.0:2222")).service, Some(LinuxService::OpenSsh));
        // systemd on another port is no SSH server: a socket unit of its own.
        let other = class(&row(1, "/usr/lib/systemd/systemd", &["/sbin/init"], "0.0.0.0:631"));
        assert_eq!((other.origin, other.service), (Origin::Systemd, None));
        assert_eq!(linux_origin_says(&other), "systemd, listening for a socket unit whose service it starts when reached");
        // A program that is no package's, on an SSH port, is not sshd.
        let fake = Row { root_alone: false, packaged: false, ssh_port: true, ..row(77, "/home/dev/bin/sshd", &["sshd"], "0.0.0.0:22") };
        let c = class(&fake);
        assert_eq!((c.origin, c.service), (Origin::Writable, None));
        assert!(c.gap());
    }

    /// systemd-resolved on loopback, as Ubuntu runs it: not listed, by
    /// either list; and the Python stand-ins, listed only beyond loopback.
    #[test]
    fn only_listeners_beyond_loopback_are_listed() {
        for local in ["127.0.0.53:53", "127.0.0.54:53"] {
            let c = class(&row(484, "/usr/lib/systemd/systemd-resolved", &["/usr/lib/systemd/systemd-resolved"], local));
            assert!(!c.listed() && !c.listed_on_loopback(), "{local}");
            assert_eq!(c.origin, Origin::Package);
        }
        let http = |local| row(130706, PY, &["python3", "-m", "http.server", "--bind", "0.0.0.0", "18401"], local);
        for (local, listed) in [("0.0.0.0:18401", true), ("[::]:18402", true), ("127.0.0.1:18403", false), ("[::1]:18404", false)] {
            let c = class(&http(local));
            assert_eq!((c.risk, c.listed()), (Some(Risk::PythonHttpServer), listed), "{local}");
            assert!(!c.listed_on_loopback(), "http.server is not risky on loopback: {local}");
            assert!(c.gap(), "a risky pattern is a gap");
        }
        // UDP on every address and on loopback.
        for (local, listed) in [("0.0.0.0:50351", true), ("[::]:50716", true), ("127.0.0.1:35125", false), ("[::1]:48129", false)] {
            let udp = Row { tcp: false, ..row(130710, PY, &["python3", "udp.py"], local) };
            let c = class(&udp);
            assert_eq!((c.listed(), c.risk, c.service), (listed, None, None), "{local}");
        }
        // systemd-networkd's DHCP client on the VM's own address.
        let dhcp = Row { tcp: false, ..row(614, "/usr/lib/systemd/systemd-networkd", &["/usr/lib/systemd/systemd-networkd"], "172.27.224.10:68") };
        let c = class(&dhcp);
        assert_eq!((c.origin, c.listed(), c.gap()), (Origin::Package, true, false));
        assert_eq!(linux_origin_says(&c), "a package's program, root's alone down its path");
    }

    /// A program by its file: a package's, root's alone with no package, or
    /// one another account could change.
    #[test]
    fn a_program_is_judged_by_its_file() {
        let mine = Row { root_alone: false, packaged: false, ..row(5, "/home/dev/bin/server", &["server"], "0.0.0.0:7000") };
        let c = class(&mine);
        assert_eq!((c.origin, c.gap()), (Origin::Writable, true));
        assert_eq!(linux_origin_says(&c), "a program an account other than root can change, itself or a folder above it, so nothing vouches for it");
        let local = Row { packaged: false, ..row(6, "/usr/local/bin/server", &["server"], "0.0.0.0:7001") };
        let c = class(&local);
        assert_eq!((c.origin, c.gap()), (Origin::RootInstalled, true));
        assert_eq!(linux_origin_says(&c), "root's alone down its path, though no package owns it");
        // A package's file another account may change is judged by that.
        let loose = Row { root_alone: false, ..row(7, "/usr/bin/x", &["x"], "0.0.0.0:7002") };
        assert_eq!(class(&loose).origin, Origin::Writable);
        for o in [Origin::Systemd, Origin::Package, Origin::RootInstalled, Origin::Writable] {
            assert_eq!(Origin::named(o.name()), Some(o));
        }
    }

    /// The Mac's risky patterns hold on Linux, by the same arguments, with
    /// Docker's own proxy holding a published port, and RDP servers known
    /// by their programs alone.
    #[test]
    fn risky_patterns_and_remote_desktops_on_linux() {
        let inspector = Row { root_alone: false, packaged: false, ..row(8, "/home/dev/.nvm/versions/node/v22/bin/node", &["node", "--inspect=0.0.0.0:9229", "app.js"], "0.0.0.0:9229") };
        assert_eq!(class(&inspector).risk, Some(Risk::NodeInspector));
        let local = Row { root_alone: false, packaged: false, ..row(8, "/usr/bin/node", &["node", "--inspect", "app.js"], "127.0.0.1:9229") };
        assert!(class(&local).listed_on_loopback());
        assert_eq!(class(&row(10, "/usr/bin/dockerd", &["/usr/bin/dockerd", "-H", "tcp://0.0.0.0:2375"], "0.0.0.0:2375")).risk, Some(Risk::DockerApi { tls: false }));
        assert_eq!(class(&row(11, "/usr/bin/docker-proxy", &["/usr/bin/docker-proxy", "-proto", "tcp"], "0.0.0.0:8080")).risk, Some(Risk::DockerPublished));
        assert_eq!(class(&row(12, "/usr/sbin/xrdp", &["/usr/sbin/xrdp"], "[::]:3389")).service, Some(LinuxService::Xrdp));
        assert_eq!(class(&row(13, "/usr/sbin/xrdp-sesman", &["/usr/sbin/xrdp-sesman"], "[::1]:3350")).service, Some(LinuxService::Xrdp));
        assert_eq!(
            class(&row(14, "/usr/libexec/gnome-remote-desktop-daemon", &["/usr/libexec/gnome-remote-desktop-daemon"], "[::]:3389")).service,
            Some(LinuxService::GnomeRemoteDesktop)
        );
        // An RDP program no package owns is not trusted to be one.
        let fake = Row { root_alone: false, packaged: false, ..row(15, "/tmp/xrdp", &["xrdp"], "0.0.0.0:3389") };
        assert_eq!(class(&fake).service, None);
    }

    /// The words on Linux never name the Mac.
    #[test]
    fn the_words_on_linux_name_this_machine() {
        for r in RISKS {
            for exposed in [true, false] {
                let s = says_on_linux(r, exposed);
                assert!(!s.contains("Mac") && s.ends_with('.') && !s.contains('\u{2014}') && !s.contains('\u{2013}'), "{s}");
            }
        }
        assert!(says_on_linux(Risk::NodeInspector, false).contains("any program on this machine can connect"));
        assert!(says_on_linux(Risk::DockerApi { tls: false }, true).contains("through it this machine"));
    }

    /// The unit a cgroup names, as a label: Ubuntu's own as the VM showed
    /// them, and the desktop's and logind's by systemd's conventions.
    #[test]
    fn a_cgroup_names_its_unit() {
        let u = unit_of;
        assert_eq!(u("/init.scope"), Some((UnitKind::Init, "init.scope".to_owned())));
        assert_eq!(u("/system.slice/ssh.service"), Some((UnitKind::System, "ssh.service".to_owned())));
        assert_eq!(u("/system.slice/tart-guest-agent.service"), Some((UnitKind::System, "tart-guest-agent.service".to_owned())));
        assert_eq!(u("/system.slice/docker-0123abcd.scope"), Some((UnitKind::System, "docker-0123abcd.scope".to_owned())));
        assert_eq!(u("/user.slice/user-1000.slice/session-3.scope"), Some((UnitKind::Login, "session-3.scope".to_owned())));
        assert_eq!(
            u("/user.slice/user-1000.slice/user@1000.service/app.slice/vite.service"),
            Some((UnitKind::User, "vite.service".to_owned()))
        );
        assert_eq!(
            u("/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-code-4242.scope"),
            Some((UnitKind::App, "app-gnome-code-4242.scope".to_owned()))
        );
        assert_eq!(u("/user.slice/user-1000.slice/user@1000.service/init.scope"), Some((UnitKind::User, "user@1000.service".to_owned())));
        // A unit's own sub-cgroup names the unit.
        assert_eq!(u("/system.slice/ssh.service/extra"), Some((UnitKind::System, "ssh.service".to_owned())));
        assert_eq!(u("/"), Some((UnitKind::Other, "/".to_owned())));
        assert_eq!(u("/guard/x"), Some((UnitKind::Other, "x".to_owned())));
        assert_eq!(u(""), None);
        assert_eq!(u("relative"), None);
        for k in [UnitKind::Init, UnitKind::System, UnitKind::User, UnitKind::App, UnitKind::Login, UnitKind::Other] {
            assert!(!k.name().is_empty() && !k.says().is_empty());
            assert_eq!(UnitKind::named(k.name()), Some(k));
        }
        assert_eq!(UnitKind::named("slice"), None);
    }
}

/// A socket that waits with no process found holding it is listed all the
/// same, as nothing vouches for it.
#[cfg(test)]
mod unheld_tests {
    use super::*;

    #[test]
    fn a_socket_no_process_holds_is_a_gap_in_words_of_its_own() {
        let c = LinuxClass { origin: Origin::Unheld, service: None, risk: None, exposed: true };
        assert!(c.listed() && c.gap());
        assert_eq!(linux_origin_says(&c), "held by no process this listing could read");
        assert_eq!(Origin::named("unheld"), Some(Origin::Unheld));
        assert!(!marks(Origin::Unheld, false, true, "", None), "nothing to mark");
    }
}

/// A socket whose holder could not be read is listed all the same, in words of
/// its own.
#[cfg(test)]
mod unread_tests {
    use super::*;

    #[test]
    fn a_socket_whose_holder_could_not_be_read_is_a_gap_in_words_of_its_own() {
        let c = LinuxClass { origin: Origin::Unread, service: None, risk: None, exposed: true };
        assert!(c.listed() && c.gap());
        assert_eq!(linux_origin_says(&c), "held by a process this listing could not read");
        assert_eq!(Origin::named("unread"), Some(Origin::Unread));
        assert!(!marks(Origin::Unread, false, true, "", None), "nothing to mark");
    }

    /// A program replaced since it started is judged as not known, in words of
    /// its own, a gap that marks nothing; and a remote service is known by its
    /// program's name for the remote line whatever the program's origin.
    #[test]
    fn a_replaced_program_is_not_known_and_a_service_is_named_by_its_program() {
        let c = LinuxClass { origin: Origin::Replaced, service: None, risk: None, exposed: true };
        assert!(c.listed() && c.gap());
        assert_eq!(linux_origin_says(&c), "a program replaced or removed since it started, so the file at its path now is not what runs");
        assert_eq!(Origin::named("replaced"), Some(Origin::Replaced));
        assert!(!marks(Origin::Replaced, false, true, "/usr/sbin/sshd", None));
        assert_eq!(LinuxService::by_program("sshd", true), Some(LinuxService::OpenSsh));
        assert_eq!(LinuxService::by_program("sshd-session", true), Some(LinuxService::OpenSsh));
        assert_eq!(LinuxService::by_program("sshd", false), None);
        assert_eq!(LinuxService::by_program("xrdp-sesman", true), Some(LinuxService::Xrdp));
        assert_eq!(LinuxService::by_program("gnome-remote-desktop-daemon", false), Some(LinuxService::GnomeRemoteDesktop));
        assert_eq!(LinuxService::by_program("python3", true), None);
    }
}

/// The exposed kind on Linux: which listeners beyond loopback mark.
#[cfg(test)]
mod linux_marks_tests {
    use super::*;

    fn facts(pid: u32, path: &str) -> LinuxMarkFacts<'_> {
        LinuxMarkFacts { pid, path, euid: 1000, manager: false, sshd: false, unit: Some(UnitKind::User), packaged: Some(false) }
    }

    /// Never marked: PID 1, a user manager, sshd's processes, and a system
    /// unit's own packaged program that is not an interpreter; each said in its
    /// own words.
    #[test]
    fn pid_1_a_user_manager_sshd_and_a_system_units_packaged_program_never_mark() {
        assert_eq!(linux_marks(&LinuxMarkFacts { euid: 0, unit: Some(UnitKind::Init), packaged: Some(true), ..facts(1, "/usr/lib/systemd/systemd") }), LinuxMark::Never(NEVER_PID_1));
        assert_eq!(linux_marks(&LinuxMarkFacts { manager: true, ..facts(1200, "/usr/lib/systemd/systemd") }), LinuxMark::Never(NEVER_MANAGER));
        assert_eq!(linux_marks(&LinuxMarkFacts { sshd: true, euid: 0, unit: Some(UnitKind::System), ..facts(800, "/usr/sbin/sshd") }), LinuxMark::Never(NEVER_SSHD));
        assert_eq!(linux_marks(&LinuxMarkFacts { sshd: true, unit: Some(UnitKind::Login), ..facts(801, "/usr/sbin/sshd") }), LinuxMark::Never(NEVER_SSHD), "a login's own process too");
        let cupsd = LinuxMarkFacts { euid: 0, unit: Some(UnitKind::System), packaged: Some(true), ..facts(900, "/usr/sbin/cupsd") };
        assert_eq!(linux_marks(&cupsd), LinuxMark::Never(NEVER_SYSTEM_UNIT));
        for w in [NEVER_PID_1, NEVER_MANAGER, NEVER_SSHD, NEVER_SYSTEM_UNIT] {
            assert!(!w.is_empty() && !w.contains('\u{2014}') && !w.contains('\u{2013}'));
        }
    }

    /// An interpreter is marked wherever it runs, a system unit's packaged
    /// one too; a system unit's program no package owns is marked; and one
    /// whose package is not known yet is marked until a listing says,
    /// failing closed. A listener as root is marked and said to be root.
    #[test]
    fn an_interpreter_anywhere_and_a_system_units_unpackaged_program_mark() {
        let system = |path, packaged| LinuxMarkFacts { euid: 0, unit: Some(UnitKind::System), packaged, ..facts(900, path) };
        assert_eq!(linux_marks(&system("/usr/bin/python3.12", Some(true))), LinuxMark::Mark { root: true }, "an interpreter in a system unit");
        assert_eq!(linux_marks(&system("/usr/bin/node", Some(true))), LinuxMark::Mark { root: true });
        assert_eq!(linux_marks(&system("/usr/local/bin/devserver", Some(false))), LinuxMark::Mark { root: true }, "no package's");
        assert_eq!(linux_marks(&system("/usr/sbin/cupsd", None)), LinuxMark::Provisional { root: true }, "not known yet");
        assert_eq!(linux_marks(&system("/usr/bin/python3.12", None)), LinuxMark::Mark { root: true }, "an interpreter needs no package's word");
        // Outside a system unit: marked whatever its program, root or not.
        assert_eq!(linux_marks(&facts(1300, "/usr/bin/python3.12")), LinuxMark::Mark { root: false });
        assert_eq!(linux_marks(&LinuxMarkFacts { packaged: Some(true), ..facts(1301, "/usr/sbin/cupsd") }), LinuxMark::Mark { root: false }, "a user unit's packaged program");
        assert_eq!(linux_marks(&LinuxMarkFacts { euid: 0, unit: Some(UnitKind::Login), packaged: Some(true), ..facts(1302, "/usr/bin/socat") }), LinuxMark::Mark { root: true }, "root outside a system unit");
        assert_eq!(linux_marks(&LinuxMarkFacts { unit: None, ..facts(1303, "/home/dev/api") }), LinuxMark::Mark { root: false }, "a unit not read");
        assert_eq!(linux_marks(&LinuxMarkFacts { unit: Some(UnitKind::Other), packaged: Some(true), ..facts(1304, "/usr/sbin/cupsd") }), LinuxMark::Mark { root: false }, "a cgroup that names no unit");
    }

    /// A listing's word for a holder's program, as the exposed kind reads
    /// it: a package's, no package's, or nothing to mark.
    #[test]
    fn a_listings_origin_says_whether_a_package_owns_the_program() {
        assert_eq!(packaged_by(Origin::Package), Some(Some(true)));
        for o in [Origin::RootInstalled, Origin::Writable, Origin::Replaced] {
            assert_eq!(packaged_by(o), Some(Some(false)), "{o:?}");
        }
        assert_eq!(packaged_by(Origin::Systemd), Some(Some(true)));
        for o in [Origin::Unheld, Origin::Unread] {
            assert_eq!(packaged_by(o), None, "{o:?}: no process read");
        }
    }
}
