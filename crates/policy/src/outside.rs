//! Running code outside the session, by asking something the developer
//! started to run it. A process in a session may not send commands to a
//! terminal multiplexer's server, an `ssh` master or an editor's server it
//! did not start (R-016, [`Server`]), nor have launchd
//! load, start or change a job, nor schedule one with cron or at (R-017).
//! Asking another application through AppleScript or `open` to run something
//! (R-018) is told to the developer, not refused: Endpoint Security does not
//! see Apple Events, so what is asked cannot be told apart from ordinary
//! uses. Asking the system to install a package, whose scripts run as root
//! outside the session, is told of an agent, and refused to an install or build
//! script and to code from outside. A connection to a container engine on macOS ([`engine`]), which
//! starts what it is asked to in a machine of its own, is told. Which of these
//! programs, or dscl, an exec runs is known here once ([`run`]), and R-021's
//! decisions on dscl and a script's osascript are `prompt`'s. Outside any
//! session nothing here applies, so the developer's own tmux, launchctl,
//! crontab and AppleScript are untouched. No exception or pause uncovers these
//! rules.

use model::{AgentTag, Verdict};

use crate::{below_home, Bounded, Credential, Decision, Platform, Protected, Tier, RULES};

pub const TERMINAL_RULE: &str = "R-016";
pub const LAUNCHD_RULE: &str = "R-017";
pub const OTHER_APP_RULE: &str = "R-018";

/// A terminal multiplexer's server, as a protected thing.
pub const TERMINAL: Protected = Protected {
    rule: TERMINAL_RULE,
    what: "terminal multiplexer",
    credential: Credential::Terminal,
    tier: Tier::Zero,
};

/// launchd's jobs, as a protected thing.
pub const LAUNCHD: Protected = Protected {
    rule: LAUNCHD_RULE,
    what: "launchd job",
    credential: Credential::Launchd,
    tier: Tier::Zero,
};

/// Jobs cron and at run later, outside the session, as a protected thing.
/// They are the system's jobs, as launchd's are.
pub const SCHEDULED: Protected = Protected {
    what: "cron or at job",
    ..LAUNCHD
};

/// Another application asked to act, as a protected thing.
pub const OTHER_APP: Protected = Protected {
    rule: OTHER_APP_RULE,
    what: "another application",
    credential: Credential::OtherApp,
    tier: Tier::Zero,
};

/// Where an application puts a helper that launchd runs for it as root, a file
/// of the same name as the service the helper answers at, as Apple's
/// `SMJobBless` wants.
pub const HELPERS: &str = "/Library/PrivilegedHelperTools";

/// What a connection to an XPC service is told as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    /// The screen's or the clipboard's own service (R-035).
    Reached(crate::input::Reached),
    /// The helper of another application (R-018).
    Helper,
}

/// What a session's connection to the service `name` would be told as, by the
/// name alone: every connection on the Mac is asked of, and most are to nothing
/// a rule tells. `installed` says whether an application has a helper of that
/// name, and is not asked of Apple's own services.
pub fn service(name: &[u8], installed: impl FnOnce(&str) -> bool) -> Option<Service> {
    if let Some(what) = crate::input::service(name) {
        return Some(Service::Reached(what));
    }
    let name = std::str::from_utf8(name).ok().filter(|n| !n.starts_with("com.apple."))?;
    installed(name).then_some(Service::Helper)
}

/// The decision for a session's connection to such a helper: told, whatever
/// the class, since it is made before Guard hears of it.
pub fn decide_helper(agent: Option<&AgentTag>) -> Decision {
    match agent {
        Some(_) => Decision {
            would: Verdict::Log,
            rule: Some(OTHER_APP_RULE),
            reason: "another application's helper, which runs as root, reached from an agent session",
        },
        None => NOT_OURS,
    }
}

/// The container engine whose control socket is at `path` on macOS, by the
/// places its maker or its source names. `/var/run/docker.sock` is a link that
/// each of them can make to its own, so it is Docker's by name alone. An engine
/// moved elsewhere (`COLIMA_HOME`, another `TMPDIR`) is not known.
pub fn engine(path: &str) -> Option<&'static str> {
    let parts = crate::normalise(path)?;
    let all: Vec<&str> = parts.iter().map(String::as_str).collect();
    match all.strip_prefix(&["private"]).unwrap_or(&all) {
        ["var", "run", "docker.sock"] => return Some("Docker"),
        ["var", "folders", _, _, "t", "podman", name] if name.ends_with("-api.sock") => return Some("Podman"),
        _ => {}
    }
    match below_home(Platform::MacOs, &all)? {
        [".docker", "run", "docker.sock"] => Some("Docker"),
        [".colima", "docker.sock"] | [".colima", _, "docker.sock"] | [".config", "colima", _, "docker.sock"] => Some("Colima"),
        [".orbstack", "run", "docker.sock"] => Some("OrbStack"),
        [".rd", "docker.sock"] => Some("Rancher Desktop"),
        [".local", "share", "containers", "podman", "machine", .., "podman.sock"] => Some("Podman"),
        _ => None,
    }
}

/// The decision for a session's connection to such a socket: told, whatever the
/// class, since using containers is ordinary work.
pub const ENGINE: Decision = Decision {
    would: Verdict::Log,
    rule: Some(OTHER_APP_RULE),
    reason: "a container engine's control socket, reached from an agent session",
};

/// What a session's refused connection on Linux would have reached, by the
/// rule that refused it, as a protected thing; none for a rule whose refusals
/// are not of a connection out of the session.
pub fn connected(rule: &str) -> Option<Protected> {
    match rule {
        r if r == crate::AGENT_SOCKET.rule => Some(crate::AGENT_SOCKET),
        TERMINAL_RULE => Some(TERMINAL),
        LAUNCHD_RULE => Some(Protected { what: "service manager", ..LAUNCHD }),
        OTHER_APP_RULE => Some(OTHER_APP),
        crate::privilege::RULE => Some(crate::privilege::ROOT),
        crate::footholds::SIGN_IN_RULE => {
            Some(Protected { rule: crate::footholds::SIGN_IN_RULE, what: "sign-in to this machine", credential: Credential::SshKey, tier: Tier::Zero })
        }
        _ => None,
    }
}

/// Whether `path` is a terminal multiplexer's server socket: tmux's, in a
/// folder `tmux-UID` wherever `TMUX_TMPDIR` puts it (`/private/tmp` by
/// default), or GNU screen's, in a folder `S-USER` under its socket folder
/// (`screens`, `uscreens` or `.screen`), or in `~/.screen` itself. The
/// homes are the host's ([`multiplexer_on`]).
pub fn multiplexer(path: &str) -> Option<&'static str> {
    multiplexer_on(RULES, path)
}

/// [`multiplexer`] with the homes of `platform`. The folders are known by
/// name wherever they are, so on Linux as on macOS; where Linux's screen
/// keeps its sockets outside the homes has no source here yet.
pub fn multiplexer_on(platform: Platform, path: &str) -> Option<&'static str> {
    let parts = crate::normalise(path)?;
    let all: Vec<&str> = parts.iter().map(String::as_str).collect();
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    match all.as_slice() {
        [.., dir, _] if dir.strip_prefix("tmux-").is_some_and(digits) => Some("tmux"),
        [.., "screens" | "uscreens" | ".screen", dir, _] if dir.starts_with("s-") && dir.len() > 2 => Some("screen"),
        _ if matches!(below_home(platform, &all), Some([".screen", _])) => Some("screen"),
        _ => None,
    }
}

/// Whether a program is a terminal multiplexer's server: tmux or GNU
/// screen, by its executable's name or by its signing identifier, which
/// Homebrew's ad hoc signatures set to the same. A program merely named so
/// only has its own sockets noted.
pub fn multiplexer_program(path: &str, signing_id: Option<&str>) -> bool {
    let named = |s: &str| matches!(s, "tmux" | "screen") || s.starts_with("tmux-") || s.starts_with("screen-");
    path.rsplit('/').next().is_some_and(named) || signing_id.is_some_and(named)
}

/// A server R-016 keeps from a session that did not start it, by what it
/// is: each runs what it is sent outside the session, as Linux's
/// outside-session layer judges them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Server {
    /// tmux or GNU screen.
    Multiplexer,
    /// OpenSSH's client: its control master (`ControlMaster`), through which
    /// a client has commands run over the developer's connection, or a
    /// local forward it listens for.
    SshMaster,
    /// Neovim's server, which it makes at its start and which runs what
    /// `--remote-expr` sends.
    Neovim,
    /// Emacs's server, which runs what `emacsclient --eval` sends.
    Emacs,
}

/// An `ssh` master's or forward's socket, as a protected thing.
pub const SSH_CONNECTION: Protected = Protected {
    what: "SSH connection",
    ..TERMINAL
};

/// Neovim's server's socket, as a protected thing.
pub const NEOVIM: Protected = Protected {
    what: "Neovim server",
    ..TERMINAL
};

/// Emacs's server's socket, as a protected thing.
pub const EMACS: Protected = Protected {
    what: "Emacs server",
    ..TERMINAL
};

impl Server {
    /// What it is, as a protected thing under R-016.
    pub fn protected(self) -> Protected {
        match self {
            Server::Multiplexer => TERMINAL,
            Server::SshMaster => SSH_CONNECTION,
            Server::Neovim => NEOVIM,
            Server::Emacs => EMACS,
        }
    }

    /// Its name in a decision record's arguments, by which a block names
    /// it; None for a multiplexer, whose records name none.
    pub fn named(self) -> Option<&'static str> {
        match self {
            Server::Multiplexer => None,
            Server::SshMaster => Some("ssh"),
            Server::Neovim => Some("nvim"),
            Server::Emacs => Some("emacs"),
        }
    }

    /// The server a record's argument names ([`Server::named`]).
    pub fn from_name(name: &str) -> Option<Server> {
        [Server::SshMaster, Server::Neovim, Server::Emacs].into_iter().find(|s| s.named() == Some(name))
    }

    /// The server a block's `what` names; a multiplexer for any other.
    pub fn of_what(what: &str) -> Server {
        [Server::SshMaster, Server::Neovim, Server::Emacs].into_iter().find(|s| s.protected().what == what).unwrap_or(Server::Multiplexer)
    }

    /// Whether its sockets stay known after the process that made them
    /// ends ([`Servers::ended`]): an `ssh` master's do, since with
    /// `ControlPersist` the process that bound the socket forks, its child
    /// listening on as the master, and itself becomes a client that ends
    /// with the developer's first command, and with `-f` it forks to the
    /// background and ends (`control_persist_detach` and `fork_postauth` in
    /// OpenSSH 10.2p1's `ssh.c`). The others' servers are the processes
    /// that made their sockets.
    pub fn outlives_its_maker(self) -> bool {
        self == Server::SshMaster
    }
}

/// The server a program is, if any, by its executable's name or its
/// signing identifier: a terminal multiplexer ([`multiplexer_program`]);
/// OpenSSH's client, `ssh`, Apple's signed `com.apple.ssh` (`codesign -dv
/// /usr/bin/ssh` on macOS 26.5), which a copy elsewhere keeps; Neovim's
/// `nvim`, by its name alone, as Homebrew's Neovim 0.12.6 is signed ad hoc
/// with an identifier of `nvim-` and its build's own hexadecimal digits, a
/// different one in each macOS test VM; or Emacs, by `emacs` or `Emacs`, or
/// either followed by a hyphen, as a build is named for its version or
/// machine, or Emacs.app's identifier `org.gnu.Emacs`. Emacs.app 31.1
/// (Homebrew's `emacs` cask, team 5BRAQAFB8B) holds `Emacs`
/// (`org.gnu.Emacs`) and a program for each machine and system,
/// `Emacs-arm64-11`, `Emacs-x86_64-11` and `Emacs-x86_64-10_12`, each with
/// its name as its identifier, and `emacsclient` under `bin-arm64-11` and
/// the like (as installed on macOS 26 and 27). As for a multiplexer, a program
/// merely named so only has its own sockets noted, as its session's.
/// `ssh-agent`, `sshd`, `emacsclient` and other clients are none.
pub fn server_program(path: &str, signing_id: Option<&str>) -> Option<Server> {
    if multiplexer_program(path, signing_id) {
        return Some(Server::Multiplexer);
    }
    let kind = |s: &str| match s {
        "ssh" | "com.apple.ssh" => Some(Server::SshMaster),
        "nvim" => Some(Server::Neovim),
        "emacs" | "Emacs" | "org.gnu.Emacs" => Some(Server::Emacs),
        _ if s.starts_with("emacs-") || s.starts_with("Emacs-") => Some(Server::Emacs),
        _ => None,
    };
    path.rsplit('/').next().and_then(kind).or_else(|| signing_id.and_then(kind))
}

/// The path an `ssh` master's control socket was linked to, from the path
/// it bound, which is the one a listing of its listener reads: `ssh` binds
/// it at the `ControlPath` with a dot and sixteen random letters and digits
/// after it, links it to the `ControlPath` and removes the first name, so
/// that no client meets it half made (`muxserver_listen` in OpenSSH
/// 10.2p1's `mux.c`). None for a path not of that form.
pub fn master_path(bound: &str) -> Option<&str> {
    let (path, tail) = bound.rsplit_once('.')?;
    let named = !path.is_empty() && !path.ends_with('/');
    (named && tail.len() == 16 && tail.bytes().all(|b| b.is_ascii_alphanumeric())).then_some(path)
}

/// How many multiplexer sockets are kept, of each kind; the least recently
/// made are forgotten first. A forgotten socket at a multiplexer's path is
/// judged by who listens on it ([`listening_on`]); one elsewhere is not
/// judged.
pub const SERVERS: usize = 1024;

/// How many sockets one server process is remembered to have made, to be
/// forgotten when it ends; any more stay known after it.
pub const PER_SERVER: usize = 16;

/// Which server made each socket R-016 keeps, and what it is ([`Server`]),
/// by volume and inode, so a socket the developer's server makes later at
/// the same path is not taken for the session's, and another name for a
/// socket is still known. Those made outside any session are kept apart,
/// and only a bind, a link or a listener outside every session puts one
/// there ([`heard_on`]), so sockets made in sessions cannot
/// crowd them out. A server's sockets are forgotten when it ends, so one it
/// left behind is judged by who listens on it, as nobody does; an `ssh`
/// master's, whose listener is often not the process that made it
/// ([`Server::outlives_its_maker`]), are forgotten instead when their last
/// name is removed, as the master removes its socket as it ends (`ssh.c`),
/// and any entry goes then too ([`Servers::removed`]).
#[derive(Debug)]
pub struct Servers {
    sessions: Bounded<(u64, u64), (String, Server)>,
    outside: Bounded<(u64, u64), Server>,
    /// The sockets each server process made, by its pid and pidversion.
    made_by: Bounded<(u32, u32), Vec<(u64, u64)>>,
}

impl Default for Servers {
    fn default() -> Self {
        Servers {
            sessions: Bounded::new(SERVERS),
            outside: Bounded::new(SERVERS),
            made_by: Bounded::new(2 * SERVERS),
        }
    }
}

impl Servers {
    /// The socket `(dev, ino)` was made by the multiplexer's server process
    /// `server`, by its pid and pidversion, in `session`, or outside any
    /// session ([`Servers::bound_as`]).
    pub fn bound(&mut self, dev: u64, ino: u64, session: Option<&str>, server: (u32, u32)) {
        self.bound_as(dev, ino, session, server, Server::Multiplexer);
    }

    /// The socket `(dev, ino)` was made by the server process `server`, by
    /// its pid and pidversion, which is `kind`, in `session`, or outside
    /// any session.
    pub fn bound_as(&mut self, dev: u64, ino: u64, session: Option<&str>, server: (u32, u32), kind: Server) {
        match session {
            Some(s) => {
                self.outside.remove(&(dev, ino));
                self.sessions.insert((dev, ino), (s.to_owned(), kind));
            }
            None => {
                self.sessions.remove(&(dev, ino));
                self.outside.insert((dev, ino), kind);
            }
        }
        // Kept after its maker ends, until pushed out as the oldest.
        if kind.outlives_its_maker() {
            return;
        }
        match self.made_by.get_mut(&server) {
            Some(made) if made.len() < PER_SERVER && !made.contains(&(dev, ino)) => made.push((dev, ino)),
            Some(_) => {}
            None => self.made_by.insert(server, vec![(dev, ino)]),
        }
    }

    /// The socket `(dev, ino)`'s last name was removed, or a file renamed
    /// over it: it is forgotten.
    pub fn removed(&mut self, dev: u64, ino: u64) {
        self.sessions.remove(&(dev, ino));
        self.outside.remove(&(dev, ino));
    }

    /// The process `server` has ended: forget the sockets it made.
    pub fn ended(&mut self, server: (u32, u32)) {
        for id in self.made_by.remove(&server).unwrap_or_default() {
            self.sessions.remove(&id);
            self.outside.remove(&id);
        }
    }

    /// Who made the socket `(dev, ino)`: a server in a session, `Some(Some)`;
    /// one outside any session, `Some(None)`; None if it is not known.
    pub fn maker(&self, dev: u64, ino: u64) -> Option<Option<&str>> {
        match self.sessions.get(&(dev, ino)) {
            Some((s, _)) => Some(Some(s.as_str())),
            None => self.outside.contains(&(dev, ino)).then_some(None),
        }
    }

    /// What server made the socket `(dev, ino)`, if it is known.
    pub fn kind(&self, dev: u64, ino: u64) -> Option<Server> {
        match self.sessions.get(&(dev, ino)) {
            Some((_, kind)) => Some(*kind),
            None => self.outside.get(&(dev, ino)).copied(),
        }
    }

    pub fn len(&self) -> usize {
        self.sessions.len() + self.outside.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A socket's place, as a protected thing (R-018): the socket file of a
/// program outside every session that neither R-016 nor R-007 names. With
/// it removed or replaced, a program of the session's could listen at its
/// path, and the developer's own programs would then reach that program
/// and have it act for them, as they would have had their own server act.
pub const PLACE: Protected = Protected {
    rule: OTHER_APP_RULE,
    what: "another program's socket",
    credential: Credential::OtherApp,
    tier: Tier::Zero,
};

/// How many sockets made outside every session [`Places`] keeps of people's
/// accounts, and as many again of root's and macOS's own accounts; the
/// least recently made are forgotten first.
pub const PLACES: usize = 4096;

/// The sockets made outside every session that no other rule names, by
/// volume and inode, with the path and place each was bound at (R-018). A
/// session's own sockets are not kept, so it may remove and rename them as
/// it likes; nor is another session's. A multiplexer's socket is R-016's
/// ([`Servers`]), and an SSH agent's R-007's (`crate::Index`).
///
/// Each is forgotten when a process outside every session removes it, or
/// renames another file over it, and never when the program that made it
/// ends: a server may bind its socket and then fork, leaving the listening
/// to the child, as `ssh-agent` does (`crate::Index`), so its maker's end
/// says nothing of the socket. One renamed by a process outside every
/// session is kept at its new place. When a part is full, those whose file
/// is gone or that no process listens on are forgotten first
/// ([`Places::sweep`]); only then the least recently made.
/// A socket is taken to keep its volume and inode while `guardd` runs, as
/// the index takes a credential to.
///
/// Every socket made outside every session is kept, root's and macOS's own
/// accounts' too, since a session's process may run as root. Those and people's
/// accounts' are kept apart, each with a bound of its own, so the system's
/// daemons cannot crowd a person's sockets out, nor the other way about. A
/// socket whose inode could not be read when it was bound is expected at its
/// place instead, the strict answer, until it is first reached there and
/// settled to its inode, as R-007's `Index::expect_agent_socket` does.
#[derive(Debug)]
pub struct Places {
    people: Bounded<(u64, u64), Kept>,
    system: Bounded<(u64, u64), Kept>,
    /// Sockets expected by their place, with the path each was bound at and
    /// whether a person's account made it.
    expected: Bounded<Vec<String>, (String, bool)>,
    /// Places a socket kept was removed or renamed away from by a process
    /// outside every session, by place, with the path as it was: reserved
    /// until a process outside every session binds there again.
    vacated: Bounded<Vec<String>, String>,
    /// Each folder above a socket kept or expected, by its place, with how
    /// many lie below it, so that [`Places::holds`] is one lookup.
    folders: std::collections::HashMap<Vec<String>, usize>,
    /// A full part has been said to be full of live sockets, people's and
    /// the system's, until it is not full again.
    said_full: [bool; 2],
}

/// A socket kept: the path it was bound at, as given, and its place.
#[derive(Clone, Debug)]
struct Kept {
    path: String,
    place: Option<Vec<String>>,
}

impl Kept {
    fn new(path: &str) -> Kept {
        Kept { path: path.to_owned(), place: place(RULES, path) }
    }
}

impl Default for Places {
    fn default() -> Self {
        Places {
            people: Bounded::new(PLACES),
            system: Bounded::new(PLACES),
            expected: Bounded::new(PLACES),
            vacated: Bounded::new(PLACES),
            folders: std::collections::HashMap::new(),
            said_full: [false; 2],
        }
    }
}

/// Count the folders above the place `at` once more, or once less.
fn count_folders(folders: &mut std::collections::HashMap<Vec<String>, usize>, at: Option<&[String]>, more: bool) {
    let Some(p) = at else {
        return;
    };
    for n in 0..p.len() {
        if more {
            *folders.entry(p[..n].to_vec()).or_insert(0) += 1;
        } else if let Some(count) = folders.get_mut(&p[..n]) {
            *count -= 1;
            if *count == 0 {
                folders.remove(&p[..n]);
            }
        }
    }
}

impl Places {
    /// The socket `(dev, ino)` was bound at `path` by a program outside
    /// every session, of a person's account (`person`) or of root's or one
    /// of macOS's own. Kept already, it is made the most recent. One
    /// expected at that place is now known by inode.
    pub fn bound(&mut self, dev: u64, ino: u64, path: &str, person: bool) {
        let key = (dev, ino);
        self.release(path);
        for part in [&mut self.people, &mut self.system] {
            if part.contains(&key) {
                part.touch(&key);
                return;
            }
        }
        if let Some(spot) = place(RULES, path)
            && self.expected.remove(&spot).is_some()
        {
            count_folders(&mut self.folders, Some(&spot), false);
        }
        let part = if person { &mut self.people } else { &mut self.system };
        if part.len() >= PLACES
            && let Some(old) = part.oldest(|_| true)
            && let Some(gone) = part.remove(&old)
        {
            count_folders(&mut self.folders, gone.place.as_deref(), false);
        }
        let kept = Kept::new(path);
        count_folders(&mut self.folders, kept.place.as_deref(), true);
        part.insert(key, kept);
    }

    /// A socket bound at `path` by a program outside every session whose
    /// inode could not be read: expected there until it is settled
    /// ([`Places::recognise`]) or a socket is bound there again. A path that
    /// is not absolute is not expected.
    pub fn expect(&mut self, path: &str, person: bool) {
        let Some(spot) = place(RULES, path) else {
            return;
        };
        self.release(path);
        if self.expected.contains(&spot) {
            self.expected.touch(&spot);
            return;
        }
        if self.expected.len() >= PLACES
            && let Some(old) = self.expected.oldest(|_| true)
            && self.expected.remove(&old).is_some()
        {
            count_folders(&mut self.folders, Some(&old), false);
        }
        count_folders(&mut self.folders, Some(&spot), true);
        self.expected.insert(spot, (path.to_owned(), person));
    }

    /// Whether the socket `(dev, ino)` is kept.
    pub fn kept(&self, dev: u64, ino: u64) -> bool {
        self.people.contains(&(dev, ino)) || self.system.contains(&(dev, ino))
    }

    /// Whether the socket `(dev, ino)` at `path` is kept by its inode or
    /// expected at that place, settling nothing, for the late path.
    pub fn known_at(&self, dev: u64, ino: u64, path: &str) -> bool {
        self.kept(dev, ino) || place(RULES, path).is_some_and(|spot| self.expected.contains(&spot))
    }

    /// Whether the socket `(dev, ino)` at `path` is kept: by its inode, or as
    /// one expected at that place, which is then settled to this inode.
    pub fn recognise(&mut self, dev: u64, ino: u64, path: &str) -> bool {
        if self.kept(dev, ino) {
            return true;
        }
        let Some(spot) = place(RULES, path) else {
            return false;
        };
        let Some((bound_at, person)) = self.expected.remove(&spot) else {
            return false;
        };
        count_folders(&mut self.folders, Some(&spot), false);
        self.bound(dev, ino, &bound_at, person);
        true
    }

    /// The socket `(dev, ino)` was removed, or another file renamed over it,
    /// by a process outside every session: it is forgotten. The path it was
    /// bound at, if it was kept.
    pub fn removed(&mut self, dev: u64, ino: u64) -> Option<String> {
        let gone = self.people.remove(&(dev, ino)).or_else(|| self.system.remove(&(dev, ino)))?;
        count_folders(&mut self.folders, gone.place.as_deref(), false);
        // A part with room again is said full anew when it next fills.
        self.said_full = [self.said_full[0] && self.full(true), self.said_full[1] && self.full(false)];
        Some(gone.path)
    }

    /// The socket `(dev, ino)` was given the name `to` by a process outside
    /// every session: it is kept at that place, and a place
    /// reserved there is released. The path it was at, if it was kept.
    pub fn linked(&mut self, dev: u64, ino: u64, to: &str) -> Option<String> {
        let was = self.moved(dev, ino, to)?;
        self.release(to);
        Some(was)
    }

    /// The socket `(dev, ino)` was renamed to `to` by a process outside
    /// every session: it is kept at its new place. The path it was at, if it
    /// was kept.
    pub fn moved(&mut self, dev: u64, ino: u64, to: &str) -> Option<String> {
        let kept = match self.people.get_mut(&(dev, ino)) {
            Some(k) => k,
            None => self.system.get_mut(&(dev, ino))?,
        };
        let was = std::mem::replace(kept, Kept::new(to));
        let now = kept.place.clone();
        count_folders(&mut self.folders, was.place.as_deref(), false);
        count_folders(&mut self.folders, now.as_deref(), true);
        Some(was.path)
    }

    /// Whether the part for people's accounts (`person`), or the system's,
    /// is full, so the next socket made would push one out.
    pub fn full(&self, person: bool) -> bool {
        let part = if person { &self.people } else { &self.system };
        part.len() >= PLACES
    }

    /// The sockets kept in a part, with the path each was bound at, for a
    /// sweep to look at.
    pub fn entries(&self, person: bool) -> Vec<((u64, u64), String)> {
        let part = if person { &self.people } else { &self.system };
        part.keys().filter_map(|k| part.get(k).map(|kept| (*k, kept.path.clone()))).collect()
    }

    /// Forget the sockets in `dead`, whose file is gone or that no process
    /// listens on, as a sweep found them. How many were forgotten.
    pub fn sweep(&mut self, dead: &std::collections::HashSet<(u64, u64)>) -> usize {
        let mut n = 0;
        for key in dead {
            if self.removed(key.0, key.1).is_some() {
                n += 1;
            }
        }
        n
    }

    /// Whether a part that is full, after its sweep, is to be said to be
    /// full of live sockets now: once, until it is no longer full.
    pub fn say_full(&mut self, person: bool) -> bool {
        let full = self.full(person);
        let said = &mut self.said_full[usize::from(!person)];
        let say = full && !*said;
        *said = full;
        say
    }

    /// The socket at `path`, a place kept, was removed or renamed away by a
    /// process outside every session, or deleted by a session when no
    /// process listened on it: its place, by folder and name, is reserved
    /// until a process outside every session binds there again, so no
    /// session may put its own socket, link or file there. A
    /// path that is not absolute is not reserved.
    pub fn vacate(&mut self, path: &str) {
        let Some(spot) = place(RULES, path) else {
            return;
        };
        if self.vacated.contains(&spot) {
            self.vacated.touch(&spot);
            return;
        }
        if self.vacated.len() >= PLACES
            && let Some(old) = self.vacated.oldest(|_| true)
            && self.vacated.remove(&old).is_some()
        {
            count_folders(&mut self.folders, Some(&old), false);
        }
        count_folders(&mut self.folders, Some(&spot), true);
        self.vacated.insert(spot, path.to_owned());
    }

    /// Whether `path` is a place reserved ([`Places::vacate`]).
    pub fn vacated(&self, path: &str) -> bool {
        place(RULES, path).is_some_and(|spot| self.vacated.contains(&spot))
    }

    /// A socket is bound at `path` again, by a process outside every
    /// session: its reservation ends.
    fn release(&mut self, path: &str) {
        if let Some(spot) = place(RULES, path)
            && self.vacated.remove(&spot).is_some()
        {
            count_folders(&mut self.folders, Some(&spot), false);
        }
    }

    /// Whether the folder `dir` holds, at any depth, a socket kept or
    /// expected here, at its place, or a place reserved: renamed, it would
    /// take the socket, or the place, away from the path the developer's
    /// programs look for, and a link or folder put there would put another
    /// in its place. A socket the developer has since moved is judged where
    /// it now is, and one bound by a path that is not absolute is in no
    /// folder.
    pub fn holds(&self, dir: &str) -> bool {
        place(RULES, dir).is_some_and(|f| self.folders.contains_key(&f))
    }

    pub fn len(&self) -> usize {
        self.people.len() + self.system.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The decision for a session's removal, rename, rename over or exchange of
/// a socket [`Places`] keeps (`kept`), or for its rename or exchange of a
/// folder that holds one (`folder`): refused under R-018, since a program of
/// the session's could then listen at that path, where the developer's own
/// programs would reach it. Outside any session nothing changes.
pub fn decide_place(kept: bool, folder: bool, agent: Option<&AgentTag>) -> Decision {
    match agent {
        Some(_) if kept => Decision {
            would: Verdict::Deny,
            rule: Some(OTHER_APP_RULE),
            reason: "a socket a program outside every session made, removed or replaced from an agent session",
        },
        Some(_) if folder => Decision {
            would: Verdict::Deny,
            rule: Some(OTHER_APP_RULE),
            reason: "a folder holding a socket a program outside every session made, renamed from an agent session",
        },
        _ => NOT_OURS,
    }
}

/// The decision for a session's bind, creation, link, symbolic link,
/// rename, clone or copy at a place reserved ([`Places::vacate`]), or for a
/// symbolic link, rename or clone put where a folder above one, or above a
/// socket kept, belongs (`taken`): refused under R-018, since its listener
/// left it and the developer's programs still look for it there. Outside any
/// session nothing changes.
pub fn decide_vacated(taken: bool, agent: Option<&AgentTag>) -> Decision {
    match agent {
        Some(_) if taken => Decision {
            would: Verdict::Deny,
            rule: Some(OTHER_APP_RULE),
            reason: "a place a socket made outside every session left, taken from an agent session",
        },
        _ => NOT_OURS,
    }
}

/// A process listening on a Unix socket, as a scan of the processes of the
/// socket file's owner finds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listener {
    /// The path it bound, as it gave it.
    pub bound: String,
    /// The socket at that path now, by volume and inode, if a socket is
    /// there.
    pub at: Option<(u64, u64)>,
    /// Its session, or None outside any.
    pub session: Option<String>,
    /// The server it is by its program ([`server_program`]), if any.
    pub server: Option<Server>,
    /// Its pid and pidversion, by which what it made is forgotten when it
    /// ends ([`Servers::ended`]); None if it ended while it was read.
    pub process: Option<(u32, u32)>,
    /// It is an SSH agent by its program (`crate::ssh_agent_program`), in a
    /// listing that asks (R-007); false in one that does not.
    pub agent: bool,
    /// Its root session: the outermost, for a script started inside an
    /// agent's session the agent's; None outside any. By this an SSH agent's
    /// socket found listening is kept apart from other sessions'.
    pub root: Option<String>,
}

impl Listener {
    /// Whether it listens on the socket at `path`, `(dev, ino)`: it bound
    /// that path, or one that leads to that socket, by the host's places;
    /// or it is an `ssh` master and `path` is the `ControlPath` its first
    /// name leads to ([`master_path`]), whatever stands at that first name,
    /// which `ssh` removed.
    pub fn on(&self, path: &str, id: (u64, u64)) -> bool {
        let here = place(RULES, path);
        self.at == Some(id) || here.as_ref().is_some_and(|h| place(RULES, &self.bound).as_ref() == Some(h)) || self.master_on(here.as_ref())
    }

    /// Whether it is an `ssh` master whose `ControlPath` is the place `here`.
    fn master_on(&self, here: Option<&Vec<String>>) -> bool {
        here.is_some_and(|h| self.through_master() && master_path(&self.bound).and_then(|cp| place(RULES, cp)).as_ref() == Some(h))
    }

    /// Whether it is an `ssh` master found by the first name it bound, which
    /// it removed once it linked its socket to its `ControlPath`: what a
    /// listing says of it rests on that name, which a session can imitate.
    pub fn through_master(&self) -> bool {
        self.server == Some(Server::SshMaster) && master_path(&self.bound).is_some()
    }
}

/// What the listeners say of a multiplexer's socket whose maker is not
/// known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Heard {
    /// A server listens on it: one in this session, or None for one
    /// outside any session, or for servers in more than one.
    Server(Option<String>),
    /// Nothing listens on it, so a connect fails by itself, as on a socket
    /// left behind by a server that has ended.
    Nobody,
    /// It cannot be told: the scan ran out of time, or a server whose
    /// socket has moved could be listening on it.
    Unsure,
}

/// A path's components as [`crate::normalise`] gives them, with `/tmp`,
/// `/var` and `/etc` read as their `/private` originals on macOS, where
/// they are links to them, and as they are on Linux.
fn place(platform: Platform, path: &str) -> Option<Vec<String>> {
    let mut p = crate::normalise(path)?;
    if platform == Platform::MacOs && matches!(p.first().map(String::as_str), Some("tmp" | "var" | "etc")) {
        p.insert(0, "private".to_owned());
    }
    Some(p)
}

/// Who listens on the socket at `path`, `(dev, ino)`, whose maker is not
/// known, connected to from `session`, given the `listeners` found (None if
/// the scan was cut short) and the sockets already known. A listener is on
/// it if it bound that path, or a path that leads to that socket. A
/// multiplexer's listener whose own socket has gone from where it bound it,
/// or been replaced there by another server's, could be listening on it
/// under any name, so unless it is in the session it leaves the answer
/// unsure.
pub fn listening_on(path: &str, (dev, ino): (u64, u64), session: &str, listeners: Option<&[Listener]>, servers: &Servers) -> Heard {
    let Some(listeners) = listeners else {
        return Heard::Unsure;
    };
    let on_it: Vec<&Listener> = listeners.iter().filter(|l| l.on(path, (dev, ino))).collect();
    if !on_it.is_empty() {
        return heard_on(&on_it);
    }
    // A multiplexer's or an ssh master's whose socket could
    // not be read may have moved it; an editor's binds where it stays.
    let moved = |l: &Listener| match l.at {
        None => matches!(l.server, Some(Server::Multiplexer | Server::SshMaster)) || multiplexer(&l.bound).is_some(),
        Some((d, i)) => servers.maker(d, i).is_some_and(|m| m != l.session.as_deref()),
    };
    match listeners.iter().any(|l| moved(l) && l.session.as_deref() != Some(session)) {
        true => Heard::Unsure,
        false => Heard::Nobody,
    }
}

/// What the listeners found on a socket, `on`, say of who made it, and so of
/// what may be noted of it: one outside every session among them, the
/// developer's, None; all in one session, that session's, but unsure if any is
/// an `ssh` master found only by its first name ([`Listener::through_master`]),
/// which a session's listener can imitate, so that no session's listener makes
/// another's socket its own; listeners of more than one session and none
/// outside, unsure, so that sessions cannot make entries outside every session.
/// Nobody if none is on it.
pub fn heard_on(on: &[&Listener]) -> Heard {
    let Some(first) = on.first() else {
        return Heard::Nobody;
    };
    if on.iter().any(|l| l.session.is_none()) {
        return Heard::Server(None);
    }
    let one = on.iter().all(|l| l.session == first.session);
    match one && !on.iter().any(|l| l.through_master()) {
        true => Heard::Server(first.session.clone()),
        false => Heard::Unsure,
    }
}

/// The connect decision for a multiplexer's socket whose maker is not
/// known, from what its listeners say: as for a known server
/// ([`decide_connect`]), allowed when nothing listens, and refused from a
/// session when it cannot be told.
pub fn decide_heard(heard: &Heard, agent: Option<&AgentTag>) -> Decision {
    match heard {
        Heard::Server(s) => decide_connect(true, agent, s.as_deref()),
        Heard::Nobody => Decision {
            reason: "nothing listens on the socket",
            ..NOT_OURS
        },
        Heard::Unsure => decide_connect(true, agent, None),
    }
}

const NOT_OURS: Decision = Decision {
    would: Verdict::Allow,
    rule: None,
    reason: "nothing here applies",
};

/// The connect decision for a terminal multiplexer's socket. From a session
/// it is refused, unless the server was started inside that same session
/// (`server_session`, from [`Servers`]); the developer's own connects are
/// untouched.
pub fn decide_connect(multiplexer: bool, agent: Option<&AgentTag>, server_session: Option<&str>) -> Decision {
    match agent {
        Some(tag) if multiplexer && server_session != Some(tag.session.as_str()) => Decision {
            would: Verdict::Deny,
            rule: Some(TERMINAL_RULE),
            reason: "a terminal multiplexer the session did not start, connected to from an agent session",
        },
        _ => NOT_OURS,
    }
}

/// The decision for a signal `signal` to a process that runs
/// a server R-016 keeps ([`server_program`]), from `agent`'s session. A
/// server ended removes its socket, as an `ssh` master ended by `SIGTERM`
/// removes its `ControlPath` (OpenSSH 10.2p1's `clientloop.c` and `ssh.c`),
/// and a server of the session's could then listen where the developer's
/// programs look; so from a session it is refused under R-016, unless it
/// only asks whether the server runs (signal 0) or the server is the
/// session's own (`same_session`: in the same root session), as a signal to
/// an SSH agent is (`crate::decide_signal_agent`). Outside any session
/// nothing changes.
pub fn decide_signal_server(signal: i32, agent: Option<&AgentTag>, same_session: bool) -> Decision {
    match agent {
        Some(_) if signal != 0 && !same_session => Decision {
            would: Verdict::Deny,
            rule: Some(TERMINAL_RULE),
            reason: "a signal to a server the session did not start, from an agent session",
        },
        _ => NOT_OURS,
    }
}

/// The servers' programs as target paths the self-protection client is sent
/// signals for, as exact paths and as prefixes, each also under
/// `/System/Volumes/Data`, as [`crate::ssh_agent_targets`] gives the agents':
/// Apple's `ssh` and `screen`; Homebrew's tmux, screen, Neovim and Emacs
/// folders under each Cellar, Emacs's taking in its variants' (`emacs-plus@30`,
/// `emacs-mac`); and Emacs.app. Homebrew's OpenSSH is selected for the agents
/// already. A server's program elsewhere, as a copy, Neovim's own release
/// unpacked in a folder of the developer's choosing, or a stand-in, is not
/// selected, so a signal to it is not seen.
pub fn server_targets() -> (Vec<String>, Vec<String>) {
    let literals = vec!["/usr/bin/ssh".to_owned(), "/usr/bin/screen".to_owned()];
    let cellars = ["/opt/homebrew/Cellar/", "/usr/local/Cellar/"];
    let folders = ["tmux/", "screen/", "neovim/", "emacs"];
    let mut prefixes: Vec<String> = cellars.iter().flat_map(|c| folders.iter().map(move |f| format!("{c}{f}"))).collect();
    prefixes.push("/Applications/Emacs.app/".to_owned());
    let data: Vec<String> = prefixes.iter().map(|p| format!("/System/Volumes/Data{p}")).collect();
    prefixes.extend(data);
    (literals, prefixes)
}

/// The decision for a connect from `agent`, None outside every session, to a
/// socket R-016 knows, made by `maker` and being `kind`: a process outside
/// every session may not reach an `ssh` master a session made, since a client
/// hands the master its standard input, output and error and its command
/// (OpenSSH 10.2p1's `mux.c`), and the master's host and host key are the
/// session's choosing. The developer's `ssh` refused so says "Control socket
/// connect", goes on alone, and makes no master of its own while the session's
/// socket is there (`mux.c`). A session's connect is R-016's own judgement
/// ([`decide_connect`]).
pub fn decide_master_reach(maker: Option<Option<&str>>, kind: Option<Server>, agent: Option<&AgentTag>) -> Decision {
    match (agent, maker, kind) {
        (None, Some(Some(_)), Some(Server::SshMaster)) => Decision {
            would: Verdict::Deny,
            rule: Some(TERMINAL_RULE),
            reason: "an ssh master a session made, connected to from outside every session",
        },
        _ => NOT_OURS,
    }
}

/// launchctl's subcommands that load, start or enable a job, change what a
/// job or the domain runs, or run a program in launchd's context, from
/// `launchctl help` on macOS 26. Those that only report, or stop and remove
/// jobs, are not among them; R-008 keeps Guard's own jobs.
const STARTS_JOBS: [&str; 13] = [
    "bootstrap",
    "load",
    "submit",
    "enable",
    "kickstart",
    "start",
    "debug",
    "attach",
    "setenv",
    "config",
    "bsexec",
    "asuser",
    "bootshell",
];

/// The decision for a session's run of launchctl, with its arguments,
/// argv[0] first.
pub fn decide_launchctl(args: &[String], agent: Option<&AgentTag>) -> Decision {
    match (agent, args.get(1)) {
        (Some(_), Some(sub)) if STARTS_JOBS.contains(&sub.as_str()) => Decision {
            would: Verdict::Deny,
            rule: Some(LAUNCHD_RULE),
            reason: "launchctl asked to load, start or change a job from an agent session",
        },
        _ => NOT_OURS,
    }
}

/// A program that schedules a job for later, which cron or at then runs
/// outside the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheduler {
    /// crontab, which installs, edits, removes or lists a table.
    Crontab,
    /// at: one program that acts as at, batch, atq or atrm by the name it is
    /// run under, argv[0], whatever its file's name (shown on macOS 26).
    At,
}

/// crontab, and the at program, by path and by their Apple signing
/// identifiers, as `codesign -dv` reports them on macOS 26: at, atq and atrm
/// are one file, signed `com.apple.atrm`, and batch another copy, signed
/// `com.apple.batch`.
const CRONTAB: (&str, &str) = ("/usr/bin/crontab", "com.apple.crontab");
const AT_PATHS: [&str; 4] = ["/usr/bin/at", "/usr/bin/atq", "/usr/bin/atrm", "/usr/bin/batch"];
const AT_IDS: [&str; 2] = ["com.apple.atrm", "com.apple.batch"];

/// Which scheduler an exec runs, if any: by its path, or by its Apple
/// signing identifier on a platform binary, so a copy elsewhere is still
/// known. The places are the host's ([`scheduler_on`]).
pub fn scheduler(path: &str, signing_id: Option<&str>, platform: bool) -> Option<Scheduler> {
    scheduler_on(RULES, path, signing_id, platform)
}

/// [`scheduler`] on `system`. On Linux none is known: where crontab and at
/// are there has no source here yet, and no signature names them.
pub fn scheduler_on(system: Platform, path: &str, signing_id: Option<&str>, platform: bool) -> Option<Scheduler> {
    if system != Platform::MacOs {
        return None;
    }
    let signed = |ids: &[&str]| platform && signing_id.is_some_and(|id| ids.contains(&id));
    if crate::same_path(path, CRONTAB.0) || signed(&[CRONTAB.1]) {
        return Some(Scheduler::Crontab);
    }
    (AT_PATHS.iter().any(|p| crate::same_path(path, p)) || signed(&AT_IDS)).then_some(Scheduler::At)
}

/// Whether crontab's arguments, argv[0] first, only list a table: `-l`,
/// with `-u` and a user name or none.
fn crontab_lists(args: &[String]) -> bool {
    let mut list = false;
    let mut it = args.iter().skip(1).map(String::as_str);
    while let Some(a) = it.next() {
        match a {
            "-l" => list = true,
            "-u" if it.next().is_some() => {}
            _ if a.len() > 2 && a.starts_with("-u") => {}
            _ => return false,
        }
    }
    list
}

/// The name the at program runs under, argv[0]'s, by which it acts.
fn at_name(args: &[String]) -> Option<&str> {
    args.first().and_then(|a| a.rsplit('/').next())
}

/// Whether the at program runs as atq or atrm, which only list and remove
/// jobs, by argv[0]'s name, as at itself decides.
fn at_only_reads(args: &[String]) -> bool {
    at_name(args).is_some_and(|name| matches!(name, "atq" | "atrm"))
}

/// Whether the at program, run as at, only lists jobs: `-l`, with `-q` and a
/// queue or none, then job numbers or none, the forms `man at` gives on
/// macOS 26. Options end at the first argument that is not one, as getopt
/// ends them, so a time before `-l` is not taken for a listing.
fn at_lists(args: &[String]) -> bool {
    if at_name(args) == Some("batch") {
        return false;
    }
    let mut list = false;
    let mut it = args.iter().skip(1).map(String::as_str).peekable();
    while let Some(a) = it.next_if(|a| a.starts_with('-')) {
        match a {
            "-l" => list = true,
            "-q" if it.next().is_some() => {}
            _ if a.len() > 2 && a.starts_with("-q") => {}
            _ => return false,
        }
    }
    list && it.all(|job| !job.is_empty() && job.bytes().all(|b| b.is_ascii_digit()))
}

/// The decision for a session's run of a scheduler, with its arguments,
/// argv[0] first: refused, but for crontab's listing of a table, at's
/// listing of jobs, and at run as atq or atrm. `whole` says `args` are all
/// of them, uncut: a crontab or at whose arguments could not be read whole
/// is refused, as launchctl's is, since a cut argv[0] could end in `atq`
/// where the name at runs under does not.
pub fn decide_schedule(scheduler: Scheduler, args: &[String], whole: bool, agent: Option<&AgentTag>) -> Decision {
    match agent {
        Some(_) if schedules(scheduler, args, whole) => Decision {
            would: Verdict::Deny,
            rule: Some(LAUNCHD_RULE),
            reason: "a job scheduled with cron or at from an agent session",
        },
        _ => NOT_OURS,
    }
}

/// Whether a scheduler's arguments, argv[0] first, schedule a job, as
/// [`decide_schedule`] judges a session's run, whoever runs it.
fn schedules(scheduler: Scheduler, args: &[String], whole: bool) -> bool {
    match scheduler {
        Scheduler::Crontab => !whole || !crontab_lists(args),
        Scheduler::At => !whole || !(at_only_reads(args) || at_lists(args)),
    }
}

/// A program whose run from a session R-017, R-018, R-020 or R-021 judges
/// by its arguments and session, beyond launchctl, which R-008 knows
/// (`tamper::program`) and [`decide_launchctl`] judges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Run {
    /// osascript or open: told (R-018), but osascript from a script's
    /// session is refused (R-021), and from any session when its script text
    /// draws a window that hides what is typed or asks for administrator
    /// privileges.
    Ask(Asker),
    /// crontab or at (R-017).
    Schedule(Scheduler),
    /// dscl, which can check the login password (R-021).
    Dscl,
    /// sudo, which can be given the login password unseen (R-021).
    Sudo,
    /// security, which can unlock a keychain with the login password
    /// (R-021), and export or decrypt the Keychain's items (R-020).
    Security,
}

impl Run {
    /// Its name for a block. The at program is named by argv[0], `args`'s
    /// first, as it names itself: batch when run as batch, else at.
    pub fn name(self, args: &[String]) -> &'static str {
        match self {
            Run::Ask(Asker::Osascript) => "osascript",
            Run::Ask(Asker::Open) => "open",
            Run::Ask(Asker::Installer) => "installer",
            Run::Schedule(Scheduler::Crontab) => "crontab",
            Run::Schedule(Scheduler::At) if args.first().and_then(|a| a.rsplit('/').next()) == Some("batch") => "batch",
            Run::Schedule(Scheduler::At) => "at",
            Run::Dscl => "dscl",
            Run::Sudo => "sudo",
            Run::Security => "security",
        }
    }
}

/// Which judged program an exec runs, if any, by its path or its Apple
/// signing identifier on a platform binary. The places are the host's
/// ([`run_on`]).
pub fn run(path: &str, signing_id: Option<&str>, platform: bool) -> Option<Run> {
    run_on(RULES, path, signing_id, platform)
}

/// [`run`] on `system`: its askers and schedulers ([`asker_on`],
/// [`scheduler_on`]). dscl, sudo and security are `prompt`'s, which reads
/// macOS's paths.
pub fn run_on(system: Platform, path: &str, signing_id: Option<&str>, platform: bool) -> Option<Run> {
    asker_on(system, path, signing_id, platform)
        .map(Run::Ask)
        .or_else(|| scheduler_on(system, path, signing_id, platform).map(Run::Schedule))
        .or_else(|| crate::prompt::dscl(path, signing_id, platform).then_some(Run::Dscl))
        .or_else(|| crate::prompt::sudo(path, signing_id, platform).then_some(Run::Sudo))
        .or_else(|| crate::prompt::security(path, signing_id, platform).then_some(Run::Security))
}

/// The decision for a session's run of a judged program, with its
/// arguments, argv[0] first, `whole` if they were read uncut.
pub fn decide_run(run: Run, args: &[String], whole: bool, agent: Option<&AgentTag>) -> Decision {
    match run {
        Run::Ask(asker) => {
            let asked = decide_ask(asker, args, whole, agent);
            // Code from outside asking another application to act is
            // refused, under R-018 itself, before R-021 is asked, since
            // R-018 is a rule no foothold setting tells. An open of what only
            // connects to another machine is told of here too.
            let only_reaches = asker == Asker::Open && whole && matches!(opens(args), Some(Opens::Screen | Opens::Files));
            if asked.would == Verdict::Log && !only_reaches && agent.is_some_and(|t| t.profile().asking_refused) {
                return Decision {
                    would: Verdict::Deny,
                    rule: Some(OTHER_APP_RULE),
                    reason: "another application asked to act from a session of code from outside, which would run commands outside it",
                };
            }
            let refused = match asker {
                Asker::Osascript => crate::prompt::decide_osascript_read(args, whole, agent),
                Asker::Open | Asker::Installer => NOT_OURS,
            };
            if refused.would == Verdict::Deny { refused } else { asked }
        }
        Run::Schedule(scheduler) => decide_schedule(scheduler, args, whole, agent),
        Run::Dscl => crate::prompt::decide_dscl(args, whole, agent),
        Run::Sudo => crate::prompt::decide_sudo(args, whole, agent),
        Run::Security => crate::prompt::decide_security(args, whole, agent),
    }
}

/// Whether a run held past its deadline is refused, whoever runs it, the
/// developer included, since the late path knows no session: crontab, at,
/// dscl, sudo and security by their arguments, judged by the same code as a
/// session's run ([`decide_run`]), and so refused only in the forms a
/// session's would be, or where their arguments were not read whole.
/// osascript is refused whatever its arguments: R-021 refuses it to an
/// install or build script whatever it says, and to any session by its script
/// text, and only lineage can tell which a session is. open, only ever told
/// here, is never refused, and installer only by what lineage says of who runs
/// it, which this is not given.
pub fn refused_late(run: Run, args: &[String], whole: bool) -> bool {
    let refused = |d: Decision| d.would == Verdict::Deny;
    match run {
        Run::Ask(Asker::Osascript) => true,
        Run::Ask(Asker::Open | Asker::Installer) => false,
        Run::Schedule(scheduler) => schedules(scheduler, args, whole),
        Run::Dscl => refused(crate::prompt::judge_dscl(args, whole)),
        Run::Sudo => refused(crate::prompt::judge_sudo(args, whole)),
        Run::Security => refused(crate::prompt::judge_security(args, whole)),
    }
}

/// A program that asks another application to act.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asker {
    /// osascript, which sends Apple Events: `tell application "Terminal"
    /// to do script` runs a command in a new terminal.
    Osascript,
    /// open, which can have a terminal application run a script.
    Open,
    /// installer, which has the system install a package.
    Installer,
}

/// Which asker an exec runs, if any: by its path, or by its Apple signing
/// identifier on a platform binary, so a copy elsewhere is still known. The
/// places are the host's ([`asker_on`]).
pub fn asker(path: &str, signing_id: Option<&str>, platform: bool) -> Option<Asker> {
    asker_on(RULES, path, signing_id, platform)
}

/// [`asker`] on `system`. osascript, open and installer are macOS's; on Linux none is
/// known.
pub fn asker_on(system: Platform, path: &str, signing_id: Option<&str>, platform: bool) -> Option<Asker> {
    if system != Platform::MacOs {
        return None;
    }
    let named = |at: &str, id: &str| crate::same_path(path, at) || (platform && signing_id == Some(id));
    if named("/usr/bin/osascript", "com.apple.osascript") {
        return Some(Asker::Osascript);
    }
    if named("/usr/sbin/installer", "com.apple.installer") {
        return Some(Asker::Installer);
    }
    named("/usr/bin/open", "com.apple.open").then_some(Asker::Open)
}

/// What `open` opens that runs commands, in lower case: an application, a
/// file Terminal runs or takes its settings and commands from, an Automator
/// workflow, AppleScript, a Finder location file that leads to a file or a
/// URL, a script the Python Launcher, Jar Launcher or Terminal runs, and a
/// package, whose scripts run as root.
/// Known by name alone: Guard does not look at the file, so an executable
/// with no extension, which Terminal also runs, is not told.
const RUNS_COMMANDS: [&str; 18] = [
    ".app",
    ".terminal",
    ".command",
    ".tool",
    ".workflow",
    ".scpt",
    ".scptd",
    ".applescript",
    ".fileloc",
    ".inetloc",
    ".afploc",
    ".ftploc",
    ".py",
    ".jar",
    ".sh",
    ".zsh",
    ".pkg",
    ".mpkg",
];

/// The options that name the package `installer` installs.
const INSTALLER_NAMES: [&str; 2] = ["-pkg", "-package"];

/// Its other options that take the argument after them (`man installer`, macOS
/// 26).
const INSTALLER_TAKES: [&str; 6] = ["-target", "-tgt", "-lang", "-query", "-applyChoiceChangesXML", "-showChoicesAfterApplyingChangesXML"];

/// The options with which `installer` only answers about a package or a disk.
const INSTALLER_ASKS: [&str; 8] =
    ["-pkginfo", "-dominfo", "-volinfo", "-query", "-showChoicesXML", "-showChoicesAfterApplyingChangesXML", "-showChoiceChangesXML", "-config"];

/// Whether `installer`'s arguments have it install a package: one is named and
/// no option only asks. An option's own value, whatever it is spelt like, is no
/// option. What the file after `-file` holds supersedes the others, so none of
/// them makes that an ask.
fn installs(args: &[String]) -> bool {
    let (mut named, mut asks) = (false, false);
    let mut left = args.iter().skip(1).map(String::as_str);
    while let Some(a) = left.next() {
        if a == "-file" {
            return true;
        }
        let names = INSTALLER_NAMES.contains(&a);
        (named, asks) = (named || names, asks || INSTALLER_ASKS.contains(&a));
        if names || INSTALLER_TAKES.contains(&a) {
            left.next();
        }
    }
    named && !asks
}

/// URL schemes, in lower case, whose handler runs a command: Terminal
/// opens an ssh URL by running ssh, with the developer's keys and agent,
/// and a man page URL in a terminal of its own.
const RUNS_URLS: [&str; 2] = ["ssh:", "x-man-page:"];

/// URL schemes, in lower case, that an application of the developer's
/// connects to another machine for: Screen Sharing, and Finder for a file
/// server. The connection is that application's and not the session's, so
/// the network layer does not tell it.
const REACHES_URLS: [(&str, Opens); 7] = [
    ("vnc:", Opens::Screen),
    ("smb:", Opens::Files),
    ("cifs:", Opens::Files),
    ("afp:", Opens::Files),
    ("nfs:", Opens::Files),
    ("ftp:", Opens::Files),
    ("ftps:", Opens::Files),
];

/// The location file that Screen Sharing itself opens.
const SCREEN_FILE: &str = ".vncloc";

/// What an `open` that is told of asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opens {
    /// An application, or something that runs commands, and so what can run
    /// them outside the session, whatever else it opens.
    Runs,
    /// Another computer's screen alone, as far as the names of what it opens
    /// say.
    Screen,
    /// A file server alone, as far as those names say.
    Files,
}

/// What `open` is asked for by its arguments, argv[0] first, if it is told of:
/// an application, by `-a` or `-b` alone or in a cluster of options such as
/// `-na`; something that runs commands ([`RUNS_COMMANDS`], [`RUNS_URLS`]), an
/// application bundle among them; or what connects elsewhere
/// ([`REACHES_URLS`], [`SCREEN_FILE`]). Every argument is judged, an
/// option's value and those after `--args` included, and a URL is known alone,
/// joined to the letter of the option that takes one, as in `-uvnc://host`, and
/// after an option's `=`; the cost is the odd needless notice.
pub fn opens<S: AsRef<str>>(args: &[S]) -> Option<Opens> {
    let found = args.iter().skip(1).filter_map(|a| opens_by(a.as_ref()));
    found.reduce(|first, next| if next == Opens::Runs { next } else { first })
}

/// [`opens`] for one argument.
fn opens_by(arg: &str) -> Option<Opens> {
    let names_an_app = |letters: &str| letters.contains(['a', 'b']);
    let cluster = arg.strip_prefix('-').filter(|flags| !flags.starts_with('-'));
    let lower = model::name::fold(arg.trim_end_matches('/'));
    // The letters of the options before the URL of `scheme`, none for one alone.
    let before = |scheme: &str| {
        let Some(option) = lower.strip_prefix('-') else { return lower.trim_start().starts_with(scheme).then_some("") };
        let joined = option.split_once(scheme).map(|(letters, _)| letters).filter(|l| l.ends_with('u') && l.bytes().all(|c| c.is_ascii_alphabetic()));
        let named = |name: &str| name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-');
        joined.or_else(|| option.split_once('=').is_some_and(|(name, value)| named(name) && value.starts_with(scheme)).then_some(""))
    };
    if RUNS_COMMANDS.iter().any(|ext| lower.ends_with(ext)) || RUNS_URLS.iter().any(|scheme| before(scheme).is_some()) {
        return Some(Opens::Runs);
    }
    if let Some((letters, kind)) = REACHES_URLS.iter().find_map(|(scheme, kind)| Some((before(scheme)?, *kind))) {
        return Some(if names_an_app(letters) { Opens::Runs } else { kind });
    }
    if cluster.is_some_and(names_an_app) {
        return Some(Opens::Runs);
    }
    lower.ends_with(SCREEN_FILE).then_some(Opens::Screen)
}

/// The decision for a session's run of an asker: told for every osascript,
/// and for an open that names an application, or opens something that runs
/// commands or connects to another machine's screen or files ([`opens`]); an
/// ordinary document or URL is not told. An installer that installs is refused
/// to a session that may not run osascript or ask another application to act,
/// and told of any other. `whole` says `args` are all its arguments, uncut; an
/// open or installer whose arguments were too many or too long to read whole is
/// judged the same.
pub fn decide_ask(asker: Asker, args: &[String], whole: bool, agent: Option<&AgentTag>) -> Decision {
    let asks = match asker {
        Asker::Open if whole => opens(args),
        Asker::Osascript | Asker::Open => Some(Opens::Runs),
        Asker::Installer => (!whole || installs(args)).then_some(Opens::Runs),
    };
    let Some(agent) = agent else { return NOT_OURS };
    let profile = agent.profile();
    let (would, reason) = match asks {
        Some(_) if asker == Asker::Installer && (profile.osascript_refused || profile.asking_refused) => {
            (Verdict::Deny, "a package installed from a script's session or that of code from outside, whose scripts would run as root outside it")
        }
        Some(_) if asker == Asker::Installer => (Verdict::Log, "a package installed from an agent session, whose scripts run as root outside it"),
        Some(Opens::Runs) => (Verdict::Log, "another application asked to act from an agent session, which may run commands outside it"),
        Some(Opens::Screen | Opens::Files) => {
            (Verdict::Log, "another application asked to connect to another machine from an agent session, a connection that is not the session's")
        }
        None => return NOT_OURS,
    };
    Decision { would, rule: Some(OTHER_APP_RULE), reason }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

    /// T1559.003: a service is told by its name, and one that no rule tells is
    /// nothing, so that it is passed over as it comes in.
    #[test]
    fn a_service_is_heard_of_for_what_it_reaches_or_for_an_installed_helper() {
        use crate::input::Reached;
        let installed = |n: &str| ["com.docker.vmnetd", "com.apple.helper"].contains(&n);
        let of = |name: &[u8]| service(name, installed);
        assert_eq!((of(b"com.apple.replayd"), of(b"com.apple.pasteboard.1")), (Some(Service::Reached(Reached::Screen)), Some(Service::Reached(Reached::Clipboard))));
        assert_eq!(of(b"com.docker.vmnetd"), Some(Service::Helper));
        for name in [&b"com.docker.vmnet"[..], b"com.docker.vmnetd.x", b"com.apple.helper", b"com.apple.tccd", b"", b"\xff\xfe"] {
            assert_eq!(of(name), None, "{}", String::from_utf8_lossy(name));
        }
        assert_eq!(service(b"com.apple.cfprefsd.daemon", |_| panic!("asked of Apple's own")), None);
    }

    #[test]
    fn a_connection_to_a_helper_is_told_to_every_session_and_to_no_one_else() {
        for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::Remote] {
            let d = decide_helper(Some(&AgentTag { kind, ..session("7.1") }));
            assert_eq!((d.would, d.rule), (Verdict::Log, Some(OTHER_APP_RULE)), "{kind:?}");
        }
        assert_eq!(decide_helper(None), NOT_OURS, "the developer's own");
    }

    fn session(id: &str) -> AgentTag {
        AgentTag {
            kind: AgentKind::ClaudeCode,
            session: id.into(),
            root_token: ProcessToken::for_test(800, 2),
            outer: None,
        }
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn multiplexer_sockets_are_known_where_tmux_and_screen_put_them() {
        for (path, want) in [
            ("/private/tmp/tmux-501/default", "tmux"),
            ("/tmp/tmux-501/work", "tmux"),
            ("/Users/e2/tmp/tmux-501/default", "tmux"),
            ("/private/var/folders/zz/abc/T/tmux-0/default", "tmux"),
            ("/private/tmp/screens/S-e2/4242.ttys001.host", "screen"),
            ("/tmp/uscreens/S-e2/4242.pts-0.host", "screen"),
            ("/Users/e2/.screen/4242.ttys001.host", "screen"),
        ] {
            assert_eq!(multiplexer(path), Some(want), "{path}");
        }
        for path in [
            "/private/tmp/tmux-x/default",
            "/private/tmp/tmux-501",
            "/private/tmp/other/default",
            "/private/tmp/screens/S-/x",
            "/private/var/run/com.apple.launchd.x/Listeners",
            "/Users/e2/work/tmux-501",
        ] {
            assert_eq!(multiplexer(path), None, "{path}");
        }
    }

    #[test]
    fn a_container_engines_socket_is_known_where_its_maker_puts_it() {
        for (path, want) in [
            ("/Users/e2/.docker/run/docker.sock", "Docker"),
            ("/USERS/E2/.Docker/run/Docker.sock", "Docker"),
            ("/System/Volumes/Data/Users/e2/.docker/run/docker.sock", "Docker"),
            ("/var/run/docker.sock", "Docker"),
            ("/private/var/run/docker.sock", "Docker"),
            ("/Users/e2/.colima/docker.sock", "Colima"),
            ("/Users/e2/.colima/default/docker.sock", "Colima"),
            ("/Users/e2/.config/colima/work/docker.sock", "Colima"),
            ("/Users/e2/.orbstack/run/docker.sock", "OrbStack"),
            ("/Users/e2/.rd/docker.sock", "Rancher Desktop"),
            ("/private/var/folders/x4/abc/T/podman/podman-machine-default-api.sock", "Podman"),
            ("/var/folders/x4/abc/T/podman/work-api.sock", "Podman"),
            ("/Users/e2/.local/share/containers/podman/machine/podman.sock", "Podman"),
            ("/Users/e2/.local/share/containers/podman/machine/podman-machine-default/podman.sock", "Podman"),
        ] {
            assert_eq!(engine(path), Some(want), "{path}");
        }
        for path in [
            "/Users/e2/.docker/run/docker.sock.bak",
            "/Users/e2/.docker/docker.sock",
            "/Users/e2/work/.docker/run/docker.sock",
            "/Users/e2/work/docker.sock",
            "/private/tmp/docker.sock",
            "/private/tmp/podman/x-api.sock",
            "/private/var/folders/x4/abc/T/podman/podman-machine-default-gvproxy.sock",
            "/Users/e2/.colima/default/colima.yaml",
            ".docker/run/docker.sock",
        ] {
            assert_eq!(engine(path), None, "{path}");
        }
    }

    /// A session may reach only a server it started itself; the developer
    /// reaches any.
    #[test]
    fn a_session_may_connect_only_to_a_multiplexer_it_started() {
        let mut servers = Servers::default();
        servers.bound(1, 10, Some("800.2"), (80, 1));
        servers.bound(1, 11, Some("900.1"), (90, 1));
        servers.bound(1, 12, None, (70, 1));
        let made = |s: &Servers, ino| s.maker(1, ino).flatten().map(str::to_owned);
        let d = decide_connect(true, Some(&session("800.2")), made(&servers, 10).as_deref());
        assert_eq!((d.would, d.rule), (Verdict::Allow, None), "its own server");
        for (ino, why) in [(11, "another session's"), (12, "the developer's")] {
            let d = decide_connect(true, Some(&session("800.2")), made(&servers, ino).as_deref());
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(TERMINAL_RULE)), "{why}");
        }
        assert_eq!((servers.maker(1, 12), servers.maker(1, 13)), (Some(None), None), "the developer's, and one not known");
        assert_eq!(decide_connect(true, None, None), NOT_OURS, "the developer's own");
        assert_eq!(decide_connect(false, Some(&session("800.2")), None), NOT_OURS, "not a multiplexer");
        // The developer's server binding a socket the session's once had is
        // no longer the session's.
        servers.bound(1, 10, None, (70, 1));
        assert_eq!(decide_connect(true, Some(&session("800.2")), made(&servers, 10).as_deref()).would, Verdict::Deny);
        assert_eq!(servers.maker(1, 10), Some(None));
        assert_eq!(servers.len(), 3);
        // A server that ends takes its sockets with it: one it left behind
        // is no longer known.
        servers.ended((70, 1));
        assert_eq!((servers.maker(1, 10), servers.maker(1, 12)), (None, None));
        assert_eq!(servers.maker(1, 11), Some(Some("900.1")));
        servers.ended((70, 2));
        assert_eq!(servers.len(), 1);
    }

    /// Sessions' sockets are kept apart from the developer's, so a
    /// session making many cannot crowd the developer's out.
    #[test]
    fn the_servers_kept_are_bounded() {
        let mut servers = Servers::default();
        servers.bound(2, 1, None, (1, 1));
        for ino in 0..(SERVERS as u64 + 5) {
            servers.bound(1, ino, Some("s"), (2, 1));
        }
        assert_eq!(servers.len(), SERVERS + 1);
        assert_eq!(servers.maker(1, 0), None);
        assert_eq!(servers.maker(1, SERVERS as u64 + 4), Some(Some("s")));
        assert_eq!(servers.maker(2, 1), Some(None), "the developer's is kept");
        // One process's own sockets are remembered for its end only so far.
        assert_eq!(servers.made_by.get(&(2, 1)).map(Vec::len), Some(PER_SERVER));
    }

    /// R-018: a socket made outside every session is kept by inode, with the
    /// folders it lies in by where it was bound, so a session may not remove
    /// or replace it, nor rename a folder above it; the developer may.
    #[test]
    fn a_socket_made_outside_every_session_keeps_its_place() {
        let mut places = Places::default();
        places.bound(1, 10, "/Users/e2/.gnupg/S.gpg-agent", true);
        places.bound(1, 11, "/tmp/app/run.sock", true);
        places.bound(1, 12, "relative.sock", true);
        assert!(places.kept(1, 10) && places.kept(1, 11) && places.kept(1, 12));
        assert!(!places.kept(1, 13) && !places.kept(2, 10), "by volume and inode");
        assert_eq!(places.len(), 3);
        // The folders above each, by the place it was bound at: /tmp is
        // /private/tmp, and case is folded as APFS folds it.
        for dir in ["/Users/e2/.gnupg", "/Users/e2", "/Users/E2/.GnuPG/", "/private/tmp/app", "/tmp", "/"] {
            assert!(places.holds(dir), "{dir}");
        }
        for dir in ["/Users/e2/.gnupg/S.gpg-agent", "/Users/e2/.gnupg2", "/Users/e3", "/private/tmp/app/run.sock", "/private/var", "relative"] {
            assert!(!places.holds(dir), "{dir}");
        }
        // Bound again, it is kept once.
        places.bound(1, 10, "/Users/e2/.gnupg/S.gpg-agent", true);
        assert_eq!(places.len(), 3);
        let me = session("800.2");
        let refused = |kept, folder| decide_place(kept, folder, Some(&me));
        for (kept, folder) in [(true, false), (false, true), (true, true)] {
            let d = refused(kept, folder);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(OTHER_APP_RULE)), "{kept} {folder}");
        }
        assert_eq!(refused(false, false), NOT_OURS, "a socket not kept: the session's own, or not known");
        assert_eq!(decide_place(true, true, None), NOT_OURS, "the developer's own");
        assert_eq!(PLACE.rule, OTHER_APP_RULE);
    }

    /// R-018: the places kept are bounded, the least recently made forgotten
    /// first; one made again is made the most recent.
    #[test]
    fn the_places_kept_are_bounded() {
        let mut places = Places::default();
        places.bound(3, 1, "/Users/e2/old/a.sock", true);
        places.bound(2, 1, "/Users/e2/.gnupg/S.gpg-agent", true);
        for ino in 0..(PLACES as u64 - 2) {
            places.bound(1, ino, "/private/tmp/x.sock", true);
        }
        places.bound(2, 1, "/Users/e2/.gnupg/S.gpg-agent", true);
        assert!(places.holds("/Users/e2/old"));
        places.bound(1, PLACES as u64, "/private/tmp/y.sock", true);
        places.bound(1, PLACES as u64 + 1, "/private/tmp/z.sock", true);
        assert_eq!(places.len(), PLACES);
        assert!(!places.kept(3, 1) && !places.kept(1, 0), "the least recent are forgotten");
        assert!(!places.holds("/Users/e2/old"), "with the folders above them");
        assert!(places.kept(2, 1) && places.kept(1, PLACES as u64) && places.kept(1, PLACES as u64 + 1));
        assert!(places.holds("/Users/e2/.gnupg") && places.holds("/Users/e2") && places.holds("/private/tmp"));
    }

    /// Root's and macOS's own accounts' sockets are kept as
    /// people's are, each with a bound of its own, so the system's daemons
    /// binding many cannot push a person's socket out, nor the other way
    /// about.
    #[test]
    fn the_systems_sockets_are_kept_apart_from_peoples() {
        let mut places = Places::default();
        places.bound(2, 1, "/Users/e2/.gnupg/S.gpg-agent", true);
        places.bound(2, 2, "/private/var/run/daemon.sock", false);
        assert!(places.kept(2, 2) && places.holds("/private/var/run"), "root's is kept");
        for ino in 0..(PLACES as u64 + 10) {
            places.bound(1, ino, "/private/var/run/many.sock", false);
        }
        assert!(places.kept(2, 1), "a person's outlives the system's many");
        assert!(!places.kept(2, 2) && !places.kept(1, 0), "the system's oldest are forgotten");
        assert_eq!(places.len(), PLACES + 1);
        for ino in 0..(PLACES as u64 + 10) {
            places.bound(3, ino, "/Users/e2/work/s.sock", true);
        }
        assert!(places.kept(1, PLACES as u64 + 9), "the system's outlive a person's many");
        assert!(!places.kept(2, 1));
        assert_eq!(places.len(), 2 * PLACES);
    }

    /// A socket a process outside every session removes is
    /// forgotten with its folders, one it renames is kept at its new place,
    /// and when a part is full the dead are swept out before a live one is
    /// pushed out, a part full of live ones said once until it has room.
    #[test]
    fn a_socket_removed_or_dead_is_forgotten_before_a_live_one() {
        let mut places = Places::default();
        places.bound(1, 1, "/Users/e2/a/one.sock", true);
        places.bound(1, 2, "/Users/e2/b/two.sock", true);
        assert_eq!(places.removed(1, 1).as_deref(), Some("/Users/e2/a/one.sock"));
        assert!(!places.kept(1, 1) && !places.holds("/Users/e2/a"), "removed, with its folder");
        assert_eq!(places.removed(1, 1), None, "and only once");
        assert_eq!(places.moved(1, 2, "/Users/e2/c/two.sock").as_deref(), Some("/Users/e2/b/two.sock"));
        assert!(places.kept(1, 2) && places.holds("/Users/e2/c") && !places.holds("/Users/e2/b"), "kept where it now is");
        assert_eq!(places.moved(1, 9, "/Users/e2/d/x.sock"), None, "one not kept is not taken in by a move");
        assert!(!places.holds("/Users/e2/d"));
        for ino in 10..(10 + PLACES as u64 - 1) {
            places.bound(1, ino, "/private/tmp/x.sock", true);
        }
        assert!(places.full(true) && !places.full(false));
        let entries = places.entries(true);
        assert_eq!(entries.len(), PLACES);
        assert!(entries.contains(&((1, 2), "/Users/e2/c/two.sock".to_owned())));
        let dead: std::collections::HashSet<(u64, u64)> = (10..20).map(|i| (1, i)).collect();
        assert_eq!(places.sweep(&dead), 10);
        assert!(!places.full(true) && places.kept(1, 2), "the live one is kept");
        assert!(!places.say_full(true), "not full, so nothing to say");
        for ino in 20_000..20_010 {
            places.bound(1, ino, "/private/tmp/y.sock", true);
        }
        assert!(places.full(true));
        assert!(places.say_full(true) && !places.say_full(true), "said once");
        assert_eq!(places.sweep(&[(1, 20_000)].into_iter().collect()), 1);
        assert!(!places.say_full(true));
        places.bound(1, 30_000, "/private/tmp/z.sock", true);
        assert!(places.say_full(true), "said again once full again");
    }

    /// A socket whose inode was not read when it was bound is
    /// expected at its place, its folders held, until a socket there is
    /// first reached and settled to its inode, or one is bound there again.
    #[test]
    fn a_socket_whose_inode_was_not_read_is_expected_at_its_place() {
        let mut places = Places::default();
        places.expect("/Users/e2/.gnupg/S.gpg-agent", true);
        assert!(places.holds("/Users/e2/.gnupg") && places.is_empty(), "held by its place, kept by no inode yet");
        assert!(places.known_at(1, 5, "/Users/e2/.gnupg/S.gpg-agent") && !places.known_at(1, 5, "/Users/e2/x"), "known there without settling");
        assert!(places.is_empty(), "known_at settles nothing");
        assert!(!places.recognise(1, 5, "/Users/e2/other.sock"));
        assert!(places.recognise(1, 5, "/Users/E2/.gnupg/./S.gpg-agent"), "reached at its place, however spelt");
        assert!(places.kept(1, 5) && places.holds("/Users/e2/.gnupg"), "now by its inode");
        assert!(places.recognise(1, 5, "/private/tmp/elsewhere"), "and by inode wherever it is reached");
        places.expect("/private/tmp/late.sock", false);
        places.bound(1, 6, "/tmp/late.sock", false);
        assert!(places.kept(1, 6));
        assert!(!places.recognise(1, 7, "/private/tmp/late.sock"), "a socket bound there again ends the expectation");
        assert_eq!(places.removed(1, 6).as_deref(), Some("/tmp/late.sock"));
        assert!(!places.holds("/private/tmp"), "its folders go with it");
    }

    /// A place its socket left, removed or renamed away, is
    /// reserved by folder and name, holding the folders above it, until a
    /// process outside every session binds there again, by inode or with
    /// none read; a session's taking it is refused, the developer's is not.
    #[test]
    fn a_place_its_socket_left_is_reserved_until_bound_again() {
        let mut places = Places::default();
        places.vacate("/Users/e2/.gnupg/S.gpg-agent");
        places.vacate("relative.sock");
        assert!(places.vacated("/Users/E2/.gnupg/./S.gpg-agent") && !places.vacated("/Users/e2/.gnupg/S.other"));
        assert!(!places.vacated("relative.sock"), "a relative path is not reserved");
        assert!(places.holds("/Users/e2/.gnupg") && places.holds("/Users/e2"), "its folders are held");
        assert!(!places.holds("/Users/e2/.gnupg/S.gpg-agent"), "the name itself is no folder");
        places.vacate("/Users/e2/.gnupg/S.gpg-agent");
        places.bound(1, 5, "/Users/e2/.gnupg/S.gpg-agent", true);
        assert!(!places.vacated("/Users/e2/.gnupg/S.gpg-agent"), "bound there again");
        assert!(places.removed(1, 5).is_some() && !places.holds("/Users/e2/.gnupg"), "once, with its folders counted once");
        places.vacate("/private/tmp/x.sock");
        places.expect("/tmp/x.sock", false);
        assert!(!places.vacated("/private/tmp/x.sock"), "bound again with no inode read");
        let me = session("800.2");
        let d = decide_vacated(true, Some(&me));
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some(OTHER_APP_RULE)));
        assert_eq!(decide_vacated(false, Some(&me)), NOT_OURS);
        assert_eq!(decide_vacated(true, None), NOT_OURS, "the developer's own");
        for n in 0..(PLACES as u64 + 1) {
            places.vacate(&format!("/private/tmp/v{n}.sock"));
        }
        assert!(!places.vacated("/private/tmp/v0.sock") && places.vacated(&format!("/private/tmp/v{PLACES}.sock")), "bounded, oldest first");
    }

    /// A server is known by its program, whatever its socket's path.
    #[test]
    fn tmux_and_screen_are_known_by_program() {
        for (path, id) in [
            ("/opt/homebrew/Cellar/tmux/3.5a/bin/tmux", None),
            ("/usr/local/bin/tmux", Some("tmux")),
            ("/opt/homebrew/Cellar/screen/5.0.0/bin/screen-5.0.0", None),
            ("/tmp/renamed", Some("tmux")),
            ("/usr/bin/screen", Some("com.apple.screen")),
        ] {
            assert!(multiplexer_program(path, id), "{path}");
        }
        for (path, id) in [("/bin/sh", Some("com.apple.sh")), ("/usr/bin/ssh", None), ("/x/tmuxinator", None)] {
            assert!(!multiplexer_program(path, id), "{path}");
        }
    }

    /// R-016 beyond multiplexers, as on Linux: OpenSSH's client, Neovim and
    /// Emacs are known by program, a copy of Apple's `ssh` by its signing
    /// identifier; their helpers and clients, and SSH agents, are not.
    #[test]
    fn ssh_neovim_and_emacs_are_known_by_program() {
        for (path, id, want) in [
            ("/opt/homebrew/Cellar/tmux/3.5a/bin/tmux", None, Server::Multiplexer),
            ("/usr/bin/screen", Some("com.apple.screen"), Server::Multiplexer),
            ("/usr/bin/ssh", Some("com.apple.ssh"), Server::SshMaster),
            ("/private/tmp/copy", Some("com.apple.ssh"), Server::SshMaster),
            ("/opt/homebrew/Cellar/openssh/10.2p1/bin/ssh", Some("ssh"), Server::SshMaster),
            ("/opt/homebrew/Cellar/neovim/0.11.0/bin/nvim", Some("nvim"), Server::Neovim),
            ("/Users/e2/nvim-macos-arm64/bin/nvim", None, Server::Neovim),
            ("/opt/homebrew/Cellar/emacs/30.1/bin/emacs-30.1", None, Server::Emacs),
            ("/Applications/Emacs.app/Contents/MacOS/Emacs", None, Server::Emacs),
            ("/Applications/Emacs.app/Contents/MacOS/Emacs-arm64-11", None, Server::Emacs),
            ("/usr/local/bin/emacs", None, Server::Emacs),
        ] {
            assert_eq!(server_program(path, id), Some(want), "{path}");
        }
        for (path, id) in [
            ("/usr/bin/ssh-agent", Some("com.apple.ssh-agent")),
            ("/usr/bin/ssh-add", Some("com.apple.ssh-add")),
            ("/usr/sbin/sshd", Some("com.apple.sshd")),
            ("/usr/libexec/sshd-session", None),
            ("/opt/homebrew/bin/emacsclient", None),
            ("/Applications/Emacs.app/Contents/MacOS/bin/emacsclient", None),
            ("/opt/homebrew/bin/nvim-qt", None),
            ("/bin/sh", Some("com.apple.sh")),
            ("/Users/e2/sshfs", None),
        ] {
            assert_eq!(server_program(path, id), None, "{path}");
        }
    }

    /// The real Neovim and Emacs as Homebrew installed them in the macOS 26
    /// and 27 VMs: Neovim 0.12.6's bottle, ad hoc signed with an identifier
    /// of its build's (`nvim-` and forty hexadecimal digits, a different one
    /// in each VM), known by its program's name; Emacs.app 31.1 from the
    /// `emacs-app` cask, its `Emacs` (`org.gnu.Emacs`), which the cask's
    /// `emacs` links to, and each of its programs for an architecture and a
    /// system (`Emacs-arm64-11`, `Emacs-x86_64-11`, `Emacs-x86_64-10_12`,
    /// team 5BRAQAFB8B), each known whatever its folder; `emacsclient` at
    /// its real paths, a client, is no server. (Its `emacs-nw` is a shell
    /// script, run by its interpreter, so its name binds nothing.) Each
    /// server's program is among those whose signals the self-protection
    /// client is sent.
    #[test]
    fn the_real_neovim_and_emacs_are_known_by_their_programs() {
        let nvim_ids = ["nvim-5555494441c708c7a4c93b4f91ccb16909a4a743", "nvim-55554944dd7e4caa12203768bd88ae0697d12f55"];
        let app = "/Applications/Emacs.app/Contents/MacOS";
        let real = [
            ("/opt/homebrew/Cellar/neovim/0.12.6/bin/nvim".to_owned(), Some(nvim_ids[0]), Server::Neovim),
            ("/opt/homebrew/Cellar/neovim/0.12.6/bin/nvim".to_owned(), Some(nvim_ids[1]), Server::Neovim),
            (format!("{app}/Emacs"), Some("org.gnu.Emacs"), Server::Emacs),
            (format!("{app}/Emacs-arm64-11"), Some("Emacs-arm64-11"), Server::Emacs),
            (format!("{app}/Emacs-x86_64-11"), Some("Emacs-x86_64-11"), Server::Emacs),
            (format!("{app}/Emacs-x86_64-10_12"), Some("Emacs-x86_64-10_12"), Server::Emacs),
        ];
        let (_, prefixes) = server_targets();
        for (path, id, want) in &real {
            assert_eq!(server_program(path, *id), Some(*want), "{path}");
            assert_eq!(server_program(path, None), Some(*want), "{path}: by its name alone");
            assert!(prefixes.iter().any(|p| path.starts_with(p.as_str())), "{path}: its signals are seen");
        }
        // A copy elsewhere of Emacs's programs is known by name or by
        // identifier; Neovim's build identifier alone names no server.
        assert_eq!(server_program("/Users/e2/bin/Emacs-arm64-11", None), Some(Server::Emacs));
        assert_eq!(server_program("/private/tmp/copy", Some("Emacs-arm64-11")), Some(Server::Emacs));
        for id in nvim_ids {
            assert_eq!(server_program("/private/tmp/copy", Some(id)), None, "{id}: an ad hoc identifier of a build alone");
        }
        for path in [format!("{app}/bin-arm64-11/emacsclient"), format!("{app}/bin-x86_64-11/emacsclient"), "/opt/homebrew/bin/emacsclient".to_owned()] {
            assert_eq!(server_program(&path, Some("emacsclient")), None, "{path}");
        }
    }

    /// Each server's name in a record, and its `what` in a block, lead back
    /// to it; a multiplexer's records name none; each is R-016's.
    #[test]
    fn each_server_is_named_and_protected_under_r016() {
        for kind in [Server::SshMaster, Server::Neovim, Server::Emacs] {
            let name = kind.named().expect("named");
            assert_eq!(Server::from_name(name), Some(kind), "{name}");
            assert_eq!(Server::of_what(kind.protected().what), kind);
            assert_eq!(kind.protected().rule, TERMINAL_RULE);
            assert_eq!(kind.protected().credential, Credential::Terminal);
        }
        assert_eq!(Server::Multiplexer.named(), None);
        assert_eq!(Server::Multiplexer.protected().what, TERMINAL.what);
        assert_eq!(Server::of_what("terminal multiplexer"), Server::Multiplexer);
        assert_eq!(Server::of_what("anything else"), Server::Multiplexer);
        assert_eq!(Server::from_name("unsure"), None);
    }

    /// An `ssh` master's socket stays known after the process that bound it
    /// ends, since with `ControlPersist` or `-f` that process forks and its
    /// child listens on; a multiplexer's, an editor's, are forgotten with their
    /// server. Each keeps what it is.
    #[test]
    fn an_ssh_masters_socket_outlives_the_process_that_bound_it() {
        let mut servers = Servers::default();
        servers.bound_as(1, 10, None, (80, 1), Server::SshMaster);
        servers.bound_as(1, 11, Some("2.2"), (81, 1), Server::SshMaster);
        servers.bound_as(1, 12, None, (82, 1), Server::Neovim);
        servers.bound(1, 13, None, (83, 1));
        assert_eq!(servers.kind(1, 10), Some(Server::SshMaster));
        assert_eq!(servers.kind(1, 11), Some(Server::SshMaster));
        assert_eq!(servers.kind(1, 12), Some(Server::Neovim));
        assert_eq!(servers.kind(1, 13), Some(Server::Multiplexer));
        assert_eq!(servers.kind(1, 14), None);
        for p in [(80, 1), (81, 1), (82, 1), (83, 1)] {
            servers.ended(p);
        }
        assert_eq!((servers.maker(1, 10), servers.maker(1, 11)), (Some(None), Some(Some("2.2"))), "kept after the binder's end");
        assert_eq!((servers.maker(1, 12), servers.maker(1, 13)), (None, None), "forgotten with their server");
        // Found listening later, by the master itself: still an ssh
        // master's, kept.
        servers.bound_as(1, 10, None, (90, 1), Server::SshMaster);
        assert_eq!(servers.kind(1, 10), Some(Server::SshMaster));
        assert_eq!(servers.len(), 2);
    }

    /// `ssh` binds its control socket at the `ControlPath` with a dot and
    /// sixteen letters and digits after it, then links it to the
    /// `ControlPath` and removes the first name, so a listing reads that
    /// first name: it leads to the `ControlPath`.
    #[test]
    fn an_ssh_masters_first_name_leads_to_its_control_path() {
        assert_eq!(master_path("/Users/e2/.ssh/cm-host.AbCdEfGh12345678"), Some("/Users/e2/.ssh/cm-host"));
        assert_eq!(master_path("/private/tmp/m/c.zzzzzzzzzzzzzzzz"), Some("/private/tmp/m/c"));
        for p in [
            "/Users/e2/.ssh/cm-host.AbCdEfGh1234567",
            "/Users/e2/.ssh/cm-host.AbCdEfGh123456789",
            "/Users/e2/.ssh/cm-host.AbCdEfGh1234567-",
            "/Users/e2/.ssh/.AbCdEfGh12345678",
            ".AbCdEfGh12345678",
            "/Users/e2/.ssh/cm-host",
        ] {
            assert_eq!(master_path(p), None, "{p}");
        }
    }

    fn master(bound: &str, at: Option<(u64, u64)>, session: Option<&str>) -> Listener {
        Listener { server: Some(Server::SshMaster), ..listener(bound, at, session) }
    }

    /// An `ssh` master is on its `ControlPath` by that path,
    /// whatever stands at the name it bound, which it removed; a
    /// multiplexer's listener is read where it bound.
    #[test]
    fn an_ssh_masters_listener_is_on_its_control_path() {
        let first = "/Users/e2/.ssh/cm.AbCdEfGh12345678";
        let m = master(first, None, None);
        assert!(m.on("/Users/e2/.ssh/cm", (1, 9)), "by its ControlPath, its first name gone");
        assert!(m.on("/Users/e2/.ssh/./cm", (1, 9)));
        assert!(!m.on("/Users/e2/.ssh/other", (1, 9)));
        let tmux = Listener { server: Some(Server::Multiplexer), ..m.clone() };
        assert!(!tmux.on("/Users/e2/.ssh/cm", (1, 9)), "a multiplexer's is read where it bound");
        // A forward's socket, bound where it is, is read there.
        assert!(master("/Users/e2/fwd.sock", None, None).on("/Users/e2/fwd.sock", (1, 9)));
    }

    /// What may be noted of a socket from who listens on it. One outside every
    /// session among them: the developer's. All in one session: that session's,
    /// but never through a master's first name alone, which a session may
    /// imitate, so unsure. Several sessions and none outside: unsure, so that
    /// no session can make an entry outside every session.
    #[test]
    fn who_listens_on_a_socket_says_what_may_be_noted_of_it() {
        let plain = |session: Option<&str>| Listener { server: Some(Server::Neovim), ..listener("/Users/e2/n.sock", Some((1, 5)), session) };
        let cm = "/Users/e2/.ssh/cm.AbCdEfGh12345678";
        assert_eq!(heard_on(&[]), Heard::Nobody);
        assert_eq!(heard_on(&[&plain(None)]), Heard::Server(None));
        assert_eq!(heard_on(&[&plain(Some("2.2"))]), Heard::Server(Some("2.2".into())));
        assert_eq!(heard_on(&[&plain(Some("2.2")), &plain(Some("2.2"))]), Heard::Server(Some("2.2".into())));
        assert_eq!(heard_on(&[&plain(Some("2.2")), &plain(None)]), Heard::Server(None), "the developer's among them");
        assert_eq!(heard_on(&[&plain(Some("2.2")), &plain(Some("3.3"))]), Heard::Unsure, "two sessions, none outside");
        assert_eq!(heard_on(&[&master(cm, Some((1, 5)), Some("2.2"))]), Heard::Unsure, "a session's, through a first name");
        assert_eq!(heard_on(&[&master(cm, Some((1, 5)), None)]), Heard::Server(None), "the developer's master");
        assert_eq!(heard_on(&[&master(cm, Some((1, 5)), None), &master("/Users/e2/.ssh/cm.ZZZZZZZZZZZZZZZZ", Some((1, 5)), Some("9.9"))]), Heard::Server(None));
        // The same in a listing at a multiplexer's path.
        let servers = Servers::default();
        let sock = "/private/tmp/tmux-503/own";
        let two = [listener(sock, Some((1, 50)), Some("2.2")), listener(sock, Some((1, 50)), Some("3.3"))];
        assert_eq!(listening_on(sock, (1, 50), "2.2", Some(&two), &servers), Heard::Unsure);
    }

    /// An unseen socket at a multiplexer's path is unsure
    /// while a listener whose socket could not be read could have moved it
    /// there: a multiplexer's or an `ssh` master's, not an editor's.
    #[test]
    fn only_a_multiplexers_or_a_masters_unread_listener_makes_an_unseen_socket_unsure() {
        let servers = Servers::default();
        let sock = "/private/tmp/tmux-503/own";
        let unread = |kind| [Listener { server: Some(kind), ..listener("/Users/e2/x.sock", None, None) }];
        for (kind, want) in [(Server::Neovim, Heard::Nobody), (Server::Emacs, Heard::Nobody), (Server::SshMaster, Heard::Unsure), (Server::Multiplexer, Heard::Unsure)] {
            assert_eq!(listening_on(sock, (1, 50), "2.2", Some(&unread(kind)), &servers), want, "{kind:?}");
        }
    }

    /// An entry is forgotten when its socket's last name goes,
    /// so the masters the developer starts and ends do not push out its
    /// longer-lived servers.
    #[test]
    fn a_servers_entry_is_forgotten_when_its_socket_is_removed() {
        let mut servers = Servers::default();
        servers.bound(1, 5, None, (40, 1));
        servers.bound_as(1, 6, None, (41, 1), Server::Emacs);
        for i in 0..SERVERS as u32 {
            servers.bound_as(3, u64::from(i), None, (1000 + i, 1), Server::SshMaster);
            servers.removed(3, u64::from(i));
        }
        assert_eq!((servers.maker(1, 5), servers.maker(1, 6)), (Some(None), Some(None)));
        servers.bound_as(1, 7, Some("2.2"), (42, 1), Server::SshMaster);
        servers.removed(1, 7);
        servers.removed(1, 5);
        assert_eq!((servers.maker(1, 7), servers.kind(1, 5)), (None, None));
        assert_eq!(servers.len(), 1);
    }

    /// A session may not signal a server R-016 keeps that it
    /// did not start, but for signal 0; its own it may, and the developer
    /// is not judged. The programs selected for signals are servers.
    #[test]
    fn a_session_may_not_signal_a_server_it_did_not_start() {
        let s = session("800.2");
        let d = decide_signal_server(libc_sigterm(), Some(&s), false);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some(TERMINAL_RULE)));
        assert_eq!(decide_signal_server(9, Some(&s), false).would, Verdict::Deny);
        assert_eq!(decide_signal_server(0, Some(&s), false).would, Verdict::Allow, "only asking");
        assert_eq!(decide_signal_server(libc_sigterm(), Some(&s), true).would, Verdict::Allow, "its own");
        assert_eq!(decide_signal_server(libc_sigterm(), None, false), NOT_OURS, "the developer's");
        let (literals, prefixes) = server_targets();
        for p in ["/usr/bin/ssh", "/usr/bin/screen"] {
            assert!(literals.iter().any(|l| l == p), "{p}");
            assert!(server_program(p, None).is_some(), "{p}");
        }
        for p in ["/opt/homebrew/Cellar/tmux/", "/opt/homebrew/Cellar/neovim/", "/opt/homebrew/Cellar/emacs", "/Applications/Emacs.app/", "/usr/local/Cellar/tmux/"] {
            assert!(prefixes.iter().any(|l| l == p), "{p}");
            assert!(prefixes.iter().any(|l| *l == format!("/System/Volumes/Data{p}")), "{p}");
        }
        for (path, want) in [
            ("/opt/homebrew/Cellar/tmux/3.5a/bin/tmux", Server::Multiplexer),
            ("/opt/homebrew/Cellar/neovim/0.11.0/bin/nvim", Server::Neovim),
            ("/opt/homebrew/Cellar/emacs-plus@30/30.1/Emacs.app/Contents/MacOS/Emacs", Server::Emacs),
        ] {
            assert!(prefixes.iter().any(|p| path.starts_with(p.as_str())), "{path}");
            assert_eq!(server_program(path, None), Some(want), "{path}");
        }
    }

    fn libc_sigterm() -> i32 {
        15
    }

    /// A process outside every session may not reach an `ssh` master a session
    /// made, to which its terminal and its command would go; the developer's
    /// own master, and other servers, are not judged so; a session's reach is
    /// R-016's.
    #[test]
    fn the_developer_may_not_reach_an_ssh_master_a_session_made() {
        let d = decide_master_reach(Some(Some("2.2")), Some(Server::SshMaster), None);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some(TERMINAL_RULE)));
        assert_eq!(decide_master_reach(Some(None), Some(Server::SshMaster), None), NOT_OURS, "the developer's own");
        assert_eq!(decide_master_reach(Some(Some("2.2")), Some(Server::Neovim), None), NOT_OURS, "not a master");
        assert_eq!(decide_master_reach(None, None, None), NOT_OURS, "not known");
        assert_eq!(decide_master_reach(Some(Some("2.2")), Some(Server::SshMaster), Some(&session("3.3"))), NOT_OURS, "R-016's own judgement");
    }

    /// A socket a process outside every session links to another
    /// name is kept at that name, as `ssh` links its control socket to its
    /// `ControlPath` before it removes the first, and a place reserved there
    /// is the socket's again.
    #[test]
    fn a_socket_linked_outside_every_session_is_kept_at_its_new_name() {
        let mut places = Places::default();
        let first = "/Users/e2/.ssh/s/cm.AbCdEfGh12345678";
        places.expect(first, true);
        assert!(places.recognise(1, 9, first));
        places.vacate("/Users/e2/.ssh/s/cm");
        assert_eq!(places.linked(1, 9, "/Users/e2/.ssh/s/cm").as_deref(), Some(first));
        assert!(!places.vacated("/Users/e2/.ssh/s/cm"), "released");
        assert!(places.holds("/Users/e2/.ssh/s"));
        assert_eq!(places.removed(1, 9).as_deref(), Some("/Users/e2/.ssh/s/cm"));
        assert!(!places.holds("/Users/e2/.ssh/s"));
        assert_eq!(places.linked(1, 10, "/x"), None, "not kept");
    }

    fn listener(bound: &str, at: Option<(u64, u64)>, session: Option<&str>) -> Listener {
        Listener {
            bound: bound.into(),
            at,
            session: session.map(str::to_owned),
            server: None,
            process: Some((1, 1)),
            agent: false,
            root: session.map(str::to_owned),
        }
    }

    /// R-016 for a socket whose making was not seen: judged by who listens
    /// on it. Its session's server is let through; the developer's or
    /// another session's is refused; one nobody listens on, left
    /// by a server that has ended, is let through, to fail by itself.
    #[test]
    fn a_socket_whose_making_was_not_seen_is_judged_by_its_listener() {
        let servers = Servers::default();
        let sock = "/private/tmp/tmux-503/own";
        let id = (1, 50);
        let me = "800.2";
        let heard = |l: Option<&[Listener]>| listening_on(sock, id, me, l, &servers);
        let refused = |h: &Heard| decide_heard(h, Some(&session(me))).would == Verdict::Deny;
        // tmux names /tmp; Endpoint Security names /private/tmp.
        let own = [listener("/tmp/tmux-503/own", Some(id), Some(me))];
        assert_eq!(heard(Some(&own)), Heard::Server(Some(me.into())));
        assert!(!refused(&heard(Some(&own))));
        // By the path alone, or by the socket the path leads to.
        assert_eq!(heard(Some(&[listener("/private/tmp/tmux-503/own", None, Some(me))])), Heard::Server(Some(me.into())));
        let dev = [listener("/Users/e2/custom.sock", Some(id), None)];
        assert_eq!(heard(Some(&dev)), Heard::Server(None));
        assert!(refused(&heard(Some(&dev))), "the developer's, before guardd started");
        assert!(refused(&heard(Some(&[listener(sock, Some(id), Some("900.1"))]))), "another session's");
        // Two listeners, in different sessions: refused.
        assert_eq!(heard(Some(&[own[0].clone(), listener(sock, Some(id), None)])), Heard::Server(None));
        // Nobody listens on it: a socket left by a server that ended.
        let elsewhere = [listener("/private/tmp/tmux-503/default", Some((1, 60)), None), listener("/Users/e2/app.sock", None, None)];
        for l in [&[][..], &elsewhere] {
            let h = heard(Some(l));
            assert_eq!(h, Heard::Nobody);
            assert_eq!(decide_heard(&h, Some(&session(me))).rule, None);
        }
        // The scan cut short: refused.
        assert_eq!(heard(None), Heard::Unsure);
        assert!(refused(&Heard::Unsure));
        // The developer's server whose socket is gone from its path, renamed
        // perhaps to this one: unsure, so refused; the session's own is not.
        assert_eq!(heard(Some(&[listener("/private/tmp/tmux-503/default", None, None)])), Heard::Unsure);
        assert_eq!(heard(Some(&[Listener { server: Some(Server::Multiplexer), ..listener("/Users/e2/custom.sock", None, None) }])), Heard::Unsure);
        assert_eq!(heard(Some(&[listener("/private/tmp/tmux-503/x", None, Some(me))])), Heard::Nobody);
        // Its socket replaced there by another session's: unsure too.
        let mut known = Servers::default();
        known.bound(1, 70, Some("900.1"), (90, 1));
        let replaced = [listener("/private/tmp/tmux-503/default", Some((1, 70)), None)];
        assert_eq!(listening_on(sock, id, me, Some(&replaced), &known), Heard::Unsure);
        known.bound(1, 70, None, (70, 1));
        assert_eq!(listening_on(sock, id, me, Some(&replaced), &known), Heard::Nobody, "its own socket, still there");
        // The developer is never refused.
        assert_eq!(decide_heard(&Heard::Unsure, None).would, Verdict::Allow);
    }

    #[test]
    fn a_session_may_not_have_launchd_start_a_job_but_may_read_and_stop() {
        let s = session("800.2");
        for a in [
            &["launchctl", "submit", "-l", "x", "--", "/bin/sh", "-c", "true"][..],
            &["launchctl", "bootstrap", "gui/501", "/tmp/x.plist"],
            &["launchctl", "load", "-w", "/tmp/x.plist"],
            &["launchctl", "enable", "gui/501/x"],
            &["launchctl", "kickstart", "-k", "gui/501/x"],
            &["launchctl", "start", "x"],
            &["launchctl", "asuser", "501", "/bin/sh"],
            &["launchctl", "bsexec", "1", "/bin/sh"],
            &["launchctl", "setenv", "DYLD_INSERT_LIBRARIES", "/tmp/x.dylib"],
            &["/tmp/copy", "submit", "-l", "x", "--", "/bin/true"],
        ] {
            let d = decide_launchctl(&args(a), Some(&s));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(LAUNCHD_RULE)), "{a:?}");
        }
        for a in [
            &["launchctl", "list"][..],
            &["launchctl", "print", "gui/501"],
            &["launchctl", "blame", "gui/501/x"],
            &["launchctl", "bootout", "gui/501/x"],
            &["launchctl", "unload", "/tmp/x.plist"],
            &["launchctl", "version"],
            &["launchctl"],
        ] {
            assert_eq!(decide_launchctl(&args(a), Some(&s)), NOT_OURS, "{a:?}");
        }
        // The developer's own launchctl is untouched.
        assert_eq!(decide_launchctl(&args(&["launchctl", "submit", "-l", "x", "--", "/bin/true"]), None), NOT_OURS);
    }

    #[test]
    fn osascript_and_open_of_a_terminal_from_a_session_are_told() {
        assert_eq!(asker("/usr/bin/osascript", Some("com.apple.osascript"), true), Some(Asker::Osascript));
        assert_eq!(asker("/tmp/x", Some("com.apple.osascript"), true), Some(Asker::Osascript), "a copy");
        assert_eq!(asker("/tmp/x", Some("com.apple.osascript"), false), None, "an ad hoc claim");
        assert_eq!(asker("/usr/bin/open", Some("com.apple.open"), true), Some(Asker::Open));
        assert_eq!(asker("/bin/ls", Some("com.apple.ls"), true), None);
        let s = session("800.2");
        let told = |asker, a: &[&str]| decide_ask(asker, &args(a), true, Some(&s));
        let d = told(Asker::Osascript, &["osascript", "-e", "tell application \"Terminal\" to do script \"x\""]);
        assert_eq!((d.would, d.rule), (Verdict::Log, Some(OTHER_APP_RULE)));
        for a in [
            &["open", "-a", "Terminal", "/tmp/x"][..],
            &["open", "-a", "iTerm"],
            &["open", "-b", "com.apple.Terminal"],
            &["open", "/System/Applications/Utilities/Terminal.app"],
            &["open", "/tmp/run.command"],
            &["open", "-n", "-a", "/Applications/Ghostty.app/"],
        ] {
            assert_eq!(told(Asker::Open, a).would, Verdict::Log, "{a:?}");
        }
        for a in [&["open", "README.md"][..], &["open", "https://example.com"], &["open", "."], &["open", "-R", "x.txt"]] {
            assert_eq!(told(Asker::Open, a), NOT_OURS, "{a:?}");
            // Its arguments not read whole: told, since an application
            // could be among those left out.
            assert_eq!(decide_ask(Asker::Open, &args(a), false, Some(&s)).would, Verdict::Log, "{a:?}");
        }
        assert_eq!(decide_ask(Asker::Osascript, &args(&["osascript", "-e", "x"]), true, None), NOT_OURS, "the developer's own");
        assert_eq!(decide_ask(Asker::Open, &args(&["open", "x"]), false, None), NOT_OURS, "the developer's own");
    }

    /// T1547.015: AppleScript, a job's property list, launchctl and the store's
    /// own file, by the rules that are on in a fresh install. A program that
    /// calls the system's interface itself is not seen.
    #[test]
    fn a_login_item_made_with_the_systems_own_commands_is_refused_or_told() {
        let a = |kind| AgentTag { kind, ..session("800.2") };
        let script = "tell application \"System Events\" to make login item at end with properties {path:\"/Users/e2/Stand.app\", hidden:false}";
        let asked = |kind| decide_run(Run::Ask(Asker::Osascript), &args(&["osascript", "-e", script]), true, Some(&a(kind))).would;
        assert_eq!((asked(AgentKind::ClaudeCode), asked(AgentKind::InstallScript)), (Verdict::Log, Verdict::Deny));
        for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::Remote] {
            for line in [&["launchctl", "bootstrap", "gui/501", "/Users/e2/Library/LaunchAgents/x.plist"][..], &["launchctl", "load", "-w", "/tmp/x.plist"]] {
                assert_eq!(decide_launchctl(&args(line), Some(&a(kind))).would, Verdict::Deny, "{kind:?} {line:?}");
            }
            for file in [
                "/Users/e2/Library/LaunchAgents/x.plist",
                "/Library/LaunchAgents/x.plist",
                "/Users/e2/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm",
                "/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v18.btm",
            ] {
                let d = crate::persist::decide_put_on(Platform::MacOs, file, false, Some(&a(kind)), &crate::Code::UNKNOWN, None);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(crate::persist::RULE)), "{kind:?} {file}");
            }
        }
    }

    /// T1546.016: a package's scripts run as root, outside the session.
    #[test]
    fn a_package_an_agent_has_installed_is_told_and_one_of_a_script_or_from_outside_is_refused() {
        let installer = Some(Run::Ask(Asker::Installer));
        assert_eq!(run_on(Platform::MacOs, "/usr/sbin/installer", None, false), installer);
        assert_eq!(run_on(Platform::MacOs, "/private/tmp/x", Some("com.apple.installer"), true), installer, "a copy");
        assert_eq!(run_on(Platform::MacOs, "/Users/e2/bin/installer", None, false), None);
        assert_eq!(run_on(Platform::Linux, "/usr/sbin/installer", None, false), None);
        let run = |a: &[&str], kind| decide_run(Run::Ask(Asker::Installer), &args(a), true, Some(&AgentTag { kind, ..session("800.2") }));
        for (kind, would) in [
            (AgentKind::ClaudeCode, Verdict::Log),
            (AgentKind::SelfTest, Verdict::Log),
            (AgentKind::InstallScript, Verdict::Deny),
            (AgentKind::BuildScript, Verdict::Deny),
            (AgentKind::CiStep, Verdict::Deny),
            (AgentKind::Remote, Verdict::Deny),
            (AgentKind::Content, Verdict::Deny),
            (AgentKind::Exposed, Verdict::Deny),
        ] {
            for a in [
                &["installer", "-pkg", "/tmp/x.pkg", "-target", "/"][..],
                &["installer", "-verbose", "-package", "x.pkg", "-tgt", "CurrentUserHomeDirectory"],
                // A value spelt like an option that only asks.
                &["installer", "-pkg", "x.pkg", "-target", "/", "-lang", "-pkginfo"],
                &["installer", "-pkg", "-pkginfo", "-target", "/"],
                // The file holds the options, over any given beside it.
                &["installer", "-file", "/tmp/install.plist"],
                &["installer", "-pkginfo", "-query", "RestartAction", "-file", "/tmp/install.plist"],
            ] {
                let d = run(a, kind);
                assert_eq!((d.would, d.rule), (would, Some(OTHER_APP_RULE)), "{kind:?} {a:?}");
            }
            for a in [
                &["installer", "-pkginfo", "-pkg", "x.pkg"][..],
                &["installer", "-dominfo", "-pkg", "x.pkg"],
                &["installer", "-query", "RestartAction", "-pkg", "x.pkg"],
                &["installer", "-query", "-file", "-pkg", "x.pkg"],
                &["installer", "-pkg", "x.pkg", "-target", "/", "-config"],
                &["installer", "-lang", "-pkg"],
                &["installer", "-vers"],
                &["installer"],
            ] {
                assert_eq!(run(a, kind), NOT_OURS, "{kind:?} {a:?}");
            }
        }
        let installs = args(&["installer", "-pkg", "x.pkg", "-target", "/"]);
        assert_eq!(decide_run(Run::Ask(Asker::Installer), &installs, true, None), NOT_OURS, "the developer's own");
        assert!(!refused_late(Run::Ask(Asker::Installer), &installs, true), "with no session known");
        assert_eq!(decide_ask(Asker::Open, &args(&["open", "/Users/e2/Downloads/Tool.PKG"]), true, Some(&session("1.1"))).would, Verdict::Log);
    }

    /// Every open that names an application, by `-a` or `-b` alone or in
    /// a cluster, or opens an application bundle the session may have made,
    /// or a file that runs commands, is told; an ordinary document or URL,
    /// however its options are spelt, is not.
    #[test]
    fn every_open_of_an_application_or_a_file_that_runs_commands_is_told() {
        let s = session("800.2");
        let told = |a: &[&str]| decide_ask(Asker::Open, &args(a), true, Some(&s));
        for a in [
            &["open", "/tmp/x.app"][..],
            &["open", "/Users/e2/work/app/build/Made.APP/"],
            &["open", "-na", "Terminal"],
            &["open", "-gja", "Terminal"],
            &["open", "-nb", "com.apple.Terminal"],
            &["open", "-aTerminal"],
            &["open", "-a", "TextEdit", "x"],
            &["open", "-a"],
            &["open", "/tmp/x.terminal"],
            &["open", "/tmp/x.tool"],
            &["open", "/tmp/x.workflow/"],
            &["open", "/tmp/x.scpt"],
            &["open", "/tmp/x.scptd"],
            &["open", "/tmp/x.applescript"],
            &["open", "-u", "file:///tmp/x.command"],
            &["open", "-s", "--args", "/tmp/x.command"],
            &["open", "--url", "--args", "/tmp/x.app"],
            &["open", "--args", "x", "/tmp/x.terminal"],
        ] {
            let d = told(a);
            assert_eq!((d.would, d.rule), (Verdict::Log, Some(OTHER_APP_RULE)), "{a:?}");
        }
        for a in [
            &["open", "README.md"][..],
            &["open", "-e", "notes.txt"],
            &["open", "-t", "x.json"],
            &["open", "-n", "-g", "report.pdf"],
            &["open", "-W", "--fresh", "x.html"],
            &["open", "https://example.com/apps"],
            &["open", "/tmp/x.applescript.txt"],
            &["open", "--background", "/Users/e2/work/app"],
            &["open"],
        ] {
            assert_eq!(told(a), NOT_OURS, "{a:?}");
        }
        assert_eq!(decide_ask(Asker::Open, &args(&["open", "-na", "Terminal"]), true, None), NOT_OURS, "the developer's own");
    }

    /// An open of an ssh or man page URL, whose handler runs a
    /// command in Terminal, of a Finder location file, or of a Python, Java,
    /// sh or zsh script, is told; files merely named alike, and other URLs,
    /// are not, and the developer's own open is untouched.
    #[test]
    fn an_open_of_a_url_or_document_whose_handler_runs_a_command_is_told() {
        let s = session("800.2");
        let told = |a: &[&str]| decide_ask(Asker::Open, &args(a), true, Some(&s));
        for a in [
            &["open", "ssh://host"][..],
            &["open", "SSH://user@host:22"],
            &["open", "ssh:host"],
            &["open", "-u", "ssh://host"],
            &["open", "x-man-page://ls"],
            &["open", "X-Man-Page://1/ls"],
            &["open", "/tmp/x.fileloc"],
            &["open", "/tmp/Server.inetloc"],
            &["open", "/tmp/run.py"],
            &["open", "/tmp/App.JAR"],
            &["open", "/tmp/run.sh"],
            &["open", "/tmp/run.zsh"],
            &["open", "-g", "/tmp/x.py"],
        ] {
            let d = told(a);
            assert_eq!((d.would, d.rule), (Verdict::Log, Some(OTHER_APP_RULE)), "{a:?}");
        }
        for a in [
            &["open", "https://example.com/ssh://x"][..],
            &["open", "/tmp/ssh:host"],
            &["open", "/tmp/notes.py.txt"],
            &["open", "/tmp/x.fish"],
            &["open", "/tmp/x.html"],
            &["open", "mailto:x@example.com"],
            &["open", "/tmp/run"],
        ] {
            assert_eq!(told(a), NOT_OURS, "{a:?}");
        }
        assert_eq!(decide_ask(Asker::Open, &args(&["open", "ssh://host"]), true, None), NOT_OURS, "the developer's own");
    }

    /// T1021.005 and T1071.002: `open` hands a screen-sharing URL or location
    /// file to Screen Sharing and a file server's to Finder, which connect
    /// outside the session, so each is told here, however the option before it
    /// is written; a web page, a mail draft and a folder are not.
    #[test]
    fn an_open_of_a_url_that_connects_to_another_machine_is_told() {
        let s = session("800.2");
        for (kind, opened) in [
            (
                Opens::Screen,
                &[
                    &["open", "vnc://192.168.1.20"][..],
                    &["open", "VNC://dev@host:5901"],
                    &["open", "-g", "vnc://host"],
                    &["open", "-u", "vnc://host"],
                    &["open", "-uvnc://lab"],
                    &["open", "-guVNC://lab"],
                    &["open", "--url=vnc://lab"],
                    &["open", "/tmp/Desk.vncloc"],
                    &["open", "-g", "/tmp/Desk.VNCLOC"],
                ][..],
            ),
            (
                Opens::Files,
                &[
                    &["open", "smb://host/share"],
                    &["open", "-usmb://host/share"],
                    &["open", "--url=smb://host/share"],
                    &["open", "cifs://host/share"],
                    &["open", "-ucifs://host/share"],
                    &["open", "afp://host/share"],
                    &["open", "-uafp://host/share"],
                    &["open", "nfs://host/share"],
                    &["open", "-unfs://host/share"],
                    &["open", "ftp://host/file"],
                    &["open", "-uftp://host/file"],
                    &["open", "ftps://host/file"],
                    &["open", "-uftps://host/file"],
                ],
            ),
            // Whatever else it opens, it can run commands.
            (
                Opens::Runs,
                &[
                    &["open", "-ussh://host"],
                    &["open", "--url=ssh://host"],
                    &["open", "-ux-man-page://ls"],
                    &["open", "vnc://host", "/tmp/x.command"],
                    &["open", "-a", "Terminal", "vnc://host"],
                    &["open", "-navnc://host"],
                    // `-a` with a name joined to it.
                    &["open", "-afp:Name"],
                    // Either may hold any URL.
                    &["open", "/tmp/Share.afploc"],
                    &["open", "/tmp/Site.ftploc"],
                    &["open", "smb://host/share/x.app"],
                ],
            ),
        ] {
            for a in opened {
                assert_eq!(opens(a), Some(kind), "{a:?}");
                let d = decide_ask(Asker::Open, &args(a), true, Some(&s));
                assert_eq!((d.would, d.rule), (Verdict::Log, Some(OTHER_APP_RULE)), "{a:?}");
                assert_eq!(d.reason.contains("run commands"), kind == Opens::Runs, "{a:?}");
                assert_eq!(decide_ask(Asker::Open, &args(a), true, None), NOT_OURS, "the developer's own: {a:?}");
            }
        }
        for a in [
            &["open", "https://example.com/vnc://x"][..],
            &["open", "https://example.com/?next=vnc://x"],
            &["open", "-uhttps://test.org/?next=vnc://x"],
            &["open", "http://localhost:3000"],
            &["open", "mailto:x@example.com"],
            &["open", "vnc"],
            &["open", "./smb"],
            &["open", "x.vncloc.txt"],
            &["open", "-usftp://host"],
            &["open", "."],
        ] {
            assert_eq!(decide_ask(Asker::Open, &args(a), true, Some(&s)), NOT_OURS, "{a:?}");
        }
    }

    /// A session of code from outside is told of an open that only connects to
    /// another machine, as any session is, and refused one that can run
    /// commands outside it, a URL beside it or not.
    #[test]
    fn code_from_outside_is_told_of_a_url_that_connects_and_refused_what_runs_commands() {
        for kind in [AgentKind::Remote, AgentKind::Exposed, AgentKind::Content] {
            let tag = AgentTag { kind, ..session("800.2") };
            assert!(tag.profile().asking_refused, "{kind:?}");
            let would = |a: &[&str], whole| {
                let d = decide_run(Run::Ask(Asker::Open), &args(a), whole, Some(&tag));
                assert!(d == NOT_OURS || d.rule == Some(OTHER_APP_RULE), "{a:?}");
                d.would
            };
            for a in [&["open", "vnc://host"][..], &["open", "-uvnc://host"], &["open", "/tmp/Desk.vncloc"], &["open", "smb://host/share"], &["open", "ftps://host/x"]] {
                assert_eq!(would(a, true), Verdict::Log, "{kind:?} {a:?}");
                assert_eq!(would(a, false), Verdict::Deny, "{kind:?}, not read whole: {a:?}");
            }
            for a in [&["open", "ssh://host"][..], &["open", "-ussh://host"], &["open", "x-man-page://ls"], &["open", "-a", "Terminal"], &["open", "vnc://host", "/tmp/x.command"], &["open", "/tmp/x.sh"]] {
                assert_eq!(would(a, true), Verdict::Deny, "{kind:?} {a:?}");
            }
            assert_eq!(would(&["open", "https://example.com"], true), Verdict::Allow, "{kind:?}");
        }
    }

    /// Crontab, at and batch are known by their Apple signatures wherever
    /// they lie, and by their paths; atq and atrm are the at program too.
    #[test]
    fn crontab_and_at_are_known_by_signature_or_path() {
        assert_eq!(scheduler("/usr/bin/crontab", Some("com.apple.crontab"), true), Some(Scheduler::Crontab));
        assert_eq!(scheduler("/tmp/c", Some("com.apple.crontab"), true), Some(Scheduler::Crontab), "a copy");
        assert_eq!(scheduler("/tmp/c", Some("com.apple.crontab"), false), None, "an ad hoc claim");
        for (path, id) in [
            ("/usr/bin/at", "com.apple.atrm"),
            ("/usr/bin/atq", "com.apple.atrm"),
            ("/usr/bin/atrm", "com.apple.atrm"),
            ("/usr/bin/batch", "com.apple.batch"),
        ] {
            assert_eq!(scheduler(path, Some(id), true), Some(Scheduler::At), "{path}");
            assert_eq!(scheduler(path, None, false), Some(Scheduler::At), "{path} by path");
            assert_eq!(scheduler("/Users/e2/later", Some(id), true), Some(Scheduler::At), "a copy of {path}");
        }
        assert_eq!(scheduler("/usr/sbin/cron", Some("com.apple.cron"), true), None);
        assert_eq!(run("/usr/bin/crontab", None, false), Some(Run::Schedule(Scheduler::Crontab)));
        assert_eq!(run("/usr/bin/dscl", None, false), Some(Run::Dscl));
        assert_eq!(run("/usr/bin/sudo", None, false), Some(Run::Sudo));
        assert_eq!(run("/tmp/s", Some("com.apple.sudo"), true), Some(Run::Sudo));
        assert_eq!(run("/usr/bin/security", None, false), Some(Run::Security));
        assert_eq!(run("/tmp/k", Some("com.apple.security"), true), Some(Run::Security));
        assert_eq!((Run::Sudo.name(&[]), Run::Security.name(&[])), ("sudo", "security"));
        assert_eq!(run("/usr/bin/open", None, false), Some(Run::Ask(Asker::Open)));
        assert_eq!(run("/bin/ls", Some("com.apple.ls"), true), None);
    }

    /// A session may not install, edit or remove a crontab, nor
    /// run at or batch; crontab's and at's listings, and atq and atrm, are
    /// allowed; the developer's own are untouched.
    #[test]
    fn a_session_may_not_schedule_a_job_with_cron_or_at() {
        for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript] {
            let s = AgentTag { kind, ..session("800.2") };
            for (scheduler, a) in [
                (Scheduler::Crontab, &["crontab", "/tmp/table"][..]),
                (Scheduler::Crontab, &["crontab", "-"]),
                (Scheduler::Crontab, &["crontab", "-e"]),
                (Scheduler::Crontab, &["crontab", "-r"]),
                (Scheduler::Crontab, &["crontab", "-u", "e2", "/tmp/table"]),
                (Scheduler::Crontab, &["crontab", "-l", "/tmp/table"]),
                (Scheduler::Crontab, &["crontab", "-lr"]),
                (Scheduler::Crontab, &["crontab", "-u"]),
                (Scheduler::Crontab, &["crontab"]),
                (Scheduler::At, &["at", "now", "+", "1", "minute"]),
                (Scheduler::At, &["/usr/bin/at", "-f", "/tmp/job", "noon"]),
                (Scheduler::At, &["batch"]),
                (Scheduler::At, &["/tmp/later"]),
                (Scheduler::At, &[]),
            ] {
                let d = decide_schedule(scheduler, &args(a), true, Some(&s));
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(LAUNCHD_RULE)), "{kind:?} {a:?}");
                assert_eq!(decide_schedule(scheduler, &args(a), true, None), NOT_OURS, "the developer's own: {a:?}");
            }
            for (scheduler, a) in [
                (Scheduler::Crontab, &["crontab", "-l"][..]),
                (Scheduler::Crontab, &["/usr/bin/crontab", "-u", "e2", "-l"]),
                (Scheduler::Crontab, &["crontab", "-ue2", "-l"]),
                (Scheduler::At, &["at", "-l"]),
                (Scheduler::At, &["atq"]),
                (Scheduler::At, &["/usr/bin/atrm", "3"]),
            ] {
                assert_eq!(decide_schedule(scheduler, &args(a), true, Some(&s)), NOT_OURS, "{kind:?} {a:?}");
                // Not read whole, any of them could hide another argument.
                assert_eq!(decide_schedule(scheduler, &args(a), false, Some(&s)).would, Verdict::Deny, "{kind:?} {a:?}");
            }
        }
    }

    /// `at`'s `-l` lists jobs, as `crontab -l` lists a table, so it is
    /// allowed, with a queue or job numbers; any other at form is refused,
    /// a time before `-l` among them, where getopt would stop and schedule.
    #[test]
    fn a_session_may_list_at_jobs_but_no_other_at_form() {
        let s = session("800.2");
        for a in [
            &["at", "-l"][..],
            &["/usr/bin/at", "-l", "3", "41"],
            &["at", "-l", "-q", "b"],
            &["at", "-qb", "-l"],
            &["at", "-l", "-l"],
            &["/tmp/later", "-l"],
        ] {
            assert_eq!(decide_schedule(Scheduler::At, &args(a), true, Some(&s)), NOT_OURS, "{a:?}");
            let d = decide_schedule(Scheduler::At, &args(a), false, Some(&s));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(LAUNCHD_RULE)), "{a:?}: not read whole");
            assert_eq!(decide_schedule(Scheduler::At, &args(a), false, None), NOT_OURS, "the developer's own: {a:?}");
        }
        for a in [
            &["at", "noon", "-l"][..],
            &["at", "3", "-l"],
            &["at", "-l", "noon"],
            &["at", "-l", "-f", "/tmp/job"],
            &["at", "-f", "/tmp/job", "-l"],
            &["at", "-l", "-m"],
            &["at", "-l", "--", "3"],
            &["at", "-l", ""],
            &["at", "-q", "-l"],
            &["at", "-q", "b"],
            &["at", "-c", "3"],
            &["at", "-r", "3"],
            &["at", "-t", "202701010000", "-l"],
            &["batch", "-l"],
            &["/usr/bin/batch", "-l"],
        ] {
            let d = decide_schedule(Scheduler::At, &args(a), true, Some(&s));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(LAUNCHD_RULE)), "{a:?}");
        }
    }

    /// A run is judged by its program: R-021 refuses a script's osascript
    /// and any session's password check, R-018 tells an agent's osascript,
    /// R-017 refuses scheduling. Only open is never refused, late or not;
    /// osascript, whose refusal turns on the session, is always refused late.
    #[test]
    fn each_run_is_judged_by_its_rule() {
        let agent = session("800.2");
        let script = AgentTag { kind: AgentKind::BuildScript, ..session("800.2") };
        let osa = args(&["osascript", "-e", "display dialog \"x\""]);
        let d = decide_run(Run::Ask(Asker::Osascript), &osa, true, Some(&script));
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some(crate::prompt::RULE)));
        let d = decide_run(Run::Ask(Asker::Osascript), &osa, true, Some(&agent));
        assert_eq!((d.would, d.rule), (Verdict::Log, Some(OTHER_APP_RULE)));
        let d = decide_run(Run::Ask(Asker::Open), &args(&["open", "-na", "Terminal"]), true, Some(&script));
        assert_eq!((d.would, d.rule), (Verdict::Log, Some(OTHER_APP_RULE)), "a script's open is told, as an agent's");
        let d = decide_run(Run::Dscl, &args(&["dscl", ".", "-authonly", "e2"]), true, Some(&agent));
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some(crate::prompt::RULE)));
        let d = decide_run(Run::Schedule(Scheduler::Crontab), &args(&["crontab", "/tmp/t"]), true, Some(&agent));
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some(LAUNCHD_RULE)));
        for r in [Run::Ask(Asker::Osascript), Run::Ask(Asker::Open), Run::Schedule(Scheduler::At), Run::Dscl] {
            assert_eq!(decide_run(r, &osa, false, None), NOT_OURS, "{r:?}: the developer's own");
        }
        assert!(refused_late(Run::Ask(Asker::Osascript), &osa, true));
        assert!(!refused_late(Run::Ask(Asker::Open), &args(&["open", "-na", "Terminal"]), false));
    }

    /// An agent's osascript that draws a window hiding what is typed, or
    /// asking for administrator privileges, is refused under R-021 where
    /// every other one is told under R-018; code from outside, refused every
    /// ask under R-018 first, keeps that rule; the developer's is not ours.
    /// The late path refuses osascript whatever it says, as it did.
    #[test]
    fn an_agents_prompt_is_refused_where_its_other_osascript_is_told() {
        let agent = session("800.2");
        let hidden = args(&["osascript", "-e", "display dialog \"x\" default answer \"\" with hidden answer"]);
        let admin = args(&["osascript", "-e", "do shell script \"id\" with administrator privileges"]);
        let plain = args(&["osascript", "-e", "display dialog \"x\" default answer \"\""]);
        for a in [&hidden, &admin] {
            let d = decide_run(Run::Ask(Asker::Osascript), a, true, Some(&agent));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(crate::prompt::RULE)), "{a:?}");
            assert!(refused_late(Run::Ask(Asker::Osascript), a, true));
            assert_eq!(decide_run(Run::Ask(Asker::Osascript), a, true, None), NOT_OURS, "{a:?}: the developer's own");
            assert_eq!(decide_run(Run::Ask(Asker::Osascript), a, false, None), NOT_OURS, "{a:?}: the developer's own, cut");
            let d = decide_run(Run::Ask(Asker::Osascript), a, false, Some(&agent));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(crate::prompt::RULE)), "{a:?}: what was read shows it, though cut");
            let remote = AgentTag { kind: AgentKind::Remote, ..session("900.2") };
            let d = decide_run(Run::Ask(Asker::Osascript), a, true, Some(&remote));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(OTHER_APP_RULE)), "{a:?}: R-018 first for code from outside");
        }
        let d = decide_run(Run::Ask(Asker::Osascript), &plain, true, Some(&agent));
        assert_eq!((d.would, d.rule), (Verdict::Log, Some(OTHER_APP_RULE)), "a plain dialog stays told");
        let d = decide_run(Run::Ask(Asker::Osascript), &args(&["osascript", "/tmp/prompt.scpt"]), true, Some(&agent));
        assert_eq!((d.would, d.rule), (Verdict::Log, Some(OTHER_APP_RULE)), "a script in a file stays told");
        let d = decide_run(Run::Ask(Asker::Osascript), &args(&["osascript", "-e", "x"]), false, Some(&agent));
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some(crate::prompt::RULE)), "an osascript with arguments cut is refused to a session");
        assert_eq!(decide_run(Run::Ask(Asker::Osascript), &args(&["osascript", "-e", "x"]), false, None), NOT_OURS, "the developer's own, cut");
    }

    /// In a remote, content or exposed session, asking another application to
    /// act is refused under R-018, not told: osascript, and an open of an
    /// application, of a file that runs commands or of a URL whose handler runs
    /// one. An ordinary document is still nobody's business, and every other
    /// session's ask is told.
    #[test]
    fn the_foothold_kinds_are_refused_what_any_other_session_is_told() {
        let osa = args(&["osascript", "-e", "tell application \"Terminal\" to activate"]);
        let asks = [
            (Asker::Osascript, osa.clone()),
            (Asker::Open, args(&["open", "-a", "Terminal", "/tmp/x"])),
            (Asker::Open, args(&["open", "/tmp/run.command"])),
            (Asker::Open, args(&["open", "ssh://localhost"])),
        ];
        for kind in [AgentKind::Remote, AgentKind::Content, AgentKind::Exposed] {
            let s = AgentTag { kind, ..session("900.2") };
            for (asker, a) in &asks {
                let d = decide_run(Run::Ask(*asker), a, true, Some(&s));
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(OTHER_APP_RULE)), "{kind:?} {a:?}");
            }
            let d = decide_run(Run::Ask(Asker::Open), &args(&["open", "/tmp/notes.txt"]), true, Some(&s));
            assert_eq!(d, NOT_OURS, "{kind:?}: a document");
            let d = decide_run(Run::Ask(Asker::Open), &args(&["open", "/tmp/notes.txt"]), false, Some(&s));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(OTHER_APP_RULE)), "{kind:?}: arguments not read whole");
            // A script started inside one, by a marker the session set, is
            // refused the same, so it cannot ask on the session's behalf.
            let script = AgentTag { kind: AgentKind::InstallScript, outer: Some(model::Outer { kind, session: "900.2".into(), outside: None }), ..session("901.2") };
            let d = decide_run(Run::Ask(Asker::Open), &args(&["open", "-a", "Terminal"]), true, Some(&script));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(OTHER_APP_RULE)), "a script inside {kind:?}");
        }
        for kind in [AgentKind::ClaudeCode, AgentKind::SelfTest] {
            let s = AgentTag { kind, ..session("900.2") };
            for (asker, a) in &asks {
                assert_eq!(decide_run(Run::Ask(*asker), a, true, Some(&s)).would, Verdict::Log, "{kind:?} {a:?}");
            }
        }
        // A script two deep, inside an agent's session inside a remote login,
        // is refused the same, by the chain its outer session names; inside an
        // agent's at the console it is judged as a script's alone is, as
        // before.
        for script in [AgentKind::InstallScript, AgentKind::BuildScript] {
            let deep = |outside| AgentTag { kind: script, outer: Some(model::Outer { kind: AgentKind::ClaudeCode, session: "900.2".into(), outside }), ..session("902.2") };
            let alone = AgentTag { kind: script, ..session("903.2") };
            for (asker, a) in &asks {
                let d = decide_run(Run::Ask(*asker), a, true, Some(&deep(Some(AgentKind::Remote))));
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(OTHER_APP_RULE)), "{script:?} two deep in a login, {a:?}");
                let d = decide_run(Run::Ask(*asker), a, true, Some(&deep(None)));
                assert_eq!(d, decide_run(Run::Ask(*asker), a, true, Some(&alone)), "{script:?} in an agent's at the console, {a:?}");
                assert_ne!((d.would, d.rule), (Verdict::Deny, Some(OTHER_APP_RULE)), "{script:?} in an agent's at the console, {a:?}");
            }
        }
    }

    /// A run held past its deadline is refused, whoever runs it, in exactly the
    /// forms a session's run is refused in, by the same judgement of its
    /// arguments, and where they were not read whole; ordinary sudo, security's
    /// finding of a password, and the listings of crontab and at pass.
    #[test]
    fn a_held_run_is_refused_only_in_the_forms_a_sessions_would_be() {
        let agent = session("800.2");
        for (r, a, refused) in [
            (Run::Sudo, &["sudo", "-u", "x", "-H", "sh", "-c", "true"][..], false),
            (Run::Sudo, &["sudo", "pkill", "-TERM", "-x", "guardd"], false),
            (Run::Sudo, &["sudo", "-S", "-v"], true),
            (Run::Sudo, &["sudo", "--askpass", "true"], true),
            (Run::Security, &["security", "find-generic-password", "-s", "x", "-w"], false),
            (Run::Security, &["security", "dump-keychain"], false),
            (Run::Security, &["security", "dump-keychain", "-d"], true),
            (Run::Security, &["security", "export", "-k", "login.keychain"], true),
            (Run::Security, &["security", "unlock-keychain", "-p", "x"], true),
            (Run::Schedule(Scheduler::Crontab), &["crontab", "-l"], false),
            (Run::Schedule(Scheduler::Crontab), &["crontab", "/tmp/table"], true),
            (Run::Schedule(Scheduler::At), &["at", "-l"], false),
            (Run::Schedule(Scheduler::At), &["atq"], false),
            (Run::Schedule(Scheduler::At), &["batch"], true),
            (Run::Dscl, &["dscl", ".", "-read", "/Users/e2"], false),
            (Run::Dscl, &["dscl", ".", "-authonly", "e2", "x"], true),
            (Run::Dscl, &["dscl", "."], true),
        ] {
            assert_eq!(refused_late(r, &args(a), true), refused, "{a:?}");
            for whole in [true, false] {
                let session = decide_run(r, &args(a), whole, Some(&agent)).would == Verdict::Deny;
                assert_eq!(refused_late(r, &args(a), whole), session, "{a:?}, whole {whole}");
            }
        }
    }

    /// Each run is named by what it is, whatever its file is called;
    /// the at program by the name it ran under.
    #[test]
    fn each_run_is_named_by_what_it_is() {
        let named = |path: &str, id: &str, a: &[&str]| run(path, Some(id), true).map(|r| r.name(&args(a)));
        assert_eq!(named("/tmp/renamed", "com.apple.open", &["x"]), Some("open"));
        assert_eq!(named("/tmp/renamed", "com.apple.osascript", &["x"]), Some("osascript"));
        assert_eq!(named("/tmp/renamed", "com.apple.crontab", &["x"]), Some("crontab"));
        assert_eq!(named("/usr/bin/at", "com.apple.atrm", &["/usr/bin/batch"]), Some("batch"));
        assert_eq!(named("/usr/bin/batch", "com.apple.batch", &["at", "noon"]), Some("at"));
        assert_eq!(named("/tmp/renamed", "com.apple.dscl", &[]), Some("dscl"));
    }

    /// On Linux the multiplexers' folders are known by name as on macOS,
    /// with `~/.screen` in each home; crontab, at, osascript and open are
    /// known on macOS alone, and `/tmp` is not read as `/private/tmp`.
    #[test]
    fn linux_multiplexers_and_none_of_macos_programs() {
        for (path, want) in [
            ("/tmp/tmux-1000/default", "tmux"),
            ("/home/dev/.screen/1234.pts-0.host", "screen"),
            ("/root/.screen/1.x", "screen"),
        ] {
            assert_eq!(multiplexer_on(Platform::Linux, path), Some(want), "{path}");
        }
        for path in ["/Users/e2/.screen/1.x", "/home/dev/.screenrc"] {
            assert_eq!(multiplexer_on(Platform::Linux, path), None, "{path}");
        }
        assert_eq!(multiplexer_on(Platform::MacOs, "/home/dev/.screen/1.x"), None);
        for (path, id) in [
            ("/usr/bin/crontab", "com.apple.crontab"),
            ("/usr/bin/at", "com.apple.atrm"),
            ("/usr/bin/osascript", "com.apple.osascript"),
            ("/usr/bin/open", "com.apple.open"),
        ] {
            assert_eq!(scheduler_on(Platform::Linux, path, Some(id), true), None, "{path}");
            assert_eq!(asker_on(Platform::Linux, path, Some(id), true), None, "{path}");
            assert_eq!(run_on(Platform::Linux, path, Some(id), true), None, "{path}");
            assert!(run_on(Platform::MacOs, path, Some(id), true).is_some(), "{path}");
        }
        assert_eq!(place(Platform::MacOs, "/tmp/x"), place(Platform::MacOs, "/private/tmp/x"));
        assert_ne!(place(Platform::Linux, "/tmp/x"), place(Platform::Linux, "/private/tmp/x"));
    }
}
