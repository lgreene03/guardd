//! The network layer's policy (R-023), as pure functions: which profile
//! each kind of session is held by, and its nesting; the lists a profile
//! reaches untold; what each class of destination is given; and the
//! rule's words. Guard's BPF programs on
//! Linux judge by a table the daemon writes from these (`linux-client`'s
//! `outside::net`), one entry for each profile index, so that a switch
//! changed rewrites the table and no session's entry. On macOS, where a
//! flow carries its destination's name or address straight from the
//! kernel and no table judges it, `guard-filter` and `guardd` call
//! [`classify_mac`] to class it and [`judge`] to decide it, with no table
//! of their own.

use model::{AgentKind, AgentTag};
use std::net::IpAddr;

use crate::{Credential, Protected, Tier};

/// The rule every refusal and told case of the layer is recorded under.
pub const RULE: &str = model::NETWORK_RULE;

/// A session's connection or send to a destination its lists do not
/// cover, or to a listener of this machine outside its session, as a
/// protected thing: no file exception or pause ever uncovers it, as for
/// R-016, R-017 and R-018. On macOS an agent session alone
/// may be given a host exception or the pause of its own ([`guarded`]).
pub const NETWORK: Protected = Protected {
    rule: RULE,
    what: "network connection",
    credential: Credential::Network,
    tier: Tier::Zero,
};

/// What a session's own kind is, to the network layer: a session's kind,
/// and for a build script whether Cargo's or a Python package's, which
/// reach different registries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetKind {
    /// A coding agent whose vendor's hosts are gathered: Claude Code's.
    ClaudeCode,
    /// A coding agent whose vendor's hosts are not gathered: Cursor's
    /// agent and Aider. The registries alone untold.
    OtherAgent,
    /// `guard self-test`'s probe, held as an agent's.
    Probe,
    /// An install script of npm's, pnpm's, Yarn's, Bun's or Deno's.
    InstallScript,
    /// A Python package's build.
    PythonBuild,
    /// A Cargo build script, or a Ruby gem's build.
    CargoBuild,
    Content,
    Exposed,
    Remote,
    /// A CI job's step: its own commands are in no cgroup, so the
    /// programs never see one; held as a package's code is, as its
    /// profile is a package's.
    CiStep,
    /// Codex CLI: OpenAI's list as well as the registries.
    Codex,
    /// Gemini CLI: Google's list as well as the registries.
    GeminiCli,
    /// Copilot CLI: the registries alone, as an agent whose vendor's hosts
    /// are not gathered. It has its own kind and number so that a list of
    /// its own can be given without renumbering a session's index.
    CopilotCli,
    /// OpenCode: its own gateway's list as well as the registries.
    OpenCode,
}

/// Every kind, in the order of its number in a profile index. A kind is
/// appended, never inserted: an index is kept across a restart of the
/// daemon, and four bits number at most fifteen kinds, 0 being none.
pub const KINDS: [NetKind; 14] = [
    NetKind::ClaudeCode,
    NetKind::OtherAgent,
    NetKind::Probe,
    NetKind::InstallScript,
    NetKind::PythonBuild,
    NetKind::CargoBuild,
    NetKind::Content,
    NetKind::Exposed,
    NetKind::Remote,
    NetKind::CiStep,
    NetKind::Codex,
    NetKind::GeminiCli,
    NetKind::CopilotCli,
    NetKind::OpenCode,
];

/// Whether a build script's root runs Cargo's build program, by the file
/// name it runs, as lineage's root rule for Cargo knows it
/// (`build-script-*`, or `build_script_*` in Cargo's newer layout); any
/// other build script's root is a Python package's build.
pub fn is_cargo_build(file_name: &str) -> bool {
    file_name.starts_with("build-script-") || file_name.starts_with("build_script_")
}

/// A session's kind to the network layer, by its own kind and, for a build
/// script, the rule lineage made it by at its root's exec: a Python
/// package's build where that was Python's rule, `python_build`, never
/// what its root runs later, and any other, a Ruby gem's among them, as
/// Cargo's, the stricter, refused every name.
pub fn kind_of(kind: AgentKind, python_build: bool) -> NetKind {
    match kind {
        AgentKind::ClaudeCode => NetKind::ClaudeCode,
        AgentKind::Codex => NetKind::Codex,
        AgentKind::GeminiCli => NetKind::GeminiCli,
        AgentKind::CopilotCli => NetKind::CopilotCli,
        AgentKind::OpenCode => NetKind::OpenCode,
        AgentKind::CursorAgent | AgentKind::Aider | AgentKind::KiroCli | AgentKind::Cline | AgentKind::OpenClaw => NetKind::OtherAgent,
        AgentKind::SelfTest => NetKind::Probe,
        AgentKind::InstallScript => NetKind::InstallScript,
        AgentKind::BuildScript if python_build => NetKind::PythonBuild,
        AgentKind::BuildScript => NetKind::CargoBuild,
        AgentKind::Content => NetKind::Content,
        AgentKind::Exposed => NetKind::Exposed,
        AgentKind::Remote => NetKind::Remote,
        AgentKind::CiStep => NetKind::CiStep,
    }
}

/// A list of hosts a profile may reach untold, each a bit of [`Lists`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum List {
    /// Anthropic's API and sign-in hosts, Claude Code's provider.
    Anthropic = 0,
    /// npm's registry, which every JavaScript package manager's install
    /// script is given.
    Npm = 1,
    /// The Python Package Index and the host that serves its files.
    Pypi = 2,
    /// Cargo's registry.
    Crates = 3,
    /// OpenAI's API, which Codex CLI calls with an API key: the host every
    /// example in OpenAI's own API reference uses
    /// (https://developers.openai.com/api/reference/overview). The hosts of
    /// a ChatGPT sign-in are left out: `auth.openai.com` is named by
    /// OpenAI's Codex documents for the app's sign-in and `chatgpt.com`
    /// as the web app, neither as an endpoint of the CLI (unverified).
    OpenAi = 4,
    /// Google's Gemini API, one of Gemini CLI's two ways to sign in, named
    /// in Google's own documentation (https://aistudio.google.com/docs) and
    /// in Gemini CLI's own `docs/get-started/authentication.mdx`, "Use
    /// Gemini API key", which names no endpoint. The other way, a Google
    /// account, reaches hosts Gemini CLI's documents do not name:
    /// `cloudcode-pa.googleapis.com` and `oauth2.googleapis.com` are named
    /// in Google's network access pages for Gemini Code Assist and
    /// Antigravity (unverified for Gemini CLI), so they are left out.
    Google = 5,
    /// Copilot CLI's list, which ships no host and which no profile holds.
    /// Its sign-in and account hosts, `github.com` and `api.github.com`
    /// (https://docs.github.com/en/copilot/reference/copilot-allowlist-reference),
    /// are also where anyone may put data, so they stay told to every
    /// session. Its model API is published only as the wildcard domain
    /// `*.githubcopilot.com`, which a list cannot match; `copilot-proxy.
    /// githubusercontent.com` is named for Copilot as a whole, not for the
    /// CLI (unverified). A host the developer adds by name is matched.
    GitHub = 6,
    /// OpenCode's own models gateway, reached once a session signs in to
    /// OpenCode Console; every endpoint it documents is under this one
    /// host (https://opencode.ai/docs/zen/ and
    /// https://opencode.ai/docs/console/models). A provider the developer
    /// configures instead is outside this list.
    OpenCode = 7,
}

/// Every list, by its bit.
pub const LISTS: [List; 8] = [List::Anthropic, List::Npm, List::Pypi, List::Crates, List::OpenAi, List::Google, List::GitHub, List::OpenCode];

/// The most lists the programs read, a bit each.
pub const LISTS_MAX: usize = 8;

impl List {
    pub fn name(self) -> &'static str {
        match self {
            List::Anthropic => "anthropic",
            List::Npm => "npm",
            List::Pypi => "pypi",
            List::Crates => "crates",
            List::OpenAi => "openai",
            List::Google => "google",
            List::GitHub => "github",
            List::OpenCode => "opencode",
        }
    }

    pub fn from_name(n: &str) -> Option<List> {
        LISTS.into_iter().find(|l| l.name() == n)
    }

    /// The hosts Guard ships for the list, each from its vendor's own
    /// documents, measured on the host. Others the developer adds by
    /// name in Guard's configuration.
    pub fn hosts(self) -> &'static [&'static str] {
        match self {
            List::Anthropic => &["api.anthropic.com", "claude.ai", "platform.claude.com"],
            List::Npm => &["registry.npmjs.org"],
            List::Pypi => &["pypi.org", "files.pythonhosted.org"],
            List::Crates => &["index.crates.io", "static.crates.io"],
            List::OpenAi => &["api.openai.com"],
            List::Google => &["generativelanguage.googleapis.com"],
            List::GitHub => &[],
            List::OpenCode => &["opencode.ai"],
        }
    }

    /// The address ranges the list names as well, where its vendor
    /// publishes its own: Anthropic's for its API (source 24).
    pub fn ranges(self) -> &'static [(&'static str, u8)] {
        match self {
            List::Anthropic => &[("160.79.104.0", 23), ("153.61.224.0", 22), ("2607:6bc0::", 48)],
            List::Npm | List::Pypi | List::Crates | List::OpenAi | List::Google | List::GitHub | List::OpenCode => &[],
        }
    }
}

/// A set of lists, a bit each.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Lists(pub u32);

impl Lists {
    pub const NONE: Lists = Lists(0);

    pub fn of(lists: &[List]) -> Lists {
        Lists(lists.iter().fold(0, |m, l| m | (1 << *l as u32)))
    }

    pub fn has(self, l: List) -> bool {
        self.0 & (1 << l as u32) != 0
    }

    pub fn both(self, other: Lists) -> Lists {
        Lists(self.0 & other.0)
    }
}

/// The hosts a package is sent to where they are none of its registry's list:
/// PyPI's and Cargo's. Read for the
/// count of what a session sends ([`published_to`]) and nothing else, so no
/// session reaches one the more for it.
pub const PUBLISHED_TO: [(&str, List); 2] = [("upload.pypi.org", List::Pypi), ("crates.io", List::Crates)];

/// The registry whose packages are sent to `host`.
pub fn published_to(host: &str) -> Option<List> {
    let host = canonical(host);
    PUBLISHED_TO.into_iter().find(|(h, _)| *h == host).map(|(_, l)| l)
}

/// The registries, which agents, exposed sessions and remote logins reach
/// untold.
pub const REGISTRIES: [List; 3] = [List::Npm, List::Pypi, List::Crates];

/// What a destination is given: let through untold, let through and told,
/// or refused. Ordered from the least strict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verdict {
    Untold,
    Told,
    Refused,
}

/// Which names a session's lookups may ask through Guard's forwarder:
/// none, the names on its lists alone, or any. Ordered from the strictest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Dns {
    None,
    Lists,
    Any,
}

/// A session's profile to the network layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Profile {
    /// What it reaches untold, an address admitted for any of them.
    pub lists: Lists,
    /// Any other destination beyond this machine.
    pub other: Verdict,
    /// A listener of this machine outside the session, or of another.
    pub local: Verdict,
    /// Its own listen beyond loopback.
    pub listen: Verdict,
    pub dns: Dns,
}

impl Profile {
    /// The stricter of two, column by column: the lists both allow, the
    /// stricter of each verdict and the fewer names.
    pub fn stricter(self, o: Profile) -> Profile {
        Profile { lists: self.lists.both(o.lists), other: self.other.max(o.other), local: self.local.max(o.local), listen: self.listen.max(o.listen), dns: self.dns.min(o.dns) }
    }

    /// Every verdict let through untold: the layer off.
    pub const OPEN: Profile = Profile { lists: Lists::NONE, other: Verdict::Untold, local: Verdict::Untold, listen: Verdict::Untold, dns: Dns::Any };
}

/// The layer's switches: `--network off|told|on`, on by default;
/// `--network-agents told|refused`; `--network-remote off|told|refused`, read
/// with the remote kind on alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Switch {
    Off,
    Told,
    On,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Switches {
    pub network: Switch,
    /// Agents' other destinations refused, not told.
    pub agents_refused: bool,
    /// A remote login's other destinations and this machine's listeners:
    /// untold with `off`, else told or refused.
    pub remote: Switch,
}

impl Default for Switches {
    fn default() -> Switches {
        Switches { network: Switch::On, agents_refused: false, remote: Switch::Told }
    }
}

/// The profile of a session of `kind` held by nothing else, by section
/// 4.1's table, under `s`.
pub fn own_profile(kind: NetKind, s: &Switches) -> Profile {
    let registries = Lists::of(&REGISTRIES);
    let agent_other = if s.agents_refused { Verdict::Refused } else { Verdict::Told };
    let agent = |lists| Profile { lists, other: agent_other, local: Verdict::Told, listen: Verdict::Told, dns: Dns::Any };
    let script = |lists: &[List], dns| Profile { lists: Lists::of(lists), other: Verdict::Refused, local: Verdict::Refused, listen: Verdict::Refused, dns };
    let with_provider = |l: List| agent(Lists(registries.0 | Lists::of(&[l]).0));
    let p = match kind {
        NetKind::ClaudeCode => with_provider(List::Anthropic),
        NetKind::Codex => with_provider(List::OpenAi),
        NetKind::GeminiCli => with_provider(List::Google),
        NetKind::OpenCode => with_provider(List::OpenCode),
        NetKind::OtherAgent | NetKind::Probe | NetKind::CopilotCli => agent(registries),
        NetKind::InstallScript | NetKind::CiStep => script(&[List::Npm], Dns::Lists),
        NetKind::PythonBuild => script(&[List::Pypi], Dns::Lists),
        NetKind::CargoBuild | NetKind::Content => script(&[], Dns::None),
        NetKind::Exposed => Profile { lists: registries, other: Verdict::Told, local: Verdict::Told, listen: Verdict::Told, dns: Dns::Any },
        NetKind::Remote => {
            let v = match s.remote {
                Switch::Off => Verdict::Untold,
                Switch::Told => Verdict::Told,
                Switch::On => Verdict::Refused,
            };
            Profile { lists: registries, other: v, local: v, listen: Verdict::Told, dns: Dns::Any }
        }
    };
    switched(p, s)
}

/// A profile under `--network`: off lets everything through untold; told
/// keeps each refusal, which is let through and recorded as one that would
/// have been made, as observe mode does ([`would_refuse`]).
fn switched(p: Profile, s: &Switches) -> Profile {
    match s.network {
        Switch::Off => Profile::OPEN,
        Switch::Told | Switch::On => p,
    }
}

/// Whether a refusal is let through and recorded as one that would have
/// been made: in observe mode, and with `--network told`.
pub fn would_refuse(s: &Switches, observe: bool) -> bool {
    observe || s.network == Switch::Told
}

/// What a session is held inside, for its profile: nothing, or a session of
/// code from outside, a content handler's child's, a listener's child's or
/// a remote login's, whose profile it takes the stricter of, as
/// `model::origin::held_within` holds a session's other rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HeldBy {
    Nothing,
    Content,
    Exposed,
    Remote,
}

pub const HELD_BY: [HeldBy; 4] = [HeldBy::Nothing, HeldBy::Content, HeldBy::Exposed, HeldBy::Remote];

impl HeldBy {
    fn kind(self) -> Option<NetKind> {
        match self {
            HeldBy::Nothing => None,
            HeldBy::Content => Some(NetKind::Content),
            HeldBy::Exposed => Some(NetKind::Exposed),
            HeldBy::Remote => Some(NetKind::Remote),
        }
    }

    fn of(kind: AgentKind) -> HeldBy {
        match kind {
            AgentKind::Content => HeldBy::Content,
            AgentKind::Exposed => HeldBy::Exposed,
            AgentKind::Remote => HeldBy::Remote,
            _ => HeldBy::Nothing,
        }
    }
}

/// What a session's profile is made of: its own kind, the session of code
/// from outside it is held inside, if any, and one further out, a remote
/// login above an agent's session, if any. A script inside an agent's
/// session is held by its own alone, so it is never given the agent's provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Held {
    pub kind: NetKind,
    pub by: HeldBy,
    pub outside_remote: bool,
}

impl NetKind {
    /// Whether the kind is held to a provider's list of hosts of its own:
    /// an agent whose kind is established by its program's file.
    pub fn has_provider_list(self) -> bool {
        matches!(self, NetKind::Codex | NetKind::GeminiCli | NetKind::CopilotCli | NetKind::OpenCode)
    }
}

impl Held {
    /// As [`Held::of`], a kind that is given a provider's list taken for it
    /// only where the program that started the session is vouched for:
    /// root's own file in a root-owned install, since a path any account may
    /// make names a kind as well as the agent does, and a provider's API
    /// takes uploads from any key. A session of such a kind that is not
    /// vouched for is held to the registries alone, as an agent not told
    /// apart is.
    pub fn of_rooted(tag: &AgentTag, python_build: bool, vouched: bool) -> Held {
        let mut held = Held::of(tag, python_build);
        if !vouched && held.kind.has_provider_list() {
            held.kind = NetKind::OtherAgent;
        }
        held
    }

    /// For the session `tag`, a Python package's build where lineage made it
    /// by Python's rule, `python_build`, as `model::origin::held_within` reads
    /// a session's chain: the outer session's profile taken where the model
    /// takes it, and one further out where the tag names one.
    pub fn of(tag: &AgentTag, python_build: bool) -> Held {
        let kind = kind_of(tag.kind, python_build);
        let own = tag.kind.profile();
        let by = match &tag.outer {
            Some(o) => {
                let op = o.kind.profile();
                if (!own.nests && op.roots_start_sessions) || op.asking_refused { HeldBy::of(o.kind) } else { HeldBy::Nothing }
            }
            None => HeldBy::Nothing,
        };
        let outside_remote = tag.outer.as_ref().and_then(|o| o.outside) == Some(AgentKind::Remote);
        Held { kind, by, outside_remote }
    }

    /// Its profile under `s`.
    pub fn profile(self, s: &Switches) -> Profile {
        let mut p = own_profile(self.kind, s);
        if let Some(k) = self.by.kind() {
            p = p.stricter(own_profile(k, s));
        }
        if self.outside_remote {
            p = p.stricter(own_profile(NetKind::Remote, s));
        }
        p
    }

    /// Its number in the programs' table of profiles: the kind's, plus 1,
    /// in the low four bits, 0 being the strictest, which a cgroup the
    /// sessions map does not hold is judged by; what holds it in the next
    /// two; and a remote login further out in the seventh.
    pub fn index(self) -> u8 {
        let k = KINDS.iter().position(|k| *k == self.kind).unwrap_or(0) as u8 + 1;
        let by = HELD_BY.iter().position(|b| *b == self.by).unwrap_or(0) as u8;
        k | (by << 4) | (u8::from(self.outside_remote) << 6)
    }

    /// The session an index names, if it names one.
    pub fn from_index(i: u8) -> Option<Held> {
        let k = usize::from(i & 0x0f);
        let kind = *KINDS.get(k.checked_sub(1)?)?;
        let by = HELD_BY[usize::from((i >> 4) & 3)];
        Some(Held { kind, by, outside_remote: i & 0x40 != 0 })
    }
}

/// How many profile indices there are: the programs' table's entries.
pub const INDICES: usize = 128;

/// The profile for the programs' table's entry `i`: a session's by its
/// index, or, for an index naming none, 0 among them, the strictest, a
/// content session's.
pub fn table_profile(i: u8, s: &Switches) -> Profile {
    match Held::from_index(i) {
        Some(h) => h.profile(s),
        None => own_profile(NetKind::Content, s),
    }
}

/// What kind of destination a connection or a send is, as the programs
/// class it, in the order they test.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Class {
    /// Beyond this machine, admitted for a list the profile allows.
    Listed,
    /// Any other destination beyond this machine, or one the programs
    /// cannot read: a raw or packet socket's, another family's.
    Other,
    /// A listener of this machine held by the caller's own session, or one
    /// inside it.
    OwnListener,
    /// A listener of this machine held outside the session, or by another.
    Listener,
    /// One the caller's own session was the last to listen on, where a freed
    /// socket had held it, so that another may hold it still: judged as
    /// [`Class::Listener`] until that is known.
    OwnPending,
    /// A port of this machine no socket holds: the kernel refuses it.
    NoListener,
    /// The session's own listen on an address beyond loopback.
    OwnListen,
    /// A loopback address in a network namespace other than the daemon's,
    /// which holds none of the developer's services.
    OtherLoopback,
    /// A query to port 53, at any address, by UDP or TCP.
    Dns,
    /// Guard's forwarder's port, which only the rewrite reaches.
    Forwarder,
    /// A source route, by socket option or control message, which sends
    /// what follows to a first hop the judges never read.
    SourceRoute,
    /// The system bus or systemd-resolved's Varlink socket, by the stream
    /// program.
    NamesBus,
    /// A raw IP socket or a packet socket at its making, whatever it goes on
    /// to read or send, which no judge of an address sees.
    RawSocket,
}

impl Class {
    /// Its number in a record.
    pub fn code(self) -> u8 {
        match self {
            Class::Listed => 1,
            Class::Other => 2,
            Class::OwnListener => 3,
            Class::Listener => 4,
            Class::NoListener => 5,
            Class::OtherLoopback => 6,
            Class::Dns => 7,
            Class::Forwarder => 8,
            Class::SourceRoute => 9,
            Class::OwnListen => 10,
            Class::NamesBus => 11,
            Class::OwnPending => 12,
            Class::RawSocket => 13,
        }
    }

    pub fn from_code(c: u8) -> Option<Class> {
        CLASSES.into_iter().find(|k| k.code() == c)
    }
}

pub const CLASSES: [Class; 13] = [
    Class::Listed,
    Class::Other,
    Class::OwnListener,
    Class::Listener,
    Class::OwnPending,
    Class::NoListener,
    Class::OtherLoopback,
    Class::Dns,
    Class::Forwarder,
    Class::SourceRoute,
    Class::OwnListen,
    Class::NamesBus,
    Class::RawSocket,
];

/// What `p` gives a destination of class `c`; for DNS, with Guard's
/// forwarder answering or not: answering, a profile with any
/// names or its lists' is sent there, untold; not answering, a profile with
/// lists' names alone is refused, closed, and one with any is judged by the
/// address it asked, which the caller classes again.
pub fn judge(p: &Profile, c: Class, forwarder_up: bool) -> Verdict {
    match c {
        Class::Listed | Class::OwnListener | Class::NoListener | Class::OtherLoopback => Verdict::Untold,
        Class::Other => p.other,
        Class::Listener | Class::OwnPending => p.local,
        Class::OwnListen => p.listen,
        Class::NamesBus => {
            if p.dns == Dns::Any {
                Verdict::Untold
            } else {
                Verdict::Refused
            }
        }
        Class::Forwarder | Class::SourceRoute => Verdict::Refused,
        // Told where any destination is judged, since a tool that watches the
        // network, or an old iptables, needs one.
        Class::RawSocket => p.other.min(Verdict::Told),
        Class::Dns => match (p.dns, forwarder_up) {
            (Dns::None, _) | (Dns::Lists, false) => Verdict::Refused,
            (Dns::Lists | Dns::Any, true) | (Dns::Any, false) => Verdict::Untold,
        },
    }
    .min(if p == &Profile::OPEN { Verdict::Untold } else { Verdict::Refused })
}

/// R-023's words for a session's own server, on a port something else held a
/// moment before.
pub const OWN_AGAIN: &str = "a service of this machine the session itself started, on a port used a moment before";

/// R-023's words for a refused or told destination of class `c`.
pub fn reason(c: Class) -> &'static str {
    match c {
        Class::Other | Class::Listed => "a destination beyond this machine that is on none of the session's lists",
        Class::Listener | Class::OwnPending | Class::OwnListener | Class::NoListener => "a service of this machine held outside the session, through which what is sent can leave it",
        Class::OwnListen => "a listen on an address beyond loopback, through which another machine could reach the session",
        Class::OtherLoopback => "a loopback address of another network namespace",
        Class::Dns => "a lookup of names, which this session may not make",
        Class::Forwarder => "Guard's own forwarder of names, which a session reaches only through the way Guard sends its lookups",
        Class::SourceRoute => "a source route, which would send what follows to a first hop Guard does not judge",
        Class::RawSocket => "a raw or packet socket, which can read and send traffic by no address Guard judges",
        Class::NamesBus => "the system bus or systemd-resolved's Varlink socket, so a name is asked only through the forwarder",
    }
}

/// The name asked's fate at Guard's forwarder, for a profile `p` with
/// `on_list` the list it is on, if any: relayed and its answer's addresses
/// admitted for that list; relayed, its addresses given for naming alone;
/// relayed so and told, where a refusal is let through ([`would_refuse`]); or
/// answered `REFUSED`, relayed nowhere, and told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asked {
    Admit(List),
    Relay,
    Told,
    Refuse,
}

/// `would` is whether a refusal is let through and told ([`would_refuse`]).
pub fn asked(p: &Profile, on_list: &[List], would: bool) -> Asked {
    match (p.dns, on_list.iter().find(|l| p.lists.has(**l))) {
        (Dns::Lists | Dns::Any, Some(l)) => Asked::Admit(*l),
        (Dns::Any, None) => Asked::Relay,
        (Dns::Lists, None) | (Dns::None, _) if would => Asked::Told,
        (Dns::Lists, None) | (Dns::None, _) => Asked::Refuse,
    }
}

/// A name in the form the lists hold it: lower-case, with no final dot.
pub fn canonical(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// Whether `addr` falls in the range `base`/`prefix_len`, `base` a dotted
/// or colon address of the same family; a `base` of the other family, or
/// not an address at all, never matches.
fn addr_in_range(addr: IpAddr, base: &str, prefix_len: u8) -> bool {
    let Ok(base) = base.parse::<IpAddr>() else { return false };
    match (addr, base) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let bits = prefix_len.min(32);
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            u32::from(a) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let bits = prefix_len.min(128);
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            u128::from(a) & mask == u128::from(b) & mask
        }
        _ => false,
    }
}

/// What the Mac's filter gives a destination, matched by name where one
/// exists, `remoteHostname` or a peeked TLS server name or HTTP host,
/// against `lists`' own hosts, case-folded as the lists hold them; else by
/// address alone, against `lists`' own published ranges. A name on no
/// list, or an address in no range, is [`Class::Other`]; the result feeds
/// [`judge`] as [`Class::Listed`] or [`Class::Other`] alone, since the
/// Mac's filter judges no listener and no DNS query of its own.
pub fn classify_mac(name: Option<&str>, addr: IpAddr, lists: Lists) -> Class {
    if let Some(n) = name {
        let n = canonical(n);
        if LISTS.into_iter().any(|l| lists.has(l) && l.hosts().contains(&n.as_str())) {
            return Class::Listed;
        }
        return Class::Other;
    }
    match list_ranging(addr, lists) {
        Some(_) => Class::Listed,
        None => Class::Other,
    }
}

/// The list, of `lists`, whose vendor's published ranges hold `addr`.
pub fn list_ranging(addr: IpAddr, lists: Lists) -> Option<List> {
    LISTS.into_iter().find(|l| lists.has(*l) && l.ranges().iter().any(|(a, len)| addr_in_range(addr, a, *len)))
}

/// How long an admitted address stands: its record's time to live, capped
/// at a day, plus a grace for clients that keep an answer past it (section
/// 4.3, each a plan).
pub const TTL_CAP_SECS: u32 = 86_400;
pub const GRACE_SECS: u32 = 600;

pub fn admitted_for(ttl: u32) -> u32 {
    ttl.min(TTL_CAP_SECS) + GRACE_SECS
}

/// A Mac flow's destination as its record names it: the address and port,
/// where it has one, with the name the flow carried after it, as Linux's
/// records name theirs.
pub fn mac_target(name: Option<&str>, addr: IpAddr, port: Option<u16>) -> String {
    let at = match (addr, port) {
        (IpAddr::V6(a), Some(p)) => format!("[{a}]:{p}"),
        (IpAddr::V6(a), None) => format!("[{a}]"),
        (IpAddr::V4(a), Some(p)) => format!("{a}:{p}"),
        (IpAddr::V4(a), None) => a.to_string(),
    };
    match name {
        Some(n) => format!("{at} ({})", printable(&canonical(n))),
        None => at,
    }
}

/// A name a flow carried, as a record or a line may hold it: the client
/// chooses it, so every control character, space and parenthesis becomes
/// `?`, and no name can end a log line early or be read back as another
/// ([`host_of_target`]).
pub fn printable(name: &str) -> String {
    name.chars().map(|c| if c.is_control() || c.is_whitespace() || c == '(' || c == ')' { '?' } else { c }).collect()
}

/// The host a Mac flow's destination is matched and named by: its name
/// where it carried one, else its address.
pub fn mac_host(name: Option<&str>, addr: IpAddr) -> String {
    name.map_or_else(|| addr.to_string(), canonical)
}

/// The host a record's destination, as [`mac_target`] wrote it, names.
pub fn host_of_target(target: &str) -> Option<String> {
    if let Some(open) = target.rfind(" (")
        && let Some(name) = target[open + 2..].strip_suffix(')')
    {
        return Some(name.to_owned());
    }
    let bare = |a: &str| a.strip_prefix('[').and_then(|a| a.strip_suffix(']')).unwrap_or(a).parse::<IpAddr>().ok().map(|a| a.to_string());
    if let Some(a) = bare(target) {
        return Some(a);
    }
    let (addr, port) = target.rsplit_once(':')?;
    port.parse::<u16>().ok()?;
    bare(addr)
}

/// The longest a host exception lasts, as a file exception does.
pub const MAX_EXCEPTION_SECS: u64 = 8 * 3600;

/// Who a host exception lets reach its host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostGrantee {
    /// One agent session, by its id.
    Session(String),
    /// Every session of one coding agent.
    Kind(AgentKind),
}

/// Whether a session of `kind` may be named by a host exception for its
/// whole kind: a coding agent's alone, never a script's, a content
/// handler's, a listener's, a login's or the probe's.
pub fn kind_granted(kind: AgentKind) -> bool {
    kind.class() == model::OriginClass::Agent
}

/// An exception the developer granted: one agent session, or one agent
/// kind, reaching one host, untold, until it expires.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostException {
    host: String,
    grantee: HostGrantee,
    expires: std::time::SystemTime,
}

impl HostException {
    /// As the guards file records it; the host is matched as the lists
    /// hold names, case-folded with no final dot.
    pub fn restore(host: &str, grantee: HostGrantee, expires: std::time::SystemTime) -> HostException {
        HostException { host: canonical(host), grantee, expires }
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn grantee(&self) -> &HostGrantee {
        &self.grantee
    }

    fn covers(&self, tag: &AgentTag, host: &str, now: std::time::SystemTime) -> bool {
        if now >= self.expires || self.host != canonical(host) {
            return false;
        }
        match &self.grantee {
            HostGrantee::Session(s) => &tag.session == s,
            HostGrantee::Kind(k) => tag.kind == *k && kind_granted(*k),
        }
    }
}

/// A verdict with the developer's guard that shaped it, if one did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Guarded {
    pub verdict: Verdict,
    pub guard: Option<model::Guard>,
}

/// `verdict`, for a flow of the session `tag` to `host`, with the
/// developer's exceptions and pause laid on it. An exception covering the
/// session and the host lets it through untold; the pause tells a refusal
/// rather than making it, until it ends. Neither ever covers a session
/// whose profile no exception or pause covers: a script's, a content
/// handler's, a listener's or a login's, nor an agent's inside a login
/// (`AgentTag::profile`). A flow with no host is covered by no exception.
pub fn guarded(tag: &AgentTag, host: Option<&str>, verdict: Verdict, exceptions: &[HostException], pause: Option<crate::grant::Pause>, now: std::time::SystemTime) -> Guarded {
    let plain = Guarded { verdict, guard: None };
    if verdict == Verdict::Untold {
        return plain;
    }
    let profile = tag.profile();
    if profile.exception
        && let Some(h) = host
        && exceptions.iter().any(|e| e.covers(tag, h, now))
    {
        return Guarded { verdict: Verdict::Untold, guard: Some(model::Guard::Exception) };
    }
    if verdict == Verdict::Refused && profile.pause && pause.is_some_and(|p| p.active(now)) {
        return Guarded { verdict: Verdict::Told, guard: Some(model::Guard::Pause) };
    }
    plain
}

/// As [`size`] says it.
const MB: u64 = 1_000_000;

/// What a session is told of having sent past (R-023), each counted from its
/// start. Ordinary work stays under them; none is a measure of harm, and what
/// is under them is not told.
///
/// Code from outside, an install or build script's, a content handler's child's
/// or a listener's child's, in all, its registry included. Such code fetches
/// and hardly sends: npm asks for a package in two requests of about 350 bytes,
/// so a script that installs 2,500 packages of its own stays under this.
pub const CODE_SENDS: u64 = 2 * MB;
/// An agent's session to one place on none of its lists, a Git host among
/// them: 150 merges of this repository, pushed one by one, come to 8 MB in
/// all. A first push, a release's files and an image go past it, once each.
pub const PLACE_SENDS: u64 = 10 * MB;
/// An agent's session to all such places it sent less than [`PLACE_SENDS`]
/// each, as an upload shared among one host's addresses is. Browsing sends a
/// kilobyte or two for a page's part, so 25,000 requests stay under it.
pub const SPREAD_SENDS: u64 = 50 * MB;
/// An agent's session to one machine of a private network: the developer's own
/// machines, virtual machines and containers, and a company's proxy, to which
/// `rsync`, `scp` and a test's uploads send much.
pub const NEAR_SENDS: u64 = 100 * MB;
/// An agent's session to the registries on its lists, which publishing a
/// package with a program for each platform sends tens of megabytes.
pub const REGISTRY_SENDS: u64 = 100 * MB;
/// An agent's own program to places on none of its lists: for an agent whose
/// provider is on no list, all of its prompts, each sent whole with what came
/// before it, so hundreds of megabytes in a long day.
pub const OWN_SENDS: u64 = 1_000 * MB;

/// Which of a session's counts of bytes sent one is, each told past its own
/// limit and again past ten times that, and so on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Pot {
    Code,
    Place,
    Spread,
    Near,
    Registry,
    Own,
}

pub const POTS: [Pot; 6] = [Pot::Code, Pot::Place, Pot::Spread, Pot::Near, Pot::Registry, Pot::Own];

impl Pot {
    pub fn limit(self) -> u64 {
        match self {
            Pot::Code => CODE_SENDS,
            Pot::Place => PLACE_SENDS,
            Pot::Spread => SPREAD_SENDS,
            Pot::Near => NEAR_SENDS,
            Pot::Registry => REGISTRY_SENDS,
            Pot::Own => OWN_SENDS,
        }
    }

    /// Its name in a record.
    pub fn name(self) -> &'static str {
        match self {
            Pot::Code => "code",
            Pot::Place => "place",
            Pot::Spread => "spread",
            Pot::Near => "near",
            Pot::Registry => "registry",
            Pot::Own => "own",
        }
    }

    /// What it counts, to begin "comes to 12 MB", after the place the last of
    /// it went to.
    fn counts(self) -> &'static str {
        match self {
            Pot::Code => "all its session has sent, the last of it there,",
            Pot::Place => "what its session has sent there, a place on none of its lists,",
            Pot::Spread => "what its session has sent in smaller amounts to places on none of its lists, the last of it there,",
            Pot::Near => "what its session has sent there, on a private network,",
            Pot::Registry => "what its session has sent to package registries, the last of it there,",
            Pot::Own => "what its agent's own program has sent to places on none of its lists, the last of it there,",
        }
    }
}

/// Whether `a` is an address of a private network, a link's own or one a
/// carrier or a mesh of the user's machines shares (RFC 1918, 3927, 4193,
/// 4291 and 6598).
fn private(a: IpAddr) -> bool {
    match a.to_canonical() {
        IpAddr::V4(a) => a.is_private() || a.is_link_local() || (a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64),
        IpAddr::V6(a) => a.is_unique_local() || a.is_unicast_link_local(),
    }
}

/// The count that what a session held as `held` sends goes to, or None where
/// it is counted nowhere: `own` whether the agent's own program sent it, `on`
/// the list its destination is on, of those its profile holds, or the registry
/// its packages are sent to ([`published_to`]), and `to` its address, None where that cannot be known. Loopback is never counted, nor
/// what a remote login sends, which may be all of the developer's work, nor
/// what goes to an agent's own provider. A CI step's commands are counted as
/// an agent's, since a job's work is to upload what it made.
pub fn pot(held: Held, own: bool, on: Option<List>, to: Option<IpAddr>) -> Option<Pot> {
    if to.is_some_and(|a| a.to_canonical().is_loopback()) {
        return None;
    }
    match (held.kind, held.by) {
        (NetKind::Remote, _) => None,
        (NetKind::InstallScript | NetKind::PythonBuild | NetKind::CargoBuild | NetKind::Content | NetKind::Exposed, _) | (_, HeldBy::Content | HeldBy::Exposed) => Some(Pot::Code),
        _ => match on {
            Some(l) => REGISTRIES.contains(&l).then_some(Pot::Registry),
            None if own => Some(Pot::Own),
            None if to.is_some_and(private) => Some(Pot::Near),
            None => Some(Pot::Place),
        },
    }
}

/// An amount to tell: what `pot` came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Amount {
    pub pot: Pot,
    pub bytes: u64,
}

/// The event a block that tells of an amount carries.
pub const SENT: &str = "sent";

impl Amount {
    /// As a record keeps it.
    pub fn args(&self) -> Vec<String> {
        vec![self.pot.name().to_owned(), self.bytes.to_string()]
    }

    /// As [`Amount::args`] wrote it, with a space between.
    pub fn read(detail: &str) -> Option<Amount> {
        let (name, bytes) = detail.split_once(' ')?;
        Some(Amount { pot: POTS.into_iter().find(|p| p.name() == name)?, bytes: bytes.parse().ok()? })
    }

    /// "what its session has sent there, on a private network, comes to 120 MB".
    pub fn words(&self) -> String {
        format!("{} comes to {}", self.pot.counts(), size(self.bytes))
    }

    /// Which telling of its count it is by how much: 0 past the limit, 1 past
    /// ten times that, and so on.
    pub fn step(&self) -> u32 {
        (self.bytes.saturating_sub(1) / self.pot.limit()).checked_ilog10().unwrap_or(0)
    }
}

/// A number of bytes in the units a person reads: "812 KB", "2.1 MB", "12 MB".
pub fn size(bytes: u64) -> String {
    let (unit, name) = match bytes {
        0..1_000 => return format!("{bytes} bytes"),
        1_000..1_000_000 => (1_000, "KB"),
        1_000_000..1_000_000_000 => (1_000_000, "MB"),
        1_000_000_000..1_000_000_000_000 => (1_000_000_000, "GB"),
        _ => (1_000_000_000_000, "TB"),
    };
    match (bytes / unit, bytes % unit / (unit / 10)) {
        (n, tenths @ 1..) if n < 10 => format!("{n}.{tenths} {name}"),
        (n, _) => format!("{n} {name}"),
    }
}

/// How much one count has come to, and past what it is told next; zero for a
/// count not told yet.
#[derive(Clone, Copy, Debug, Default)]
struct Tally {
    bytes: u64,
    next: u64,
}

impl Tally {
    fn add(&mut self, bytes: u64, pot: Pot) -> Option<Amount> {
        self.bytes = self.bytes.saturating_add(bytes);
        let mut next = self.next.max(pot.limit());
        if self.bytes <= next {
            return None;
        }
        while self.bytes > next && next < u64::MAX {
            next = next.saturating_mul(10);
        }
        self.next = next;
        Some(Amount { pot, bytes: self.bytes })
    }
}

/// The most sessions counted, the most places kept apart for each, and how
/// long the counts of a session that has ended stay for what it sent that is
/// reported late.
pub const COUNTED_SESSIONS: usize = 256;
pub const COUNTED_PLACES: usize = 256;
pub const COUNTED_AFTER: std::time::Duration = std::time::Duration::from_secs(1200);

struct Counted {
    last: std::time::Instant,
    /// For [`Pot::Code`], [`Pot::Spread`], [`Pot::Registry`] and [`Pot::Own`].
    all: [Tally; 4],
    /// For [`Pot::Place`] and [`Pot::Near`], by address; None for a
    /// destination that cannot be known.
    places: crate::Bounded<Option<IpAddr>, Tally>,
}

/// The bytes each session has sent, for [`pot`]'s counts: numbers in memory,
/// kept while the session runs and [`COUNTED_AFTER`] after, and never what was
/// sent.
pub struct Amounts {
    sessions: crate::Bounded<String, Counted>,
    /// Sessions whose counts were let go for want of room, and that may still
    /// have run.
    pub let_go: u64,
}

impl Default for Amounts {
    fn default() -> Amounts {
        Amounts { sessions: crate::Bounded::new(COUNTED_SESSIONS), let_go: 0 }
    }
}

impl Amounts {
    /// `bytes` more that `session` sent to `to`, for its count `pot`; and what
    /// is to be told of it, if anything is. A place past the bound takes the
    /// room of the one sent to longest ago, whose bytes stay in the session's
    /// count of what it spread.
    pub fn add(&mut self, session: &str, pot: Pot, to: Option<IpAddr>, bytes: u64, now: std::time::Instant) -> Option<Amount> {
        if bytes == 0 {
            return None;
        }
        let key = session.to_owned();
        if self.sessions.contains(&key) {
            self.sessions.touch(&key);
        } else {
            self.let_go += u64::from(self.sessions.len() >= COUNTED_SESSIONS);
            self.sessions.insert(key.clone(), Counted { last: now, all: Default::default(), places: crate::Bounded::new(COUNTED_PLACES) });
        }
        let s = self.sessions.get_mut(&key)?;
        s.last = now;
        let [code, spread, registry, own] = &mut s.all;
        match pot {
            Pot::Code => return code.add(bytes, pot),
            Pot::Spread => return spread.add(bytes, pot),
            Pot::Registry => return registry.add(bytes, pot),
            Pot::Own => return own.add(bytes, pot),
            Pot::Place | Pot::Near => {}
        }
        let to = to.map(|a| a.to_canonical());
        if s.places.contains(&to) {
            s.places.touch(&to);
        } else {
            s.places.insert(to, Tally::default());
        }
        let place = s.places.get_mut(&to)?;
        let (before, told) = (place.bytes, place.next != 0);
        let tell = place.add(bytes, pot);
        if pot == Pot::Near || told {
            return tell;
        }
        if tell.is_some() {
            // Told for itself from now on.
            spread.bytes = spread.bytes.saturating_sub(before);
            return tell;
        }
        spread.add(bytes, Pot::Spread)
    }

    /// Before an [`Amounts::add`] for `session`: where there is no room for it,
    /// let go the counts of one that has ended, by `running`, the sessions that
    /// have not, asked only then. Without one, `add` lets go the counts of the
    /// session that has sent nothing for longest.
    pub fn make_room(&mut self, session: &str, running: impl FnOnce() -> std::collections::HashSet<String>) {
        if self.sessions.len() < COUNTED_SESSIONS || self.sessions.get(session).is_some() {
            return;
        }
        let running = running();
        let ended = self.sessions.keys().find(|s| !running.contains(*s)).cloned();
        if let Some(s) = ended {
            self.sessions.remove(&s);
        }
    }

    /// Let go the counts of each session that `runs` says has ended, and that
    /// sent nothing for [`COUNTED_AFTER`] before `now`.
    pub fn keep(&mut self, now: std::time::Instant, runs: impl Fn(&str) -> bool) {
        let ended = |s: &&String| self.sessions.get(s.as_str()).is_some_and(|c| now.saturating_duration_since(c.last) >= COUNTED_AFTER) && !runs(s);
        let ended: Vec<String> = self.sessions.keys().filter(ended).cloned().collect();
        for s in &ended {
            self.sessions.remove(s);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{Outer, ProcessKey, ProcessToken, Users};

    fn tag(kind: AgentKind, outer: Option<AgentKind>) -> AgentTag {
        AgentTag {
            kind,
            session: "1.1".into(),
            root_token: ProcessToken { key: ProcessKey { pid: 1, generation: 1 }, users: Users::default() },
            outer: outer.map(|k| Outer { kind: k, session: "2.2".into(), outside: None }),
        }
    }

    fn on() -> Switches {
        Switches::default()
    }

    /// The table of kinds, row by row, with the switches at their
    /// defaults.
    #[test]
    fn each_kind_is_held_to_its_own_lists() {
        let s = on();
        let reg = Lists::of(&REGISTRIES);
        let claude = own_profile(NetKind::ClaudeCode, &s);
        assert_eq!(claude, Profile { lists: Lists::of(&[List::Anthropic, List::Npm, List::Pypi, List::Crates]), other: Verdict::Told, local: Verdict::Told, listen: Verdict::Told, dns: Dns::Any });
        assert_eq!(own_profile(NetKind::OtherAgent, &s), Profile { lists: reg, ..claude }, "another vendor's hosts not gathered: the registries alone");
        for (kind, provider) in [(NetKind::Codex, List::OpenAi), (NetKind::GeminiCli, List::Google), (NetKind::OpenCode, List::OpenCode)] {
            assert_eq!(own_profile(kind, &s), Profile { lists: Lists(reg.0 | Lists::of(&[provider]).0), ..claude }, "{kind:?}: its own vendor's list beside the registries");
        }
        assert_eq!(own_profile(NetKind::CopilotCli, &s), own_profile(NetKind::OtherAgent, &s), "Copilot CLI's hosts cannot be matched exactly yet: the registries alone");
        assert_eq!(own_profile(NetKind::Probe, &s), own_profile(NetKind::OtherAgent, &s), "the probe as an agent's");
        let npm = own_profile(NetKind::InstallScript, &s);
        assert_eq!(npm, Profile { lists: Lists::of(&[List::Npm]), other: Verdict::Refused, local: Verdict::Refused, listen: Verdict::Refused, dns: Dns::Lists });
        assert_eq!(own_profile(NetKind::PythonBuild, &s), Profile { lists: Lists::of(&[List::Pypi]), ..npm });
        assert_eq!(own_profile(NetKind::CargoBuild, &s), Profile { lists: Lists::NONE, dns: Dns::None, ..npm });
        assert_eq!(own_profile(NetKind::Content, &s), own_profile(NetKind::CargoBuild, &s));
        assert_eq!(own_profile(NetKind::Exposed, &s), Profile { lists: reg, other: Verdict::Told, local: Verdict::Told, listen: Verdict::Told, dns: Dns::Any });
        assert_eq!(own_profile(NetKind::Remote, &s), Profile { lists: reg, other: Verdict::Told, local: Verdict::Told, listen: Verdict::Told, dns: Dns::Any });
        assert_eq!(own_profile(NetKind::CiStep, &s), npm, "a package's, though no cgroup holds a step's own commands");
    }

    /// The switches: agents refused, a remote login's other destinations
    /// off, told or refused, the layer told or off.
    #[test]
    fn the_switches_change_the_verdicts_they_name() {
        let refused = Switches { agents_refused: true, ..on() };
        assert_eq!(own_profile(NetKind::ClaudeCode, &refused).other, Verdict::Refused);
        assert_eq!(own_profile(NetKind::ClaudeCode, &refused).local, Verdict::Told, "this machine's listeners stay told");
        for (r, v) in [(Switch::Off, Verdict::Untold), (Switch::Told, Verdict::Told), (Switch::On, Verdict::Refused)] {
            let p = own_profile(NetKind::Remote, &Switches { remote: r, ..on() });
            assert_eq!((p.other, p.local), (v, v), "{r:?}: a listener as any other destination");
        }
        let told = Switches { network: Switch::Told, ..on() };
        for k in KINDS {
            assert_eq!(own_profile(k, &told), own_profile(k, &on()), "{k:?}: told keeps each refusal, let through as one that would have been made");
        }
        assert!(would_refuse(&told, false) && would_refuse(&on(), true) && !would_refuse(&on(), false));
        let off = Switches { network: Switch::Off, ..on() };
        for k in KINDS {
            assert_eq!(own_profile(k, &off), Profile::OPEN);
        }
    }

    /// A build script Python's where lineage made it by Python's rule, any
    /// other Cargo's, the stricter; the other kinds by their own.
    #[test]
    fn a_build_script_is_pythons_by_lineages_rule_alone() {
        assert_eq!(kind_of(AgentKind::BuildScript, true), NetKind::PythonBuild);
        assert_eq!(kind_of(AgentKind::BuildScript, false), NetKind::CargoBuild);
        assert_eq!(kind_of(AgentKind::InstallScript, true), NetKind::InstallScript);
        assert_eq!(kind_of(AgentKind::SelfTest, false), NetKind::Probe);
    }

    /// Each agent is held by its own kind, and the two whose vendors' hosts
    /// are not gathered by the shared one; no other kind of session takes a
    /// vendor's kind.
    #[test]
    fn each_agent_is_held_by_its_own_kind_or_by_the_shared_one() {
        for python in [false, true] {
            assert_eq!(kind_of(AgentKind::ClaudeCode, python), NetKind::ClaudeCode);
            assert_eq!(kind_of(AgentKind::Codex, python), NetKind::Codex);
            assert_eq!(kind_of(AgentKind::GeminiCli, python), NetKind::GeminiCli);
            assert_eq!(kind_of(AgentKind::CopilotCli, python), NetKind::CopilotCli);
            assert_eq!(kind_of(AgentKind::OpenCode, python), NetKind::OpenCode);
            assert_eq!(kind_of(AgentKind::CursorAgent, python), NetKind::OtherAgent);
            assert_eq!(kind_of(AgentKind::Aider, python), NetKind::OtherAgent);
            for k in [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::SelfTest, AgentKind::CiStep, AgentKind::Remote, AgentKind::Content, AgentKind::Exposed] {
                assert!(![NetKind::Codex, NetKind::GeminiCli, NetKind::CopilotCli, NetKind::OpenCode].contains(&kind_of(k, python)), "{k:?}");
            }
        }
    }

    /// An agent's own provider is untold for its own kind and told, or
    /// refused with `--network-agents refused`, for every other agent's,
    /// and for a script's refused, named as the Mac's filter names a flow;
    /// the registries are untold for every agent.
    #[test]
    fn each_agents_provider_is_untold_for_its_own_kind_alone() {
        let addr: IpAddr = "198.51.100.1".parse().unwrap();
        let agents = [
            (NetKind::ClaudeCode, "api.anthropic.com"),
            (NetKind::Codex, "api.openai.com"),
            (NetKind::GeminiCli, "generativelanguage.googleapis.com"),
            (NetKind::OpenCode, "opencode.ai"),
        ];
        // Where anyone may put data: told to every agent, Copilot CLI's own
        // sign-in hosts among them, and refused to a script.
        let github = [(NetKind::CopilotCli, "github.com"), (NetKind::CopilotCli, "api.github.com")];
        let strict = Switches { agents_refused: true, ..on() };
        for (kind, _) in agents {
            for (s, other) in [(on(), Verdict::Told), (strict, Verdict::Refused)] {
                let p = own_profile(kind, &s);
                for (theirs, host) in agents {
                    let want = if theirs == kind { Verdict::Untold } else { other };
                    assert_eq!(judge(&p, classify_mac(Some(host), addr, p.lists), true), want, "{kind:?} to {theirs:?}'s {host}");
                }
                for registry in ["registry.npmjs.org", "pypi.org", "index.crates.io"] {
                    assert_eq!(judge(&p, classify_mac(Some(registry), addr, p.lists), true), Verdict::Untold, "{kind:?}: {registry}");
                }
            }
        }
        for kind in [NetKind::OtherAgent, NetKind::Probe, NetKind::CopilotCli] {
            let p = own_profile(kind, &on());
            for (_, host) in agents.into_iter().chain(github) {
                assert_eq!(judge(&p, classify_mac(Some(host), addr, p.lists), true), Verdict::Told, "{kind:?}: {host}");
            }
        }
        for (kind, _) in agents {
            let p = own_profile(kind, &on());
            for (_, host) in github {
                assert_eq!(judge(&p, classify_mac(Some(host), addr, p.lists), true), Verdict::Told, "{kind:?}: {host}");
            }
        }
        for kind in [NetKind::InstallScript, NetKind::PythonBuild, NetKind::CargoBuild, NetKind::Content, NetKind::CiStep] {
            let p = own_profile(kind, &on());
            for (_, host) in agents.into_iter().chain(github) {
                assert_eq!(judge(&p, classify_mac(Some(host), addr, p.lists), true), Verdict::Refused, "{kind:?}: {host}");
            }
        }
    }

    /// A script inside an agent is never given the agent's provider, nor an
    /// agent inside a login, the login having no provider, and an agent's
    /// own list is the least a nesting leaves.
    #[test]
    fn a_vendors_list_is_never_inherited_by_a_script_or_a_login() {
        let s = on();
        for (kind, outer) in [(AgentKind::Codex, List::OpenAi), (AgentKind::GeminiCli, List::Google), (AgentKind::OpenCode, List::OpenCode)] {
            let script = Held::of(&tag(AgentKind::InstallScript, Some(kind)), false).profile(&s);
            assert!(!script.lists.has(outer), "{kind:?}'s script");
            let own = Held::of(&tag(kind, None), false).profile(&s);
            assert!(own.lists.has(outer) && own.lists.has(List::Npm), "{kind:?}");
            let in_login = Held::of(&tag(kind, Some(AgentKind::Remote)), false).profile(&s);
            assert!(!in_login.lists.has(outer), "{kind:?} inside a login: the registries alone");
            let in_content = Held::of(&tag(kind, Some(AgentKind::Content)), false).profile(&s);
            assert_eq!(in_content.lists, Lists::NONE, "{kind:?} inside a content session");
        }
    }

    /// A script inside each kind: inside an agent's, its own
    /// profile, never the agent's provider; inside a content, exposed or
    /// remote session, the lists both allow and the stricter of each
    /// verdict; two deep in a login, the login's too.
    #[test]
    fn a_script_inside_each_kind_is_held_as_nesting_says() {
        let s = on();
        let npm = own_profile(NetKind::InstallScript, &s);
        for outer in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::SelfTest] {
            let h = Held::of(&tag(AgentKind::InstallScript, Some(outer)), false);
            assert_eq!(h.by, HeldBy::Nothing, "{outer:?}");
            assert_eq!(h.profile(&s), npm, "{outer:?}: its own profile");
            assert!(!h.profile(&s).lists.has(List::Anthropic));
        }
        let in_content = Held::of(&tag(AgentKind::InstallScript, Some(AgentKind::Content)), false);
        assert_eq!(in_content.profile(&s), own_profile(NetKind::Content, &s), "no registry, no names inside a content session");
        let in_exposed = Held::of(&tag(AgentKind::InstallScript, Some(AgentKind::Exposed)), false);
        assert_eq!(in_exposed.profile(&s), npm, "npm's alone, refused the rest");
        let in_login = Held::of(&tag(AgentKind::InstallScript, Some(AgentKind::Remote)), false);
        assert_eq!(in_login.profile(&s), npm);
        let cargo_in_login = Held::of(&tag(AgentKind::BuildScript, Some(AgentKind::Remote)), false);
        assert_eq!(cargo_in_login.profile(&s), own_profile(NetKind::CargoBuild, &s));
        // An agent inside a login: the login's verdicts where stricter, and
        // the registries alone, the login having no provider.
        let refused = Switches { remote: Switch::On, ..s };
        let agent_in_login = Held::of(&tag(AgentKind::ClaudeCode, Some(AgentKind::Remote)), false);
        assert_eq!(agent_in_login.by, HeldBy::Remote);
        let p = agent_in_login.profile(&refused);
        assert_eq!((p.lists, p.other, p.local), (Lists::of(&REGISTRIES), Verdict::Refused, Verdict::Refused));
        // A script two deep, its outer an agent inside a login.
        let mut two = tag(AgentKind::InstallScript, Some(AgentKind::ClaudeCode));
        two.outer.as_mut().unwrap().outside = Some(AgentKind::Remote);
        let h = Held::of(&two, false);
        assert!(h.outside_remote);
        assert_eq!(h.profile(&refused), npm);
        let mut agent_two = tag(AgentKind::ClaudeCode, Some(AgentKind::ClaudeCode));
        agent_two.outer.as_mut().unwrap().outside = Some(AgentKind::Remote);
        assert_eq!(Held::of(&agent_two, false).profile(&refused).other, Verdict::Refused, "the login further out held too");
    }

    /// Each index names one session's makings and back, 0 none, the
    /// strictest; within the table's entries; and the table's entry for
    /// each is its profile.
    #[test]
    fn profile_indices_name_their_sessions_and_zero_is_the_strictest() {
        let s = on();
        let mut seen = std::collections::HashSet::new();
        for kind in KINDS {
            for by in HELD_BY {
                for outside_remote in [false, true] {
                    let h = Held { kind, by, outside_remote };
                    let i = h.index();
                    assert!(usize::from(i) < INDICES && i != 0, "{h:?}");
                    assert!(seen.insert(i), "{h:?} shares {i}");
                    assert_eq!(Held::from_index(i), Some(h));
                    assert_eq!(table_profile(i, &s), h.profile(&s));
                }
            }
        }
        assert_eq!(Held::from_index(0), None);
        assert_eq!(table_profile(0, &s), own_profile(NetKind::Content, &s));
        assert_eq!(Held::from_index(0x0f), None, "a kind no session has");
        assert_eq!(table_profile(0x0f, &s), own_profile(NetKind::Content, &s));
    }

    /// A kind's number in an index is kept across a restart of the daemon,
    /// so each kind has the number it was first given: the first ten as
    /// they were, the vendors' appended after them, none inserted; every
    /// kind is among [`KINDS`] once, and every number fits the four bits
    /// with the index's whole range inside the table.
    #[test]
    fn a_kinds_number_in_an_index_is_the_one_it_was_given_and_fits_its_bits() {
        let number = |kind| Held { kind, by: HeldBy::Nothing, outside_remote: false }.index();
        let given = [
            (NetKind::ClaudeCode, 1),
            (NetKind::OtherAgent, 2),
            (NetKind::Probe, 3),
            (NetKind::InstallScript, 4),
            (NetKind::PythonBuild, 5),
            (NetKind::CargoBuild, 6),
            (NetKind::Content, 7),
            (NetKind::Exposed, 8),
            (NetKind::Remote, 9),
            (NetKind::CiStep, 10),
            (NetKind::Codex, 11),
            (NetKind::GeminiCli, 12),
            (NetKind::CopilotCli, 13),
            (NetKind::OpenCode, 14),
        ];
        assert_eq!(KINDS.len(), given.len());
        for (kind, n) in given {
            assert_eq!(number(kind), n, "{kind:?}");
            assert_eq!(KINDS[usize::from(n) - 1], kind);
        }
        assert!(KINDS.len() < 16, "a kind's number in four bits, 0 being none");
        const { assert!(INDICES == 128) };
        let top = Held { kind: KINDS[KINDS.len() - 1], by: HELD_BY[HELD_BY.len() - 1], outside_remote: true };
        assert!(usize::from(top.index()) < INDICES);
        for kind in KINDS {
            assert_eq!(KINDS.iter().filter(|k| **k == kind).count(), 1, "{kind:?} once");
        }
    }

    /// Each class of destination, for an agent and a script: lists and the
    /// session's own listeners untold, this machine's other listeners and
    /// other destinations by the profile, the forwarder's port refused,
    /// DNS by the profile's names and whether the forwarder answers.
    #[test]
    fn each_class_of_destination_is_judged_by_the_profile() {
        let s = on();
        let agent = own_profile(NetKind::ClaudeCode, &s);
        let npm = own_profile(NetKind::InstallScript, &s);
        let cargo = own_profile(NetKind::CargoBuild, &s);
        let want = [
            (Class::Listed, Verdict::Untold, Verdict::Untold),
            (Class::Other, Verdict::Told, Verdict::Refused),
            (Class::OwnListener, Verdict::Untold, Verdict::Untold),
            (Class::Listener, Verdict::Told, Verdict::Refused),
            (Class::OwnPending, Verdict::Told, Verdict::Refused),
            (Class::NoListener, Verdict::Untold, Verdict::Untold),
            (Class::OtherLoopback, Verdict::Untold, Verdict::Untold),
            (Class::Forwarder, Verdict::Refused, Verdict::Refused),
            (Class::OwnListen, Verdict::Told, Verdict::Refused),
            (Class::NamesBus, Verdict::Untold, Verdict::Refused),
            (Class::RawSocket, Verdict::Told, Verdict::Told),
        ];
        for (c, a, n) in want {
            assert_eq!(judge(&agent, c, true), a, "{c:?}, an agent");
            assert_eq!(judge(&npm, c, true), n, "{c:?}, a script");
            assert!(!reason(c).is_empty() && !reason(c).contains('\u{2014}') && !reason(c).contains('\u{2013}'));
        }
        assert_eq!(judge(&agent, Class::Dns, true), Verdict::Untold);
        assert_eq!(judge(&agent, Class::Dns, false), Verdict::Untold, "an agent's lookup to the address it asked, judged by that");
        assert_eq!(judge(&npm, Class::Dns, true), Verdict::Untold);
        assert_eq!(judge(&npm, Class::Dns, false), Verdict::Refused, "closed");
        assert_eq!(judge(&cargo, Class::Dns, true), Verdict::Refused);
        assert_eq!(judge(&Profile::OPEN, Class::Forwarder, true), Verdict::Untold, "the layer off judges nothing");
        assert_eq!(judge(&Profile::OPEN, Class::RawSocket, true), Verdict::Untold);
        for c in CLASSES {
            assert_eq!(Class::from_code(c.code()), Some(c));
        }
    }

    /// The forwarder's choices: a listed name admitted for
    /// its list where the profile allows it; any other relayed for naming
    /// alone where any name may be asked; refused where the profile's names
    /// are its lists' or none.
    #[test]
    fn a_name_is_admitted_relayed_or_refused_by_the_profile() {
        let s = on();
        let agent = own_profile(NetKind::ClaudeCode, &s);
        let npm = own_profile(NetKind::InstallScript, &s);
        assert_eq!(asked(&agent, &[List::Anthropic], false), Asked::Admit(List::Anthropic));
        assert_eq!(asked(&agent, &[], false), Asked::Relay);
        assert_eq!(asked(&npm, &[List::Npm], false), Asked::Admit(List::Npm));
        assert_eq!(asked(&npm, &[List::Anthropic], false), Asked::Refuse, "on a list the script is not given");
        assert_eq!(asked(&npm, &[], false), Asked::Refuse);
        assert_eq!(asked(&own_profile(NetKind::Content, &s), &[List::Npm], false), Asked::Refuse);
        assert_eq!(asked(&own_profile(NetKind::OtherAgent, &s), &[List::Anthropic], false), Asked::Relay, "another agent's lists hold no Anthropic");
        // Where a refusal is let through, each one is told and nothing else
        // changes; a name told is never admitted.
        assert_eq!(asked(&npm, &[], true), Asked::Told);
        assert_eq!(asked(&npm, &[List::Anthropic], true), Asked::Told);
        assert_eq!(asked(&own_profile(NetKind::Content, &s), &[List::Npm], true), Asked::Told);
        assert_eq!(asked(&npm, &[List::Npm], true), Asked::Admit(List::Npm));
        assert_eq!(asked(&agent, &[], true), Asked::Relay);
        assert_eq!(canonical("Registry.NPMJS.org."), "registry.npmjs.org");
    }

    /// The lists' hosts are names in the lists' form, every list named
    /// back, each range a prefix of its family, and an admission's time
    /// its time to live, capped at a day, and its grace.
    #[test]
    fn the_lists_hold_names_ranges_and_lifetimes_in_their_forms() {
        assert!(LISTS.len() <= LISTS_MAX);
        for l in LISTS {
            assert_eq!(List::from_name(l.name()), Some(l));
            for h in l.hosts() {
                assert_eq!(canonical(h), *h);
            }
            for (a, len) in l.ranges() {
                let addr: std::net::IpAddr = a.parse().unwrap();
                assert!(*len <= if addr.is_ipv4() { 32 } else { 128 });
            }
        }
        assert_eq!(admitted_for(60), 660);
        assert_eq!(admitted_for(u32::MAX), TTL_CAP_SECS + GRACE_SECS);
        assert_eq!(admitted_for(0), GRACE_SECS);
    }

    /// The Mac's own classification, hand-built flows standing in for
    /// `guard-filter`'s recorded ones: a name on an allowed list is
    /// listed whatever it folds from, case or a final dot; a name on no
    /// list the caller holds is another destination, even one that
    /// matches a list the caller's profile does not have; with no name,
    /// an address inside an allowed range is listed, one just past its
    /// prefix is not, and an IPv6 range is read the same way.
    #[test]
    fn a_mac_flow_is_classed_by_name_or_address_against_the_lists() {
        let anthropic = Lists::of(&[List::Anthropic]);
        let addr: IpAddr = "198.51.100.1".parse().unwrap();
        assert_eq!(classify_mac(Some("api.anthropic.com"), addr, anthropic), Class::Listed);
        assert_eq!(classify_mac(Some("API.ANTHROPIC.COM."), addr, anthropic), Class::Listed, "case and a final dot fold first");
        assert_eq!(classify_mac(Some("evil.example.com"), addr, anthropic), Class::Other);
        assert_eq!(classify_mac(Some("api.anthropic.com"), addr, Lists::NONE), Class::Other, "the name matches no list the caller holds");
        assert_eq!(classify_mac(None, "160.79.104.5".parse().unwrap(), anthropic), Class::Listed, "inside 160.79.104.0/23");
        assert_eq!(classify_mac(None, "160.79.106.1".parse().unwrap(), anthropic), Class::Other, "past the /23");
        assert_eq!(classify_mac(None, "2607:6bc0:0:1::1".parse().unwrap(), anthropic), Class::Listed, "inside 2607:6bc0::/48");
        assert_eq!(classify_mac(None, "2607:6bc1::1".parse().unwrap(), anthropic), Class::Other, "past the /48");
        assert_eq!(classify_mac(None, addr, Lists::of(&[List::Npm])), Class::Other, "npm publishes no ranges");
        assert!(!addr_in_range(addr, "not an address", 8));
        assert!(!addr_in_range("::1".parse().unwrap(), "160.79.104.0", 23), "families differ");
    }

    /// `classify_mac` feeding [`judge`], as `guard-filter` would for each
    /// row of "What a session may reach": an agent's own provider and the
    /// registries untold, anything else told, or refused with
    /// `agents_refused`; a script's own registry untold, anything else
    /// refused; a content session refused whatever the destination.
    #[test]
    fn a_mac_flow_is_judged_by_its_kind_and_host() {
        let s = on();
        let claude = own_profile(NetKind::ClaudeCode, &s);
        let npm = own_profile(NetKind::InstallScript, &s);
        let content = own_profile(NetKind::Content, &s);
        let other: IpAddr = "198.51.100.1".parse().unwrap();
        let npm_addr: IpAddr = "198.51.100.2".parse().unwrap();
        let anthropic_addr: IpAddr = "160.79.104.5".parse().unwrap();

        let c = classify_mac(Some("api.anthropic.com"), anthropic_addr, claude.lists);
        assert_eq!(judge(&claude, c, true), Verdict::Untold);
        let c = classify_mac(None, anthropic_addr, claude.lists);
        assert_eq!(judge(&claude, c, true), Verdict::Untold, "named or not, the published range still matches");
        let c = classify_mac(Some("evil.example.com"), other, claude.lists);
        assert_eq!(judge(&claude, c, true), Verdict::Told);
        let refused = Switches { agents_refused: true, ..s };
        assert_eq!(judge(&own_profile(NetKind::ClaudeCode, &refused), c, true), Verdict::Refused);

        let c = classify_mac(Some("registry.npmjs.org"), npm_addr, npm.lists);
        assert_eq!(judge(&npm, c, true), Verdict::Untold);
        let c = classify_mac(Some("evil.example.com"), other, npm.lists);
        assert_eq!(judge(&npm, c, true), Verdict::Refused, "no exception for a script");

        for name in [None, Some("anything.example.com")] {
            let c = classify_mac(name, other, content.lists);
            assert_eq!(judge(&content, c, true), Verdict::Refused, "a content session reaches nothing");
        }
    }

    /// Each list's hosts, exactly as cited above from each vendor's own
    /// document, so that an edit to one is caught.
    #[test]
    fn each_lists_hosts_are_cited_precisely() {
        assert_eq!(List::Anthropic.hosts(), &["api.anthropic.com", "claude.ai", "platform.claude.com"]);
        assert_eq!(List::Npm.hosts(), &["registry.npmjs.org"]);
        assert_eq!(List::Pypi.hosts(), &["pypi.org", "files.pythonhosted.org"]);
        assert_eq!(List::Crates.hosts(), &["index.crates.io", "static.crates.io"]);
        assert_eq!(List::OpenAi.hosts(), &["api.openai.com"]);
        assert_eq!(List::Google.hosts(), &["generativelanguage.googleapis.com"]);
        assert!(List::GitHub.hosts().is_empty(), "github.com and api.github.com are where anyone may put data: told to every session");
        for l in LISTS {
            assert!(!l.hosts().contains(&"github.com") && !l.hosts().contains(&"api.github.com"), "{l:?}");
        }
        assert_eq!(List::OpenCode.hosts(), &["opencode.ai"]);
    }

    /// Each vendor's kind is given its own list and no other vendor's, and
    /// nothing else of any session is: the lists a kind holds, by name.
    #[test]
    fn each_kind_holds_the_lists_it_is_given_and_no_others() {
        let s = on();
        let registries = [List::Npm, List::Pypi, List::Crates];
        let held = |k: NetKind| -> Vec<List> { LISTS.into_iter().filter(|l| own_profile(k, &s).lists.has(*l)).collect() };
        let with = |l: List| -> Vec<List> {
            let mut v = vec![l];
            v.extend(registries);
            v.sort();
            v
        };
        assert_eq!(held(NetKind::ClaudeCode), with(List::Anthropic));
        assert_eq!(held(NetKind::Codex), with(List::OpenAi));
        assert_eq!(held(NetKind::GeminiCli), with(List::Google));
        assert_eq!(held(NetKind::CopilotCli), registries, "no list of its own while its hosts cannot be matched exactly");
        assert_eq!(held(NetKind::OpenCode), with(List::OpenCode));
        assert_eq!(held(NetKind::OtherAgent), registries);
        assert_eq!(held(NetKind::Probe), registries);
    }

    fn at(secs: u64) -> std::time::SystemTime {
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(secs)
    }

    /// A Mac destination is written and read back by its name where it
    /// carried one, else by its address, IPv6 in brackets.
    #[test]
    fn a_mac_destination_is_named_and_read_back_by_its_host() {
        let v4: IpAddr = "93.184.216.34".parse().unwrap();
        let v6: IpAddr = "2606:2800:220:1::1".parse().unwrap();
        assert_eq!(mac_target(Some("Example.COM."), v4, Some(443)), "93.184.216.34:443 (example.com)");
        assert_eq!(mac_target(None, v6, Some(443)), "[2606:2800:220:1::1]:443");
        assert_eq!(mac_target(None, v4, None), "93.184.216.34");
        assert_eq!(host_of_target(&mac_target(Some("example.com"), v4, Some(443))).as_deref(), Some("example.com"));
        assert_eq!(host_of_target(&mac_target(None, v4, Some(80))).as_deref(), Some("93.184.216.34"));
        assert_eq!(host_of_target(&mac_target(None, v6, Some(443))).as_deref(), Some("2606:2800:220:1::1"));
        assert_eq!(host_of_target(&mac_target(None, v6, None)).as_deref(), Some("2606:2800:220:1::1"));
        assert_eq!(host_of_target(&mac_target(None, v4, None)).as_deref(), Some("93.184.216.34"));
        assert_eq!(mac_host(Some("Example.com"), v4), "example.com");
        assert_eq!(mac_host(None, v4), "93.184.216.34");
        assert_eq!(host_of_target("/tmp/not-a-destination"), None);
        // A name the client chose cannot end a log line or be read back as
        // another name.
        let forged = mac_target(Some("evil.example\nguardd: forged line ) (good.example"), v4, Some(443));
        assert!(!forged.contains('\n') && !forged.contains(") ("), "{forged}");
        assert_eq!(forged, "93.184.216.34:443 (evil.example?guardd:?forged?line????good.example)");
        assert_eq!(host_of_target(&forged).as_deref(), Some("evil.example?guardd:?forged?line????good.example"));
    }

    /// An exception for one agent session, or one agent kind, and one
    /// host, lets a told or refused flow through untold until it ends;
    /// another host, another session or kind, or after its end, nothing.
    #[test]
    fn a_host_exception_covers_its_session_or_kind_its_host_and_its_window() {
        let agent = tag(AgentKind::ClaudeCode, None);
        let by_session = HostException::restore("Docs.Example.com", HostGrantee::Session("1.1".into()), at(100));
        let by_kind = HostException::restore("docs.example.com", HostGrantee::Kind(AgentKind::ClaudeCode), at(100));
        for e in [&by_session, &by_kind] {
            let ex = std::slice::from_ref(e);
            for v in [Verdict::Told, Verdict::Refused] {
                let g = guarded(&agent, Some("docs.example.com."), v, ex, None, at(50));
                assert_eq!(g, Guarded { verdict: Verdict::Untold, guard: Some(model::Guard::Exception) }, "{e:?} {v:?}");
            }
            assert_eq!(guarded(&agent, Some("other.example.com"), Verdict::Told, ex, None, at(50)).guard, None, "another host");
            assert_eq!(guarded(&agent, Some("docs.example.com"), Verdict::Told, ex, None, at(100)).guard, None, "ended");
            assert_eq!(guarded(&agent, None, Verdict::Told, ex, None, at(50)).guard, None, "no host");
        }
        let other_session = AgentTag { session: "9.9".into(), ..agent.clone() };
        assert_eq!(guarded(&other_session, Some("docs.example.com"), Verdict::Told, std::slice::from_ref(&by_session), None, at(50)).guard, None);
        assert!(guarded(&other_session, Some("docs.example.com"), Verdict::Told, std::slice::from_ref(&by_kind), None, at(50)).guard.is_some(), "the kind's, any session of it");
        let codex = tag(AgentKind::Codex, None);
        assert_eq!(guarded(&codex, Some("docs.example.com"), Verdict::Told, std::slice::from_ref(&by_kind), None, at(50)).guard, None, "another kind");
        assert_eq!(guarded(&agent, Some("x"), Verdict::Untold, std::slice::from_ref(&by_kind), None, at(50)), Guarded { verdict: Verdict::Untold, guard: None });
    }

    /// Neither an exception nor the pause ever covers a script, whatever
    /// it names: by the script's own session, by its kind, or by the agent
    /// session it runs inside; nor a content handler's, a listener's or a
    /// login's session, nor an agent inside a login.
    #[test]
    fn neither_an_exception_nor_the_pause_ever_covers_a_script() {
        let pause = Some(crate::grant::Pause::until(at(1000)));
        for kind in [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::CiStep, AgentKind::Content, AgentKind::Exposed, AgentKind::Remote] {
            let t = AgentTag { session: "5.5".into(), ..tag(kind, None) };
            let exceptions = [
                HostException::restore("evil.example", HostGrantee::Session("5.5".into()), at(100)),
                HostException::restore("evil.example", HostGrantee::Kind(kind), at(100)),
            ];
            for v in [Verdict::Told, Verdict::Refused] {
                assert_eq!(guarded(&t, Some("evil.example"), v, &exceptions, pause, at(50)), Guarded { verdict: v, guard: None }, "{kind:?} {v:?}");
            }
        }
        let script_in_agent = AgentTag { session: "5.5".into(), ..tag(AgentKind::InstallScript, Some(AgentKind::ClaudeCode)) };
        let agents = [
            HostException::restore("evil.example", HostGrantee::Session("2.2".into()), at(100)),
            HostException::restore("evil.example", HostGrantee::Kind(AgentKind::ClaudeCode), at(100)),
        ];
        assert_eq!(guarded(&script_in_agent, Some("evil.example"), Verdict::Refused, &agents, pause, at(50)).guard, None, "the agent's guards are not the script's");
        let agent_in_login = tag(AgentKind::ClaudeCode, Some(AgentKind::Remote));
        assert_eq!(guarded(&agent_in_login, Some("evil.example"), Verdict::Refused, &agents, pause, at(50)).guard, None, "an agent inside a login");
        for kind in [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::CiStep, AgentKind::Content, AgentKind::Exposed, AgentKind::Remote, AgentKind::SelfTest] {
            assert!(!kind_granted(kind), "{kind:?}");
        }
        assert!(kind_granted(AgentKind::ClaudeCode) && kind_granted(AgentKind::Codex));
    }

    /// The pause tells an agent session's refusal rather than making it,
    /// until it ends; it leaves a told destination told, and an exception
    /// for the host wins over it.
    #[test]
    fn the_pause_tells_an_agents_refusal_until_it_ends() {
        let agent = tag(AgentKind::ClaudeCode, None);
        let pause = Some(crate::grant::Pause::until(at(100)));
        assert_eq!(guarded(&agent, Some("h"), Verdict::Refused, &[], pause, at(50)), Guarded { verdict: Verdict::Told, guard: Some(model::Guard::Pause) });
        assert_eq!(guarded(&agent, None, Verdict::Refused, &[], pause, at(50)).verdict, Verdict::Told, "with no host too");
        assert_eq!(guarded(&agent, Some("h"), Verdict::Refused, &[], pause, at(100)), Guarded { verdict: Verdict::Refused, guard: None }, "ended");
        assert_eq!(guarded(&agent, Some("h"), Verdict::Told, &[], pause, at(50)), Guarded { verdict: Verdict::Told, guard: None });
        let ex = HostException::restore("h", HostGrantee::Session("1.1".into()), at(100));
        assert_eq!(guarded(&agent, Some("h"), Verdict::Refused, std::slice::from_ref(&ex), pause, at(50)).guard, Some(model::Guard::Exception));
    }

    /// A kind that has a provider's list keeps it only for a program that
    /// is vouched for, and is otherwise the shared agent kind; every other
    /// kind, a nested one among them, is the same either way.
    #[test]
    fn a_provider_list_is_kept_only_for_a_program_that_is_vouched_for() {
        let s = Switches::default();
        for kind in [AgentKind::Codex, AgentKind::GeminiCli, AgentKind::CopilotCli, AgentKind::OpenCode] {
            let t = tag(kind, None);
            assert_eq!(Held::of_rooted(&t, false, true), Held::of(&t, false), "{kind:?} vouched");
            let unvouched = Held::of_rooted(&t, false, false);
            assert_eq!(unvouched.kind, NetKind::OtherAgent, "{kind:?}");
            assert_eq!(unvouched.profile(&s), own_profile(NetKind::OtherAgent, &s), "{kind:?}");
            assert!(unvouched.index() != Held::of(&t, false).index() || kind == AgentKind::CopilotCli, "{kind:?}: the program table is told apart");
        }
        for kind in [AgentKind::ClaudeCode, AgentKind::CursorAgent, AgentKind::Aider, AgentKind::KiroCli, AgentKind::Cline, AgentKind::OpenClaw, AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::SelfTest, AgentKind::Content, AgentKind::Exposed, AgentKind::Remote, AgentKind::CiStep] {
            let t = tag(kind, None);
            assert_eq!(Held::of_rooted(&t, false, false), Held::of(&t, false), "{kind:?} is not held to a list of its own");
        }
        let nested = tag(AgentKind::InstallScript, Some(AgentKind::Codex));
        assert_eq!(Held::of_rooted(&nested, false, false), Held::of(&nested, false));
        assert!(NetKind::Codex.has_provider_list() && !NetKind::OtherAgent.has_provider_list() && !NetKind::ClaudeCode.has_provider_list());
    }

    fn held(kind: NetKind, by: HeldBy) -> Held {
        Held { kind, by, outside_remote: false }
    }

    /// Which count each session's bytes go to: code from outside, all it
    /// sends; an agent, by the list and the kind of place, its own provider
    /// uncounted; a remote login, and loopback for anyone, nothing.
    #[test]
    fn what_a_session_sends_is_counted_by_whose_it_is_and_where_it_goes() {
        let far: Option<IpAddr> = Some("203.0.113.9".parse().unwrap());
        let near: Option<IpAddr> = Some("192.168.1.20".parse().unwrap());
        for kind in KINDS {
            for by in HELD_BY {
                for own in [false, true] {
                    for on in [None, Some(List::Npm), Some(List::Anthropic)] {
                        for to in ["127.0.0.1", "127.8.8.8", "::1", "::ffff:127.0.0.1"] {
                            assert_eq!(pot(held(kind, by), own, on, Some(to.parse().unwrap())), None, "{kind:?} to {to}");
                        }
                    }
                }
            }
        }
        for kind in [NetKind::InstallScript, NetKind::PythonBuild, NetKind::CargoBuild, NetKind::Content, NetKind::Exposed] {
            for (on, to) in [(None, far), (None, near), (Some(List::Npm), far), (None, None)] {
                for own in [false, true] {
                    assert_eq!(pot(held(kind, HeldBy::Nothing), own, on, to), Some(Pot::Code), "{kind:?}");
                }
            }
        }
        for kind in [NetKind::ClaudeCode, NetKind::OtherAgent, NetKind::Probe, NetKind::Codex, NetKind::GeminiCli, NetKind::CopilotCli, NetKind::OpenCode, NetKind::CiStep] {
            for by in [HeldBy::Nothing, HeldBy::Remote] {
                let h = held(kind, by);
                for provider in [List::Anthropic, List::OpenAi, List::Google, List::GitHub, List::OpenCode] {
                    assert_eq!([pot(h, false, Some(provider), far), pot(h, true, Some(provider), far)], [None, None], "{kind:?}: its own provider");
                }
                for registry in REGISTRIES {
                    assert_eq!([pot(h, false, Some(registry), far), pot(h, true, Some(registry), far)], [Some(Pot::Registry); 2], "{kind:?}");
                }
                assert_eq!([pot(h, false, None, far), pot(h, false, None, None), pot(h, true, None, far), pot(h, true, None, near)], [Some(Pot::Place), Some(Pot::Place), Some(Pot::Own), Some(Pot::Own)], "{kind:?}");
                for to in ["10.1.2.3", "172.16.0.1", "192.168.1.20", "169.254.1.1", "100.64.0.1", "100.127.255.254", "fd00::1", "fe80::1", "::ffff:10.0.0.1"] {
                    assert_eq!(pot(h, false, None, Some(to.parse().unwrap())), Some(Pot::Near), "{to}");
                }
                for to in ["11.0.0.1", "172.32.0.1", "192.169.0.1", "100.63.255.255", "100.128.0.1", "2001:db8::1", "::ffff:203.0.113.9"] {
                    assert_eq!(pot(h, false, None, Some(to.parse().unwrap())), Some(Pot::Place), "{to}");
                }
            }
            for by in [HeldBy::Content, HeldBy::Exposed] {
                assert_eq!(pot(held(kind, by), true, Some(List::Anthropic), far), Some(Pot::Code), "{kind:?} inside {by:?}: the stricter");
            }
        }
        for on in [None, Some(List::Npm)] {
            for to in [far, near, None] {
                assert_eq!(pot(held(NetKind::Remote, HeldBy::Nothing), false, on, to), None, "a login's own commands");
            }
        }
        assert_eq!(pot(held(NetKind::InstallScript, HeldBy::Remote), false, None, far), Some(Pot::Code), "a script's, in a login");
    }

    /// Told once past the limit and not at it, then past ten times it, with
    /// what the count has come to; a jump past several steps told once.
    #[test]
    fn an_amount_is_told_past_its_limit_and_past_each_ten_times_that() {
        let now = std::time::Instant::now();
        let to = Some("203.0.113.9".parse().unwrap());
        for p in POTS {
            let mut a = Amounts::default();
            let l = p.limit();
            assert_eq!(a.add("1.1", p, to, l, now), None, "{p:?}: at it");
            assert_eq!(a.add("1.1", p, to, 0, now), None);
            assert_eq!(a.add("1.1", p, to, 1, now), Some(Amount { pot: p, bytes: l + 1 }), "{p:?}");
            assert_eq!(a.add("1.1", p, to, 9 * l - 1, now), None, "{p:?}: at ten times it");
            assert_eq!(a.add("1.1", p, to, 1, now), Some(Amount { pot: p, bytes: 10 * l + 1 }));
            assert_eq!(a.add("1.1", p, to, 9990 * l, now), Some(Amount { pot: p, bytes: 10_000 * l + 1 }));
            assert_eq!([1, l + 1, 10 * l, 10 * l + 1, 10_000 * l + 1].map(|bytes| Amount { pot: p, bytes }.step()), [0, 0, 0, 1, 4]);
            assert_eq!(a.add("1.1", p, to, 90_000 * l - 1, now), None, "{p:?}: told of already");
            assert_eq!(a.add("1.1", p, to, u64::MAX, now), Some(Amount { pot: p, bytes: u64::MAX }), "never past what holds it");
            assert_eq!(a.add("1.1", p, to, u64::MAX, now), None);
            assert_eq!(a.add("2.1", p, to, l, now), None, "another session's is its own");
        }
    }

    /// A place's count is its own by its address, however that is written, and
    /// what goes to many places in small amounts is told by what it comes to.
    /// A place told of for itself is not counted among them again.
    #[test]
    fn what_is_spread_among_places_is_told_by_its_sum() {
        let now = std::time::Instant::now();
        let at = |n: u8| Some(IpAddr::from([203, 0, 113, n]));
        let mut a = Amounts::default();
        for n in 1..=5 {
            assert_eq!(a.add("1.1", Pot::Place, at(n), PLACE_SENDS, now), None, "{n}");
        }
        assert_eq!(a.add("1.1", Pot::Place, at(6), 1, now), Some(Amount { pot: Pot::Spread, bytes: SPREAD_SENDS + 1 }));
        let mut a = Amounts::default();
        for n in 1..=5 {
            a.add("1.1", Pot::Place, at(n), PLACE_SENDS, now);
        }
        let mapped = Some("::ffff:203.0.113.5".parse().unwrap());
        assert_eq!(a.add("1.1", Pot::Place, mapped, 7, now), Some(Amount { pot: Pot::Place, bytes: PLACE_SENDS + 7 }), "one address, written another way");
        assert_eq!(a.add("1.1", Pot::Place, at(5), PLACE_SENDS, now), None);
        assert_eq!(a.add("1.1", Pot::Place, at(6), PLACE_SENDS, now), None, "the one told of is no longer among them");
        assert_eq!(a.add("1.1", Pot::Place, None, 1, now), Some(Amount { pot: Pot::Spread, bytes: SPREAD_SENDS + 1 }), "one not known is a place too");
        // A machine near by is told of for itself alone.
        let mut a = Amounts::default();
        for n in 1..=200 {
            assert_eq!(a.add("1.1", Pot::Near, at(n), PLACE_SENDS, now), None);
        }
    }

    /// What is kept is bounded. A place let go leaves its bytes in the
    /// session's sum, the one sent to longest ago goes first, and a session
    /// let go is counted.
    #[test]
    fn the_counts_kept_are_bounded_and_say_what_was_let_go() {
        let now = std::time::Instant::now();
        let at = |n: usize| Some(IpAddr::from([198, 18, (n / 256) as u8, (n % 256) as u8]));
        let mut a = Amounts::default();
        assert_eq!(a.add("1.1", Pot::Place, at(0), PLACE_SENDS - 1, now), None);
        assert_eq!(a.add("1.1", Pot::Place, at(1), PLACE_SENDS - 1000, now), None);
        for n in 2..=COUNTED_PLACES {
            a.add("1.1", Pot::Place, at(1), 1, now);
            assert_eq!(a.add("1.1", Pot::Place, at(n), 1, now), None);
        }
        assert_eq!(a.sessions.get("1.1").unwrap().places.len(), COUNTED_PLACES);
        assert_eq!(a.add("1.1", Pot::Place, at(0), 2, now), None, "its count was let go");
        let rest = SPREAD_SENDS - a.sessions.get("1.1").unwrap().all[1].bytes;
        assert!(rest < SPREAD_SENDS - PLACE_SENDS + 2, "and its bytes were not");
        assert!(a.add("1.1", Pot::Place, at(1), 1000, now).is_some(), "the place sent to all along keeps its count");
        assert_eq!(a.let_go, 0);
        for n in 0..COUNTED_SESSIONS + 2 {
            a.add(&format!("s{n}"), Pot::Code, None, 1, now);
        }
        assert_eq!((a.sessions.len(), a.let_go), (COUNTED_SESSIONS, 3));
        assert!(a.sessions.get("1.1").is_none());
        // One that has ended goes first, and is no loss.
        let running = || (0..COUNTED_SESSIONS + 9).filter(|n| *n != 9).map(|n| format!("s{n}")).collect();
        a.make_room("s7", || panic!("it has its room"));
        a.make_room("new", running);
        assert!(a.sessions.get("s9").is_none() && a.sessions.len() == COUNTED_SESSIONS - 1);
        a.make_room("new", || panic!("there is room"));
        a.add("new", Pot::Code, None, 1, now);
        assert_eq!((a.sessions.len(), a.let_go), (COUNTED_SESSIONS, 3));
        a.make_room("newer", || running().into_iter().chain(["new".to_owned()]).collect());
        a.add("newer", Pot::Code, None, 1, now);
        assert_eq!((a.sessions.len(), a.let_go), (COUNTED_SESSIONS, 4), "none has ended");
    }

    /// What a session publishes is counted as its registry's, by the host it is
    /// sent to however that is written; and no session reaches that host the
    /// more for it: it is on no list, so a script is refused it, by name and in
    /// what it may ask the address of.
    #[test]
    fn a_host_packages_are_sent_to_is_a_registry_for_what_is_counted_alone() {
        let far: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(["Upload.PyPI.org.", "crates.io", "pypi.org", "evil.example", "x.crates.io"].map(published_to), [Some(List::Pypi), Some(List::Crates), None, None, None]);
        let s = Switches::default();
        for (host, l) in PUBLISHED_TO {
            assert!(REGISTRIES.contains(&l));
            assert_eq!(pot(held(NetKind::ClaudeCode, HeldBy::Nothing), false, published_to(host), Some(far)), Some(Pot::Registry));
            assert_eq!(pot(held(NetKind::PythonBuild, HeldBy::Nothing), false, published_to(host), Some(far)), Some(Pot::Code), "a script's is all it sends");
            assert!(LISTS.into_iter().all(|l| !l.hosts().contains(&host)), "{host}");
            for kind in KINDS {
                assert_eq!(classify_mac(Some(host), far, own_profile(kind, &s).lists), Class::Other, "{kind:?}");
            }
            for kind in [NetKind::InstallScript, NetKind::PythonBuild, NetKind::CargoBuild, NetKind::Content] {
                assert_eq!(judge(&own_profile(kind, &s), classify_mac(Some(host), far, own_profile(kind, &s).lists), false), Verdict::Refused, "{kind:?}");
            }
        }
    }

    /// A session's counts go some time after it ends, not while it runs.
    #[test]
    fn a_sessions_counts_go_after_it_ends() {
        let now = std::time::Instant::now();
        let mut a = Amounts::default();
        for s in ["runs", "ended"] {
            a.add(s, Pot::Code, None, CODE_SENDS, now);
        }
        a.keep(now + COUNTED_AFTER - std::time::Duration::from_secs(1), |_| false);
        assert_eq!(a.sessions.len(), 2, "what it sent may be reported late");
        a.keep(now + COUNTED_AFTER, |s| s == "runs");
        assert!(a.sessions.get("runs").is_some() && a.sessions.get("ended").is_none());
        let late = now + std::time::Duration::from_secs(1);
        a.add("late", Pot::Code, None, 1, now);
        a.add("late", Pot::Code, None, 1, late);
        a.keep(now + COUNTED_AFTER, |s| s == "runs");
        assert!(a.sessions.get("late").is_some(), "counted from the last it sent");
        assert!(a.add("runs", Pot::Code, None, 1, now).is_some(), "with what it had sent");
    }

    /// Ordinary work, in what it sends, stays under its limit: 150 pushes of
    /// 29 KB and one of 0.8 MB, a script's install of 2,500 packages, two
    /// requests of 370 bytes each, a day of an agent's prompts of 1 MB to a
    /// provider no list names, a package of 60 MB, and 80 MB copied to a
    /// machine near by. A home folder is not.
    #[test]
    fn ordinary_work_stays_under_its_limits() {
        let now = std::time::Instant::now();
        let far = Some("203.0.113.9".parse().unwrap());
        let near = Some("192.168.1.20".parse().unwrap());
        let (agent, script) = (held(NetKind::OtherAgent, HeldBy::Nothing), held(NetKind::InstallScript, HeldBy::Nothing));
        let told = |h, own, on, to, sends: &[(u64, u64)]| {
            let mut a = Amounts::default();
            let p = pot(h, own, on, to).unwrap();
            sends.iter().any(|(times, bytes)| (0..*times).any(|_| a.add("1.1", p, to, *bytes, now).is_some()))
        };
        assert!(!told(agent, false, None, far, &[(150, 29_000), (1, 800_000)]));
        assert!(!told(script, false, Some(List::Npm), far, &[(5_000, 370)]));
        assert!(!told(agent, true, None, far, &[(1_000, 1_000_000)]));
        assert!(!told(agent, false, Some(List::Npm), far, &[(1, 60_000_000)]));
        assert!(!told(agent, false, None, near, &[(1, 80_000_000)]));
        assert!(told(agent, false, None, far, &[(1, 2_000_000_000)]) && told(script, false, None, far, &[(1, 2_000_000_000)]));
    }

    #[test]
    fn an_amount_is_kept_and_read_back_and_said_in_plain_units() {
        for p in POTS {
            let a = Amount { pot: p, bytes: 12_345_678 };
            assert_eq!(Amount::read(&a.args().join(" ")), Some(a));
            assert!(a.words().contains(" there, ") && a.words().ends_with(" comes to 12 MB") && !a.words().contains(['\u{2013}', '\u{2014}']), "{}", a.words());
        }
        for bad in ["", "place", "place ", "place x", "place -1", "place 1 2", "other 1", "place 99999999999999999999999", reason(Class::Other)] {
            assert_eq!(Amount::read(bad), None, "{bad}");
        }
        for (n, s) in [
            (0, "0 bytes"),
            (999, "999 bytes"),
            (1_000, "1 KB"),
            (999_999, "999 KB"),
            (CODE_SENDS + 1, "2 MB"),
            (PLACE_SENDS + 1, "10 MB"),
            (OWN_SENDS + 1, "1 GB"),
            (2_199_999, "2.1 MB"),
            (10_485_761, "10 MB"),
            (1_073_741_825, "1 GB"),
            (1_500_000_000, "1.5 GB"),
            (3_200_000_000_000, "3.2 TB"),
        ] {
            assert_eq!(size(n), s);
        }
        // A limit is a round number of the units an amount is told in.
        for l in [CODE_SENDS, PLACE_SENDS, SPREAD_SENDS, NEAR_SENDS, REGISTRY_SENDS, OWN_SENDS] {
            assert_eq!(l % 1_000_000, 0, "{l}");
        }
        assert!(size(u64::MAX).ends_with(" TB"));
    }
}
