//! Every Windows call the observer would make, as one trait, and the events and
//! facts those calls give.
//!
//! The field names and the shapes here are assumptions: no Windows machine has
//! reported any of them to Guard. Each is marked `unverified` with the probe
//! that settles it. The probes are P-W-1 to P-W-12: the process
//! start's creator and named parent (P-W-1), the command line (P-W-2), a touch of a
//! place with an audit entry on it (P-W-3), a service or task made (P-W-4), the
//! chains the package managers make (P-W-5), a handle to another process
//! (P-W-6), a connection (P-W-7), events lost (P-W-8), the token Guard
//! gives a session and its job (P-W-9), what the system's brokers do for a restricted
//! caller (P-W-10), the signature of a file (P-W-11) and what an elevated session
//! can stop (P-W-12).

use std::fmt;

use model::AgentKind;
use policy::win::identity::{Signature, WinCode};
use policy::win::path::Facts;
use policy::win::ports::This;
use policy::win::profile::Profiles;

/// A process by its number and the time it started, so that a number a later
/// process reuses is another process. Every call that acts on one takes both.
/// `start` is the creation time in 100 nanosecond ticks (unverified: P-W-1
/// shows which clock the kernel's start event gives).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProcId {
    pub pid: u32,
    pub start: u64,
}

/// A logon session, by the locally unique identifier Windows gives it
/// (unverified: P-W-1 shows whether the start event carries it).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LogonId(pub u64);

impl LogonId {
    /// The low 32 bits, which the log's audit session field holds.
    pub fn low(self) -> u32 {
        (self.0 & 0xFFFF_FFFF) as u32
    }
}

/// A token's mandatory integrity level, in the order of how much it may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Integrity {
    Untrusted,
    Low,
    Medium,
    High,
    System,
}

impl Integrity {
    /// High and System: the token of an administrator, or of the system, which
    /// can stop Guard whatever it holds.
    pub fn elevated(self) -> bool {
        self >= Integrity::High
    }
}

/// How a logon session was made, as far as the observer asks: whether a person
/// or a program signed in from another machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LogonKind {
    /// At the keyboard.
    Interactive,
    /// Over Remote Desktop, the network or a remote shell (unverified: P-W-1
    /// shows which logon types an SSH or WinRM sign-in has).
    Remote,
    Service,
    Batch,
    Other,
}

/// What the system says became of an act that was asked of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reported {
    /// It was done.
    Done,
    /// The access check refused it.
    Denied,
    /// The event does not say. Taken as done.
    Unknown,
}

/// Why a call to Windows gave nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OsError {
    /// The process or the file has gone.
    Gone,
    /// The system refused Guard.
    Denied,
    /// The fact could not be read or is not known.
    Unreadable,
    /// Another failure, by the code Windows gave.
    Failed(u32),
}

impl fmt::Display for OsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OsError::Gone => write!(f, "the process or file has gone"),
            OsError::Denied => write!(f, "Windows refused Guard"),
            OsError::Unreadable => write!(f, "the fact could not be read"),
            OsError::Failed(code) => write!(f, "Windows failed with code {code}"),
        }
    }
}

impl std::error::Error for OsError {}

/// A process start. Unverified: P-W-1 shows which fields of the kernel
/// provider's event give the creator and the named parent, and P-W-2 whether
/// the command line is there and whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Start {
    pub id: ProcId,
    /// The process that made it, as the event's header says.
    pub creator: ProcId,
    /// The parent the new process names, which a creator may choose.
    pub named_parent: Option<ProcId>,
    pub image: String,
    pub command_line: String,
    /// Whether the sensor read the whole command line.
    pub read_whole: bool,
    pub integrity: Option<Integrity>,
    pub logon: Option<LogonId>,
}

/// What is done to a file. Unverified: P-W-3 shows which of these the audit
/// events and the file provider tell apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileOp {
    Open,
    Write,
    Create,
    Rename,
    Delete,
}

/// A touch of a file. `names` is every name the file is known by (the name
/// asked for, the normalised one, the one after a link is followed); `to` is
/// where a rename puts it. Unverified: P-W-3 shows which name forms an event
/// holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileTouch {
    pub actor: ProcId,
    pub op: FileOp,
    pub names: Vec<String>,
    pub to: Vec<String>,
    pub result: Reported,
}

/// What is done to a registry key. Unverified: P-W-3 shows which of these the
/// registry audit events tell apart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegOp {
    Read,
    Set,
    Create,
    Delete,
    /// The key renamed to this name.
    RenameKey(String),
    /// The value renamed to this name.
    RenameValue(String),
}

/// A touch of a registry key or value. `link` says the sensor found the key
/// or one above it to be a symbolic link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegTouch {
    pub actor: ProcId,
    pub op: RegOp,
    pub key: String,
    pub value: Option<String>,
    pub link: bool,
    pub result: Reported,
}

/// A named pipe made or opened, by its whole name, `\\.\pipe\NAME`. Unverified:
/// P-W-3 shows whether a pipe is an event at all before the driver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PipeTouch {
    pub actor: ProcId,
    pub name: String,
    pub result: Reported,
}

/// What a service or task change is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServiceKind {
    Service,
    Task,
}

/// A service or a scheduled task made, changed or removed, with the process
/// that asked. Unverified: P-W-4 shows the initiating process the audit events
/// 4697 to 4702 name, and whether an asker through WMI or COM is named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceChange {
    pub actor: ProcId,
    pub kind: ServiceKind,
    pub name: String,
    /// The program it runs, as its change gives it.
    pub image: String,
}

/// A handle to another process or one of its threads. Unverified: P-W-6 shows
/// whether such a call is an event before the driver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleOpen {
    pub actor: ProcId,
    pub target: ProcId,
    pub thread: bool,
    /// The access rights asked.
    pub rights: u32,
    pub result: Reported,
}

/// A connection a process makes. Unverified: P-W-7 shows what the network
/// events give for a connection to this machine's own address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connection {
    pub actor: ProcId,
    pub dest: String,
    pub port: u16,
    pub tcp: bool,
}

/// Everything the sensor tells.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Start(Start),
    Exit { id: ProcId },
    File(FileTouch),
    Registry(RegTouch),
    Pipe(PipeTouch),
    Service(ServiceChange),
    Handle(HandleOpen),
    Connect(Connection),
    /// A process of a session Guard started was found outside its job.
    JobEscape { id: ProcId },
    /// Events were lost: the sensor says how many.
    Loss { events: u64 },
    /// A logon session was made.
    Logon { id: LogonId, kind: LogonKind },
}

/// What the sensor has now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Next {
    Event(Event),
    /// Nothing now; there may be later.
    Idle,
    /// The sensor has stopped for good.
    Ended,
}

/// A process the table shows, for the seed. Unverified: P-W-1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcRow {
    pub id: ProcId,
    pub ppid: u32,
    pub image: String,
    pub command_line: String,
    pub read_whole: bool,
    pub integrity: Option<Integrity>,
    pub logon: Option<LogonId>,
}

/// What `WinVerifyTrust` and the file's version resource say of an image.
/// Unverified: P-W-11 shows each on Microsoft's tools and Claude Code's binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageFacts {
    pub original_name: Option<String>,
    pub signature: Signature,
    pub signer: Option<String>,
    pub microsoft: bool,
    pub admin_only: bool,
    pub debugged: bool,
    pub foreign_code: bool,
}

impl ImageFacts {
    /// A file with no signature and no version resource that anyone may write.
    pub fn unsigned() -> ImageFacts {
        ImageFacts { original_name: None, signature: Signature::Unsigned, signer: None, microsoft: false, admin_only: false, debugged: false, foreign_code: false }
    }

    /// A file Microsoft signs, in a place only administrators write, made as
    /// `original_name`.
    pub fn microsoft(original_name: &str) -> ImageFacts {
        ImageFacts {
            original_name: Some(original_name.to_owned()),
            signature: Signature::Valid,
            signer: Some("Microsoft Windows".to_owned()),
            microsoft: true,
            admin_only: true,
            debugged: false,
            foreign_code: false,
        }
    }

    /// A file a publisher signs, made as `original_name`.
    pub fn signed(signer: &str, original_name: &str) -> ImageFacts {
        ImageFacts {
            original_name: Some(original_name.to_owned()),
            signature: Signature::Valid,
            signer: Some(signer.to_owned()),
            microsoft: false,
            admin_only: false,
            debugged: false,
            foreign_code: false,
        }
    }

    /// The identity facts policy compares, for the image at `path`.
    pub fn code<'a>(&'a self, path: &'a str) -> WinCode<'a> {
        WinCode {
            path,
            original_name: self.original_name.as_deref(),
            signature: self.signature,
            signer: self.signer.as_deref(),
            microsoft: self.microsoft,
            debugged: self.debugged,
            foreign_code: self.foreign_code,
            file: Some(policy::win::identity::FileFacts { sha256: None, admin_only: self.admin_only }),
        }
    }
}

/// What the machine tells that a name does not: its profiles, volumes and
/// names, and its sign-in services' ports. Unverified: P-W-3 shows the known
/// folders and volumes as a real machine gives them.
pub struct MachineFacts {
    pub facts: Facts,
    pub profiles: Profiles,
    pub distributions: Vec<String>,
    pub this: This,
    /// The security identifier of the account whose registry hive is the
    /// current user's, where the observer reads it.
    pub sid: Option<String>,
}

/// The audit policy the observer needs, as the system reads it back. Unverified:
/// P-W-2 and P-W-3 show which subcategories give which events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditPolicy {
    pub process_creation: bool,
    pub command_line: bool,
    pub file_system: bool,
    pub registry: bool,
    pub services: bool,
}

impl AuditPolicy {
    pub const ALL_ON: AuditPolicy = AuditPolicy { process_creation: true, command_line: true, file_system: true, registry: true, services: true };

    /// Whether every subcategory the observer needs is on.
    pub fn on(&self) -> bool {
        self.process_creation && self.command_line && self.file_system && self.registry && self.services
    }
}

/// What Guard asks of a program it starts in a session of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchSpec {
    pub image: String,
    pub command_line: String,
    pub kind: AgentKind,
    /// The files and folders the token's access list refuses the session.
    pub covered_files: Vec<String>,
    /// The registry keys it refuses it.
    pub covered_keys: Vec<String>,
}

/// A program started. Unverified: P-W-9 shows what `CreateProcess` with the
/// parent attribute gives back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Launched {
    pub id: ProcId,
    pub logon: Option<LogonId>,
}

/// The job a launched session is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Job {
    pub id: u64,
    pub kill_on_close: bool,
    pub no_breakaway: bool,
}

/// What the system says holds a launched session, read back from the process
/// and not from what Guard asked for. Unverified: P-W-9 shows each field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Containment {
    pub job: Option<Job>,
    pub restricted_token: bool,
    pub covered_files: Vec<String>,
    pub covered_keys: Vec<String>,
}

impl Containment {
    /// Whether the job ends with Guard and cannot be left, the token is
    /// restricted and the access list names something it refuses.
    pub fn verified(&self) -> bool {
        self.job.is_some_and(|j| j.kill_on_close && j.no_breakaway) && self.restricted_token && !(self.covered_files.is_empty() && self.covered_keys.is_empty())
    }
}

/// What the observer needs of Windows: all of it, and nothing else. The calls
/// that act are `place_audit`, `remove_audit`, `suspend`, `terminate` and
/// `launch`; every other call reads. Each says the probe that settles what it
/// would report.
pub trait Os {
    /// The next event the sensor has (P-W-1 to P-W-7).
    fn next(&mut self) -> Result<Next, OsError>;

    /// How many events the sensor has lost since it began, summed over its
    /// buffers, as its own statistics say (P-W-8).
    fn lost(&mut self) -> Result<u64, OsError>;

    /// The processes running now, for the seed (P-W-1).
    fn processes(&mut self) -> Result<Vec<ProcRow>, OsError>;

    /// What is known of the image at `path` (P-W-11).
    fn image(&mut self, path: &str) -> Result<ImageFacts, OsError>;

    /// The machine's profiles, volumes and names (P-W-3).
    fn machine(&mut self) -> Result<MachineFacts, OsError>;

    /// A process's integrity level (P-W-12).
    fn integrity(&mut self, id: ProcId) -> Result<Integrity, OsError>;

    /// A process's logon session (P-W-1).
    fn logon(&mut self, id: ProcId) -> Result<LogonId, OsError>;

    /// How a logon session was made (P-W-1).
    fn logon_kind(&mut self, id: LogonId) -> Result<LogonKind, OsError>;

    /// A process's working folder (P-W-1).
    fn working_folder(&mut self, id: ProcId) -> Result<String, OsError>;

    /// The audit policy as the system reads it back (P-W-2, P-W-3).
    fn audit_policy(&mut self) -> Result<AuditPolicy, OsError>;

    /// The time, in seconds since 1970.
    fn now(&mut self) -> u64;

    /// Puts an audit entry on a place, so that a touch of it is an event
    /// (P-W-3).
    fn place_audit(&mut self, place: &str) -> Result<(), OsError>;

    /// Takes it off.
    fn remove_audit(&mut self, place: &str) -> Result<(), OsError>;

    /// Suspends the process with this number that started at this time, and no
    /// other (P-W-12).
    fn suspend(&mut self, id: ProcId) -> Result<(), OsError>;

    /// Ends it, as `suspend` names it (P-W-12).
    fn terminate(&mut self, id: ProcId) -> Result<(), OsError>;

    /// Starts a program in a session of Guard's own (P-W-9).
    fn launch(&mut self, spec: &LaunchSpec) -> Result<Launched, OsError>;

    /// What holds a process Guard started, read back (P-W-9).
    fn containment(&mut self, id: ProcId) -> Result<Containment, OsError>;

    /// Whether the process is in the job (P-W-9).
    fn in_job(&mut self, id: ProcId, job: u64) -> Result<bool, OsError>;
}
