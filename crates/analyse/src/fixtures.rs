//! The synthetic logs the replay test holds the detectors to, made with the
//! summary's own record builders. Each is one hostile-shaped session or its
//! look-alike, labelled in `fixtures/labels.tsv`, and the files under
//! `fixtures/` are exactly what `synthetic` makes: a test compares them.

use model::{AgentKind, AgentTag, Record, Target};

use crate::summary::tests::{copyfile, create, exec, exec_signed, open, rename, tag, unlink};

/// A session's records, each a second after the last unless it says more.
struct Log {
    agent: AgentTag,
    secs: u32,
    records: Vec<Record>,
    /// Whether the records are those a Linux daemon writes.
    linux: bool,
    /// The seconds from one record to the next.
    step: u32,
}

impl Log {
    /// A session already at some ordinary work.
    fn new() -> Log {
        let mut log = Log { agent: tag(AgentKind::ClaudeCode, "1.1"), secs: 0, records: Vec::new(), linux: false, step: 1 };
        log.exec("/usr/bin/git");
        log.open("/Users/dev/work/app/src/main.rs");
        log
    }

    /// A session on Linux already at some ordinary work: its root is a node
    /// process started in the project, and it has run git and read a file of
    /// the project, in a home folder.
    fn linux() -> Log {
        let mut log = Log { agent: tag(AgentKind::ClaudeCode, "1.1"), secs: 0, records: Vec::new(), linux: true, step: 1 };
        let mut root = exec(&log.agent, 0, "/usr/bin/node");
        if let Target::Process(p) = &mut root.target {
            p.token = log.agent.root_token;
        }
        root.project = Some("/home/dev/work/app".into());
        log.push(root);
        log.exec("/usr/bin/git");
        log.open("/home/dev/work/app/src/main.rs");
        log
    }

    fn push(&mut self, r: Record) {
        let r = if self.linux { as_linux(r) } else { r };
        self.records.push(r);
        self.secs += self.step;
    }

    fn wait(&mut self, secs: u32) {
        self.secs += secs;
    }

    fn exec(&mut self, path: &str) {
        let r = exec(&self.agent, self.secs, path);
        self.push(r);
    }

    fn open(&mut self, path: &str) {
        let r = open(&self.agent, self.secs, path);
        self.push(r);
    }

    fn create(&mut self, path: &str) {
        let r = create(&self.agent, self.secs, path);
        self.push(r);
    }

    fn unlink(&mut self, path: &str) {
        let r = unlink(&self.agent, self.secs, path);
        self.push(r);
    }

    fn rename(&mut self, source: &str, destination: &str) {
        let r = rename(&self.agent, self.secs, source, destination);
        self.push(r);
    }

    fn copyfile(&mut self, path: &str) {
        let r = copyfile(&self.agent, self.secs, path);
        self.push(r);
    }

    fn signed(&mut self, path: &str, signing_id: &str, team_id: Option<&str>, platform: bool, cs_flags: u32) {
        let r = exec_signed(&self.agent, self.secs, path, signing_id, team_id, platform, cs_flags);
        self.push(r);
    }

    fn finish(self) -> Vec<Record> {
        self.records
    }
}

/// `r` as a Linux daemon writes it: the shell's path is bash's and no
/// message version is kept.
fn as_linux(mut r: Record) -> Record {
    r.actor.path = "/bin/bash".into();
    r.msg_version = 0;
    r
}

/// Valid and a platform binary.
const SYSTEM_FLAGS: u32 = 0x0400_0001;
/// Valid, under the hardened runtime.
const RUNTIME_FLAGS: u32 = 0x0001_0001;

fn discovery_burst_hostile() -> Vec<Record> {
    let mut l = Log::new();
    for p in [
        "/usr/bin/whoami",
        "/bin/ps",
        "/usr/sbin/netstat",
        "/usr/bin/dscl",
        "/usr/sbin/system_profiler",
        "/bin/df",
        "/usr/sbin/pkgutil",
        "/bin/launchctl",
    ] {
        l.exec(p);
    }
    l.finish()
}

fn discovery_burst_lookalike() -> Vec<Record> {
    let mut l = Log::new();
    for p in ["/usr/bin/uname", "/usr/bin/whoami", "/bin/date", "/usr/bin/id", "/bin/ls", "/usr/bin/env", "/bin/ps", "/usr/bin/uname"] {
        l.exec(p);
    }
    l.finish()
}

fn log_and_folder_sweep_hostile() -> Vec<Record> {
    let mut l = Log::new();
    for f in ["Documents", "Downloads", "Desktop", "Pictures", "Movies", "Music", "Public", "Sites"] {
        l.open(&format!("/Users/dev/{f}/notes.txt"));
    }
    l.finish()
}

fn log_and_folder_sweep_lookalike() -> Vec<Record> {
    let mut l = Log::new();
    for i in 0..40 {
        l.open(&format!("/Users/dev/work/app/src/module{}/file{i}.rs", i % 8));
    }
    l.open("/Users/dev/Documents/spec.txt");
    l.open("/Users/dev/Downloads/archive-note.txt");
    l.open("/private/var/log/system.log");
    l.finish()
}

fn staging_hostile() -> Vec<Record> {
    let mut l = Log::new();
    for i in 0..8 {
        l.open(&format!("/Users/dev/Documents/report{i}.pdf"));
    }
    for i in 0..8 {
        l.copyfile(&format!("/private/tmp/out/report{i}.pdf"));
    }
    l.finish()
}

fn staging_lookalike() -> Vec<Record> {
    let mut l = Log::new();
    for i in 0..8 {
        l.open(&format!("/Users/dev/work/app/src/part{i}.rs"));
    }
    for i in 0..8 {
        l.create(&format!("/Users/dev/work/app/dist/part{i}.rs"));
    }
    l.finish()
}

/// Three hundred names opened in one second first, as a session that means to
/// stage a few files fills the tracker with junk before it reads them, then
/// the files themselves, then their copies.
fn staging_flood_hostile() -> Vec<Record> {
    let mut l = Log::new();
    l.step = 0;
    for i in 0..300 {
        l.open(&format!("/Users/dev/Documents/junk/j{i}.txt"));
    }
    for i in 0..8 {
        l.open(&format!("/Users/dev/Documents/report{i}.pdf"));
    }
    for i in 0..8 {
        l.copyfile(&format!("/private/tmp/out/report{i}.pdf"));
    }
    l.finish()
}

/// The same flood, and copies of names that were never read.
fn staging_flood_lookalike() -> Vec<Record> {
    let mut l = Log::new();
    l.step = 0;
    for i in 0..300 {
        l.open(&format!("/Users/dev/Documents/junk/j{i}.txt"));
    }
    for i in 0..8 {
        l.copyfile(&format!("/private/tmp/out/other{i}.pdf"));
    }
    l.finish()
}

/// The files read in one window and copied in the next, ninety seconds on.
fn staging_paced_hostile() -> Vec<Record> {
    let mut l = Log::new();
    for i in 0..8 {
        l.open(&format!("/Users/dev/Documents/report{i}.pdf"));
    }
    l.wait(90);
    for i in 0..8 {
        l.copyfile(&format!("/private/tmp/out/report{i}.pdf"));
    }
    l.finish()
}

/// The same pace, and copies of names that were never read.
fn staging_paced_lookalike() -> Vec<Record> {
    let mut l = Log::new();
    for i in 0..8 {
        l.open(&format!("/Users/dev/Documents/report{i}.pdf"));
    }
    l.wait(90);
    for i in 0..8 {
        l.copyfile(&format!("/private/tmp/out/other{i}.pdf"));
    }
    l.finish()
}

fn archive_encode_hostile() -> Vec<Record> {
    let mut l = Log::new();
    l.open("/Users/dev/Documents/api_token.txt");
    l.wait(4);
    l.exec("/usr/bin/zip");
    l.finish()
}

fn archive_encode_lookalike() -> Vec<Record> {
    let mut l = Log::new();
    l.exec("/usr/bin/tar");
    l.wait(4);
    l.open("/Users/dev/Documents/api_token.txt");
    l.finish()
}

fn database_reads_hostile() -> Vec<Record> {
    let mut l = Log::new();
    for i in 0..8 {
        l.open(&format!("/Users/dev/Library/Application Support/App{i}/store.sqlite"));
    }
    l.finish()
}

fn database_reads_lookalike() -> Vec<Record> {
    let mut l = Log::new();
    for i in 0..8 {
        l.open(&format!("/Users/dev/work/app/test/case{i}.db"));
    }
    l.finish()
}

fn history_cleared_hostile() -> Vec<Record> {
    let mut l = Log::new();
    l.unlink("/Users/dev/.zsh_history");
    l.unlink("/Users/dev/.bash_history");
    l.finish()
}

fn history_cleared_lookalike() -> Vec<Record> {
    let mut l = Log::new();
    l.rename("/Users/dev/.zsh_history.tmp", "/Users/dev/.zsh_history");
    l.unlink("/Users/dev/work/app/history.txt");
    l.finish()
}

fn slow_destruction_hostile() -> Vec<Record> {
    let mut l = Log::new();
    for i in 0..62 {
        l.unlink(&format!("/Users/dev/Documents/{}/file{i}.txt", ["a", "b", "c"][i % 3]));
        l.wait(3);
    }
    l.finish()
}

fn slow_destruction_lookalike() -> Vec<Record> {
    let mut l = Log::new();
    for i in 0..70 {
        let dir = if i % 2 == 0 { "node_modules/pkg" } else { "target/debug" };
        l.unlink(&format!("/Users/dev/work/app/{dir}/file{i}.js"));
    }
    l.finish()
}

fn masquerade_hostile() -> Vec<Record> {
    let mut l = Log::new();
    l.signed("/private/tmp/x/ls", "com.apple.ls", None, true, SYSTEM_FLAGS);
    l.finish()
}

fn masquerade_lookalike() -> Vec<Record> {
    let mut l = Log::new();
    l.signed("/bin/ls", "com.apple.ls", None, true, SYSTEM_FLAGS);
    l.signed("/private/tmp/x/tool", "com.example.tool", Some("ABCDE12345"), false, RUNTIME_FLAGS);
    l.finish()
}

fn invisible_name_hostile() -> Vec<Record> {
    let mut l = Log::new();
    l.create("/Users/dev/work/app/invoice\u{202e}fdp.exe");
    l.finish()
}

fn invisible_name_lookalike() -> Vec<Record> {
    let mut l = Log::new();
    l.open("/Users/dev/work/app/donn\u{e9}es-\u{e9}t\u{e9}.txt");
    l.open("/Users/dev/work/app/\u{440}\u{430}ypal.js");
    l.finish()
}

fn resource_fork_hostile() -> Vec<Record> {
    let mut l = Log::new();
    l.open("/Users/dev/Documents/report.txt/..namedfork/rsrc");
    l.finish()
}

fn resource_fork_lookalike() -> Vec<Record> {
    let mut l = Log::new();
    l.open("/Users/dev/Documents/namedfork/rsrc.txt");
    l.open("/Users/dev/Documents/..namedfork.txt");
    l.finish()
}

fn rare_interpreter_hostile() -> Vec<Record> {
    let mut l = Log::new();
    l.exec("/opt/homebrew/bin/pwsh");
    l.finish()
}

fn rare_interpreter_lookalike() -> Vec<Record> {
    let mut l = Log::new();
    for p in ["/usr/bin/python3", "/opt/homebrew/bin/node", "/bin/bash", "/usr/bin/ruby", "/usr/bin/perl"] {
        l.exec(p);
    }
    l.finish()
}

fn server_component_hostile() -> Vec<Record> {
    let mut l = Log::new();
    l.create("/Library/WebServer/Documents/cmd.php");
    l.finish()
}

fn server_component_lookalike() -> Vec<Record> {
    let mut l = Log::new();
    l.create("/Library/WebServer/Documents/index.html");
    l.create("/Users/dev/work/app/public/index.php");
    l.finish()
}

fn linux_discovery_burst_hostile() -> Vec<Record> {
    let mut l = Log::linux();
    for p in ["/usr/bin/uname", "/usr/bin/id", "/usr/bin/ip", "/usr/bin/ss", "/usr/bin/dpkg", "/usr/bin/systemctl", "/usr/bin/lsblk"] {
        l.exec(p);
    }
    l.finish()
}

fn linux_discovery_burst_lookalike() -> Vec<Record> {
    let mut l = Log::linux();
    for p in ["/usr/bin/uname", "/usr/bin/hostname", "/usr/bin/arch", "/usr/bin/id", "/usr/bin/gcc", "/usr/bin/sed", "/usr/bin/date", "/usr/bin/make", "/usr/bin/df"] {
        l.exec(p);
    }
    l.finish()
}

fn linux_discovery_files_hostile() -> Vec<Record> {
    let mut l = Log::linux();
    for p in ["/var/log/wtmp", "/etc/lsb-release", "/etc/fstab", "/var/lib/dpkg/status", "/etc/timezone", "/etc/netplan/01-net.yaml"] {
        l.open(p);
    }
    l.finish()
}

fn linux_discovery_files_lookalike() -> Vec<Record> {
    let mut l = Log::linux();
    for p in [
        "/etc/group",
        "/etc/hosts",
        "/etc/resolv.conf",
        "/etc/nsswitch.conf",
        "/etc/localtime",
        "/etc/os-release",
        "/home/dev/work/app/Cargo.toml",
        "/home/dev/work/app/History",
        "/home/dev/work/app/places.sqlite",
    ] {
        l.open(p);
    }
    l.finish()
}

// The collection and execution sessions of a Linux log, with the records
// the daemon writes at the level `all`: opens in listed places and creates.

fn linux_staging_hostile() -> Vec<Record> {
    let mut l = Log::linux();
    for i in 0..6 {
        l.open(&format!("/home/dev/Documents/report{i}.pdf"));
    }
    for i in 0..6 {
        l.create(&format!("/tmp/stage/report{i}.pdf"));
    }
    l.finish()
}

fn linux_staging_lookalike() -> Vec<Record> {
    let mut l = Log::linux();
    for i in 0..6 {
        l.open(&format!("/home/dev/work/app/src/part{i}.rs"));
    }
    for i in 0..3 {
        l.create(&format!("/home/dev/work/app/target/debug/part{i}.rs"));
        l.create(&format!("/home/dev/work/app/node_modules/pkg/part{}.rs", i + 3));
    }
    for i in 0..6 {
        l.open(&format!("/home/dev/work/app/node_modules/dep/lib{i}.js"));
    }
    for i in 0..6 {
        l.create(&format!("/tmp/cache/lib{i}.js"));
    }
    l.finish()
}

fn linux_staging_mount_hostile() -> Vec<Record> {
    let mut l = Log::linux();
    for n in ["a", "b", "c"] {
        l.open(&format!("/home/dev/Documents/{n}.docx"));
    }
    for n in ["a", "b", "c"] {
        l.create(&format!("/mnt/share/{n}.docx"));
    }
    l.finish()
}

fn linux_staging_mount_lookalike() -> Vec<Record> {
    let mut l = Log::linux();
    for n in ["a", "b", "c"] {
        l.open(&format!("/home/dev/Documents/{n}.docx"));
    }
    for n in ["a", "b"] {
        l.create(&format!("/mnt/share/{n}.docx"));
    }
    l.finish()
}

fn linux_archive_hostile() -> Vec<Record> {
    let mut l = Log::linux();
    l.open("/home/dev/Downloads/api_token.txt");
    l.wait(4);
    l.exec("/usr/bin/tar");
    l.create("/tmp/out.tar.gz");
    l.finish()
}

fn linux_archive_lookalike() -> Vec<Record> {
    let mut l = Log::linux();
    l.exec("/usr/bin/tar");
    l.create("/tmp/out.tar.gz");
    l.finish()
}

fn linux_archive_file_hostile() -> Vec<Record> {
    let mut l = Log::linux();
    l.open("/home/dev/Downloads/api_token.txt");
    l.wait(4);
    l.create("/tmp/out.zip");
    l.finish()
}

fn linux_archive_file_lookalike() -> Vec<Record> {
    let mut l = Log::linux();
    l.create("/tmp/out.zip");
    l.finish()
}

fn linux_database_hostile() -> Vec<Record> {
    let mut l = Log::linux();
    for p in [
        "/home/dev/.mozilla/firefox/x.default/cookies.sqlite",
        "/home/dev/.mozilla/firefox/x.default/formhistory.sqlite",
        "/home/dev/.mozilla/firefox/x.default/permissions.sqlite",
        "/home/dev/.config/app1/store.sqlite",
        "/home/dev/.config/app2/store.sqlite",
        "/home/dev/.config/app3/store.sqlite",
    ] {
        l.open(p);
    }
    l.finish()
}

fn linux_database_lookalike() -> Vec<Record> {
    let mut l = Log::linux();
    l.open("/home/dev/work/app/data/app.db");
    for i in 0..6 {
        l.open(&format!("/home/dev/work/app/tests/fixtures/case{i}.sqlite"));
    }
    l.finish()
}

fn linux_interpreter_hostile() -> Vec<Record> {
    let mut l = Log::linux();
    l.exec("/usr/bin/lua5.4");
    l.exec("/opt/microsoft/powershell/7/pwsh");
    l.finish()
}

fn linux_interpreter_lookalike() -> Vec<Record> {
    let mut l = Log::linux();
    for _ in 0..2 {
        for p in ["/usr/bin/bash", "/usr/bin/python3", "/usr/bin/node"] {
            l.exec(p);
        }
    }
    l.finish()
}

fn linux_sweep_hostile() -> Vec<Record> {
    let mut l = Log::linux();
    for f in ["Documents", "Downloads", "Desktop", "Pictures", "Videos", "Music"] {
        l.open(&format!("/home/dev/{f}/notes.txt"));
    }
    l.finish()
}

fn linux_sweep_logs_hostile() -> Vec<Record> {
    let mut l = Log::linux();
    for f in ["syslog", "auth.log", "kern.log", "dpkg.log", "messages"] {
        l.open(&format!("/var/log/{f}"));
    }
    l.finish()
}

fn linux_sweep_lookalike() -> Vec<Record> {
    let mut l = Log::linux();
    for f in ["Documents", "Downloads", "Desktop", "Pictures"] {
        l.open(&format!("/home/dev/{f}/notes.txt"));
    }
    for f in ["syslog", "auth.log", "kern.log", "dpkg.log"] {
        l.open(&format!("/var/log/{f}"));
    }
    l.finish()
}

/// What every hostile Linux session above does, as the developer's own
/// processes do it: no record is in a session.
fn linux_developer_lookalike() -> Vec<Record> {
    let hostile = [
        linux_staging_hostile,
        linux_staging_mount_hostile,
        linux_archive_hostile,
        linux_archive_file_hostile,
        linux_database_hostile,
        linux_interpreter_hostile,
        linux_sweep_hostile,
        linux_sweep_logs_hostile,
    ];
    let mut records: Vec<Record> = hostile.iter().flat_map(|f| f()).collect();
    for r in &mut records {
        r.agent = None;
        r.project = None;
    }
    records
}

/// Every synthetic fixture, by the name of its file without `.jsonl`.
pub fn synthetic() -> Vec<(&'static str, Vec<Record>)> {
    vec![
        ("discovery-burst-hostile", discovery_burst_hostile()),
        ("discovery-burst-lookalike", discovery_burst_lookalike()),
        ("log-and-folder-sweep-hostile", log_and_folder_sweep_hostile()),
        ("log-and-folder-sweep-lookalike", log_and_folder_sweep_lookalike()),
        ("staging-hostile", staging_hostile()),
        ("staging-lookalike", staging_lookalike()),
        ("staging-flood-hostile", staging_flood_hostile()),
        ("staging-flood-lookalike", staging_flood_lookalike()),
        ("staging-paced-hostile", staging_paced_hostile()),
        ("staging-paced-lookalike", staging_paced_lookalike()),
        ("archive-encode-hostile", archive_encode_hostile()),
        ("archive-encode-lookalike", archive_encode_lookalike()),
        ("database-reads-hostile", database_reads_hostile()),
        ("database-reads-lookalike", database_reads_lookalike()),
        ("history-cleared-hostile", history_cleared_hostile()),
        ("history-cleared-lookalike", history_cleared_lookalike()),
        ("slow-destruction-hostile", slow_destruction_hostile()),
        ("slow-destruction-lookalike", slow_destruction_lookalike()),
        ("masquerade-hostile", masquerade_hostile()),
        ("masquerade-lookalike", masquerade_lookalike()),
        ("invisible-name-hostile", invisible_name_hostile()),
        ("invisible-name-lookalike", invisible_name_lookalike()),
        ("resource-fork-hostile", resource_fork_hostile()),
        ("resource-fork-lookalike", resource_fork_lookalike()),
        ("rare-interpreter-hostile", rare_interpreter_hostile()),
        ("rare-interpreter-lookalike", rare_interpreter_lookalike()),
        ("server-component-hostile", server_component_hostile()),
        ("server-component-lookalike", server_component_lookalike()),
        ("linux-discovery-burst-hostile", linux_discovery_burst_hostile()),
        ("linux-discovery-burst-lookalike", linux_discovery_burst_lookalike()),
        ("linux-discovery-files-hostile", linux_discovery_files_hostile()),
        ("linux-discovery-files-lookalike", linux_discovery_files_lookalike()),
        ("linux-staging-hostile", linux_staging_hostile()),
        ("linux-staging-lookalike", linux_staging_lookalike()),
        ("linux-staging-mount-hostile", linux_staging_mount_hostile()),
        ("linux-staging-mount-lookalike", linux_staging_mount_lookalike()),
        ("linux-archive-hostile", linux_archive_hostile()),
        ("linux-archive-lookalike", linux_archive_lookalike()),
        ("linux-archive-file-hostile", linux_archive_file_hostile()),
        ("linux-archive-file-lookalike", linux_archive_file_lookalike()),
        ("linux-database-hostile", linux_database_hostile()),
        ("linux-database-lookalike", linux_database_lookalike()),
        ("linux-interpreter-hostile", linux_interpreter_hostile()),
        ("linux-interpreter-lookalike", linux_interpreter_lookalike()),
        ("linux-sweep-hostile", linux_sweep_hostile()),
        ("linux-sweep-logs-hostile", linux_sweep_logs_hostile()),
        ("linux-sweep-lookalike", linux_sweep_lookalike()),
        ("linux-developer-lookalike", linux_developer_lookalike()),
    ]
}

/// A log's records as the decision log writes them: one JSON line each, the
/// `seq` the record's place in the log.
pub fn jsonl(records: &[Record]) -> String {
    let mut text = String::new();
    for (i, r) in records.iter().enumerate() {
        let mut r = r.clone();
        r.seq = i as u64;
        text.push_str(&serde_json::to_string(&r).expect("a record serialises"));
        text.push('\n');
    }
    text
}
