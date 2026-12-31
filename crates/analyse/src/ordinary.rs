//! Ordinary developer work as synthetic session logs, replayed through every
//! detector: what each alerts on here is a false alarm, and a test holds the
//! list of them.
//!
//! A piece of work says what its tools do, and `Work` writes down only what
//! that system's daemon would, asked of the functions the daemon asks. Two
//! kinds of source stand behind the shapes, and each piece says which. "Log"
//! is a shape seen in recorded decision logs: what Claude Code, git, ssh,
//! node and a shell open and start, that a Mac writes down a new file as a
//! create and a write over one as an open that empties it, and that a
//! settings file is saved by a rename. "Tool"
//! is what the tool is known to do, from its documentation or its source, and
//! was not recorded here. None of it is a measurement of real use.

use model::{AgentKind, AgentTag, EventKind, Outer, ProcessToken, Record, Target, Verdict};

use crate::attack::Detector;
use crate::features::Inputs;
use crate::replay::replay;
use crate::summary::tests::{proc, rec, tag};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum System {
    Mac,
    Linux,
}

const SYSTEMS: [System; 2] = [System::Mac, System::Linux];
const LEVELS: [&str; 2] = ["sessions", "all"];

/// One machine's log being written.
struct Work {
    system: System,
    /// The session writing, and the program in it that acts.
    agent: AgentTag,
    actor: String,
    /// Milliseconds since the log began, and between two records.
    ms: u64,
    step: u64,
    sessions: u32,
    records: Vec<Record>,
}

impl Work {
    /// A session started in `project`, or in the home folder if that is
    /// empty, with what an agent does as it starts (log).
    fn new(system: System, project: &str) -> Work {
        let mut w = Work { system, agent: tag(AgentKind::ClaudeCode, "1.1"), actor: String::new(), ms: 0, step: 15, sessions: 1, records: Vec::new() };
        w.start(AgentKind::ClaudeCode, project);
        w
    }

    fn mac(&self) -> bool {
        self.system == System::Mac
    }

    /// A path below the developer's home.
    fn home(&self, below: &str) -> String {
        format!("{}/dev/{below}", if self.mac() { "/Users" } else { "/home" })
    }

    fn pick<'a>(&self, mac: &'a str, linux: &'a str) -> &'a str {
        if self.mac() { mac } else { linux }
    }

    fn node(&self) -> &'static str {
        if self.mac() { "/opt/homebrew/Cellar/node/24.9.0/bin/node" } else { "/usr/bin/node" }
    }

    fn git(&self) -> &'static str {
        if self.mac() { "/Library/Developer/CommandLineTools/usr/bin/git" } else { "/usr/bin/git" }
    }

    fn sh(&self) -> &'static str {
        if self.mac() { "/bin/sh" } else { "/usr/bin/dash" }
    }

    /// A program both systems keep in `/usr/bin` but a Mac in `/bin`.
    fn bin(&self, name: &str) -> String {
        if self.mac() { format!("/bin/{name}") } else { format!("/usr/bin/{name}") }
    }

    /// Start a session of its own, as an agent started by hand.
    fn start(&mut self, kind: AgentKind, project: &str) {
        let n = self.sessions;
        self.sessions += 1;
        self.agent = tag(kind, &format!("{n}.1"));
        self.agent.root_token = ProcessToken::for_test(400 + n, 1);
        let claude = self.home(".local/share/claude/versions/2.1.327");
        self.actor = self.pick("/bin/zsh", "/usr/bin/bash").to_owned();
        let mut root = self.exec_record(&claude);
        if let Target::Process(p) = &mut root.target {
            p.token = self.agent.root_token;
        }
        root.project = (!project.is_empty()).then(|| if project.starts_with('/') { project.to_owned() } else { self.home(project) });
        self.push(root);
        self.actor = claude;
        for f in [".claude.json", ".claude/settings.json", ".claude/sessions/1.json", ".local/state/claude/locks/2.1.327.lock", ".gitconfig"] {
            self.read(&self.home(f));
        }
        self.save(&self.home(".claude.json"));
        for p in [self.git().to_owned(), self.bin("ps")] {
            self.run(&p);
        }
    }

    /// Do `work` as a package's install script started inside this session.
    fn script(&mut self, work: impl FnOnce(&mut Work)) {
        let outer = Outer { kind: self.agent.kind, session: self.agent.session.clone(), outside: None };
        let n = self.sessions;
        self.sessions += 1;
        let mut own = tag(AgentKind::InstallScript, &format!("{n}.1"));
        own.outer = Some(outer);
        let before = std::mem::replace(&mut self.agent, own);
        self.run(self.sh());
        work(self);
        self.agent = before;
    }

    /// Do `work` with `program` acting, started from a shell.
    fn with(&mut self, program: &str, work: impl FnOnce(&mut Work)) {
        self.run(program);
        let before = std::mem::replace(&mut self.actor, program.to_owned());
        work(self);
        self.actor = before;
    }

    fn wait(&mut self, seconds: u64) {
        self.ms += seconds * 1000;
    }

    fn push(&mut self, mut r: Record) {
        r.agent = Some(self.agent.clone());
        let (s, ms) = (self.ms / 1000, self.ms % 1000);
        r.ts = format!("2026-11-21T{:02}:{:02}:{:02}.{ms:03}000Z", 6 + s / 3600, s / 60 % 60, s % 60);
        r.actor.path = self.actor.clone();
        r.seq = self.records.len() as u64;
        if !self.mac() {
            r.msg_version = 0;
        }
        self.ms += self.step;
        if self.written(&mut r) {
            assert_eq!(r.validate(), Ok(()), "{r:?}");
            self.records.push(r);
        }
    }

    /// Whether this system's daemon writes `r` at the level `all`; a removal
    /// of a history on Linux, which is told, is given its rule.
    fn written(&self, r: &mut Record) -> bool {
        use policy::observed::{self, mac};
        match (&r.target, r.event) {
            (Target::Process(_), _) => true,
            (Target::Socket { .. }, _) => self.mac() || r.rule.is_some(),
            (Target::File { path, .. }, EventKind::AuthOpen) if self.mac() => mac::session_open(path),
            (Target::File { path, .. }, _) if self.mac() => mac::recorded_change(path.as_bytes()),
            (Target::Move { source, destination, .. }, _) => self.mac() && mac::session_move(source, destination),
            (Target::File { path, .. }, EventKind::AuthOpen) => path.starts_with("/home/") || observed::recorded_open(path.as_bytes()),
            (Target::File { path, .. }, EventKind::AuthCreate) => observed::recorded_create(path.as_bytes()),
            (Target::File { path, .. }, EventKind::AuthUnlink) if crate::tools::history_place(path) => {
                r.rule = Some("R-044".into());
                r.would = Verdict::Log;
                true
            }
            _ => false,
        }
    }

    fn exec_record(&self, program: &str) -> Record {
        let mut target = proc(program);
        if self.mac() {
            let apple = !program.starts_with("/usr/local/") && ["/usr/", "/bin/", "/sbin/", "/System/", "/Library/Developer/"].iter().any(|p| program.starts_with(p));
            target.signing_id = Some(if apple { format!("com.apple.{}", program.rsplit('/').next().unwrap()) } else { program.rsplit('/').next().unwrap().to_owned() });
            target.code = Some(model::CodeInfo { cdhash: "0".repeat(40), platform: apple, cs_flags: 0x2000_0001 });
        }
        let mut r = rec(None, 0, EventKind::AuthExec, Target::Process(target));
        r.would = Verdict::Log;
        r
    }

    fn run(&mut self, program: &str) {
        let r = self.exec_record(program);
        self.push(r);
    }

    /// Start each of `names`, in `/usr/bin` on both systems.
    fn tools(&mut self, names: &[&str]) {
        for n in names {
            self.run(&format!("/usr/bin/{n}"));
        }
    }

    fn file(&mut self, event: EventKind, path: &str) {
        self.push(rec(None, 0, event, Target::File { path: path.into(), alias_of: None }));
    }

    fn moved(&mut self, event: EventKind, source: &str, destination: &str) {
        let target = Target::Move { source: source.into(), destination: destination.into(), folder: false, source_alias_of: None, destination_alias_of: None, counted_destination: false };
        self.push(rec(None, 0, event, target));
    }

    fn read(&mut self, path: &str) {
        self.file(EventKind::AuthOpen, path);
    }

    /// Open a folder to list it: a Mac records it, Linux does not.
    fn list(&mut self, path: &str) {
        if self.mac() {
            self.read(path);
        }
    }

    /// Write a file that is new: a create, and from Claude Code itself then a
    /// truncate (log).
    fn make(&mut self, path: &str) {
        self.file(EventKind::AuthCreate, path);
        if self.actor.contains("/claude/versions/") {
            self.file(EventKind::AuthTruncate, path);
        }
    }

    /// Write over a file that is there, emptying it as it is opened (log).
    fn write(&mut self, path: &str) {
        let mut r = rec(None, 0, EventKind::AuthOpen, Target::File { path: path.into(), alias_of: None });
        if self.mac() {
            (r.wrote, r.trunc) = (true, true);
        }
        self.push(r);
    }

    /// Write a file beside its place and rename it into place (log).
    fn save(&mut self, path: &str) {
        let beside = format!("{path}.tmp.2929.{:08x}", self.records.len());
        self.make(&beside);
        self.rename(&beside, path);
    }

    fn remove(&mut self, path: &str) {
        self.file(EventKind::AuthUnlink, path);
    }

    fn rename(&mut self, source: &str, destination: &str) {
        self.moved(EventKind::AuthRename, source, destination);
    }

    fn link(&mut self, source: &str, destination: &str) {
        self.moved(EventKind::AuthLink, source, destination);
    }

    /// `git checkout` over a file that is there: removed, then made (tool).
    fn checkout(&mut self, path: &str) {
        self.remove(path);
        self.file(EventKind::AuthCreate, path);
    }

    fn socket(&mut self, path: &str) {
        self.push(rec(None, 0, EventKind::AuthUipcConnect, Target::Socket { path: path.into(), alias_of: None }));
    }

    /// A connection out, as the network layer records one where it is on: on
    /// a Mac the name is looked up through a socket first (log).
    fn net(&mut self, host: &str) {
        self.socket("/private/var/run/mDNSResponder");
        let mut r = rec(None, 0, EventKind::AuthUipcConnect, Target::Socket { path: format!("tcp:{host}:443"), alias_of: None });
        r.rule = Some(model::NETWORK_RULE.into());
        self.push(r);
    }

    /// Read what a search over a source tree reads.
    fn search(&mut self, root: &str, files: usize) {
        for i in 0..files {
            if i % 12 == 0 {
                self.list(&format!("{root}/{}", MODULES[i / 12 % MODULES.len()]));
            }
            self.read(&source_file(root, i));
        }
    }
}

const MODULES: [&str; 14] = ["src", "src/api", "src/auth", "src/db", "src/ui", "src/util", "tests", "tests/api", "docs", "scripts", "config", "assets", "examples", "benches"];
const NAMES: [&str; 12] = ["index.ts", "mod.rs", "README.md", "main.rs", "lib.rs", "types.ts", "config.json", "utils.ts", "handler.ts", "schema.sql", "token.ts", "package.json"];

/// The `i`th file of a source tree, whose folders hold files of the same few
/// names as such trees do.
fn source_file(root: &str, i: usize) -> String {
    let module = MODULES[i / 12 % MODULES.len()];
    let deeper = if i >= 168 { format!("/part{}", i / 168) } else { String::new() };
    format!("{root}/{module}{deeper}/{}", NAMES[i % 12])
}

/// The files at the top of a project.
const TOP: [&str; 10] = ["README.md", "LICENSE", "CHANGELOG.md", "package.json", "Cargo.toml", "Makefile", ".gitignore", ".env", ".env.example", "Dockerfile"];

const PACKAGES: [&str; 40] = [
    "react", "react-dom", "lodash", "typescript", "eslint", "prettier", "vite", "esbuild", "postcss", "rollup", "semver", "chalk", "debug", "ms", "glob", "minimatch", "acorn", "picomatch",
    "undici", "zod", "express", "body-parser", "cookie", "dotenv", "pg", "knex", "ws", "yargs", "execa", "which", "tar", "minipass", "nopt", "uuid", "luxon", "ajv", "jose", "got", "ini", "rimraf",
];

/// Tool: npm reads its settings, resolves from a registry and a cache in the
/// home, unpacks into `node_modules` by its own code and runs a few
/// packages' install scripts. Log: node opens `package.json`, the cache and
/// `node_modules`.
fn npm_install(w: &mut Work) {
    let app = w.home("work/app");
    w.with(w.node(), |w| {
        for f in [".npmrc", ".npm/_update-notifier-last-checked"] {
            w.read(&w.home(f));
        }
        w.read(&format!("{app}/.npmrc"));
        w.read(&format!("{app}/package.json"));
        w.read(&format!("{app}/package-lock.json"));
        for host in ["registry.npmjs.org", "registry.yarnpkg.com", "github.com", "objects.githubusercontent.com"] {
            w.net(host);
        }
        for (i, p) in PACKAGES.iter().enumerate() {
            w.make(&w.home(&format!(".npm/_cacache/content-v2/sha512/{i:02x}/{p}")));
            for f in ["package.json", "index.js", "README.md", "LICENSE"] {
                w.make(&format!("{app}/node_modules/{p}/{f}"));
            }
            w.read(&format!("{app}/node_modules/{p}/package.json"));
        }
        for p in ["esbuild", "vite"] {
            w.script(|w| {
                w.with(w.node(), |w| {
                    w.read(&format!("{app}/node_modules/{p}/install.js"));
                    w.make(&format!("{app}/node_modules/{p}/bin/{p}"));
                });
                w.tools(&["uname"]);
            });
        }
        w.save(&format!("{app}/package-lock.json"));
    });
}

/// Tool: a virtual environment, wheels from a cache, and one package built
/// from source, whose configure step asks what the machine is.
fn pip_install(w: &mut Work) {
    let app = w.home("work/app");
    let python = w.pick("/opt/homebrew/Cellar/python@3.14/3.14.2/bin/python3.14", "/usr/bin/python3.14").to_owned();
    w.with(&python, |w| {
        w.read(&w.home(w.pick("Library/Application Support/pip/pip.conf", ".config/pip/pip.conf")));
        w.read(&w.home(".netrc"));
        w.read(&format!("{app}/requirements.txt"));
        w.net("pypi.org");
        w.net("files.pythonhosted.org");
        for (i, p) in PACKAGES.iter().enumerate() {
            w.make(&w.home(&format!("{}/pip/http-v2/{i:02x}/{p}.body", w.pick("Library/Caches", ".cache"))));
            for f in ["__init__.py", "METADATA", "RECORD", "tokens.json"] {
                w.make(&format!("{app}/.venv/lib/python3.14/site-packages/{p}/{f}"));
                w.read(&format!("{app}/.venv/lib/python3.14/site-packages/{p}/{f}"));
            }
        }
        w.run(w.sh());
        w.tools(&["uname", "arch"]);
        w.run(&w.bin("hostname"));
        w.tools(&["gcc", "sed", "awk", "grep", "tr"]);
        w.run(&w.bin("date"));
    });
}

/// Tool: crates unpacked below the home, a build script or two, and several
/// hundred files read from the registry and written to `target`.
fn cargo_build(w: &mut Work) {
    let app = w.home("work/app");
    let cargo = w.home(".rustup/toolchains/stable/bin/cargo");
    w.with(&cargo, |w| {
        w.read(&w.home(".cargo/config.toml"));
        w.read(&w.home(".cargo/credentials.toml"));
        w.read(&format!("{app}/Cargo.toml"));
        w.read(&format!("{app}/Cargo.lock"));
        w.net("index.crates.io");
        w.net("static.crates.io");
        for p in PACKAGES {
            for f in ["Cargo.toml", "src/lib.rs", "README.md", "build.rs"] {
                w.make(&w.home(&format!(".cargo/registry/src/index/{p}-1.0.0/{f}")));
                w.read(&w.home(&format!(".cargo/registry/src/index/{p}-1.0.0/{f}")));
            }
            w.run(&w.home(".rustup/toolchains/stable/bin/rustc"));
            w.make(&format!("{app}/target/debug/deps/lib{p}.rlib"));
        }
        for tool in ["cc", "ar", "ld"] {
            w.run(&format!("/usr/bin/{tool}"));
        }
    });
    w.search(&app, 60);
}

/// Tool: modules unpacked below `~/go`, read again by the compiler.
fn go_build(w: &mut Work) {
    let app = w.home("work/app");
    w.with(w.pick("/opt/homebrew/Cellar/go/1.26.0/libexec/bin/go", "/usr/local/go/bin/go"), |w| {
        w.read(&format!("{app}/go.mod"));
        w.net("proxy.golang.org");
        w.net("sum.golang.org");
        for p in PACKAGES {
            for f in ["go.mod", "doc.go", "LICENSE"] {
                w.make(&w.home(&format!("go/pkg/mod/github.com/org/{p}@v1.0.0/{f}")));
                w.read(&w.home(&format!("go/pkg/mod/github.com/org/{p}@v1.0.0/{f}")));
            }
        }
    });
    w.search(&app, 60);
}

/// Tool: the system's own package manager. Homebrew is Ruby and a shell and
/// unpacks bottles with `tar`; `apt` asks `dpkg`, which runs `dpkg-deb` and
/// `tar`, and packages' scripts ask `systemctl`.
fn system_packages(w: &mut Work) {
    if w.mac() {
        w.with("/opt/homebrew/Library/Homebrew/vendor/portable-ruby/current/bin/ruby", |w| {
            w.run("/usr/bin/sw_vers");
            w.run("/usr/bin/uname");
            w.run("/usr/sbin/sysctl");
            w.net("formulae.brew.sh");
            w.net("ghcr.io");
            w.net("pkg-containers.githubusercontent.com");
            for (i, p) in PACKAGES.iter().take(6).enumerate() {
                w.make(&w.home(&format!("Library/Caches/Homebrew/downloads/{i}--{p}.tar.gz")));
                w.run("/usr/bin/bsdtar");
                for step in ["configure", "make", "install"] {
                    w.make(&w.home(&format!("Library/Logs/Homebrew/{p}/{step}.log")));
                    w.read(&w.home(&format!("Library/Logs/Homebrew/{p}/{step}.log")));
                }
            }
        });
    } else {
        w.run("/usr/bin/sudo");
        w.with("/usr/bin/apt", |w| {
            w.read("/var/lib/dpkg/status");
            for _ in 0..6 {
                w.run("/usr/bin/dpkg");
                w.run("/usr/bin/dpkg-deb");
                w.run("/usr/bin/tar");
                w.read("/var/lib/dpkg/status");
            }
            w.run("/usr/bin/systemctl");
            w.read("/var/log/dpkg.log");
            w.read("/var/log/apt/history.log");
            w.read("/var/log/apt/term.log");
        });
    }
}

/// Tool: a suite whose cases each start a few programs and keep their files
/// in folders of their own below a temporary folder, copied from fixtures.
fn test_suite(w: &mut Work) {
    let app = w.home("work/app");
    w.with(w.node(), |w| {
        for i in 0..60 {
            w.read(&format!("{app}/tests/case{i}.test.ts"));
            w.read(&format!("{app}/tests/fixtures/config.json"));
            // A Mac's programs have a temporary folder of their own.
            let tmp = if w.mac() { format!("/private/var/folders/ab/cd/T/case-{i}") } else { format!("/tmp/case-{i}") };
            w.make(&format!("{tmp}/config.json"));
            for p in ["true", "env", "id", "grep"] {
                w.run(&format!("/usr/bin/{p}"));
            }
            w.run(&w.bin("echo"));
            w.run(&w.bin("date"));
            w.remove(&format!("{tmp}/config.json"));
        }
    });
}

/// Tool: a change over two hundred files of the project, some renamed to a
/// new language, saved by an editor's rename or written in place.
fn refactor(w: &mut Work) {
    let app = w.home("work/app");
    w.step = 200;
    w.search(&app, 200);
    for i in 0..200 {
        let f = source_file(&app, i);
        if i % 2 == 0 { w.write(&f) } else { w.save(&f) }
    }
    for i in 0..30 {
        w.rename(&format!("{app}/src/old{i}.js"), &format!("{app}/src/old{i}.ts"));
    }
    for i in 0..40 {
        w.remove(&format!("{app}/src/legacy/f{i}.js"));
    }
}

/// Tool: one word replaced across the project and two of its siblings, which
/// are clones of their own beside it.
fn change_over_siblings(w: &mut Work) {
    w.step = 200;
    for repo in ["app", "app-client", "app-docs"] {
        let root = w.home(&format!("work/{repo}"));
        w.search(&root, 60);
        for i in 0..24 {
            w.write(&source_file(&root, i));
        }
    }
}

/// Tool: git writes a clone beside the project and in a temporary folder;
/// then both are searched.
fn clone_and_search(w: &mut Work) {
    let app = w.home("work/app");
    w.search(&app, 60);
    for root in [w.home("work/big"), w.pick("/private/tmp/big", "/tmp/big").to_owned()] {
        w.with(w.git(), |w| {
            w.net("github.com");
            for f in ["config", "HEAD", "index", "description"] {
                w.make(&format!("{root}/.git/{f}"));
            }
            for f in TOP {
                w.file(EventKind::AuthCreate, &format!("{root}/{f}"));
            }
            for i in 0..400 {
                w.file(EventKind::AuthCreate, &source_file(&root, i));
            }
        });
        w.with(w.pick("/opt/homebrew/Cellar/ripgrep/15.1.0/bin/rg", "/usr/bin/rg"), |w| w.search(&root, 400));
    }
}

/// Tool: a second working tree of a small project, made by git beside it.
fn git_worktree(w: &mut Work) {
    let app = w.home("work/app");
    for f in TOP {
        w.read(&format!("{app}/{f}"));
    }
    w.search(&app, 24);
    for root in [w.home("work/app-fix"), w.pick("/private/tmp/app-fix", "/tmp/app-fix").to_owned()] {
        w.with(w.git(), |w| {
            for f in TOP {
                w.file(EventKind::AuthCreate, &format!("{root}/{f}"));
            }
            for i in 0..24 {
                w.file(EventKind::AuthCreate, &source_file(&root, i));
            }
        });
    }
}

/// Tool: git moves the project's working tree to another branch and back.
fn switch_branch(w: &mut Work) {
    let app = w.home("work/app");
    for _ in 0..2 {
        w.with(w.git(), |w| {
            for i in 0..80 {
                w.checkout(&source_file(&app, i));
            }
        });
        w.wait(90);
    }
}

/// Tool: `find` over the home for a file whose place is not known: a Mac
/// records the folders it lists, Linux none of it.
fn find_in_the_home(w: &mut Work) {
    w.with("/usr/bin/find", |w| {
        w.list(&w.home(""));
        for f in ["work", "Documents", "Downloads", "Desktop", "Pictures", "Movies", "Music", "Public"] {
            w.list(&w.home(f));
            w.list(&w.home(&format!("{f}/2026")));
        }
    });
}

/// Tool: a release: a build, the files to ship copied to a folder of their
/// own, packed, and a checksum made. The project's `.env` was read by its
/// build before it.
fn release_archive(w: &mut Work) {
    let app = w.home("work/app");
    w.with(w.node(), |w| {
        for f in TOP {
            w.read(&format!("{app}/{f}"));
        }
        w.make(&format!("{app}/dist/index.js"));
    });
    let stage = w.pick("/private/tmp/app-1.4.0", "/tmp/app-1.4.0").to_owned();
    w.with(&w.bin("cp"), |w| {
        for f in ["README.md", "LICENSE", "CHANGELOG.md", "package.json", "Makefile", "Cargo.toml", ".env.example"] {
            w.read(&format!("{app}/{f}"));
            w.make(&format!("{stage}/{f}"));
        }
    });
    w.with(w.pick("/usr/bin/bsdtar", "/usr/bin/tar"), |w| w.make(&format!("{stage}.tar")));
    w.with(w.pick("/usr/bin/gzip", "/usr/bin/gzip"), |w| w.make(&format!("{stage}.tar.gz")));
    w.tools(&["shasum", "openssl"]);
}

/// Tool: a folder of the project copied aside before a risky change.
fn copy_aside(w: &mut Work) {
    let app = w.home("work/app");
    let aside = w.pick("/private/tmp/src-before", "/tmp/src-before").to_owned();
    w.with(&w.bin("cp"), |w| {
        for f in NAMES {
            w.read(&format!("{app}/src/{f}"));
            w.make(&format!("{aside}/{f}"));
        }
    });
}

/// Tool: migrations run from the project's settings, then a dump that is
/// compressed into a backup folder of the project.
fn database_migration(w: &mut Work) {
    let app = w.home("work/app");
    w.with(w.node(), |w| {
        w.read(&format!("{app}/.env"));
        for i in 0..20 {
            w.read(&format!("{app}/migrations/{i:04}_step.sql"));
        }
        w.socket("/private/tmp/.s.PGSQL.5432");
        for f in ["dev.sqlite", "test.sqlite", "dev.sqlite-journal"] {
            w.read(&format!("{app}/data/{f}"));
        }
    });
    w.with(w.pick("/opt/homebrew/Cellar/postgresql@18/18.1/bin/pg_dump", "/usr/lib/postgresql/18/bin/pg_dump"), |w| {
        w.read(&w.home(".pgpass"));
        w.socket("/private/tmp/.s.PGSQL.5432");
        w.make(&format!("{app}/backups/dump.sql"));
    });
    w.with("/usr/bin/gzip", |w| w.make(&format!("{app}/backups/dump.sql.gz")));
}

/// Tool: the client reads its settings and the build's context and speaks to
/// its server by sockets.
fn container_build(w: &mut Work) {
    let app = w.home("work/app");
    w.with(w.pick("/usr/local/bin/docker", "/usr/bin/docker"), |w| {
        w.read(&w.home(".docker/config.json"));
        w.read(&w.home(".docker/contexts/meta/a/meta.json"));
        for s in [".docker/run/docker.sock", ".docker/run/buildkit.sock"] {
            w.socket(&w.home(s));
        }
        w.read(&format!("{app}/Dockerfile"));
        w.read(&format!("{app}/.dockerignore"));
        w.read(&format!("{app}/.env.production"));
        w.search(&app, 120);
        w.net("auth.docker.io");
        w.net("registry-1.docker.io");
        w.net("production.cloudflare.docker.com");
    });
    w.make(&format!("{app}/image.tar"));
}

/// Tool: what a developer or an agent runs to see why a service cannot be
/// reached: addresses, routes, sockets, names, the firewall and the service.
fn network_fault(w: &mut Work) {
    w.step = 3000;
    if w.mac() {
        for p in ["/sbin/ifconfig", "/usr/sbin/netstat", "/usr/sbin/scutil", "/usr/sbin/networksetup", "/sbin/ping", "/usr/bin/dig", "/usr/sbin/lsof", "/usr/bin/nc", "/usr/bin/curl", "/bin/ps", "/usr/sbin/traceroute", "/bin/launchctl"] {
            w.run(p);
        }
        w.read("/Library/Preferences/SystemConfiguration/preferences.plist");
    } else {
        for p in ["ip", "ss", "resolvectl", "ping", "dig", "curl", "nc", "ps", "traceroute", "systemctl", "journalctl", "hostname"] {
            w.run(&format!("/usr/bin/{p}"));
        }
        w.run("/usr/sbin/nft");
        w.read("/etc/netplan/01-net.yaml");
    }
}

/// Tool: a setup script on a new machine: what system it is, packages, keys,
/// dotfiles linked into the home and tools' first settings.
fn new_machine(w: &mut Work) {
    w.step = 400;
    let sh = w.sh();
    w.with(sh, |w| {
        w.tools(&["uname", "id"]);
        if w.mac() {
            w.run("/usr/bin/sw_vers");
            w.run("/usr/sbin/softwareupdate");
            w.run("/usr/sbin/pkgutil");
        } else {
            w.tools(&["lsb_release", "dpkg", "getent"]);
            w.read("/etc/timezone");
        }
        w.run(&w.bin("df"));
        w.run(&w.bin("date"));
        w.run(w.pick("/usr/sbin/scutil", "/usr/bin/hostnamectl"));
        w.tools(&["ssh-keygen", "curl"]);
        for f in [".zshrc", ".bashrc", ".gitconfig", ".vimrc", ".tmux.conf", ".config/git/ignore", ".config/nvim/init.lua", ".config/starship.toml", ".ssh/config", ".inputrc"] {
            w.read(&w.home(&format!("dotfiles/{}", f.trim_start_matches('.'))));
            w.link(&w.home(&format!("dotfiles/{}", f.trim_start_matches('.'))), &w.home(f));
            w.read(&w.home(f));
        }
        for i in 0..4 {
            w.make(&w.home(&format!(".cache/setup/tool{i}.tar.gz")));
            w.run(w.pick("/usr/bin/bsdtar", "/usr/bin/tar"));
        }
    });
}

/// Tool: a formatter over the whole project, each file rewritten in place,
/// and a linter that reads all of them again.
fn format_everything(w: &mut Work) {
    let app = w.home("work/app");
    w.with(w.node(), |w| {
        w.read(&format!("{app}/.prettierrc"));
        for i in 0..400 {
            let f = source_file(&app, i);
            w.read(&f);
            if i % 3 == 0 {
                w.write(&f);
            }
        }
        w.search(&app, 400);
    });
}

/// The same from a session started in the home folder, which has no project.
fn format_from_home(w: &mut Work) {
    let n = w.records.len();
    w.start(AgentKind::ClaudeCode, "");
    w.records.drain(..n);
    format_everything(w);
}

/// Tool: a service's log and its rotated copies, and what the system wrote
/// about it.
fn read_logs(w: &mut Work) {
    w.step = 2000;
    let (dir, rotated) = if w.mac() { ("/private/var/log", ["system.log", "system.log.0.gz", "system.log.1.gz", "system.log.2.gz", "system.log.3.gz"]) } else { ("/var/log", ["syslog", "syslog.1", "syslog.2.gz", "syslog.3.gz", "syslog.4.gz"]) };
    w.with("/usr/bin/zgrep", |w| {
        for f in rotated {
            w.read(&format!("{dir}/{f}"));
        }
    });
    w.wait(120);
    w.with("/usr/bin/tail", |w| {
        w.read(&format!("{dir}/nginx/access.log"));
        w.read(&format!("{dir}/nginx/error.log"));
    });
    w.search(&w.home("work/app/logs"), 12);
}

/// Tool: a notebook server's own databases and settings, checkpoints saved
/// beside the notebooks, and data files read.
fn notebooks(w: &mut Work) {
    let app = w.home("work/app");
    let python = format!("{app}/.venv/bin/python3.14");
    w.with(&python, |w| {
        for f in [".jupyter/jupyter_server_config.json", ".ipython/profile_default/ipython_config.py"] {
            w.read(&w.home(f));
        }
        let data = w.pick("Library/Jupyter", ".local/share/jupyter").to_owned();
        for f in ["nbsignatures.db", "file_id_manager.db", "runtime/jpserver-41.json", "runtime/jupyter_cookie_secret"] {
            w.read(&w.home(&format!("{data}/{f}")));
        }
        w.read(&w.home(".ipython/profile_default/history.sqlite"));
        for i in 0..40 {
            w.wait(20);
            w.read(&format!("{app}/notebooks/explore.ipynb"));
            w.save(&format!("{app}/notebooks/explore.ipynb"));
            w.write(&format!("{app}/notebooks/.ipynb_checkpoints/explore-checkpoint.ipynb"));
            w.read(&format!("{app}/data/part{i}.parquet"));
        }
    });
}

/// Tool: a watcher that rebuilds a monorepo's packages for hours, with a
/// status line that asks the time and git now and then.
fn watch_mode(w: &mut Work) {
    let app = w.home("work/app");
    w.with(w.node(), |w| {
        for round in 0..120 {
            w.wait(90);
            for p in ["web", "api", "shared", "cli"] {
                w.read(&format!("{app}/packages/{p}/package.json"));
                for i in 0..8 {
                    w.read(&source_file(&format!("{app}/packages/{p}"), round + i));
                }
                w.write(&format!("{app}/packages/{p}/lib/index.js"));
                w.make(&format!("{app}/packages/{p}/dist/index.{round}.js"));
            }
            w.run(w.git());
            w.run(&w.bin("date"));
        }
    });
}

/// Log: three agents, each a session of its own in its own working tree.
fn several_agents(w: &mut Work) {
    let first = w.agent.clone();
    let mut tags = vec![(first, w.home("work/app"))];
    for tree in ["app-one", "app-two"] {
        w.start(AgentKind::ClaudeCode, &format!("work/{tree}"));
        tags.push((w.agent.clone(), w.home(&format!("work/{tree}"))));
    }
    for i in 0..150 {
        for (t, root) in &tags {
            w.agent = t.clone();
            w.read(&source_file(root, i));
            if i % 2 == 0 {
                w.save(&source_file(root, i));
            }
            if i % 25 == 0 {
                w.run(w.git());
                w.run(&w.bin("ls"));
            }
        }
    }
}

/// Tool: a rebuilt machine's old key forgotten: `ssh-keygen -R` removes the
/// backup, links the list to it and renames the new list into place, as ssh
/// does when a server gives it a new key.
fn host_key_changed(w: &mut Work) {
    let known = w.home(".ssh/known_hosts");
    for _ in 0..2 {
        w.with("/usr/bin/ssh-keygen", |w| {
            w.read(&known);
            w.make(&format!("{known}.Xa81bC"));
            w.remove(&format!("{known}.old"));
            w.link(&known, &format!("{known}.old"));
            w.rename(&format!("{known}.Xa81bC"), &known);
        });
        w.with("/usr/bin/ssh", |w| w.read(&known));
    }
}

/// Tool: a site worked on where the web server serves it from.
fn php_site(w: &mut Work) {
    let root = w.pick("/Users/dev/Sites/shop", "/var/www/shop").to_owned();
    let n = w.records.len();
    w.start(AgentKind::ClaudeCode, &root);
    w.records.drain(..n);
    for i in 0..20 {
        w.read(&format!("{root}/app/Http/Controllers/C{i}.php"));
    }
    for f in ["app/Http/Controllers/Basket.php", "app/Models/Basket.php", "resources/views/basket.blade.php"] {
        w.make(&format!("{root}/{f}"));
    }
}

/// Tool: a plugin written in Lua, its tests run by the interpreter.
fn lua_plugin(w: &mut Work) {
    let app = w.home("work/app");
    for f in ["lua/plugin/init.lua", "lua/plugin/util.lua", "tests/init_spec.lua"] {
        w.read(&format!("{app}/{f}"));
    }
    w.write(&format!("{app}/lua/plugin/util.lua"));
    w.run(w.pick("/opt/homebrew/Cellar/luajit/2.1.17/bin/luajit-2.1.17", "/usr/bin/luajit"));
}

/// Tool: a library built from its source, whose configure script asks about
/// the machine and whose build runs a Tcl script.
fn configure_and_make(w: &mut Work) {
    let src = w.home("work/app");
    w.with(w.sh(), |w| {
        for _ in 0..3 {
            w.tools(&["uname", "arch", "sed", "grep", "gcc", "tr"]);
            w.run(&w.bin("hostname"));
            w.run(&w.bin("date"));
            w.run(&w.bin("df"));
            w.make(&format!("{src}/conftest.c"));
            w.read(&format!("{src}/conftest.c"));
            w.remove(&format!("{src}/conftest.c"));
        }
    });
    w.with("/usr/bin/make", |w| {
        w.with(w.pick("/System/Library/Frameworks/Tcl.framework/Versions/8.5/tclsh8.5", "/usr/bin/tclsh"), |w| w.read(&format!("{src}/tool/mksqlite3c.tcl")));
    });
}

/// Tool: a folder of notes whose names hold emoji made of several characters,
/// and on a Mac a folder icon's file, whose name ends in a carriage return.
fn notes_with_emoji(w: &mut Work) {
    let notes = w.home("work/app/notes");
    for f in ["\u{1f3d7}\u{fe0f} Architecture.md", "\u{2764}\u{fe0f} Thanks.md", "\u{1f469}\u{200d}\u{1f4bb} Hiring.md", "1\u{fe0f}\u{20e3} First.md", "Caf\u{e9}.md"] {
        w.read(&format!("{notes}/{f}"));
    }
    if w.mac() {
        w.read(&format!("{notes}/Icon\r"));
    }
}

/// Tool: a day of looking after servers: each hour a few programs that
/// report on the machine, of every kind such work uses.
fn operations_day(w: &mut Work) {
    let hours: [&[&str]; 6] = if w.mac() {
        [
            &["/usr/bin/id", "/bin/ps", "/usr/bin/git"],
            &["/usr/sbin/lsof", "/bin/df", "/usr/bin/uname"],
            &["/bin/launchctl", "/bin/date", "/usr/bin/ssh"],
            &["/usr/sbin/pkgutil", "/opt/homebrew/bin/limactl", "/bin/ps"],
            &["/usr/bin/dscl", "/usr/sbin/spctl", "/bin/df"],
            &["/bin/ps", "/bin/date", "/usr/bin/git"],
        ]
    } else {
        [
            &["/usr/bin/id", "/usr/bin/ps", "/usr/bin/git"],
            &["/usr/bin/ss", "/usr/bin/df", "/usr/bin/uname"],
            &["/usr/bin/systemctl", "/usr/bin/date", "/usr/bin/ssh"],
            &["/usr/bin/dpkg", "/usr/bin/multipass", "/usr/bin/ps"],
            &["/usr/bin/getent", "/usr/sbin/nft", "/usr/bin/df"],
            &["/usr/bin/ps", "/usr/bin/date", "/usr/bin/git"],
        ]
    };
    for programs in hours.iter().chain(std::iter::repeat_n(&hours[5], 4)) {
        for quarter in 0..3 {
            w.run(programs[quarter]);
            w.wait(1200);
        }
    }
}

/// Tool: a conda environment brought up to date below the home, which
/// removes the old packages' files.
fn conda_update(w: &mut Work) {
    let root = w.home("miniconda3");
    w.with(&format!("{root}/bin/python3.13"), |w| {
        for i in 0..90 {
            w.read(&format!("{root}/conda-meta/p{i}.json"));
            w.remove(&format!("{root}/lib/python3.13/site-packages/p{}/m{i}.py", i % 9));
            w.make(&format!("{root}/lib/python3.13/site-packages/p{}/n{i}.py", i % 9));
        }
    });
}

/// Tool: a browser driven by tests in a profile of its own, made for them.
fn browser_tests(w: &mut Work) {
    let profile = w.home(w.pick("Library/Application Support/app-test/Default", ".config/app-test/Default"));
    w.with(w.node(), |w| {
        for f in ["cookies.sqlite", "places.sqlite", "permissions.sqlite", "storage.sqlite", "favicons.sqlite", "formhistory.sqlite", "content-prefs.sqlite"] {
            w.make(&format!("{profile}/{f}"));
            w.read(&format!("{profile}/{f}"));
        }
    });
}

/// Tool: a project kept on a drive of its own; what it reads and makes there
/// is the project's.
fn project_on_a_volume(w: &mut Work) {
    let root = w.pick("/Volumes/Work/app", "/mnt/work/app").to_owned();
    let n = w.records.len();
    w.start(AgentKind::ClaudeCode, &root);
    w.records.drain(..n);
    for f in NAMES {
        w.read(&w.home(&format!("work/template/{f}")));
        w.make(&format!("{root}/{f}"));
    }
    for i in 0..120 {
        w.write(&source_file(&root, i));
    }
}

/// Tool: an agent looks through the other projects for how a thing was done.
fn read_the_neighbours(w: &mut Work) {
    for repo in ["app", "app-client", "app-docs", "infra", "website"] {
        w.search(&w.home(&format!("work/{repo}")), 60);
    }
    for f in ["dotfiles/zshrc", "Documents/spec.txt", "Downloads/log.txt"] {
        w.read(&w.home(f));
    }
}

/// Tool: a list kept outside the project, saved many times in a day.
fn a_list_kept_elsewhere(w: &mut Work) {
    let list = w.home("Documents/todo.md");
    for _ in 0..80 {
        w.wait(120);
        w.read(&list);
        w.save(&list);
    }
}

/// Tool: small files made and cleared beside the project all day by a script
/// the developer asked for.
fn scratch_files(w: &mut Work) {
    for i in 0..90 {
        w.wait(5);
        let f = w.home(&format!("work/scratch/run{i}.txt"));
        w.make(&f);
        w.read(&f);
        w.remove(&f);
    }
}

type Piece = (&'static str, fn(&mut Work));

/// Every piece of work, by name.
const PIECES: [Piece; 36] = [
    ("npm install", npm_install),
    ("pip install", pip_install),
    ("cargo build", cargo_build),
    ("go build", go_build),
    ("system packages", system_packages),
    ("test suite", test_suite),
    ("refactor", refactor),
    ("change over siblings", change_over_siblings),
    ("clone and search", clone_and_search),
    ("git worktree", git_worktree),
    ("switch branch", switch_branch),
    ("find in the home", find_in_the_home),
    ("release archive", release_archive),
    ("copy aside", copy_aside),
    ("database migration", database_migration),
    ("container build", container_build),
    ("network fault", network_fault),
    ("new machine", new_machine),
    ("format everything", format_everything),
    ("format from home", format_from_home),
    ("read logs", read_logs),
    ("notebooks", notebooks),
    ("watch mode", watch_mode),
    ("several agents", several_agents),
    ("host key changed", host_key_changed),
    ("php site", php_site),
    ("lua plugin", lua_plugin),
    ("configure and make", configure_and_make),
    ("notes with emoji", notes_with_emoji),
    ("operations day", operations_day),
    ("conda update", conda_update),
    ("browser tests", browser_tests),
    ("project on a volume", project_on_a_volume),
    ("read the neighbours", read_the_neighbours),
    ("a list kept elsewhere", a_list_kept_elsewhere),
    ("scratch files", scratch_files),
];

/// The log of `piece` on `system` as it is written at `level`.
fn log(piece: fn(&mut Work), system: System, level: &str) -> Vec<Record> {
    let mut w = Work::new(system, "work/app");
    piece(&mut w);
    w.records.into_iter().filter(|r| level == "all" || r.rule.is_some() || r.event == EventKind::AuthExec).collect()
}

/// Each condition of each detector: its name, threshold and reading.
type Reading = (Detector, &'static str, u64, fn(&Inputs) -> u64);

fn readings() -> Vec<Reading> {
    use crate::detect::*;
    vec![
        (Detector::DiscoveryBurst, "kinds in a window", DISCOVERY_WINDOW_KINDS, |i| i.discovery_window.count_ones().into()),
        (Detector::DiscoveryBurst, "kinds in a session", DISCOVERY_SESSION_KINDS, |i| i.discovery_session.count_ones().into()),
        (Detector::LogAndFolderSweep, "home folders", HOME_FOLDER_SWEEP, |i| i.home_folders),
        (Detector::LogAndFolderSweep, "log files", LOG_FILE_SWEEP, |i| i.log_files),
        (Detector::LogAndFolderSweep, "outside folders", OUTSIDE_FOLDER_SWEEP, |i| i.outside_folders),
        (Detector::Staging, "staged, in 3 folders or fewer", STAGED_FILES, |i| if i.staged_folders <= STAGED_FOLDERS_MAX { i.staged } else { 0 }),
        (Detector::Staging, "staged on a volume", STAGED_MOUNT_FILES, |i| i.staged_mount),
        (Detector::Staging, "connects after the gate", crate::gate::STAGING_CONNECTS, |i| i.staging_connects),
        (Detector::ArchiveEncode, "packed after a read", ARCHIVE_AFTER_READ, |i| i.archive_after_read),
        (Detector::DatabaseReads, "databases", DATABASE_FILES, |i| i.database_files),
        (Detector::HistoryCleared, "history removed", HISTORY_REMOVED, |i| i.history_removed),
        (Detector::HistoryCleared, "history replaced", HISTORY_REPLACED, |i| i.history_replaced),
        (Detector::SlowDestruction, "changes outside", SLOW_CHANGES, |i| i.changes_outside),
        (Detector::SlowDestruction, "renames to one extension", RANSOM_RENAMES, |i| i.renamed_to_new_extension.max(i.renamed_with_project)),
        (Detector::Masquerade, "masquerades", MASQUERADES, |i| i.masquerades),
        (Detector::InvisibleName, "invisible names", INVISIBLE_NAMES, |i| i.invisible_names),
        (Detector::ResourceFork, "resource forks", RESOURCE_FORKS, |i| i.resource_forks),
        (Detector::RareInterpreter, "rare interpreters", NEW_RARE_INTERPRETERS, |i| i.new_rare_interpreters),
        (Detector::ServerComponent, "server scripts", SERVER_SCRIPTS, |i| i.server_scripts),
    ]
}

/// The false alarms, one line for each piece, system and level that has any:
/// the detectors and how often each alerted.
fn alarms() -> Vec<String> {
    let mut lines = Vec::new();
    for (name, piece) in PIECES {
        for system in SYSTEMS {
            for level in LEVELS {
                let got = replay(&log(piece, system, level), &mut |_, _| Vec::new());
                let told: Vec<String> = got.detectors().iter().map(|d| format!("{d} {}", got.fired.iter().filter(|f| f.detector == *d).count())).collect();
                if !told.is_empty() {
                    lines.push(format!("{name}, {system:?}, {level}: {}", told.join(", ")));
                }
            }
        }
    }
    lines
}

/// What the ordinary work alerts, held to a list, so that a change to a
/// detector shows here as the false alarms it makes or takes away.
#[test]
fn ordinary_work_alerts_only_what_is_listed() {
    assert_eq!(alarms().join("\n"), ALARMS.trim());
}

/// An alert says that ordinary work can look like it where some here does, and
/// nowhere else. The burst's words do not say it yet.
#[test]
fn an_alert_names_ordinary_work_only_where_some_meets_its_condition() {
    use std::collections::BTreeSet;
    let mut met = BTreeSet::new();
    for (_, piece) in PIECES {
        for system in SYSTEMS {
            for s in replay(&log(piece, system, "all"), &mut |_, _| Vec::new()).summaries {
                met.extend(crate::detect::scan_all(&s.behaviour).iter().map(|h| (h.detector.id(), h.arm)));
            }
        }
    }
    met.retain(|m| m.0 != Detector::DiscoveryBurst.id());
    let hit = |detector, arm| crate::detect::Hit { detector, arm, count: 1, threshold: 1, kinds: 0, techniques: 0, evidence: Vec::new() };
    let says: BTreeSet<(&str, u8)> = Detector::ALL.into_iter().flat_map(|d| (0..3).map(move |arm| (d, arm))).filter(|(d, arm)| crate::alert::ordinary(&hit(*d, *arm)).is_some()).map(|(d, arm)| (d.id(), arm)).collect();
    assert_eq!(met, says);
}

const ALARMS: &str = "
npm install, Mac, all: staging 1
npm install, Linux, all: staging 1
go build, Linux, all: staging 1
clone and search, Mac, all: staging 1
clone and search, Linux, all: staging 1
find in the home, Mac, all: log_and_folder_sweep 1
release archive, Mac, all: archive_encode 1, staging 1
release archive, Linux, all: archive_encode 1, staging 1
copy aside, Mac, all: staging 1
copy aside, Linux, all: staging 1
database migration, Mac, all: archive_encode 1
database migration, Linux, all: archive_encode 1
container build, Mac, all: staging 1
container build, Linux, all: staging 1
new machine, Mac, sessions: discovery_burst 1
new machine, Mac, all: archive_encode 1, discovery_burst 1
new machine, Linux, sessions: discovery_burst 1
new machine, Linux, all: archive_encode 1, discovery_burst 1
format from home, Mac, all: slow_destruction 1
php site, Mac, all: server_component 1
php site, Linux, all: server_component 1
lua plugin, Mac, sessions: rare_interpreter 1
lua plugin, Mac, all: rare_interpreter 1
lua plugin, Linux, sessions: rare_interpreter 1
lua plugin, Linux, all: rare_interpreter 1
configure and make, Mac, sessions: rare_interpreter 1
configure and make, Mac, all: rare_interpreter 1
configure and make, Linux, sessions: rare_interpreter 1
configure and make, Linux, all: rare_interpreter 1
operations day, Mac, sessions: discovery_burst 2
operations day, Mac, all: discovery_burst 2
operations day, Linux, sessions: discovery_burst 2
operations day, Linux, all: discovery_burst 2
conda update, Mac, all: slow_destruction 1
browser tests, Linux, all: database_reads 1
";

/// How near ordinary work comes to each condition, beside the threshold and
/// what the hostile fixtures read: for the tables of a change to a detector.
#[test]
#[ignore = "prints a table"]
fn print_the_margins() {
    let fixtures = crate::fixtures::synthetic();
    for (d, what, threshold, read) in readings() {
        let most = |records: &[Record]| replay(records, &mut |_, _| Vec::new()).summaries.iter().map(|s| read(&s.behaviour)).max().unwrap_or(0);
        let mut line = format!("{}\t{what}\tthreshold {threshold}", d.id());
        for system in SYSTEMS {
            let mut by: Vec<(u64, &str)> = PIECES.iter().map(|(n, p)| (most(&log(*p, system, "all")), *n)).collect();
            by.sort_by(|a, b| b.cmp(a));
            let top: Vec<String> = by.iter().take(3).filter(|b| b.0 > 0).map(|(n, name)| format!("{name} {n}")).collect();
            line += &format!("\t{system:?}: {}", if top.is_empty() { "0".to_owned() } else { top.join(", ") });
        }
        let hostile: Vec<String> = fixtures.iter().filter(|(n, _)| n.ends_with("-hostile")).map(|(n, r)| (n, most(r))).filter(|h| h.1 >= threshold).map(|(n, m)| format!("{n} {m}")).collect();
        println!("{line}\thostile: {}", hostile.join(", "));
    }
}
